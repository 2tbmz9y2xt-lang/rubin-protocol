//go:build cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"bytes"
	"context"
	"crypto/sha3"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"math"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

// imageEntryTestView is a deterministic ReplayHeaderCandidateView148V1 for ENTRY tests.
// nilRelease reports a nil ProtectV1 release; cancelOnProtect cancels the bound context
// inside ProtectV1 before the guard result is returned.
type imageEntryTestView struct {
	version         uint64
	current         bool
	nilRelease      bool
	cancelOnProtect context.CancelFunc
	protects        int
	releases        int
	rawReleases     int
	versionReads    int
	protectArg      uint64
	releaseOnce     sync.Once
}

func (v *imageEntryTestView) Inventory148V1(uint64) HeaderCandidateInventory148V1 {
	return HeaderCandidateInventory148V1{Status: HeaderCandidateIncompleteV1, Version: v.version}
}

func (v *imageEntryTestView) ProtectV1(version uint64) (bool, func()) {
	v.protects++
	v.protectArg = version
	if v.cancelOnProtect != nil {
		v.cancelOnProtect()
	}
	if v.nilRelease {
		return v.current, nil
	}
	return v.current, func() {
		v.rawReleases++
		v.releaseOnce.Do(func() { v.releases++ })
	}
}

func (v *imageEntryTestView) VersionV1() uint64 {
	v.versionReads++
	return v.version
}
func (v *imageEntryTestView) Header148V1([32]byte, *[148]byte) bool { return false }

// imageEntryDurableReleaseView records whether the commit was already durable when its
// ProtectV1 release ran.
type imageEntryDurableReleaseView struct {
	store          *mdbx.Store
	protects       int
	releases       int
	releaseDurable bool
	releaseOnce    sync.Once
}

func (v *imageEntryDurableReleaseView) Inventory148V1(uint64) HeaderCandidateInventory148V1 {
	return HeaderCandidateInventory148V1{Status: HeaderCandidateIncompleteV1}
}

func (v *imageEntryDurableReleaseView) ProtectV1(uint64) (bool, func()) {
	v.protects++
	return true, func() {
		v.releaseOnce.Do(func() {
			v.releases++
			durable := false
			err := v.store.View(func(r *mdbx.Reader) error {
				_, present, rerr := r.ReadTreeAuthorityV1()
				if rerr == nil {
					durable = present
				}
				return rerr
			})
			v.releaseDurable = err == nil && durable
		})
	}
}

func (v *imageEntryDurableReleaseView) VersionV1() uint64                     { return 0 }
func (v *imageEntryDurableReleaseView) Header148V1([32]byte, *[148]byte) bool { return false }

// imageEntryNilCtx is a named-nil context pointer shaped like the stdlib providers: a nil
// receiver dereferences in Err, so an un-rejected typed nil panics instead of refusing.
type imageEntryNilCtx struct{ done chan struct{} }

func (c *imageEntryNilCtx) Deadline() (time.Time, bool) { return time.Time{}, false }
func (c *imageEntryNilCtx) Done() <-chan struct{}       { return c.done }
func (c *imageEntryNilCtx) Err() error {
	if c.done == nil {
		return nil
	}
	<-c.done
	return context.Canceled
}
func (c *imageEntryNilCtx) Value(any) any { return nil }

// imageEntryPollCancelledCtx is a context whose Err() stays nil while Done() is already closed:
// the entry context check passes and the planner prologue poll observes the cancellation.
type imageEntryPollCancelledCtx struct{ done chan struct{} }

func (c *imageEntryPollCancelledCtx) Deadline() (time.Time, bool) { return time.Time{}, false }
func (c *imageEntryPollCancelledCtx) Done() <-chan struct{}       { return c.done }
func (c *imageEntryPollCancelledCtx) Err() error                  { return nil }
func (c *imageEntryPollCancelledCtx) Value(any) any               { return nil }

func imageEntryNewPollCancelledCtx() *imageEntryPollCancelledCtx {
	done := make(chan struct{})
	close(done)
	return &imageEntryPollCancelledCtx{done: done}
}

// imageEntryAssertSessionLineage asserts that the session is live and bound to the store's
// live token and the committed checkpoint lineage.
func imageEntryAssertSessionLineage(t *testing.T, session *ImagePrefixSessionV1, store *mdbx.Store, envelope mdbx.TreeAuthorityV1) {
	t.Helper()
	cp, err := DecodeImageCheckpointV1(envelope.Progress.Payload)
	logicalMDBXAssert(t, err == nil, "decode committed checkpoint: %v", err)
	logicalMDBXAssert(t, session != nil && session.MatchesLineage(store, cp) == nil, "session binds the live store token and checkpoint lineage")
}

// imageEntryDB is the database identity shared by the ENTRY test intent and its Store.
var imageEntryDB = testHashByte(0x33)

// imageEntryNewStoreAtPath creates an exact-empty UNINITIALIZED format-3 Store and also returns
// its on-disk path so a test can reopen it after a crossing closed the handle. The Store is
// closed by t.Cleanup.
func imageEntryNewStoreAtPath(t *testing.T) (*mdbx.Store, *mdbx.OperationReservationOwner, string) {
	t.Helper()
	cfg := mdbx.ConfigV1{Lower: 1 << 20, Now: 2 << 20, Upper: 256 << 20, Growth: 1 << 20, Shrink: 2 << 20, PageSize: 4096, MaxReaders: 492}
	path := filepath.Join(t.TempDir(), "image-entry")
	store, err := mdbx.CreateTreeV1(path, cfg, imageEntryDB)
	logicalMDBXAssert(t, err == nil, "create tree store: %v", err)
	owner, err := mdbx.NewOperationReservationOwner(mdbx.MinReservationLimit)
	logicalMDBXAssert(t, err == nil, "reservation owner: %v", err)
	t.Cleanup(func() { _ = store.Close() })
	return store, owner, path
}

// imageEntryNewStore creates an exact-empty UNINITIALIZED format-3 Store plus a full-limit
// reservation owner. The Store is closed by t.Cleanup.
func imageEntryNewStore(t *testing.T) (*mdbx.Store, *mdbx.OperationReservationOwner) {
	t.Helper()
	store, owner, _ := imageEntryNewStoreAtPath(t)
	return store, owner
}

// imageEntryIntent returns the valid non-replacement IMAGE source intent used by ENTRY tests.
func imageEntryIntent(profile mdbx.StorageProfileV1) ImageSourceIntentV1 {
	return testValidImageSourceIntent(profile, false, ImageReplacementNoneV1)
}

// imageEntryReadEnvelope reads the durable 0x02 authority envelope, if present.
func imageEntryReadEnvelope(t *testing.T, store *mdbx.Store) (mdbx.TreeAuthorityV1, bool) {
	t.Helper()
	var out mdbx.TreeAuthorityV1
	var present bool
	err := store.View(func(r *mdbx.Reader) error {
		var err error
		out, present, err = r.ReadTreeAuthorityV1()
		return err
	})
	logicalMDBXAssert(t, err == nil, "read authority: %v", err)
	return out, present
}

// imageEntryMetaRow reads one committed metadata row of the given tag at generation gen.
func imageEntryMetaRow(t *testing.T, store *mdbx.Store, tag byte, gen uint64) ([]byte, bool) {
	t.Helper()
	var value []byte
	var present bool
	err := store.View(func(r *mdbx.Reader) error {
		var err error
		value, present, err = r.Get(mdbx.TreeSchemaV1DBIs()[0], imageEntryMetaKey(tag, gen))
		return err
	})
	logicalMDBXAssert(t, err == nil, "read meta row 0x%02x gen %d: %v", tag, gen, err)
	return value, present
}

// imageEntryAssertRefusalOld pins the shared refusal observables in one call: OLD truth and
// prewrite stage, the exact refusal class, a kept error, no session, the guard counts when a view
// is passed, zero writes (seeded compares the envelope before/after, unseeded asserts no
// envelope) and an open Store (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func imageEntryAssertRefusalOld(t *testing.T, out ImageEntryOutcomeV1, class string, view *imageEntryTestView, protects, releases int, store *mdbx.Store, before mdbx.TreeAuthorityV1, seeded bool, label string) {
	t.Helper()
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "%s refuses OLD: %+v", label, out)
	logicalMDBXAssert(t, out.Truth == mdbx.CommitTruthOld && out.Stage == mdbx.UpdateStagePrewrite, "%s raw tuple: %+v", label, out)
	logicalMDBXAssert(t, out.Result == class, "%s class: %q", label, out.Result)
	logicalMDBXAssert(t, out.Err != nil, "%s keeps its error", label)
	logicalMDBXAssert(t, out.Session == nil, "%s mints no session", label)
	if view != nil {
		logicalMDBXAssert(t, view.protects == protects && view.releases == releases, "%s guard counts: %d/%d", label, view.protects, view.releases)
	}
	if seeded {
		after, _ := imageEntryReadEnvelope(t, store)
		logicalMDBXAssert(t, reflect.DeepEqual(before, after), "%s wrote nothing", label)
	} else {
		_, present := imageEntryReadEnvelope(t, store)
		logicalMDBXAssert(t, !present, "%s wrote nothing", label)
	}
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "%s store remains open", label)
}

// imageEntryCfg builds the default full-ceiling config carrying the given outer intent.
func imageEntryCfg(intent ImageSourceIntentV1) *ImageEntryConfigV1 {
	return imageEntryCfgAt(intent, mdbx.MaxMetadataBytes)
}

// imageEntryCfgAt builds a config with the given outer intent and authority ceiling.
func imageEntryCfgAt(intent ImageSourceIntentV1, ceiling uint64) *ImageEntryConfigV1 {
	i := intent
	return &ImageEntryConfigV1{OuterIntent: &i, MaxAuthorityBytes: ceiling}
}

// imageEntryRun runs one ENTRY attempt under a fresh open LaneOperation account.
func imageEntryRun(t *testing.T, ctx context.Context, store *mdbx.Store, owner *mdbx.OperationReservationOwner, view ReplayHeaderCandidateView148V1, config *ImageEntryConfigV1) ImageEntryOutcomeV1 {
	t.Helper()
	var out ImageEntryOutcomeV1
	err := owner.WithOperation(mdbx.LaneOperation, func(account *mdbx.OperationAccount) error {
		out = NewImageEntryOwnerV1().EnterImageTargetMDBX(ctx, store, account, view, config)
		return nil
	})
	logicalMDBXAssert(t, err == nil, "entry account: %v", err)
	return out
}

// imageEntrySeedAuthority writes one encoded authority envelope to meta 0x02 through a
// single atomic tree transaction, returning the committed truth.
func imageEntrySeedAuthority(t *testing.T, store *mdbx.Store, owner *mdbx.OperationReservationOwner, envelope mdbx.TreeAuthorityV1) mdbx.CommitTruth {
	t.Helper()
	encoded, err := envelope.Encode()
	logicalMDBXAssert(t, err == nil, "encode seed authority: %v", err)
	var truth mdbx.CommitTruth
	err = owner.WithOperation(mdbx.TreeOperation, func(a *mdbx.OperationAccount) error {
		truth, _, _, err = store.UpdateTreeV1(a, func(*mdbx.Reader) (mdbx.TreeOperationV1, error) {
			return mdbx.TreeOperationV1{Pair: mdbx.TreePairV1{Mutations: []mdbx.Mutation{{DBI: mdbx.TreeSchemaV1DBIs()[0], Key: []byte{2}, AfterKind: mdbx.AfterLiteral, Literal: encoded}}}}, nil
		})
		logicalMDBXAssert(t, err == nil, "seed authority write: %v", err)
		return nil
	})
	logicalMDBXAssert(t, err == nil, "seed authority account: %v", err)
	return truth
}

// imageEntryRetryEnvelope builds a legal post-drain NONE/RECOVERY_REQUIRED envelope carrying
// the encoded intent as its retained SourceIntent carrier and a pending target profile.
func imageEntryRetryEnvelope(intent ImageSourceIntentV1, next uint64) mdbx.TreeAuthorityV1 {
	carrier := logicalMDBXMust(intent.Encode())
	pending := intent.Profile
	return mdbx.TreeAuthorityV1{
		Authority: mdbx.StorageAuthorityV1{
			Version: 1, ActiveProfile: intent.Profile, PendingTargetProfile: &pending,
			ActiveGenerationID: 1, NextGenerationID: next,
			Phase: mdbx.StoragePhaseNoneV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1,
		},
		LagGenerationID: 2,
		SourceIntent:    &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: carrier},
	}
}

// imageEntryRestartEnvelope builds a structurally valid REPLAY/IMAGE/PARTIAL envelope whose
// checkpoint payload is the valid PARTIAL checkpoint of intent, with the given carrier.
func imageEntryRestartEnvelope(t *testing.T, intent ImageSourceIntentV1, carrier *mdbx.TreeSourceIntentV1) mdbx.TreeAuthorityV1 {
	t.Helper()
	var qPtr *uint64
	if intent.Profile == mdbx.StorageProfileArchiveV1 {
		q := uint64(0)
		qPtr = &q
	}
	cp := testValidCheckpoint(intent, mdbx.TreeProgressPartialV1, false, qPtr)
	payload, err := cp.Encode()
	logicalMDBXAssert(t, err == nil, "encode restart checkpoint: %v", err)
	return mdbx.TreeAuthorityV1{
		Authority: mdbx.StorageAuthorityV1{
			Version: 1, ActiveProfile: intent.Profile, ActiveGenerationID: cp.Destination.ActiveCurrentID, NextGenerationID: 5,
			Phase: mdbx.StoragePhaseReplayV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1,
			Replay: &mdbx.ReplayV1{TargetProfile: intent.Profile, TargetGenerationID: cp.Destination.TargetCurrentID, Target: intent.Target},
		},
		LagGenerationID: cp.Destination.ActiveLagID, TargetLagGenerationID: cp.Destination.TargetLagID,
		SourceKind:   mdbx.TreeSourceImageV1,
		Progress:     mdbx.TreeProgressV1{Kind: mdbx.TreeProgressPartialV1, Payload: payload},
		SourceIntent: carrier,
	}
}

// imageEntryBaseDomainIntent returns a valid intent whose tip height is exactly the first
// height of the IMAGE base domain (H = 15120, b(H) = 0).
func imageEntryBaseDomainIntent() ImageSourceIntentV1 {
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	intent.Target.TipHeight = ImageMinBaseTipHeightV1
	intent.Base = ImageBaseV1{Height: 0, BlockHash: intent.Context.GenesisHash, UTXORoot: canonicalUTXORoot(nil)}
	return intent
}

// ---- argument, local-bounds and context checks ----

// TestImageEntryStep1AccountRefusals covers the entry-argument account members
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryStep1AccountRefusals(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	view := &imageEntryTestView{current: true}
	cfg := imageEntryCfg(imageEntryIntent(mdbx.StorageProfileArchiveV1))
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	var treeAccount, closedAccount *mdbx.OperationAccount
	logicalMDBXAssert(t, owner.WithOperation(mdbx.TreeOperation, func(a *mdbx.OperationAccount) error { treeAccount = a; return nil }) == nil, "tree account")
	logicalMDBXAssert(t, owner.WithOperation(mdbx.LaneOperation, func(a *mdbx.OperationAccount) error { closedAccount = a; return nil }) == nil, "lane account")
	for _, c := range []struct {
		name    string
		account *mdbx.OperationAccount
		ctx     context.Context
		cfg     *ImageEntryConfigV1
	}{
		{"nil-account", nil, context.Background(), cfg},
		{"zero-value-account", &mdbx.OperationAccount{}, context.Background(), cfg},
		{"tree-operation-account", treeAccount, context.Background(), cfg},
		{"closed-account", closedAccount, context.Background(), cfg},
		// The argument guard precedes the ceiling check and the context check.
		{"tree-operation-account-zero-ceiling", treeAccount, context.Background(), imageEntryCfgAt(imageEntryIntent(mdbx.StorageProfileArchiveV1), 0)},
		{"zero-value-account-canceled-context", &mdbx.OperationAccount{}, canceled, cfg},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := NewImageEntryOwnerV1().EnterImageTargetMDBX(c.ctx, store, c.account, view, c.cfg)
			imageEntryAssertRefusalOld(t, out, selectedSideInvariant, view, 0, 0, store, mdbx.TreeAuthorityV1{}, false, c.name)
		})
	}
}

// TestImageEntryStep1ContextRefusals pins the nil-context members
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryStep1ContextRefusals(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	view := &imageEntryTestView{current: true}
	cfg := imageEntryCfg(imageEntryIntent(mdbx.StorageProfileArchiveV1))
	var absent context.Context
	var typedNil *imageEntryNilCtx
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, c := range []struct {
		name string
		ctx  context.Context
		want string
	}{
		{"nil-context", absent, selectedSideInvariant},
		{"typed-nil-context", typedNil, selectedSideInvariant},
		{"canceled-context", canceled, imageEntryCancelled},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := imageEntryRun(t, c.ctx, store, owner, view, cfg)
			imageEntryAssertRefusalOld(t, out, c.want, view, 0, 0, store, mdbx.TreeAuthorityV1{}, false, c.name)
		})
	}
}

// TestImageEntryStep1ConfigRefusals covers the nil-config and ceiling members
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryStep1ConfigRefusals(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	view := &imageEntryTestView{current: true}
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	for _, c := range []struct {
		name   string
		view   ReplayHeaderCandidateView148V1
		config *ImageEntryConfigV1
		want   string
	}{
		{"nil-config", view, nil, selectedSideInvariant},
		{"zero-ceiling", view, imageEntryCfgAt(intent, 0), selectedSideCapacity},
		{"above-native-bound", view, imageEntryCfgAt(intent, mdbx.MaxMetadataBytes+1), selectedSideCapacity},
		{"nil-view", nil, imageEntryCfg(intent), selectedSideInvariant},
		{"nil-view-zero-ceiling", nil, imageEntryCfgAt(intent, 0), selectedSideInvariant},
	} {
		t.Run(c.name, func(t *testing.T) {
			var out ImageEntryOutcomeV1
			panicked := false
			func() {
				defer func() {
					if recover() != nil {
						panicked = true
					}
				}()
				out = imageEntryRun(t, context.Background(), store, owner, c.view, c.config)
			}()
			logicalMDBXAssert(t, !panicked, "%s refused without panicking (got %q)", c.name, c.want)
			imageEntryAssertRefusalOld(t, out, c.want, view, 0, 0, store, mdbx.TreeAuthorityV1{}, false, c.name)
		})
	}
}

// TestImageEntryStep1NilStoreRefuses pins the nil-Store entry-argument member
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryStep1NilStoreRefuses(t *testing.T) {
	_, owner := imageEntryNewStore(t)
	view := &imageEntryTestView{current: true}
	for _, ceiling := range []uint64{mdbx.MaxMetadataBytes, 0} {
		out := imageEntryRun(t, context.Background(), nil, owner, view, imageEntryCfgAt(imageEntryIntent(mdbx.StorageProfileArchiveV1), ceiling))
		logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "nil store refuses OLD: %+v", out)
		logicalMDBXAssert(t, out.Truth == mdbx.CommitTruthOld && out.Stage == mdbx.UpdateStagePrewrite, "nil store raw tuple: %+v", out)
		logicalMDBXAssert(t, out.Result == selectedSideInvariant, "nil store class: %q", out.Result)
		logicalMDBXAssert(t, out.Err != nil, "nil store keeps its error")
		logicalMDBXAssert(t, out.Session == nil, "nil store mints no session")
		logicalMDBXAssert(t, view.protects == 0, "nil store refuses before the guard: %d", view.protects)
	}
}

// TestImageEntryCeilingCheckPrecedesCancelledContext pins the entry-argument check order
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryCeilingCheckPrecedesCancelledContext(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	view := &imageEntryTestView{current: true}
	out := imageEntryRun(t, ctx, store, owner, view, imageEntryCfgAt(imageEntryIntent(mdbx.StorageProfileArchiveV1), 0))
	imageEntryAssertRefusalOld(t, out, selectedSideCapacity, view, 0, 0, store, mdbx.TreeAuthorityV1{}, false, "ceiling-first")
}

// TestImageEntryCancelledContextPrecedesReservation pins the collision matrix
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryCancelledContextPrecedesReservation(t *testing.T) {
	store, _ := imageEntryNewStore(t)
	tiny, err := mdbx.NewOperationReservationOwner(1000)
	logicalMDBXAssert(t, err == nil, "tiny owner: %v", err)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	view := &imageEntryTestView{current: true}
	out := imageEntryRun(t, ctx, store, tiny, view, imageEntryCfg(imageEntryIntent(mdbx.StorageProfileArchiveV1)))
	imageEntryAssertRefusalOld(t, out, imageEntryCancelled, view, 0, 0, store, mdbx.TreeAuthorityV1{}, false, "canceled before reservation")
}

// TestImageEntryInsufficientReservationRefusesWithoutWrite refuses the insufficient caller
// reservation with storage_capacity before any guard or write.
func TestImageEntryInsufficientReservationRefusesWithoutWrite(t *testing.T) {
	store, _ := imageEntryNewStore(t)
	tiny, err := mdbx.NewOperationReservationOwner(1000)
	logicalMDBXAssert(t, err == nil, "tiny owner: %v", err)
	view := &imageEntryTestView{current: true}
	out := imageEntryRun(t, context.Background(), store, tiny, view, imageEntryCfg(imageEntryIntent(mdbx.StorageProfileArchiveV1)))
	imageEntryAssertRefusalOld(t, out, selectedSideCapacity, view, 0, 0, store, mdbx.TreeAuthorityV1{}, false, "capacity refusal")
}

// TestImageEntryBusyStoreRefusesConcurrency drives a real EngineConcurrency refusal through the
// public entrypoint: a store operation held by an open view refuses the image write with the
// retryable storage_concurrency class and zero writes (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryBusyStoreRefusesConcurrency(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	view := &imageEntryTestView{current: true}
	var out ImageEntryOutcomeV1
	err := store.View(func(*mdbx.Reader) error {
		out = imageEntryRun(t, context.Background(), store, owner, view, imageEntryCfg(imageEntryIntent(mdbx.StorageProfileArchiveV1)))
		return nil
	})
	logicalMDBXAssert(t, err == nil, "held view: %v", err)
	imageEntryAssertRefusalOld(t, out, "LOCAL_RESOURCE_UNAVAILABLE(storage_concurrency)", view, 0, 0, store, mdbx.TreeAuthorityV1{}, false, "busy store")
	var engine *mdbx.EngineError
	logicalMDBXAssert(t, errors.As(out.Err, &engine) && engine != nil && engine.Class == mdbx.EngineConcurrency, "busy store class: %v", out.Err)
}

// TestImageEntryCeilingOneRefusesAfterGuard pins MaxAuthorityBytes = 1
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryCeilingOneRefusesAfterGuard(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	view := &imageEntryTestView{current: true}
	out := imageEntryRun(t, context.Background(), store, owner, view, imageEntryCfgAt(imageEntryIntent(mdbx.StorageProfileArchiveV1), 1))
	imageEntryAssertRefusalOld(t, out, selectedSideCapacity, view, 1, 1, store, mdbx.TreeAuthorityV1{}, false, "ceiling one")
}

// ---- exact-empty UNINITIALIZED first install ----

// TestImageEntryFirstInstallCommitsAtomicTag1 pins the full committed first-install state
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryFirstInstallCommitsAtomicTag1(t *testing.T) {
	for _, profile := range []mdbx.StorageProfileV1{mdbx.StorageProfileArchiveV1, mdbx.StorageProfilePrunedV1} {
		name := "archive"
		if profile == mdbx.StorageProfilePrunedV1 {
			name = "pruned"
		}
		t.Run(name, func(t *testing.T) {
			store, owner := imageEntryNewStore(t)
			view := &imageEntryTestView{current: true}
			intent := imageEntryIntent(profile)
			out := imageEntryRun(t, context.Background(), store, owner, view, imageEntryCfg(intent))
			logicalMDBXAssert(t, out.CanonicalTruth == "NEW", "first install truth: %+v", out)
			logicalMDBXAssert(t, out.Err == nil && out.Truth == mdbx.CommitTruthNew && out.Stage == mdbx.UpdateStageCommitMayHaveCrossed, "first install tuple: %+v", out)
			logicalMDBXAssert(t, out.Session != nil && out.Session.IsValid(), "first install session minted and live")
			logicalMDBXAssert(t, view.protects == 1 && view.releases == 1, "guard acquired and released exactly once: %d/%d", view.protects, view.releases)

			envelope, present := imageEntryReadEnvelope(t, store)
			logicalMDBXAssert(t, present, "authority envelope persisted")
			a := envelope.Authority
			logicalMDBXAssert(t, a.Phase == mdbx.StoragePhaseReplayV1 && a.Lifecycle == mdbx.StorageLifecycleRecoveryRequiredV1, "REPLAY/RECOVERY_REQUIRED: %+v", a)
			logicalMDBXAssert(t, envelope.SourceKind == mdbx.TreeSourceImageV1 && envelope.Progress.Kind == mdbx.TreeProgressPartialV1, "IMAGE PARTIAL: %+v", envelope)
			logicalMDBXAssert(t, a.ActiveGenerationID == 1 && envelope.LagGenerationID == 2 && a.Replay != nil && a.Replay.TargetGenerationID == 3 && envelope.TargetLagGenerationID == 4 && a.NextGenerationID == 5, "generation IDs 1/2/3/4 next 5: %+v", envelope)
			logicalMDBXAssert(t, a.ActiveProfile == profile && a.Replay.TargetProfile == profile, "explicit active and target profile: %+v", a)
			logicalMDBXAssert(t, a.Replay != nil && a.Replay.Target == intent.Target, "frozen target carried: %+v", a.Replay)
			logicalMDBXAssert(t, envelope.SourceIntent != nil && envelope.SourceIntent.Kind == mdbx.TreeSourceIntentImageV1, "retained carrier present")

			for _, gen := range []uint64{1, 2, 3, 4} {
				value, present := imageEntryMetaRow(t, store, 0x10, gen)
				logicalMDBXAssert(t, present && len(value) == 16 && isZeroBytes(value), "zero counter gen %d: %x", gen, value)
			}
			// The committed 0x11 bindings equal the empty PRE_GENESIS binding of the intent
			// context (meta 0x03 DatabaseID, ChainID and GenesisHash of the intent context).
			wantBinding, berr := imageEntryPreGenesisBinding(imageEntryDB, intent.Context.ChainID, intent.Context.GenesisHash)
			logicalMDBXAssert(t, berr == nil, "want binding: %v", berr)
			for _, gen := range []uint64{1, 2} {
				value, present := imageEntryMetaRow(t, store, 0x11, gen)
				logicalMDBXAssert(t, present && bytes.Equal(value, wantBinding), "active binding gen %d equals the PRE_GENESIS binding: %x", gen, value)
			}
			imageEntryAssertSessionLineage(t, out.Session, store, envelope)
			// The target checkpoint carries N=S=0, no lastK, and ARCHIVE q=0 or PRUNED omitted.
			cp, ferr := DecodeImageCheckpointV1(envelope.Progress.Payload)
			logicalMDBXAssert(t, ferr == nil, "decode committed checkpoint: %v", ferr)
			logicalMDBXAssert(t, cp.EntryCount == 0 && cp.LogicalBytes == 0 && cp.LastKey == nil, "checkpoint N=S=0 no lastK: %+v", cp)
			if profile == mdbx.StorageProfileArchiveV1 {
				logicalMDBXAssert(t, cp.ArchiveBodyCount != nil && *cp.ArchiveBodyCount == 0, "archive q=0: %+v", cp.ArchiveBodyCount)
			} else {
				logicalMDBXAssert(t, cp.ArchiveBodyCount == nil, "pruned omits q: %+v", cp.ArchiveBodyCount)
			}
			foreign, _ := imageEntryNewStore(t)
			logicalMDBXAssert(t, errors.Is(out.Session.MatchesLineage(foreign, cp), errImageSessionInvalid), "foreign store token refused: %v", out.Session.MatchesLineage(foreign, cp))
		})
	}
}

func isZeroBytes(b []byte) bool {
	return bytes.Equal(b, make([]byte, len(b)))
}

// imageEntryDispatchRefusal runs one dispatch-row refusal: seeds the envelope when given, enters
// with the optional outer intent and declaration, and pins the shared refusal observables.
func imageEntryDispatchRefusal(t *testing.T, label string, seed bool, envelope mdbx.TreeAuthorityV1, intent *ImageSourceIntentV1, declared bool, want string) {
	t.Helper()
	store, owner := imageEntryNewStore(t)
	var before mdbx.TreeAuthorityV1
	if seed {
		imageEntrySeedAuthority(t, store, owner, envelope)
		var present bool
		before, present = imageEntryReadEnvelope(t, store)
		logicalMDBXAssert(t, present, "%s preimage seeded", label)
	}
	view := &imageEntryTestView{current: true}
	cfg := &ImageEntryConfigV1{MaxAuthorityBytes: mdbx.MaxMetadataBytes}
	if intent != nil {
		cfg = imageEntryCfg(*intent)
	}
	cfg.HasOuterOwner = declared
	out := imageEntryRun(t, context.Background(), store, owner, view, cfg)
	imageEntryAssertRefusalOld(t, out, want, view, 0, 0, store, before, seed, label)
}

// TestImageEntryD1Refusals covers the first-install recovery_artifact column with zero
// ProtectV1 (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryD1Refusals(t *testing.T) {
	base := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	foreignDB := base
	foreignDB.DatabaseID = testHashByte(0x99)
	badBase := base
	badBase.Base.Height = base.Base.Height + 1
	version2 := base
	version2.Version = 2
	replacement := testValidImageSourceIntent(mdbx.StorageProfileArchiveV1, true, ImageReplacementEconomyV1)
	for _, c := range []struct {
		name     string
		intent   *ImageSourceIntentV1
		declared bool
	}{
		{"absent-intent", nil, false},
		{"base-height-unequal", &badBase, false},
		{"version-2", &version2, false},
		{"foreign-database-id", &foreignDB, false},
		{"undeclared-replacement", &replacement, false},
		{"declared-nonreplacement", &base, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			imageEntryDispatchRefusal(t, c.name, false, mdbx.TreeAuthorityV1{}, c.intent, c.declared, replayEntryRecovery)
		})
	}
}

// TestImageEntryLowTipHeightRefusesRecoveryArtifact refuses H = 15119 with recovery_artifact
// before the guard and the write (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryLowTipHeightRefusesRecoveryArtifact(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	view := &imageEntryTestView{current: true}
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	intent.Target.TipHeight = ImageMinBaseTipHeightV1 - 1
	out := imageEntryRun(t, context.Background(), store, owner, view, imageEntryCfg(intent))
	imageEntryAssertRefusalOld(t, out, replayEntryRecovery, view, 0, 0, store, mdbx.TreeAuthorityV1{}, false, "low tip")
}

// TestImageEntryHighTipHeightRefusesRecoveryArtifact refuses a tip height above the IMAGE base
// domain with recovery_artifact before the guard (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryHighTipHeightRefusesRecoveryArtifact(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	view := &imageEntryTestView{current: true}
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	intent.Target.TipHeight = math.MaxUint32 + 1
	out := imageEntryRun(t, context.Background(), store, owner, view, imageEntryCfg(intent))
	imageEntryAssertRefusalOld(t, out, replayEntryRecovery, view, 0, 0, store, mdbx.TreeAuthorityV1{}, false, "high tip")
}

// TestImageEntryTipHeightBaseBoundaryAccepts accepts a first install at the first height of the
// IMAGE base domain (H = 15120) (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryTipHeightBaseBoundaryAccepts(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	view := &imageEntryTestView{current: true}
	out := imageEntryRun(t, context.Background(), store, owner, view, imageEntryCfg(imageEntryBaseDomainIntent()))
	logicalMDBXAssert(t, out.CanonicalTruth == "NEW" && out.Err == nil, "base-domain boundary commits: %+v", out)
	logicalMDBXAssert(t, out.Session != nil && out.Session.IsValid(), "base-domain boundary mints a live session")
	logicalMDBXAssert(t, view.protects == 1 && view.releases == 1, "boundary guard acquired and released once: %d/%d", view.protects, view.releases)
	envelope, present := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, present && envelope.Authority.Replay != nil && envelope.Authority.Replay.Target.TipHeight == ImageMinBaseTipHeightV1, "boundary target carried: %+v", envelope)
}

// TestImageEntryReplacementFirstInstallRecordsModeWithoutCarrier commits a qualified
// replacement first install and its restart (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryReplacementFirstInstallRecordsModeWithoutCarrier(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	intent := testValidImageSourceIntent(mdbx.StorageProfileArchiveV1, true, ImageReplacementEconomyV1)
	cfg := imageEntryCfg(intent)
	cfg.HasOuterOwner = true
	out := imageEntryRun(t, context.Background(), store, owner, &imageEntryTestView{current: true}, cfg)
	logicalMDBXAssert(t, out.CanonicalTruth == "NEW", "replacement first install: %+v", out)
	logicalMDBXAssert(t, out.Session != nil && out.Session.IsValid(), "replacement first install mints a live session")
	envelope, present := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, present, "replacement envelope persisted")
	imageEntryAssertSessionLineage(t, out.Session, store, envelope)
	logicalMDBXAssert(t, envelope.SourceIntent == nil, "replacement first install records mode without an in-store carrier")
	cp, err := DecodeImageCheckpointV1(envelope.Progress.Payload)
	logicalMDBXAssert(t, err == nil && cp.OriginalSourceIntent.Replacement && cp.OriginalSourceIntent.ReplacementMode == ImageReplacementEconomyV1, "replacement mode recorded in checkpoint: %v %+v", err, cp.OriginalSourceIntent)

	envBefore, _ := imageEntryReadEnvelope(t, store)
	second := imageEntryRun(t, context.Background(), store, owner, &imageEntryTestView{current: true}, cfg)
	logicalMDBXAssert(t, second.CanonicalTruth == "OLD" && second.Session == nil, "replacement restart resumes: %+v", second)
	logicalMDBXAssert(t, second.Result == "" && second.Err == nil, "replacement restart class: %q %v", second.Result, second.Err)
	envAfter, _ := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, reflect.DeepEqual(envBefore, envAfter), "replacement restart wrote nothing")
}

// ---- REPLAY/IMAGE/PARTIAL restart ----

// imageEntryReplayEnvelope builds a REPLAY/IMAGE/PARTIAL envelope around one checkpoint payload
// and carrier.
func imageEntryReplayEnvelope(profile mdbx.StorageProfileV1, target mdbx.RecoveryTargetV1, progress mdbx.TreeProgressV1, carrier *mdbx.TreeSourceIntentV1) mdbx.TreeAuthorityV1 {
	return mdbx.TreeAuthorityV1{
		Authority: mdbx.StorageAuthorityV1{
			Version: 1, ActiveProfile: profile, ActiveGenerationID: 1, NextGenerationID: 5,
			Phase: mdbx.StoragePhaseReplayV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1,
			Replay: &mdbx.ReplayV1{TargetProfile: profile, TargetGenerationID: 3, Target: target},
		},
		LagGenerationID: 2, TargetLagGenerationID: 4, SourceKind: mdbx.TreeSourceImageV1,
		Progress: progress, SourceIntent: carrier,
	}
}

// TestImageEntryRestartReusesIDsAndWritesNothing pins the restart observable
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryRestartReusesIDsAndWritesNothing(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	first := imageEntryRun(t, context.Background(), store, owner, &imageEntryTestView{current: true}, imageEntryCfg(intent))
	logicalMDBXAssert(t, first.CanonicalTruth == "NEW", "first install: %+v", first)
	envBefore, present := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, present, "envelope present before restart")

	view := &imageEntryTestView{current: true}
	second := imageEntryRun(t, context.Background(), store, owner, view, imageEntryCfg(intent))
	logicalMDBXAssert(t, second.CanonicalTruth == "OLD", "restart over matching IMAGE PARTIAL resumes: %+v", second)
	logicalMDBXAssert(t, second.Result == "" && second.Err == nil, "restart resumes without a latched class: %q %v", second.Result, second.Err)
	logicalMDBXAssert(t, second.Session == nil, "restart mints no session: %+v", second)
	logicalMDBXAssert(t, view.protects == 0 && view.releases == 0 && view.versionReads == 0, "restart resumes before the guard and reads no header-view method: %d/%d/%d", view.protects, view.releases, view.versionReads)

	envAfter, present := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, present && reflect.DeepEqual(envBefore, envAfter), "restart performed zero writes")
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open after restart resume")
}

// TestImageEntryD2Refusals covers the restart refusal columns with zero ProtectV1
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryD2Refusals(t *testing.T) {
	const archive = mdbx.StorageProfileArchiveV1
	plain := imageEntryIntent(archive)
	carrier := logicalMDBXMust(plain.Encode())
	replacement := testValidImageSourceIntent(archive, true, ImageReplacementEconomyV1)

	laterTip := plain
	laterTip.Target.TipHeight = 20880
	laterTip.Base = ImageBaseV1{Height: 5760, BlockHash: plain.Context.GenesisHash, UTXORoot: canonicalUTXORoot(nil)}
	differentTip := plain
	differentTip.Target.TipHash = testHashByte(0x9a)
	lowTip := plain
	lowTip.Target.TipHeight = ImageMinBaseTipHeightV1 - 1
	conflicting := plain
	conflicting.Context.LawPinDigest = testHashByte(0x45)
	foreignCarrier := plain
	foreignCarrier.DatabaseID = testHashByte(0x99)

	corruptCP := imageEntryReplayEnvelope(archive, plain.Target, mdbx.TreeProgressV1{Kind: mdbx.TreeProgressPartialV1, Payload: []byte("corrupt-checkpoint-payload")}, nil)
	roleQ := uint64(0)
	roleMismatchCP := testValidCheckpoint(plain, mdbx.TreeProgressPartialV1, false, &roleQ)
	roleMismatchCP.Destination.TargetLagID = 5
	roleMismatchPayload := logicalMDBXMust(roleMismatchCP.Encode())
	roleMismatch := imageEntryReplayEnvelope(archive, plain.Target, mdbx.TreeProgressV1{Kind: mdbx.TreeProgressPartialV1, Payload: roleMismatchPayload}, &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: carrier})
	prunedComplete := imageEntryIntent(mdbx.StorageProfilePrunedV1)
	completeCP := testValidCheckpoint(prunedComplete, mdbx.TreeProgressCompleteV1, true, nil)
	completePayload := logicalMDBXMust(completeCP.Encode())
	prunedCarrier := logicalMDBXMust(prunedComplete.Encode())
	complete := imageEntryReplayEnvelope(mdbx.StorageProfilePrunedV1, prunedComplete.Target, mdbx.TreeProgressV1{Kind: mdbx.TreeProgressCompleteV1, Payload: completePayload}, &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: prunedCarrier})

	for _, c := range []struct {
		name     string
		envelope mdbx.TreeAuthorityV1
		intent   *ImageSourceIntentV1
		declared bool
		want     string
	}{
		{"corrupt-checkpoint", corruptCP, &plain, false, selectedSideIntegrity},
		{"corrupt-checkpoint-wrong-declaration", corruptCP, &plain, true, selectedSideIntegrity},
		{"foreign-persisted-database-id", imageEntryRestartEnvelope(t, foreignCarrier, &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: logicalMDBXMust(foreignCarrier.Encode())}), &foreignCarrier, false, selectedSideIntegrity},
		{"carrier-conflict-absent-intent", imageEntryRestartEnvelope(t, plain, &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: logicalMDBXMust(conflicting.Encode())}), nil, false, selectedSideIntegrity},
		{"role-mismatch", roleMismatch, &plain, false, selectedSideIntegrity},
		{"later-tip-first-install-checkpoint", imageEntryRestartEnvelope(t, laterTip, &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: logicalMDBXMust(laterTip.Encode())}), &plain, false, replayEntryRecovery},
		{"declared-nonreplacement-checkpoint", imageEntryRestartEnvelope(t, plain, &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: carrier}), &plain, true, replayEntryRecovery},
		{"declared-nonreplacement-unequal-intent", imageEntryRestartEnvelope(t, plain, &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: carrier}), &conflicting, true, replayEntryRecovery},
		{"replacement-checkpoint-declaration-false", imageEntryRestartEnvelope(t, replacement, nil), &replacement, false, replayEntryRecovery},
		{"replacement-checkpoint-unequal-intent-undeclared", imageEntryRestartEnvelope(t, replacement, nil), &differentTip, false, replayEntryRecovery},
		{"replacement-checkpoint-unequal-intent", imageEntryRestartEnvelope(t, replacement, nil), &differentTip, true, selectedSideIntegrity},
		{"replacement-checkpoint-h15119-intent", imageEntryRestartEnvelope(t, replacement, nil), &lowTip, true, selectedSideIntegrity},
		{"restart-h15119-intent", imageEntryRestartEnvelope(t, plain, &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: carrier}), &lowTip, false, replayEntryRecovery},
		{"complete-progress", complete, &prunedComplete, false, replayEntryRecovery},
	} {
		t.Run(c.name, func(t *testing.T) {
			imageEntryDispatchRefusal(t, c.name, true, c.envelope, c.intent, c.declared, c.want)
		})
	}
}

// TestImageEntryRestartOnRetryProducedStore pins the restart on a retry-produced Store
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryRestartOnRetryProducedStore(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	imageEntrySeedAuthority(t, store, owner, imageEntryRetryEnvelope(intent, 7))
	retry := imageEntryRun(t, context.Background(), store, owner, &imageEntryTestView{current: true}, imageEntryCfg(intent))
	logicalMDBXAssert(t, retry.CanonicalTruth == "NEW", "retry with g=7 commits: %+v", retry)
	envelope, _ := imageEntryReadEnvelope(t, store)
	a := envelope.Authority
	logicalMDBXAssert(t, a.ActiveGenerationID == 1 && envelope.LagGenerationID == 2 && a.Replay != nil && a.Replay.TargetGenerationID == 7 && envelope.TargetLagGenerationID == 8, "retry allocated 7/8: %+v", envelope)

	envBefore, _ := imageEntryReadEnvelope(t, store)
	view := &imageEntryTestView{current: true}
	restart := imageEntryRun(t, context.Background(), store, owner, view, imageEntryCfg(intent))
	logicalMDBXAssert(t, restart.CanonicalTruth == "OLD" && restart.Result == "" && restart.Err == nil, "restart over the retry-produced Store resumes: %+v", restart)
	logicalMDBXAssert(t, restart.Session == nil, "restart mints no session")
	logicalMDBXAssert(t, view.protects == 0 && view.releases == 0, "restart acquires no guard: %d/%d", view.protects, view.releases)
	envAfter, _ := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, reflect.DeepEqual(envBefore, envAfter), "restart wrote nothing")
}

// ---- NONE/RECOVERY_REQUIRED retry ----

// TestImageEntryPostDrainRetryAllocations commits post-drain retries that keep the persisted
// active IDs and allocate the exact next two target IDs, advancing NextGenerationID by two
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryPostDrainRetryAllocations(t *testing.T) {
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	carrier := logicalMDBXMust(intent.Encode())
	for _, c := range []struct {
		name                string
		active, lag         uint64
		seed                uint64
		targetCur, targetLg uint64
	}{
		{"persisted-3", 1, 2, 3, 3, 4},
		{"persisted-5", 1, 2, 5, 5, 6},
		{"active-7-8", 7, 8, 9, 9, 10},
	} {
		t.Run(c.name, func(t *testing.T) {
			store, owner := imageEntryNewStore(t)
			pending := intent.Profile
			imageEntrySeedAuthority(t, store, owner, mdbx.TreeAuthorityV1{
				Authority: mdbx.StorageAuthorityV1{
					Version: 1, ActiveProfile: intent.Profile, PendingTargetProfile: &pending,
					ActiveGenerationID: c.active, NextGenerationID: c.seed,
					Phase: mdbx.StoragePhaseNoneV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1,
				},
				LagGenerationID: c.lag,
				SourceIntent:    &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: carrier},
			})
			out := imageEntryRun(t, context.Background(), store, owner, &imageEntryTestView{current: true}, imageEntryCfg(intent))
			logicalMDBXAssert(t, out.CanonicalTruth == "NEW" && out.Err == nil, "retry commits: %+v", out)
			logicalMDBXAssert(t, out.Session != nil && out.Session.IsValid(), "retry mints a live session: %+v", out)
			envelope, _ := imageEntryReadEnvelope(t, store)
			a := envelope.Authority
			logicalMDBXAssert(t, a.ActiveGenerationID == c.active && envelope.LagGenerationID == c.lag, "retry keeps active IDs %d/%d: %+v", c.active, c.lag, envelope)
			logicalMDBXAssert(t, a.Replay != nil && a.Replay.TargetGenerationID == c.targetCur && envelope.TargetLagGenerationID == c.targetLg && a.NextGenerationID == c.seed+2, "retry allocates the persisted next pair: %+v", envelope)
			logicalMDBXAssert(t, envelope.SourceIntent != nil, "retry preserves the retained carrier")
			cp, derr := DecodeImageCheckpointV1(envelope.Progress.Payload)
			logicalMDBXAssert(t, derr == nil, "decode committed checkpoint: %v", derr)
			logicalMDBXAssert(t, cp.Destination.ActiveCurrentID == c.active && cp.Destination.ActiveLagID == c.lag && cp.Destination.TargetCurrentID == c.targetCur && cp.Destination.TargetLagID == c.targetLg, "checkpoint destination matches the tree: %+v", cp.Destination)
			imageEntryAssertSessionLineage(t, out.Session, store, envelope)
			for _, gen := range []uint64{c.targetCur, c.targetLg} {
				value, present := imageEntryMetaRow(t, store, 0x10, gen)
				logicalMDBXAssert(t, present && isZeroBytes(value), "retry writes the target zero counter pair gen %d: %x", gen, value)
			}
		})
	}
}

// TestImageEntryD3Refusals covers the retry refusal columns with zero ProtectV1
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryD3Refusals(t *testing.T) {
	const archive = mdbx.StorageProfileArchiveV1
	plain := imageEntryIntent(archive)
	pending := archive
	undecodable := mdbx.TreeAuthorityV1{
		Authority:       mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: archive, PendingTargetProfile: &pending, ActiveGenerationID: 1, NextGenerationID: 3, Phase: mdbx.StoragePhaseNoneV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1},
		LagGenerationID: 2,
		SourceIntent:    &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: []byte("not-a-canonical-intent")},
	}
	replacementCarrier := testValidImageSourceIntent(archive, true, ImageReplacementEconomyV1)
	profileMismatch := imageEntryRetryEnvelope(plain, 3)
	pruned := mdbx.StorageProfilePrunedV1
	profileMismatch.Authority.PendingTargetProfile = &pruned
	foreignDB := plain
	foreignDB.DatabaseID = testHashByte(0x99)
	lowTip := plain
	lowTip.Target.TipHeight = ImageMinBaseTipHeightV1 - 1
	conflicting := plain
	conflicting.Context.LawPinDigest = testHashByte(0x45)

	for _, c := range []struct {
		name     string
		envelope mdbx.TreeAuthorityV1
		intent   *ImageSourceIntentV1
		declared bool
		want     string
	}{
		{"undecodable-carrier", undecodable, &plain, false, selectedSideIntegrity},
		{"replacement-carrier", imageEntryRetryEnvelope(replacementCarrier, 3), &replacementCarrier, true, selectedSideIntegrity},
		{"profile-mismatch", profileMismatch, &plain, false, selectedSideIntegrity},
		{"foreign-carrier-database-id", imageEntryRetryEnvelope(foreignDB, 3), &foreignDB, false, selectedSideIntegrity},
		{"declaration-true", imageEntryRetryEnvelope(plain, 3), &replacementCarrier, true, replayEntryRecovery},
		{"unequal-intent", imageEntryRetryEnvelope(plain, 3), &conflicting, false, replayEntryRecovery},
		{"unequal-h15119-intent", imageEntryRetryEnvelope(plain, 3), &lowTip, false, replayEntryRecovery},
	} {
		t.Run(c.name, func(t *testing.T) {
			imageEntryDispatchRefusal(t, c.name, true, c.envelope, c.intent, c.declared, c.want)
		})
	}
}

// TestImageEntryRetryConflictPrecedesGuardOrder pins the retry refusal order
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryRetryConflictPrecedesGuardOrder(t *testing.T) {
	const archive = mdbx.StorageProfileArchiveV1
	plain := imageEntryIntent(archive)
	conflicting := plain
	conflicting.Context.LawPinDigest = testHashByte(0x45)

	t.Run("stale-guard", func(t *testing.T) {
		store, owner := imageEntryNewStore(t)
		imageEntrySeedAuthority(t, store, owner, imageEntryRetryEnvelope(plain, 3))
		before, _ := imageEntryReadEnvelope(t, store)
		view := &imageEntryTestView{current: false}
		out := imageEntryRun(t, context.Background(), store, owner, view, imageEntryCfg(conflicting))
		imageEntryAssertRefusalOld(t, out, replayEntryRecovery, view, 0, 0, store, before, true, "conflicting carrier on stale guard")
	})
	t.Run("cancel-after-guard", func(t *testing.T) {
		store, owner := imageEntryNewStore(t)
		imageEntrySeedAuthority(t, store, owner, imageEntryRetryEnvelope(plain, 3))
		before, _ := imageEntryReadEnvelope(t, store)
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		view := &imageEntryTestView{current: true, version: 7, cancelOnProtect: cancel}
		out := imageEntryRun(t, ctx, store, owner, view, imageEntryCfg(conflicting))
		imageEntryAssertRefusalOld(t, out, replayEntryRecovery, nil, 0, 0, store, before, true, "conflicting carrier with cancel after guard")
		logicalMDBXAssert(t, out.Result != imageEntryCancelled, "conflicting carrier is not the cancellation class: %q", out.Result)
		logicalMDBXAssert(t, view.protects == 0, "conflicting carrier refuses before the guard acquisition: %d", view.protects)
	})
}

// ---- PRUNE_GC holding a carrier ----

// TestImageEntryD4Refusals covers the PRUNE_GC carrier columns with zero ProtectV1
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryD4Refusals(t *testing.T) {
	const archive = mdbx.StorageProfileArchiveV1
	plain := imageEntryIntent(archive)
	pending := archive
	prune := func(carrier *mdbx.TreeSourceIntentV1) mdbx.TreeAuthorityV1 {
		return mdbx.TreeAuthorityV1{
			Authority: mdbx.StorageAuthorityV1{
				Version: 1, ActiveProfile: archive, PendingTargetProfile: &pending, ActiveGenerationID: 1, NextGenerationID: 5,
				Phase: mdbx.StoragePhasePruneGCV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1,
				Cleanup: &mdbx.CleanupV1{Spans: []mdbx.CleanupSpanV1{{Kind: mdbx.CleanupSpanGenerationV1, GenerationID: 4}}},
			},
			LagGenerationID: 2,
			SourceIntent:    carrier,
		}
	}
	carrier := logicalMDBXMust(plain.Encode())
	imageCarrier := &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: carrier}
	replacementCarrier := testValidImageSourceIntent(archive, true, ImageReplacementEconomyV1)
	replacementBytes := logicalMDBXMust(replacementCarrier.Encode())
	foreignDB := plain
	foreignDB.DatabaseID = testHashByte(0x99)
	foreignBytes := logicalMDBXMust(foreignDB.Encode())
	lowTip := plain
	lowTip.Target.TipHeight = ImageMinBaseTipHeightV1 - 1
	prunedPending := mdbx.StorageProfilePrunedV1
	pruneMismatch := prune(imageCarrier)
	pruneMismatch.Authority.PendingTargetProfile = &prunedPending

	for _, c := range []struct {
		name     string
		envelope mdbx.TreeAuthorityV1
		intent   *ImageSourceIntentV1
		declared bool
		want     string
	}{
		{"undecodable-carrier", prune(&mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: []byte("corrupt")}), &plain, false, selectedSideIntegrity},
		{"replacement-carrier", prune(&mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: replacementBytes}), &replacementCarrier, true, selectedSideIntegrity},
		{"profile-mismatch", pruneMismatch, &plain, false, selectedSideIntegrity},
		{"foreign-carrier-database-id", prune(&mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: foreignBytes}), &foreignDB, false, selectedSideIntegrity},
		{"absent-intent", prune(imageCarrier), nil, false, replayEntryRecovery},
		{"equal-intent", prune(imageCarrier), &plain, false, replayEntryRecovery},
		{"unequal-h15119-intent", prune(imageCarrier), &lowTip, false, replayEntryRecovery},
		{"equal-intent-declared", prune(imageCarrier), &plain, true, replayEntryRecovery},
	} {
		t.Run(c.name, func(t *testing.T) {
			imageEntryDispatchRefusal(t, c.name, true, c.envelope, c.intent, c.declared, c.want)
		})
	}
}

// ---- the remaining phases ----

// TestImageEntryD5Refusals covers the default dispatch row with zero ProtectV1
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryD5Refusals(t *testing.T) {
	const archive = mdbx.StorageProfileArchiveV1
	plain := imageEntryIntent(archive)
	pending := archive
	replacement := testValidImageSourceIntent(archive, true, ImageReplacementEconomyV1)
	invalid := plain
	invalid.Version = 0
	noneEnv := func(phase mdbx.StoragePhaseV1, lifecycle mdbx.StorageLifecycleV1) mdbx.TreeAuthorityV1 {
		return mdbx.TreeAuthorityV1{Authority: mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: archive, ActiveGenerationID: 1, NextGenerationID: 5, Phase: phase, Lifecycle: lifecycle}, LagGenerationID: 2}
	}
	noCarrier := noneEnv(mdbx.StoragePhaseNoneV1, mdbx.StorageLifecycleRecoveryRequiredV1)
	noCarrier.Authority.PendingTargetProfile = &pending
	noneStable := noneEnv(mdbx.StoragePhaseNoneV1, mdbx.StorageLifecycleStableV1)
	pruneGC := noneEnv(mdbx.StoragePhasePruneGCV1, mdbx.StorageLifecycleRecoveryRequiredV1)
	pruneGC.Authority.PendingTargetProfile = &pending
	pruneGC.Authority.Cleanup = &mdbx.CleanupV1{Spans: []mdbx.CleanupSpanV1{{Kind: mdbx.CleanupSpanGenerationV1, GenerationID: 4}}}
	p1 := mdbx.AuthorityPointV1{Height: 1, BlockHash: testHashByte(0xd1)}
	p2 := mdbx.AuthorityPointV1{Height: 2, BlockHash: testHashByte(0xd2)}
	ordinary := noneEnv(mdbx.StoragePhaseOrdinaryApplyV1, mdbx.StorageLifecycleRecoveryRequiredV1)
	ordinary.Authority.NextGenerationID = 4
	ordinary.Authority.Ordinary = &mdbx.OrdinaryApplyV1{Stage: mdbx.OrdinaryStageConnectV1, Target: p2, NewSuffix: []mdbx.AuthorityPointV1{p1, p2}, CapturedSelectedSide: &mdbx.SelectedSideV1{GenerationID: 3, TipHeight: 2, TipHash: p2.BlockHash, CumulativeChainwork: testWork40(1), RowCount: 2, LogicalBytes: 2}}
	genesisReplay := mdbx.TreeAuthorityV1{Authority: mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: archive, ActiveGenerationID: 1, NextGenerationID: 5, Phase: mdbx.StoragePhaseReplayV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1, Replay: &mdbx.ReplayV1{TargetProfile: archive, TargetGenerationID: 3, Target: plain.Target, Cursor: mdbx.ReplayCursorV1{Kind: mdbx.ReplayCursorPreGenesisV1}}}, LagGenerationID: 2, TargetLagGenerationID: 4, SourceKind: mdbx.TreeSourceGenesisReplayV1}

	for _, env := range []struct {
		name     string
		envelope mdbx.TreeAuthorityV1
	}{
		{"none-stable", noneStable},
		{"recovery-required-no-carrier", noCarrier},
		{"prune-gc-no-carrier", pruneGC},
		{"ordinary-apply", ordinary},
		{"genesis-replay", genesisReplay},
	} {
		for _, intent := range []struct {
			name     string
			intent   *ImageSourceIntentV1
			declared bool
		}{
			{"absent", nil, false},
			{"valid", &plain, false},
			{"invalid", &invalid, false},
			{"replacement", &replacement, true},
		} {
			t.Run(env.name+"/"+intent.name, func(t *testing.T) {
				imageEntryDispatchRefusal(t, env.name+"/"+intent.name, true, env.envelope, intent.intent, intent.declared, replayEntryRecovery)
			})
		}
	}
}

// ---- Guard acquisition, cancellation polls and sequence exhaustion ordering ----

// TestImageEntryStaleHeaderViewGuardRefusesBeforeWrite refuses a stale header-view guard with
// STALE_LOCAL_PLAN before the write, releasing the guard once.
func TestImageEntryStaleHeaderViewGuardRefusesBeforeWrite(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	view := &imageEntryTestView{current: false}
	out := imageEntryRun(t, context.Background(), store, owner, view, imageEntryCfg(imageEntryIntent(mdbx.StorageProfileArchiveV1)))
	imageEntryAssertRefusalOld(t, out, replayEntryStale, view, 1, 1, store, mdbx.TreeAuthorityV1{}, false, "stale guard")
	var failure *selectedSideFailure
	logicalMDBXAssert(t, errors.As(out.Err, &failure) && failure != nil && failure.result == replayEntryStale, "stale guard class: %T %v", out.Err, out.Err)
}

// TestImageEntryRetryStaleGuardRefusesWithClass refuses a post-drain retry through a stale
// header view with the exact STALE_LOCAL_PLAN class, zero writes and no session.
func TestImageEntryRetryStaleGuardRefusesWithClass(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	imageEntrySeedAuthority(t, store, owner, imageEntryRetryEnvelope(intent, 3))
	before, _ := imageEntryReadEnvelope(t, store)
	view := &imageEntryTestView{current: false}
	out := imageEntryRun(t, context.Background(), store, owner, view, imageEntryCfg(intent))
	imageEntryAssertRefusalOld(t, out, replayEntryStale, view, 1, 1, store, before, true, "stale retry guard")
}

// TestImageEntryGuardHeldUntilCommitReturns confirms the ProtectV1 release runs only after
// Store.UpdateImageV1 returned and the commit is already durable.
func TestImageEntryGuardHeldUntilCommitReturns(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	view := &imageEntryDurableReleaseView{store: store}
	out := imageEntryRun(t, context.Background(), store, owner, view, imageEntryCfg(imageEntryIntent(mdbx.StorageProfileArchiveV1)))
	logicalMDBXAssert(t, out.CanonicalTruth == "NEW", "clean commit: %+v", out)
	logicalMDBXAssert(t, view.protects == 1 && view.releases == 1, "guard acquired and released once: %d/%d", view.protects, view.releases)
	logicalMDBXAssert(t, view.releaseDurable, "the release observed the committed envelope: durable=%t", view.releaseDurable)
}

// TestImageEntryProtectNilReleaseRefusesInvariant refuses when ProtectV1 returns a nil release.
func TestImageEntryProtectNilReleaseRefusesInvariant(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	view := &imageEntryTestView{nilRelease: true}
	out := imageEntryRun(t, context.Background(), store, owner, view, imageEntryCfg(imageEntryIntent(mdbx.StorageProfileArchiveV1)))
	imageEntryAssertRefusalOld(t, out, selectedSideInvariant, nil, 0, 0, store, mdbx.TreeAuthorityV1{}, false, "nil release")
}

// TestImageEntryNilReleasePrecedesCancellationPoll pins the guard-acquisition refusal order: a
// nil ProtectV1 release refuses ahead of the post-guard cancellation poll.
func TestImageEntryNilReleasePrecedesCancellationPoll(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	view := &imageEntryTestView{current: true, nilRelease: true, cancelOnProtect: cancel}
	out := imageEntryRun(t, ctx, store, owner, view, imageEntryCfg(imageEntryIntent(mdbx.StorageProfileArchiveV1)))
	imageEntryAssertRefusalOld(t, out, selectedSideInvariant, nil, 0, 0, store, mdbx.TreeAuthorityV1{}, false, "nil release before poll")
	logicalMDBXAssert(t, out.Result != imageEntryCancelled, "nil release outranks the cancellation class: %q", out.Result)
	logicalMDBXAssert(t, view.protects == 1, "nil release refuses inside the guard acquisition: %d", view.protects)
}

// TestImageEntryStaleGuardPrecedesCancellation pins the guard-acquisition refusal order: a stale
// header-view guard refuses ahead of the post-guard cancellation poll, with the guard released once.
func TestImageEntryStaleGuardPrecedesCancellation(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	view := &imageEntryTestView{cancelOnProtect: cancel}
	out := imageEntryRun(t, ctx, store, owner, view, imageEntryCfg(imageEntryIntent(mdbx.StorageProfileArchiveV1)))
	imageEntryAssertRefusalOld(t, out, replayEntryStale, view, 1, 1, store, mdbx.TreeAuthorityV1{}, false, "stale guard before cancellation")
	logicalMDBXAssert(t, out.Result != imageEntryCancelled, "stale guard outranks the cancellation class: %q", out.Result)
}

// TestImageEntryGenerationSequenceExhaustionRefuses refuses a retry whose persisted
// NextGenerationID is MaxUint64 with TERMINAL_LOCAL_INVARIANT(evidence) after the guard.
func TestImageEntryGenerationSequenceExhaustionRefuses(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	imageEntrySeedAuthority(t, store, owner, imageEntryRetryEnvelope(intent, math.MaxUint64))
	before, _ := imageEntryReadEnvelope(t, store)
	view := &imageEntryTestView{current: true}
	out := imageEntryRun(t, context.Background(), store, owner, view, imageEntryCfg(intent))
	imageEntryAssertRefusalOld(t, out, selectedSideInvariant, view, 1, 1, store, before, true, "exhausted sequence")
}

// TestImageEntryRetryEnvelopeStates exercises two lawful retry envelope states the shared fixture never carries.
func TestImageEntryRetryEnvelopeStates(t *testing.T) {
	const archive = mdbx.StorageProfileArchiveV1
	t.Run("pending-profile-drives-the-replay-target", func(t *testing.T) {
		env := imageEntryRetryEnvelope(imageEntryIntent(archive), 3)
		env.Authority.ActiveProfile = mdbx.StorageProfilePrunedV1
		store, owner := imageEntryNewStore(t)
		imageEntrySeedAuthority(t, store, owner, env)
		out := imageEntryRun(t, context.Background(), store, owner, &imageEntryTestView{current: true}, imageEntryCfg(imageEntryIntent(archive)))
		logicalMDBXAssert(t, out.CanonicalTruth == "NEW" && out.Err == nil, "pending-profile retry commits: %+v", out)
		envelope, _ := imageEntryReadEnvelope(t, store)
		logicalMDBXAssert(t, envelope.Authority.ActiveProfile == mdbx.StorageProfilePrunedV1 && envelope.Authority.Replay != nil && envelope.Authority.Replay.TargetProfile == archive, "the replay target follows the pending profile: %+v", envelope)
	})
	t.Run("retained-exclusion-and-base-promise", func(t *testing.T) {
		pruned := imageEntryIntent(mdbx.StorageProfilePrunedV1)
		hash := testHashByte(0x37)
		env := imageEntryRetryEnvelope(pruned, 3)
		env.Authority.B, env.Authority.U = 10, 13690
		env.Authority.ExcludedInvalidBranch = &mdbx.InvalidBranchV1{FirstInvalidHeight: 37, FirstInvalidBlockHash: hash, ExactConsensusError: []byte("TX_ERR_PARSE")}
		store, owner := imageEntryNewStore(t)
		imageEntrySeedAuthority(t, store, owner, env)
		out := imageEntryRun(t, context.Background(), store, owner, &imageEntryTestView{current: true}, imageEntryCfg(pruned))
		logicalMDBXAssert(t, out.CanonicalTruth == "NEW" && out.Err == nil, "exclusion retry commits: %+v", out)
		envelope, _ := imageEntryReadEnvelope(t, store)
		branch := envelope.Authority.ExcludedInvalidBranch
		logicalMDBXAssert(t, envelope.Authority.B == 10 && envelope.Authority.U == 13690, "the base promise pair survives: %+v", envelope.Authority)
		logicalMDBXAssert(t, branch != nil && branch.FirstInvalidHeight == 37 && branch.FirstInvalidBlockHash == hash && string(branch.ExactConsensusError) == "TX_ERR_PARSE", "the exclusion survives: %+v", branch)
	})
}

// TestImageEntryRetryOrderingPins pins the retry refusal order on one exhausted input
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryRetryOrderingPins(t *testing.T) {
	const archive = mdbx.StorageProfileArchiveV1
	intent := imageEntryIntent(archive)
	exhausted := imageEntryRetryEnvelope(intent, math.MaxUint64-1)
	for _, c := range []struct {
		name  string
		want  string
		cfg   *ImageEntryConfigV1
		view  func(t *testing.T) ReplayHeaderCandidateView148V1
		extra func(t *testing.T, out ImageEntryOutcomeV1, view ReplayHeaderCandidateView148V1)
	}{
		{
			"nil-release", selectedSideInvariant, nil, func(*testing.T) ReplayHeaderCandidateView148V1 { return &imageEntryTestView{nilRelease: true} },
			func(t *testing.T, _ ImageEntryOutcomeV1, view ReplayHeaderCandidateView148V1) {
				testView, ok := view.(*imageEntryTestView)
				if !ok {
					t.Fatal("view is not an imageEntryTestView")
				}
				logicalMDBXAssert(t, testView.protects == 1, "nil release refuses inside the guard acquisition: %d", testView.protects)
			},
		},
		{"stale-guard", replayEntryStale, nil, func(*testing.T) ReplayHeaderCandidateView148V1 { return &imageEntryTestView{current: false} }, nil},
		{"cancel-after-guard", imageEntryCancelled, nil, nil, nil},
		{
			"exhaustion-precedes-ceiling", selectedSideInvariant, imageEntryCfgAt(intent, 100), func(*testing.T) ReplayHeaderCandidateView148V1 { return &imageEntryTestView{current: true} },
			func(t *testing.T, out ImageEntryOutcomeV1, _ ReplayHeaderCandidateView148V1) {
				logicalMDBXAssert(t, out.Result != selectedSideCapacity, "exhaustion is not storage_capacity: %q", out.Result)
			},
		},
		{
			"exhaustion-precedes-native-capacity", selectedSideInvariant, nil, func(*testing.T) ReplayHeaderCandidateView148V1 { return &imageEntryTestView{current: true} },
			func(t *testing.T, out ImageEntryOutcomeV1, _ ReplayHeaderCandidateView148V1) {
				var engine *mdbx.EngineError
				logicalMDBXAssert(t, !errors.As(out.Err, &engine), "planner refusal carries no native engine error: %v", out.Err)
			},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			store, owner := imageEntryNewStore(t)
			imageEntrySeedAuthority(t, store, owner, exhausted)
			before, _ := imageEntryReadEnvelope(t, store)
			var view ReplayHeaderCandidateView148V1 = &imageEntryTestView{current: true}
			if c.view != nil {
				view = c.view(t)
			}
			cfg := imageEntryCfg(intent)
			if c.cfg != nil {
				cfg = c.cfg
			}
			ctx := context.Background()
			if c.name == "cancel-after-guard" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(context.Background())
				t.Cleanup(cancel)
				view = &imageEntryTestView{current: true, version: 7, cancelOnProtect: cancel}
			}
			out := imageEntryRun(t, ctx, store, owner, view, cfg)
			imageEntryAssertRefusalOld(t, out, c.want, nil, 0, 0, store, before, true, c.name)
			if c.extra != nil {
				c.extra(t, out, view)
			}
		})
	}
	t.Run("last-allocatable-pair-commits", func(t *testing.T) {
		store, owner := imageEntryNewStore(t)
		imageEntrySeedAuthority(t, store, owner, imageEntryRetryEnvelope(intent, math.MaxUint64-2))
		out := imageEntryRun(t, context.Background(), store, owner, &imageEntryTestView{current: true}, imageEntryCfg(intent))
		logicalMDBXAssert(t, out.CanonicalTruth == "NEW" && out.Err == nil, "boundary retry commits: %+v", out)
		envelope, _ := imageEntryReadEnvelope(t, store)
		r := envelope.Authority.Replay
		logicalMDBXAssert(t, r != nil && r.TargetGenerationID == math.MaxUint64-2 && envelope.TargetLagGenerationID == math.MaxUint64-1 && envelope.Authority.NextGenerationID == math.MaxUint64, "boundary retry allocates the last pair: %+v", envelope)
	})
}

// TestImageEntryFirstInstallCancellationDuringProtectPrecedesCeilingRefusal pins the
// first-install cancellation order: a cancellation raised during a current ProtectV1 is seen by
// the post-guard poll ahead of the encoded-authority ceiling refusal.
func TestImageEntryFirstInstallCancellationDuringProtectPrecedesCeilingRefusal(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	view := &imageEntryTestView{current: true, version: 7, cancelOnProtect: cancel}
	out := imageEntryRun(t, ctx, store, owner, view, imageEntryCfgAt(imageEntryIntent(mdbx.StorageProfileArchiveV1), 100))
	imageEntryAssertRefusalOld(t, out, imageEntryCancelled, nil, 0, 0, store, mdbx.TreeAuthorityV1{}, false, "cancel during protect")
	logicalMDBXAssert(t, out.Result != selectedSideCapacity, "cancel during protect is not storage_capacity: %q", out.Result)
	logicalMDBXAssert(t, view.protects == 1 && view.releases == 1, "guard acquired and released once: %d/%d", view.protects, view.releases)
}

// TestImageEntryPlannerBranchCancellationPoll pins the c1-c10 cancellation-poll result cases
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryPlannerBranchCancellationPoll(t *testing.T) {
	const archive = mdbx.StorageProfileArchiveV1
	intent := imageEntryIntent(archive)
	lowTip := intent
	lowTip.Target.TipHeight = ImageMinBaseTipHeightV1 - 1
	pending := archive
	p1 := mdbx.AuthorityPointV1{Height: 1, BlockHash: testHashByte(0xd1)}
	p2 := mdbx.AuthorityPointV1{Height: 2, BlockHash: testHashByte(0xd2)}
	noneStable := mdbx.TreeAuthorityV1{Authority: mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: archive, ActiveGenerationID: 1, NextGenerationID: 5, Phase: mdbx.StoragePhaseNoneV1, Lifecycle: mdbx.StorageLifecycleStableV1}, LagGenerationID: 2}
	pruneGC := mdbx.TreeAuthorityV1{Authority: mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: archive, PendingTargetProfile: &pending, ActiveGenerationID: 1, NextGenerationID: 5, Phase: mdbx.StoragePhasePruneGCV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1, Cleanup: &mdbx.CleanupV1{Spans: []mdbx.CleanupSpanV1{{Kind: mdbx.CleanupSpanGenerationV1, GenerationID: 4}}}}, LagGenerationID: 2}
	genesisCursor := mdbx.ReplayV1{TargetProfile: archive, TargetGenerationID: 3, Target: intent.Target, Cursor: mdbx.ReplayCursorV1{Kind: mdbx.ReplayCursorPreGenesisV1}}
	genesisReplay := mdbx.TreeAuthorityV1{Authority: mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: archive, ActiveGenerationID: 1, NextGenerationID: 5, Phase: mdbx.StoragePhaseReplayV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1, Replay: &genesisCursor}, LagGenerationID: 2, TargetLagGenerationID: 4, SourceKind: mdbx.TreeSourceGenesisReplayV1}
	ordinary := mdbx.TreeAuthorityV1{Authority: mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: archive, ActiveGenerationID: 1, NextGenerationID: 4, Phase: mdbx.StoragePhaseOrdinaryApplyV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1, Ordinary: &mdbx.OrdinaryApplyV1{Stage: mdbx.OrdinaryStageConnectV1, Target: p2, NewSuffix: []mdbx.AuthorityPointV1{p1, p2}, CapturedSelectedSide: &mdbx.SelectedSideV1{GenerationID: 3, TipHeight: 2, TipHash: p2.BlockHash, CumulativeChainwork: testWork40(1), RowCount: 2, LogicalBytes: 2}}}, LagGenerationID: 2}
	corruptCPEnvelope := mdbx.TreeAuthorityV1{
		Authority: mdbx.StorageAuthorityV1{
			Version: 1, ActiveProfile: archive, ActiveGenerationID: 1, NextGenerationID: 5,
			Phase: mdbx.StoragePhaseReplayV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1,
			Replay: &mdbx.ReplayV1{TargetProfile: archive, TargetGenerationID: 3, Target: intent.Target},
		},
		LagGenerationID: 2, TargetLagGenerationID: 4, SourceKind: mdbx.TreeSourceImageV1,
		Progress: mdbx.TreeProgressV1{Kind: mdbx.TreeProgressPartialV1, Payload: []byte("corrupt-checkpoint-payload")},
	}
	undecodableCarrier := mdbx.TreeAuthorityV1{
		Authority:       mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: archive, PendingTargetProfile: &pending, ActiveGenerationID: 1, NextGenerationID: 3, Phase: mdbx.StoragePhaseNoneV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1},
		LagGenerationID: 2,
		SourceIntent:    &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: []byte("not-a-canonical-intent")},
	}
	pruneGCCarrier := func() mdbx.TreeAuthorityV1 {
		carrier := logicalMDBXMust(intent.Encode())
		return mdbx.TreeAuthorityV1{
			Authority:       mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: archive, PendingTargetProfile: &pending, ActiveGenerationID: 1, NextGenerationID: 5, Phase: mdbx.StoragePhasePruneGCV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1, Cleanup: &mdbx.CleanupV1{Spans: []mdbx.CleanupSpanV1{{Kind: mdbx.CleanupSpanGenerationV1, GenerationID: 4}}}},
			LagGenerationID: 2,
			SourceIntent:    &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: carrier},
		}
	}

	for _, c := range []struct {
		name     string
		seeded   bool
		envelope mdbx.TreeAuthorityV1
		noIntent bool
	}{
		{"c1-exact-empty-no-intent", false, mdbx.TreeAuthorityV1{}, true},
		{"c2-none-stable", true, noneStable, false},
		{"c3-prune-gc-no-carrier", true, pruneGC, false},
		{"c4-genesis-replay", true, genesisReplay, false},
		{"c5-ordinary-apply", true, ordinary, false},
		{"c6-exact-empty-valid-intent", false, mdbx.TreeAuthorityV1{}, false},
		{"c7-corrupt-checkpoint", true, corruptCPEnvelope, false},
		{"c8-undecodable-carrier", true, undecodableCarrier, false},
		{"c9-prune-gc-undecodable-carrier", true, pruneGCCarrier(), false},
		{"c10-none-recovery-no-carrier", true, mdbx.TreeAuthorityV1{Authority: mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: archive, PendingTargetProfile: &pending, ActiveGenerationID: 1, NextGenerationID: 5, Phase: mdbx.StoragePhaseNoneV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1}, LagGenerationID: 2}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			store, owner := imageEntryNewStore(t)
			if c.seeded {
				imageEntrySeedAuthority(t, store, owner, c.envelope)
			}
			before, present := imageEntryReadEnvelope(t, store)
			logicalMDBXAssert(t, present == c.seeded, "%s seed state: present=%t", c.name, present)
			view := &imageEntryTestView{current: true}
			cfg := imageEntryCfg(intent)
			if c.noIntent {
				cfg = &ImageEntryConfigV1{MaxAuthorityBytes: mdbx.MaxMetadataBytes}
			}
			out := imageEntryRun(t, imageEntryNewPollCancelledCtx(), store, owner, view, cfg)
			imageEntryAssertRefusalOld(t, out, imageEntryCancelled, view, 0, 0, store, before, c.seeded, c.name)
			logicalMDBXAssert(t, view.protects == 0, "%s prologue poll leaves the guard unacquired: %d", c.name, view.protects)
		})
	}
	// c7 second half: a matching restart input returns the cancellation class, not the restart outcome.
	t.Run("c7-matching-restart", func(t *testing.T) {
		store, owner := imageEntryNewStore(t)
		carrier := logicalMDBXMust(intent.Encode())
		imageEntrySeedAuthority(t, store, owner, imageEntryRestartEnvelope(t, intent, &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: carrier}))
		before, _ := imageEntryReadEnvelope(t, store)
		view := &imageEntryTestView{current: true}
		out := imageEntryRun(t, imageEntryNewPollCancelledCtx(), store, owner, view, imageEntryCfg(intent))
		imageEntryAssertRefusalOld(t, out, imageEntryCancelled, view, 0, 0, store, before, true, "c7-matching-restart")
		logicalMDBXAssert(t, out.Result != "", "c7 restart is not the empty-class restart outcome: %q", out.Result)
	})
}

// TestImageEntryReleaseExactlyOnce confirms one release per ProtectV1 path
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryReleaseExactlyOnce(t *testing.T) {
	const archive = mdbx.StorageProfileArchiveV1
	intent := imageEntryIntent(archive)

	t.Run("clean", func(t *testing.T) {
		store, owner := imageEntryNewStore(t)
		view := &imageEntryTestView{current: true}
		out := imageEntryRun(t, context.Background(), store, owner, view, imageEntryCfg(intent))
		logicalMDBXAssert(t, out.CanonicalTruth == "NEW", "clean commit: %+v", out)
		logicalMDBXAssert(t, view.protects == 1 && view.rawReleases == 1, "clean path releases exactly once: %d/%d", view.protects, view.rawReleases)
	})
	t.Run("stale", func(t *testing.T) {
		store, owner := imageEntryNewStore(t)
		stale := &imageEntryTestView{current: false}
		out := imageEntryRun(t, context.Background(), store, owner, stale, imageEntryCfg(intent))
		logicalMDBXAssert(t, out.CanonicalTruth == "OLD" && out.Result == replayEntryStale, "stale refusal: %+v", out)
		logicalMDBXAssert(t, stale.protects == 1 && stale.rawReleases == 1, "refusal path releases exactly once: %d/%d", stale.protects, stale.rawReleases)
	})
	t.Run("cancel-after-guard", func(t *testing.T) {
		store, owner := imageEntryNewStore(t)
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		view := &imageEntryTestView{current: true, version: 7, cancelOnProtect: cancel}
		out := imageEntryRun(t, ctx, store, owner, view, imageEntryCfg(intent))
		logicalMDBXAssert(t, out.Result == imageEntryCancelled, "cancel refusal: %+v", out)
		logicalMDBXAssert(t, view.protects == 1 && view.releases == 1, "cancel path releases exactly once: %d/%d", view.protects, view.releases)
	})
	t.Run("exhaustion", func(t *testing.T) {
		store, owner := imageEntryNewStore(t)
		imageEntrySeedAuthority(t, store, owner, imageEntryRetryEnvelope(intent, math.MaxUint64-1))
		view := &imageEntryTestView{current: true}
		out := imageEntryRun(t, context.Background(), store, owner, view, imageEntryCfg(intent))
		logicalMDBXAssert(t, out.Result == selectedSideInvariant, "exhaustion refusal: %+v", out)
		logicalMDBXAssert(t, view.protects == 1 && view.releases == 1, "exhaustion path releases exactly once: %d/%d", view.protects, view.releases)
	})
	t.Run("step-six-ceiling", func(t *testing.T) {
		store, owner := imageEntryNewStore(t)
		view := &imageEntryTestView{current: true}
		out := imageEntryRun(t, context.Background(), store, owner, view, imageEntryCfgAt(intent, 100))
		logicalMDBXAssert(t, out.Result == selectedSideCapacity, "ceiling refusal: %+v", out)
		logicalMDBXAssert(t, view.protects == 1 && view.releases == 1, "step 6 path releases exactly once: %d/%d", view.protects, view.releases)
	})
}

// ---- Capacity sites ----

// imageEntryRunPrecharged runs one entry attempt under a lane account pre-charged to leave only
// 1000 bytes, so the native grow (>= 5280) inside UpdateImageV1 is the one refused charge
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func imageEntryRunPrecharged(t *testing.T, owner *mdbx.OperationReservationOwner, store *mdbx.Store, view ReplayHeaderCandidateView148V1, cfg *ImageEntryConfigV1) ImageEntryOutcomeV1 {
	t.Helper()
	precharge := mdbx.LaneMaxBytes - imageEntryCallerHoldBytes - 1000
	var out ImageEntryOutcomeV1
	err := owner.WithOperation(mdbx.LaneOperation, func(account *mdbx.OperationAccount) error {
		return account.WithPhaseReservationV1(precharge, precharge, func(func() error) error {
			out = NewImageEntryOwnerV1().EnterImageTargetMDBX(context.Background(), store, account, view, cfg)
			return nil
		})
	})
	logicalMDBXAssert(t, err == nil, "precharged account: %v", err)
	return out
}

// TestImageEntryNativeFirstInstallReservationRefused drives the native first-install
// reservation refusal (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryNativeFirstInstallReservationRefused(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	view := &imageEntryTestView{current: true}
	out := imageEntryRunPrecharged(t, owner, store, view, imageEntryCfg(imageEntryIntent(mdbx.StorageProfileArchiveV1)))
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "native capacity refusal is OLD: %+v", out)
	logicalMDBXAssert(t, out.Result == selectedSideCapacity, "native capacity class: %q", out.Result)
	logicalMDBXAssert(t, out.Err != nil && mdbx.IsOperationReservationCapacity(out.Err), "native capacity error identity: %v", out.Err)
	logicalMDBXAssert(t, out.Session == nil, "native capacity refusal mints no session")
	logicalMDBXAssert(t, view.protects == 1, "the planner acquired the guard before the native refusal: %d", view.protects)
	_, present := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, !present, "native capacity refusal wrote nothing")
}

// TestImageEntryNativeRetryCapacityRefused drives the native EngineCapacity refusal on
// Tag 1 retry (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryNativeRetryCapacityRefused(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	view := &imageEntryTestView{current: true}
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	imageEntrySeedAuthority(t, store, owner, imageEntryRetryEnvelope(intent, 3))
	before, _ := imageEntryReadEnvelope(t, store)
	out := imageEntryRunPrecharged(t, owner, store, view, imageEntryCfg(intent))
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "retry capacity refusal is OLD: %+v", out)
	logicalMDBXAssert(t, out.Result == selectedSideCapacity, "retry capacity class: %q", out.Result)
	logicalMDBXAssert(t, out.Err != nil, "retry capacity keeps its error")
	logicalMDBXAssert(t, out.Session == nil, "retry capacity refusal mints no session")
	after, _ := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, reflect.DeepEqual(before, after), "retry capacity refusal wrote nothing")
}

// TestImageEntryAuthorityExceedsLocalCeilingRefuses refuses a first install whose encoded
// authority exceeds the local ceiling with storage_capacity and zero writes.
func TestImageEntryAuthorityExceedsLocalCeilingRefuses(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	view := &imageEntryTestView{current: true}
	out := imageEntryRun(t, context.Background(), store, owner, view, imageEntryCfgAt(imageEntryIntent(mdbx.StorageProfileArchiveV1), 100))
	imageEntryAssertRefusalOld(t, out, selectedSideCapacity, view, 1, 1, store, mdbx.TreeAuthorityV1{}, false, "ceiling refusal")
}

// TestImageEntryCeilingBoundary accepts an encoded authority whose length equals the local
// ceiling and refuses one byte above it with storage_capacity after the guard.
func TestImageEntryCeilingBoundary(t *testing.T) {
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	store, owner := imageEntryNewStore(t)
	first := imageEntryRun(t, context.Background(), store, owner, &imageEntryTestView{current: true}, imageEntryCfg(intent))
	logicalMDBXAssert(t, first.CanonicalTruth == "NEW", "ceiling probe install: %+v", first)
	var length int
	err := store.View(func(r *mdbx.Reader) error {
		raw, _, gerr := r.Get(mdbx.TreeSchemaV1DBIs()[0], []byte{2})
		if gerr != nil {
			return gerr
		}
		length = len(raw)
		return nil
	})
	logicalMDBXAssert(t, err == nil && length > 0, "encoded authority length: %d %v", length, err)
	ceiling := uint64(length)

	exact, exactOwner := imageEntryNewStore(t)
	out := imageEntryRun(t, context.Background(), exact, exactOwner, &imageEntryTestView{current: true}, imageEntryCfgAt(intent, ceiling))
	logicalMDBXAssert(t, out.CanonicalTruth == "NEW" && out.Err == nil, "ceiling-equal install commits: %+v", out)

	over, overOwner := imageEntryNewStore(t)
	before, _ := imageEntryReadEnvelope(t, over)
	view := &imageEntryTestView{current: true}
	out = imageEntryRun(t, context.Background(), over, overOwner, view, imageEntryCfgAt(intent, ceiling-1))
	imageEntryAssertRefusalOld(t, out, selectedSideCapacity, view, 1, 1, over, before, true, "ceiling-plus-one")
}

// TestImageEntryRetryAuthorityExceedsLocalCeilingRefuses refuses a post-drain retry whose encoded
// authority exceeds the local ceiling with storage_capacity after the guard and zero writes
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryRetryAuthorityExceedsLocalCeilingRefuses(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	imageEntrySeedAuthority(t, store, owner, imageEntryRetryEnvelope(intent, 3))
	before, _ := imageEntryReadEnvelope(t, store)
	view := &imageEntryTestView{current: true}
	out := imageEntryRun(t, context.Background(), store, owner, view, imageEntryCfgAt(intent, 100))
	imageEntryAssertRefusalOld(t, out, selectedSideCapacity, view, 1, 1, store, before, true, "retry ceiling refusal")
}

// TestImageEntryEncodeEnvelopeLatchesIntegrityOnMalformedCheckpoint pins the encodeEnvelope error
// mapping: a positively malformed checkpoint latches canonical integrity. Every end-to-end path
// validates the intent upstream and encodes a well-formed initial checkpoint, so no store case
// reaches this branch.
func TestImageEntryEncodeEnvelopeLatchesIntegrityOnMalformedCheckpoint(t *testing.T) {
	_, err := (&imageEntryCall{}).encodeEnvelope(mdbx.TreeAuthorityV1{}, ImageCheckpointV1{Version: 2, Status: mdbx.TreeProgressPartialV1}, true)
	var failure *selectedSideFailure
	isFailure := errors.As(err, &failure)
	logicalMDBXAssert(t, isFailure && failure.result == selectedSideIntegrity && errors.Is(failure.cause, errImageCheckpointInvalid), "malformed checkpoint latches integrity: %v", err)
}

// TestImageEntryPublicationReplayPropagatesYieldError pins the Replay closure's yield-error
// propagation on the real first-install publication: the first yield failure is returned verbatim
// and iteration stops. The native sink admits and funds every ENTRY record, so no end-to-end pass
// reaches this branch.
func TestImageEntryPublicationReplayPropagatesYieldError(t *testing.T) {
	store, _ := imageEntryNewStore(t)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	call := &imageEntryCall{config: imageEntryCfg(intent), intent: intent, hasIntent: true, ctx: context.Background()}
	view := &imageEntryTestView{current: true}
	var pub mdbx.TreeImagePublicationV1
	err := store.View(func(r *mdbx.Reader) error {
		var perr error
		pub, perr = call.planner(view)(r)
		return perr
	})
	logicalMDBXAssert(t, err == nil && pub.Tag == 1 && pub.RecordLimit == 6, "planner built the first-install publication: %v %+v", err, pub)
	sentinel := errors.New("yield fails")
	yielded := 0
	rerr := pub.Replay(nil, func(mdbx.TreeImageRecordV1) error { yielded++; return sentinel })
	logicalMDBXAssert(t, rerr == sentinel && yielded == 1, "Replay returns the first yield error and stops: %v yielded=%d", rerr, yielded) //nolint:errorlint // The first yield error is returned verbatim.
}

// ---- Projection and class mapping ----

// TestImageEntryMintEntrySessionGuards pins the fail-closed mint guards.
func TestImageEntryMintEntrySessionGuards(t *testing.T) {
	store, _ := imageEntryNewStore(t)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	out := ImageEntryOutcomeV1{Truth: mdbx.CommitTruthNew}

	nilStore := mintEntrySession(out, &imageEntryCall{})
	logicalMDBXAssert(t, nilStore.Session == nil, "nil store mints no session")

	invalidCP := mintEntrySession(out, &imageEntryCall{store: store, checkpoint: ImageCheckpointV1{}})
	logicalMDBXAssert(t, invalidCP.Session == nil, "invalid checkpoint mints no session")

	q := uint64(0)
	terminal := mintEntrySession(out, &imageEntryCall{store: store, checkpoint: testValidCheckpoint(intent, mdbx.TreeProgressPartialV1, true, &q)})
	logicalMDBXAssert(t, terminal.Session == nil, "terminal checkpoint mints no session")

	live := mintEntrySession(out, &imageEntryCall{store: store, checkpoint: testValidCheckpoint(intent, mdbx.TreeProgressPartialV1, false, &q)})
	logicalMDBXAssert(t, live.Session != nil && live.Session.IsValid(), "valid PARTIAL checkpoint mints a session")
}

// TestImageEntryRefusalClassCancellation pins the refusal mapper: a bare or wrapped
// context.Canceled maps to the cancellation class, while deadline expiry keeps the default class.
func TestImageEntryRefusalClassCancellation(t *testing.T) {
	logicalMDBXAssert(t, imageEntryRefusalClass(context.Canceled) == imageEntryCancelled, "bare cancellation class: %q", imageEntryRefusalClass(context.Canceled))
	logicalMDBXAssert(t, imageEntryRefusalClass(errors.Join(context.Canceled)) == imageEntryCancelled, "wrapped cancellation class: %q", imageEntryRefusalClass(errors.Join(context.Canceled)))
	logicalMDBXAssert(t, imageEntryRefusalClass(context.DeadlineExceeded) == selectedSideInvariant, "deadline expiry class: %q", imageEntryRefusalClass(context.DeadlineExceeded))
}

// TestImageEntryProjectionClassMappings pins the precommit mapping, the definite-precommit
// projection branch and the crossing projection.
func TestImageEntryProjectionClassMappings(t *testing.T) {
	for in, want := range map[string]string{
		selectedSideIntegrity: selectedSideIntegrity,
		selectedSideInvariant: selectedSideInvariant,
		selectedSideCapacity:  selectedSidePrecommit,
		replayEntryStale:      selectedSidePrecommit,
		imageEntryCancelled:   selectedSidePrecommit,
	} {
		logicalMDBXAssert(t, imageEntryPrecommitClass(in) == want, "precommit %s: %q", in, imageEntryPrecommitClass(in))
	}
	owner := &ImageEntryOwnerV1{}
	for in, want := range map[string]string{
		selectedSideCapacity:  selectedSidePrecommit,
		selectedSideIntegrity: selectedSideIntegrity,
		selectedSideInvariant: selectedSideInvariant,
	} {
		out := owner.projectEntry(ImageEntryOutcomeV1{Truth: mdbx.CommitTruthOld, Stage: mdbx.UpdateStageWriteStartedDefinitelyPrecommit, Err: errors.New("write failure"), Result: in}, &imageEntryCall{})
		logicalMDBXAssert(t, out.Result == want && out.CanonicalTruth == "OLD", "precommit branch %s: %q", in, out.Result)
	}
	for truth, want := range map[mdbx.CommitTruth]string{
		mdbx.CommitTruthOld:     "TERMINAL_PERSISTENCE(old)",
		mdbx.CommitTruthNew:     "TERMINAL_PERSISTENCE(new)",
		mdbx.CommitTruthUnknown: "TERMINAL_PERSISTENCE(neither_or_unreadable)",
	} {
		logicalMDBXAssert(t, imageEntryCrossedPersistence(truth) == want, "crossed %d class: %q", truth, imageEntryCrossedPersistence(truth))
	}
}

// TestImageEntryEngineRefusalClassMapping pins the native engine-class mapping and the
// StateMismatch diagnostic cell.
func TestImageEntryEngineRefusalClassMapping(t *testing.T) {
	for _, c := range []struct {
		class mdbx.EngineClass
		want  string
	}{
		{mdbx.EngineCapacity, selectedSideCapacity},
		{mdbx.EngineIntegrity, selectedSideIntegrity},
		{mdbx.EngineIO, "LOCAL_RESOURCE_UNAVAILABLE(storage_io)"},
		{mdbx.EngineTransaction, "LOCAL_RESOURCE_UNAVAILABLE(storage_transaction)"},
		{mdbx.EngineConcurrency, "LOCAL_RESOURCE_UNAVAILABLE(storage_concurrency)"},
		{mdbx.EngineInvalidInput, selectedSideInvariant},
		{mdbx.EngineLocalInvariant, selectedSideInvariant},
	} {
		logicalMDBXAssert(t, imageEntryRefusalClass(&mdbx.EngineError{Class: c.class}) == c.want, "engine %s class: %q", c.class, imageEntryRefusalClass(&mdbx.EngineError{Class: c.class}))
	}
	snapshot := imageEntryRefusalClass(&mdbx.EngineError{Class: mdbx.EngineStateMismatch, Diagnostic: replayTreeSnapshotMismatch})
	other := imageEntryRefusalClass(&mdbx.EngineError{Class: mdbx.EngineStateMismatch, Diagnostic: "other diagnostic"})
	logicalMDBXAssert(t, snapshot == replayEntryStale && other == selectedSideInvariant, "mismatch diagnostics: %q %q", snapshot, other)
}

// TestImageEntryPreGenesisBindingEncoding pins the PRE_GENESIS binding encoding.
func TestImageEntryPreGenesisBindingEncoding(t *testing.T) {
	dbID, chainID, genesisHash := testHashByte(0x33), testHashByte(0x11), testHashByte(0x22)
	digest := sha3.Sum256([]byte(canonicalUTXOEmptyDomain))
	want := []byte{1}
	want = append(want, dbID[:]...)
	want = append(want, 1)
	want = append(want, chainID[:]...)
	want = append(want, genesisHash[:]...)
	want = append(want, byte(mdbx.TreeEndpointPreGenesisV1))
	want = append(want, digest[:]...)
	want = append(want, byte(mdbx.TreeTopEmptyV1), byte(mdbx.TreeAssuranceFullHistoryV1))
	got, err := imageEntryPreGenesisBinding(dbID, chainID, genesisHash)
	logicalMDBXAssert(t, err == nil && len(got) == 133 && bytes.Equal(got, want), "binding encoding: %d %v", len(got), err)
	_, err = imageEntryPreGenesisBinding([32]byte{}, chainID, genesisHash)
	logicalMDBXAssert(t, err != nil, "zero database ID refuses: %v", err)
}

// TestImageEntryFirstInstallBindingRefusesInvalidIdentity confirms the first-install binding
// error path: a zero database ID refuses with the invariant class before the guard.
func TestImageEntryFirstInstallBindingRefusesInvalidIdentity(t *testing.T) {
	_, err := (&imageEntryCall{intent: ImageSourceIntentV1{}}).firstInstall(&imageEntryTestView{current: true})
	var failure *selectedSideFailure
	logicalMDBXAssert(t, errors.As(err, &failure) && failure != nil && failure.result == selectedSideInvariant, "binding refusal class: %v", err)
}

// TestImageEntryProtectVersionArgument confirms ProtectV1 receives the config version
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryProtectVersionArgument(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	view := &imageEntryTestView{current: true, version: 0xAAAAAAAA}
	cfg := imageEntryCfg(imageEntryIntent(mdbx.StorageProfileArchiveV1))
	cfg.ExpectedVersion = 0xDEADBEEF
	out := imageEntryRun(t, context.Background(), store, owner, view, cfg)
	logicalMDBXAssert(t, out.CanonicalTruth == "NEW", "versioned guard install: %+v", out)
	logicalMDBXAssert(t, view.protectArg == 0xDEADBEEF, "ProtectV1 argument is the config version: %d", view.protectArg)
}

// TestImageEntryOwnerConstruction constructs the owner.
func TestImageEntryOwnerConstruction(t *testing.T) {
	owner := NewImageEntryOwnerV1()
	logicalMDBXAssert(t, owner != nil, "owner constructed")
}

// TestImageEntryOutcomeZeroValue pins the zero-value outcome.
func TestImageEntryOutcomeZeroValue(t *testing.T) {
	var out ImageEntryOutcomeV1
	logicalMDBXAssert(t, out.CanonicalTruth == "" && out.Truth == 0 && out.Stage == 0 && out.Err == nil && out.Session == nil, "zero: %+v", out)
}

// TestImageEntryConcurrentIndependentStores runs 8 ENTRY attempts against independent Stores.
func TestImageEntryConcurrentIndependentStores(t *testing.T) {
	const n = 8
	type entryWorld struct {
		store *mdbx.Store
		owner *mdbx.OperationReservationOwner
	}
	worlds := make([]entryWorld, n)
	for i := range worlds {
		store, owner := imageEntryNewStore(t)
		worlds[i] = entryWorld{store: store, owner: owner}
	}
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	results := make([]ImageEntryOutcomeV1, n)
	acctErrs := make([]error, n)
	var wg, ready sync.WaitGroup
	ready.Add(n)
	start, arrived, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	for i := range worlds {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ready.Done()
			<-start
			// No t.* call may run here (testing.T.Fatal* is test-goroutine only), so the
			// ENTRY run is inlined and the account error is recorded for the test goroutine.
			acctErrs[i] = worlds[i].owner.WithOperation(mdbx.LaneOperation, func(account *mdbx.OperationAccount) error {
				results[i] = NewImageEntryOwnerV1().EnterImageTargetMDBX(context.Background(), worlds[i].store, account, &imageEntryTestView{current: true}, imageEntryCfg(intent))
				return nil
			})
		}(i)
	}
	go func() { ready.Wait(); close(arrived) }()
	arrivalTimer := time.NewTimer(60 * time.Second)
	defer arrivalTimer.Stop()
	select {
	case <-arrived:
	case <-arrivalTimer.C:
		t.Fatal("concurrent ENTRY goroutines did not all reach the start barrier")
	}
	close(start)
	go func() { wg.Wait(); close(done) }()
	timer := time.NewTimer(60 * time.Second)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		t.Fatal("concurrent ENTRY attempts did not complete within the wait")
	}
	for i := range worlds {
		logicalMDBXAssert(t, acctErrs[i] == nil, "store %d entry account: %v", i, acctErrs[i])
		logicalMDBXAssert(t, results[i].CanonicalTruth == "NEW", "store %d committed independently: %+v", i, results[i])
		logicalMDBXAssert(t, results[i].Session != nil && results[i].Session.IsValid(), "store %d minted its own session", i)
		envelope, present := imageEntryReadEnvelope(t, worlds[i].store)
		logicalMDBXAssert(t, present && envelope.Authority.ActiveGenerationID == 1, "store %d has its own envelope", i)
		imageEntryAssertSessionLineage(t, results[i].Session, worlds[i].store, envelope)
		btReservationsReleased(t, worlds[i].owner)
	}
}

// ---- Structural cancellation-poll pin ----

// imageEntryIsContextExpr reports whether an expression reads as a context value by name.
func imageEntryIsContextExpr(expr ast.Expr) bool {
	switch x := expr.(type) {
	case *ast.Ident:
		lower := strings.ToLower(x.Name)
		return strings.Contains(lower, "ctx") || strings.Contains(lower, "context")
	case *ast.SelectorExpr:
		return strings.Contains(strings.ToLower(x.Sel.Name), "ctx")
	}
	return false
}

// imageEntryAssertNoCancellationRead fails when a planner-reachable function reads cancellation
// through ctx.Err() or a Done-channel receive instead of the poll helper.
func imageEntryAssertNoCancellationRead(t *testing.T, fn *ast.FuncDecl) {
	t.Helper()
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.UnaryExpr:
			if node.Op != token.ARROW {
				return true
			}
			switch x := node.X.(type) {
			case *ast.CallExpr:
				if sel, ok := x.Fun.(*ast.SelectorExpr); ok {
					logicalMDBXAssert(t, sel.Sel.Name != "Done", "%s receives on ctx.Done() outside the poll helper", fn.Name.Name)
				}
			case *ast.SelectorExpr:
				logicalMDBXAssert(t, x.Sel.Name != "Done", "%s receives on a Done channel outside the poll helper", fn.Name.Name)
			}
		case *ast.CallExpr:
			if sel, ok := node.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Err" && imageEntryIsContextExpr(sel.X) {
				logicalMDBXAssert(t, false, "%s reads ctx.Err() outside the entry context check", fn.Name.Name)
			}
		}
		return true
	})
}

// TestImageEntryCancellationPollStructurePin pins the structural poll count and placement
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryCancellationPollStructurePin(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "image_entry_mdbx_cgo.go", nil, 0)
	logicalMDBXAssert(t, err == nil, "parse image_entry_mdbx_cgo.go: %v", err)
	if err != nil {
		return
	}

	const helper = "pollEntryContext"
	decls := map[string]*ast.FuncDecl{}
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok {
			decls[fn.Name.Name] = fn
		}
	}
	h := decls[helper]
	logicalMDBXAssert(t, h != nil, "poll helper %s is not defined", helper)
	if h == nil {
		return
	}

	countDone := func(root ast.Node) int {
		count := 0
		ast.Inspect(root, func(n ast.Node) bool {
			if recv, ok := n.(*ast.UnaryExpr); ok && recv.Op == token.ARROW {
				if sel, ok := recv.X.(*ast.SelectorExpr); ok && sel.Sel.Name == "Done" {
					count++
				}
				if call, ok := recv.X.(*ast.CallExpr); ok {
					if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Done" {
						count++
					}
				}
			}
			return true
		})
		return count
	}
	countDoneCalls := func(root ast.Node) int {
		n := 0
		ast.Inspect(root, func(x ast.Node) bool {
			if c, ok := x.(*ast.CallExpr); ok {
				if s, ok := c.Fun.(*ast.SelectorExpr); ok && s.Sel.Name == "Done" {
					n++
				}
			}
			return true
		})
		return n
	}
	selectWithDefault := false
	ast.Inspect(h.Body, func(n ast.Node) bool {
		if stmt, ok := n.(*ast.SelectStmt); ok {
			for _, clause := range stmt.Body.List {
				if cc, ok := clause.(*ast.CommClause); ok && cc.Comm == nil {
					selectWithDefault = true
				}
			}
		}
		return true
	})
	dontReceive := countDone(h.Body)
	logicalMDBXAssert(t, dontReceive == 1 && selectWithDefault, "the helper holds one non-blocking Done() receive: %d select-with-default=%t", dontReceive, selectWithDefault)

	fileDone := countDone(file)
	logicalMDBXAssert(t, fileDone == 1, "the helper holds the only ctx.Done() receive in the file: %d", fileDone)

	aliasFile, aliasErr := parser.ParseFile(fset, "alias.go", "package p\nfunc poll(ctx any) bool { done := ctx.Done(); select { case <-done: return true; default: return false } }", 0)
	logicalMDBXAssert(t, countDoneCalls(file) == 1 && aliasErr == nil && countDone(aliasFile) == 0 && countDoneCalls(aliasFile) == 1, "the helper holds the only Done() call site and an alias-bound poll must fail it: %v", aliasErr)

	countCalls := func(fn *ast.FuncDecl) int {
		count := 0
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				if id, ok := call.Fun.(*ast.Ident); ok && id.Name == helper {
					count++
				}
			}
			return true
		})
		return count
	}
	planner, acquireGuard := decls["runPlanner"], decls["acquireGuard"]
	logicalMDBXAssert(t, planner != nil && acquireGuard != nil, "runPlanner and acquireGuard are defined")
	if planner == nil || acquireGuard == nil {
		return
	}
	logicalMDBXAssert(t, countCalls(planner) == 1, "exactly one poll call in the planner: %d", countCalls(planner))
	logicalMDBXAssert(t, countCalls(acquireGuard) == 1, "exactly one poll call after ProtectV1: %d", countCalls(acquireGuard))
	total := 0
	for _, fn := range decls {
		total += countCalls(fn)
	}
	logicalMDBXAssert(t, total == 2, "the poll helper has exactly two call sites in the file: %d", total)

	prologue := -1
	for _, stmt := range planner.Body.List {
		if ifStmt, ok := stmt.(*ast.IfStmt); ok {
			if call, ok := ifStmt.Cond.(*ast.CallExpr); ok {
				if id, ok := call.Fun.(*ast.Ident); ok && id.Name == helper {
					prologue = fset.Position(ifStmt.Pos()).Offset
				}
			}
		}
	}
	logicalMDBXAssert(t, prologue >= 0, "the prologue poll guards a top-level if statement in the planner")
	dispatchPos := func(name string) int {
		pos := -1
		ast.Inspect(planner.Body, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == name {
					if p := fset.Position(call.Pos()).Offset; pos < 0 || p < pos {
						pos = p
					}
				}
			}
			return true
		})
		return pos
	}
	logicalMDBXAssert(t, prologue < dispatchPos("presentAuthority"), "the prologue poll precedes the present-authority dispatch")
	logicalMDBXAssert(t, prologue < dispatchPos("emptyAuthority"), "the prologue poll precedes the empty-authority dispatch")

	readPos, errBlockPos := -1, -1
	ast.Inspect(planner.Body, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "ReadTreeAuthorityV1" {
				readPos = fset.Position(call.Pos()).Offset
			}
		}
		if ifStmt, ok := n.(*ast.IfStmt); ok && errBlockPos < 0 {
			if bin, ok := ifStmt.Cond.(*ast.BinaryExpr); ok && bin.Op == token.NEQ {
				if id, ok := bin.X.(*ast.Ident); ok && id.Name == "err" {
					if nilIdent, ok := bin.Y.(*ast.Ident); ok && nilIdent.Name == "nil" {
						returns := false
						ast.Inspect(ifStmt.Body, func(inner ast.Node) bool {
							if _, ok := inner.(*ast.ReturnStmt); ok {
								returns = true
							}
							return true
						})
						if p := fset.Position(ifStmt.Pos()).Offset; returns && p > readPos && (errBlockPos < 0 || p < errBlockPos) {
							errBlockPos = p
						}
					}
				}
			}
		}
		return true
	})
	logicalMDBXAssert(t, readPos >= 0, "the planner reads the authority envelope through ReadTreeAuthorityV1")
	logicalMDBXAssert(t, errBlockPos >= 0, "the planner returns on a failed authority read")
	logicalMDBXAssert(t, readPos < errBlockPos && errBlockPos < prologue, "the authority read and its error return precede the prologue poll: read=%d err=%d poll=%d", readPos, errBlockPos, prologue)

	guardPos, stalePos, pollPos := -1, -1, -1
	ast.Inspect(acquireGuard.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			if sel, ok := node.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "ProtectV1" {
				guardPos = fset.Position(node.Pos()).Offset
			}
			if id, ok := node.Fun.(*ast.Ident); ok && id.Name == helper {
				pollPos = fset.Position(node.Pos()).Offset
			}
		case *ast.Ident:
			if node.Name == "replayEntryStale" {
				stalePos = fset.Position(node.Pos()).Offset
			}
		}
		return true
	})
	logicalMDBXAssert(t, guardPos >= 0 && stalePos >= 0 && pollPos > guardPos && pollPos > stalePos, "the post-guard poll follows ProtectV1 and the stale refusal: guard=%d stale=%d poll=%d", guardPos, stalePos, pollPos)

	seen := map[string]bool{}
	var visit func(name string)
	visit = func(name string) {
		if seen[name] {
			return
		}
		seen[name] = true
		fn := decls[name]
		if fn == nil || fn.Name.Name == helper || fn.Body == nil {
			return
		}
		imageEntryAssertNoCancellationRead(t, fn)
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				switch fun := call.Fun.(type) {
				case *ast.Ident:
					visit(fun.Name)
				case *ast.SelectorExpr:
					visit(fun.Sel.Name)
				}
			}
			return true
		})
	}
	visit("runPlanner")
}
