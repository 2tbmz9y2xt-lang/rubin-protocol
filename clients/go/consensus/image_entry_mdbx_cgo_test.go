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
// It records how many times ProtectV1 was called and can be told to report a stale guard.
type imageEntryTestView struct {
	version     uint64
	current     bool
	protects    int
	releases    int
	rawReleases int
	protectArg  uint64
	releaseOnce sync.Once
}

func (v *imageEntryTestView) Inventory148V1(uint64) HeaderCandidateInventory148V1 {
	return HeaderCandidateInventory148V1{Status: HeaderCandidateIncompleteV1, Version: v.version}
}

func (v *imageEntryTestView) ProtectV1(version uint64) (bool, func()) {
	v.protects++
	v.protectArg = version
	return v.current, func() {
		v.rawReleases++
		v.releaseOnce.Do(func() { v.releases++ })
	}
}

func (v *imageEntryTestView) VersionV1() uint64                     { return v.version }
func (v *imageEntryTestView) Header148V1([32]byte, *[148]byte) bool { return false }

// imageEntryNilReleaseView reports a nil ProtectV1 release.
type imageEntryNilReleaseView struct{ protects int }

func (v *imageEntryNilReleaseView) Inventory148V1(uint64) HeaderCandidateInventory148V1 {
	return HeaderCandidateInventory148V1{Status: HeaderCandidateIncompleteV1}
}

func (v *imageEntryNilReleaseView) ProtectV1(uint64) (bool, func()) { v.protects++; return false, nil }
func (v *imageEntryNilReleaseView) VersionV1() uint64               { return 0 }

func (v *imageEntryNilReleaseView) Header148V1([32]byte, *[148]byte) bool { return false }

// imageEntryNilReleaseCancellingView cancels the bound context inside ProtectV1 and reports a
// current guard with a nil release, so the nil-release refusal is the only observable outcome
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
type imageEntryNilReleaseCancellingView struct {
	version  uint64
	protects int
	cancel   context.CancelFunc
}

func (v *imageEntryNilReleaseCancellingView) Inventory148V1(uint64) HeaderCandidateInventory148V1 {
	return HeaderCandidateInventory148V1{Status: HeaderCandidateIncompleteV1, Version: v.version}
}

func (v *imageEntryNilReleaseCancellingView) ProtectV1(uint64) (bool, func()) {
	v.protects++
	v.cancel()
	return true, nil
}

func (v *imageEntryNilReleaseCancellingView) VersionV1() uint64                     { return v.version }
func (v *imageEntryNilReleaseCancellingView) Header148V1([32]byte, *[148]byte) bool { return false }

// imageEntryDurableReleaseView records whether the commit was already durable when its
// ProtectV1 release ran: a release inside the planner observes the busy Store handle, a
// release after Store.UpdateImageV1 returns observes the committed envelope.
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

// imageEntryPrePlannerCancellingView cancels the bound context in VersionV1 — the last hook
// that runs after the entry context check and before the planner — so the planner prologue
// poll is the first observer of the cancellation (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
type imageEntryPrePlannerCancellingView struct {
	version  uint64
	cancel   context.CancelFunc
	protects int
}

func (v *imageEntryPrePlannerCancellingView) Inventory148V1(uint64) HeaderCandidateInventory148V1 {
	return HeaderCandidateInventory148V1{Status: HeaderCandidateIncompleteV1, Version: v.version}
}

func (v *imageEntryPrePlannerCancellingView) ProtectV1(uint64) (bool, func()) {
	v.protects++
	return true, func() {}
}

func (v *imageEntryPrePlannerCancellingView) VersionV1() uint64 {
	v.cancel()
	return v.version
}

func (v *imageEntryPrePlannerCancellingView) Header148V1([32]byte, *[148]byte) bool { return false }

// imageEntryProtectCancellingView cancels the bound context inside ProtectV1 while returning a
// current guard, so the post-ProtectV1 cancellation poll is the first observer
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
type imageEntryProtectCancellingView struct {
	version     uint64
	protects    int
	releases    int
	releaseOnce sync.Once
	cancel      context.CancelFunc
}

func (v *imageEntryProtectCancellingView) Inventory148V1(uint64) HeaderCandidateInventory148V1 {
	return HeaderCandidateInventory148V1{Status: HeaderCandidateIncompleteV1, Version: v.version}
}

func (v *imageEntryProtectCancellingView) ProtectV1(uint64) (bool, func()) {
	v.protects++
	v.cancel()
	return true, func() {
		v.releaseOnce.Do(func() { v.releases++ })
	}
}

func (v *imageEntryProtectCancellingView) VersionV1() uint64                     { return v.version }
func (v *imageEntryProtectCancellingView) Header148V1([32]byte, *[148]byte) bool { return false }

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

// imageEntryLimits returns full-limit local ceilings for ENTRY tests.
func imageEntryLimits() *ImageEntryLimitsV1 {
	return &ImageEntryLimitsV1{MaxAuthorityBytes: mdbx.MaxMetadataBytes}
}

// imageEntryNewStore creates an exact-empty UNINITIALIZED format-3 Store plus a full-limit
// reservation owner. The Store is closed by t.Cleanup.
func imageEntryNewStore(t *testing.T) (*mdbx.Store, *mdbx.OperationReservationOwner) {
	t.Helper()
	cfg := mdbx.ConfigV1{Lower: 1 << 20, Now: 2 << 20, Upper: 256 << 20, Growth: 1 << 20, Shrink: 2 << 20, PageSize: 4096, MaxReaders: 492}
	store, err := mdbx.CreateTreeV1(filepath.Join(t.TempDir(), "image-entry"), cfg, imageEntryDB)
	logicalMDBXAssert(t, err == nil, "create tree store: %v", err)
	owner, err := mdbx.NewOperationReservationOwner(mdbx.MinReservationLimit)
	logicalMDBXAssert(t, err == nil, "reservation owner: %v", err)
	t.Cleanup(func() { _ = store.Close() })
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

// imageEntryCounter reads one 0x10 counter row.
func imageEntryCounter(t *testing.T, store *mdbx.Store, gen uint64) ([]byte, bool) {
	t.Helper()
	var value []byte
	var present bool
	err := store.View(func(r *mdbx.Reader) error {
		var err error
		value, present, err = r.Get(mdbx.TreeSchemaV1DBIs()[0], imageEntryMetaKey(0x10, gen))
		return err
	})
	logicalMDBXAssert(t, err == nil, "read counter %d: %v", gen, err)
	return value, present
}

func imageEntryMetaKey(tag byte, gen uint64) []byte {
	k := make([]byte, 9)
	k[0] = tag
	for i := range 8 {
		k[1+i] = byte(gen >> (56 - 8*i))
	}
	return k
}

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
			out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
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
				value, present := imageEntryCounter(t, store, gen)
				logicalMDBXAssert(t, present && len(value) == 16 && isZeroBytes(value), "zero counter gen %d: %x", gen, value)
			}
			for _, gen := range []uint64{1, 2} {
				logicalMDBXAssert(t, imageEntryBindingPresent(t, store, gen), "active binding gen %d", gen)
			}
			imageEntryAssertSessionLineage(t, out.Session, store, envelope)
			foreignCP, ferr := DecodeImageCheckpointV1(envelope.Progress.Payload)
			logicalMDBXAssert(t, ferr == nil, "decode foreign-probe checkpoint: %v", ferr)
			foreign, _ := imageEntryNewStore(t)
			logicalMDBXAssert(t, errors.Is(out.Session.MatchesLineage(foreign, foreignCP), errImageSessionInvalid), "foreign store token refused: %v", out.Session.MatchesLineage(foreign, foreignCP))
		})
	}
}

func isZeroBytes(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

func imageEntryBindingPresent(t *testing.T, store *mdbx.Store, gen uint64) bool {
	t.Helper()
	var present bool
	err := store.View(func(r *mdbx.Reader) error {
		var err error
		_, present, err = r.ReadTreeRootBindingV1(gen)
		return err
	})
	logicalMDBXAssert(t, err == nil, "read binding %d: %v", gen, err)
	return present
}

func TestImageEntryValidateRejectsNilStore(t *testing.T) {
	reservations, err := mdbx.NewOperationReservationOwner(mdbx.MinReservationLimit)
	logicalMDBXAssert(t, err == nil, "reservation owner: %v", err)
	owner := NewImageEntryOwnerV1(&imageEntryTestView{current: true}, imageEntryLimits())
	var intent ImageSourceIntentV1
	out := owner.EnterImageTargetMDBX(context.Background(), nil, reservations, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD" && out.Err != nil, "nil store: %+v", out)
	var engine *mdbx.EngineError
	logicalMDBXAssert(t, !errors.As(out.Err, &engine), "nil store refuses before the engine: %v", out.Err)
}

// TestImageEntryNilStoreRefusesBeforeInvalidLimits pins the validation order: the nil-store
// argument check runs before the local authority ceiling check, so a nil store entered with an
// unrepresentable ceiling refuses with the invariant class (RUBIN_MEMPOOL_POLICY.md Section
// 6.4.1.8).
func TestImageEntryNilStoreRefusesBeforeInvalidLimits(t *testing.T) {
	reservations, err := mdbx.NewOperationReservationOwner(mdbx.MinReservationLimit)
	logicalMDBXAssert(t, err == nil, "reservation owner: %v", err)
	view := &imageEntryTestView{current: true}
	owner := NewImageEntryOwnerV1(view, &ImageEntryLimitsV1{})
	out := owner.EnterImageTargetMDBX(context.Background(), nil, reservations, imageEntryIntent(mdbx.StorageProfileArchiveV1))
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "nil store refuses OLD: %+v", out)
	logicalMDBXAssert(t, out.Result == selectedSideInvariant, "nil store outranks the invalid ceiling: %q", out.Result)
	logicalMDBXAssert(t, out.Err != nil, "nil store keeps its error")
	logicalMDBXAssert(t, out.Session == nil, "nil store mints no session")
	logicalMDBXAssert(t, view.protects == 0, "nil store refuses before the guard: %d", view.protects)
}

func TestImageEntryValidateRejectsNilView(t *testing.T) {
	store, reservations := imageEntryNewStore(t)
	owner := NewImageEntryOwnerV1(nil, imageEntryLimits())
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	out := owner.EnterImageTargetMDBX(context.Background(), store, reservations, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD" && out.Err != nil, "nil view: %+v", out)
	var engine *mdbx.EngineError
	logicalMDBXAssert(t, !errors.As(out.Err, &engine), "nil view refuses before the engine: %v", out.Err)
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open")
}

// TestImageEntryTypedNilViewRefusesWithoutPanic refuses a typed-nil header view with the same
// invariant class as a plain nil view, before the guard and the write
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryTypedNilViewRefusesWithoutPanic(t *testing.T) {
	store, reservations := imageEntryNewStore(t)
	var typedNil *imageEntryTestView
	owner := NewImageEntryOwnerV1(typedNil, imageEntryLimits())
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	out := owner.EnterImageTargetMDBX(context.Background(), store, reservations, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD" && out.Err != nil, "typed-nil view: %+v", out)
	logicalMDBXAssert(t, out.Result == selectedSideInvariant, "typed-nil view class: %q", out.Result)
	var engine *mdbx.EngineError
	logicalMDBXAssert(t, !errors.As(out.Err, &engine), "typed-nil view refuses before the engine: %v", out.Err)
	logicalMDBXAssert(t, out.Session == nil, "typed-nil view mints no session")
	_, present := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, !present, "typed-nil view wrote nothing")
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open")
}

func TestImageEntryValidateRejectsInvalidIntent(t *testing.T) {
	store, reservations := imageEntryNewStore(t)
	view := &imageEntryTestView{current: true}
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	intent.Version = 0
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, reservations, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD" && out.Err != nil, "invalid intent: %+v", out)
	logicalMDBXAssert(t, out.Result == selectedSideInvariant, "invalid intent class: %q", out.Result)
	logicalMDBXAssert(t, out.Session == nil, "invalid intent mints no session")
	logicalMDBXAssert(t, view.protects == 0, "invalid intent refuses before the guard: %d", view.protects)
	_, present := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, !present, "invalid intent wrote nothing")
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open")
}

// TestImageEntryLowTipHeightRefusesRecoveryArtifact refuses H = 15119 with the
// recovery_artifact class after the authority read, before the guard and the write
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryLowTipHeightRefusesRecoveryArtifact(t *testing.T) {
	store, reservations := imageEntryNewStore(t)
	view := &imageEntryTestView{current: true}
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	intent.Target.TipHeight = ImageMinBaseTipHeightV1 - 1
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, reservations, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "low tip refuses OLD: %+v", out)
	logicalMDBXAssert(t, out.Result == replayEntryRecovery, "low tip class: %q", out.Result)
	logicalMDBXAssert(t, out.Err != nil, "low tip keeps its error")
	logicalMDBXAssert(t, out.Session == nil, "low tip mints no session")
	logicalMDBXAssert(t, view.protects == 0, "low tip refuses before the guard: %d", view.protects)
	_, present := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, !present, "low tip wrote nothing")
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open")
}

func TestImageEntryOwnerConstruction(t *testing.T) {
	limits := imageEntryLimits()
	owner := NewImageEntryOwnerV1(nil, limits)
	logicalMDBXAssert(t, owner != nil && owner.view == nil && owner.limits == limits, "owner: %+v", owner)
}

func TestImageEntryOutcomeZeroValue(t *testing.T) {
	var out ImageEntryOutcomeV1
	logicalMDBXAssert(t, out.CanonicalTruth == "" && out.Truth == 0 && out.Stage == 0 && out.Err == nil && out.Session == nil, "zero: %+v", out)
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
	carrier, err := intent.Encode()
	logicalMDBXMust2(carrier, err)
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

func logicalMDBXMust2(value []byte, err error) {
	if err != nil {
		panic("intent encode: " + err.Error())
	}
}

func TestImageEntryRestartReusesIDsAndWritesNothing(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	first := NewImageEntryOwnerV1(&imageEntryTestView{current: true}, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	logicalMDBXAssert(t, first.CanonicalTruth == "NEW", "first install: %+v", first)
	envBefore, present := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, present, "envelope present before restart")

	view := &imageEntryTestView{current: true}
	second := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	logicalMDBXAssert(t, second.CanonicalTruth == "OLD", "restart over matching IMAGE PARTIAL resumes: %+v", second)
	logicalMDBXAssert(t, second.Result == "" && second.Err == nil, "restart resumes without a latched class: %q %v", second.Result, second.Err)
	logicalMDBXAssert(t, second.Session == nil, "restart mints no session: %+v", second)
	logicalMDBXAssert(t, view.protects == 0 && view.releases == 0, "restart resumes before the guard: %d/%d", view.protects, view.releases)

	envAfter, present := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, present && reflect.DeepEqual(envBefore, envAfter), "restart performed zero writes")
	// The Store stays OPEN: a fresh read still succeeds after the restart resume.
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open after restart resume")
}

// TestImageEntryLawfulRestartResumesWhileIllegalPhaseLatches pins the restart observable split:
// a lawful restart of a matching IMAGE PARTIAL store resumes with no latched class, while an
// illegal phase refuses TERMINAL_LOCAL_INVARIANT(evidence); the two observables differ
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryLawfulRestartResumesWhileIllegalPhaseLatches(t *testing.T) {
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)

	store, owner := imageEntryNewStore(t)
	first := NewImageEntryOwnerV1(&imageEntryTestView{current: true}, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	logicalMDBXAssert(t, first.CanonicalTruth == "NEW", "seed first install: %+v", first)
	restart := NewImageEntryOwnerV1(&imageEntryTestView{current: true}, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)

	pending := intent.Profile
	noneStore, noneOwner := imageEntryNewStore(t)
	imageEntrySeedAuthority(t, noneStore, noneOwner, mdbx.TreeAuthorityV1{
		Authority:       mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: pending, ActiveGenerationID: 1, NextGenerationID: 5, Phase: mdbx.StoragePhaseNoneV1, Lifecycle: mdbx.StorageLifecycleStableV1},
		LagGenerationID: 2,
	})
	illegal := NewImageEntryOwnerV1(&imageEntryTestView{current: true}, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), noneStore, noneOwner, intent)

	logicalMDBXAssert(t, restart.Result == "" && restart.Err == nil, "lawful restart resumes: %q %v", restart.Result, restart.Err)
	logicalMDBXAssert(t, illegal.Result == selectedSideInvariant && illegal.Err != nil, "illegal phase latches the invariant class: %q %v", illegal.Result, illegal.Err)
	logicalMDBXAssert(t, restart.Result != illegal.Result, "the two observables differ: %q vs %q", restart.Result, illegal.Result)
}

// TestImageEntryRetryForeignDatabaseIDRefusesIntegrity refuses a post-drain retry whose outer
// intent and retained carrier name a foreign database against the store's retained identity row:
// canonical integrity before the guard, zero writes, Store open (RUBIN_MEMPOOL_POLICY.md Section
// 6.4.1.8). The first-install route refuses the same foreign ID through the native binding law.
func TestImageEntryRetryForeignDatabaseIDRefusesIntegrity(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	intent.DatabaseID = testHashByte(0x99)
	imageEntrySeedAuthority(t, store, owner, imageEntryRetryEnvelope(intent, 3))
	before, _ := imageEntryReadEnvelope(t, store)
	view := &imageEntryTestView{current: true}
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "foreign database retry refuses OLD: %+v", out)
	logicalMDBXAssert(t, out.Result == selectedSideIntegrity, "foreign database retry class: %q", out.Result)
	logicalMDBXAssert(t, out.Err != nil, "foreign database retry keeps its error")
	logicalMDBXAssert(t, out.Session == nil, "foreign database retry mints no session")
	logicalMDBXAssert(t, view.protects == 0 && view.releases == 0, "foreign database retry refuses before the guard: %d/%d", view.protects, view.releases)
	after, _ := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, reflect.DeepEqual(before, after), "foreign database retry wrote nothing")
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open after foreign database retry")
}

// TestImageEntryRestartForeignDatabaseIDRefusesIntegrity refuses a restart whose outer intent and
// retained carrier name a foreign database against the store's retained identity row: canonical
// integrity before the guard, zero writes, Store open (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryRestartForeignDatabaseIDRefusesIntegrity(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	intent.DatabaseID = testHashByte(0x99)
	carrier, err := intent.Encode()
	logicalMDBXMust2(carrier, err)
	imageEntrySeedAuthority(t, store, owner, imageEntryRestartEnvelope(t, intent, &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: carrier}))
	before, _ := imageEntryReadEnvelope(t, store)
	view := &imageEntryTestView{current: true}
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "foreign database restart refuses OLD: %+v", out)
	logicalMDBXAssert(t, out.Result == selectedSideIntegrity, "foreign database restart class: %q", out.Result)
	logicalMDBXAssert(t, out.Err != nil, "foreign database restart keeps its error")
	logicalMDBXAssert(t, out.Session == nil, "foreign database restart mints no session")
	logicalMDBXAssert(t, view.protects == 0 && view.releases == 0, "foreign database restart refuses before the guard: %d/%d", view.protects, view.releases)
	after, _ := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, reflect.DeepEqual(before, after), "foreign database restart wrote nothing")
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open after foreign database restart")
}

// TestImageEntryRestartConflictingIntentRefusesIntegrity restarts over a matching
// REPLAY/IMAGE/PARTIAL store with a different outer intent: the persisted checkpoint intent
// conflicts and refuses canonical integrity with zero writes (RUBIN_MEMPOOL_POLICY.md
// Section 6.4.1.8).
func TestImageEntryRestartConflictingIntentRefusesIntegrity(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	first := NewImageEntryOwnerV1(&imageEntryTestView{current: true}, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	logicalMDBXAssert(t, first.CanonicalTruth == "NEW", "seed first install: %+v", first)
	conflicting := intent
	conflicting.Context.LawPinDigest = testHashByte(0x45)
	before, _ := imageEntryReadEnvelope(t, store)
	view := &imageEntryTestView{current: true}
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, conflicting)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "conflicting restart refuses OLD: %+v", out)
	logicalMDBXAssert(t, out.Result == selectedSideIntegrity, "conflicting restart class: %q", out.Result)
	logicalMDBXAssert(t, out.Err != nil, "conflicting restart keeps its error: %+v", out)
	logicalMDBXAssert(t, out.Session == nil, "conflicting restart mints no session")
	after, _ := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, reflect.DeepEqual(before, after), "conflicting restart wrote nothing")
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open after conflicting restart")
}

// TestImageEntryRestartCorruptCheckpointRefusesIntegrity restarts over a structurally valid
// REPLAY/IMAGE/PARTIAL envelope whose checkpoint payload is corrupt: canonical integrity
// refuses with zero writes and the Store stays open.
func TestImageEntryRestartCorruptCheckpointRefusesIntegrity(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	envelope := mdbx.TreeAuthorityV1{
		Authority: mdbx.StorageAuthorityV1{
			Version: 1, ActiveProfile: intent.Profile, ActiveGenerationID: 1, NextGenerationID: 5,
			Phase: mdbx.StoragePhaseReplayV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1,
			Replay: &mdbx.ReplayV1{TargetProfile: intent.Profile, TargetGenerationID: 3, Target: intent.Target},
		},
		LagGenerationID: 2, TargetLagGenerationID: 4, SourceKind: mdbx.TreeSourceImageV1,
		Progress: mdbx.TreeProgressV1{Kind: mdbx.TreeProgressPartialV1, Payload: []byte("corrupt-checkpoint-payload")},
	}
	imageEntrySeedAuthority(t, store, owner, envelope)
	before, _ := imageEntryReadEnvelope(t, store)
	view := &imageEntryTestView{current: true}
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "corrupt checkpoint restart refuses OLD: %+v", out)
	logicalMDBXAssert(t, out.Result == selectedSideIntegrity, "corrupt checkpoint restart class: %q", out.Result)
	logicalMDBXAssert(t, out.Err != nil, "corrupt checkpoint restart keeps its error: %+v", out)
	logicalMDBXAssert(t, out.Session == nil, "corrupt checkpoint restart mints no session")
	after, _ := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, reflect.DeepEqual(before, after), "corrupt checkpoint restart wrote nothing")
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open after corrupt checkpoint restart")
}

func TestImageEntryReplacementFirstInstallRecordsModeWithoutCarrier(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	intent := testValidImageSourceIntent(mdbx.StorageProfileArchiveV1, true, ImageReplacementEconomyV1)
	limits := imageEntryLimits()
	limits.HasOuterOwner = true
	out := NewImageEntryOwnerV1(&imageEntryTestView{current: true}, limits).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "NEW", "replacement first install: %+v", out)
	logicalMDBXAssert(t, out.Session != nil && out.Session.IsValid(), "replacement first install mints a live session")
	envelope, present := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, present, "replacement envelope persisted")
	imageEntryAssertSessionLineage(t, out.Session, store, envelope)
	logicalMDBXAssert(t, envelope.SourceIntent == nil, "replacement first install records mode without an in-store carrier")
	cp, err := DecodeImageCheckpointV1(envelope.Progress.Payload)
	logicalMDBXAssert(t, err == nil && cp.OriginalSourceIntent.Replacement && cp.OriginalSourceIntent.ReplacementMode == ImageReplacementEconomyV1, "replacement mode recorded in checkpoint: %v %+v", err, cp.OriginalSourceIntent)

	// Restart over the replacement REPLAY/IMAGE/PARTIAL store resumes and writes nothing.
	envBefore, _ := imageEntryReadEnvelope(t, store)
	second := NewImageEntryOwnerV1(&imageEntryTestView{current: true}, limits).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	logicalMDBXAssert(t, second.CanonicalTruth == "OLD" && second.Session == nil, "replacement restart resumes: %+v", second)
	logicalMDBXAssert(t, second.Result == "" && second.Err == nil, "replacement restart class: %q %v", second.Result, second.Err)
	envAfter, _ := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, reflect.DeepEqual(envBefore, envAfter), "replacement restart wrote nothing")
}

func TestImageEntryPostDrainRetryAllocatesNextTwoTargetIDs(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	imageEntrySeedAuthority(t, store, owner, imageEntryRetryEnvelope(intent, 3))
	seedeEnvelope, present := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, present && seedeEnvelope.Authority.Phase == mdbx.StoragePhaseNoneV1 && seedeEnvelope.SourceIntent != nil, "post-drain preimage seeded")

	out := NewImageEntryOwnerV1(&imageEntryTestView{current: true}, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "NEW", "post-drain retry commits: %+v", out)
	logicalMDBXAssert(t, out.Err == nil && out.Session != nil && out.Session.IsValid(), "post-drain retry mints a live session: %+v", out)
	envelope, _ := imageEntryReadEnvelope(t, store)
	a := envelope.Authority
	logicalMDBXAssert(t, a.ActiveGenerationID == 1 && envelope.LagGenerationID == 2, "retry keeps active IDs 1/2: %+v", envelope)
	logicalMDBXAssert(t, a.Replay != nil && a.Replay.TargetGenerationID == 3 && envelope.TargetLagGenerationID == 4 && a.NextGenerationID == 5, "retry allocates the persisted next pair: %+v", envelope)
	logicalMDBXAssert(t, envelope.SourceIntent != nil, "retry preserves the retained carrier")
	for _, gen := range []uint64{3, 4} {
		value, present := imageEntryCounter(t, store, gen)
		logicalMDBXAssert(t, present && isZeroBytes(value), "retry writes the target zero counter pair gen %d: %x", gen, value)
	}
}

// TestImageEntryPostDrainRetryAllocatesPersistedNextPair commits a post-drain retry whose
// persisted NextGenerationID is 5: the retry keeps active IDs 1/2, allocates target IDs 5/6
// from the persisted sequence and advances NextGenerationID to 7 (RUBIN_MEMPOOL_POLICY.md
// Section 6.4.1.8).
func TestImageEntryPostDrainRetryAllocatesPersistedNextPair(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	imageEntrySeedAuthority(t, store, owner, imageEntryRetryEnvelope(intent, 5))
	seedeEnvelope, present := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, present && seedeEnvelope.Authority.NextGenerationID == 5 && seedeEnvelope.SourceIntent != nil, "post-drain preimage seeded")

	view := &imageEntryTestView{current: true}
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "NEW", "post-drain retry commits: %+v", out)
	logicalMDBXAssert(t, out.Err == nil && out.Session != nil && out.Session.IsValid(), "post-drain retry mints a live session: %+v", out)
	envelope, _ := imageEntryReadEnvelope(t, store)
	a := envelope.Authority
	logicalMDBXAssert(t, a.ActiveGenerationID == 1 && envelope.LagGenerationID == 2, "retry keeps active IDs 1/2: %+v", envelope)
	logicalMDBXAssert(t, a.Replay != nil && a.Replay.TargetGenerationID == 5 && envelope.TargetLagGenerationID == 6 && a.NextGenerationID == 7, "retry allocates the persisted next pair 5/6: %+v", envelope)
	logicalMDBXAssert(t, envelope.SourceIntent != nil, "retry preserves the retained carrier")
	imageEntryAssertSessionLineage(t, out.Session, store, envelope)
	for _, gen := range []uint64{5, 6} {
		value, present := imageEntryCounter(t, store, gen)
		logicalMDBXAssert(t, present && isZeroBytes(value), "retry writes the target zero counter pair gen %d: %x", gen, value)
	}
}

func TestImageEntryStaleHeaderViewGuardRefusesBeforeWrite(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	view := &imageEntryTestView{current: false}
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "stale guard refuses OLD: %+v", out)
	logicalMDBXAssert(t, out.Session == nil, "stale guard mints no session")
	var failure *selectedSideFailure
	logicalMDBXAssert(t, errors.As(out.Err, &failure) && failure != nil && failure.result == replayEntryStale, "stale guard class: %T %v", out.Err, out.Err)
	logicalMDBXAssert(t, out.Result == replayEntryStale, "stale guard Result class: %q", out.Result)
	logicalMDBXAssert(t, view.protects == 1 && view.releases == 1, "stale guard acquired and released once: %d/%d", view.protects, view.releases)
	_, present := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, !present, "stale guard wrote nothing")
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open after stale refusal")
}

// TestImageEntryRetryStaleGuardRefusesWithClass refuses a post-drain retry through a stale
// header view with the exact STALE_LOCAL_PLAN class, zero writes and no session.
func TestImageEntryRetryStaleGuardRefusesWithClass(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	imageEntrySeedAuthority(t, store, owner, imageEntryRetryEnvelope(intent, 3))
	before, _ := imageEntryReadEnvelope(t, store)
	view := &imageEntryTestView{current: false}
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "stale retry guard refuses OLD: %+v", out)
	logicalMDBXAssert(t, out.Result == replayEntryStale, "stale retry guard Result class: %q", out.Result)
	logicalMDBXAssert(t, out.Err != nil, "stale retry guard keeps its error")
	logicalMDBXAssert(t, out.Session == nil, "stale retry guard mints no session")
	logicalMDBXAssert(t, view.protects == 1 && view.releases == 1, "stale retry guard acquired and released once: %d/%d", view.protects, view.releases)
	after, _ := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, reflect.DeepEqual(before, after), "stale retry guard wrote nothing")
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open after stale retry refusal")
}

// TestImageEntryGuardHeldUntilCommitReturns confirms the ProtectV1 release runs only after
// Store.UpdateImageV1 returned and the commit is already durable.
func TestImageEntryGuardHeldUntilCommitReturns(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	view := &imageEntryDurableReleaseView{store: store}
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "NEW", "clean commit: %+v", out)
	logicalMDBXAssert(t, view.protects == 1 && view.releases == 1, "guard acquired and released once: %d/%d", view.protects, view.releases)
	logicalMDBXAssert(t, view.releaseDurable, "the release observed the committed envelope: durable=%t", view.releaseDurable)
}

// TestImageEntryProtectNilReleaseRefusesInvariant refuses when ProtectV1 returns a nil release.
func TestImageEntryProtectNilReleaseRefusesInvariant(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	view := &imageEntryNilReleaseView{}
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "nil release refuses OLD: %+v", out)
	logicalMDBXAssert(t, out.Result == selectedSideInvariant, "nil release class: %q", out.Result)
	logicalMDBXAssert(t, out.Err != nil, "nil release keeps its error")
	logicalMDBXAssert(t, out.Session == nil, "nil release mints no session")
	_, present := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, !present, "nil release wrote nothing")
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open")
}

// TestImageEntryNilReleasePrecedesCancellationPoll pins the guard-acquisition refusal order: a
// nil ProtectV1 release refuses with TERMINAL_LOCAL_INVARIANT(evidence) ahead of the post-guard
// cancellation poll, on a first-install input whose ProtectV1 cancels the context
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryNilReleasePrecedesCancellationPoll(t *testing.T) {
	store, reservations := imageEntryNewStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	view := &imageEntryNilReleaseCancellingView{cancel: cancel}
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(ctx, store, reservations, imageEntryIntent(mdbx.StorageProfileArchiveV1))
	logicalMDBXAssert(t, out.Result == selectedSideInvariant, "nil release before poll class: %q", out.Result)
	logicalMDBXAssert(t, out.Result != imageEntryCancelled, "nil release outranks LOCAL_CANCELLED: %q", out.Result)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "nil release before poll refuses OLD: %+v", out)
	logicalMDBXAssert(t, out.Err != nil, "nil release before poll keeps its error: %+v", out)
	logicalMDBXAssert(t, out.Session == nil, "nil release before poll mints no session")
	logicalMDBXAssert(t, view.protects == 1, "nil release refuses inside the guard acquisition: %d", view.protects)
	_, present := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, !present, "nil release before poll wrote nothing")
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open")
}

// TestImageEntryZeroValueReservationOwnerRefuses refuses a zero-value reservation owner with
// its exact refusal class and no side effects.
func TestImageEntryZeroValueReservationOwnerRefuses(t *testing.T) {
	store, _ := imageEntryNewStore(t)
	view := &imageEntryTestView{current: true}
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, &mdbx.OperationReservationOwner{}, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "zero-value owner refuses OLD: %+v", out)
	logicalMDBXAssert(t, out.Result == selectedSideInvariant, "zero-value owner class: %q", out.Result)
	logicalMDBXAssert(t, out.Err != nil, "zero-value owner keeps its error: %+v", out)
	logicalMDBXAssert(t, out.Session == nil, "zero-value owner mints no session")
	logicalMDBXAssert(t, view.protects == 0, "zero-value owner leaves the header guard unacquired: %d", view.protects)
	_, present := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, !present, "zero-value owner wrote nothing")
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open")
}

// TestImageEntryNilReservationsRefusesBeforeCeilingCheck refuses nil reservation owners with the
// invariant class ahead of the local ceiling check: the argument check outranks the
// storage_capacity class (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryNilReservationsRefusesBeforeCeilingCheck(t *testing.T) {
	store, _ := imageEntryNewStore(t)
	view := &imageEntryTestView{current: true}
	out := NewImageEntryOwnerV1(view, &ImageEntryLimitsV1{}).EnterImageTargetMDBX(context.Background(), store, nil, imageEntryIntent(mdbx.StorageProfileArchiveV1))
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "nil reservations refuses OLD: %+v", out)
	logicalMDBXAssert(t, out.Result == selectedSideInvariant, "nil reservations class: %q", out.Result)
	logicalMDBXAssert(t, out.Err != nil, "nil reservations keeps its error")
	logicalMDBXAssert(t, out.Session == nil, "nil reservations mints no session")
	logicalMDBXAssert(t, view.protects == 0, "nil reservations refuses before the guard: %d", view.protects)
	_, present := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, !present, "nil reservations wrote nothing")
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open")
}

func TestImageEntryInsufficientReservationRefusesWithoutWrite(t *testing.T) {
	store, _ := imageEntryNewStore(t)
	tiny, err := mdbx.NewOperationReservationOwner(1000)
	logicalMDBXAssert(t, err == nil, "tiny owner: %v", err)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	view := &imageEntryTestView{current: true}
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, tiny, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "capacity refusal is OLD: %+v", out)
	logicalMDBXAssert(t, out.Result == selectedSideCapacity, "capacity refusal class: %q", out.Result)
	logicalMDBXAssert(t, out.Err != nil, "capacity refusal keeps its error: %+v", out)
	logicalMDBXAssert(t, out.Session == nil, "capacity refusal mints no session")
	logicalMDBXAssert(t, view.protects == 0, "capacity refusal leaves the header guard unacquired: %d", view.protects)
	_, present := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, !present, "capacity refusal wrote nothing")
}

func TestImageEntryGenerationSequenceExhaustionRefuses(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	imageEntrySeedAuthority(t, store, owner, imageEntryRetryEnvelope(intent, math.MaxUint64))
	before, _ := imageEntryReadEnvelope(t, store)
	view := &imageEntryTestView{current: true}
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "exhausted sequence refuses OLD: %+v", out)
	logicalMDBXAssert(t, out.Result == selectedSideInvariant, "exhausted sequence class: %q", out.Result)
	logicalMDBXAssert(t, out.Err != nil, "exhausted sequence keeps its error: %+v", out)
	logicalMDBXAssert(t, out.Session == nil, "exhausted sequence mints no session")
	logicalMDBXAssert(t, view.protects == 1 && view.releases == 1, "exhausted sequence refuses after the guard: %d/%d", view.protects, view.releases)
	after, _ := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, reflect.DeepEqual(before, after), "exhausted sequence wrote nothing")
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open")
}

func TestImageEntryIllegalPhaseRefusals(t *testing.T) {
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	carrier, err := intent.Encode()
	logicalMDBXMust2(carrier, err)
	p1 := mdbx.AuthorityPointV1{Height: 1, BlockHash: testHashByte(0xd1)}
	p2 := mdbx.AuthorityPointV1{Height: 2, BlockHash: testHashByte(0xd2)}
	pending := intent.Profile

	noneStable := mdbx.TreeAuthorityV1{Authority: mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: pending, ActiveGenerationID: 1, NextGenerationID: 5, Phase: mdbx.StoragePhaseNoneV1, Lifecycle: mdbx.StorageLifecycleStableV1}, LagGenerationID: 2}
	noCarrier := mdbx.TreeAuthorityV1{Authority: mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: pending, PendingTargetProfile: &pending, ActiveGenerationID: 1, NextGenerationID: 5, Phase: mdbx.StoragePhaseNoneV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1}, LagGenerationID: 2}
	pruneGC := mdbx.TreeAuthorityV1{Authority: mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: pending, PendingTargetProfile: &pending, ActiveGenerationID: 1, NextGenerationID: 5, Phase: mdbx.StoragePhasePruneGCV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1, Cleanup: &mdbx.CleanupV1{Spans: []mdbx.CleanupSpanV1{{Kind: mdbx.CleanupSpanGenerationV1, GenerationID: 4}}}}, LagGenerationID: 2}
	ordinary := mdbx.TreeAuthorityV1{Authority: mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: pending, ActiveGenerationID: 1, NextGenerationID: 4, Phase: mdbx.StoragePhaseOrdinaryApplyV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1, Ordinary: &mdbx.OrdinaryApplyV1{Stage: mdbx.OrdinaryStageConnectV1, Target: p2, NewSuffix: []mdbx.AuthorityPointV1{p1, p2}, CapturedSelectedSide: &mdbx.SelectedSideV1{GenerationID: 3, TipHeight: 2, TipHash: p2.BlockHash, CumulativeChainwork: testWork40(1), RowCount: 2, LogicalBytes: 2}}}, LagGenerationID: 2}
	genesisCursor := mdbx.ReplayV1{TargetProfile: intent.Profile, TargetGenerationID: 3, Target: intent.Target, Cursor: mdbx.ReplayCursorV1{Kind: mdbx.ReplayCursorPreGenesisV1}}
	genesisReplay := mdbx.TreeAuthorityV1{Authority: mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: pending, ActiveGenerationID: 1, NextGenerationID: 5, Phase: mdbx.StoragePhaseReplayV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1, Replay: &genesisCursor}, LagGenerationID: 2, TargetLagGenerationID: 4, SourceKind: mdbx.TreeSourceGenesisReplayV1}

	for _, c := range []struct {
		name     string
		envelope mdbx.TreeAuthorityV1
	}{
		{"none-stable", noneStable},
		{"recovery-required-no-carrier", noCarrier},
		{"prune-gc-recovery-required", pruneGC},
		{"ordinary-apply", ordinary},
		{"genesis-replay", genesisReplay},
	} {
		t.Run(c.name, func(t *testing.T) {
			store, owner := imageEntryNewStore(t)
			imageEntrySeedAuthority(t, store, owner, c.envelope)
			before, present := imageEntryReadEnvelope(t, store)
			logicalMDBXAssert(t, present, "preimage seeded")
			out := NewImageEntryOwnerV1(&imageEntryTestView{current: true}, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
			logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "illegal phase %s refuses OLD: %+v", c.name, out)
			logicalMDBXAssert(t, out.Result == selectedSideInvariant, "illegal phase %s class: %q", c.name, out.Result)
			logicalMDBXAssert(t, out.Err != nil, "illegal phase %s keeps its error: %+v", c.name, out)
			logicalMDBXAssert(t, out.Session == nil, "illegal phase %s mints no session", c.name)
			after, _ := imageEntryReadEnvelope(t, store)
			logicalMDBXAssert(t, reflect.DeepEqual(before, after), "illegal phase %s wrote nothing", c.name)
			logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open after %s", c.name)
		})
	}
}

// TestImageEntryPruneGCWithCarrierRefusesBeforeGuard refuses a mid-drain PRUNE_GC store that
// carries a retained carrier: the retry route admits the NONE phase only, so the entry refuses
// with the invariant class before the guard (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryPruneGCWithCarrierRefusesBeforeGuard(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	carrier, err := intent.Encode()
	logicalMDBXMust2(carrier, err)
	pending := intent.Profile
	imageEntrySeedAuthority(t, store, owner, mdbx.TreeAuthorityV1{
		Authority: mdbx.StorageAuthorityV1{
			Version: 1, ActiveProfile: pending, PendingTargetProfile: &pending, ActiveGenerationID: 1, NextGenerationID: 5,
			Phase: mdbx.StoragePhasePruneGCV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1,
			Cleanup: &mdbx.CleanupV1{Spans: []mdbx.CleanupSpanV1{{Kind: mdbx.CleanupSpanGenerationV1, GenerationID: 4}}},
		},
		LagGenerationID: 2,
		SourceIntent:    &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: carrier},
	})
	before, _ := imageEntryReadEnvelope(t, store)
	view := &imageEntryTestView{current: true}
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "prune-gc carrier refuses OLD: %+v", out)
	logicalMDBXAssert(t, out.Result == selectedSideInvariant, "prune-gc carrier class: %q", out.Result)
	var failure *selectedSideFailure
	logicalMDBXAssert(t, errors.As(out.Err, &failure) && failure != nil && failure.result == selectedSideInvariant, "prune-gc carrier planner refusal: %v", out.Err)
	logicalMDBXAssert(t, view.protects == 0 && view.releases == 0, "prune-gc carrier refuses before the guard: %d/%d", view.protects, view.releases)
	after, _ := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, reflect.DeepEqual(before, after), "prune-gc carrier wrote nothing")
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open after prune-gc carrier refusal")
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

// TestImageEntryRestartCarrierVerificationRefusesIntegrity verifies the restart carrier rules:
// a non-replacement checkpoint without a carrier, a corrupt carrier, a carrier conflicting with
// the persisted checkpoint intent and a replacement carrier refuse canonical integrity with zero
// writes (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryRestartCarrierVerificationRefusesIntegrity(t *testing.T) {
	pruned := imageEntryIntent(mdbx.StorageProfilePrunedV1)
	other := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	otherBytes, err := other.Encode()
	logicalMDBXMust2(otherBytes, err)
	replacement := testValidImageSourceIntent(mdbx.StorageProfileArchiveV1, true, ImageReplacementEconomyV1)
	replacementBytes, err := replacement.Encode()
	logicalMDBXMust2(replacementBytes, err)

	for _, c := range []struct {
		name     string
		intent   ImageSourceIntentV1
		carrier  *mdbx.TreeSourceIntentV1
		declared bool
	}{
		{"carrier-absent-nonreplacement", pruned, nil, false},
		{"corrupt-carrier", pruned, &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: []byte("corrupt")}, false},
		{"conflicting-carrier", pruned, &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: otherBytes}, false},
		{"replacement-carrier", replacement, &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: replacementBytes}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			store, owner := imageEntryNewStore(t)
			imageEntrySeedAuthority(t, store, owner, imageEntryRestartEnvelope(t, c.intent, c.carrier))
			before, _ := imageEntryReadEnvelope(t, store)
			view := &imageEntryTestView{current: true}
			limits := imageEntryLimits()
			limits.HasOuterOwner = c.declared
			out := NewImageEntryOwnerV1(view, limits).EnterImageTargetMDBX(context.Background(), store, owner, c.intent)
			logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "%s refuses OLD: %+v", c.name, out)
			logicalMDBXAssert(t, out.Result == selectedSideIntegrity, "%s class: %q", c.name, out.Result)
			logicalMDBXAssert(t, out.Err != nil, "%s keeps its error: %+v", c.name, out)
			logicalMDBXAssert(t, out.Session == nil, "%s mints no session", c.name)
			after, _ := imageEntryReadEnvelope(t, store)
			logicalMDBXAssert(t, reflect.DeepEqual(before, after), "%s wrote nothing", c.name)
			logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open")
		})
	}
}

// TestImageEntryRestartCheckpointRoleMismatchRefusesIntegrity refuses a restart whose persisted
// checkpoint destination roles disagree with the envelope roles: the checkpoint-match guard
// latches canonical integrity before the resume (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryRestartCheckpointRoleMismatchRefusesIntegrity(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	carrier, err := intent.Encode()
	logicalMDBXMust2(carrier, err)
	q := uint64(0)
	cp := testValidCheckpoint(intent, mdbx.TreeProgressPartialV1, false, &q)
	cp.Destination.TargetLagID = 5
	payload, err := cp.Encode()
	logicalMDBXMust2(payload, err)
	imageEntrySeedAuthority(t, store, owner, mdbx.TreeAuthorityV1{
		Authority: mdbx.StorageAuthorityV1{
			Version: 1, ActiveProfile: intent.Profile, ActiveGenerationID: 1, NextGenerationID: 5,
			Phase: mdbx.StoragePhaseReplayV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1,
			Replay: &mdbx.ReplayV1{TargetProfile: intent.Profile, TargetGenerationID: 3, Target: intent.Target},
		},
		LagGenerationID: 2, TargetLagGenerationID: 4, SourceKind: mdbx.TreeSourceImageV1,
		Progress:     mdbx.TreeProgressV1{Kind: mdbx.TreeProgressPartialV1, Payload: payload},
		SourceIntent: &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: carrier},
	})
	before, _ := imageEntryReadEnvelope(t, store)
	view := &imageEntryTestView{current: true}
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "role-mismatch restart refuses OLD: %+v", out)
	logicalMDBXAssert(t, out.Result == selectedSideIntegrity, "role-mismatch restart class: %q (Err=%v)", out.Result, out.Err)
	logicalMDBXAssert(t, view.protects == 0, "role-mismatch restart refuses before the guard: %d", view.protects)
	after, _ := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, reflect.DeepEqual(before, after), "role-mismatch restart wrote nothing")
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open after role-mismatch restart")
}

// TestImageEntryRestartOwnerCheckUsesPersistedModeRefusesIntegrity refuses a restart whose outer
// intent replacement mode disagrees with the persisted checkpoint mode while the declaration
// matches the persisted mode: the persisted checkpoint intent conflict latches canonical
// integrity, not the declaration route (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryRestartOwnerCheckUsesPersistedModeRefusesIntegrity(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	plain := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	carrier, err := plain.Encode()
	logicalMDBXMust2(carrier, err)
	imageEntrySeedAuthority(t, store, owner, imageEntryRestartEnvelope(t, plain, &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: carrier}))
	before, _ := imageEntryReadEnvelope(t, store)
	differing := plain
	differing.Replacement = true
	differing.ReplacementMode = ImageReplacementEconomyV1
	view := &imageEntryTestView{current: true}
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, differing)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "persisted-mode restart refuses OLD: %+v", out)
	logicalMDBXAssert(t, out.Result == selectedSideIntegrity, "persisted-mode restart class: %q (Err=%v)", out.Result, out.Err)
	logicalMDBXAssert(t, view.protects == 0, "persisted-mode restart refuses before the guard: %d", view.protects)
	after, _ := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, reflect.DeepEqual(before, after), "persisted-mode restart wrote nothing")
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open after persisted-mode restart")
}

// TestImageEntryRestartOwnerCheckPrecedesCheckpointMatch refuses a restart whose declaration
// disagrees with the persisted replacement mode while the checkpoint roles also disagree: the
// declaration route wins with recovery_artifact before the checkpoint-match guard
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryRestartOwnerCheckPrecedesCheckpointMatch(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	replacement := testValidImageSourceIntent(mdbx.StorageProfileArchiveV1, true, ImageReplacementEconomyV1)
	q := uint64(0)
	cp := testValidCheckpoint(replacement, mdbx.TreeProgressPartialV1, false, &q)
	cp.Destination.TargetLagID = 5
	payload, err := cp.Encode()
	logicalMDBXMust2(payload, err)
	imageEntrySeedAuthority(t, store, owner, mdbx.TreeAuthorityV1{
		Authority: mdbx.StorageAuthorityV1{
			Version: 1, ActiveProfile: replacement.Profile, ActiveGenerationID: 1, NextGenerationID: 5,
			Phase: mdbx.StoragePhaseReplayV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1,
			Replay: &mdbx.ReplayV1{TargetProfile: replacement.Profile, TargetGenerationID: 3, Target: replacement.Target},
		},
		LagGenerationID: 2, TargetLagGenerationID: 4, SourceKind: mdbx.TreeSourceImageV1,
		Progress: mdbx.TreeProgressV1{Kind: mdbx.TreeProgressPartialV1, Payload: payload},
	})
	before, _ := imageEntryReadEnvelope(t, store)
	plain := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	view := &imageEntryTestView{current: true}
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, plain)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "owner-check-first restart refuses OLD: %+v", out)
	logicalMDBXAssert(t, out.Result == replayEntryRecovery, "owner-check-first restart class: %q (Err=%v)", out.Result, out.Err)
	logicalMDBXAssert(t, view.protects == 0, "owner-check-first restart refuses before the guard: %d", view.protects)
	after, _ := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, reflect.DeepEqual(before, after), "owner-check-first restart wrote nothing")
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open after owner-check-first restart")
}

// TestImageEntryRetryPendingProfileMismatchRefuses refuses a retry whose retained carrier
// profile disagrees with the persisted pending target profile: the envelope law rejects the
// mismatch with zero writes.
func TestImageEntryRetryPendingProfileMismatchRefuses(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	seed := imageEntryRetryEnvelope(intent, 3)
	pruned := mdbx.StorageProfilePrunedV1
	seed.Authority.PendingTargetProfile = &pruned
	imageEntrySeedAuthority(t, store, owner, seed)
	before, _ := imageEntryReadEnvelope(t, store)
	view := &imageEntryTestView{current: true}
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "profile mismatch refuses OLD: %+v", out)
	logicalMDBXAssert(t, out.Result == selectedSideIntegrity, "profile mismatch class: %q", out.Result)
	logicalMDBXAssert(t, out.Err != nil, "profile mismatch keeps its error: %+v", out)
	logicalMDBXAssert(t, out.Session == nil, "profile mismatch mints no session")
	after, _ := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, reflect.DeepEqual(before, after), "profile mismatch wrote nothing")
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open")
}

// TestImageEntryMintEntrySessionGuards pins the fail-closed mint guards: no session is
// attached for a nil store, an invalid checkpoint or a terminal checkpoint, and a valid
// PARTIAL checkpoint mints one.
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
// context.Canceled maps to LOCAL_CANCELLED, while deadline expiry keeps the default class.
func TestImageEntryRefusalClassCancellation(t *testing.T) {
	logicalMDBXAssert(t, imageEntryRefusalClass(context.Canceled) == imageEntryCancelled, "bare cancellation class: %q", imageEntryRefusalClass(context.Canceled))
	logicalMDBXAssert(t, imageEntryRefusalClass(errors.Join(context.Canceled)) == imageEntryCancelled, "wrapped cancellation class: %q", imageEntryRefusalClass(errors.Join(context.Canceled)))
	logicalMDBXAssert(t, imageEntryRefusalClass(context.DeadlineExceeded) == selectedSideInvariant, "deadline expiry class: %q", imageEntryRefusalClass(context.DeadlineExceeded))
}

// TestImageEntryCancelledContextRefusesBeforeSideEffects refuses an already-cancelled context
// with LOCAL_CANCELLED before holds, transactions, guards or writes
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryCancelledContextRefusesBeforeSideEffects(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	view := &imageEntryTestView{current: true}
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(ctx, store, owner, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "cancelled context refuses OLD: %+v", out)
	logicalMDBXAssert(t, out.Result == imageEntryCancelled, "cancelled context class: %q", out.Result)
	logicalMDBXAssert(t, out.Err != nil, "cancelled context keeps its error: %+v", out)
	logicalMDBXAssert(t, out.Session == nil, "cancelled context mints no session")
	logicalMDBXAssert(t, view.protects == 0, "cancelled context leaves the header guard unacquired: %d", view.protects)
	_, present := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, !present, "cancelled context wrote nothing")
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open")
}

// TestImageEntryCeilingCheckPrecedesCancelledContext refuses a cancelled context entered with an
// unrepresentable ceiling with storage_capacity: the local ceiling check outranks the
// cancellation class (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryCeilingCheckPrecedesCancelledContext(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	view := &imageEntryTestView{current: true}
	out := NewImageEntryOwnerV1(view, &ImageEntryLimitsV1{}).EnterImageTargetMDBX(ctx, store, owner, imageEntryIntent(mdbx.StorageProfileArchiveV1))
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "ceiling-first refuses OLD: %+v", out)
	logicalMDBXAssert(t, out.Result == selectedSideCapacity, "ceiling-first class: %q", out.Result)
	logicalMDBXAssert(t, out.Err != nil, "ceiling-first keeps its error")
	logicalMDBXAssert(t, out.Session == nil, "ceiling-first mints no session")
	logicalMDBXAssert(t, view.protects == 0, "ceiling-first refuses before the guard: %d", view.protects)
	_, present := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, !present, "ceiling-first wrote nothing")
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open")
}

// TestImageEntryNilContextRefusesCancelled confirms a nil context refuses LOCAL_CANCELLED
// before holds or transactions.
func TestImageEntryNilContextRefusesCancelled(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	view := &imageEntryTestView{current: true}
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	var absent context.Context
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(absent, store, owner, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD" && out.Result == imageEntryCancelled && out.Err != nil, "nil context: %+v", out)
	logicalMDBXAssert(t, view.protects == 0, "nil context leaves the header guard unacquired: %d", view.protects)
}

// TestImageEntryInvalidLocalLimitsRefuseCapacity refuses zero, nil and over-bound local
// ceilings with storage_capacity before holds, guards or writes (RUBIN_MEMPOOL_POLICY.md
// Section 6.4.1.8).
func TestImageEntryInvalidLocalLimitsRefuseCapacity(t *testing.T) {
	for _, c := range []struct {
		name   string
		limits *ImageEntryLimitsV1
	}{
		{"zero", &ImageEntryLimitsV1{MaxAuthorityBytes: 0}},
		{"nil", nil},
		{"above-native-bound", &ImageEntryLimitsV1{MaxAuthorityBytes: mdbx.MaxMetadataBytes + 1}},
	} {
		t.Run(c.name, func(t *testing.T) {
			store, owner := imageEntryNewStore(t)
			view := &imageEntryTestView{current: true}
			intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
			out := NewImageEntryOwnerV1(view, c.limits).EnterImageTargetMDBX(context.Background(), store, owner, intent)
			logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "limits %s refuses OLD: %+v", c.name, out)
			logicalMDBXAssert(t, out.Result == selectedSideCapacity, "limits %s class: %q", c.name, out.Result)
			logicalMDBXAssert(t, out.Err != nil, "limits %s keeps its error", c.name)
			logicalMDBXAssert(t, out.Session == nil, "limits %s mints no session", c.name)
			logicalMDBXAssert(t, view.protects == 0, "limits %s leaves the header guard unacquired: %d", c.name, view.protects)
			_, present := imageEntryReadEnvelope(t, store)
			logicalMDBXAssert(t, !present, "limits %s wrote nothing", c.name)
			logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open")
		})
	}
}

// TestImageEntryAuthorityExceedsLocalCeilingRefuses refuses a first install whose encoded
// authority exceeds the local ceiling with storage_capacity and zero writes.
func TestImageEntryAuthorityExceedsLocalCeilingRefuses(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	view := &imageEntryTestView{current: true}
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	limits := &ImageEntryLimitsV1{MaxAuthorityBytes: 100}
	out := NewImageEntryOwnerV1(view, limits).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "ceiling refusal is OLD: %+v", out)
	logicalMDBXAssert(t, out.Result == selectedSideCapacity, "ceiling refusal class: %q", out.Result)
	logicalMDBXAssert(t, out.Err != nil, "ceiling refusal keeps its error: %+v", out)
	logicalMDBXAssert(t, out.Session == nil, "ceiling refusal mints no session")
	logicalMDBXAssert(t, view.protects == 1 && view.releases == 1, "ceiling refusal acquired and released the guard once: %d/%d", view.protects, view.releases)
	_, present := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, !present, "ceiling refusal wrote nothing")
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open")
}

// TestImageEntryForeignDatabaseIDFirstInstallRefusesNativeLaw confirms a first install whose
// intent carries a foreign database refuses at the native binding law with its InvalidInput
// class, zero writes and an open Store, with no GENESIS_REPLAY fallthrough.
func TestImageEntryForeignDatabaseIDFirstInstallRefusesNativeLaw(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	intent.DatabaseID = testHashByte(0x99)
	view := &imageEntryTestView{current: true}
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "foreign database refuses OLD: %+v", out)
	var engine *mdbx.EngineError
	logicalMDBXAssert(t, errors.As(out.Err, &engine) && engine != nil && engine.Class == mdbx.EngineInvalidInput, "foreign database class: %v", out.Err)
	logicalMDBXAssert(t, out.Session == nil, "foreign database mints no session")
	logicalMDBXAssert(t, view.protects == 1 && view.releases == 1, "native admission refused after the guard: %d/%d", view.protects, view.releases)
	_, present := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, !present, "foreign database wrote nothing")
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open")
}

// TestImageEntryConcurrentIndependentStores runs 8 ENTRY attempts against independent Stores
// behind a start barrier: the gate opens only after the 8 goroutines arrive, so the attempts
// overlap, and the 8 Stores commit independently with their own sessions.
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
	var wg sync.WaitGroup
	var ready sync.WaitGroup
	ready.Add(n)
	start := make(chan struct{})
	for i := range worlds {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ready.Done()
			<-start
			results[i] = NewImageEntryOwnerV1(&imageEntryTestView{current: true}, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), worlds[i].store, worlds[i].owner, intent)
		}(i)
	}
	arrived := make(chan struct{})
	go func() { ready.Wait(); close(arrived) }()
	arrivalTimer := time.NewTimer(60 * time.Second)
	defer arrivalTimer.Stop()
	select {
	case <-arrived:
	case <-arrivalTimer.C:
		t.Fatal("concurrent ENTRY goroutines did not all reach the start barrier")
	}
	close(start)
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	timer := time.NewTimer(60 * time.Second)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		t.Fatal("concurrent ENTRY attempts did not complete within the wait")
	}
	for i := range worlds {
		logicalMDBXAssert(t, results[i].CanonicalTruth == "NEW", "store %d committed independently: %+v", i, results[i])
		logicalMDBXAssert(t, results[i].Session != nil && results[i].Session.IsValid(), "store %d minted its own session", i)
		envelope, present := imageEntryReadEnvelope(t, worlds[i].store)
		logicalMDBXAssert(t, present && envelope.Authority.ActiveGenerationID == 1, "store %d has its own envelope", i)
		imageEntryAssertSessionLineage(t, results[i].Session, worlds[i].store, envelope)
		btReservationsReleased(t, worlds[i].owner)
	}
}

// TestImageEntryOuterOwnerDeclarationMismatchRefuses refuses a first install whose
// outer-owner declaration disagrees with the intent's replacement mode in either direction,
// with recovery_artifact before the guard and zero writes (RUBIN_MEMPOOL_POLICY.md Section
// 6.4.1.8).
func TestImageEntryOuterOwnerDeclarationMismatchRefuses(t *testing.T) {
	replacement := testValidImageSourceIntent(mdbx.StorageProfileArchiveV1, true, ImageReplacementEconomyV1)
	plain := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	for _, c := range []struct {
		name     string
		intent   ImageSourceIntentV1
		declared bool
	}{
		{"undeclared-replacement", replacement, false},
		{"declared-nonreplacement", plain, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			store, owner := imageEntryNewStore(t)
			before, _ := imageEntryReadEnvelope(t, store)
			view := &imageEntryTestView{current: true}
			limits := imageEntryLimits()
			limits.HasOuterOwner = c.declared
			out := NewImageEntryOwnerV1(view, limits).EnterImageTargetMDBX(context.Background(), store, owner, c.intent)
			logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "mismatch %s refuses OLD: %+v", c.name, out)
			logicalMDBXAssert(t, out.Result == replayEntryRecovery, "mismatch %s class: %q", c.name, out.Result)
			logicalMDBXAssert(t, out.Err != nil, "mismatch %s keeps its error", c.name)
			logicalMDBXAssert(t, out.Session == nil, "mismatch %s mints no session", c.name)
			logicalMDBXAssert(t, view.protects == 0, "mismatch %s refuses before the guard: %d", c.name, view.protects)
			after, _ := imageEntryReadEnvelope(t, store)
			logicalMDBXAssert(t, reflect.DeepEqual(before, after), "mismatch %s wrote nothing", c.name)
			logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open")
		})
	}
}

// TestImageEntryOuterOwnerCheckPrecedesIntentValidation refuses a first install whose invalid
// intent also disagrees with the outer-owner declaration: the declaration route wins with
// recovery_artifact before intent validation (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryOuterOwnerCheckPrecedesIntentValidation(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	intent.Version = 0
	limits := imageEntryLimits()
	limits.HasOuterOwner = true
	view := &imageEntryTestView{current: true}
	out := NewImageEntryOwnerV1(view, limits).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "owner-check-first install refuses OLD: %+v", out)
	logicalMDBXAssert(t, out.Result == replayEntryRecovery, "owner-check-first install class: %q (Err=%v)", out.Result, out.Err)
	logicalMDBXAssert(t, view.protects == 0, "owner-check-first install refuses before the guard: %d", view.protects)
	_, present := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, !present, "owner-check-first install wrote nothing")
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open")
}

// TestImageEntryRestartOuterOwnerDeclarationMismatchRefuses refuses a restart over a
// replacement store whose outer-owner declaration is false: the persisted replacement intent
// disagrees with the declaration with recovery_artifact and zero writes.
func TestImageEntryRestartOuterOwnerDeclarationMismatchRefuses(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	intent := testValidImageSourceIntent(mdbx.StorageProfileArchiveV1, true, ImageReplacementEconomyV1)
	imageEntrySeedAuthority(t, store, owner, imageEntryRestartEnvelope(t, intent, nil))
	before, _ := imageEntryReadEnvelope(t, store)
	view := &imageEntryTestView{current: true}
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "restart mismatch refuses OLD: %+v", out)
	logicalMDBXAssert(t, out.Result == replayEntryRecovery, "restart mismatch class: %q", out.Result)
	logicalMDBXAssert(t, out.Err != nil, "restart mismatch keeps its error")
	logicalMDBXAssert(t, out.Session == nil, "restart mismatch mints no session")
	logicalMDBXAssert(t, view.protects == 0, "restart mismatch refuses before the guard: %d", view.protects)
	after, _ := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, reflect.DeepEqual(before, after), "restart mismatch wrote nothing")
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open")
}

// TestImageEntryRetryOuterOwnerDeclarationMismatchRefuses refuses a retry whose plain retained
// carrier disagrees with a replacement outer intent declared true: the declaration check runs on
// the carrier mode, so recovery_artifact refuses before the guard with zero writes
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryRetryOuterOwnerDeclarationMismatchRefuses(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	plain := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	imageEntrySeedAuthority(t, store, owner, imageEntryRetryEnvelope(plain, 3))
	before, _ := imageEntryReadEnvelope(t, store)
	replacement := testValidImageSourceIntent(mdbx.StorageProfileArchiveV1, true, ImageReplacementEconomyV1)
	limits := imageEntryLimits()
	limits.HasOuterOwner = true
	view := &imageEntryTestView{current: true}
	out := NewImageEntryOwnerV1(view, limits).EnterImageTargetMDBX(context.Background(), store, owner, replacement)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "retry mismatch refuses OLD: %+v", out)
	logicalMDBXAssert(t, out.Result == replayEntryRecovery, "retry mismatch class: %q", out.Result)
	logicalMDBXAssert(t, out.Err != nil, "retry mismatch keeps its error")
	logicalMDBXAssert(t, out.Session == nil, "retry mismatch mints no session")
	logicalMDBXAssert(t, view.protects == 0, "retry mismatch refuses before the guard: %d", view.protects)
	after, _ := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, reflect.DeepEqual(before, after), "retry mismatch wrote nothing")
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open")
}

// TestImageEntryRetryPersistedReplacementCarrierRefusesIntegrity refuses a post-drain retry whose
// persisted carrier is a replacement intent: the retry route admits non-replacement carriers
// only, so canonical integrity refuses before the guard with zero writes and the Store open
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryRetryPersistedReplacementCarrierRefusesIntegrity(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	intent := testValidImageSourceIntent(mdbx.StorageProfileArchiveV1, true, ImageReplacementEconomyV1)
	imageEntrySeedAuthority(t, store, owner, imageEntryRetryEnvelope(intent, 3))
	before, _ := imageEntryReadEnvelope(t, store)
	limits := imageEntryLimits()
	limits.HasOuterOwner = true
	view := &imageEntryTestView{current: true}
	out := NewImageEntryOwnerV1(view, limits).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "replacement carrier retry refuses OLD: %+v", out)
	logicalMDBXAssert(t, out.Result == selectedSideIntegrity, "replacement carrier retry class: %q", out.Result)
	logicalMDBXAssert(t, out.Err != nil, "replacement carrier retry keeps its error")
	var engine *mdbx.EngineError
	logicalMDBXAssert(t, !errors.As(out.Err, &engine), "replacement carrier retry refuses in the planner before the engine: %v", out.Err)
	logicalMDBXAssert(t, out.Session == nil, "replacement carrier retry mints no session")
	logicalMDBXAssert(t, view.protects == 0 && view.releases == 0, "replacement carrier retry refuses before the guard: %d/%d", view.protects, view.releases)
	after, _ := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, reflect.DeepEqual(before, after), "replacement carrier retry wrote nothing")
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open after replacement carrier retry")
}

// TestImageEntryRetryBelowBaseHeightRefusesRecoveryArtifact refuses a post-drain retry whose
// outer intent declares a tip height below the IMAGE base domain while the retained carrier is
// healthy: the base-height domain precedes the carrier conflict, so the retry refuses with
// recovery_artifact before the guard with zero writes and the Store open
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryRetryBelowBaseHeightRefusesRecoveryArtifact(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	imageEntrySeedAuthority(t, store, owner, imageEntryRetryEnvelope(intent, 3))
	before, _ := imageEntryReadEnvelope(t, store)
	low := intent
	low.Target.TipHeight = ImageMinBaseTipHeightV1 - 1
	view := &imageEntryTestView{current: true}
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, low)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "below-base retry refuses OLD: %+v", out)
	logicalMDBXAssert(t, out.Result == replayEntryRecovery, "below-base retry class: %q", out.Result)
	logicalMDBXAssert(t, out.Err != nil, "below-base retry keeps its error")
	logicalMDBXAssert(t, out.Session == nil, "below-base retry mints no session")
	logicalMDBXAssert(t, view.protects == 0, "below-base retry refuses before the guard: %d", view.protects)
	after, _ := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, reflect.DeepEqual(before, after), "below-base retry wrote nothing")
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open")
}

// TestImageEntryRetryAboveBaseHeightRefusesRecoveryArtifact mirrors the lower bound: a post-drain
// retry whose outer intent declares a tip height above the IMAGE base domain refuses with
// recovery_artifact before the guard with zero writes and the Store open
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryRetryAboveBaseHeightRefusesRecoveryArtifact(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	imageEntrySeedAuthority(t, store, owner, imageEntryRetryEnvelope(intent, 3))
	before, _ := imageEntryReadEnvelope(t, store)
	high := intent
	high.Target.TipHeight = math.MaxUint32 + 1
	view := &imageEntryTestView{current: true}
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, high)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "above-base retry refuses OLD: %+v", out)
	logicalMDBXAssert(t, out.Result == replayEntryRecovery, "above-base retry class: %q", out.Result)
	logicalMDBXAssert(t, out.Err != nil, "above-base retry keeps its error")
	logicalMDBXAssert(t, out.Session == nil, "above-base retry mints no session")
	logicalMDBXAssert(t, view.protects == 0, "above-base retry refuses before the guard: %d", view.protects)
	after, _ := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, reflect.DeepEqual(before, after), "above-base retry wrote nothing")
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open")
}

// TestImageEntryHighTipHeightRefusesRecoveryArtifact refuses a tip height above the IMAGE
// base domain with recovery_artifact before the guard: the base-domain check covers both
// ends, so the high end keeps recovery_artifact instead of the structural intent
// validation class (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryHighTipHeightRefusesRecoveryArtifact(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	intent.Target.TipHeight = math.MaxUint32 + 1
	view := &imageEntryTestView{current: true}
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "high tip refuses OLD: %+v", out)
	logicalMDBXAssert(t, out.Result == replayEntryRecovery, "high tip class: %q", out.Result)
	logicalMDBXAssert(t, out.Err != nil, "high tip keeps its error")
	logicalMDBXAssert(t, out.Session == nil, "high tip mints no session")
	logicalMDBXAssert(t, view.protects == 0, "high tip refuses before the guard: %d", view.protects)
	_, present := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, !present, "high tip wrote nothing")
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open")
}

// TestImageEntryRetryMalformedCarrierBelowBaseTipKeepsIntegrity pins the retry ordering: the
// persisted-carrier integrity zone runs before the base-domain check, so a malformed carrier
// with a low tip refuses canonical integrity (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryRetryMalformedCarrierBelowBaseTipKeepsIntegrity(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	pending := intent.Profile
	imageEntrySeedAuthority(t, store, owner, mdbx.TreeAuthorityV1{
		Authority:       mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: pending, PendingTargetProfile: &pending, ActiveGenerationID: 1, NextGenerationID: 3, Phase: mdbx.StoragePhaseNoneV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1},
		LagGenerationID: 2,
		SourceIntent:    &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: []byte("not-a-canonical-intent")},
	})
	before, _ := imageEntryReadEnvelope(t, store)
	low := intent
	low.Target.TipHeight = ImageMinBaseTipHeightV1 - 1
	view := &imageEntryTestView{current: true}
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, low)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "malformed low-tip retry refuses OLD: %+v", out)
	logicalMDBXAssert(t, out.Result == selectedSideIntegrity, "malformed low-tip retry class: %q", out.Result)
	logicalMDBXAssert(t, out.Err != nil, "malformed low-tip retry keeps its error")
	logicalMDBXAssert(t, out.Session == nil, "malformed low-tip retry mints no session")
	logicalMDBXAssert(t, view.protects == 0, "malformed low-tip retry refuses before the guard: %d", view.protects)
	after, _ := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, reflect.DeepEqual(before, after), "malformed low-tip retry wrote nothing")
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open")
}

// TestImageEntryRetryConflictingCarrierRefusesIntegrity seeds a post-drain retry whose retained
// carrier differs from the outer intent only in a non-profile field, so the pending target
// profile still matches and the failure is not the envelope-encode path: the carrier conflict
// refuses canonical integrity before the guard with zero writes (RUBIN_MEMPOOL_POLICY.md Section
// 6.4.1.8).
func TestImageEntryRetryConflictingCarrierRefusesIntegrity(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	imageEntrySeedAuthority(t, store, owner, imageEntryRetryEnvelope(intent, 3))
	before, _ := imageEntryReadEnvelope(t, store)
	conflicting := intent
	conflicting.Context.LawPinDigest = testHashByte(0x45)
	view := &imageEntryTestView{current: true}
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, conflicting)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "conflicting carrier refuses OLD: %+v", out)
	logicalMDBXAssert(t, out.Result == selectedSideIntegrity, "conflicting carrier class: %q", out.Result)
	logicalMDBXAssert(t, out.Err != nil, "conflicting carrier keeps its error")
	logicalMDBXAssert(t, out.Session == nil, "conflicting carrier mints no session")
	logicalMDBXAssert(t, view.protects == 0 && view.releases == 0, "conflicting carrier refuses before the guard: %d/%d", view.protects, view.releases)
	after, _ := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, reflect.DeepEqual(before, after), "conflicting carrier wrote nothing")
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open")
}

// TestImageEntryRetryConflictPrecedesExhaustion pins the retry refusal order: with a conflicting
// retained carrier and an exhausted generation sequence, the carrier conflict refuses canonical
// integrity ahead of the sequence exhaustion (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryRetryConflictPrecedesExhaustion(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	imageEntrySeedAuthority(t, store, owner, imageEntryRetryEnvelope(intent, math.MaxUint64))
	before, _ := imageEntryReadEnvelope(t, store)
	conflicting := intent
	conflicting.Context.LawPinDigest = testHashByte(0x45)
	view := &imageEntryTestView{current: true}
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, conflicting)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "conflict plus exhaustion refuses OLD: %+v", out)
	logicalMDBXAssert(t, out.Result == selectedSideIntegrity, "carrier conflict precedes exhaustion: %q", out.Result)
	logicalMDBXAssert(t, out.Err != nil, "conflict plus exhaustion keeps its error")
	logicalMDBXAssert(t, out.Session == nil, "conflict plus exhaustion mints no session")
	logicalMDBXAssert(t, view.protects == 0 && view.releases == 0, "carrier conflict refuses before the guard: %d/%d", view.protects, view.releases)
	after, _ := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, reflect.DeepEqual(before, after), "conflict plus exhaustion wrote nothing")
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open")
}

// TestImageEntryRetryConflictPrecedesStaleGuard pins the retry refusal order: a conflicting
// retained carrier refuses canonical integrity ahead of the stale header-view guard, with the
// guard left unacquired (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryRetryConflictPrecedesStaleGuard(t *testing.T) {
	store, reservations := imageEntryNewStore(t)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	imageEntrySeedAuthority(t, store, reservations, imageEntryRetryEnvelope(intent, 3))
	before, _ := imageEntryReadEnvelope(t, store)
	conflicting := intent
	conflicting.Context.LawPinDigest = testHashByte(0x45)
	view := &imageEntryTestView{current: false}
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, reservations, conflicting)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "conflicting carrier on stale guard refuses OLD: %+v", out)
	logicalMDBXAssert(t, out.Result == selectedSideIntegrity, "conflicting carrier on stale guard class: %q", out.Result)
	logicalMDBXAssert(t, out.Result != replayEntryStale, "conflicting carrier is not the stale class: %q", out.Result)
	logicalMDBXAssert(t, out.Err != nil, "conflicting carrier on stale guard keeps its error: %+v", out)
	logicalMDBXAssert(t, out.Session == nil, "conflicting carrier on stale guard mints no session")
	logicalMDBXAssert(t, view.protects == 0 && view.releases == 0, "conflicting carrier refuses before the stale guard: %d/%d", view.protects, view.releases)
	after, _ := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, reflect.DeepEqual(before, after), "conflicting carrier on stale guard wrote nothing")
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open")
}

// TestImageEntryRetryConflictPrecedesCancelAfterGuard pins the retry refusal order: a conflicting
// retained carrier refuses canonical integrity ahead of a cancellation seen after a current
// ProtectV1, with the guard left unacquired (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryRetryConflictPrecedesCancelAfterGuard(t *testing.T) {
	store, reservations := imageEntryNewStore(t)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	imageEntrySeedAuthority(t, store, reservations, imageEntryRetryEnvelope(intent, 3))
	before, _ := imageEntryReadEnvelope(t, store)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	conflicting := intent
	conflicting.Context.LawPinDigest = testHashByte(0x45)
	view := &imageEntryProtectCancellingView{version: 7, cancel: cancel}
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(ctx, store, reservations, conflicting)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "conflicting carrier with cancel after guard refuses OLD: %+v", out)
	logicalMDBXAssert(t, out.Result == selectedSideIntegrity, "conflicting carrier with cancel after guard class: %q", out.Result)
	logicalMDBXAssert(t, out.Result != imageEntryCancelled, "conflicting carrier is not the cancellation class: %q", out.Result)
	logicalMDBXAssert(t, out.Err != nil, "conflicting carrier with cancel after guard keeps its error: %+v", out)
	logicalMDBXAssert(t, out.Session == nil, "conflicting carrier with cancel after guard mints no session")
	logicalMDBXAssert(t, view.protects == 0, "conflicting carrier refuses before the guard acquisition: %d", view.protects)
	after, _ := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, reflect.DeepEqual(before, after), "conflicting carrier with cancel after guard wrote nothing")
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open")
}

// imageEntryBaseDomainIntent returns a valid intent whose tip height is exactly the first
// height of the IMAGE base domain (H = 15120, b(H) = 0).
func imageEntryBaseDomainIntent() ImageSourceIntentV1 {
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	intent.Target.TipHeight = ImageMinBaseTipHeightV1
	intent.Base = ImageBaseV1{Height: 0, BlockHash: intent.Context.GenesisHash, UTXORoot: canonicalUTXORoot(nil)}
	return intent
}

// TestImageEntryTipHeightBaseBoundaryAccepts accepts a first install at the first height of
// the IMAGE base domain (H = 15120): the base domain starts there (RUBIN_MEMPOOL_POLICY.md
// Section 6.4.1.8).
func TestImageEntryTipHeightBaseBoundaryAccepts(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	view := &imageEntryTestView{current: true}
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, imageEntryBaseDomainIntent())
	logicalMDBXAssert(t, out.CanonicalTruth == "NEW" && out.Err == nil, "base-domain boundary commits: %+v", out)
	logicalMDBXAssert(t, out.Session != nil && out.Session.IsValid(), "base-domain boundary mints a live session")
	logicalMDBXAssert(t, view.protects == 1 && view.releases == 1, "boundary guard acquired and released once: %d/%d", view.protects, view.releases)
	envelope, present := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, present && envelope.Authority.Replay != nil && envelope.Authority.Replay.Target.TipHeight == ImageMinBaseTipHeightV1, "boundary target carried: %+v", envelope)
}

// TestImageEntryRetryNextGenExhaustionBoundary refuses a retry whose persisted
// NextGenerationID is MaxUint64-1 with the sequence-exhaustion class after the guard: the two
// target allocations plus the next increment cannot succeed (RUBIN_MEMPOOL_POLICY.md Section
// 6.4.1.8).
func TestImageEntryRetryNextGenExhaustionBoundary(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	imageEntrySeedAuthority(t, store, owner, imageEntryRetryEnvelope(intent, math.MaxUint64-1))
	before, _ := imageEntryReadEnvelope(t, store)
	view := &imageEntryTestView{current: true}
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "boundary exhaustion refuses OLD: %+v", out)
	logicalMDBXAssert(t, out.Result == selectedSideInvariant, "boundary exhaustion class: %q", out.Result)
	logicalMDBXAssert(t, out.Err != nil, "boundary exhaustion keeps its error")
	logicalMDBXAssert(t, out.Session == nil, "boundary exhaustion mints no session")
	logicalMDBXAssert(t, view.protects == 1 && view.releases == 1, "boundary exhaustion refuses after the guard: %d/%d", view.protects, view.releases)
	after, _ := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, reflect.DeepEqual(before, after), "boundary exhaustion wrote nothing")
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open")
}

// TestImageEntryRetryNextGenBelowExhaustionBoundary commits a retry whose persisted
// NextGenerationID is MaxUint64-2: the producer exhaustion check does not trigger there, the
// retry allocates target IDs MaxUint64-2 and MaxUint64-1 and advances the sequence to
// MaxUint64 without wrapping (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryRetryNextGenBelowExhaustionBoundary(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	imageEntrySeedAuthority(t, store, owner, imageEntryRetryEnvelope(intent, math.MaxUint64-2))
	before, _ := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, before.Authority.NextGenerationID == math.MaxUint64-2, "preimage seeded: %+v", before)
	view := &imageEntryTestView{current: true}
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "NEW" && out.Err == nil, "below-boundary retry commits: %+v", out)
	logicalMDBXAssert(t, out.Session != nil && out.Session.IsValid(), "below-boundary retry mints a live session")
	logicalMDBXAssert(t, view.protects == 1 && view.releases == 1, "below-boundary guard acquired and released once: %d/%d", view.protects, view.releases)
	envelope, _ := imageEntryReadEnvelope(t, store)
	a := envelope.Authority
	logicalMDBXAssert(t, a.Replay != nil && a.Replay.TargetGenerationID == math.MaxUint64-2 && envelope.TargetLagGenerationID == math.MaxUint64-1, "below-boundary retry allocates the persisted pair: %+v", envelope)
	logicalMDBXAssert(t, a.NextGenerationID == math.MaxUint64, "below-boundary retry advances next to MaxUint64: %+v", envelope)
	for _, gen := range []uint64{math.MaxUint64 - 2, math.MaxUint64 - 1} {
		value, present := imageEntryCounter(t, store, gen)
		logicalMDBXAssert(t, present && isZeroBytes(value), "below-boundary retry writes the target zero counter pair gen %d: %x", gen, value)
	}
}

// TestImageEntryCeilingBoundary accepts an encoded authority whose length equals the local
// ceiling and refuses one byte above it with storage_capacity after the guard.
func TestImageEntryCeilingBoundary(t *testing.T) {
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	store, owner := imageEntryNewStore(t)
	first := NewImageEntryOwnerV1(&imageEntryTestView{current: true}, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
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
	exactLimits := &ImageEntryLimitsV1{MaxAuthorityBytes: ceiling}
	out := NewImageEntryOwnerV1(&imageEntryTestView{current: true}, exactLimits).EnterImageTargetMDBX(context.Background(), exact, exactOwner, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "NEW" && out.Err == nil, "ceiling-equal install commits: %+v", out)

	over, overOwner := imageEntryNewStore(t)
	before, _ := imageEntryReadEnvelope(t, over)
	view := &imageEntryTestView{current: true}
	overLimits := &ImageEntryLimitsV1{MaxAuthorityBytes: ceiling - 1}
	out = NewImageEntryOwnerV1(view, overLimits).EnterImageTargetMDBX(context.Background(), over, overOwner, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "ceiling-plus-one refuses OLD: %+v", out)
	logicalMDBXAssert(t, out.Result == selectedSideCapacity, "ceiling-plus-one class: %q", out.Result)
	logicalMDBXAssert(t, out.Err != nil, "ceiling-plus-one keeps its error")
	logicalMDBXAssert(t, out.Session == nil, "ceiling-plus-one mints no session")
	logicalMDBXAssert(t, view.protects == 1 && view.releases == 1, "ceiling-plus-one refuses after the guard: %d/%d", view.protects, view.releases)
	after, _ := imageEntryReadEnvelope(t, over)
	logicalMDBXAssert(t, reflect.DeepEqual(before, after), "ceiling-plus-one wrote nothing")
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "probe store remains open")
}

// TestImageEntryRetryActiveIDsPreserved commits a post-drain retry over a persisted envelope
// whose active IDs are 7/8: the retry keeps those active IDs, allocates the persisted next
// pair 9/10 and its checkpoint matches the committed tree (RUBIN_MEMPOOL_POLICY.md Section
// 6.4.1.8).
func TestImageEntryRetryActiveIDsPreserved(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	carrier, err := intent.Encode()
	logicalMDBXMust2(carrier, err)
	pending := intent.Profile
	imageEntrySeedAuthority(t, store, owner, mdbx.TreeAuthorityV1{
		Authority: mdbx.StorageAuthorityV1{
			Version: 1, ActiveProfile: intent.Profile, PendingTargetProfile: &pending,
			ActiveGenerationID: 7, NextGenerationID: 9,
			Phase: mdbx.StoragePhaseNoneV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1,
		},
		LagGenerationID: 8,
		SourceIntent:    &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: carrier},
	})
	view := &imageEntryTestView{current: true}
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "NEW", "active-7/8 retry commits: %+v", out)
	logicalMDBXAssert(t, out.Err == nil && out.Session != nil && out.Session.IsValid(), "active-7/8 retry mints a live session: %+v", out)
	envelope, _ := imageEntryReadEnvelope(t, store)
	a := envelope.Authority
	logicalMDBXAssert(t, a.ActiveGenerationID == 7 && envelope.LagGenerationID == 8, "retry keeps active IDs 7/8: %+v", envelope)
	logicalMDBXAssert(t, a.Replay != nil && a.Replay.TargetGenerationID == 9 && envelope.TargetLagGenerationID == 10 && a.NextGenerationID == 11, "retry allocates the persisted next pair 9/10: %+v", envelope)
	cp, derr := DecodeImageCheckpointV1(envelope.Progress.Payload)
	logicalMDBXAssert(t, derr == nil, "decode committed checkpoint: %v", derr)
	logicalMDBXAssert(t, cp.Destination.ActiveCurrentID == 7 && cp.Destination.ActiveLagID == 8 && cp.Destination.TargetCurrentID == 9 && cp.Destination.TargetLagID == 10, "checkpoint destination matches the tree: %+v", cp.Destination)
	imageEntryAssertSessionLineage(t, out.Session, store, envelope)
	for _, gen := range []uint64{9, 10} {
		value, present := imageEntryCounter(t, store, gen)
		logicalMDBXAssert(t, present && isZeroBytes(value), "retry writes the target zero counter pair gen %d: %x", gen, value)
	}
}

// TestImageEntryProtectVersionArgument confirms ProtectV1 receives the entry-time captured
// header-view version, not zero.
func TestImageEntryProtectVersionArgument(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	view := &imageEntryTestView{current: true, version: 0xDEADBEEF}
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "NEW", "versioned guard install: %+v", out)
	logicalMDBXAssert(t, view.protectArg == 0xDEADBEEF, "ProtectV1 argument is the captured version: %d", view.protectArg)
}

// TestImageEntryReleaseExactlyOnce confirms one ProtectV1 release call per attempt on the
// clean-commit and the stale-guard refusal paths.
func TestImageEntryReleaseExactlyOnce(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	view := &imageEntryTestView{current: true}
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "NEW", "clean commit: %+v", out)
	logicalMDBXAssert(t, view.protects == 1 && view.rawReleases == 1, "clean path releases exactly once: %d/%d", view.protects, view.rawReleases)

	refusing, refusingOwner := imageEntryNewStore(t)
	stale := &imageEntryTestView{current: false}
	out = NewImageEntryOwnerV1(stale, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), refusing, refusingOwner, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD" && out.Result == replayEntryStale, "stale refusal: %+v", out)
	logicalMDBXAssert(t, stale.protects == 1 && stale.rawReleases == 1, "refusal path releases exactly once: %d/%d", stale.protects, stale.rawReleases)
}

// TestImageEntryPrecommitStageClassMapping pins the definite-precommit mapping: an integrity
// or invariant class stands and the listed capacity, stale and cancelled classes become
// LOCAL_PERSISTENCE_ERROR(precommit). No fixture scenario reaches
// UpdateStageWriteStartedDefinitelyPrecommit today because the write-begin fault fails at
// begin, so the mapping is pinned here.
func TestImageEntryPrecommitStageClassMapping(t *testing.T) {
	logicalMDBXAssert(t, imageEntryPrecommitClass(selectedSideIntegrity) == selectedSideIntegrity, "integrity kept at precommit: %q", imageEntryPrecommitClass(selectedSideIntegrity))
	logicalMDBXAssert(t, imageEntryPrecommitClass(selectedSideInvariant) == selectedSideInvariant, "invariant kept at precommit: %q", imageEntryPrecommitClass(selectedSideInvariant))
	logicalMDBXAssert(t, imageEntryPrecommitClass(selectedSideCapacity) == selectedSidePrecommit, "capacity becomes precommit: %q", imageEntryPrecommitClass(selectedSideCapacity))
	logicalMDBXAssert(t, imageEntryPrecommitClass(replayEntryStale) == selectedSidePrecommit, "stale becomes precommit: %q", imageEntryPrecommitClass(replayEntryStale))
	logicalMDBXAssert(t, imageEntryPrecommitClass(imageEntryCancelled) == selectedSidePrecommit, "cancelled becomes precommit: %q", imageEntryPrecommitClass(imageEntryCancelled))
}

// TestImageEntryProjectEntryPrecommitBranch pins the projection branch for a definite
// precommit failure: the outcome keeps the listed integrity and invariant classes and maps
// the listed capacity class to LOCAL_PERSISTENCE_ERROR(precommit). No fixture scenario
// reaches UpdateStageWriteStartedDefinitelyPrecommit, so the branch is pinned here
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryProjectEntryPrecommitBranch(t *testing.T) {
	owner := &ImageEntryOwnerV1{}
	for _, c := range []struct {
		name string
		in   string
		want string
	}{
		{"capacity", selectedSideCapacity, selectedSidePrecommit},
		{"integrity-kept", selectedSideIntegrity, selectedSideIntegrity},
		{"invariant-kept", selectedSideInvariant, selectedSideInvariant},
	} {
		out := owner.projectEntry(ImageEntryOutcomeV1{
			Truth: mdbx.CommitTruthOld, Stage: mdbx.UpdateStageWriteStartedDefinitelyPrecommit,
			Err: errors.New("write failure"), Result: c.in,
		}, &imageEntryCall{})
		logicalMDBXAssert(t, out.Result == c.want && out.CanonicalTruth == "OLD", "precommit branch %s: %q", c.name, out.Result)
	}
}

// TestImageEntryCrossedPersistenceClassMapping pins the crossing projection: OLD, NEW and
// UNKNOWN truths map to their exact TERMINAL_PERSISTENCE classes.
func TestImageEntryCrossedPersistenceClassMapping(t *testing.T) {
	logicalMDBXAssert(t, imageEntryCrossedPersistence(mdbx.CommitTruthOld) == "TERMINAL_PERSISTENCE(old)", "crossed old class: %q", imageEntryCrossedPersistence(mdbx.CommitTruthOld))
	logicalMDBXAssert(t, imageEntryCrossedPersistence(mdbx.CommitTruthNew) == "TERMINAL_PERSISTENCE(new)", "crossed new class: %q", imageEntryCrossedPersistence(mdbx.CommitTruthNew))
	logicalMDBXAssert(t, imageEntryCrossedPersistence(mdbx.CommitTruthUnknown) == "TERMINAL_PERSISTENCE(neither_or_unreadable)", "crossed unknown class: %q", imageEntryCrossedPersistence(mdbx.CommitTruthUnknown))
}

// TestImageEntryEngineRefusalClassMapping pins the native engine-class mapping: capacity,
// positive integrity damage and the exact transient storage suffixes; other classes keep the
// default invariant.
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
		{mdbx.EngineStateMismatch, selectedSideInvariant},
		{mdbx.EngineLocalInvariant, selectedSideInvariant},
	} {
		logicalMDBXAssert(t, imageEntryRefusalClass(&mdbx.EngineError{Class: c.class}) == c.want, "engine %s class: %q", c.class, imageEntryRefusalClass(&mdbx.EngineError{Class: c.class}))
	}
}

// TestImageEntryPreGenesisBindingEncoding pins the PRE_GENESIS binding encoding: the typed
// RootBindingV1 encoder produces the 133-byte format (version 1, database ID, commitment 1,
// chain ID, genesis hash, PreGenesis endpoint, empty-domain digest, empty top, full-history
// assurance) and refuses a zero database ID.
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
	_, err := (&imageEntryCall{intent: ImageSourceIntentV1{}}).firstInstall()
	var failure *selectedSideFailure
	logicalMDBXAssert(t, errors.As(err, &failure) && failure != nil && failure.result == selectedSideInvariant, "binding refusal class: %v", err)
}

// TestImageEntryPlannerBranchCancellationPoll pins the cancellation-poll result cases: a context cancelled
// after the entry context check and before the planner is first seen by the prologue poll,
// returning LOCAL_CANCELLED ahead of the branch refusal with zero ProtectV1 calls, an unchanged
// Store and zero writes (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8). The listed cases cover the
// first-install branch and the four present-authority illegal-phase branches.
func TestImageEntryPlannerBranchCancellationPoll(t *testing.T) {
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	lowTip := intent
	lowTip.Target.TipHeight = ImageMinBaseTipHeightV1 - 1
	pending := intent.Profile
	p1 := mdbx.AuthorityPointV1{Height: 1, BlockHash: testHashByte(0xd1)}
	p2 := mdbx.AuthorityPointV1{Height: 2, BlockHash: testHashByte(0xd2)}
	noneStable := mdbx.TreeAuthorityV1{Authority: mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: pending, ActiveGenerationID: 1, NextGenerationID: 5, Phase: mdbx.StoragePhaseNoneV1, Lifecycle: mdbx.StorageLifecycleStableV1}, LagGenerationID: 2}
	pruneGC := mdbx.TreeAuthorityV1{Authority: mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: pending, PendingTargetProfile: &pending, ActiveGenerationID: 1, NextGenerationID: 5, Phase: mdbx.StoragePhasePruneGCV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1, Cleanup: &mdbx.CleanupV1{Spans: []mdbx.CleanupSpanV1{{Kind: mdbx.CleanupSpanGenerationV1, GenerationID: 4}}}}, LagGenerationID: 2}
	genesisCursor := mdbx.ReplayV1{TargetProfile: intent.Profile, TargetGenerationID: 3, Target: intent.Target, Cursor: mdbx.ReplayCursorV1{Kind: mdbx.ReplayCursorPreGenesisV1}}
	genesisReplay := mdbx.TreeAuthorityV1{Authority: mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: pending, ActiveGenerationID: 1, NextGenerationID: 5, Phase: mdbx.StoragePhaseReplayV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1, Replay: &genesisCursor}, LagGenerationID: 2, TargetLagGenerationID: 4, SourceKind: mdbx.TreeSourceGenesisReplayV1}
	ordinary := mdbx.TreeAuthorityV1{Authority: mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: pending, ActiveGenerationID: 1, NextGenerationID: 4, Phase: mdbx.StoragePhaseOrdinaryApplyV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1, Ordinary: &mdbx.OrdinaryApplyV1{Stage: mdbx.OrdinaryStageConnectV1, Target: p2, NewSuffix: []mdbx.AuthorityPointV1{p1, p2}, CapturedSelectedSide: &mdbx.SelectedSideV1{GenerationID: 3, TipHeight: 2, TipHash: p2.BlockHash, CumulativeChainwork: testWork40(1), RowCount: 2, LogicalBytes: 2}}}, LagGenerationID: 2}

	for _, c := range []struct {
		name     string
		seeded   bool
		envelope mdbx.TreeAuthorityV1
		entry    ImageSourceIntentV1
	}{
		{"exact-empty-first-install-no-outer-intent", false, mdbx.TreeAuthorityV1{}, lowTip},
		{"none-stable", true, noneStable, intent},
		{"prune-gc-no-carrier", true, pruneGC, intent},
		{"genesis-replay", true, genesisReplay, intent},
		{"ordinary-apply", true, ordinary, intent},
	} {
		t.Run(c.name, func(t *testing.T) {
			store, reservations := imageEntryNewStore(t)
			if c.seeded {
				imageEntrySeedAuthority(t, store, reservations, c.envelope)
			}
			before, present := imageEntryReadEnvelope(t, store)
			logicalMDBXAssert(t, present == c.seeded, "%s seed state: present=%t", c.name, present)
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			view := &imageEntryPrePlannerCancellingView{version: 7, cancel: cancel}
			out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(ctx, store, reservations, c.entry)
			logicalMDBXAssert(t, out.Result == imageEntryCancelled, "%s prologue poll class: %q", c.name, out.Result)
			logicalMDBXAssert(t, out.Result != replayEntryRecovery, "%s prologue poll is not recovery_artifact: %q", c.name, out.Result)
			logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "%s prologue poll refuses OLD: %+v", c.name, out)
			logicalMDBXAssert(t, out.Err != nil, "%s prologue poll keeps its error: %+v", c.name, out)
			logicalMDBXAssert(t, out.Session == nil, "%s prologue poll mints no session", c.name)
			logicalMDBXAssert(t, view.protects == 0, "%s prologue poll leaves the guard unacquired: %d", c.name, view.protects)
			after, afterPresent := imageEntryReadEnvelope(t, store)
			logicalMDBXAssert(t, afterPresent == present && reflect.DeepEqual(before, after), "%s prologue poll wrote nothing", c.name)
			logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open after %s", c.name)
		})
	}
}

// TestImageEntryFirstInstallCancellationDuringProtectPrecedesCeilingRefusal pins the first-install cancellation order:
// on first-install, a cancellation raised during a current ProtectV1 is seen by the post-guard
// poll ahead of the encoded-authority ceiling refusal (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryFirstInstallCancellationDuringProtectPrecedesCeilingRefusal(t *testing.T) {
	store, reservations := imageEntryNewStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	view := &imageEntryProtectCancellingView{version: 7, cancel: cancel}
	limits := &ImageEntryLimitsV1{MaxAuthorityBytes: 100}
	out := NewImageEntryOwnerV1(view, limits).EnterImageTargetMDBX(ctx, store, reservations, imageEntryIntent(mdbx.StorageProfileArchiveV1))
	logicalMDBXAssert(t, out.Result == imageEntryCancelled, "cancel during protect class: %q", out.Result)
	logicalMDBXAssert(t, out.Result != selectedSideCapacity, "cancel during protect is not storage_capacity: %q", out.Result)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "cancel during protect refuses OLD: %+v", out)
	logicalMDBXAssert(t, out.Err != nil, "cancel during protect keeps its error: %+v", out)
	logicalMDBXAssert(t, out.Session == nil, "cancel during protect mints no session")
	logicalMDBXAssert(t, view.protects == 1 && view.releases == 1, "guard acquired and released once: %d/%d", view.protects, view.releases)
	_, present := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, !present, "cancel during protect wrote nothing")
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open")
}

// TestImageEntryRetryNilReleasePrecedesExhaustion pins the retry refusal order: a nil
// ProtectV1 release refuses with TERMINAL_LOCAL_INVARIANT(evidence) ahead of generation-sequence
// exhaustion on the same exhausted retry input (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryRetryNilReleasePrecedesExhaustion(t *testing.T) {
	store, reservations := imageEntryNewStore(t)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	imageEntrySeedAuthority(t, store, reservations, imageEntryRetryEnvelope(intent, math.MaxUint64-1))
	before, _ := imageEntryReadEnvelope(t, store)
	view := &imageEntryNilReleaseView{}
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, reservations, intent)
	logicalMDBXAssert(t, out.Result == selectedSideInvariant, "nil release on exhausted retry class: %q", out.Result)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "nil release on exhausted retry refuses OLD: %+v", out)
	logicalMDBXAssert(t, out.Err != nil, "nil release on exhausted retry keeps its error: %+v", out)
	logicalMDBXAssert(t, out.Session == nil, "nil release on exhausted retry mints no session")
	logicalMDBXAssert(t, view.protects == 1, "nil release refuses inside the guard acquisition: %d", view.protects)
	after, _ := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, reflect.DeepEqual(before, after), "nil release on exhausted retry wrote nothing")
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open")
}

// TestImageEntryRetryStaleGuardPrecedesExhaustion pins the retry refusal order: a stale
// header-view guard refuses with STALE_LOCAL_PLAN ahead of generation-sequence exhaustion on the
// same exhausted retry input (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryRetryStaleGuardPrecedesExhaustion(t *testing.T) {
	store, reservations := imageEntryNewStore(t)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	imageEntrySeedAuthority(t, store, reservations, imageEntryRetryEnvelope(intent, math.MaxUint64-1))
	before, _ := imageEntryReadEnvelope(t, store)
	view := &imageEntryTestView{current: false}
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, reservations, intent)
	logicalMDBXAssert(t, out.Result == replayEntryStale, "stale guard on exhausted retry class: %q", out.Result)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "stale guard on exhausted retry refuses OLD: %+v", out)
	logicalMDBXAssert(t, out.Err != nil, "stale guard on exhausted retry keeps its error: %+v", out)
	logicalMDBXAssert(t, out.Session == nil, "stale guard on exhausted retry mints no session")
	logicalMDBXAssert(t, view.protects == 1 && view.releases == 1, "stale guard acquired and released once: %d/%d", view.protects, view.releases)
	after, _ := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, reflect.DeepEqual(before, after), "stale guard on exhausted retry wrote nothing")
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open")
}

// TestImageEntryRetryCancellationAfterGuardPrecedesExhaustion pins the retry refusal order: a
// cancellation seen after a current ProtectV1 refuses with LOCAL_CANCELLED ahead of
// generation-sequence exhaustion on the same exhausted retry input
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryRetryCancellationAfterGuardPrecedesExhaustion(t *testing.T) {
	store, reservations := imageEntryNewStore(t)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	imageEntrySeedAuthority(t, store, reservations, imageEntryRetryEnvelope(intent, math.MaxUint64-1))
	before, _ := imageEntryReadEnvelope(t, store)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	view := &imageEntryProtectCancellingView{version: 7, cancel: cancel}
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(ctx, store, reservations, intent)
	logicalMDBXAssert(t, out.Result == imageEntryCancelled, "cancel after guard on exhausted retry class: %q", out.Result)
	logicalMDBXAssert(t, out.Result != selectedSideInvariant, "cancel after guard is not the exhaustion class: %q", out.Result)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "cancel after guard on exhausted retry refuses OLD: %+v", out)
	logicalMDBXAssert(t, out.Err != nil, "cancel after guard on exhausted retry keeps its error: %+v", out)
	logicalMDBXAssert(t, out.Session == nil, "cancel after guard on exhausted retry mints no session")
	logicalMDBXAssert(t, view.protects == 1 && view.releases == 1, "guard acquired and released once: %d/%d", view.protects, view.releases)
	after, _ := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, reflect.DeepEqual(before, after), "cancel after guard on exhausted retry wrote nothing")
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open")
}

// TestImageEntryRetryExhaustionPrecedesCeilingRefusal pins the retry refusal order: generation-
// sequence exhaustion refuses ahead of the encoded-authority ceiling refusal on the exhausted
// retry input with the ceiling below the encoded envelope length
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryRetryExhaustionPrecedesCeilingRefusal(t *testing.T) {
	store, reservations := imageEntryNewStore(t)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	imageEntrySeedAuthority(t, store, reservations, imageEntryRetryEnvelope(intent, math.MaxUint64-1))
	before, _ := imageEntryReadEnvelope(t, store)
	limits := &ImageEntryLimitsV1{MaxAuthorityBytes: 100}
	view := &imageEntryTestView{current: true}
	out := NewImageEntryOwnerV1(view, limits).EnterImageTargetMDBX(context.Background(), store, reservations, intent)
	logicalMDBXAssert(t, out.Result == selectedSideInvariant, "exhaustion on ceiling-bounded retry class: %q", out.Result)
	logicalMDBXAssert(t, out.Result != selectedSideCapacity, "exhaustion is not storage_capacity: %q", out.Result)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "exhaustion on ceiling-bounded retry refuses OLD: %+v", out)
	logicalMDBXAssert(t, out.Err != nil, "exhaustion on ceiling-bounded retry keeps its error: %+v", out)
	logicalMDBXAssert(t, out.Session == nil, "exhaustion on ceiling-bounded retry mints no session")
	logicalMDBXAssert(t, view.protects == 1 && view.releases == 1, "guard acquired and released once: %d/%d", view.protects, view.releases)
	after, _ := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, reflect.DeepEqual(before, after), "exhaustion on ceiling-bounded retry wrote nothing")
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open")
}

// TestImageEntryRetryExhaustionPrecedesNativeCapacityRefusal pins the retry refusal order: on
// the exhausted retry input the refusal is the pure planner invariant — the native phase that
// owns the EngineCapacity -30417 class on Tag 1 retry is not reached — with the guard acquired and
// released once (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryRetryExhaustionPrecedesNativeCapacityRefusal(t *testing.T) {
	store, reservations := imageEntryNewStore(t)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	imageEntrySeedAuthority(t, store, reservations, imageEntryRetryEnvelope(intent, math.MaxUint64-1))
	before, _ := imageEntryReadEnvelope(t, store)
	view := &imageEntryTestView{current: true}
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, reservations, intent)
	logicalMDBXAssert(t, out.Result == selectedSideInvariant, "exhaustion before the native phase class: %q", out.Result)
	var engine *mdbx.EngineError
	logicalMDBXAssert(t, !errors.As(out.Err, &engine), "planner refusal carries no native engine error: %v", out.Err)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "exhaustion before the native phase refuses OLD: %+v", out)
	logicalMDBXAssert(t, out.Err != nil, "exhaustion before the native phase keeps its error: %+v", out)
	logicalMDBXAssert(t, out.Session == nil, "exhaustion before the native phase mints no session")
	logicalMDBXAssert(t, view.protects == 1 && view.releases == 1, "guard acquired and released once: %d/%d", view.protects, view.releases)
	after, _ := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, reflect.DeepEqual(before, after), "exhaustion before the native phase wrote nothing")
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open")
}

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

// TestImageEntryCancellationPollStructurePin pins the structural poll count: the cancellation
// poll helper holds the only ctx.Done() receive in the file, has exactly two call sites — the
// planner prologue immediately after the authority read and its error return and before the
// branch dispatch, and the post-ProtectV1 poll in acquireGuard — and no other function in the
// planner call graph reads cancellation (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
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

	dontReceive, selectWithDefault := 0, false
	ast.Inspect(h.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.UnaryExpr:
			if node.Op == token.ARROW {
				if sel, ok := node.X.(*ast.SelectorExpr); ok && sel.Sel.Name == "Done" {
					dontReceive++
				}
				if call, ok := node.X.(*ast.CallExpr); ok {
					if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Done" {
						dontReceive++
					}
				}
			}
		case *ast.SelectStmt:
			for _, clause := range node.Body.List {
				if cc, ok := clause.(*ast.CommClause); ok && cc.Comm == nil {
					selectWithDefault = true
				}
			}
		}
		return true
	})
	logicalMDBXAssert(t, dontReceive == 1 && selectWithDefault, "the helper holds one non-blocking Done() receive: %d select-with-default=%t", dontReceive, selectWithDefault)

	fileDone := 0
	ast.Inspect(file, func(n ast.Node) bool {
		if recv, ok := n.(*ast.UnaryExpr); ok && recv.Op == token.ARROW {
			if call, ok := recv.X.(*ast.CallExpr); ok {
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Done" {
					fileDone++
				}
			}
			if sel, ok := recv.X.(*ast.SelectorExpr); ok && sel.Sel.Name == "Done" {
				fileDone++
			}
		}
		return true
	})
	logicalMDBXAssert(t, fileDone == 1, "the helper holds the only ctx.Done() receive in the file: %d", fileDone)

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
	planner, acquireGuard := decls["planner"], decls["acquireGuard"]
	logicalMDBXAssert(t, planner != nil && acquireGuard != nil, "planner and acquireGuard are defined")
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
	logicalMDBXAssert(t, prologue < dispatchPos("checkRetainedIdentity"), "the prologue poll precedes the meta 0x03 read")
	logicalMDBXAssert(t, prologue < dispatchPos("presentAuthority"), "the prologue poll precedes the present-authority dispatch")
	logicalMDBXAssert(t, prologue < dispatchPos("firstInstall"), "the prologue poll precedes the first-install dispatch")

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
	visit("planner")
}
