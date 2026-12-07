//go:build cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"context"
	"errors"
	"math"
	"path/filepath"
	"reflect"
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
	releaseOnce sync.Once
}

func (v *imageEntryTestView) Inventory148V1(uint64) HeaderCandidateInventory148V1 {
	return HeaderCandidateInventory148V1{Status: HeaderCandidateIncompleteV1, Version: v.version}
}

func (v *imageEntryTestView) ProtectV1(uint64) (bool, func()) {
	v.protects++
	return v.current, func() {
		v.releaseOnce.Do(func() { v.releases++ })
	}
}

func (v *imageEntryTestView) VersionV1() uint64                     { return v.version }
func (v *imageEntryTestView) Header148V1([32]byte, *[148]byte) bool { return false }

// imageEntryNilReleaseView reports a nil ProtectV1 release.
type imageEntryNilReleaseView struct{}

func (v *imageEntryNilReleaseView) Inventory148V1(uint64) HeaderCandidateInventory148V1 {
	return HeaderCandidateInventory148V1{Status: HeaderCandidateIncompleteV1}
}

func (v *imageEntryNilReleaseView) ProtectV1(uint64) (bool, func()) { return false, nil }
func (v *imageEntryNilReleaseView) VersionV1() uint64               { return 0 }

func (v *imageEntryNilReleaseView) Header148V1([32]byte, *[148]byte) bool { return false }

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

func TestImageEntryValidateRejectsInvalidIntent(t *testing.T) {
	store, reservations := imageEntryNewStore(t)
	view := &imageEntryTestView{current: true}
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	intent.Version = 0
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, reservations, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD" && out.Err != nil, "invalid intent: %+v", out)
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

	second := NewImageEntryOwnerV1(&imageEntryTestView{current: true}, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	logicalMDBXAssert(t, second.CanonicalTruth == "OLD", "restart over matching IMAGE PARTIAL reuses IDs: %+v", second)
	logicalMDBXAssert(t, second.Session == nil, "restart mints no session: %+v", second)

	envAfter, present := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, present && reflect.DeepEqual(envBefore, envAfter), "restart performed zero writes")
	// The Store stays OPEN: a fresh read still succeeds after the restart refusal.
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open after restart refusal")
}

// TestImageEntryRestartConflictingIntentRefusesCanonical restarts over a matching
// REPLAY/IMAGE/PARTIAL store with a different outer intent: the persisted checkpoint intent
// conflicts and refuses canonical integrity with zero writes (RUBIN_MEMPOOL_POLICY.md
// Section 6.4.1.8).
func TestImageEntryRestartConflictingIntentRefusesCanonical(t *testing.T) {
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
	logicalMDBXAssert(t, out.Result == selectedSideCanonical, "conflicting restart class: %q", out.Result)
	logicalMDBXAssert(t, out.Err != nil, "conflicting restart keeps its error: %+v", out)
	logicalMDBXAssert(t, out.Session == nil, "conflicting restart mints no session")
	after, _ := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, reflect.DeepEqual(before, after), "conflicting restart wrote nothing")
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open after conflicting restart")
}

// TestImageEntryRestartCorruptCheckpointRefusesCanonical restarts over a structurally valid
// REPLAY/IMAGE/PARTIAL envelope whose checkpoint payload is corrupt: canonical integrity
// refuses with zero writes and the Store stays open.
func TestImageEntryRestartCorruptCheckpointRefusesCanonical(t *testing.T) {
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
	logicalMDBXAssert(t, out.Result == selectedSideCanonical, "corrupt checkpoint restart class: %q", out.Result)
	logicalMDBXAssert(t, out.Err != nil, "corrupt checkpoint restart keeps its error: %+v", out)
	logicalMDBXAssert(t, out.Session == nil, "corrupt checkpoint restart mints no session")
	after, _ := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, reflect.DeepEqual(before, after), "corrupt checkpoint restart wrote nothing")
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open after corrupt checkpoint restart")
}

func TestImageEntryReplacementFirstInstallRecordsModeWithoutCarrier(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	intent := testValidImageSourceIntent(mdbx.StorageProfileArchiveV1, true, ImageReplacementEconomyV1)
	out := NewImageEntryOwnerV1(&imageEntryTestView{current: true}, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "NEW", "replacement first install: %+v", out)
	logicalMDBXAssert(t, out.Session != nil && out.Session.IsValid(), "replacement first install mints a live session")
	envelope, present := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, present, "replacement envelope persisted")
	imageEntryAssertSessionLineage(t, out.Session, store, envelope)
	logicalMDBXAssert(t, envelope.SourceIntent == nil, "replacement first install records mode without an in-store carrier")
	cp, err := DecodeImageCheckpointV1(envelope.Progress.Payload)
	logicalMDBXAssert(t, err == nil && cp.OriginalSourceIntent.Replacement && cp.OriginalSourceIntent.ReplacementMode == ImageReplacementEconomyV1, "replacement mode recorded in checkpoint: %v %+v", err, cp.OriginalSourceIntent)

	// Restart over the replacement REPLAY/IMAGE/PARTIAL store reuses IDs and writes nothing.
	envBefore, _ := imageEntryReadEnvelope(t, store)
	second := NewImageEntryOwnerV1(&imageEntryTestView{current: true}, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	logicalMDBXAssert(t, second.CanonicalTruth == "OLD" && second.Session == nil, "replacement restart reuses IDs: %+v", second)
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
	logicalMDBXAssert(t, view.protects == 0, "exhausted sequence refuses before the guard: %d", view.protects)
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

// TestImageEntryRestartCarrierVerificationRefusesCanonical verifies the restart carrier rules:
// a non-replacement checkpoint without a carrier, a corrupt carrier, a carrier conflicting with
// the persisted checkpoint intent and a replacement carrier refuse canonical integrity with zero
// writes (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryRestartCarrierVerificationRefusesCanonical(t *testing.T) {
	pruned := imageEntryIntent(mdbx.StorageProfilePrunedV1)
	other := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	otherBytes, err := other.Encode()
	logicalMDBXMust2(otherBytes, err)
	replacement := testValidImageSourceIntent(mdbx.StorageProfileArchiveV1, true, ImageReplacementEconomyV1)
	replacementBytes, err := replacement.Encode()
	logicalMDBXMust2(replacementBytes, err)

	for _, c := range []struct {
		name    string
		intent  ImageSourceIntentV1
		carrier *mdbx.TreeSourceIntentV1
	}{
		{"carrier-absent-nonreplacement", pruned, nil},
		{"corrupt-carrier", pruned, &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: []byte("corrupt")}},
		{"conflicting-carrier", pruned, &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: otherBytes}},
		{"replacement-carrier", replacement, &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: replacementBytes}},
	} {
		t.Run(c.name, func(t *testing.T) {
			store, owner := imageEntryNewStore(t)
			imageEntrySeedAuthority(t, store, owner, imageEntryRestartEnvelope(t, c.intent, c.carrier))
			before, _ := imageEntryReadEnvelope(t, store)
			view := &imageEntryTestView{current: true}
			out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, c.intent)
			logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "%s refuses OLD: %+v", c.name, out)
			logicalMDBXAssert(t, out.Result == selectedSideCanonical, "%s class: %q", c.name, out.Result)
			logicalMDBXAssert(t, out.Err != nil, "%s keeps its error: %+v", c.name, out)
			logicalMDBXAssert(t, out.Session == nil, "%s mints no session", c.name)
			after, _ := imageEntryReadEnvelope(t, store)
			logicalMDBXAssert(t, reflect.DeepEqual(before, after), "%s wrote nothing", c.name)
			logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open")
		})
	}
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
	logicalMDBXAssert(t, out.Result == selectedSideInvariant, "profile mismatch class: %q", out.Result)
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
	for i := range worlds {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i] = NewImageEntryOwnerV1(&imageEntryTestView{current: true}, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), worlds[i].store, worlds[i].owner, intent)
		}(i)
	}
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
