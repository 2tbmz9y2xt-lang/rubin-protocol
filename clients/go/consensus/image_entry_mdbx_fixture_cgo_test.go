//go:build rubin_mdbx_fixture && cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"context"
	"errors"
	"math"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

// imageEntryStoreConsumed reports that the Store handle was closed: a later read is
// refused with the retained terminal error without running its callback.
func imageEntryStoreConsumed(t *testing.T, store *mdbx.Store) {
	t.Helper()
	ran := false
	err := store.View(func(*mdbx.Reader) error { ran = true; return nil })
	logicalMDBXAssert(t, !ran && err != nil, "store handle consumed: ran=%t err=%v", ran, err)
}

// imageEntryStoreOpen reports that the Store handle stayed usable.
func imageEntryStoreOpen(t *testing.T, store *mdbx.Store) {
	t.Helper()
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store handle remains open")
}

func imageEntryEngineClass(t *testing.T, err error) mdbx.EngineClass {
	t.Helper()
	var engine *mdbx.EngineError
	logicalMDBXAssert(t, errors.As(err, &engine) && engine != nil, "engine error missing: %T %v", err, err)
	return engine.Class
}

func TestImageEntryFixtureFirstInstallRejection(t *testing.T) {
	store, reservations := imageEntryNewStore(t)
	owner := NewImageEntryOwnerV1(nil, imageEntryLimits())
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	out := owner.EnterImageTargetMDBX(context.Background(), store, reservations, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD" && out.Err != nil, "first install rejection: %+v", out)
	var engine *mdbx.EngineError
	logicalMDBXAssert(t, !errors.As(out.Err, &engine), "nil view refuses before the engine: %v", out.Err)
	imageEntryStoreOpen(t, store)
}

// TestImageEntryFixtureRetryRejection enters a structurally invalid outer intent (Version 0)
// over a valid retained carrier: intent validation precedes the carrier conflict, so the refusal
// carries the structural intent class before the guard
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryFixtureRetryRejection(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	imageEntrySeedAuthority(t, store, owner, imageEntryRetryEnvelope(intent, 3))
	before, _ := imageEntryReadEnvelope(t, store)
	bad := intent
	bad.Version = 0
	view := &imageEntryTestView{current: true}
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, bad)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD" && out.Err != nil, "retry rejection: %+v", out)
	logicalMDBXAssert(t, out.Result == selectedSideInvariant, "retry rejection class: %q", out.Result)
	logicalMDBXAssert(t, out.Session == nil, "retry rejection mints no session")
	logicalMDBXAssert(t, view.protects == 0, "retry rejection refuses before the guard: %d", view.protects)
	after, _ := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, reflect.DeepEqual(before, after), "retry rejection wrote nothing")
	imageEntryStoreOpen(t, store)
}

// TestImageEntryCorruptAuthorityClosesStoreWithoutGuard exercises a malformed 0x02:
// the native read fails with EngineIntegrity, the Store handle is consumed, and the
// header guard is not reached.
func TestImageEntryCorruptAuthorityClosesStoreWithoutGuard(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(store, 0, []byte{2}, []byte{0xde, 0xad, 0xbe, 0xef}) == nil, "seed corrupt authority")
	view := &imageEntryTestView{current: true}
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "corrupt authority is OLD: %+v", out)
	logicalMDBXAssert(t, out.Session == nil, "corrupt authority mints no session")
	logicalMDBXAssert(t, imageEntryEngineClass(t, out.Err) == mdbx.EngineIntegrity, "corrupt authority class: %v", out.Err)
	logicalMDBXAssert(t, out.Result == selectedSideIntegrity, "corrupt authority Result class: %q", out.Result)
	logicalMDBXAssert(t, view.protects == 0, "corrupt authority leaves the header guard unacquired: %d", view.protects)
	imageEntryStoreConsumed(t, store)
}

// TestImageEntryCorruptAuthorityBelowBaseTipKeepsIntegrity confirms a corrupt 0x02 with
// H = 15119 returns EngineIntegrity and consumes the Store: the authority read runs
// before the tip-height check and does not mask it (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryCorruptAuthorityBelowBaseTipKeepsIntegrity(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(store, 0, []byte{2}, []byte{0xde, 0xad, 0xbe, 0xef}) == nil, "seed corrupt authority")
	view := &imageEntryTestView{current: true}
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	intent.Target.TipHeight = ImageMinBaseTipHeightV1 - 1
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "corrupt authority below base tip is OLD: %+v", out)
	logicalMDBXAssert(t, out.Session == nil, "corrupt authority below base tip mints no session")
	logicalMDBXAssert(t, imageEntryEngineClass(t, out.Err) == mdbx.EngineIntegrity, "corrupt authority below base tip class: %v", out.Err)
	logicalMDBXAssert(t, out.Result == selectedSideIntegrity, "corrupt authority below base tip Result class: %q", out.Result)
	logicalMDBXAssert(t, view.protects == 0, "corrupt authority below base tip leaves the header guard unacquired: %d", view.protects)
	imageEntryStoreConsumed(t, store)
}

// TestImageEntryTransientIOConsumesStoreWithoutLatch exercises a transient read failure
// on 0x02: the EngineIO class is preserved, the Store handle is consumed, and no durable
// latch row is written.
func TestImageEntryTransientIOConsumesStoreWithoutLatch(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	view := &imageEntryTestView{current: true}
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	var out ImageEntryOutcomeV1
	evidence, err := mdbx.FixtureSelectedDamage(store, owner, mdbx.SelectedDamageGetEIO, 0, []byte{2}, func() {
		out = NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	})
	logicalMDBXAssert(t, err == nil, "transient IO fixture: %v", err)
	logicalMDBXAssert(t, evidence.Faults == 1, "transient IO fired exactly once: %+v", evidence)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "transient IO is OLD: %+v", out)
	logicalMDBXAssert(t, out.Session == nil, "transient IO mints no session")
	logicalMDBXAssert(t, imageEntryEngineClass(t, out.Err) == mdbx.EngineIO, "transient IO class: %v", out.Err)
	logicalMDBXAssert(t, out.Result == "LOCAL_RESOURCE_UNAVAILABLE(storage_io)", "transient IO Result class: %q", out.Result)
	logicalMDBXAssert(t, view.protects == 0, "transient IO leaves the header guard unacquired: %d", view.protects)
	imageEntryStoreConsumed(t, store)
}

// TestImageEntryOuterIntentConflictsWithCarrierRefuses seeds a retry envelope carrying one
// intent and enters with a different one: the pure planner refusal leaves the Store open and
// writes nothing rather than falling through to genesis replay.
func TestImageEntryOuterIntentConflictsWithCarrierRefuses(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	carried := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	other := imageEntryIntent(mdbx.StorageProfilePrunedV1)
	imageEntrySeedAuthority(t, store, owner, imageEntryRetryEnvelope(carried, 3))
	before, _ := imageEntryReadEnvelope(t, store)
	view := &imageEntryTestView{current: true}
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, other)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "conflicting intent is OLD: %+v", out)
	logicalMDBXAssert(t, out.Result == selectedSideIntegrity, "conflicting intent class: %q", out.Result)
	logicalMDBXAssert(t, out.Err != nil, "conflicting intent keeps its error: %+v", out)
	logicalMDBXAssert(t, out.Session == nil, "conflicting intent mints no session")
	logicalMDBXAssert(t, view.protects == 0 && view.releases == 0, "conflicting intent refuses before the guard: %d/%d", view.protects, view.releases)
	after, _ := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, reflect.DeepEqual(before, after), "conflicting intent wrote nothing")
	imageEntryStoreOpen(t, store)
}

// TestImageEntryMalformedCarrierRefuses seeds a retry envelope whose retained carrier is not
// a canonical intent: the decode refusal leaves the Store open and writes nothing.
func TestImageEntryMalformedCarrierRefuses(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	pending := intent.Profile
	seed := mdbx.TreeAuthorityV1{
		Authority:       mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: pending, PendingTargetProfile: &pending, ActiveGenerationID: 1, NextGenerationID: 3, Phase: mdbx.StoragePhaseNoneV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1},
		LagGenerationID: 2,
		SourceIntent:    &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: []byte("not-a-canonical-intent")},
	}
	imageEntrySeedAuthority(t, store, owner, seed)
	before, _ := imageEntryReadEnvelope(t, store)
	view := &imageEntryTestView{current: true}
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "malformed carrier is OLD: %+v", out)
	logicalMDBXAssert(t, out.Result == selectedSideIntegrity, "malformed carrier class: %q", out.Result)
	logicalMDBXAssert(t, out.Session == nil, "malformed carrier mints no session")
	after, _ := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, reflect.DeepEqual(before, after), "malformed carrier wrote nothing")
	imageEntryStoreOpen(t, store)
}

// imageEntryNewStoreAtPath creates an exact-empty Store and also returns its on-disk path so
// a test can reopen it after a crossing closed the handle.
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

func TestImageEntryFixtureCrossingTruths(t *testing.T) {
	for _, c := range []struct {
		name     string
		scenario mdbx.SelectedDamageScenario
		canon    string
		result   string
	}{
		{"crossed-old", mdbx.SelectedDamageCommitOld, "OLD", "TERMINAL_PERSISTENCE(old)"},
		{"crossed-new", mdbx.SelectedDamageCommitNew, "NEW", "TERMINAL_PERSISTENCE(new)"},
		{"crossed-unknown-unreadable", mdbx.SelectedDamageCommitUnreadable, "UNKNOWN", "TERMINAL_PERSISTENCE(neither_or_unreadable)"},
		{"crossed-unknown-third", mdbx.SelectedDamageCommitThird, "UNKNOWN", "TERMINAL_PERSISTENCE(neither_or_unreadable)"},
	} {
		t.Run(c.name, func(t *testing.T) {
			store, owner := imageEntryNewStore(t)
			view := &imageEntryTestView{current: true}
			intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
			var out ImageEntryOutcomeV1
			evidence, err := mdbx.FixtureSelectedDamage(store, owner, c.scenario, 0, []byte{2}, func() {
				out = NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
			})
			logicalMDBXAssert(t, err == nil, "%s fixture: %v", c.name, err)
			logicalMDBXAssert(t, evidence.Commits == 1, "%s reached the commit: %+v", c.name, evidence)
			logicalMDBXAssert(t, out.CanonicalTruth == c.canon, "%s projection: %+v want %s", c.name, out, c.canon)
			logicalMDBXAssert(t, out.Result == c.result, "%s crossing class: %q want %q", c.name, out.Result, c.result)
			logicalMDBXAssert(t, out.Session == nil, "%s mints no session: %+v", c.name, out)
			logicalMDBXAssert(t, out.Stage == mdbx.UpdateStageCommitMayHaveCrossed, "%s crossed stage: %+v", c.name, out)
			imageEntryStoreConsumed(t, store)
		})
	}
}

// TestImageEntryFixtureCrossedNewCommitsWithoutRollback confirms a crossed new commit keeps the
// committed first-install envelope after a reopen while still withholding a session.
func TestImageEntryFixtureCrossedNewCommitsWithoutRollback(t *testing.T) {
	store, owner, path := imageEntryNewStoreAtPath(t)
	cfg := mdbx.ConfigV1{Lower: 1 << 20, Now: 2 << 20, Upper: 256 << 20, Growth: 1 << 20, Shrink: 2 << 20, PageSize: 4096, MaxReaders: 492}
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	var out ImageEntryOutcomeV1
	_, err := mdbx.FixtureSelectedDamage(store, owner, mdbx.SelectedDamageCommitNew, 0, []byte{2}, func() {
		out = NewImageEntryOwnerV1(&imageEntryTestView{current: true}, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	})
	logicalMDBXAssert(t, err == nil, "crossed new fixture: %v", err)
	logicalMDBXAssert(t, out.CanonicalTruth == "NEW" && out.Session == nil, "crossed new projection: %+v", out)
	imageEntryStoreConsumed(t, store)

	reopened, err := mdbx.OpenTreeV1(path, cfg, imageEntryDB)
	logicalMDBXAssert(t, err == nil, "reopen after crossed new: %v", err)
	t.Cleanup(func() { _ = reopened.Close() })
	envelope, present := imageEntryReadEnvelope(t, reopened)
	logicalMDBXAssert(t, present && envelope.Authority.Phase == mdbx.StoragePhaseReplayV1 && envelope.SourceKind == mdbx.TreeSourceImageV1, "crossed new committed without rollback: %+v", envelope)
}

// TestImageEntryFixtureDefiniteAbortProjectsOld exercises a failed write-transaction begin:
// the definite abort projects OLD with no session, retains its native terminal on the closed
// handle, and leaves the exact-empty preimage untouched across a reopen.
func TestImageEntryFixtureDefiniteAbortProjectsOld(t *testing.T) {
	store, owner, path := imageEntryNewStoreAtPath(t)
	cfg := mdbx.ConfigV1{Lower: 1 << 20, Now: 2 << 20, Upper: 256 << 20, Growth: 1 << 20, Shrink: 2 << 20, PageSize: 4096, MaxReaders: 492}
	view := &imageEntryTestView{current: true}
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	var out ImageEntryOutcomeV1
	evidence, err := mdbx.FixtureSelectedDamage(store, owner, mdbx.SelectedDamageWriteBeginTxnFull, 0, nil, func() {
		out = NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	})
	logicalMDBXAssert(t, err == nil, "definite abort fixture: %v", err)
	logicalMDBXAssert(t, evidence.Commits == 0, "definite abort committed nothing: %+v", evidence)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "definite abort is OLD: %+v", out)
	logicalMDBXAssert(t, out.Session == nil, "definite abort mints no session")
	logicalMDBXAssert(t, out.Stage == mdbx.UpdateStagePrewrite, "definite abort stays at prewrite: %+v", out)
	logicalMDBXAssert(t, imageEntryEngineClass(t, out.Err) == mdbx.EngineTransaction, "definite abort class: %v", out.Err)
	logicalMDBXAssert(t, out.Result == "LOCAL_RESOURCE_UNAVAILABLE(storage_transaction)", "definite abort Result class: %q", out.Result)
	imageEntryStoreConsumed(t, store)

	reopened, err := mdbx.OpenTreeV1(path, cfg, imageEntryDB)
	logicalMDBXAssert(t, err == nil, "reopen after definite abort: %v", err)
	t.Cleanup(func() { _ = reopened.Close() })
	_, present := imageEntryReadEnvelope(t, reopened)
	logicalMDBXAssert(t, !present, "definite abort wrote nothing")
}

// TestImageEntryFixtureClosedStoreRefusesAfterCrossing confirms a second entry on the store a
// crossed commit closed is refused OLD with no session.
func TestImageEntryFixtureClosedStoreRefusesAfterCrossing(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	var first ImageEntryOutcomeV1
	_, err := mdbx.FixtureSelectedDamage(store, owner, mdbx.SelectedDamageCommitNew, 0, []byte{2}, func() {
		first = NewImageEntryOwnerV1(&imageEntryTestView{current: true}, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	})
	logicalMDBXAssert(t, err == nil && first.CanonicalTruth == "NEW", "crossed new: %+v %v", first, err)
	imageEntryStoreConsumed(t, store)

	second := NewImageEntryOwnerV1(&imageEntryTestView{current: true}, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	logicalMDBXAssert(t, second.CanonicalTruth == "OLD", "closed store refuses OLD: %+v", second)
	logicalMDBXAssert(t, second.Session == nil, "closed store mints no session")
	logicalMDBXAssert(t, second.Err != nil, "closed store keeps its terminal error")
}

// TestImageEntryFixtureRetryReadFault exercises fault injection on the post-drain retry path.
// The retry only reaches a native read before its envelope encoding refusal, so the injectable
// outcome here is the transient read failure at the ORIGINAL OLD snapshot.
func TestImageEntryFixtureRetryReadFault(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	imageEntrySeedAuthority(t, store, owner, imageEntryRetryEnvelope(intent, 3))
	var out ImageEntryOutcomeV1
	evidence, err := mdbx.FixtureSelectedDamage(store, owner, mdbx.SelectedDamageGetEIO, 0, []byte{2}, func() {
		out = NewImageEntryOwnerV1(&imageEntryTestView{current: true}, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	})
	logicalMDBXAssert(t, err == nil, "retry read fault fixture: %v", err)
	logicalMDBXAssert(t, evidence.Faults == 1, "retry read fault fired once: %+v", evidence)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "retry read fault is OLD: %+v", out)
	logicalMDBXAssert(t, out.Session == nil, "retry read fault mints no session")
	logicalMDBXAssert(t, imageEntryEngineClass(t, out.Err) == mdbx.EngineIO, "retry read fault class: %v", out.Err)
	imageEntryStoreConsumed(t, store)
}

// TestImageEntryFixtureRetryEnvelopePutEIOConsumesStoreWithoutLatch exercises a transient write
// failure on the final 0x02 authority write of a post-drain retry, after the counter writes:
// the EngineIO cause is preserved under the definite-precommit projection, the Store handle is
// consumed, and reopening shows the preimage and the counter rows unchanged with no durable latch.
func TestImageEntryFixtureRetryEnvelopePutEIOConsumesStoreWithoutLatch(t *testing.T) {
	store, owner, path := imageEntryNewStoreAtPath(t)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	imageEntrySeedAuthority(t, store, owner, imageEntryRetryEnvelope(intent, 3))
	before, present := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, present, "retry seed present")
	view := &imageEntryTestView{current: true}
	var out ImageEntryOutcomeV1
	evidence, err := mdbx.FixtureSelectedDamage(store, owner, mdbx.SelectedDamagePutEIO, 0, []byte{2}, func() {
		out = NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	})
	logicalMDBXAssert(t, err == nil, "envelope put EIO fixture: %v", err)
	logicalMDBXAssert(t, evidence.Faults == 1 && evidence.Commits == 0, "envelope put EIO fired once and committed nothing: %+v", evidence)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "envelope put EIO is OLD: %+v", out)
	logicalMDBXAssert(t, out.Stage == mdbx.UpdateStageWriteStartedDefinitelyPrecommit, "envelope put EIO stays at definite precommit: %+v", out)
	logicalMDBXAssert(t, out.Session == nil, "envelope put EIO mints no session")
	logicalMDBXAssert(t, imageEntryEngineClass(t, out.Err) == mdbx.EngineIO, "envelope put EIO class: %v", out.Err)
	logicalMDBXAssert(t, out.Result == selectedSidePrecommit, "envelope put EIO Result class: %q", out.Result)
	logicalMDBXAssert(t, view.protects == 1 && view.releases == 1, "envelope put EIO holds and releases the guard once: %d/%d", view.protects, view.releases)
	imageEntryStoreConsumed(t, store)

	cfg := mdbx.ConfigV1{Lower: 1 << 20, Now: 2 << 20, Upper: 256 << 20, Growth: 1 << 20, Shrink: 2 << 20, PageSize: 4096, MaxReaders: 492}
	reopened, err := mdbx.OpenTreeV1(path, cfg, imageEntryDB)
	logicalMDBXAssert(t, err == nil, "reopen after envelope put EIO: %v", err)
	t.Cleanup(func() { _ = reopened.Close() })
	after, present := imageEntryReadEnvelope(t, reopened)
	logicalMDBXAssert(t, present && reflect.DeepEqual(before, after), "envelope put EIO left the preimage unchanged")
	for _, gen := range []uint64{3, 4} {
		_, counterPresent := imageEntryCounter(t, reopened, gen)
		logicalMDBXAssert(t, !counterPresent, "envelope put EIO left counter %d unwritten", gen)
	}
}

// TestImageEntryFixtureRetryCrossingTruths exercises the fault-injection matrix on the
// post-drain retry path: crossed OLD, crossed NEW and both UNKNOWN readbacks project
// deterministically with no session, on the same native boundary as the first-install matrix
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryFixtureRetryCrossingTruths(t *testing.T) {
	for _, c := range []struct {
		name     string
		scenario mdbx.SelectedDamageScenario
		canon    string
		result   string
	}{
		{"crossed-old", mdbx.SelectedDamageCommitOld, "OLD", "TERMINAL_PERSISTENCE(old)"},
		{"crossed-new", mdbx.SelectedDamageCommitNew, "NEW", "TERMINAL_PERSISTENCE(new)"},
		{"crossed-unknown-unreadable", mdbx.SelectedDamageCommitUnreadable, "UNKNOWN", "TERMINAL_PERSISTENCE(neither_or_unreadable)"},
		{"crossed-unknown-third", mdbx.SelectedDamageCommitThird, "UNKNOWN", "TERMINAL_PERSISTENCE(neither_or_unreadable)"},
	} {
		t.Run(c.name, func(t *testing.T) {
			store, owner := imageEntryNewStore(t)
			intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
			imageEntrySeedAuthority(t, store, owner, imageEntryRetryEnvelope(intent, 3))
			view := &imageEntryTestView{current: true}
			var out ImageEntryOutcomeV1
			evidence, err := mdbx.FixtureSelectedDamage(store, owner, c.scenario, 0, []byte{2}, func() {
				out = NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
			})
			logicalMDBXAssert(t, err == nil, "%s retry fixture: %v", c.name, err)
			logicalMDBXAssert(t, evidence.Commits == 1, "%s retry reached the commit: %+v", c.name, evidence)
			logicalMDBXAssert(t, out.CanonicalTruth == c.canon, "%s retry projection: %+v want %s", c.name, out, c.canon)
			logicalMDBXAssert(t, out.Err != nil, "%s retry keeps its native error: %+v", c.name, out)
			logicalMDBXAssert(t, out.Result == c.result, "%s retry crossing class: %q want %q", c.name, out.Result, c.result)
			logicalMDBXAssert(t, out.Session == nil, "%s retry mints no session: %+v", c.name, out)
			logicalMDBXAssert(t, out.Stage == mdbx.UpdateStageCommitMayHaveCrossed, "%s retry crossed stage: %+v", c.name, out)
			imageEntryStoreConsumed(t, store)
		})
	}
}

// TestImageEntryFixtureRetryCrossedNewCommitsWithoutRollback confirms a crossed retry commit
// keeps the committed retry envelope after a reopen while still withholding a session.
func TestImageEntryFixtureRetryCrossedNewCommitsWithoutRollback(t *testing.T) {
	store, owner, path := imageEntryNewStoreAtPath(t)
	cfg := mdbx.ConfigV1{Lower: 1 << 20, Now: 2 << 20, Upper: 256 << 20, Growth: 1 << 20, Shrink: 2 << 20, PageSize: 4096, MaxReaders: 492}
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	imageEntrySeedAuthority(t, store, owner, imageEntryRetryEnvelope(intent, 3))
	var out ImageEntryOutcomeV1
	_, err := mdbx.FixtureSelectedDamage(store, owner, mdbx.SelectedDamageCommitNew, 0, []byte{2}, func() {
		out = NewImageEntryOwnerV1(&imageEntryTestView{current: true}, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	})
	logicalMDBXAssert(t, err == nil, "retry crossed new fixture: %v", err)
	logicalMDBXAssert(t, out.CanonicalTruth == "NEW" && out.Session == nil, "retry crossed new projection: %+v", out)
	imageEntryStoreConsumed(t, store)

	reopened, err := mdbx.OpenTreeV1(path, cfg, imageEntryDB)
	logicalMDBXAssert(t, err == nil, "reopen after retry crossed new: %v", err)
	t.Cleanup(func() { _ = reopened.Close() })
	envelope, present := imageEntryReadEnvelope(t, reopened)
	a := envelope.Authority
	logicalMDBXAssert(t, present && a.Phase == mdbx.StoragePhaseReplayV1 && envelope.SourceKind == mdbx.TreeSourceImageV1 && envelope.Progress.Kind == mdbx.TreeProgressPartialV1, "retry crossed new committed without rollback: %+v", envelope)
	logicalMDBXAssert(t, a.ActiveGenerationID == 1 && envelope.LagGenerationID == 2 && a.Replay != nil && a.Replay.TargetGenerationID == 3 && envelope.TargetLagGenerationID == 4 && a.NextGenerationID == 5, "retry crossed new kept the allocated pair: %+v", envelope)
	logicalMDBXAssert(t, envelope.SourceIntent != nil, "retry crossed new preserved the retained carrier")
}

// TestImageEntryFixtureRetryDefiniteAbortProjectsOld exercises a failed write-transaction begin
// on the retry path: the definite abort projects OLD with no session, retains its native
// terminal on the closed handle, and leaves the seeded preimage untouched across a reopen.
func TestImageEntryFixtureRetryDefiniteAbortProjectsOld(t *testing.T) {
	store, owner, path := imageEntryNewStoreAtPath(t)
	cfg := mdbx.ConfigV1{Lower: 1 << 20, Now: 2 << 20, Upper: 256 << 20, Growth: 1 << 20, Shrink: 2 << 20, PageSize: 4096, MaxReaders: 492}
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	imageEntrySeedAuthority(t, store, owner, imageEntryRetryEnvelope(intent, 3))
	seeded, _ := imageEntryReadEnvelope(t, store)
	view := &imageEntryTestView{current: true}
	var out ImageEntryOutcomeV1
	evidence, err := mdbx.FixtureSelectedDamage(store, owner, mdbx.SelectedDamageWriteBeginTxnFull, 0, nil, func() {
		out = NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	})
	logicalMDBXAssert(t, err == nil, "retry definite abort fixture: %v", err)
	logicalMDBXAssert(t, evidence.Commits == 0, "retry definite abort committed nothing: %+v", evidence)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "retry definite abort is OLD: %+v", out)
	logicalMDBXAssert(t, out.Session == nil, "retry definite abort mints no session")
	logicalMDBXAssert(t, out.Stage == mdbx.UpdateStagePrewrite, "retry definite abort stays at prewrite: %+v", out)
	logicalMDBXAssert(t, imageEntryEngineClass(t, out.Err) == mdbx.EngineTransaction, "retry definite abort class: %v", out.Err)
	logicalMDBXAssert(t, out.Result == "LOCAL_RESOURCE_UNAVAILABLE(storage_transaction)", "retry definite abort Result class: %q", out.Result)
	imageEntryStoreConsumed(t, store)

	reopened, err := mdbx.OpenTreeV1(path, cfg, imageEntryDB)
	logicalMDBXAssert(t, err == nil, "reopen after retry definite abort: %v", err)
	t.Cleanup(func() { _ = reopened.Close() })
	after, present := imageEntryReadEnvelope(t, reopened)
	logicalMDBXAssert(t, present && reflect.DeepEqual(seeded, after), "retry definite abort wrote nothing")
}

// TestImageEntryClassificationCorpus is the executing classification corpus: the rejected
// defects and accepted branches project one deterministic CanonicalTruth with its refusal
// observable, on real format-3 Stores.
func TestImageEntryClassificationCorpus(t *testing.T) {
	const (
		archive = mdbx.StorageProfileArchiveV1
		pruned  = mdbx.StorageProfilePrunedV1
	)
	t.Run("first-install-archive", func(t *testing.T) { imageEntryCorpusFirstInstall(t, archive, "NEW") })
	t.Run("first-install-pruned", func(t *testing.T) { imageEntryCorpusFirstInstall(t, pruned, "NEW") })
	t.Run("replacement-first-install", func(t *testing.T) {
		store, owner := imageEntryNewStore(t)
		intent := testValidImageSourceIntent(archive, true, ImageReplacementEconomyV1)
		limits := imageEntryLimits()
		limits.HasOuterOwner = true
		out := NewImageEntryOwnerV1(&imageEntryTestView{current: true}, limits).EnterImageTargetMDBX(context.Background(), store, owner, intent)
		logicalMDBXAssert(t, out.CanonicalTruth == "NEW" && out.Session != nil, "replacement first install: %+v", out)
		envelope, present := imageEntryReadEnvelope(t, store)
		logicalMDBXAssert(t, present, "replacement corpus envelope persisted")
		imageEntryAssertSessionLineage(t, out.Session, store, envelope)
	})
	t.Run("restart-over-image-partial", func(t *testing.T) {
		store, owner := imageEntryNewStore(t)
		intent := imageEntryIntent(archive)
		first := NewImageEntryOwnerV1(&imageEntryTestView{current: true}, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
		logicalMDBXAssert(t, first.CanonicalTruth == "NEW", "seed first install: %+v", first)
		second := NewImageEntryOwnerV1(&imageEntryTestView{current: true}, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
		logicalMDBXAssert(t, second.CanonicalTruth == "OLD" && second.Session == nil, "restart reuses IDs: %+v", second)
	})
	t.Run("below-base-tip", func(t *testing.T) {
		store, owner := imageEntryNewStore(t)
		intent := imageEntryIntent(archive)
		intent.Target.TipHeight = ImageMinBaseTipHeightV1 - 1
		out := NewImageEntryOwnerV1(&imageEntryTestView{current: true}, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
		logicalMDBXAssert(t, out.CanonicalTruth == "OLD" && out.Session == nil, "below-base tip refuses: %+v", out)
		logicalMDBXAssert(t, out.Result == replayEntryRecovery, "below-base tip class: %q", out.Result)
		_, present := imageEntryReadEnvelope(t, store)
		logicalMDBXAssert(t, !present, "below-base tip wrote nothing")
	})
	t.Run("corrupt-authority", func(t *testing.T) {
		store, owner := imageEntryNewStore(t)
		logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(store, 0, []byte{2}, []byte{0xde, 0xad}) == nil, "seed corrupt")
		out := NewImageEntryOwnerV1(&imageEntryTestView{current: true}, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, imageEntryIntent(archive))
		logicalMDBXAssert(t, out.CanonicalTruth == "OLD" && imageEntryEngineClass(t, out.Err) == mdbx.EngineIntegrity, "corrupt authority: %+v", out)
		logicalMDBXAssert(t, out.Result == selectedSideIntegrity, "corrupt authority class: %q", out.Result)
		imageEntryStoreConsumed(t, store)
	})
	t.Run("stale-guard", func(t *testing.T) {
		store, owner := imageEntryNewStore(t)
		out := NewImageEntryOwnerV1(&imageEntryTestView{current: false}, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, imageEntryIntent(archive))
		logicalMDBXAssert(t, out.CanonicalTruth == "OLD" && out.Session == nil, "stale guard: %+v", out)
		logicalMDBXAssert(t, out.Result == replayEntryStale, "stale guard class: %q", out.Result)
		imageEntryStoreOpen(t, store)
	})
	t.Run("capacity", func(t *testing.T) {
		store, _ := imageEntryNewStore(t)
		tiny, _ := mdbx.NewOperationReservationOwner(1000)
		out := NewImageEntryOwnerV1(&imageEntryTestView{current: true}, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, tiny, imageEntryIntent(archive))
		logicalMDBXAssert(t, out.CanonicalTruth == "OLD" && out.Session == nil, "capacity: %+v", out)
		logicalMDBXAssert(t, out.Result == selectedSideCapacity && out.Err != nil, "capacity class: %+v", out)
	})
	t.Run("sequence-exhaustion", func(t *testing.T) {
		store, owner := imageEntryNewStore(t)
		intent := imageEntryIntent(archive)
		imageEntrySeedAuthority(t, store, owner, imageEntryRetryEnvelope(intent, math.MaxUint64))
		out := NewImageEntryOwnerV1(&imageEntryTestView{current: true}, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
		logicalMDBXAssert(t, out.CanonicalTruth == "OLD" && out.Session == nil, "sequence exhaustion: %+v", out)
		logicalMDBXAssert(t, out.Result == selectedSideInvariant && out.Err != nil, "sequence exhaustion class: %+v", out)
		imageEntryStoreOpen(t, store)
	})
	t.Run("illegal-phase-none-stable", func(t *testing.T) {
		imageEntryCorpusIllegalPhase(t, archive, mdbx.StoragePhaseNoneV1, mdbx.StorageLifecycleStableV1, false)
	})
	t.Run("illegal-phase-no-carrier", func(t *testing.T) {
		imageEntryCorpusIllegalPhase(t, archive, mdbx.StoragePhaseNoneV1, mdbx.StorageLifecycleRecoveryRequiredV1, false)
	})
}

func imageEntryCorpusFirstInstall(t *testing.T, profile mdbx.StorageProfileV1, want string) {
	t.Helper()
	store, owner := imageEntryNewStore(t)
	out := NewImageEntryOwnerV1(&imageEntryTestView{current: true}, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, imageEntryIntent(profile))
	logicalMDBXAssert(t, out.CanonicalTruth == want, "first install %d: %+v", profile, out)
}

func imageEntryCorpusIllegalPhase(t *testing.T, profile mdbx.StorageProfileV1, phase mdbx.StoragePhaseV1, lifecycle mdbx.StorageLifecycleV1, withCarrier bool) {
	t.Helper()
	store, owner := imageEntryNewStore(t)
	intent := imageEntryIntent(profile)
	env := mdbx.TreeAuthorityV1{Authority: mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: profile, ActiveGenerationID: 1, NextGenerationID: 5, Phase: phase, Lifecycle: lifecycle}, LagGenerationID: 2}
	if lifecycle == mdbx.StorageLifecycleRecoveryRequiredV1 {
		pending := profile
		env.Authority.PendingTargetProfile = &pending
	}
	if withCarrier {
		carrier, err := intent.Encode()
		logicalMDBXMust2(carrier, err)
		env.SourceIntent = &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: carrier}
	}
	imageEntrySeedAuthority(t, store, owner, env)
	out := NewImageEntryOwnerV1(&imageEntryTestView{current: true}, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD" && out.Session == nil, "illegal phase %d/%d: %+v", phase, lifecycle, out)
	imageEntryStoreOpen(t, store)
}

// imageEntrySeedRetryForIdentity seeds a legal post-drain retry envelope for the retained
// identity-row tests.
func imageEntrySeedRetryForIdentity(t *testing.T) (*mdbx.Store, *mdbx.OperationReservationOwner, ImageSourceIntentV1) {
	t.Helper()
	store, owner := imageEntryNewStore(t)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	imageEntrySeedAuthority(t, store, owner, imageEntryRetryEnvelope(intent, 3))
	_, present := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, present, "retry preimage seeded")
	return store, owner, intent
}

// TestImageEntryFixtureZeroRetainedIdentityRowRefusesIntegrity refuses a retry whose required
// retained identity row 0x03 is the 32-byte zero row: canonical integrity, pure planner
// refusal, zero writes and an open Store (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryFixtureZeroRetainedIdentityRowRefusesIntegrity(t *testing.T) {
	store, owner, intent := imageEntrySeedRetryForIdentity(t)
	logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(store, 0, []byte{3}, make([]byte, 32)) == nil, "seed zero identity row")
	before, _ := imageEntryReadEnvelope(t, store)
	view := &imageEntryTestView{current: true}
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "zero identity row refuses OLD: %+v", out)
	logicalMDBXAssert(t, out.Result == selectedSideIntegrity, "zero identity row class: %q", out.Result)
	logicalMDBXAssert(t, out.Err != nil, "zero identity row keeps its error")
	logicalMDBXAssert(t, out.Session == nil, "zero identity row mints no session")
	logicalMDBXAssert(t, view.protects == 0, "zero identity row refuses before the guard: %d", view.protects)
	after, _ := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, reflect.DeepEqual(before, after), "zero identity row wrote nothing")
	imageEntryStoreOpen(t, store)
}

// TestImageEntryFixtureCorruptRetainedIdentityRowRefusesIntegrity refuses a retry whose
// required retained identity row 0x03 has an invalid width. The reader width bound refuses the
// row natively, so this corruption takes the infrastructure path: EngineIntegrity, a consumed
// Store handle and the exact integrity class. The planner refuses before a publication is
// built, so no write is attempted; the on-disk envelope is not re-read because open revalidates
// 0x03 (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryFixtureCorruptRetainedIdentityRowRefusesIntegrity(t *testing.T) {
	store, owner, _ := imageEntryNewStoreAtPath(t)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	imageEntrySeedAuthority(t, store, owner, imageEntryRetryEnvelope(intent, 3))
	logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(store, 0, []byte{3}, []byte{1, 2, 3}) == nil, "seed corrupt identity row")
	view := &imageEntryTestView{current: true}
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "corrupt identity row refuses OLD: %+v", out)
	logicalMDBXAssert(t, out.Result == selectedSideIntegrity, "corrupt identity row class: %q", out.Result)
	logicalMDBXAssert(t, imageEntryEngineClass(t, out.Err) == mdbx.EngineIntegrity, "corrupt identity row engine class: %v", out.Err)
	logicalMDBXAssert(t, out.Session == nil, "corrupt identity row mints no session")
	logicalMDBXAssert(t, view.protects == 0, "corrupt identity row refuses before the guard: %d", view.protects)
	imageEntryStoreConsumed(t, store)
}

// TestImageEntryFixtureAbsentRetainedIdentityRowRefusesIntegrity refuses a retry whose
// required retained identity row 0x03 is definitively absent: loss of a required retained row
// latches canonical integrity with zero writes and an open Store.
func TestImageEntryFixtureAbsentRetainedIdentityRowRefusesIntegrity(t *testing.T) {
	store, owner, intent := imageEntrySeedRetryForIdentity(t)
	logicalMDBXAssert(t, mdbx.FixtureStartupDeleteRow(store, 0, []byte{3}) == nil, "delete identity row")
	before, _ := imageEntryReadEnvelope(t, store)
	view := &imageEntryTestView{current: true}
	out := NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "absent identity row refuses OLD: %+v", out)
	logicalMDBXAssert(t, out.Result == selectedSideIntegrity, "absent identity row class: %q", out.Result)
	logicalMDBXAssert(t, out.Err != nil, "absent identity row keeps its error")
	logicalMDBXAssert(t, out.Session == nil, "absent identity row mints no session")
	logicalMDBXAssert(t, view.protects == 0, "absent identity row refuses before the guard: %d", view.protects)
	after, _ := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, reflect.DeepEqual(before, after), "absent identity row wrote nothing")
	imageEntryStoreOpen(t, store)
}

// TestImageEntryFixtureRetainedIdentityIOConsumesStore exercises a transient read failure on
// the required retained identity row 0x03: the EngineIO class is preserved, the exact
// storage_io suffix is reported and the Store handle is consumed.
func TestImageEntryFixtureRetainedIdentityIOConsumesStore(t *testing.T) {
	store, owner, intent := imageEntrySeedRetryForIdentity(t)
	view := &imageEntryTestView{current: true}
	var out ImageEntryOutcomeV1
	evidence, err := mdbx.FixtureSelectedDamage(store, owner, mdbx.SelectedDamageGetEIO, 0, []byte{3}, func() {
		out = NewImageEntryOwnerV1(view, imageEntryLimits()).EnterImageTargetMDBX(context.Background(), store, owner, intent)
	})
	logicalMDBXAssert(t, err == nil, "identity IO fixture: %v", err)
	logicalMDBXAssert(t, evidence.Faults == 1, "identity IO fired exactly once: %+v", evidence)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "identity IO is OLD: %+v", out)
	logicalMDBXAssert(t, out.Session == nil, "identity IO mints no session")
	logicalMDBXAssert(t, imageEntryEngineClass(t, out.Err) == mdbx.EngineIO, "identity IO class: %v", out.Err)
	logicalMDBXAssert(t, out.Result == "LOCAL_RESOURCE_UNAVAILABLE(storage_io)", "identity IO Result class: %q", out.Result)
	logicalMDBXAssert(t, view.protects == 0, "identity IO leaves the header guard unacquired: %d", view.protects)
	imageEntryStoreConsumed(t, store)
}
