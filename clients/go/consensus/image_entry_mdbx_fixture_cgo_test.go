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

// imageEntrySeedRetryForIdentity seeds a legal post-drain retry envelope.
func imageEntrySeedRetryForIdentity(t *testing.T) (*mdbx.Store, *mdbx.OperationReservationOwner, ImageSourceIntentV1) {
	t.Helper()
	store, owner := imageEntryNewStore(t)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	imageEntrySeedAuthority(t, store, owner, imageEntryRetryEnvelope(intent, 3))
	_, present := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, present, "retry preimage seeded")
	return store, owner, intent
}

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
	store, owner := imageEntryNewStore(t)
	var out ImageEntryOutcomeV1
	panicked := false
	func() {
		defer func() {
			if recover() != nil {
				panicked = true
			}
		}()
		out = imageEntryRun(t, context.Background(), store, owner, nil, imageEntryCfg(imageEntryIntent(mdbx.StorageProfileArchiveV1)))
	}()
	logicalMDBXAssert(t, !panicked, "nil view refuses without panicking")
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD" && out.Err != nil, "first install rejection: %+v", out)
	imageEntryStoreOpen(t, store)
}

// TestImageEntryFixtureRetryRejection enters a structurally invalid outer intent (Version 0)
// over a valid retained carrier (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryFixtureRetryRejection(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	imageEntrySeedAuthority(t, store, owner, imageEntryRetryEnvelope(intent, 3))
	before, _ := imageEntryReadEnvelope(t, store)
	bad := intent
	bad.Version = 0
	view := &imageEntryTestView{current: true}
	out := imageEntryRun(t, context.Background(), store, owner, view, imageEntryCfg(bad))
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD" && out.Err != nil, "retry rejection: %+v", out)
	logicalMDBXAssert(t, out.Result == selectedSideIntegrity, "retry rejection class: %q", out.Result)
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
	out := imageEntryRun(t, context.Background(), store, owner, view, imageEntryCfg(intent))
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
	out := imageEntryRun(t, context.Background(), store, owner, view, imageEntryCfg(intent))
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
		out = imageEntryRun(t, context.Background(), store, owner, view, imageEntryCfg(intent))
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
// intent and enters with a different one.
func TestImageEntryOuterIntentConflictsWithCarrierRefuses(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	carried := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	other := imageEntryIntent(mdbx.StorageProfilePrunedV1)
	imageEntrySeedAuthority(t, store, owner, imageEntryRetryEnvelope(carried, 3))
	before, _ := imageEntryReadEnvelope(t, store)
	view := &imageEntryTestView{current: true}
	out := imageEntryRun(t, context.Background(), store, owner, view, imageEntryCfg(other))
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
// a canonical intent.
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
	out := imageEntryRun(t, context.Background(), store, owner, view, imageEntryCfg(intent))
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
				out = imageEntryRun(t, context.Background(), store, owner, view, imageEntryCfg(intent))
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
		out = imageEntryRun(t, context.Background(), store, owner, &imageEntryTestView{current: true}, imageEntryCfg(intent))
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
		out = imageEntryRun(t, context.Background(), store, owner, view, imageEntryCfg(intent))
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
		first = imageEntryRun(t, context.Background(), store, owner, &imageEntryTestView{current: true}, imageEntryCfg(intent))
	})
	logicalMDBXAssert(t, err == nil && first.CanonicalTruth == "NEW", "crossed new: %+v %v", first, err)
	imageEntryStoreConsumed(t, store)

	second := imageEntryRun(t, context.Background(), store, owner, &imageEntryTestView{current: true}, imageEntryCfg(intent))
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
		out = imageEntryRun(t, context.Background(), store, owner, &imageEntryTestView{current: true}, imageEntryCfg(intent))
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
		out = imageEntryRun(t, context.Background(), store, owner, view, imageEntryCfg(intent))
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
				out = imageEntryRun(t, context.Background(), store, owner, view, imageEntryCfg(intent))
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
		out = imageEntryRun(t, context.Background(), store, owner, &imageEntryTestView{current: true}, imageEntryCfg(intent))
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
		out = imageEntryRun(t, context.Background(), store, owner, view, imageEntryCfg(intent))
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
		cfg := imageEntryCfg(intent)
		cfg.HasOuterOwner = true
		out := imageEntryRun(t, context.Background(), store, owner, &imageEntryTestView{current: true}, cfg)
		logicalMDBXAssert(t, out.CanonicalTruth == "NEW" && out.Session != nil, "replacement first install: %+v", out)
		envelope, present := imageEntryReadEnvelope(t, store)
		logicalMDBXAssert(t, present, "replacement corpus envelope persisted")
		imageEntryAssertSessionLineage(t, out.Session, store, envelope)
	})
	t.Run("restart-over-image-partial", func(t *testing.T) {
		store, owner := imageEntryNewStore(t)
		intent := imageEntryIntent(archive)
		first := imageEntryRun(t, context.Background(), store, owner, &imageEntryTestView{current: true}, imageEntryCfg(intent))
		logicalMDBXAssert(t, first.CanonicalTruth == "NEW", "seed first install: %+v", first)
		second := imageEntryRun(t, context.Background(), store, owner, &imageEntryTestView{current: true}, imageEntryCfg(intent))
		logicalMDBXAssert(t, second.CanonicalTruth == "OLD" && second.Session == nil, "restart reuses IDs: %+v", second)
	})
	t.Run("below-base-tip", func(t *testing.T) {
		store, owner := imageEntryNewStore(t)
		intent := imageEntryIntent(archive)
		intent.Target.TipHeight = ImageMinBaseTipHeightV1 - 1
		out := imageEntryRun(t, context.Background(), store, owner, &imageEntryTestView{current: true}, imageEntryCfg(intent))
		logicalMDBXAssert(t, out.CanonicalTruth == "OLD" && out.Session == nil, "below-base tip refuses: %+v", out)
		logicalMDBXAssert(t, out.Result == replayEntryRecovery, "below-base tip class: %q", out.Result)
		_, present := imageEntryReadEnvelope(t, store)
		logicalMDBXAssert(t, !present, "below-base tip wrote nothing")
	})
	t.Run("corrupt-authority", func(t *testing.T) {
		store, owner := imageEntryNewStore(t)
		logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(store, 0, []byte{2}, []byte{0xde, 0xad}) == nil, "seed corrupt")
		out := imageEntryRun(t, context.Background(), store, owner, &imageEntryTestView{current: true}, imageEntryCfg(imageEntryIntent(archive)))
		logicalMDBXAssert(t, out.CanonicalTruth == "OLD" && imageEntryEngineClass(t, out.Err) == mdbx.EngineIntegrity, "corrupt authority: %+v", out)
		logicalMDBXAssert(t, out.Result == selectedSideIntegrity, "corrupt authority class: %q", out.Result)
		imageEntryStoreConsumed(t, store)
	})
	t.Run("stale-guard", func(t *testing.T) {
		store, owner := imageEntryNewStore(t)
		out := imageEntryRun(t, context.Background(), store, owner, &imageEntryTestView{current: false}, imageEntryCfg(imageEntryIntent(archive)))
		logicalMDBXAssert(t, out.CanonicalTruth == "OLD" && out.Session == nil, "stale guard: %+v", out)
		logicalMDBXAssert(t, out.Result == replayEntryStale, "stale guard class: %q", out.Result)
		imageEntryStoreOpen(t, store)
	})
	t.Run("capacity", func(t *testing.T) {
		store, _ := imageEntryNewStore(t)
		tiny, _ := mdbx.NewOperationReservationOwner(1000)
		out := imageEntryRun(t, context.Background(), store, tiny, &imageEntryTestView{current: true}, imageEntryCfg(imageEntryIntent(archive)))
		logicalMDBXAssert(t, out.CanonicalTruth == "OLD" && out.Session == nil, "capacity: %+v", out)
		logicalMDBXAssert(t, out.Result == selectedSideCapacity && out.Err != nil, "capacity class: %+v", out)
	})
	t.Run("sequence-exhaustion", func(t *testing.T) {
		store, owner := imageEntryNewStore(t)
		intent := imageEntryIntent(archive)
		imageEntrySeedAuthority(t, store, owner, imageEntryRetryEnvelope(intent, math.MaxUint64))
		out := imageEntryRun(t, context.Background(), store, owner, &imageEntryTestView{current: true}, imageEntryCfg(intent))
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
	t.Run("d1-foreign-database-id", func(t *testing.T) {
		store, owner := imageEntryNewStore(t)
		intent := imageEntryIntent(archive)
		intent.DatabaseID = testHashByte(0x99)
		out := imageEntryRun(t, context.Background(), store, owner, &imageEntryTestView{current: true}, imageEntryCfg(intent))
		logicalMDBXAssert(t, out.CanonicalTruth == "OLD" && out.Session == nil, "d1 foreign database: %+v", out)
		logicalMDBXAssert(t, out.Result == replayEntryRecovery, "d1 foreign database class: %q", out.Result)
		_, present := imageEntryReadEnvelope(t, store)
		logicalMDBXAssert(t, !present, "d1 foreign database wrote nothing")
	})
	t.Run("d1-validate-failure", func(t *testing.T) {
		store, owner := imageEntryNewStore(t)
		intent := imageEntryIntent(archive)
		intent.Version = 2
		out := imageEntryRun(t, context.Background(), store, owner, &imageEntryTestView{current: true}, imageEntryCfg(intent))
		logicalMDBXAssert(t, out.CanonicalTruth == "OLD" && out.Session == nil, "d1 validate failure: %+v", out)
		logicalMDBXAssert(t, out.Result == replayEntryRecovery, "d1 validate failure class: %q", out.Result)
	})
	t.Run("d2-complete-progress", func(t *testing.T) {
		store, owner := imageEntryNewStore(t)
		pruned := imageEntryIntent(mdbx.StorageProfilePrunedV1)
		cp := testValidCheckpoint(pruned, mdbx.TreeProgressCompleteV1, true, nil)
		payload, err := cp.Encode()
		logicalMDBXMust2(payload, err)
		carrier, err := pruned.Encode()
		logicalMDBXMust2(carrier, err)
		imageEntrySeedAuthority(t, store, owner, imageEntryReplayEnvelope(mdbx.StorageProfilePrunedV1, pruned.Target, mdbx.TreeProgressV1{Kind: mdbx.TreeProgressCompleteV1, Payload: payload}, &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: carrier}))
		out := imageEntryRun(t, context.Background(), store, owner, &imageEntryTestView{current: true}, imageEntryCfg(pruned))
		logicalMDBXAssert(t, out.CanonicalTruth == "OLD" && out.Session == nil, "d2 complete: %+v", out)
		logicalMDBXAssert(t, out.Result == replayEntryRecovery, "d2 complete class: %q", out.Result)
		imageEntryStoreOpen(t, store)
	})
	t.Run("d4-damaged-carrier", func(t *testing.T) {
		store, owner := imageEntryNewStore(t)
		intent := imageEntryIntent(archive)
		pending := intent.Profile
		imageEntrySeedAuthority(t, store, owner, mdbx.TreeAuthorityV1{
			Authority: mdbx.StorageAuthorityV1{
				Version: 1, ActiveProfile: archive, PendingTargetProfile: &pending, ActiveGenerationID: 1, NextGenerationID: 5,
				Phase: mdbx.StoragePhasePruneGCV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1,
				Cleanup: &mdbx.CleanupV1{Spans: []mdbx.CleanupSpanV1{{Kind: mdbx.CleanupSpanGenerationV1, GenerationID: 4}}},
			},
			LagGenerationID: 2,
			SourceIntent:    &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: []byte("corrupt")},
		})
		out := imageEntryRun(t, context.Background(), store, owner, &imageEntryTestView{current: true}, imageEntryCfg(intent))
		logicalMDBXAssert(t, out.CanonicalTruth == "OLD" && out.Session == nil, "d4 damaged carrier: %+v", out)
		logicalMDBXAssert(t, out.Result == selectedSideIntegrity, "d4 damaged carrier class: %q", out.Result)
		imageEntryStoreOpen(t, store)
	})
}

func imageEntryCorpusFirstInstall(t *testing.T, profile mdbx.StorageProfileV1, want string) {
	t.Helper()
	store, owner := imageEntryNewStore(t)
	out := imageEntryRun(t, context.Background(), store, owner, &imageEntryTestView{current: true}, imageEntryCfg(imageEntryIntent(profile)))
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
	out := imageEntryRun(t, context.Background(), store, owner, &imageEntryTestView{current: true}, imageEntryCfg(intent))
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD" && out.Session == nil, "illegal phase %d/%d: %+v", phase, lifecycle, out)
	imageEntryStoreOpen(t, store)
}

// TestImageEntryFixtureZeroRetainedIdentityRowRefusesIntegrity refuses a retry whose required
// retained identity row 0x03 is the 32-byte zero row: canonical integrity, pure planner
// refusal, zero writes and an open Store (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryFixtureZeroRetainedIdentityRowRefusesIntegrity(t *testing.T) {
	store, owner, intent := imageEntrySeedRetryForIdentity(t)
	logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(store, 0, []byte{3}, make([]byte, 32)) == nil, "seed zero identity row")
	before, _ := imageEntryReadEnvelope(t, store)
	view := &imageEntryTestView{current: true}
	out := imageEntryRun(t, context.Background(), store, owner, view, imageEntryCfg(intent))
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
	out := imageEntryRun(t, context.Background(), store, owner, view, imageEntryCfg(intent))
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
	out := imageEntryRun(t, context.Background(), store, owner, view, imageEntryCfg(intent))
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
		out = imageEntryRun(t, context.Background(), store, owner, view, imageEntryCfg(intent))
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

// TestImageEntryFixtureJoinedAbortProjection exercises the H1 j1-j4 joined-abort cases
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryFixtureJoinedAbortProjection(t *testing.T) {
	const archive = mdbx.StorageProfileArchiveV1
	plain := imageEntryIntent(archive)

	// j1: a NONE/STABLE Store with the outer intent absent returns recovery_artifact, OLD/Prewrite,
	// no session, zero ProtectV1 calls and an Err with exactly two direct causes.
	t.Run("j1-none-stable-absent-intent", func(t *testing.T) {
		store, owner := imageEntryNewStore(t)
		imageEntrySeedAuthority(t, store, owner, mdbx.TreeAuthorityV1{Authority: mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: archive, ActiveGenerationID: 1, NextGenerationID: 5, Phase: mdbx.StoragePhaseNoneV1, Lifecycle: mdbx.StorageLifecycleStableV1}, LagGenerationID: 2})
		before, _ := imageEntryReadEnvelope(t, store)
		view := &imageEntryTestView{current: true}
		var out ImageEntryOutcomeV1
		evidence, err := mdbx.FixtureSelectedDamage(store, owner, mdbx.SelectedDamageAbortEIO, 0, []byte{2}, func() {
			out = imageEntryRun(t, context.Background(), store, owner, view, &ImageEntryConfigV1{MaxAuthorityBytes: mdbx.MaxMetadataBytes})
		})
		logicalMDBXAssert(t, err == nil, "j1 fixture: %v", err)
		logicalMDBXAssert(t, evidence.Faults == 1, "j1 fault fired once: %+v", evidence)
		imageEntryAssertRefusalOld(t, out, replayEntryRecovery, view, 0, 0, store, before, true, "j1")
		causes, ok := out.Err.(interface{ Unwrap() []error })
		logicalMDBXAssert(t, ok, "j1 Err is a join: %T", out.Err)
		if ok {
			direct := causes.Unwrap()
			logicalMDBXAssert(t, len(direct) == 2, "j1 Err has two direct causes: %d", len(direct))
		}
	})

	// j2: a matching restart input on a REPLAY IMAGE PARTIAL Store returns storage_io with a
	// non-nil raw Err and no session, not the restart outcome.
	t.Run("j2-matching-restart", func(t *testing.T) {
		store, owner := imageEntryNewStore(t)
		first := imageEntryRun(t, context.Background(), store, owner, &imageEntryTestView{current: true}, imageEntryCfg(plain))
		logicalMDBXAssert(t, first.CanonicalTruth == "NEW", "j2 seed first install: %+v", first)
		view := &imageEntryTestView{current: true}
		var out ImageEntryOutcomeV1
		_, err := mdbx.FixtureSelectedDamage(store, owner, mdbx.SelectedDamageAbortEIO, 0, []byte{2}, func() {
			out = imageEntryRun(t, context.Background(), store, owner, view, imageEntryCfg(plain))
		})
		logicalMDBXAssert(t, err == nil, "j2 fixture: %v", err)
		logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "j2 is OLD: %+v", out)
		logicalMDBXAssert(t, out.Stage == mdbx.UpdateStagePrewrite, "j2 stays at prewrite: %+v", out)
		logicalMDBXAssert(t, out.Err != nil, "j2 keeps its raw error")
		logicalMDBXAssert(t, out.Result == "LOCAL_RESOURCE_UNAVAILABLE(storage_io)", "j2 class: %q", out.Result)
		logicalMDBXAssert(t, out.Session == nil, "j2 mints no session")
		imageEntryStoreConsumed(t, store)
	})

	// j3: right after j1 and j2, the next View or Update on the same Store runs no callback and
	// returns the same error value, and a second ENTRY call makes zero ProtectV1 calls and returns
	// OLD/Prewrite with the same Err and the class TERMINAL_LOCAL_INVARIANT(evidence).
	t.Run("j3-second-entry-on-closed-store", func(t *testing.T) {
		store, owner := imageEntryNewStore(t)
		imageEntrySeedAuthority(t, store, owner, mdbx.TreeAuthorityV1{Authority: mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: archive, ActiveGenerationID: 1, NextGenerationID: 5, Phase: mdbx.StoragePhaseNoneV1, Lifecycle: mdbx.StorageLifecycleStableV1}, LagGenerationID: 2})
		var first ImageEntryOutcomeV1
		_, err := mdbx.FixtureSelectedDamage(store, owner, mdbx.SelectedDamageAbortEIO, 0, []byte{2}, func() {
			first = imageEntryRun(t, context.Background(), store, owner, &imageEntryTestView{current: true}, &ImageEntryConfigV1{MaxAuthorityBytes: mdbx.MaxMetadataBytes})
		})
		logicalMDBXAssert(t, err == nil, "j3 first fixture: %v", err)
		logicalMDBXAssert(t, first.Result == replayEntryRecovery, "j3 first call class: %q", first.Result)
		imageEntryStoreConsumed(t, store)

		ran := false
		sameErr := store.View(func(*mdbx.Reader) error { ran = true; return nil })
		logicalMDBXAssert(t, !ran && sameErr != nil, "j3 next View runs no callback: ran=%t err=%v", ran, sameErr)
		view := &imageEntryTestView{current: true}
		second := imageEntryRun(t, context.Background(), store, owner, view, &ImageEntryConfigV1{MaxAuthorityBytes: mdbx.MaxMetadataBytes})
		logicalMDBXAssert(t, view.protects == 0, "j3 second ENTRY makes zero ProtectV1 calls: %d", view.protects)
		logicalMDBXAssert(t, second.CanonicalTruth == "OLD", "j3 second ENTRY is OLD: %+v", second)
		logicalMDBXAssert(t, second.Stage == mdbx.UpdateStagePrewrite, "j3 second ENTRY stays at prewrite: %+v", second)
		logicalMDBXAssert(t, second.Err != nil && second.Err == first.Err, "j3 second ENTRY retains the same error: %v vs %v", second.Err, first.Err)
		logicalMDBXAssert(t, second.Result == selectedSideInvariant, "j3 second ENTRY class: %q", second.Result)
		logicalMDBXAssert(t, second.Session == nil, "j3 second ENTRY mints no session")
	})
}

// TestImageEntryFixtureProjectionBoundaryJoinedCauses pins the step 7 projection boundary
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryFixtureProjectionBoundaryJoinedCauses(t *testing.T) {
	plannerValue := &selectedSideFailure{result: replayEntryRecovery, cause: errors.New("planner decision")}
	integrityJoin := errors.Join(plannerValue, &mdbx.EngineError{Class: mdbx.EngineIntegrity})
	logicalMDBXAssert(t, imageEntryRefusalClass(integrityJoin) == selectedSideIntegrity, "joined integrity cause wins: %q", imageEntryRefusalClass(integrityJoin))
	invariantJoin := errors.Join(plannerValue, &mdbx.EngineError{Class: mdbx.EngineLocalInvariant})
	logicalMDBXAssert(t, imageEntryRefusalClass(invariantJoin) == selectedSideInvariant, "joined invariant cause wins: %q", imageEntryRefusalClass(invariantJoin))
}

// TestImageEntryFixtureTerminalClosedPrewriteRefusals pins the terminal-closed Prewrite
// refusal on both paths (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryFixtureTerminalClosedPrewriteRefusals(t *testing.T) {
	const archive = mdbx.StorageProfileArchiveV1
	plain := imageEntryIntent(archive)
	for _, c := range []struct {
		name     string
		scenario mdbx.SelectedDamageScenario
		retry    bool
		wantNew  bool
	}{
		{"first-install-retained-new", mdbx.SelectedDamageCommitNew, false, true},
		{"first-install-retained-unknown", mdbx.SelectedDamageCommitUnreadable, false, false},
		{"retry-retained-new", mdbx.SelectedDamageCommitNew, true, true},
		{"retry-retained-unknown", mdbx.SelectedDamageCommitUnreadable, true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			store, owner := imageEntryNewStore(t)
			if c.retry {
				imageEntrySeedAuthority(t, store, owner, imageEntryRetryEnvelope(plain, 3))
			}
			_, err := mdbx.FixtureSelectedDamage(store, owner, c.scenario, 0, []byte{2}, func() {
				imageEntryRun(t, context.Background(), store, owner, &imageEntryTestView{current: true}, imageEntryCfg(plain))
			})
			logicalMDBXAssert(t, err == nil, "%s crossing fixture: %v", c.name, err)
			imageEntryStoreConsumed(t, store)

			view := &imageEntryTestView{current: true}
			second := imageEntryRun(t, context.Background(), store, owner, view, imageEntryCfg(plain))
			logicalMDBXAssert(t, view.protects == 0, "%s second ENTRY makes zero ProtectV1 calls: %d", c.name, view.protects)
			logicalMDBXAssert(t, second.CanonicalTruth == "OLD", "%s closed store projects OLD: %+v", c.name, second)
			logicalMDBXAssert(t, second.Stage == mdbx.UpdateStagePrewrite, "%s closed store stays at prewrite: %+v", c.name, second)
			logicalMDBXAssert(t, second.Err != nil, "%s closed store keeps its terminal error", c.name)
			logicalMDBXAssert(t, second.Session == nil, "%s closed store mints no session", c.name)
			if c.wantNew {
				logicalMDBXAssert(t, second.Truth == mdbx.CommitTruthNew, "%s retains CommitTruthNew: %+v", c.name, second)
			} else {
				logicalMDBXAssert(t, second.Truth == mdbx.CommitTruthUnknown, "%s retains CommitTruthUnknown: %+v", c.name, second)
			}
		})
	}
}

// TestImageEntryFixtureFirstInstallPrecommitAbort pins the first-install precommit abort
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryFixtureFirstInstallPrecommitAbort(t *testing.T) {
	store, owner, path := imageEntryNewStoreAtPath(t)
	_ = path
	view := &imageEntryTestView{current: true}
	var out ImageEntryOutcomeV1
	evidence, err := mdbx.FixtureSelectedDamage(store, owner, mdbx.SelectedDamagePutEIO, 0, []byte{2}, func() {
		out = imageEntryRun(t, context.Background(), store, owner, view, imageEntryCfg(imageEntryIntent(mdbx.StorageProfileArchiveV1)))
	})
	logicalMDBXAssert(t, err == nil, "first-install precommit fixture: %v", err)
	logicalMDBXAssert(t, evidence.Faults == 1, "first-install precommit fault fired once: %+v", evidence)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "first-install precommit is OLD: %+v", out)
	logicalMDBXAssert(t, out.Stage == mdbx.UpdateStageWriteStartedDefinitelyPrecommit, "first-install precommit stage: %+v", out)
	logicalMDBXAssert(t, out.Session == nil, "first-install precommit mints no session")
	logicalMDBXAssert(t, out.Result == selectedSidePrecommit, "first-install precommit class: %q", out.Result)
	imageEntryStoreConsumed(t, store)
}
