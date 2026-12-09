//go:build rubin_mdbx_fixture && cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"context"
	"errors"
	"math"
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

// imageEntryAssertRefusalOldConsumed asserts the refusal tuple of an abort that consumed the
// Store handle (OLD/prewrite, class, retained error, no session, zero guards). Unlike
// imageEntryAssertRefusalOld it skips the post-entry envelope read a consumed handle cannot serve.
func imageEntryAssertRefusalOldConsumed(t *testing.T, out ImageEntryOutcomeV1, class string, view *imageEntryTestView, store *mdbx.Store, label string) {
	t.Helper()
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "%s refuses OLD: %+v", label, out)
	logicalMDBXAssert(t, out.Truth == mdbx.CommitTruthOld && out.Stage == mdbx.UpdateStagePrewrite, "%s raw tuple: %+v", label, out)
	logicalMDBXAssert(t, out.Result == class, "%s class: %q", label, out.Result)
	logicalMDBXAssert(t, out.Err != nil, "%s keeps its error", label)
	logicalMDBXAssert(t, out.Session == nil, "%s mints no session", label)
	if view != nil {
		logicalMDBXAssert(t, view.protects == 0 && view.releases == 0, "%s guard counts: %d/%d", label, view.protects, view.releases)
	}
	imageEntryStoreConsumed(t, store)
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
	imageEntryAssertRefusalOld(t, out, replayEntryRecovery, view, 0, 0, store, before, true, "retry rejection")
}

// TestImageEntryCorruptAuthorityClosesStoreWithoutGuard exercises a malformed 0x02: EngineIntegrity,
// a consumed Store handle and an unreached header guard — also below the base-tip height, where the
// authority read runs before the tip-height check and is not masked (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryCorruptAuthorityClosesStoreWithoutGuard(t *testing.T) {
	for _, belowBaseTip := range []bool{false, true} {
		name := "corrupt-authority"
		if belowBaseTip {
			name = "corrupt-authority-below-base-tip"
		}
		t.Run(name, func(t *testing.T) {
			store, owner := imageEntryNewStore(t)
			logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(store, 0, []byte{2}, []byte{0xde, 0xad, 0xbe, 0xef}) == nil, "seed corrupt authority")
			view := &imageEntryTestView{current: true}
			intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
			if belowBaseTip {
				intent.Target.TipHeight = ImageMinBaseTipHeightV1 - 1
			}
			out := imageEntryRun(t, context.Background(), store, owner, view, imageEntryCfg(intent))
			logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "%s is OLD: %+v", name, out)
			logicalMDBXAssert(t, out.Session == nil, "%s mints no session", name)
			logicalMDBXAssert(t, imageEntryEngineClass(t, out.Err) == mdbx.EngineIntegrity, "%s class: %v", name, out.Err)
			logicalMDBXAssert(t, out.Result == selectedSideIntegrity, "%s Result class: %q", name, out.Result)
			logicalMDBXAssert(t, view.protects == 0, "%s leaves the header guard unacquired: %d", name, view.protects)
			imageEntryStoreConsumed(t, store)
		})
	}
}

// TestImageEntryTransientIOConsumesStoreWithoutLatch exercises a transient read failure on 0x02
// on both paths — the retry only reaches a native read before its encoding refusal: the EngineIO
// class is preserved, the Store handle is consumed, and no durable latch row is written.
func TestImageEntryTransientIOConsumesStoreWithoutLatch(t *testing.T) {
	for _, retry := range []bool{false, true} {
		name := "transient-IO"
		if retry {
			name = "retry-read-fault"
		}
		t.Run(name, func(t *testing.T) {
			store, owner := imageEntryNewStore(t)
			intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
			if retry {
				imageEntrySeedAuthority(t, store, owner, imageEntryRetryEnvelope(intent, 3))
			}
			view := &imageEntryTestView{current: true}
			var out ImageEntryOutcomeV1
			evidence, err := mdbx.FixtureSelectedDamage(store, owner, mdbx.SelectedDamageGetEIO, 0, []byte{2}, func() {
				out = imageEntryRun(t, context.Background(), store, owner, view, imageEntryCfg(intent))
			})
			logicalMDBXAssert(t, err == nil, "%s fixture: %v", name, err)
			logicalMDBXAssert(t, evidence.Faults == 1, "%s fired exactly once: %+v", name, evidence)
			logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "%s is OLD: %+v", name, out)
			logicalMDBXAssert(t, out.Session == nil, "%s mints no session", name)
			logicalMDBXAssert(t, imageEntryEngineClass(t, out.Err) == mdbx.EngineIO, "%s class: %v", name, out.Err)
			logicalMDBXAssert(t, out.Result == "LOCAL_RESOURCE_UNAVAILABLE(storage_io)", "%s Result class: %q", name, out.Result)
			logicalMDBXAssert(t, view.protects == 0, "%s leaves the header guard unacquired: %d", name, view.protects)
			imageEntryStoreConsumed(t, store)
		})
	}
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
	imageEntryAssertRefusalOld(t, out, replayEntryRecovery, view, 0, 0, store, before, true, "conflicting intent")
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
	imageEntryAssertRefusalOld(t, out, selectedSideIntegrity, view, 0, 0, store, before, true, "malformed carrier")
}

// TestImageEntryFixtureCrossingTruths exercises the fault-injection crossing matrix on both paths:
// crossed OLD, crossed NEW and both UNKNOWN readbacks project deterministically with no session
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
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
		for _, retry := range []bool{false, true} {
			pass := "first-install"
			if retry {
				pass = "retry"
			}
			t.Run(pass+"-"+c.name, func(t *testing.T) {
				store, owner := imageEntryNewStore(t)
				intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
				if retry {
					imageEntrySeedAuthority(t, store, owner, imageEntryRetryEnvelope(intent, 3))
				}
				view := &imageEntryTestView{current: true}
				var out ImageEntryOutcomeV1
				evidence, err := mdbx.FixtureSelectedDamage(store, owner, c.scenario, 0, []byte{2}, func() {
					out = imageEntryRun(t, context.Background(), store, owner, view, imageEntryCfg(intent))
				})
				logicalMDBXAssert(t, err == nil, "%s fixture: %v", c.name, err)
				logicalMDBXAssert(t, evidence.Commits == 1, "%s reached the commit: %+v", c.name, evidence)
				logicalMDBXAssert(t, out.CanonicalTruth == c.canon, "%s projection: %+v want %s", c.name, out, c.canon)
				logicalMDBXAssert(t, out.Err != nil, "%s keeps its native error: %+v", c.name, out)
				logicalMDBXAssert(t, out.Result == c.result, "%s crossing class: %q want %q", c.name, out.Result, c.result)
				logicalMDBXAssert(t, out.Session == nil, "%s mints no session: %+v", c.name, out)
				logicalMDBXAssert(t, out.Stage == mdbx.UpdateStageCommitMayHaveCrossed, "%s crossed stage: %+v", c.name, out)
				imageEntryStoreConsumed(t, store)
			})
		}
	}
}

// TestImageEntryFixtureCrossedNewCommitsWithoutRollback confirms a crossed new commit keeps the
// committed envelope after a reopen while withholding a session — on the retry path the allocated
// generation pair and retained carrier too (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryFixtureCrossedNewCommitsWithoutRollback(t *testing.T) {
	for _, retry := range []bool{false, true} {
		name := "crossed-new"
		if retry {
			name = "retry-crossed-new"
		}
		t.Run(name, func(t *testing.T) {
			store, owner, path := imageEntryNewStoreAtPath(t)
			cfg := mdbx.ConfigV1{Lower: 1 << 20, Now: 2 << 20, Upper: 256 << 20, Growth: 1 << 20, Shrink: 2 << 20, PageSize: 4096, MaxReaders: 492}
			intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
			if retry {
				imageEntrySeedAuthority(t, store, owner, imageEntryRetryEnvelope(intent, 3))
			}
			var out ImageEntryOutcomeV1
			_, err := mdbx.FixtureSelectedDamage(store, owner, mdbx.SelectedDamageCommitNew, 0, []byte{2}, func() {
				out = imageEntryRun(t, context.Background(), store, owner, &imageEntryTestView{current: true}, imageEntryCfg(intent))
			})
			logicalMDBXAssert(t, err == nil, "%s fixture: %v", name, err)
			logicalMDBXAssert(t, out.CanonicalTruth == "NEW" && out.Session == nil, "%s projection: %+v", name, out)
			imageEntryStoreConsumed(t, store)

			reopened, err := mdbx.OpenTreeV1(path, cfg, imageEntryDB)
			logicalMDBXAssert(t, err == nil, "reopen after %s: %v", name, err)
			t.Cleanup(func() { _ = reopened.Close() })
			envelope, present := imageEntryReadEnvelope(t, reopened)
			a := envelope.Authority
			logicalMDBXAssert(t, present && a.Phase == mdbx.StoragePhaseReplayV1 && envelope.SourceKind == mdbx.TreeSourceImageV1, "%s committed without rollback: %+v", name, envelope)
			if retry {
				logicalMDBXAssert(t, envelope.Progress.Kind == mdbx.TreeProgressPartialV1, "%s kept the partial progress: %+v", name, envelope)
				logicalMDBXAssert(t, a.ActiveGenerationID == 1 && envelope.LagGenerationID == 2 && a.Replay != nil && a.Replay.TargetGenerationID == 3 && envelope.TargetLagGenerationID == 4 && a.NextGenerationID == 5, "%s kept the allocated pair: %+v", name, envelope)
				logicalMDBXAssert(t, envelope.SourceIntent != nil, "%s preserved the retained carrier", name)
			}
		})
	}
}

// TestImageEntryFixtureDefiniteAbortProjectsOld exercises a failed write-transaction begin on both
// paths: OLD with no session, a native terminal on the closed handle, and the preimage untouched
// across a reopen (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryFixtureDefiniteAbortProjectsOld(t *testing.T) {
	for _, retry := range []bool{false, true} {
		name := "first-install"
		if retry {
			name = "retry"
		}
		t.Run(name, func(t *testing.T) {
			store, owner, path := imageEntryNewStoreAtPath(t)
			cfg := mdbx.ConfigV1{Lower: 1 << 20, Now: 2 << 20, Upper: 256 << 20, Growth: 1 << 20, Shrink: 2 << 20, PageSize: 4096, MaxReaders: 492}
			intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
			var seeded mdbx.TreeAuthorityV1
			if retry {
				imageEntrySeedAuthority(t, store, owner, imageEntryRetryEnvelope(intent, 3))
				seeded, _ = imageEntryReadEnvelope(t, store)
			}
			view := &imageEntryTestView{current: true}
			var out ImageEntryOutcomeV1
			evidence, err := mdbx.FixtureSelectedDamage(store, owner, mdbx.SelectedDamageWriteBeginTxnFull, 0, nil, func() {
				out = imageEntryRun(t, context.Background(), store, owner, view, imageEntryCfg(intent))
			})
			logicalMDBXAssert(t, err == nil, "%s definite abort fixture: %v", name, err)
			logicalMDBXAssert(t, evidence.Commits == 0, "%s definite abort committed nothing: %+v", name, evidence)
			logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "%s definite abort is OLD: %+v", name, out)
			logicalMDBXAssert(t, out.Session == nil, "%s definite abort mints no session", name)
			logicalMDBXAssert(t, out.Stage == mdbx.UpdateStagePrewrite, "%s definite abort stays at prewrite: %+v", name, out)
			logicalMDBXAssert(t, imageEntryEngineClass(t, out.Err) == mdbx.EngineTransaction, "%s definite abort class: %v", name, out.Err)
			logicalMDBXAssert(t, out.Result == "LOCAL_RESOURCE_UNAVAILABLE(storage_transaction)", "%s definite abort Result class: %q", name, out.Result)
			imageEntryStoreConsumed(t, store)

			reopened, err := mdbx.OpenTreeV1(path, cfg, imageEntryDB)
			logicalMDBXAssert(t, err == nil, "reopen after %s definite abort: %v", name, err)
			t.Cleanup(func() { _ = reopened.Close() })
			after, present := imageEntryReadEnvelope(t, reopened)
			if retry {
				logicalMDBXAssert(t, present && reflect.DeepEqual(seeded, after), "%s definite abort wrote nothing", name)
			} else {
				logicalMDBXAssert(t, !present, "%s definite abort wrote nothing", name)
			}
		})
	}
}

// TestImageEntryFixtureRetryEnvelopePutEIOConsumesStoreWithoutLatch exercises a transient write
// failure on the final 0x02 authority write on both paths: EngineIO survives under the definite-
// precommit projection, the handle is consumed, and the preimage and counters stay unchanged.
func TestImageEntryFixtureRetryEnvelopePutEIOConsumesStoreWithoutLatch(t *testing.T) {
	for _, retry := range []bool{false, true} {
		name := "first-install-precommit"
		if retry {
			name = "envelope-put-eio"
		}
		t.Run(name, func(t *testing.T) {
			store, owner, path := imageEntryNewStoreAtPath(t)
			intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
			var before mdbx.TreeAuthorityV1
			if retry {
				imageEntrySeedAuthority(t, store, owner, imageEntryRetryEnvelope(intent, 3))
				var seeded bool
				before, seeded = imageEntryReadEnvelope(t, store)
				logicalMDBXAssert(t, seeded, "retry seed present")
			}
			view := &imageEntryTestView{current: true}
			var out ImageEntryOutcomeV1
			evidence, err := mdbx.FixtureSelectedDamage(store, owner, mdbx.SelectedDamagePutEIO, 0, []byte{2}, func() {
				out = imageEntryRun(t, context.Background(), store, owner, view, imageEntryCfg(intent))
			})
			logicalMDBXAssert(t, err == nil, "%s fixture: %v", name, err)
			logicalMDBXAssert(t, evidence.Faults == 1 && evidence.Commits == 0, "%s fired once and committed nothing: %+v", name, evidence)
			logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "%s is OLD: %+v", name, out)
			logicalMDBXAssert(t, out.Stage == mdbx.UpdateStageWriteStartedDefinitelyPrecommit, "%s stays at definite precommit: %+v", name, out)
			logicalMDBXAssert(t, out.Session == nil, "%s mints no session", name)
			logicalMDBXAssert(t, imageEntryEngineClass(t, out.Err) == mdbx.EngineIO, "%s class: %v", name, out.Err)
			logicalMDBXAssert(t, out.Result == selectedSidePrecommit, "%s Result class: %q", name, out.Result)
			logicalMDBXAssert(t, view.protects == 1 && view.releases == 1, "%s holds and releases the guard once: %d/%d", name, view.protects, view.releases)
			imageEntryStoreConsumed(t, store)

			cfg := mdbx.ConfigV1{Lower: 1 << 20, Now: 2 << 20, Upper: 256 << 20, Growth: 1 << 20, Shrink: 2 << 20, PageSize: 4096, MaxReaders: 492}
			reopened, err := mdbx.OpenTreeV1(path, cfg, imageEntryDB)
			logicalMDBXAssert(t, err == nil, "reopen after %s: %v", name, err)
			t.Cleanup(func() { _ = reopened.Close() })
			after, present := imageEntryReadEnvelope(t, reopened)
			if retry {
				logicalMDBXAssert(t, present && reflect.DeepEqual(before, after), "%s left the preimage unchanged", name)
			} else {
				logicalMDBXAssert(t, !present, "%s left the preimage unchanged", name)
			}
			for _, gen := range []uint64{3, 4} {
				_, counterPresent := imageEntryMetaRow(t, reopened, 0x10, gen)
				logicalMDBXAssert(t, !counterPresent, "%s left counter %d unwritten", name, gen)
			}
		})
	}
}

// TestImageEntryClassificationCorpus is the executing classification corpus: rejected defects and
// accepted branches project one deterministic CanonicalTruth with its refusal observable.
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
		imageEntryCorpusIntentRefusal(t, func(i *ImageSourceIntentV1) { i.Target.TipHeight = ImageMinBaseTipHeightV1 - 1 }, "below-base tip")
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
		imageEntryCorpusIllegalPhase(t, archive, mdbx.StoragePhaseNoneV1, mdbx.StorageLifecycleStableV1)
	})
	t.Run("illegal-phase-no-carrier", func(t *testing.T) {
		imageEntryCorpusIllegalPhase(t, archive, mdbx.StoragePhaseNoneV1, mdbx.StorageLifecycleRecoveryRequiredV1)
	})
	t.Run("d1-foreign-database-id", func(t *testing.T) {
		imageEntryCorpusIntentRefusal(t, func(i *ImageSourceIntentV1) { i.DatabaseID = testHashByte(0x99) }, "d1 foreign database")
	})
	t.Run("d1-validate-failure", func(t *testing.T) {
		imageEntryCorpusIntentRefusal(t, func(i *ImageSourceIntentV1) { i.Version = 2 }, "d1 validate failure")
	})
	t.Run("d2-complete-progress", func(t *testing.T) {
		store, owner := imageEntryNewStore(t)
		pruned := imageEntryIntent(mdbx.StorageProfilePrunedV1)
		cp := testValidCheckpoint(pruned, mdbx.TreeProgressCompleteV1, true, nil)
		payload := logicalMDBXMust(cp.Encode())
		carrier := logicalMDBXMust(pruned.Encode())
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

// imageEntryCorpusIntentRefusal runs a first-install attempt with a mutated archive intent and
// asserts the shared corpus refusal shape: recovery_artifact, no session, nothing written.
func imageEntryCorpusIntentRefusal(t *testing.T, mutate func(*ImageSourceIntentV1), label string) {
	t.Helper()
	store, owner := imageEntryNewStore(t)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	mutate(&intent)
	out := imageEntryRun(t, context.Background(), store, owner, &imageEntryTestView{current: true}, imageEntryCfg(intent))
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD" && out.Session == nil, "%s refuses: %+v", label, out)
	logicalMDBXAssert(t, out.Result == replayEntryRecovery, "%s class: %q", label, out.Result)
	_, present := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, !present, "%s wrote nothing", label)
}

func imageEntryCorpusIllegalPhase(t *testing.T, profile mdbx.StorageProfileV1, phase mdbx.StoragePhaseV1, lifecycle mdbx.StorageLifecycleV1) {
	t.Helper()
	store, owner := imageEntryNewStore(t)
	intent := imageEntryIntent(profile)
	env := mdbx.TreeAuthorityV1{Authority: mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: profile, ActiveGenerationID: 1, NextGenerationID: 5, Phase: phase, Lifecycle: lifecycle}, LagGenerationID: 2}
	if lifecycle == mdbx.StorageLifecycleRecoveryRequiredV1 {
		pending := profile
		env.Authority.PendingTargetProfile = &pending
	}
	imageEntrySeedAuthority(t, store, owner, env)
	out := imageEntryRun(t, context.Background(), store, owner, &imageEntryTestView{current: true}, imageEntryCfg(intent))
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD" && out.Session == nil, "illegal phase %d/%d: %+v", phase, lifecycle, out)
	imageEntryStoreOpen(t, store)
}

// TestImageEntryFixtureRetainedIdentityRowRefusals refuses a retry whose required retained
// identity row 0x03 is the zero row, absent or of invalid width: the zero/absent rows latch
// canonical integrity with zero writes and an open Store; the width bound is refused natively
// (EngineIntegrity, consumed handle — open revalidates 0x03) (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryFixtureRetainedIdentityRowRefusals(t *testing.T) {
	for _, c := range []struct {
		name     string
		consumed bool
		arm      func(t *testing.T, store *mdbx.Store)
	}{
		{"zero-row", false, func(t *testing.T, store *mdbx.Store) {
			logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(store, 0, []byte{3}, make([]byte, 32)) == nil, "seed zero identity row")
		}},
		{"absent-row", false, func(t *testing.T, store *mdbx.Store) {
			logicalMDBXAssert(t, mdbx.FixtureStartupDeleteRow(store, 0, []byte{3}) == nil, "delete identity row")
		}},
		{"corrupt-width-row", true, func(t *testing.T, store *mdbx.Store) {
			logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(store, 0, []byte{3}, []byte{1, 2, 3}) == nil, "seed corrupt identity row")
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			store, owner, intent := imageEntrySeedRetryForIdentity(t)
			c.arm(t, store)
			before, _ := imageEntryReadEnvelope(t, store)
			view := &imageEntryTestView{current: true}
			out := imageEntryRun(t, context.Background(), store, owner, view, imageEntryCfg(intent))
			logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "%s refuses OLD: %+v", c.name, out)
			logicalMDBXAssert(t, out.Result == selectedSideIntegrity, "%s class: %q", c.name, out.Result)
			logicalMDBXAssert(t, out.Session == nil, "%s mints no session", c.name)
			logicalMDBXAssert(t, view.protects == 0, "%s refuses before the guard: %d", c.name, view.protects)
			if c.consumed {
				logicalMDBXAssert(t, imageEntryEngineClass(t, out.Err) == mdbx.EngineIntegrity, "%s engine class: %v", c.name, out.Err)
				imageEntryStoreConsumed(t, store)
			} else {
				logicalMDBXAssert(t, out.Err != nil, "%s keeps its error", c.name)
				after, _ := imageEntryReadEnvelope(t, store)
				logicalMDBXAssert(t, reflect.DeepEqual(before, after), "%s wrote nothing", c.name)
				imageEntryStoreOpen(t, store)
			}
		})
	}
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

// TestImageEntryFixtureJoinedAbortProjection exercises the H1 j1-j3 and j5 joined-abort cases (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryFixtureJoinedAbortProjection(t *testing.T) {
	const archive = mdbx.StorageProfileArchiveV1
	plain := imageEntryIntent(archive)

	// j1: a NONE/STABLE Store with the outer intent absent returns recovery_artifact, OLD/Prewrite,
	// no session, zero ProtectV1 calls and an Err with exactly two direct causes.
	t.Run("j1-none-stable-absent-intent", func(t *testing.T) {
		store, owner := imageEntryNewStore(t)
		imageEntrySeedAuthority(t, store, owner, mdbx.TreeAuthorityV1{Authority: mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: archive, ActiveGenerationID: 1, NextGenerationID: 5, Phase: mdbx.StoragePhaseNoneV1, Lifecycle: mdbx.StorageLifecycleStableV1}, LagGenerationID: 2})
		view := &imageEntryTestView{current: true}
		var out ImageEntryOutcomeV1
		evidence, err := mdbx.FixtureSelectedDamage(store, owner, mdbx.SelectedDamageAbortEIO, 0, []byte{2}, func() {
			out = imageEntryRun(t, context.Background(), store, owner, view, &ImageEntryConfigV1{MaxAuthorityBytes: mdbx.MaxMetadataBytes})
		})
		logicalMDBXAssert(t, err == nil, "j1 fixture: %v", err)
		logicalMDBXAssert(t, evidence.Faults == 1, "j1 fault fired once: %+v", evidence)
		imageEntryAssertRefusalOldConsumed(t, out, replayEntryRecovery, view, store, "j1")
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
		view := &imageEntryTestView{current: true}
		second := imageEntryRun(t, context.Background(), store, owner, view, &ImageEntryConfigV1{MaxAuthorityBytes: mdbx.MaxMetadataBytes})
		logicalMDBXAssert(t, view.protects == 0, "j3 second ENTRY makes zero ProtectV1 calls: %d", view.protects)
		logicalMDBXAssert(t, second.CanonicalTruth == "OLD" && second.Stage == mdbx.UpdateStagePrewrite && second.Session == nil, "j3 second ENTRY tuple: %+v", second)
		logicalMDBXAssert(t, second.Err != nil && second.Err == first.Err, "j3 second ENTRY retains the same error: %v vs %v", second.Err, first.Err)
		logicalMDBXAssert(t, second.Result == selectedSideInvariant, "j3 second ENTRY class: %q", second.Result)
	})

	// j5: the native first-install reservation refusal joined with a native abort failure is not
	// that exact value, so the step 7 exception classes its capacity cause as storage_capacity.
	t.Run("j5-reservation-refusal-joined-abort", func(t *testing.T) {
		store, owner := imageEntryNewStore(t)
		// Pre-charge all but 1000 bytes of the lane so the caller hold fits and the native grow
		// (>= 5280) inside UpdateImageV1 is the one refused charge.
		precharge := mdbx.LaneMaxBytes - imageEntryCallerHoldBytes - 1000
		var out ImageEntryOutcomeV1
		wrapped := owner.WithOperation(mdbx.LaneOperation, func(account *mdbx.OperationAccount) error {
			return account.WithPhaseReservationV1(precharge, precharge, func(func() error) error {
				_, dmg := mdbx.FixtureSelectedDamage(store, owner, mdbx.SelectedDamageAbortEIO, 0, []byte{2}, func() {
					out = NewImageEntryOwnerV1().EnterImageTargetMDBX(context.Background(), store, account, &imageEntryTestView{current: true}, imageEntryCfg(imageEntryIntent(archive)))
				})
				return dmg
			})
		})
		logicalMDBXAssert(t, wrapped == nil, "j5 fixture: %v", wrapped)
		imageEntryAssertRefusalOldConsumed(t, out, selectedSideCapacity, nil, store, "j5")
		joined, ok := out.Err.(interface{ Unwrap() []error })
		logicalMDBXAssert(t, ok && len(joined.Unwrap()) == 2, "j5 Err is a two-cause join: %T", out.Err)
		if ok {
			direct := joined.Unwrap()
			logicalMDBXAssert(t, mdbx.IsOperationReservationCapacity(direct[0]) && imageEntryEngineClass(t, direct[1]) == mdbx.EngineIO, "j5 cause order: %v / %v", direct[0], direct[1])
		}
		second := &imageEntryTestView{current: true}
		again := imageEntryRun(t, context.Background(), store, owner, second, imageEntryCfg(imageEntryIntent(archive)))
		logicalMDBXAssert(t, second.protects == 0 && again.Result == selectedSideCapacity && again.Err == out.Err && again.CanonicalTruth == "OLD" && again.Stage == mdbx.UpdateStagePrewrite && again.Session == nil, "j5 second ENTRY: %d %q %v %+v", second.protects, again.Result, again.Err, again)
	})
}

// TestImageEntryFixtureProjectionBoundaryJoinedCauses pins the step 7 projection boundary (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func TestImageEntryFixtureProjectionBoundaryJoinedCauses(t *testing.T) {
	plannerValue := &selectedSideFailure{result: replayEntryRecovery, cause: errors.New("planner decision")}
	integrityJoin := errors.Join(plannerValue, &mdbx.EngineError{Class: mdbx.EngineIntegrity})
	logicalMDBXAssert(t, imageEntryRefusalClassFrom(plannerValue, integrityJoin) == selectedSideIntegrity, "joined integrity cause wins: %q", imageEntryRefusalClassFrom(plannerValue, integrityJoin))
	invariantJoin := errors.Join(plannerValue, &mdbx.EngineError{Class: mdbx.EngineLocalInvariant})
	logicalMDBXAssert(t, imageEntryRefusalClassFrom(plannerValue, invariantJoin) == selectedSideInvariant, "joined invariant cause wins: %q", imageEntryRefusalClassFrom(plannerValue, invariantJoin))
	// j6: the owner's capacity refusal joined with an abort cause is not that exact value, so the
	// step 7 exception counts it as storage_capacity; integrity and invariant still win over it.
	tiny, _ := mdbx.NewOperationReservationOwner(1000)
	capacity := tiny.WithReservation(1, func() error { return nil })
	logicalMDBXAssert(t, mdbx.IsOperationReservationCapacity(capacity), "j6 sentinel captured: %v", capacity)
	capacityIntegrity := errors.Join(capacity, &mdbx.EngineError{Class: mdbx.EngineIntegrity})
	logicalMDBXAssert(t, imageEntryRefusalClassFrom(nil, capacityIntegrity) == selectedSideIntegrity, "j6 integrity wins: %q", imageEntryRefusalClassFrom(nil, capacityIntegrity))
	capacityInvariant := errors.Join(capacity, &mdbx.EngineError{Class: mdbx.EngineLocalInvariant})
	logicalMDBXAssert(t, imageEntryRefusalClassFrom(nil, capacityInvariant) == selectedSideInvariant, "j6 invariant wins: %q", imageEntryRefusalClassFrom(nil, capacityInvariant))
}

// TestImageEntryFixtureTerminalClosedPrewriteRefusals pins the terminal-closed Prewrite refusal on both paths (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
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

// TestImageEntryFixtureAbsentIntentCarrierCases pins the absent-intent carrier adoption of the
// D3 retry and the D2 column coincides of the recovery_artifact column (RUBIN_MEMPOOL_POLICY.md
// Section 6.4.1.8, rows D2-D3).
func TestImageEntryFixtureAbsentIntentCarrierCases(t *testing.T) {
	const archive = mdbx.StorageProfileArchiveV1
	absent := &ImageEntryConfigV1{MaxAuthorityBytes: mdbx.MaxMetadataBytes}

	// Case 1 (A2(b), R5 second sentence): a D3 retry with the outer intent absent adopts the
	// retained carrier and commits the allocated g/g+1 pair with a live session.
	t.Run("d3-retry-absent-intent-adopts-carrier", func(t *testing.T) {
		store, owner := imageEntryNewStore(t)
		intent := imageEntryIntent(archive)
		imageEntrySeedAuthority(t, store, owner, imageEntryRetryEnvelope(intent, 3))
		out := imageEntryRun(t, context.Background(), store, owner, &imageEntryTestView{current: true}, absent)
		logicalMDBXAssert(t, out.CanonicalTruth == "NEW" && out.Err == nil, "absent-intent retry commits: %+v", out)
		logicalMDBXAssert(t, out.Session != nil && out.Session.IsValid(), "absent-intent retry mints a live session: %+v", out)
		envelope, present := imageEntryReadEnvelope(t, store)
		a := envelope.Authority
		logicalMDBXAssert(t, present && a.ActiveGenerationID == 1 && envelope.LagGenerationID == 2 && a.Replay != nil && a.Replay.TargetGenerationID == 3 && envelope.TargetLagGenerationID == 4 && a.NextGenerationID == 5, "absent-intent retry allocates g=3/g+1=4: %+v", envelope)
		logicalMDBXAssert(t, envelope.SourceIntent != nil, "absent-intent retry preserves the retained carrier")
		imageEntryAssertSessionLineage(t, out.Session, store, envelope)
		for _, gen := range []uint64{3, 4} {
			value, counterPresent := imageEntryMetaRow(t, store, 0x10, gen)
			logicalMDBXAssert(t, counterPresent && isZeroBytes(value), "absent-intent retry writes the zero counter pair gen %d: %x", gen, value)
		}
	})

	// Case 2a (A2(a), D2 recovery column): a D2 restart with the outer intent absent over a
	// non-replacement checkpoint resumes with zero writes and an open Store.
	t.Run("d2-restart-absent-intent-resumes", func(t *testing.T) {
		store, owner := imageEntryNewStore(t)
		plain := imageEntryIntent(archive)
		carrier := logicalMDBXMust(plain.Encode())
		imageEntrySeedAuthority(t, store, owner, imageEntryRestartEnvelope(t, plain, &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: carrier}))
		before, _ := imageEntryReadEnvelope(t, store)
		view := &imageEntryTestView{current: true}
		out := imageEntryRun(t, context.Background(), store, owner, view, absent)
		logicalMDBXAssert(t, out.CanonicalTruth == "OLD" && out.Result == "" && out.Err == nil, "absent-intent restart resumes: %+v", out)
		logicalMDBXAssert(t, out.Session == nil, "absent-intent restart mints no session")
		logicalMDBXAssert(t, view.protects == 0 && view.releases == 0 && view.versionReads == 0, "absent-intent restart acquires no guard: %d/%d/%d", view.protects, view.releases, view.versionReads)
		after, present := imageEntryReadEnvelope(t, store)
		logicalMDBXAssert(t, present && reflect.DeepEqual(before, after), "absent-intent restart wrote nothing")
		imageEntryStoreOpen(t, store)
	})

	// Case 2b (R5, D2 recovery column): a replacement checkpoint with the declaration true and
	// the outer intent absent refuses with recovery_artifact.
	t.Run("d2-replacement-absent-intent-declared-refuses", func(t *testing.T) {
		store, owner := imageEntryNewStore(t)
		replacement := testValidImageSourceIntent(archive, true, ImageReplacementEconomyV1)
		imageEntrySeedAuthority(t, store, owner, imageEntryRestartEnvelope(t, replacement, nil))
		before, _ := imageEntryReadEnvelope(t, store)
		view := &imageEntryTestView{current: true}
		cfg := &ImageEntryConfigV1{MaxAuthorityBytes: mdbx.MaxMetadataBytes, HasOuterOwner: true}
		out := imageEntryRun(t, context.Background(), store, owner, view, cfg)
		imageEntryAssertRefusalOld(t, out, replayEntryRecovery, view, 0, 0, store, before, true, "replacement checkpoint absent intent")
	})

	// Case 3 (R2(b) coinciding case 3): a replacement checkpoint whose DatabaseID is unequal to
	// meta 0x03 with the outer intent absent takes the canonical column over the recovery column.
	// The in-store carrier stays absent: a replacement carrier is invalid for classification.
	t.Run("d2-replacement-foreign-db-id-canonical-wins", func(t *testing.T) {
		store, owner := imageEntryNewStore(t)
		replacement := testValidImageSourceIntent(archive, true, ImageReplacementEconomyV1)
		replacement.DatabaseID = testHashByte(0x99)
		imageEntrySeedAuthority(t, store, owner, imageEntryRestartEnvelope(t, replacement, nil))
		before, _ := imageEntryReadEnvelope(t, store)
		view := &imageEntryTestView{current: true}
		cfg := &ImageEntryConfigV1{MaxAuthorityBytes: mdbx.MaxMetadataBytes, HasOuterOwner: true}
		out := imageEntryRun(t, context.Background(), store, owner, view, cfg)
		imageEntryAssertRefusalOld(t, out, selectedSideIntegrity, view, 0, 0, store, before, true, "replacement checkpoint foreign database id")
	})

	// Case 4 (D3 row, own member): a declaration true with the outer intent absent refuses on the
	// retry route before the carrier is read, pinning the declaration check itself.
	t.Run("d3-declared-outer-owner-absent-intent-refuses", func(t *testing.T) {
		store, owner := imageEntryNewStore(t)
		intent := imageEntryIntent(archive)
		imageEntrySeedAuthority(t, store, owner, imageEntryRetryEnvelope(intent, 3))
		before, _ := imageEntryReadEnvelope(t, store)
		view := &imageEntryTestView{current: true}
		cfg := &ImageEntryConfigV1{MaxAuthorityBytes: mdbx.MaxMetadataBytes, HasOuterOwner: true}
		out := imageEntryRun(t, context.Background(), store, owner, view, cfg)
		imageEntryAssertRefusalOld(t, out, replayEntryRecovery, view, 0, 0, store, before, true, "declared outer owner absent intent")
	})
}
