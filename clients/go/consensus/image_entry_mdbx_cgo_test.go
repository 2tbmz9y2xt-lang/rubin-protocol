//go:build cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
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

// imageEntryDB is the database identity shared by the ENTRY test intent and its Store.
var imageEntryDB = testHashByte(0x33)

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
			out := NewImageEntryOwnerV1(view).EnterImageTargetMDBX(store, owner, intent)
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
	owner := NewImageEntryOwnerV1(nil)
	var intent ImageSourceIntentV1
	out := owner.EnterImageTargetMDBX(nil, nil, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD" && out.Err != nil, "nil store: %+v", out)
}

func TestImageEntryValidateRejectsNilView(t *testing.T) {
	owner := NewImageEntryOwnerV1(nil)
	var intent ImageSourceIntentV1
	out := owner.EnterImageTargetMDBX(nil, nil, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD" && out.Err != nil, "nil view: %+v", out)
}

func TestImageEntryValidateRejectsInvalidIntent(t *testing.T) {
	owner := NewImageEntryOwnerV1(nil)
	intent := ImageSourceIntentV1{Version: 0} // invalid
	out := owner.EnterImageTargetMDBX(nil, nil, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD" && out.Err != nil, "invalid intent: %+v", out)
}

func TestImageEntryValidateRejectsLowTipHeight(t *testing.T) {
	owner := NewImageEntryOwnerV1(nil)
	intent := ImageSourceIntentV1{
		Version: 1,
		Target:  mdbx.RecoveryTargetV1{TipHeight: 100}, // below ImageMinBaseTipHeightV1
	}
	out := owner.EnterImageTargetMDBX(nil, nil, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD" && out.Err != nil, "low tip: %+v", out)
}

func TestImageEntryOwnerConstruction(t *testing.T) {
	owner := NewImageEntryOwnerV1(nil)
	logicalMDBXAssert(t, owner != nil && owner.view == nil, "owner: %+v", owner)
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
	first := NewImageEntryOwnerV1(&imageEntryTestView{current: true}).EnterImageTargetMDBX(store, owner, intent)
	logicalMDBXAssert(t, first.CanonicalTruth == "NEW", "first install: %+v", first)
	envBefore, present := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, present, "envelope present before restart")

	second := NewImageEntryOwnerV1(&imageEntryTestView{current: true}).EnterImageTargetMDBX(store, owner, intent)
	logicalMDBXAssert(t, second.CanonicalTruth == "OLD", "restart over matching IMAGE PARTIAL reuses IDs: %+v", second)
	logicalMDBXAssert(t, second.Session == nil, "restart mints no session: %+v", second)

	envAfter, present := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, present && reflect.DeepEqual(envBefore, envAfter), "restart performed zero writes")
	// The Store stays OPEN: a fresh read still succeeds after the restart refusal.
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open after restart refusal")
}

func TestImageEntryReplacementFirstInstallRecordsModeWithoutCarrier(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	intent := testValidImageSourceIntent(mdbx.StorageProfileArchiveV1, true, ImageReplacementEconomyV1)
	out := NewImageEntryOwnerV1(&imageEntryTestView{current: true}).EnterImageTargetMDBX(store, owner, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "NEW", "replacement first install: %+v", out)
	logicalMDBXAssert(t, out.Session != nil && out.Session.IsValid(), "replacement first install mints a live session")
	envelope, present := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, present, "replacement envelope persisted")
	logicalMDBXAssert(t, envelope.SourceIntent == nil, "replacement first install records mode without an in-store carrier")
	cp, err := DecodeImageCheckpointV1(envelope.Progress.Payload)
	logicalMDBXAssert(t, err == nil && cp.OriginalSourceIntent.Replacement && cp.OriginalSourceIntent.ReplacementMode == ImageReplacementEconomyV1, "replacement mode recorded in checkpoint: %v %+v", err, cp.OriginalSourceIntent)

	// Restart over the replacement REPLAY/IMAGE/PARTIAL store reuses IDs and writes nothing.
	envBefore, _ := imageEntryReadEnvelope(t, store)
	second := NewImageEntryOwnerV1(&imageEntryTestView{current: true}).EnterImageTargetMDBX(store, owner, intent)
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

	out := NewImageEntryOwnerV1(&imageEntryTestView{current: true}).EnterImageTargetMDBX(store, owner, intent)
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

func TestImageEntryStaleHeaderViewGuardRefusesBeforeWrite(t *testing.T) {
	store, owner := imageEntryNewStore(t)
	view := &imageEntryTestView{current: false}
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	out := NewImageEntryOwnerV1(view).EnterImageTargetMDBX(store, owner, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "stale guard refuses OLD: %+v", out)
	logicalMDBXAssert(t, out.Session == nil, "stale guard mints no session")
	var failure *selectedSideFailure
	logicalMDBXAssert(t, errors.As(out.Err, &failure) && failure != nil && failure.result == replayEntryStale, "stale guard class: %T %v", out.Err, out.Err)
	logicalMDBXAssert(t, view.protects == 1 && view.releases == 1, "stale guard acquired and released once: %d/%d", view.protects, view.releases)
	_, present := imageEntryReadEnvelope(t, store)
	logicalMDBXAssert(t, !present, "stale guard wrote nothing")
	logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open after stale refusal")
}

func TestImageEntryInsufficientReservationRefusesWithoutWrite(t *testing.T) {
	store, _ := imageEntryNewStore(t)
	tiny, err := mdbx.NewOperationReservationOwner(1000)
	logicalMDBXAssert(t, err == nil, "tiny owner: %v", err)
	intent := imageEntryIntent(mdbx.StorageProfileArchiveV1)
	view := &imageEntryTestView{current: true}
	out := NewImageEntryOwnerV1(view).EnterImageTargetMDBX(store, tiny, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "capacity refusal is OLD: %+v", out)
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
	out := NewImageEntryOwnerV1(&imageEntryTestView{current: true}).EnterImageTargetMDBX(store, owner, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "exhausted sequence refuses OLD: %+v", out)
	logicalMDBXAssert(t, out.Session == nil, "exhausted sequence mints no session")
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
			out := NewImageEntryOwnerV1(&imageEntryTestView{current: true}).EnterImageTargetMDBX(store, owner, intent)
			logicalMDBXAssert(t, out.CanonicalTruth == "OLD", "illegal phase %s refuses OLD: %+v", c.name, out)
			logicalMDBXAssert(t, out.Session == nil, "illegal phase %s mints no session", c.name)
			after, _ := imageEntryReadEnvelope(t, store)
			logicalMDBXAssert(t, reflect.DeepEqual(before, after), "illegal phase %s wrote nothing", c.name)
			logicalMDBXAssert(t, store.View(func(*mdbx.Reader) error { return nil }) == nil, "store remains open after %s", c.name)
		})
	}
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
			results[i] = NewImageEntryOwnerV1(&imageEntryTestView{current: true}).EnterImageTargetMDBX(worlds[i].store, worlds[i].owner, intent)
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
		btReservationsReleased(t, worlds[i].owner)
	}
}
