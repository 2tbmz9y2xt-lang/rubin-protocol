//go:build rubin_mdbx_fixture && cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"reflect"
	"slices"
	"testing"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

type (
	refusalDamage   = func(*testing.T, *admissionWorld)
	refusalEvidence = func(*testing.T, *refusalAttempt)
	// refusalRead is a refusal case with the number of native reads of rank 3 in the whole attempt and the fault that is armed when scenario is set.
	refusalRead struct {
		refusalCase
		headers  uint64
		scenario mdbx.SelectedDamageScenario // zero counts reads alone
		rank     uint8
		key      []byte
		walk     [2]uint64 // native pulls of ranks 1 and 8 up to a refusal of the walk
	}
	refusalStores struct{ pruned, short, whole *historyStored } // short and whole are ARCHIVE stores of 720 and 721 committed heights
)

const (
	refusalCurrent = ImageSeedRoleCurrentV1
	refusalLag     = ImageSeedRoleLagV1
)

var (
	refusalGet    = historyBudget{PointReads: 1, Comparisons: 1, Work: 1}                    // of one Get
	refusalHeader = historyBudget{PointReads: 1, HashBytes: 148, Comparisons: 2, Work: 2}    // of one header with the comparison of its own hash
	refusalLookup = historyBudget{HeaderLookups: 1, HashBytes: 148, Comparisons: 1, Work: 2} // of the target comparison

	refusalMissing = imageHistoryVerdict{"stored row", "missing row", "integrity", "target index candidate"}

	refusalConverts  = refusalWant{category: testOutcomeRecoveryArtifact, converts: true}
	refusalIntegrity = refusalWant{category: testOutcomeStoreIntegrity}
	refusalUnread    = refusalWant{category: testOutcomeRecoveryArtifact, unusable: true}
	refusalOwedRead  = refusalWant{category: testOutcomeCanonicalArtifactRead, unusable: true}
)

func (want refusalWant) at(costs ...historyBudget) refusalWant {
	want.spent = historySum(costs...)
	return want
}

func (want refusalWant) by(cause func(testing.TB, error)) refusalWant {
	want.cause = cause
	return want
}

func (want refusalWant) closed() refusalWant {
	want.unusable = true
	return want
}

// refusalWrongTarget is the integrity that the comparison finds with its three lookups at the pin, below the tip and at the tip.
func refusalWrongTarget(costs ...historyBudget) refusalWant {
	want := refusalIntegrity.at(append(costs, refusalLookup, refusalLookup, refusalLookup)...)
	return want.by(outcomeExpectSameErr(errImageCompleteTargetWrong))
}

func refusalStops(kind imageHistoryRefusalKind, cause error) func(testing.TB, error) {
	return func(t testing.TB, err error) {
		t.Helper()
		refusal, direct := any(err).(*imageHistoryRefusal)
		logicalMDBXAssert(t, direct && refusal.kind == kind && any(refusal.cause) == any(cause), "first cause = %v, want a refusal of kind %s with %v", err, kind, cause)
	}
}

// refusalNoRoom requires the refusal of a reservation with the error of the account.
func refusalNoRoom(t testing.TB, err error) {
	t.Helper()
	refusal, direct := any(err).(*imageHistoryRefusal)
	logicalMDBXAssert(t, direct && refusal.kind == "insufficient capacity" && mdbx.IsOperationReservationCapacity(refusal.cause), "first cause = %#v, want a refused reservation", err)
}

// refusalMismatch requires a cause that names role, kind and key.
func refusalMismatch(role ImageSeedRoleV1, kind ImageSeedMismatchKindV1, key []byte) func(testing.TB, error) {
	return func(t testing.TB, err error) {
		t.Helper()
		want := fmt.Sprintf("persisted IMAGE seed mismatch: role %d, kind %d, key %s", role, kind, hex.EncodeToString(key))
		logicalMDBXAssert(t, err != nil && err.Error() == want, "first cause = %v, want %s", err, want)
	}
}

// check counts the native reads of the attempt under its scenario. Its native Gets are the point reads of the grant, its pulls on ranks 2 and 7 those of
// the returned pages and its lookups of the source the header lookups of the grant. A refused page has pulls that the grant does not observe. Before the
// walk no entry or node is pulled, after it those of the whole walk, and no other rank at all.
func (tc *refusalRead) check(t *testing.T) *refusalAttempt {
	t.Helper()
	scenario, prepare := max(tc.scenario, mdbx.SelectedDamageProbeOnly), tc.prepare
	var counts *mdbx.SelectedDamageEvidence
	tc.prepare = func(t *testing.T, a *refusalAttempt) {
		counts = a.selected(t, scenario, tc.rank, tc.key)
		if prepare != nil {
			prepare(t, a)
		}
	}
	a := tc.refusalCase.check(t)
	logicalMDBXAssert(t, allImageChecks(counts.OldGets[3] == tc.headers, counts.BeginWrite == 0, counts.Commits == 0), "native reads = %+v, want %d headers", *counts, tc.headers)
	debits, gets, lookups := a.alias.Spent(), counts.NodeGets, uint64(0)
	for _, count := range counts.OldGets {
		gets += count
	}
	for _, site := range a.calls {
		if site == "lookup" {
			lookups++
		}
	}
	points, headers := a.first.PointReads+debits.PointReads-a.spent.PointReads, a.first.HeaderLookups+debits.HeaderLookups-a.spent.HeaderLookups
	logicalMDBXAssert(t, allImageChecks(gets == points, lookups == headers), "native Gets = %d and lookups = %d, want %d and %d", gets, lookups, points, headers)
	pulls, others := tc.walk, counts.OldPulls
	if a.planned {
		pulls = [2]uint64{24, 44} // two for each of the six entries and eleven nodes of both roles
	}
	others[2], others[7] = 0, 0
	logicalMDBXAssert(t, allImageChecks(others == [8]uint64{1: pulls[0]}, counts.NodePulls == pulls[1], counts.Deletes == 0), "native pulls = %+v, want %d entries and %d nodes", *counts, pulls[0], pulls[1])
	f := a.refusal.failure
	if refusedPage := f != nil && f.origin == "native read" && f.rank != 0 && !f.known; !refusedPage {
		logicalMDBXAssert(t, counts.OldPulls[2]+counts.OldPulls[7] == a.alias.Observed().ObservedPulls, "index pulls = %+v, want %d", counts.OldPulls, a.alias.Observed().ObservedPulls)
	}
	return a
}

func checkRefusalReads(t *testing.T, cases []refusalRead) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { tc.check(t) })
	}
}

func refusalAll(damages ...refusalDamage) refusalDamage {
	return func(t *testing.T, w *admissionWorld) {
		t.Helper()
		for _, damage := range damages {
			damage(t, w)
		}
	}
}

func refusalSeed(rank uint8, key, value []byte) refusalDamage {
	return func(t *testing.T, w *admissionWorld) {
		t.Helper()
		seedHistoryRow(t, w.historyTestWorld, rank, key, value)
	}
}

func refusalDrop(rank uint8, role ImageSeedRoleV1, height uint64) refusalDamage {
	return func(t *testing.T, w *admissionWorld) {
		t.Helper()
		dropHistoryRow(t, w.historyTestWorld, rank, w.historyPoint(t, rank, role, height).key)
	}
}

// refusalIndex stores the rank 2 or rank 7 row of height after change, or the right row.
func refusalIndex(rank uint8, role ImageSeedRoleV1, height uint64, change func(value []byte) []byte) refusalDamage {
	return func(t *testing.T, w *admissionWorld) {
		t.Helper()
		row := w.indexRow(t, rank, role, height)
		if change != nil {
			row.Value = change(row.Value)
		}
		seedHistoryRow(t, w.historyTestWorld, rank, row.Key, row.Value)
	}
}

// refusalStoreHeader stores the raw header of height from under the hash of height.
func refusalStoreHeader(height, from uint64) refusalDamage {
	return func(t *testing.T, w *admissionWorld) {
		t.Helper()
		seedHistoryRow(t, w.historyTestWorld, 3, w.facts[height].Hash[:], w.facts[from].RawHeader[:])
	}
}

func refusalWork(work byte) func([]byte) []byte {
	return func(value []byte) []byte { value[103] = work; return value }
}

func refusalNames(hash [32]byte) func([]byte) []byte {
	return func(value []byte) []byte { copy(value, hash[:]); return value }
}

func refusalWidth(width int) func([]byte) []byte {
	return func([]byte) []byte { return make([]byte, width) }
}

// refusalRetarget stores the target work 21602 in the authority. The path of a request keeps 15841.
func refusalRetarget(t *testing.T, w *admissionWorld) {
	t.Helper()
	work := imageCompleteWork40FromUint64(21_602)
	w.repack(t, func(tree *mdbx.TreeAuthorityV1) { tree.Authority.Replay.Target.CumulativeChainwork = work })
	w.reseal(t, func(cp *ImageCheckpointV1) { cp.OriginalSourceIntent.Target.CumulativeChainwork = work })
	w.authority = w.historyControl(t, 2)
}

func refusalExpect21602(request *ImageCompleteRequestV1) {
	request.Input.ExpectedOriginal.Intent.Target.CumulativeChainwork = imageCompleteWork40FromUint64(21_602)
}

// refusalRow requires the evidence of one damaged index row and, for a compared row, its stored and qualified value with the work below.
func refusalRow(rank uint8, role ImageSeedRoleV1, height uint64, field string) refusalEvidence {
	return func(t *testing.T, a *refusalAttempt) {
		t.Helper()
		w, f := a.world, a.refusal.failure
		assertHistoryEvidence(t, f, a.refusal.err, w.historyPoint(t, rank, role, height), imageHistoryVerdict{"stored row", field, "integrity", "target index candidate"}, nil)
		if field == "missing row" || field == "surplus row" {
			return
		}
		same, err := mdbx.FixtureRawRowEqual(w.store, rank, f.key, f.value)
		want, below := w.indexRow(t, rank, role, height).Value, imageCompleteWork40FromUint64(height)
		logicalMDBXAssert(t, allImageChecks(err == nil, same, bytes.Equal(f.want, want), f.below == below), "values of the row = %x %x %x, %v", f.value, f.want, f.below, err)
	}
}

// refusalNamedRow requires the surplus CURRENT rank 2 row of height with the hash that it names.
func refusalNamedRow(height uint64, hash [32]byte) refusalEvidence {
	return func(t *testing.T, a *refusalAttempt) {
		t.Helper()
		row := a.world.historyPoint(t, 2, refusalCurrent, height)
		row.hash = hash
		assertHistoryEvidence(t, a.refusal.failure, a.refusal.err, row, imageHistoryVerdict{"stored row", "surplus row", "integrity", "target index candidate"}, nil)
	}
}

func refusalShared(rank uint8, height uint64, field string) refusalEvidence {
	return func(t *testing.T, a *refusalAttempt) {
		t.Helper()
		assertHistoryEvidence(t, a.refusal.failure, a.refusal.err, a.world.historyPoint(t, rank, 0, height), imageHistoryVerdict{"shared damage", field, "integrity", "nonlocalizable"}, nil)
	}
}

func refusalMeta(tag byte, role ImageSeedRoleV1) imageHistoryRow {
	generation := map[ImageSeedRoleV1]uint64{refusalCurrent: 3, refusalLag: 4}[role]
	return imageHistoryRow{role: role, generation: generation, key: btMeta(tag, generation)}
}

func refusalControl(row imageHistoryRow, verdict imageHistoryVerdict) refusalEvidence {
	return func(t *testing.T, a *refusalAttempt) {
		t.Helper()
		assertHistoryEvidence(t, a.refusal.failure, a.refusal.err, row, verdict, nil)
	}
}

// refusalNative requires the identical error of a refused native read at the row that locate returns.
func refusalNative(locate func(*testing.T, *admissionWorld) imageHistoryRow, field, disposition, localization string) refusalEvidence {
	return func(t *testing.T, a *refusalAttempt) {
		t.Helper()
		_, direct := any(a.refusal.err).(*mdbx.EngineError)
		logicalMDBXAssert(t, direct, "read error = %#v", a.refusal.err)
		assertHistoryEvidence(t, a.refusal.failure, a.refusal.err, locate(t, a.world), historyNative(field, disposition, localization), a.refusal.err)
	}
}

func refusalPoint(rank uint8, role ImageSeedRoleV1, height uint64) func(*testing.T, *admissionWorld) imageHistoryRow {
	return func(t *testing.T, w *admissionWorld) imageHistoryRow {
		t.Helper()
		return w.historyPoint(t, rank, role, height)
	}
}

func refusalPrefix(rank uint8) func(*testing.T, *admissionWorld) imageHistoryRow {
	return func(_ *testing.T, w *admissionWorld) imageHistoryRow { return w.historyPrefix(rank, refusalCurrent) }
}

func refusalAt(row imageHistoryRow) func(*testing.T, *admissionWorld) imageHistoryRow {
	return func(*testing.T, *admissionWorld) imageHistoryRow { return row }
}

// refusalKeyError requires the page refusal of a stored key.
func refusalKeyError(t testing.TB, err error) {
	t.Helper()
	engine, direct := any(err).(*mdbx.EngineError)
	logicalMDBXAssert(t, direct, "key refusal = %#v", err)
	got := replayTreeRefusal{engine.Class, engine.Operation, engine.Code, engine.Diagnostic, engine.ReopenRequired}
	want := replayTreeRefusal{mdbx.EngineIntegrity, "prefix-page", -30793, "stored key outside SchemaV2 prefix-page domain", true}
	logicalMDBXAssert(t, allImageChecks(got == want, engine.Cause == nil, engine.TreeObservation == nil), "key refusal = %#v", engine)
}

// refusalStream requires the walk to stop with an error of role and stream and without a verdict or a mismatch.
func refusalStream(origin ImageSeedWalkOriginV1, role ImageSeedRoleV1, stream ImageSeedWalkStreamV1, err func(testing.TB, error)) refusalEvidence {
	return func(t *testing.T, a *refusalAttempt) {
		t.Helper()
		walk := *a.refusal.walk
		err(t, walk.Err)
		walk.Err = nil
		logicalMDBXAssert(t, walk == ImageSeedWalkOutcomeV1{Origin: origin, Role: role, Stream: stream}, "walk = %+v", walk)
	}
}

// refusalSeedMismatch requires the mismatch with its owned key, or without one for a nil key, after the end of the Reader.
func refusalSeedMismatch(role ImageSeedRoleV1, kind ImageSeedMismatchKindV1, key []byte) refusalEvidence {
	return func(t *testing.T, a *refusalAttempt) {
		t.Helper()
		walk := *a.refusal.walk
		found := walk.Mismatch
		walk.Mismatch = nil
		logicalMDBXAssert(t, walk == ImageSeedWalkOutcomeV1{Origin: ImageSeedWalkOriginMismatchV1, Role: role}, "walk = %+v", walk)
		logicalMDBXAssert(t, allImageChecks(found != nil && found.Role == role && found.Kind == kind && bytes.Equal(found.Key, key)), "mismatch = %+v, want role %d kind %d key %x", found, role, kind, key)
	}
}

// TestImageCompleteRefusalFixture covers damaged rows, refused reads and faults of the native owner.
func TestImageCompleteRefusalFixture(t *testing.T) {
	archives := newHistoryArchives(t, 0xd2, false, 720, 721)
	stores := refusalStores{refusalStore(t, newHistoryWorld(t, 0xd1, 6, mdbx.StorageProfilePrunedV1, false)), archives[720], archives[721]}
	for _, group := range []struct {
		name string
		run  func(*testing.T, refusalStores)
	}{
		{"index", testRefusalIndex},
		{"conversion", testRefusalConversion},
		{"required_headers", testRefusalHeaders},
		{"header_pairs", testRefusalHeaderPairs},
		{"surplus_rows", testRefusalSurplus},
		{"price", testRefusalPrice},
		{"counters", testRefusalCounters},
		{"other_target", testRefusalCountersOfOtherTarget},
		{"seeds", testRefusalSeeds},
		{"seed_reads", testRefusalSeedReads},
		{"missing_node", testRefusalMissingNode},
		{"refused_keys", testRefusalKeys},
		{"damaged_page", testRefusalDamagedPage},
		{"next_block", testRefusalNextBlock},
		{"shared_rows", testRefusalSharedRows},
		{"controls", testRefusalControls},
		{"target_controls", testRefusalTargetControls},
		{"duties", testRefusalDuties},
		{"walk_ceiling", testRefusalWalkCeiling},
		{"failed_reads", testRefusalFailedReads},
		{"confirming_header", testRefusalConfirmingHeader},
		{"confirming_polls", testRefusalConfirmingPolls},
		{"stopped_reads", testRefusalStoppedReads},
		{"without_header", testRefusalWithoutHeader},
		{"other_half", testRefusalOtherHalf},
		{"comparison", testRefusalComparison},
		{"row_count", testRefusalRowCount},
		{"header_states", testRefusalHeaderStates},
		{"path_fields", testRefusalPathFields},
	} {
		t.Run(group.name, func(t *testing.T) { group.run(t, stores) })
	}
}

// refusalWork3 is the ARCHIVE store whose CURRENT row at height 1 has the work 3 instead of 2.
func refusalWork3(s refusalStores, name string, more ...refusalDamage) refusalRead {
	damage := refusalAll(append([]refusalDamage{refusalIndex(2, refusalCurrent, 1, refusalWork(3))}, more...)...)
	return refusalRead{headers: 2, refusalCase: refusalCase{name: name, stored: s.short, damage: damage, evidence: refusalRow(2, refusalCurrent, 1, "index work")}}
}

// refusalActivePair stores the index rows of heights 0 to 2 in both generations of the active pair, whose tip is then height 2.
func refusalActivePair(t *testing.T, w *admissionWorld) {
	t.Helper()
	for _, generation := range []uint64{1, 2} {
		prefix := binary.BigEndian.AppendUint64(nil, generation)
		for height := range uint64(3) {
			for _, rank := range []uint8{2, 7} {
				row := w.indexRow(t, rank, refusalCurrent, height)
				seedHistoryRow(t, w.historyTestWorld, rank, append(bytes.Clone(prefix), row.Key[8:]...), row.Value)
			}
		}
		rows := refusalStoreRows(t, w.store, generation, 2)
		logicalMDBXAssert(t, len(rows) == 3 && binary.BigEndian.Uint64(rows[2].Key[8:]) == 2, "active rows of generation %d: %d", generation, len(rows))
	}
}

// refusalExclude stores an excluded branch in the authority. A request gives the same envelope.
func refusalExclude(t *testing.T, w *admissionWorld) {
	t.Helper()
	w.repack(t, func(tree *mdbx.TreeAuthorityV1) {
		tree.Authority.ExcludedInvalidBranch = &mdbx.InvalidBranchV1{FirstInvalidHeight: 3, FirstInvalidBlockHash: testHashByte(9), ExactConsensusError: []byte("TX_ERR_PARSE")}
	})
	w.authority = w.historyControl(t, 2)
	stored, err := mdbx.DecodeTreeAuthorityV1(w.authority)
	logicalMDBXAssert(t, err == nil && stored.Authority.ExcludedInvalidBranch != nil, "stored exclusion: %+v, %v", stored.Authority.ExcludedInvalidBranch, err)
}

func testRefusalIndex(t *testing.T, s refusalStores) {
	flipped := func(value []byte) []byte { value[32] ^= 1; return value }
	genesis, absent := s.short.world.facts[0].Hash, testHashByte(0x99)
	one, row := refusalConverts.at(refusalHeader), refusalRow
	work, wrong := refusalWork3(s, "work_of_height_1"), refusalWork3(s, "work_and_target", refusalRetarget)
	work.want, wrong.want, wrong.request = one, refusalWrongTarget(refusalHeader), refusalExpect21602
	tipped, active := one, refusalWork3(s, "active_pair_of_height_2", refusalActivePair)
	tipped.tip = 2
	active.want, active.request = tipped, func(request *ImageCompleteRequestV1) { *request.ActiveTip = 2 }
	checkRefusalReads(t, []refusalRead{
		work, wrong, active,
		{headers: 2, refusalCase: refusalCase{
			name: "work_beside_an_exclusion", stored: s.short, damage: refusalAll(refusalExclude, refusalIndex(2, refusalCurrent, 1, refusalWork(3))),
			evidence: row(2, refusalCurrent, 1, "index work"), want: one,
		}},
		{headers: 1, refusalCase: refusalCase{name: "missing_index_of_genesis", stored: s.short, damage: refusalDrop(2, refusalCurrent, 0), evidence: row(2, refusalCurrent, 0, "missing row"), want: one}},
		{headers: 1, refusalCase: refusalCase{
			name: "missing_owner_of_genesis", stored: s.whole, damage: refusalDrop(7, refusalLag, 0), evidence: row(7, refusalLag, 0, "missing row"), want: one,
		}},
		{headers: 2, refusalCase: refusalCase{name: "parent_of_height_1", stored: s.short, damage: refusalIndex(2, refusalCurrent, 1, flipped), evidence: row(2, refusalCurrent, 1, "index parent"), want: one}},
		{headers: 3, refusalCase: refusalCase{name: "work_of_height_2", stored: s.short, damage: refusalIndex(2, refusalCurrent, 2, refusalWork(2)), evidence: row(2, refusalCurrent, 2, "index work"), want: one}},
		{headers: 3, refusalCase: refusalCase{
			name: "hash_of_genesis", stored: s.short, damage: refusalIndex(2, refusalCurrent, 1, refusalNames(genesis)), evidence: row(2, refusalCurrent, 1, "index hash"),
			want: refusalConverts.at(refusalHeader, refusalHeader),
		}},
		{headers: 2, refusalCase: refusalCase{
			name: "hash_without_header", stored: s.short, damage: refusalIndex(2, refusalCurrent, 1, refusalNames(absent)), evidence: row(2, refusalCurrent, 1, "index hash"),
			want: refusalIntegrity.at(refusalGet),
		}},
	})
}

// testRefusalConversion commits the conversion that a decision requires and presents the request again before the drain. Another next generation in the
// request keeps the decision and stops the conversion.
func testRefusalConversion(t *testing.T, s refusalStores) {
	convert := func(t *testing.T, changed func(*mdbx.TreeAuthorityV1)) (a *refusalAttempt, before [32]byte, image [][]byte, converted rtWholeRun) {
		t.Helper()
		tc := refusalWork3(s, "")
		tc.want = refusalConverts.at(refusalHeader)
		if changed != nil {
			tc.want.envelope = changed
			tc.request = func(request *ImageCompleteRequestV1) { changed(request.Authority) }
		}
		a = tc.prepared(t)
		out := a.run(t, tc.want)
		tree := &btWorld{s: a.world.store, owner: a.world.owner}
		return a, a.world.image(t), rtImage(t, tree), rtWholePlan(t, tree, func(r *mdbx.Reader) (*mdbx.Reader, ReplayTargetConversionInputV1) {
			return r, ReplayTargetConversionInputV1{Reader: r, Envelope: out.ConversionEnvelope, ActiveTip: out.ConversionActiveTip, Cause: ReplayTargetConversionTargetLocalV1}
		}, nil)
	}
	t.Run("committed", func(t *testing.T) {
		a, _, _, converted := convert(t, nil)
		logicalMDBXAssert(t, allImageChecks(converted.err == nil, converted.truth == mdbx.CommitTruthNew), "conversion: %v %v", converted.truth, converted.err)
		stale := newRefusalAttempt(a.world)
		counts := stale.selected(t, mdbx.SelectedDamageProbeOnly, 0, nil)
		stale.run(t, refusalWant{category: testOutcomeStalePlan})
		refusalLaw(historyLawError(ImageCompleteFailureInvalidStoredV1, ImageCompleteSourceStoredEnvelopeV1, ImageCompleteFieldPhaseLifecycleV1, nil), "recovery artifact")(t, stale)
		logicalMDBXAssert(t, allImageChecks(counts.OldGets == [8]uint64{4}, counts.OldPulls == [8]uint64{}, counts.NodePulls == 0), "reads beside the controls: %+v", *counts)
		tree := &btWorld{s: a.world.store, owner: a.world.owner}
		before, image := rtEnvelope(t, tree), a.world.image(t)
		entry := (&imageEntryWorld{store: a.world.store, owner: a.world.owner}).run(t, context.Background(), &imageEntryView{version: 7}, imageEntryOwnerConfig(&a.world.intent, 7, false), 0)
		logicalMDBXAssert(t, allImageChecks(entry.Result == testOutcomeRecoveryArtifact, entry.Truth == mdbx.CommitTruthOld), "next entry: %+v", entry)
		cleanup, intent := before.Authority.Cleanup, before.SourceIntent
		logicalMDBXAssert(t, allImageChecks(cleanup != nil && len(cleanup.Spans) == 2, intent != nil && bytes.Equal(intent.Payload, logicalMDBXMust(a.world.intent.Encode())), a.world.image(t) == image), "cleanup %+v or intent %+v changed", cleanup, intent)
	})
	t.Run("other_next_generation", func(t *testing.T) {
		a, before, image, converted := convert(t, func(tree *mdbx.TreeAuthorityV1) { tree.Authority.NextGenerationID++ })
		next, entered := outcomeNextCall(t, a.world.historyTestWorld)
		logicalMDBXAssert(t, allImageChecks(entered, next.usableBefore, next.usableAfter, next.truth == mdbx.CommitTruthOld, any(next.err) == any(errHistoryStop)), "next call after the refused conversion: %+v", next)
		rtWholeRefused(t, &btWorld{s: a.world.store, owner: a.world.owner}, image, converted, testOutcomeStalePlan, "other next generation")
		logicalMDBXAssert(t, a.world.image(t) == before, "the stale conversion changed the stored bytes")
		refusalRow(2, refusalCurrent, 1, "index work")(t, a)
	})
}

// testRefusalHeaders covers index rows that name genesis, surplus owner rows and refused widths.
func testRefusalHeaders(t *testing.T, s refusalStores) {
	genesis, foreign := s.short.world.facts[0].Hash, testHashByte(0xee)
	foreignKey := append(binary.BigEndian.AppendUint64(nil, 3), foreign[:]...)
	target := func(rank uint8, height uint64) refusalEvidence {
		return refusalNative(refusalPoint(rank, refusalCurrent, height), "row width", "integrity", "target index candidate")
	}
	checkRefusalReads(t, []refusalRead{
		{headers: 3, refusalCase: refusalCase{
			name: "index_naming_genesis_without_path_header", stored: s.short, evidence: refusalRow(2, refusalCurrent, 1, "index hash"), want: refusalIntegrity.at(refusalHeader, refusalGet),
			damage: refusalAll(refusalIndex(2, refusalCurrent, 1, refusalNames(genesis)), refusalDrop(3, 0, 1)),
		}},
		{headers: 3, refusalCase: refusalCase{
			name: "pruned_lag_index_naming_genesis", stored: s.pruned, evidence: refusalRow(2, refusalLag, 1, "index hash"), want: refusalIntegrity.at(refusalHeader, refusalGet),
			damage: refusalAll(refusalStoreHeader(0, 0), refusalIndex(2, refusalCurrent, 1, nil), refusalIndex(2, refusalLag, 1, refusalNames(genesis))),
		}},
		{headers: 2, refusalCase: refusalCase{
			name: "pruned_current_index_naming_genesis", stored: s.pruned, evidence: refusalRow(2, refusalCurrent, 1, "index hash"), want: refusalConverts.at(refusalHeader),
			damage: refusalAll(refusalStoreHeader(0, 0), refusalIndex(2, refusalCurrent, 1, refusalNames(genesis)), refusalIndex(2, refusalLag, 1, nil)),
		}},
		{headers: 5, refusalCase: refusalCase{name: "pruned_owner_alone", stored: s.pruned, damage: refusalIndex(7, refusalCurrent, 5, nil), evidence: refusalRow(7, refusalCurrent, 5, "surplus row"), want: refusalConverts}},
		{headers: 1, refusalCase: refusalCase{name: "index_of_103_bytes", stored: s.short, damage: refusalIndex(2, refusalCurrent, 1, refusalWidth(103)), evidence: target(2, 1), want: refusalIntegrity.closed()}},
		{headers: 1, refusalCase: refusalCase{name: "owner_of_7_bytes", stored: s.short, damage: refusalIndex(7, refusalCurrent, 1, refusalWidth(7)), evidence: target(7, 1), want: refusalIntegrity.closed()}},
		{headers: 720, refusalCase: refusalCase{
			name: "foreign_owner_of_7_bytes", stored: s.short, damage: refusalSeed(7, foreignKey, make([]byte, 7)),
			evidence: refusalNative(refusalPrefix(7), "row width", "integrity", "target index candidate"), want: refusalConverts.closed(),
		}},
		{headers: 720, refusalCase: refusalCase{
			name: "foreign_owner_of_height_5", stored: s.short, damage: refusalSeed(7, foreignKey, mdbx.CanonicalOwnerValue(5)), want: refusalConverts,
			evidence: refusalControl(imageHistoryRow{rank: 7, role: refusalCurrent, known: true, generation: 3, height: 5, hash: foreign, key: foreignKey},
				imageHistoryVerdict{"stored row", "surplus row", "integrity", "target index candidate"}),
		}},
		{refusalCase: refusalCase{
			name: "binding_of_3_bytes", stored: s.pruned, damage: refusalSeed(0, btMeta(0x11, 3), make([]byte, 3)),
			evidence: refusalNative(refusalAt(refusalMeta(0x11, refusalCurrent)), "row width", "integrity", "nonlocalizable"), want: refusalConverts.closed(),
		}},
	})
}

// testRefusalHeaderPairs damages one index row beside its last required header and without it.
func testRefusalHeaderPairs(t *testing.T, s refusalStores) {
	genesis := s.short.world.facts[0].Hash
	atGenesis := func(header bool) refusalDamage {
		return func(t *testing.T, w *admissionWorld) {
			t.Helper()
			seedCompleteGenesisQuartet(t, w.historyTestWorld, header)
		}
	}
	var cases []refusalRead
	for _, tc := range []struct {
		name            string
		stored          *historyStored
		intact, damaged refusalDamage // with and without the last required header
		evidence        refusalEvidence
		headers         uint64
		costs           []historyBudget // before the last header
	}{
		{"missing_index", s.short, refusalDrop(2, refusalCurrent, 1), refusalAll(refusalDrop(2, refusalCurrent, 1), refusalDrop(3, 0, 1)), refusalRow(2, refusalCurrent, 1, "missing row"), 2, nil},
		{"owner_with_height_2", s.short, refusalIndex(7, refusalCurrent, 1, func([]byte) []byte { return mdbx.CanonicalOwnerValue(2) }), refusalAll(refusalIndex(7, refusalCurrent, 1, func([]byte) []byte { return mdbx.CanonicalOwnerValue(2) }), refusalDrop(3, 0, 1)), refusalRow(7, refusalCurrent, 1, "owner height"), 2, nil},
		{"pruned_missing_lag_owner", s.pruned, refusalAll(atGenesis(true), refusalDrop(7, refusalLag, 0)), refusalAll(atGenesis(false), refusalDrop(7, refusalLag, 0)), refusalRow(7, refusalLag, 0, "missing row"), 1, nil},
		{"pruned_missing_lag_index", s.pruned, refusalAll(refusalQuartet(2), refusalStoreHeader(2, 2), refusalDrop(2, refusalLag, 2)), refusalAll(refusalQuartet(2), refusalDrop(2, refusalLag, 2)), refusalRow(2, refusalLag, 2, "missing row"), 3, nil},
		{"lag_index_naming_genesis", s.short, refusalIndex(2, refusalLag, 1, refusalNames(genesis)), refusalAll(refusalIndex(2, refusalLag, 1, refusalNames(genesis)), refusalDrop(3, 0, 1)), refusalRow(2, refusalLag, 1, "index hash"), 3, []historyBudget{refusalHeader}},
		{"pruned_quartet_with_work_2", s.pruned, refusalAll(refusalQuartet(2), refusalStoreHeader(2, 2), refusalIndex(2, refusalCurrent, 2, refusalWork(2))), refusalAll(refusalQuartet(2), refusalIndex(2, refusalCurrent, 2, refusalWork(2))), refusalRow(2, refusalCurrent, 2, "index work"), 3, nil},
	} {
		cases = append(cases,
			refusalRead{headers: tc.headers, refusalCase: refusalCase{name: tc.name + "/with_header", stored: tc.stored, damage: tc.intact, evidence: tc.evidence, want: refusalConverts.at(append(tc.costs, refusalHeader)...)}},
			refusalRead{headers: tc.headers, refusalCase: refusalCase{name: tc.name + "/without_header", stored: tc.stored, damage: tc.damaged, evidence: tc.evidence, want: refusalIntegrity.at(append(tc.costs, refusalGet)...)}})
	}
	checkRefusalReads(t, cases)
}

// testRefusalHeaderStates removes a required header or stores under its hash the bytes of another nonce, and proves both headers of a PRUNED LAG row.
func testRefusalHeaderStates(t *testing.T, s refusalStores) {
	genesis, second, absent := s.short.world.facts[0].Hash, s.short.world.facts[2].Hash, testHashByte(0x99)
	other := func(height uint64) refusalDamage {
		return func(t *testing.T, w *admissionWorld) {
			t.Helper()
			own := w.facts[height]
			own.RawHeader[140]++ // the nonce
			seedHistoryRow(t, w.historyTestWorld, 3, own.Hash[:], own.RawHeader[:])
		}
	}
	names := func(hash [32]byte) refusalDamage { return refusalIndex(2, refusalCurrent, 1, refusalNames(hash)) }
	parent := refusalIndex(2, refusalCurrent, 1, func(value []byte) []byte { value[32] ^= 1; return value })
	owner := refusalIndex(7, refusalCurrent, 1, func([]byte) []byte { return mdbx.CanonicalOwnerValue(2) })
	pruned := func(hash [32]byte) refusalDamage { return refusalAll(names(hash), refusalIndex(2, refusalLag, 1, nil)) }
	lag := refusalAll(refusalStoreHeader(0, 0), refusalStoreHeader(1, 1), refusalIndex(2, refusalCurrent, 1, nil), refusalIndex(2, refusalLag, 1, refusalNames(genesis)))
	row := func(rank uint8, field string) refusalEvidence { return refusalRow(rank, refusalCurrent, 1, field) }
	for _, tc := range []struct {
		name     string
		stored   *historyStored
		damage   refusalDamage
		evidence refusalEvidence
		headers  uint64
		want     refusalWant
	}{
		{"parent_without_header", s.short, refusalAll(parent, refusalDrop(3, 0, 1)), row(2, "index parent"), 2, refusalIntegrity.at(refusalGet)},
		{"parent_beside_another_nonce", s.short, refusalAll(parent, other(1)), row(2, "index parent"), 2, refusalIntegrity.at(refusalHeader)},
		{"named_header_of_another_nonce", s.short, refusalAll(names(second), other(2)), row(2, "index hash"), 2, refusalIntegrity.at(refusalHeader)},
		{"path_header_of_another_nonce", s.short, refusalAll(names(genesis), other(1)), row(2, "index hash"), 3, refusalIntegrity.at(refusalHeader, refusalHeader)},
		{"pruned_index_naming_no_header", s.pruned, pruned(absent), row(2, "index hash"), 2, refusalIntegrity.at(refusalGet)},
		{"pruned_named_header_of_another_nonce", s.pruned, refusalAll(pruned(second), other(2)), row(2, "index hash"), 2, refusalIntegrity.at(refusalHeader)},
		{"missing_index_beside_another_nonce", s.short, refusalAll(refusalDrop(2, refusalCurrent, 1), other(1)), row(2, "missing row"), 2, refusalIntegrity.at(refusalHeader)},
		{"missing_owner_beside_another_nonce", s.short, refusalAll(refusalDrop(7, refusalCurrent, 1), other(1)), row(7, "missing row"), 2, refusalIntegrity.at(refusalHeader)},
		{"owner_height_beside_another_nonce", s.short, refusalAll(owner, other(1)), row(7, "owner height"), 2, refusalIntegrity.at(refusalHeader)},
		{"pruned_lag_index_with_both_headers", s.pruned, lag, refusalRow(2, refusalLag, 1, "index hash"), 3, refusalConverts.at(refusalHeader, refusalHeader)},
	} {
		checkRefusalReads(t, []refusalRead{{headers: tc.headers, refusalCase: refusalCase{name: tc.name, stored: tc.stored, damage: tc.damage, evidence: tc.evidence, want: tc.want}}})
	}
}

// refusalAboveBase is the PRUNED store with one CURRENT rank 2 row at height 721 that names hash.
func refusalAboveBase(s refusalStores, name string, hash [32]byte, more ...refusalDamage) refusalRead {
	damage := refusalAll(append(more, refusalIndex(2, refusalCurrent, 721, refusalNames(hash)))...)
	return refusalRead{headers: 722, refusalCase: refusalCase{name: name, stored: s.pruned, damage: damage, evidence: refusalNamedRow(721, hash)}}
}

func testRefusalSurplus(t *testing.T, s refusalStores) {
	genesis, absent := s.pruned.world.facts[0].Hash, testHashByte(0x99)
	above, known := refusalAboveBase(s, "above_the_base_naming_no_header", absent), refusalAboveBase(s, "above_the_base_naming_genesis", genesis, refusalStoreHeader(0, 0))
	above.want, known.want = refusalIntegrity.at(refusalGet, refusalGet), refusalConverts.at(refusalGet, refusalHeader)
	alone := refusalRow(2, refusalLag, 5, "surplus row")
	checkRefusalReads(t, []refusalRead{
		above, known,
		{headers: 6, refusalCase: refusalCase{
			name: "lag_alone_naming_no_header", stored: s.pruned, evidence: alone, want: refusalIntegrity.at(refusalGet, refusalGet),
			damage: refusalAll(refusalIndex(2, refusalLag, 5, refusalNames(absent)), refusalStoreHeader(5, 5)),
		}},
		{headers: 6, refusalCase: refusalCase{
			name: "lag_alone_naming_genesis", stored: s.pruned, evidence: alone, want: refusalConverts.at(refusalGet, refusalHeader),
			damage: refusalAll(refusalIndex(2, refusalLag, 5, refusalNames(genesis)), refusalStoreHeader(0, 0)),
		}},
	})
}

// testRefusalPrice leaves the exact price of the confirming reads after the finding, and one unit less in its point reads, hash bytes, comparisons and work.
func testRefusalPrice(t *testing.T, s refusalStores) {
	genesis := s.short.world.facts[0].Hash
	leave := func(left historyBudget) func(*testing.T, *refusalAttempt) {
		return func(_ *testing.T, a *refusalAttempt) { a.found = func() { a.leave(left) } }
	}
	capacity := refusalWant{category: testOutcomeStorageCapacity, cause: refusalStops("insufficient capacity", nil)}
	two := refusalRead{headers: 3, refusalCase: refusalCase{stored: s.short, damage: refusalIndex(2, refusalCurrent, 1, refusalNames(genesis)), evidence: refusalRow(2, refusalCurrent, 1, "index hash")}}
	missing := refusalRead{headers: 2, refusalCase: refusalCase{stored: s.short, damage: refusalDrop(7, refusalLag, 1), evidence: refusalRow(7, refusalLag, 1, "missing row")}}
	named := refusalRead{headers: 2, refusalCase: refusalCase{
		stored: s.pruned, evidence: refusalRow(2, refusalCurrent, 1, "index hash"),
		damage: refusalAll(refusalStoreHeader(0, 0), refusalIndex(2, refusalCurrent, 1, refusalNames(genesis)), refusalIndex(2, refusalLag, 1, nil)),
	}}
	for _, tc := range []struct {
		name  string
		read  refusalRead
		price historyBudget
		gets  uint64
	}{
		{"one_header", refusalWork3(s, ""), historyBudget{PointReads: 1, HashBytes: 148, Comparisons: 2, Work: 2}, 1},
		{"row_and_header", refusalAboveBase(s, "", genesis, refusalStoreHeader(0, 0)), historyBudget{PointReads: 2, HashBytes: 148, Comparisons: 3, Work: 3}, 1},
		{"two_headers", two, historyBudget{PointReads: 2, HashBytes: 296, Comparisons: 4, Work: 4}, 2},
		{"missing_owner", missing, historyBudget{PointReads: 1, HashBytes: 148, Comparisons: 2, Work: 2}, 1},
		{"pruned_named_header", named, historyBudget{PointReads: 1, HashBytes: 148, Comparisons: 2, Work: 2}, 1},
	} {
		t.Run(tc.name+"/exact", func(t *testing.T) {
			exact := tc.read
			exact.prepare, exact.want = leave(tc.price), refusalConverts.at(tc.price)
			a := exact.check(t)
			logicalMDBXAssert(t, a.alias.Remaining() == historyBudget{}, "left %+v", a.alias.Remaining())
		})
		for i, name := range map[int]string{0: "point_reads", 7: "hash_bytes", 8: "comparisons", 9: "work"} {
			t.Run(tc.name+"/short_"+name, func(t *testing.T) {
				short, left, restored := tc.read, tc.price, refusalConverts.at(tc.price)
				*left.counters()[i]--
				short.prepare, short.want, short.then = leave(left), capacity, &restored
				short.headers -= tc.gets
				short.check(t)
			})
		}
	}
	absent, lookup := refusalWork3(s, "absent_header", refusalDrop(3, 0, 1)), refusalWork3(s, "no_lookup", refusalRetarget)
	absent.prepare, absent.want = leave(refusalHeader), refusalIntegrity.at(refusalGet)
	lookup.prepare, lookup.request, lookup.want = leave(refusalHeader), refusalExpect21602, capacity.at(refusalHeader)
	checkRefusalReads(t, []refusalRead{absent, lookup})
}

func refusalDropControl(row imageHistoryRow) refusalDamage {
	return func(t *testing.T, w *admissionWorld) {
		t.Helper()
		dropHistoryRow(t, w.historyTestWorld, 0, row.key)
	}
}

func testRefusalCounters(t *testing.T, s refusalStores) {
	current, lag := refusalMeta(0x10, refusalCurrent), refusalMeta(0x10, refusalLag)
	checkRefusalReads(t, []refusalRead{
		{refusalCase: refusalCase{name: "missing_current", stored: s.pruned, damage: refusalDropControl(current), evidence: refusalControl(current, refusalMissing), want: refusalConverts}},
		{refusalCase: refusalCase{name: "missing_lag", stored: s.pruned, damage: refusalDropControl(lag), evidence: refusalControl(lag, refusalMissing), want: refusalConverts}},
		{refusalCase: refusalCase{
			name: "missing_authority", stored: s.pruned, damage: refusalDropControl(imageHistoryRow{key: []byte{2}}), want: refusalIntegrity,
			evidence: refusalControl(imageHistoryRow{key: []byte{2}}, historyControlVerdict("missing row")),
		}},
		{refusalCase: refusalCase{
			name: "conflicting_roles", stored: s.pruned, want: refusalIntegrity,
			damage: func(t *testing.T, w *admissionWorld) {
				t.Helper()
				raw := w.historyControl(t, 2)
				logicalMDBXAssert(t, binary.BigEndian.Uint64(raw[10:]) == 4, "target LAG generation in %x", raw[:18])
				binary.BigEndian.PutUint64(raw[10:], 3)
				seedHistoryRow(t, w.historyTestWorld, 0, []byte{2}, raw)
			},
			evidence: func(t *testing.T, a *refusalAttempt) {
				t.Helper()
				_, cause := mdbx.DecodeTreeAuthorityV1(a.world.historyControl(t, 2))
				logicalMDBXAssert(t, cause != nil, "the conflicting roles decode")
				assertHistoryEvidence(t, a.refusal.failure, a.refusal.err, imageHistoryRow{key: []byte{2}}, historyControlVerdict("tree authority"), cause)
			},
		}},
	})
}

// testRefusalCountersOfOtherTarget ends the comparison beside damage that requires no header: by a target work that the path disproves, by its source
// and by a path of another identity.
func testRefusalCountersOfOtherTarget(t *testing.T, s refusalStores) {
	current, leaf, short := refusalMeta(0x10, refusalCurrent), refusalFirstRow(t, s.pruned, 4, 8), refusalFirstRow(t, s.pruned, 3, 8)
	lag, binding, foreign := refusalMeta(0x10, refusalLag), refusalMeta(0x11, refusalCurrent), testHashByte(0xee)
	leaf.Value[0] ^= 0xff
	closed, read := refusalWrongTarget().closed(), fmt.Errorf("source read: %w", io.ErrUnexpectedEOF)
	closed.recorded = true
	checkRefusalReads(t, []refusalRead{
		{refusalCase: refusalCase{
			name: "missing_lag_and_target", stored: s.pruned, damage: refusalAll(refusalRetarget, refusalDropControl(lag)), request: refusalExpect21602,
			evidence: refusalControl(lag, refusalMissing), want: refusalWrongTarget(),
		}},
		{walk: [2]uint64{1, 0}, refusalCase: refusalCase{
			name: "entry_key_and_target", stored: s.pruned, damage: refusalAll(refusalRetarget, refusalSeed(1, append(binary.BigEndian.AppendUint64(nil, 3), make([]byte, 35)...), make([]byte, 20))),
			request: refusalExpect21602, evidence: refusalStream(ImageSeedWalkOriginNativeV1, refusalCurrent, ImageSeedWalkStreamEntryV1, refusalKeyError), want: closed,
		}},
		{headers: 720, refusalCase: refusalCase{
			name: "foreign_owner_of_7_bytes_and_target", stored: s.short, damage: refusalAll(refusalRetarget, refusalSeed(7, append(binary.BigEndian.AppendUint64(nil, 3), foreign[:]...), make([]byte, 7))),
			request: refusalExpect21602, evidence: refusalNative(refusalPrefix(7), "row width", "integrity", "target index candidate"), want: closed,
		}},
		{refusalCase: refusalCase{
			name: "binding_of_3_bytes_and_target", stored: s.pruned, damage: refusalAll(refusalRetarget, refusalSeed(0, binding.key, make([]byte, 3))), request: refusalExpect21602,
			evidence: refusalNative(refusalAt(binding), "row width", "integrity", "nonlocalizable"), want: closed,
		}},
		{refusalCase: refusalCase{
			name: "missing_current_and_target", stored: s.pruned, damage: refusalAll(refusalRetarget, refusalDropControl(current)), request: refusalExpect21602,
			evidence: refusalControl(current, refusalMissing), want: refusalWrongTarget(),
		}},
		{walk: [2]uint64{14, 24}, refusalCase: refusalCase{
			name: "unequal_leaf_and_target", stored: s.pruned, damage: refusalAll(refusalRetarget, refusalSeed(8, leaf.Key, leaf.Value)), request: refusalExpect21602,
			evidence: refusalSeedMismatch(refusalLag, ImageSeedMismatchNodeUnequalV1, leaf.Key), want: refusalWrongTarget(),
		}},
		{walk: [2]uint64{2, 1}, refusalCase: refusalCase{
			name: "leaf_of_31_bytes_and_target", stored: s.pruned, damage: refusalAll(refusalRetarget, refusalSeed(8, short.Key, make([]byte, 31))), request: refusalExpect21602,
			evidence: refusalStream(ImageSeedWalkOriginNativeV1, refusalCurrent, ImageSeedWalkStreamNodeV1, outcomeExpectEngine(mdbx.EngineIntegrity, "prefix-page", -30793)), want: closed,
		}},
		{refusalCase: refusalCase{
			name: "unread_pin_of_the_comparison", stored: s.pruned, damage: refusalAll(refusalRetarget, refusalDropControl(current)), request: refusalExpect21602,
			prepare: refusalFails(100, 1, read, func(*refusalAttempt) {}), evidence: refusalControl(current, refusalMissing),
			want: refusalWant{category: testOutcomeRecoveryArtifact}.at(historyBudget{HeaderLookups: 1, Work: 1}).by(outcomeExpectSameErr(read)),
		}},
		{refusalCase: refusalCase{
			name: "path_of_another_law", stored: s.pruned, damage: refusalDropControl(current), evidence: refusalControl(current, refusalMissing),
			request: func(request *ImageCompleteRequestV1) { request.Path.Context.LawPinDigest[0] ^= 1 },
			want:    refusalWant{category: testOutcomeLocalInvariant}.by(outcomeExpectSameErr(errImageCompleteTargetLocal)),
		}},
	})
}

// testRefusalPathFields gives a path that differs from the stored record in the named field alone, or in its whole base. The comparison takes that field
// from the stored record and finds a local contradiction.
func testRefusalPathFields(t *testing.T, s refusalStores) {
	current, below := refusalMeta(0x10, refusalCurrent), s.pruned.world.facts[719]
	local := refusalWant{category: testOutcomeLocalInvariant}.by(outcomeExpectSameErr(errImageCompleteTargetLocal))
	for _, tc := range []struct {
		name    string
		change  func(*ImageCompletePathV1)
		lookups []historyBudget
	}{
		{"release_pin", func(path *ImageCompletePathV1) { path.Context.ReleasePinDigest[0] ^= 1 }, nil},
		{"chain_id", func(path *ImageCompletePathV1) { path.Context.ChainID[0] ^= 1 }, nil},
		{"genesis_hash", func(path *ImageCompletePathV1) { path.Context.GenesisHash[0] ^= 1 }, nil},
		{"minimum_chain_work", func(path *ImageCompletePathV1) { path.Context.MinChainWork[39] ^= 1 }, nil},
		{"pin_height", func(path *ImageCompletePathV1) { path.Context.PinHeight++ }, []historyBudget{refusalLookup}},
		{"target_height", func(path *ImageCompletePathV1) { path.Target.TipHeight-- }, []historyBudget{refusalLookup, refusalLookup, refusalLookup}},
		{"target_hash", func(path *ImageCompletePathV1) { path.Target.TipHash[0] ^= 1 }, []historyBudget{refusalLookup, refusalLookup, refusalLookup}},
		{"base", func(path *ImageCompletePathV1) {
			path.Base.Height, path.Base.BlockHash, path.BaseHeader = below.Height, below.Hash, below.RawHeader
		}, []historyBudget{refusalLookup, refusalLookup, refusalLookup}},
	} {
		checkRefusalReads(t, []refusalRead{{refusalCase: refusalCase{
			name: tc.name, stored: s.pruned, damage: refusalDropControl(current), evidence: refusalControl(current, refusalMissing), want: local.at(tc.lookups...),
			request: func(request *ImageCompleteRequestV1) { tc.change(request.Path) },
		}}})
	}
}

// refusalRows returns the rank 1 or rank 8 rows of a target generation.
func refusalRows(t *testing.T, stored *historyStored, generation uint64, rank uint8) []mdbx.PrefixRow {
	t.Helper()
	return refusalStoreRows(t, stored.open(t).store, generation, rank)
}

func refusalStoreRows(t *testing.T, store *mdbx.Store, generation uint64, rank uint8) []mdbx.PrefixRow {
	t.Helper()
	return seedWalkRoleRows(t, &seedWalkWorld{chunkWorld: &chunkWorld{imageEntryWorld: &imageEntryWorld{store: store}}}, generation, rank)
}

func refusalFirstRow(t *testing.T, stored *historyStored, generation uint64, rank uint8) mdbx.PrefixRow {
	t.Helper()
	return refusalRows(t, stored, generation, rank)[0]
}

func testRefusalSeeds(t *testing.T, s refusalStores) {
	flip := func(generation uint64) (key []byte, damage refusalDamage) {
		row := refusalFirstRow(t, s.pruned, generation, 8)
		row.Value[0] ^= 0xff
		return row.Key, refusalSeed(8, row.Key, row.Value)
	}
	currentKey, current := flip(3)
	lagKey, lag := flip(4)
	entry, nodes := refusalFirstRow(t, s.pruned, 3, 1), refusalRows(t, s.pruned, 3, 8)
	added := testP2PKEntry(Outpoint{Txid: [32]byte{0: 0x05}}, SUITE_ID_ML_DSA_87, 10, 1, false)
	addedKey, err := mdbx.TreeNodeKey(3, mdbx.TreeNodeIDV1{Kind: mdbx.TreeNodeLeafV1, Depth: 288, RoutingKey: chunkKey(added)})
	logicalMDBXAssert(t, err == nil, "key of the added leaf: %v", err)
	flagged, extra := bytes.Clone(entry.Value), seedWalkExtraLeafKey(t, 3)
	flagged[len(flagged)-1] = 2
	for _, tc := range []struct {
		name   string
		damage refusalDamage
		role   ImageSeedRoleV1
		kind   ImageSeedMismatchKindV1
		key    []byte
		walk   [2]uint64
	}{
		{"unequal_lag_leaf", lag, refusalLag, 5, lagKey, [2]uint64{14, 24}},
		{"unequal_current_leaf", current, refusalCurrent, 5, currentKey, [2]uint64{2, 2}},
		{"unequal_leaves", refusalAll(current, lag), refusalCurrent, 5, currentKey, [2]uint64{2, 2}},
		{"extra_leaf", refusalSeed(8, extra, bytes.Repeat([]byte{0x5a}, 32)), refusalCurrent, 4, extra, [2]uint64{12, 22}},
		{"malformed_entry", refusalSeed(1, entry.Key, flagged), refusalCurrent, 1, entry.Key, [2]uint64{2, 0}},
		{"removed_entry", func(t *testing.T, w *admissionWorld) { dropHistoryRow(t, w.historyTestWorld, 1, entry.Key) }, refusalCurrent, 4, nodes[0].Key, [2]uint64{2, 2}},
		{"added_entry", refusalSeed(1, btUTXOKey(3, added.Outpoint), chunkBytes(added)[36:]), refusalCurrent, 3, addedKey, [2]uint64{6, 8}},
	} {
		checkRefusalReads(t, []refusalRead{{walk: tc.walk, refusalCase: refusalCase{
			name: tc.name, stored: s.pruned, damage: tc.damage, evidence: refusalSeedMismatch(tc.role, tc.kind, tc.key),
			want: refusalConverts.by(refusalMismatch(tc.role, tc.kind, tc.key)),
		}}})
	}
}

// testRefusalSeedReads covers a mismatch without a key and the native refusals of an entry or a node page.
func testRefusalSeedReads(t *testing.T, s refusalStores) {
	nodes, entry := refusalRows(t, s.pruned, 3, 8), refusalFirstRow(t, s.pruned, 3, 1)
	currentKey, unequal := nodes[0].Key, bytes.Clone(nodes[0].Value)
	unequal[0] ^= 0xff
	current := refusalSeed(8, currentKey, unequal)
	native := func(err func(testing.TB, error)) refusalEvidence {
		return refusalStream(ImageSeedWalkOriginNativeV1, refusalCurrent, ImageSeedWalkStreamNodeV1, err)
	}
	width := native(outcomeExpectEngine(mdbx.EngineIntegrity, "prefix-page", -30793))
	checkRefusalReads(t, []refusalRead{
		{walk: [2]uint64{12, 22}, refusalCase: refusalCase{
			name: "stored_size_of_533_bytes", stored: s.pruned, evidence: refusalSeedMismatch(refusalCurrent, 7, nil), want: refusalConverts.by(refusalMismatch(refusalCurrent, 7, nil)),
			damage: func(t *testing.T, w *admissionWorld) {
				t.Helper()
				w.reseal(t, func(cp *ImageCheckpointV1) { cp.LogicalBytes = 533 })
				w.authority = w.historyControl(t, 2)
			},
			request: func(request *ImageCompleteRequestV1) { request.Input.TerminalSummary.LogicalBytes = 533 },
		}},
		{walk: [2]uint64{1, 0}, refusalCase: refusalCase{
			name: "entry_of_19_bytes", stored: s.pruned, damage: refusalSeed(1, entry.Key, make([]byte, 19)), want: refusalConverts.closed(),
			evidence: refusalStream(ImageSeedWalkOriginNativeV1, refusalCurrent, ImageSeedWalkStreamEntryV1, outcomeExpectEngine(mdbx.EngineIntegrity, "prefix-page", -30793)),
		}},
		{walk: [2]uint64{2, 1}, refusalCase: refusalCase{name: "leaf_of_31_bytes", stored: s.pruned, damage: refusalSeed(8, currentKey, make([]byte, 31)), evidence: width, want: refusalConverts.closed()}},
		{walk: [2]uint64{2, 2}, refusalCase: refusalCase{
			name: "next_leaf_of_31_bytes", stored: s.pruned, damage: refusalAll(current, refusalSeed(8, nodes[1].Key, make([]byte, 31))), evidence: width, want: refusalConverts.closed(),
		}},
		{scenario: mdbx.SelectedDamageStartupPullEIO, rank: 8, key: append(bytes.Clone(currentKey), 0), walk: [2]uint64{2, 2}, refusalCase: refusalCase{
			name: "unread_next_leaf", stored: s.pruned, damage: current, evidence: native(outcomeExpectEngine(mdbx.EngineIO, "prefix-page", 5)), want: refusalUnread,
		}},
	})
}

// refusalPairRows returns the rank 1 and rank 8 rows and the counters of both target generations.
func refusalPairRows(t *testing.T, w *admissionWorld) (rows [4][]mdbx.PrefixRow, counters [2][]byte) {
	t.Helper()
	for i, generation := range []uint64{3, 4} {
		rows[i], rows[2+i] = refusalStoreRows(t, w.store, generation, 1), refusalStoreRows(t, w.store, generation, 8)
		counters[i] = rtImageRow(t, &btWorld{s: w.store}, btMeta(0x10, generation))
	}
	return rows, counters
}

// refusalRemoveNodes deletes the leaf with the key of damaged from both roles in one update with unchanged authority and counters.
func refusalRemoveNodes(t *testing.T, w *admissionWorld, damaged []byte, counter []byte) {
	t.Helper()
	meta, nodes := mdbx.TreeSchemaV1DBIs()[0], mdbx.TreeSchemaV1DBIs()[8]
	counters := imagePairRecord(meta, 0x10, 3, 4, counter)
	counters.Rows[0].BeforePresent, counters.Rows[1].BeforePresent = true, true
	pair := mdbx.TreeImageRecordV1{Kind: 1}
	for at, generation := range []uint64{3, 4} {
		key := append(binary.BigEndian.AppendUint64(nil, generation), damaged[8:]...)
		pair.Rows[at] = mdbx.Mutation{DBI: nodes, Key: key, BeforePresent: true, AfterKind: mdbx.AfterAbsent}
	}
	publication := mdbx.TreeImagePublicationV1{Tag: 2, RecordLimit: 2, Authority: w.authority, Replay: func(_ *mdbx.Reader, yield func(mdbx.TreeImageRecordV1) error) error {
		return imageHistorySteps(func() error { return yield(counters) }, func() error { return yield(pair) })
	}}
	err := w.owner.WithOperation(mdbx.LaneOperation, func(account *mdbx.OperationAccount) error {
		truth, _, _, err := w.store.UpdateImageV1(account, func(*mdbx.Reader) (mdbx.TreeImagePublicationV1, error) { return publication, nil })
		logicalMDBXAssert(t, truth == mdbx.CommitTruthNew, "leaf deletion: %v", truth)
		return err
	})
	logicalMDBXAssert(t, err == nil, "leaf deletion: %v", err)
}

// testRefusalMissingNode deletes the first leaf of both roles and restores that of the healthy role. The other rows of the pair stay.
func testRefusalMissingNode(t *testing.T, s refusalStores) {
	for i, role := range historyRoles {
		damaged, healthy := refusalFirstRow(t, s.pruned, 3+uint64(i), 8), refusalFirstRow(t, s.pruned, 4-uint64(i), 8)
		remove := func(t *testing.T, w *admissionWorld) {
			t.Helper()
			want, counters := refusalPairRows(t, w)
			refusalRemoveNodes(t, w, damaged.Key, counters[0])
			seedHistoryRow(t, w.historyTestWorld, 8, healthy.Key, healthy.Value)
			want[2+i] = slices.DeleteFunc(want[2+i], func(row mdbx.PrefixRow) bool { return bytes.Equal(row.Key, damaged.Key) })
			rows, kept := refusalPairRows(t, w)
			logicalMDBXAssert(t, allImageChecks(len(want[2+i]) == 10, reflect.DeepEqual(rows, want), reflect.DeepEqual(kept, counters)), "rows of the pair after the deletion: %d nodes of role %d", len(rows[2+i]), role)
			absent, err := mdbx.FixtureRawRowEqual(w.store, 8, damaged.Key, nil)
			logicalMDBXAssert(t, allImageChecks(err == nil, absent, bytes.Equal(w.historyControl(t, 2), w.authority)), "absent leaf = %t, %v", absent, err)
		}
		checkRefusalReads(t, []refusalRead{{walk: [2][2]uint64{{2, 2}, {14, 24}}[i], refusalCase: refusalCase{
			name: fmt.Sprintf("role_%d", role), stored: s.pruned, damage: remove, evidence: refusalSeedMismatch(role, 3, damaged.Key),
			want: refusalConverts.by(refusalMismatch(role, 3, damaged.Key)),
		}}})
	}
}

// testRefusalKeys seeds one row of the CURRENT target generation whose key has a malformed rest.
func testRefusalKeys(t *testing.T, s refusalStores) {
	walk := func(stream ImageSeedWalkStreamV1, err func(testing.TB, error)) refusalEvidence {
		return refusalStream(ImageSeedWalkOriginNativeV1, refusalCurrent, stream, err)
	}
	shape := outcomeExpectEngine(mdbx.EngineLocalInvariant, "prefix-page", -30779)
	index := func(rank uint8) refusalEvidence {
		return refusalNative(refusalPrefix(rank), "", "integrity", "nonlocalizable")
	}
	for _, tc := range []struct {
		name     string
		rank     uint8
		rest     []byte
		width    int
		evidence refusalEvidence
		headers  uint64
		want     refusalWant
		err      func(testing.TB, error)
		walk     [2]uint64
	}{
		{"node", 8, append(make([]byte, 36), 0, 1), 140, walk(ImageSeedWalkStreamNodeV1, refusalKeyError), 0, refusalConverts, refusalKeyError, [2]uint64{2, 1}},
		{"entry", 1, make([]byte, 35), 20, walk(ImageSeedWalkStreamEntryV1, refusalKeyError), 0, refusalConverts, refusalKeyError, [2]uint64{1, 0}},
		{"owner", 7, make([]byte, 31), 8, index(7), 721, refusalConverts, refusalKeyError, [2]uint64{}},
		{"index", 2, make([]byte, 7), 104, index(2), 721, refusalIntegrity, refusalKeyError, [2]uint64{}},
		{"node_of_78_bytes", 8, make([]byte, 70), 32, walk(ImageSeedWalkStreamNodeV1, shape), 0, refusalWant{category: testOutcomeLocalInvariant}, shape, [2]uint64{2, 1}},
	} {
		checkRefusalReads(t, []refusalRead{{headers: tc.headers, walk: tc.walk, refusalCase: refusalCase{
			name: tc.name, stored: s.pruned, damage: refusalSeed(tc.rank, append(binary.BigEndian.AppendUint64(nil, 3), tc.rest...), make([]byte, tc.width)), want: tc.want.closed(),
			prepare: func(t *testing.T, a *refusalAttempt) {
				a.found = func() { tc.err(t, a.refusal.err) } // the refusal itself comes before what the decision makes of it
			},
			evidence: tc.evidence,
		}}})
	}
}

// testRefusalDamagedPage damages the native page of the first CURRENT node before the walk. That refusal names no key or width of a stored row. The
// damaged file stays through the next native call and is then compared with the bytes that were prepared before the attempt.
func testRefusalDamagedPage(t *testing.T, s refusalStores) {
	key, corrupt := refusalFirstRow(t, s.pruned, 3, 8).Key, outcomeExpectEngine(mdbx.EngineIntegrity, "prefix-page", -30796)
	refused := refusalStream(ImageSeedWalkOriginNativeV1, refusalCurrent, ImageSeedWalkStreamNodeV1, corrupt)
	var data []byte
	tc := refusalRead{walk: [2]uint64{2, 1}, refusalCase: refusalCase{
		stored: s.pruned, want: refusalIntegrity.closed(),
		evidence: func(t *testing.T, a *refusalAttempt) {
			t.Helper()
			a.world.overwrite(t, data)
			refused(t, a)
		},
		prepare: func(t *testing.T, a *refusalAttempt) {
			w, reached := a.world, false
			data = w.data(t)
			damaged := changedCopies(t, data, key, func(changed []byte, at int) {
				copy(changed[at-at%4_096+16:], []byte{0xff, 0xff, 0xff, 0xff})
			})
			digest := sha256.Sum256(damaged)
			a.after = &digest
			a.hook = func(string) { // the first callback after the fourth and last Get of the history check
				if !reached && a.alias.Spent().PointReads == 4 {
					reached = true
					w.overwrite(t, damaged)
				}
			}
			a.found = func() { logicalMDBXAssert(t, reached, "the page was not damaged") }
		},
	}}
	tc.check(t)
}

// testRefusalNextBlock stores the block of height 720 beyond the 720 committed heights. The unfinished history keeps its evidence and its price.
func testRefusalNextBlock(t *testing.T, s refusalStores) {
	without := refusalRead{headers: 720, refusalCase: refusalCase{stored: s.short, evidence: refusalLaw(historyShortPrefix(), "recovery artifact"), want: *refusalShortHistory}}
	with := without
	with.damage = func(t *testing.T, w *admissionWorld) {
		t.Helper()
		seedHistoryRow(t, w.historyTestWorld, 3, w.facts[720].Hash[:], w.facts[720].RawHeader[:])
		seedHistoryRow(t, w.historyTestWorld, 4, w.facts[720].Hash[:], w.body(720))
	}
	plain, beyond := without.check(t), with.check(t)
	logicalMDBXAssert(t, plain.alias.Spent() == beyond.alias.Spent(), "spent %+v with the next block, want %+v", beyond.alias.Spent(), plain.alias.Spent())
}

// refusalWrongGenesis is the PRUNED store with the header of height 1 under the hash of genesis.
func refusalWrongGenesis(s refusalStores, name string) refusalRead {
	return refusalRead{headers: 1, refusalCase: refusalCase{name: name, stored: s.pruned, damage: refusalStoreHeader(0, 1), evidence: refusalShared(3, 0, "shared header"), want: refusalIntegrity}}
}

func testRefusalSharedRows(t *testing.T, s refusalStores) {
	checkRefusalReads(t, []refusalRead{
		refusalWrongGenesis(s, "other_header"),
		{headers: 1, refusalCase: refusalCase{
			name: "quartet_without_header", stored: s.pruned, evidence: refusalShared(3, 0, "missing row"), want: refusalIntegrity,
			damage: func(t *testing.T, w *admissionWorld) { seedCompleteGenesisQuartet(t, w.historyTestWorld, false) },
		}},
		{headers: 1, refusalCase: refusalCase{name: "missing_header", stored: s.short, damage: refusalDrop(3, 0, 0), evidence: refusalShared(3, 0, "missing row"), want: refusalIntegrity}},
		{headers: 1, refusalCase: refusalCase{name: "missing_body", stored: s.short, damage: refusalDrop(4, 0, 0), evidence: refusalShared(4, 0, "missing row"), want: refusalIntegrity}},
	})
}

// refusalBinding returns the CURRENT root binding that the COMPLETE of stored would write, after change.
func refusalBinding(t *testing.T, stored *historyStored, change func(*mdbx.RootBindingV1)) []byte {
	t.Helper()
	probe := newCompleteRun(&stored.world, 1)
	probe.oracle(t, stored.world.authority)
	binding, err := mdbx.DecodeRootBindingV1(probe.fx.wantCurBind)
	logicalMDBXAssert(t, err == nil, "decode binding: %v", err)
	change(&binding)
	return logicalMDBXMust(binding.Encode())
}

// refusalFolded stores a terminal record of one entry whose leaf digest is the root of the base.
func refusalFolded(t *testing.T, w *admissionWorld) {
	t.Helper()
	w.reseal(t, func(cp *ImageCheckpointV1) {
		cp.EntryCount, cp.LogicalBytes, cp.Frontier = 1, 89, ImageFrontierStateV1{LeafDigest: w.entries.root}
	})
}

func testRefusalControls(t *testing.T, s refusalStores) {
	config := s.pruned.world.cfg
	config.MaxReaders = 493
	changed := func(key byte, value func([]byte) []byte) refusalDamage {
		return func(t *testing.T, w *admissionWorld) {
			t.Helper()
			seedHistoryRow(t, w.historyTestWorld, 0, []byte{key}, value(w.historyControl(t, key)))
		}
	}
	flip := func(raw []byte) []byte { raw[len(raw)-1] ^= 1; return raw }
	control := func(key byte, field string) refusalEvidence {
		return refusalControl(imageHistoryRow{key: []byte{key}}, historyControlVerdict(field))
	}
	payload := func(change func([]byte) []byte) refusalDamage {
		return func(t *testing.T, w *admissionWorld) {
			t.Helper()
			w.repack(t, func(tree *mdbx.TreeAuthorityV1) { tree.Progress.Payload = change(bytes.Clone(tree.Progress.Payload)) })
		}
	}
	checkpoint := refusalLaw(historyLawError(ImageCompleteFailureInvalidStoredV1, ImageCompleteSourceStoredCheckpointV1, ImageCompleteFieldCheckpointV1, errImageCheckpointInvalid), "integrity")
	checkRefusalReads(t, []refusalRead{
		{refusalCase: refusalCase{name: "schema", stored: s.pruned, damage: changed(0, flip), evidence: control(0, "schema version"), want: refusalIntegrity}},
		{refusalCase: refusalCase{name: "config", stored: s.pruned, damage: changed(1, func([]byte) []byte { return logicalMDBXMust(config.Encode()) }), evidence: control(1, "opening config"), want: refusalIntegrity}},
		{refusalCase: refusalCase{name: "database", stored: s.pruned, damage: changed(3, flip), evidence: control(3, "database id"), want: refusalIntegrity}},
		{refusalCase: refusalCase{
			name: "database_of_31_bytes", stored: s.pruned, damage: changed(3, func(raw []byte) []byte { return raw[:31] }), want: refusalIntegrity.closed(),
			evidence: refusalNative(refusalAt(imageHistoryRow{key: []byte{3}}), "", "integrity", "nonlocalizable"),
		}},
		{refusalCase: refusalCase{name: "no_body_count", stored: s.short, damage: payload(func(raw []byte) []byte { return raw[:len(raw)-8] }), evidence: checkpoint, want: refusalIntegrity}},
		{refusalCase: refusalCase{
			name: "body_count_722", stored: s.short, evidence: checkpoint, want: refusalIntegrity,
			damage: payload(func(raw []byte) []byte { return binary.BigEndian.AppendUint64(raw[:len(raw)-8], 722) }),
		}},
		{refusalCase: refusalCase{
			name: "pending_phase_with_a_short_carrier", stored: s.pruned, want: refusalIntegrity,
			damage: func(t *testing.T, w *admissionWorld) {
				t.Helper()
				w.repack(t, func(tree *mdbx.TreeAuthorityV1) { *tree = imageEntryPruneRecoveryEnv(tree.SourceIntent.Payload[:463]) })
			},
			evidence: refusalLaw(historyLawError(ImageCompleteFailureInvalidStoredV1, ImageCompleteSourceStoredEnvelopeV1, ImageCompleteFieldPhaseLifecycleV1, nil), "integrity"),
		}},
		{refusalCase: refusalCase{
			name: "summary_below_the_stored_frontier", stored: s.pruned, damage: refusalFolded, want: refusalIntegrity,
			request:  refusalUnfinished(func(summary *ImageCompleteTerminalSummaryV1) { summary.AfterBaseSupply = nil }),
			evidence: refusalLaw(historySummaryConflict(ImageCompleteFieldEntryCountV1), "integrity"),
		}},
	})
}

// testRefusalTargetControls damages the counters, the binding and the evidence of the target pair.
func testRefusalTargetControls(t *testing.T, s refusalStores) {
	counter, binding, wrong := refusalMeta(0x10, refusalCurrent), refusalMeta(0x11, refusalCurrent), mdbx.LogicalCounterValue(89, 1)
	own := refusalBinding(t, s.pruned, func(*mdbx.RootBindingV1) {})
	foreign := refusalBinding(t, s.pruned, func(binding *mdbx.RootBindingV1) { binding.DatabaseID = testHashByte(0x9a) })
	evidenceKey, _, otherEvidence, _ := buildCompleteAlternateEvidence(t, s.pruned.open(t))
	checkRefusalReads(t, []refusalRead{
		{refusalCase: refusalCase{
			name: "wrong_counters", stored: s.pruned, damage: refusalAll(refusalSeed(0, btMeta(0x10, 3), wrong), refusalSeed(0, btMeta(0x10, 4), wrong)),
			evidence: refusalControl(counter, historyControlVerdict("logical counter")), want: refusalConverts,
		}},
		{refusalCase: refusalCase{
			name: "counter_of_3_bytes", stored: s.pruned, damage: refusalSeed(0, counter.key, make([]byte, 3)),
			evidence: refusalNative(refusalAt(counter), "row width", "integrity", "nonlocalizable"), want: refusalConverts.closed(),
		}},
		{refusalCase: refusalCase{name: "own_binding", stored: s.pruned, damage: refusalSeed(0, binding.key, own), evidence: refusalControl(binding, historyControlVerdict("root binding")), want: refusalConverts}},
		{refusalCase: refusalCase{
			name: "wrong_counter_and_target", stored: s.pruned, damage: refusalAll(refusalRetarget, refusalSeed(0, counter.key, wrong)), request: refusalExpect21602,
			evidence: refusalControl(counter, historyControlVerdict("logical counter")), want: refusalWrongTarget(),
		}},
		{refusalCase: refusalCase{
			name: "own_binding_and_target", stored: s.pruned, damage: refusalAll(refusalRetarget, refusalSeed(0, binding.key, own)), request: refusalExpect21602,
			evidence: refusalControl(binding, historyControlVerdict("root binding")), want: refusalWrongTarget(),
		}},
		{refusalCase: refusalCase{name: "foreign_binding", stored: s.pruned, damage: refusalSeed(0, binding.key, foreign), evidence: refusalControl(binding, historyControlVerdict("root binding")), want: refusalConverts}},
		{headers: 721, refusalCase: refusalCase{
			name: "conflicting_evidence", stored: s.pruned, damage: refusalSeed(0, evidenceKey, otherEvidence),
			evidence: refusalControl(imageHistoryRow{key: evidenceKey}, historyControlVerdict("evidence")), want: refusalIntegrity,
		}},
	})
}

// refusalDuty gives a request one duty in the list that pick returns.
func refusalDuty(pick func(*ImageCompleteDutiesV1) *[]ImageCompleteOwnershipDutyV1, digest [32]byte) func(*ImageCompleteRequestV1) {
	return func(request *ImageCompleteRequestV1) {
		*pick(&request.Retention.Duties) = []ImageCompleteOwnershipDutyV1{{Digest: digest, Owner: "independent owner"}}
	}
}

func refusalHeaders(duties *ImageCompleteDutiesV1) *[]ImageCompleteOwnershipDutyV1 {
	return &duties.Headers
}

func refusalBodies(duties *ImageCompleteDutiesV1) *[]ImageCompleteOwnershipDutyV1 {
	return &duties.Bodies
}

func refusalRecords(duties *ImageCompleteDutiesV1) *[]ImageCompleteOwnershipDutyV1 {
	return &duties.Evidence
}

// refusalEvidenceID returns the ID of the evidence that the COMPLETE of stored would write.
func refusalEvidenceID(t *testing.T, stored *historyStored) [32]byte {
	t.Helper()
	probe := newCompleteRun(&stored.world, 1)
	probe.oracle(t, stored.world.authority)
	return probe.fx.wantEvID
}

func testRefusalDuties(t *testing.T, s refusalStores) {
	id, genesis := refusalEvidenceID(t, s.pruned), s.pruned.world.facts[0].Hash
	key := append([]byte{0x12}, id[:]...)
	checkRefusalReads(t, []refusalRead{
		{headers: 1, refusalCase: refusalCase{name: "header", stored: s.pruned, request: refusalDuty(refusalHeaders, genesis), evidence: refusalShared(3, 0, "missing row"), want: refusalIntegrity, then: refusalAccepted}},
		{headers: 721, refusalCase: refusalCase{
			name: "evidence", stored: s.pruned, request: refusalDuty(refusalRecords, id), want: refusalIntegrity, then: refusalAccepted,
			evidence: refusalControl(imageHistoryRow{key: key}, historyControlVerdict("missing row")),
		}},
	})
}

// testRefusalWalkCeiling stops the walk one page or one byte below its need before the plan reads the damaged genesis header, and at a poll
// of the context before its first page.
// The lane has no room for the largest admitted entry page beside the bytes that the attempt holds.
func testRefusalWalkCeiling(t *testing.T, s refusalStores) {
	evidence := refusalStream(ImageSeedWalkOriginCapacityV1, refusalLag, ImageSeedWalkStreamNodeV1, outcomeExpectSameErr(ErrImageSeedWalkBudgetV1))
	for name, change := range map[string]func(*ImageSeedWalkLimitsV1){
		"33_pages":     func(limits *ImageSeedWalkLimitsV1) { limits.MaxTotalPages = 33 },
		"791339_bytes": func(limits *ImageSeedWalkLimitsV1) { limits.MaxReadBytes = 791_339 },
	} {
		tc := refusalWrongGenesis(s, name)
		tc.headers, tc.evidence, tc.want, tc.then = 0, evidence, refusalWant{category: testOutcomeStorageCapacity}, &refusalIntegrity
		tc.request, tc.walk = func(request *ImageCompleteRequestV1) { change(&request.WalkLimits) }, [2]uint64{24, 42}
		checkRefusalReads(t, []refusalRead{tc})
	}
	checkRefusalReads(t, []refusalRead{{refusalCase: refusalCase{
		name: "no_room_for_the_frame", stored: s.pruned, want: refusalWant{category: testOutcomeStorageCapacity}, then: refusalAccepted,
		request: func(request *ImageCompleteRequestV1) { request.WalkLimits.EntryPageBytes = 154_077_813 },
		evidence: refusalStream(ImageSeedWalkOriginCapacityV1, refusalCurrent, ImageSeedWalkStreamNoneV1, func(t testing.TB, err error) {
			t.Helper()
			logicalMDBXAssert(t, mdbx.IsOperationReservationCapacity(err), "walk error = %#v, want a refused reservation", err)
		}),
	}}})
	checkRefusalReads(t, []refusalRead{{refusalCase: refusalCase{
		name: "canceled", stored: s.pruned, want: refusalWant{category: testOutcomeLocalCanceled}, then: refusalAccepted,
		evidence: refusalStream(ImageSeedWalkOriginCanceledV1, refusalCurrent, ImageSeedWalkStreamEntryV1, outcomeExpectSameErr(context.Canceled)),
		prepare: func(_ *testing.T, a *refusalAttempt) {
			a.hook = func(site string) { // only the walk polls the context twice without another callback between
				if n := len(a.calls); site == "context" && n > 1 && a.calls[n-2] == site {
					a.end(context.Canceled)
				}
			}
		},
	}}})
}

// testRefusalFailedReads fails one native read. Only an independent duty for exactly that row makes it a read of a canonical artifact.
func testRefusalFailedReads(t *testing.T, s refusalStores) {
	id, facts := refusalEvidenceID(t, s.pruned), s.pruned.world.facts
	unread := func(row func(*testing.T, *admissionWorld) imageHistoryRow) refusalEvidence {
		return refusalNative(row, "", "incomplete read", "")
	}
	genesis, record := facts[0].Hash, append([]byte{0x12}, id[:]...)
	header, body, evidence := unread(refusalPoint(3, 0, 0)), unread(refusalPoint(4, 0, 0)), unread(refusalAt(imageHistoryRow{key: record}))
	elsewhere := func(request *ImageCompleteRequestV1) {
		refusalDuty(refusalHeaders, id)(request)
		refusalDuty(refusalBodies, id)(request)
	}
	for _, tc := range []struct {
		name     string
		stored   *historyStored
		rank     uint8
		key      []byte
		request  func(*ImageCompleteRequestV1)
		evidence refusalEvidence
		headers  uint64
		want     refusalWant
	}{
		{"schema", s.pruned, 0, []byte{0}, nil, unread(refusalAt(imageHistoryRow{key: []byte{0}})), 0, refusalWant{category: testOutcomeStorageIO, unusable: true}},
		{"config", s.pruned, 0, []byte{1}, nil, unread(refusalAt(imageHistoryRow{key: []byte{1}})), 0, refusalWant{category: testOutcomeStorageIO, unusable: true}},
		{"authority", s.pruned, 0, []byte{2}, nil, unread(refusalAt(imageHistoryRow{key: []byte{2}})), 0, refusalWant{category: testOutcomeStorageIO, unusable: true}},
		{"database", s.pruned, 0, []byte{3}, nil, unread(refusalAt(imageHistoryRow{key: []byte{3}})), 0, refusalWant{category: testOutcomeStorageIO, unusable: true}},
		{"binding", s.pruned, 0, btMeta(0x11, 3), nil, unread(refusalAt(refusalMeta(0x11, refusalCurrent))), 0, refusalUnread},
		{"header", s.pruned, 3, genesis[:], nil, header, 1, refusalUnread},
		{"owed_header", s.pruned, 3, genesis[:], refusalDuty(refusalHeaders, genesis), header, 1, refusalOwedRead},
		{"header_with_a_duty_for_height_1", s.pruned, 3, genesis[:], refusalDuty(refusalHeaders, facts[1].Hash), header, 1, refusalUnread},
		{"header_with_a_duty_for_its_body", s.pruned, 3, genesis[:], refusalDuty(refusalBodies, genesis), header, 1, refusalUnread},
		{"evidence", s.pruned, 0, record, nil, evidence, 721, refusalUnread},
		{"evidence_with_a_duty_for_another_id", s.pruned, 0, record, refusalDuty(refusalRecords, genesis), evidence, 721, refusalUnread},
		{"evidence_with_a_duty_for_a_header_and_a_body", s.pruned, 0, record, elsewhere, evidence, 721, refusalUnread},
		{"owed_evidence", s.pruned, 0, record, refusalDuty(refusalRecords, id), evidence, 721, refusalOwedRead},
		{"body", s.whole, 4, genesis[:], nil, body, 1, refusalUnread},
		{"owed_body", s.whole, 4, genesis[:], refusalDuty(refusalBodies, genesis), body, 1, refusalOwedRead},
		{"body_with_a_duty_for_height_1", s.whole, 4, genesis[:], refusalDuty(refusalBodies, facts[1].Hash), body, 1, refusalUnread},
		{"body_with_a_duty_for_its_header", s.whole, 4, genesis[:], refusalDuty(refusalHeaders, genesis), body, 1, refusalUnread},
	} {
		checkRefusalReads(t, []refusalRead{{headers: tc.headers, scenario: mdbx.SelectedDamageGetEIO, rank: tc.rank, key: tc.key, refusalCase: refusalCase{
			name: tc.name, stored: tc.stored, request: tc.request, evidence: tc.evidence, want: tc.want.by(outcomeExpectEngine(mdbx.EngineIO, "get", 5)),
		}}})
	}
}

// testRefusalConfirmingHeader changes a header that the wrong work at height 1 requires, or fails a read that this work or a wrong hash there requires.
func testRefusalConfirmingHeader(t *testing.T, s refusalStores) {
	own := s.short.world.facts[1]
	other := own.RawHeader
	other[140]++ // the nonce
	eio := outcomeExpectEngine(mdbx.EngineIO, "get", 5)
	absent, genesis := refusalWork3(s, "absent", refusalDrop(3, 0, 1)), refusalWork3(s, "genesis", refusalStoreHeader(1, 0))
	nonce, short := refusalWork3(s, "other_nonce", refusalSeed(3, own.Hash[:], other[:])), refusalWork3(s, "of_147_bytes", refusalSeed(3, own.Hash[:], other[:147]))
	failed, owed := refusalWork3(s, "unread"), refusalWork3(s, "owed_unread")
	absent.want, genesis.want, nonce.want = refusalIntegrity.at(refusalGet), refusalIntegrity.at(refusalHeader), refusalIntegrity.at(refusalHeader)
	short.want = refusalIntegrity.at(refusalGet).closed().by(func(t testing.TB, err error) {
		t.Helper()
		logicalMDBXAssert(t, replayStepLagWidth148V1(err), "width refusal = %#v", err)
	})
	failed.want, owed.want, owed.request = refusalUnread.at(refusalGet).by(eio), refusalOwedRead.at(refusalGet).by(eio), refusalDuty(refusalHeaders, own.Hash)
	for _, tc := range []*refusalRead{&failed, &owed} {
		tc.scenario, tc.rank, tc.key = mdbx.SelectedDamageGetEIO, 3, own.Hash[:]
	}
	second := refusalRead{headers: 3, scenario: mdbx.SelectedDamageGetEIO, rank: 3, key: own.Hash[:], refusalCase: refusalCase{
		name: "unread_second_of_two", stored: s.short, damage: refusalIndex(2, refusalCurrent, 1, refusalNames(s.short.world.facts[0].Hash)),
		evidence: refusalRow(2, refusalCurrent, 1, "index hash"), want: refusalUnread.at(refusalHeader, refusalGet).by(eio),
	}}
	named := s.short.world.facts[2].Hash // no read before the confirmation names it
	unowed := refusalRead{headers: 2, scenario: mdbx.SelectedDamageGetEIO, rank: 3, key: named[:], refusalCase: refusalCase{
		name: "unread_named_header_with_a_duty_for_the_path", stored: s.short, damage: refusalIndex(2, refusalCurrent, 1, refusalNames(named)), request: refusalDuty(refusalHeaders, own.Hash),
		evidence: refusalRow(2, refusalCurrent, 1, "index hash"), want: refusalUnread.at(refusalGet).by(eio),
	}}
	for _, tc := range []*refusalRead{&failed, &owed, &second, &unowed} {
		tc.evidence = refusalClosedRow(tc.evidence)
	}
	short.evidence = refusalClosedRow(short.evidence)
	checkRefusalReads(t, []refusalRead{absent, genesis, nonce, short, failed, owed, second, unowed})
}

// refusalClosedRow reopens the store of an attempt that ended it before evidence compares the stored row.
func refusalClosedRow(evidence refusalEvidence) refusalEvidence {
	return func(t *testing.T, a *refusalAttempt) {
		t.Helper()
		world := *a.world
		world.historyTestWorld = reopenOutcomeWorld(t, a.world.historyTestWorld)
		reopened := *a
		reopened.world = &world
		evidence(t, &reopened)
	}
}

// refusalDuring runs change at the first callback after the debit of the first confirming Get, which observes what changed while it ran.
func refusalDuring(change func(*refusalAttempt)) func(*testing.T, *refusalAttempt) {
	return func(_ *testing.T, a *refusalAttempt) {
		a.found = func() {
			debited := historySum(a.alias.Spent(), refusalGet)
			a.hook = func(string) {
				if a.alias.Spent() == debited {
					change(a)
				}
			}
		}
	}
}

func refusalRevoke(a *refusalAttempt) { a.revoked = true }

// testRefusalStoppedReads loses the guard during the first of two Gets and fails the reread of a surplus row. No callback follows a failed Get.
func testRefusalStoppedReads(t *testing.T, s refusalStores) {
	stale := refusalWant{category: testOutcomeStalePlan, cause: refusalStops("stale source guard", nil)}
	two := refusalRead{headers: 2, refusalCase: refusalCase{
		name: "guard_lost_during_the_first_of_two", stored: s.short, damage: refusalIndex(2, refusalCurrent, 1, refusalNames(s.short.world.facts[0].Hash)),
		prepare: refusalDuring(refusalRevoke), evidence: refusalRow(2, refusalCurrent, 1, "index hash"), want: stale.at(refusalGet),
	}}
	row := refusalAboveBase(s, "unread_row", s.pruned.world.facts[0].Hash, refusalStoreHeader(0, 0))
	row.headers, row.scenario, row.rank, row.key = 721, mdbx.SelectedDamageGetEIO, 2, logicalMDBXMust(mdbx.HeightKey(3, 721))
	row.want = refusalUnread.at(refusalGet).by(outcomeExpectEngine(mdbx.EngineIO, "get", 5))
	checkRefusalReads(t, []refusalRead{two, row})
	owed := row
	owed.name, owed.request = "unread_row_naming_an_owed_header", refusalDuty(refusalHeaders, s.pruned.world.facts[0].Hash)
	checkRefusalReads(t, []refusalRead{owed})
	t.Run("no_callback_after_a_failed_get", func(t *testing.T) {
		tc := refusalWork3(s, "")
		tc.scenario, tc.rank, tc.key, tc.prepare = mdbx.SelectedDamageGetEIO, 3, s.short.world.facts[1].Hash[:], refusalDuring(refusalRevoke)
		tc.want, tc.evidence = refusalUnread.at(refusalGet).by(outcomeExpectEngine(mdbx.EngineIO, "get", 5)), refusalClosedRow(tc.evidence)
		a := tc.check(t)
		logicalMDBXAssert(t, !a.revoked, "a callback followed the failed Get")
	})
}

// refusalFound runs change between the finding and its decision.
func refusalFound(change func(*refusalAttempt)) func(*testing.T, *refusalAttempt) {
	return func(_ *testing.T, a *refusalAttempt) { a.found = func() { change(a) } }
}

// refusalFullLane leaves no free byte of the lane to the decision.
func refusalFullLane(_ *testing.T, a *refusalAttempt) {
	a.beside = func(account *mdbx.OperationAccount, run func() error) error {
		return account.WithReservation(mdbx.LaneMaxBytes-mdbx.FixtureReservationLive(a.world.owner), run)
	}
}

// testRefusalWithoutHeader requires no poll and no reservation of a decision whose finding requires no header.
func testRefusalWithoutHeader(t *testing.T, s refusalStores) {
	current, leaf := refusalMeta(0x10, refusalCurrent), refusalFirstRow(t, s.pruned, 3, 8)
	leaf.Value[0] ^= 0xff
	missing := refusalRead{refusalCase: refusalCase{name: "missing_counter", stored: s.pruned, damage: refusalDropControl(current), evidence: refusalControl(current, refusalMissing), want: refusalConverts}}
	unequal := refusalRead{walk: [2]uint64{2, 2}, refusalCase: refusalCase{
		name: "unequal_leaf", stored: s.pruned, damage: refusalSeed(8, leaf.Key, leaf.Value), evidence: refusalSeedMismatch(refusalCurrent, 5, leaf.Key),
		want: refusalConverts.by(refusalMismatch(refusalCurrent, 5, leaf.Key)),
	}}
	for _, tc := range []refusalRead{missing, unequal} {
		revoked, full := tc, tc
		revoked.name, revoked.prepare = tc.name+"/guard_lost", refusalFound(refusalRevoke)
		full.name, full.prepare = tc.name+"/no_free_byte", refusalFullLane
		checkRefusalReads(t, []refusalRead{revoked, full})
	}
}

// testRefusalConfirmingPolls changes the attempt between the finding and the first confirming Get, or during it.
func testRefusalConfirmingPolls(t *testing.T, s refusalStores) {
	stale := refusalWant{category: testOutcomeStalePlan, cause: refusalStops("stale source guard", nil)}
	canceled := refusalWant{category: testOutcomeLocalCanceled, cause: refusalStops("canceled", context.Canceled)}
	restored := refusalConverts.at(refusalHeader)
	capacity := refusalWant{category: testOutcomeStorageCapacity}
	expired := refusalWant{category: testOutcomeLocalCanceled, cause: refusalStops("canceled", context.DeadlineExceeded)}
	entering := func(change func(*refusalAttempt)) func(*refusalAttempt) { // the first Done after the finding comes directly before the entered scope fixes its incarnation
		return func(a *refusalAttempt) {
			a.hook = func(site string) {
				if site == "done" {
					a.hook = nil
					change(a)
				}
			}
		}
	}
	ended := func(a *refusalAttempt) {
		a.incarnation = 8
		a.hook = func(site string) {
			if site == "guard" {
				a.end(context.Canceled)
			}
		}
	}
	returned := func(a *refusalAttempt) { // the next callback is the first of the entry poll
		a.incarnation = 8
		a.hook = func(site string) {
			if site == "context" {
				a.incarnation = 7
			}
		}
	}
	entry := entering(func(a *refusalAttempt) { a.incarnation = 8 })
	later := func(a *refusalAttempt) { a.incarnation = 8 }
	last := func(a *refusalAttempt) { // five polls with two guard calls each precede the first Get: of the entry, the hold, before and after the price, and of the Get
		guards := 0
		a.hook = func(site string) {
			if site == "guard" {
				if guards++; guards == 10 {
					a.incarnation = 8
				}
			}
		}
	}
	short := func(a *refusalAttempt) {
		left := refusalHeader
		left.HashBytes--
		a.leave(left)
		a.revoked = true
	}
	for _, tc := range []struct {
		name    string
		more    []refusalDamage
		prepare func(*testing.T, *refusalAttempt)
		want    refusalWant
		headers uint64
		then    *refusalWant
	}{
		{"guard_lost_during_the_get", nil, refusalDuring(refusalRevoke), stale.at(refusalGet), 2, &restored},
		{"canceled_during_the_get", nil, refusalDuring(func(a *refusalAttempt) { a.end(context.Canceled) }), canceled.at(refusalGet), 2, &restored},
		{"guard_lost_during_the_get_of_no_header", []refusalDamage{refusalDrop(3, 0, 1)}, refusalDuring(refusalRevoke), stale.at(refusalGet), 2, nil},
		{"changed_incarnation", nil, refusalFound(func(a *refusalAttempt) { a.incarnation = 8 }), stale, 1, &restored},
		{"changed_incarnation_after_the_deadline", nil, refusalFound(func(a *refusalAttempt) { a.incarnation, a.now = 8, historyDeadline }), stale, 1, &restored},
		{"changed_incarnation_at_the_entry", nil, refusalFound(entry), stale, 1, &restored},
		{"changed_incarnation_and_deadline_at_the_entry", nil, refusalFound(entering(func(a *refusalAttempt) { a.incarnation, a.now = 8, historyDeadline })), stale, 1, &restored},
		{"no_incarnation_at_the_entry", nil, refusalFound(entering(func(a *refusalAttempt) { a.incarnation = 0 })), stale, 1, &restored},
		{"deadline_at_the_entry", nil, refusalFound(entering(func(a *refusalAttempt) { a.now = historyDeadline })), expired, 1, &restored},
		{"changed_incarnation_and_canceled_during_the_guard_call", nil, refusalFound(entering(ended)), stale, 1, &restored},
		{"changed_incarnation_before_the_first_poll_alone", nil, refusalFound(entering(returned)), restored, 2, &restored},
		{"changed_incarnation_during_the_get", nil, refusalDuring(later), stale.at(refusalGet), 2, &restored},
		{"changed_incarnation_during_the_get_of_no_header", []refusalDamage{refusalDrop(3, 0, 1)}, refusalDuring(later), stale.at(refusalGet), 2, nil},
		{"changed_incarnation_at_the_last_guard_call_before_the_get", nil, refusalFound(last), stale, 1, &restored},
		{"no_free_byte", nil, refusalFullLane, capacity.by(refusalNoRoom), 1, &restored},
		{"guard_lost_before_a_short_price", nil, refusalFound(short), stale, 1, &restored},
		{"price_beyond_64_bits", nil, refusalFound(func(a *refusalAttempt) {
			balance := &a.alias.state.balance
			balance.initial.HashBytes, balance.spent.HashBytes = math.MaxUint64, math.MaxUint64-147
		}), capacity.by(refusalStops("charge overflow", nil)), 1, &restored},
	} {
		read := refusalWork3(s, tc.name, tc.more...)
		read.prepare, read.want, read.headers, read.then = tc.prepare, tc.want, tc.headers, tc.then
		checkRefusalReads(t, []refusalRead{read})
	}
}

// refusalQuartet stores the four right index rows of height.
func refusalQuartet(height uint64) refusalDamage {
	return refusalAll(refusalIndex(2, refusalCurrent, height, nil), refusalIndex(2, refusalLag, height, nil), refusalIndex(7, refusalCurrent, height, nil), refusalIndex(7, refusalLag, height, nil))
}

// testRefusalOtherHalf damages LAG rows, a surplus ARCHIVE row, a PRUNED owner row and the header that a surplus row names.
func testRefusalOtherHalf(t *testing.T, s refusalStores) {
	counter, leaf, absent := refusalMeta(0x10, refusalLag), refusalFirstRow(t, s.pruned, 4, 8), testHashByte(0x99)
	owner3 := func([]byte) []byte { return mdbx.CanonicalOwnerValue(3) }
	named := s.pruned.world.facts[721]
	other := named.RawHeader
	other[140]++ // the nonce
	checkRefusalReads(t, []refusalRead{
		{refusalCase: refusalCase{
			name: "lag_counter_of_3_bytes", stored: s.pruned, damage: refusalSeed(0, counter.key, make([]byte, 3)),
			evidence: refusalNative(refusalAt(counter), "row width", "integrity", "nonlocalizable"), want: refusalConverts.closed(),
		}},
		{walk: [2]uint64{14, 23}, refusalCase: refusalCase{
			name: "lag_leaf_of_31_bytes", stored: s.pruned, damage: refusalSeed(8, leaf.Key, make([]byte, 31)), want: refusalConverts.closed(),
			evidence: refusalStream(ImageSeedWalkOriginNativeV1, refusalLag, ImageSeedWalkStreamNodeV1, outcomeExpectEngine(mdbx.EngineIntegrity, "prefix-page", -30793)),
		}},
		{headers: 721, refusalCase: refusalCase{
			name: "archive_index_of_height_720_naming_no_header", stored: s.short, damage: refusalIndex(2, refusalCurrent, 720, refusalNames(absent)),
			evidence: refusalNamedRow(720, absent), want: refusalIntegrity.at(refusalGet, refusalGet),
		}},
		{headers: 2, refusalCase: refusalCase{
			name: "lag_work_of_height_1/with_header", stored: s.short, damage: refusalIndex(2, refusalLag, 1, refusalWork(3)),
			evidence: refusalRow(2, refusalLag, 1, "index work"), want: refusalConverts.at(refusalHeader),
		}},
		{headers: 2, refusalCase: refusalCase{
			name: "lag_work_of_height_1/without_header", stored: s.short, damage: refusalAll(refusalIndex(2, refusalLag, 1, refusalWork(3)), refusalDrop(3, 0, 1)),
			evidence: refusalRow(2, refusalLag, 1, "index work"), want: refusalIntegrity.at(refusalGet),
		}},
		{headers: 3, refusalCase: refusalCase{
			name: "pruned_owner_with_height_3/with_header", stored: s.pruned, damage: refusalAll(refusalQuartet(2), refusalIndex(7, refusalCurrent, 2, owner3), refusalStoreHeader(2, 2)),
			evidence: refusalRow(7, refusalCurrent, 2, "owner height"), want: refusalConverts.at(refusalHeader),
		}},
		{headers: 3, refusalCase: refusalCase{
			name: "pruned_owner_with_height_3/without_header", stored: s.pruned, damage: refusalAll(refusalQuartet(2), refusalIndex(7, refusalCurrent, 2, owner3)),
			evidence: refusalRow(7, refusalCurrent, 2, "owner height"), want: refusalIntegrity.at(refusalGet),
		}},
		{headers: 722, refusalCase: refusalCase{
			name: "surplus_index_naming_a_header_of_another_nonce", stored: s.pruned, damage: refusalAll(refusalIndex(2, refusalCurrent, 721, nil), refusalSeed(3, named.Hash[:], other[:])),
			evidence: refusalNamedRow(721, named.Hash), want: refusalIntegrity.at(refusalGet, refusalHeader),
		}},
	})
}

// testRefusalComparison covers the mismatches of the count and the root, and further ends of the comparison: its own poll, a refused row before it and
// a stored pin that the path disproves.
func testRefusalComparison(t *testing.T, s refusalStores) {
	current, checkpoint := refusalMeta(0x10, refusalCurrent), s.pruned.world.checkpoint
	wrong, frontier := refusalIntegrity.by(outcomeExpectSameErr(errImageCompleteTargetWrong)), checkpoint.Frontier
	frontier.LeafDigest[0] ^= 1
	root, err := (&ImageFrontierV1{hasEntry: true, lastKey: *checkpoint.LastKey, leafDigest: frontier.LeafDigest, levels: frontier.Levels}).RootWithRightEdge(nil)
	logicalMDBXAssert(t, err == nil && root != checkpoint.OriginalSourceIntent.Base.UTXORoot, "root of the changed frontier: %v", err)
	stored := func(change func(*ImageCheckpointV1)) refusalDamage {
		return func(t *testing.T, w *admissionWorld) {
			t.Helper()
			w.reseal(t, change)
			w.authority = w.historyControl(t, 2)
		}
	}
	closed := refusalWrongTarget().closed()
	closed.recorded = true
	pin := refusalStore(t, newCompleteSyntheticWorld(t, 0xd3, "pin_height"))
	read := fmt.Errorf("source read: %w", io.ErrUnexpectedEOF)
	checkRefusalReads(t, []refusalRead{
		{walk: [2]uint64{12, 22}, refusalCase: refusalCase{
			name: "stored_count_of_7_entries", stored: s.pruned, damage: stored(func(cp *ImageCheckpointV1) { cp.EntryCount = 7 }),
			request:  func(request *ImageCompleteRequestV1) { request.Input.TerminalSummary.EntryCount = 7 },
			evidence: refusalSeedMismatch(refusalCurrent, 6, nil), want: refusalConverts.by(refusalMismatch(refusalCurrent, 6, nil)),
		}},
		{walk: [2]uint64{12, 22}, refusalCase: refusalCase{
			name: "stored_root_of_other_entries", stored: s.pruned, evidence: refusalSeedMismatch(refusalCurrent, 8, nil), want: wrong,
			damage: stored(func(cp *ImageCheckpointV1) { cp.Frontier, cp.OriginalSourceIntent.Base.UTXORoot = frontier, root }),
			request: func(request *ImageCompleteRequestV1) {
				request.Input.TerminalSummary.Frontier, request.Input.TerminalSummary.UTXORoot = frontier, root
				request.Input.ExpectedOriginal.Intent.Base.UTXORoot = root
			},
		}},
		{refusalCase: refusalCase{
			name: "canceled_during_the_comparison", stored: s.pruned, damage: refusalAll(refusalRetarget, refusalDropControl(current)), request: refusalExpect21602,
			prepare: refusalFails(100, 1, nil, func(a *refusalAttempt) { a.end(context.Canceled) }), evidence: refusalControl(current, refusalMissing),
			want: refusalWant{category: testOutcomeLocalCanceled, cause: refusalStops("canceled", context.Canceled)}.at(historyBudget{HeaderLookups: 1, Work: 1}),
		}},
		{refusalCase: refusalCase{
			name: "unread_pin_beside_a_changed_incarnation", stored: s.pruned, damage: refusalAll(refusalRetarget, refusalDropControl(current)), request: refusalExpect21602,
			prepare: refusalFails(100, 1, read, func(a *refusalAttempt) { a.incarnation = 8 }), evidence: refusalControl(current, refusalMissing),
			want: refusalWant{category: testOutcomeStalePlan}.at(historyBudget{HeaderLookups: 1, Work: 1}).by(outcomeExpectSameErr(read)),
		}},
		{refusalCase: refusalCase{
			name: "counter_of_3_bytes_and_target", stored: s.pruned, damage: refusalAll(refusalRetarget, refusalSeed(0, current.key, make([]byte, 3))), request: refusalExpect21602,
			evidence: refusalNative(refusalAt(current), "row width", "integrity", "nonlocalizable"), want: closed,
		}},
		{refusalCase: refusalCase{
			name: "stored_pin_of_another_block", stored: pin, damage: refusalDropControl(current), evidence: refusalControl(current, refusalMissing), want: wrong.at(refusalLookup),
			request: func(request *ImageCompleteRequestV1) { request.Path.Context.PinBlockHash = pin.world.path.pinHash100 },
		}},
	})
}

// testRefusalRowCount asks the scan of an index prefix for 721 rows where 720 are stored. That finding requires no header and no reread.
func testRefusalRowCount(t *testing.T, s refusalStores) {
	for _, rank := range []uint8{2, 7} {
		t.Run(fmt.Sprintf("rank_%d", rank), func(t *testing.T) {
			w := s.short.open(t)
			r, c := newHistoryRead(w, historyGenerousBudget()), new(imageHistoryCheck)
			err := r.attempt(t, nil, historyHeld(func(scope *imageHistoryScope) error {
				c.imageHistoryScope = scope
				return c.exhaust(rank == 7, refusalCurrent, 721)
			}))
			assertHistoryEvidence(t, c.failure, err, w.historyPrefix(rank, refusalCurrent), imageHistoryVerdict{"stored row", "row count", "integrity", "target index candidate"}, nil)
			headers, reread := (&imageCompleteRefusal{failure: c.failure}).required()
			logicalMDBXAssert(t, allImageChecks(len(headers) == 0, !reread), "required headers = %x with a reread %t, want none", headers, reread)
		})
	}
}
