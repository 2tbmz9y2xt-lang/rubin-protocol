//go:build cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"bytes"
	"context"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"math/big"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"testing"
	"time"
	"weak"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

const (
	completeHoldPruned  uint64 = 4_325_376 // PRUNED descriptor at base heights 0, 720 and 1440
	completeHoldArchive uint64 = 4_194_304
	completeHoldNative  uint64 = 4_333_695 // of a PRUNED one with the fixed hold of the update after the evidence record
	// Half covers the measured inputs and detached scopes. The other half covers transient copies, including the 48-byte
	// opening configuration, a second read and decode of at most 1461 authority bytes and a checkpoint of at most 771 bytes.
	completeHoldFacts uint64 = 128 << 10
)

type (
	// completePresence names the rows that OLD already holds.
	completePresence struct {
		quartets, headers map[uint64]bool
		evidence          bool
	}
	// completeShape is one stored world with the literal sizes and costs of its descriptor.
	completeShape struct {
		name                string
		base                uint64
		entries             int
		profile             mdbx.StorageProfileV1
		drained             bool
		mode                ImageReplacementModeV1
		records, bytes      int // offered by one pass
		authority, evidence int
		law, constructor    historyBudget
	}
	// completeRun is one attempt from the history check to the last use of its descriptor.
	completeRun struct {
		*historyRun
		present       completePresence
		bound         uint64
		fx            imageCompleteFixture
		want          []mdbx.TreeImageRecordV1
		failure       error // first failed replay check, reported after the update joins its worker
		grown         []uint64
		growth        func(grow func(uint64) error, bytes uint64) error
		reach         func(step string)
		beside        func(account *mdbx.OperationAccount, run func() error) error
		lent          func(stage *imageCompleteStage, derived ImageCompleteDerivedV1)
		drop          func(in *historyInput, law *ImageCompleteInputV1)
		ctorOnly      bool
		stopAfterWalk bool
		hdrDuties     []ImageCompleteOwnershipDutyV1
		evDuties      []ImageCompleteOwnershipDutyV1
		editInput     func(*historyInput)
		editPlan      func(*ImageCompletePlanRequestV1)
		afterPlan     func(testing.TB, *ImageCompletePlanRequestV1, mdbx.TreeImagePublicationV1, *ImageCompleteHistoryFailureV1, error)
		retryPlan     func(testing.TB, *ImageCompletePlanRequestV1, *ImageCompleteHistoryFailureV1, error) (mdbx.TreeImagePublicationV1, error)
		lastFailure   *ImageCompleteHistoryFailureV1
	}
	// completeOld is a stored state, read in one update, and the number of rows in each family.
	completeOld struct {
		captured, headers   [32]byte // headers has those of every height up to the base, captured the rest
		authority, evidence string   // the evidence of the next attempt
		present             string   // by height of a PRUNED world that of the CURRENT index row and of the shared header, then that of the evidence
		rows                [9]uint64
	}
	// completeChild takes the place of the test in another goroutine. A failed check ends that goroutine and is left to the test.
	completeChild struct {
		testing.TB
		failure string
	}
	completeReplay = func(*mdbx.Reader, func(mdbx.TreeImageRecordV1) error) error
	// completeUse gets a descriptor inside the planner and returns what the planner returns.
	completeUse func(publication mdbx.TreeImagePublicationV1, reader *mdbx.Reader) (mdbx.TreeImagePublicationV1, error)
	// completeFacts has the bytes of each backing that construct holds, by address.
	completeFacts map[uintptr]uint64
	// completeCount sums the offers and the active key and literal bytes of passes.
	completeCount struct{ offers, bytes int }
)

var (
	completeCost720 = historyBudget{HeaderLookups: 7_931, HashBytes: 1_173_788, Comparisons: 23_072, Work: 38_243}

	completeBase0 = completeShape{
		name: "base_0", base: 0, entries: 1, profile: mdbx.StorageProfilePrunedV1,
		records: 8, bytes: 2_678, authority: 1_349, evidence: 1_402,
		law: completeLawCost(7_936), constructor: historyBudget{HeaderLookups: 11, HashBytes: 1_628, Comparisons: 14, Work: 65},
	}
	completeBase720None = completeShape{
		name: "base_720_entries_0", base: 720, entries: 0, profile: mdbx.StorageProfilePrunedV1,
		records: 1_448, bytes: 374_052, authority: 1_279, evidence: 1_332,
		law: completeLawCost(7_140), constructor: completeCost720,
	}
	completeBase720One = completeShape{
		name: "base_720_entries_1", base: 720, entries: 1, profile: mdbx.StorageProfilePrunedV1,
		records: 1_448, bytes: 374_198, authority: 1_349, evidence: 1_402,
		law: completeLawCost(7_936), constructor: completeCost720,
	}
	completeBase720 = completeShape{
		name: "base_720_entries_6", base: 720, entries: 6, profile: mdbx.StorageProfilePrunedV1,
		records: 1_448, bytes: 374_342, authority: 1_493, evidence: 1_546,
		law: completeLawCost(9_532), constructor: completeCost720,
	}
	completeBase1440 = completeShape{
		name: "base_1440_entries_6", base: 1_440, entries: 6, profile: mdbx.StorageProfilePrunedV1,
		records: 2_888, bytes: 745_862, authority: 1_493, evidence: 1_546,
		law: completeLawCost(9_532), constructor: historyBudget{HeaderLookups: 15_851, HashBytes: 2_345_948, Comparisons: 48_994, Work: 79_285},
	}
	completeDrained = completeShape{
		name: "drained", base: 720, entries: 6, profile: mdbx.StorageProfilePrunedV1, drained: true,
		records: 1_448, bytes: 374_342, authority: 1_493, evidence: 1_546,
		law: completeLawCost(9_532), constructor: completeCost720,
	}
	completeEconomy = completeShape{
		name: "economy", base: 720, entries: 6, profile: mdbx.StorageProfilePrunedV1, mode: ImageReplacementEconomyV1,
		records: 1_448, bytes: 373_873, authority: 1_024, evidence: 1_077,
		law: completeLawCost(9_063), constructor: completeCost720,
	}
	completeRetainedOld = completeShape{
		name: "retained_old", base: 720, entries: 6, profile: mdbx.StorageProfilePrunedV1, mode: ImageReplacementRetainedOldV1,
		records: 1_448, bytes: 373_873, authority: 1_024, evidence: 1_077,
		law: completeLawCost(9_063), constructor: completeCost720,
	}
	completeArchive = completeShape{
		name: "archive", base: 720, entries: 6, profile: mdbx.StorageProfileArchiveV1,
		records: 6, bytes: 2_314, authority: 1_501, evidence: 1_554,
		law: completeLawCost(9_540), constructor: historyBudget{Work: 30},
	}
)

var completeWalkCost = historyBudget{
	RangePages: 64, CursorPulls: 64 * 2, PageBytes: 64 << 20, HashBytes: 64<<20 + 64*(19+121), Comparisons: 64*2 + 2*4, Work: 64*2 + 64*2 + 2*4,
}

func completeLawCost(hash uint64) historyBudget {
	return historyBudget{HashBytes: hash, Comparisons: 1, Work: 262_145}
}

// world stores the terminal checkpoint of s. The history of an ARCHIVE world is complete.
func (s completeShape) world(t *testing.T, tag byte) *historyTestWorld {
	t.Helper()
	if s.base == 1_440 {
		return newCompleteTallWorld(t, tag)
	}
	w := newHistorySpecWorld(t, tag, historyWorldSpec{count: s.entries, profile: s.profile, genesisBase: s.base == 0, drained: s.drained, mode: s.mode})
	if s.profile == mdbx.StorageProfileArchiveV1 {
		w.archive(t, s.base+1)
	}
	return w
}

// newCompleteTallWorld is the PRUNED world of six entries whose base is at height 1440.
func newCompleteTallWorld(t *testing.T, tag byte) *historyTestWorld {
	t.Helper()
	w := &historyTestWorld{
		dir:     filepath.Join(t.TempDir(), "image-tree"),
		dbID:    testHashByte(tag),
		cfg:     mdbx.ConfigV1{Lower: 1 << 20, Now: 2 << 20, Upper: 256 << 20, Growth: 1 << 20, Shrink: 2 << 20, PageSize: 4096, MaxReaders: 492},
		entries: buildImageCompleteEntries(t, 6),
	}
	w.buildPath(t, 16_560, false)
	var err error
	w.store, err = mdbx.CreateTreeV1(w.dir, w.cfg, w.dbID)
	logicalMDBXAssert(t, err == nil, "create store: %v", err)
	t.Cleanup(func() { _ = w.store.Close() })
	w.owner, err = mdbx.NewOperationReservationOwner(mdbx.MinReservationLimit)
	logicalMDBXAssert(t, err == nil, "create owner: %v", err)
	w.intent = testValidImageSourceIntent(mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
	in, p := &w.intent, w.path
	in.DatabaseID, in.Context.ChainID, in.Target.ChainID = w.dbID, p.chainID, p.chainID
	in.Context.GenesisHash, in.Target.GenesisHash = p.genesisHash, p.genesisHash
	in.Context.ReleasePinDigest, in.Context.PinHeight, in.Context.PinBlockHash, in.Context.MinChainWork = testHashByte(0x55), 100, p.pinHash100, p.tipWork
	in.Target.TipHeight, in.Target.TipHash, in.Target.CumulativeChainwork = p.tipHeight, p.tipHash, p.tipWork
	in.Base = ImageBaseV1{Height: p.baseHeight, BlockHash: p.baseHash, UTXORoot: w.entries.root}
	w.importEntries(t, historyWorldSpec{count: 6, profile: mdbx.StorageProfilePrunedV1})
	w.old = w.captureOld(t)
	return w
}

// completeRecords is the number of offers in a whole pass on w.
func completeRecords(w *historyTestWorld) int {
	if w.intent.Profile == mdbx.StorageProfileArchiveV1 {
		return 6
	}
	return 8 + 2*int(w.path.baseHeight)
}

// completeHold is the reservation of the descriptor on w.
func completeHold(w *historyTestWorld) uint64 {
	if w.intent.Profile == mdbx.StorageProfileArchiveV1 {
		return completeHoldArchive
	}
	return completeHoldPruned
}

// newCompleteSmallArchive is the ARCHIVE world of one body, for tests of many attempts.
func newCompleteSmallArchive(t *testing.T, tag byte) *historyTestWorld {
	t.Helper()
	return completeShape{base: 0, entries: 1, profile: mdbx.StorageProfileArchiveV1}.world(t, tag)
}

func newCompleteRun(w *historyTestWorld, bound uint64) *completeRun {
	return &completeRun{historyRun: newHistoryRead(w, historyUniformBudget(1<<30)), bound: bound}
}

func (*completeChild) Helper() {}

func (c *completeChild) Fatalf(format string, args ...any) {
	if c.failure == "" {
		c.failure = fmt.Sprintf(format, args...)
	}
	runtime.Goexit()
}

// begin reads the stored state and builds the expected bytes of the next attempt from it.
func (r *completeRun) begin(t *testing.T) completeOld {
	t.Helper()
	old := readCompleteOld(t, r.w)
	r.oracle(t, []byte(old.authority))
	r.want = r.records(t)
	return old
}

// oracle builds the expected authority, evidence and bindings from the fixture and the stored authority raw.
func (r *completeRun) oracle(t *testing.T, raw []byte) {
	t.Helper()
	w := r.w
	tree, err := mdbx.DecodeTreeAuthorityV1(raw)
	logicalMDBXAssert(t, err == nil, "decode authority: %v", err)
	payload := logicalMDBXMust(w.checkpoint.Encode())
	logicalMDBXAssert(t, bytes.Equal(tree.Progress.Payload, payload), "stored checkpoint differs from the fixture")
	spec := imageCompleteDefaultSpec(int(w.entries.entryCount), w.intent.Profile)
	spec.dest, spec.replacement, spec.mode = w.checkpoint.Destination, w.intent.Replacement, w.intent.ReplacementMode
	r.fx = buildImageCompleteOracle(t, spec, w.entries, w.path, w.checkpoint, tree, tree, raw, payload)
}

// records lists the expected offers of one pass, from the header path and the row codecs of the fixture.
func (r *completeRun) records(t *testing.T) (records []mdbx.TreeImageRecordV1) {
	t.Helper()
	w, meta := r.w, mdbx.TreeSchemaV1DBIs()[0]
	row := func(rank int, key, value []byte, present bool) mdbx.Mutation {
		return mdbx.Mutation{DBI: mdbx.TreeSchemaV1DBIs()[rank], Key: key, BeforePresent: present, AfterKind: mdbx.AfterLiteral, Literal: value}
	}
	for _, key := range []byte{0x00, 0x01, 0x03} {
		records = append(records, mdbx.TreeImageRecordV1{Kind: 4, Consulted: mdbx.ConsultedRow{DBI: meta, Key: []byte{key}}})
	}
	current, lag := w.generation(ImageSeedRoleCurrentV1), w.generation(ImageSeedRoleLagV1)
	counter := mdbx.LogicalCounterValue(w.entries.logicalBytes, w.entries.entryCount)
	records = append(records,
		mdbx.TreeImageRecordV1{Kind: 1, Rows: [4]mdbx.Mutation{row(0, btMeta(0x10, current), counter, true), row(0, btMeta(0x10, lag), counter, true)}},
		mdbx.TreeImageRecordV1{Kind: 1, Rows: [4]mdbx.Mutation{row(0, btMeta(0x11, current), r.fx.wantCurBind, false), row(0, btMeta(0x11, lag), r.fx.wantLagBind, false)}},
		mdbx.TreeImageRecordV1{Kind: 3, Rows: [4]mdbx.Mutation{row(0, slices.Concat([]byte{0x12}, r.fx.wantEvID[:]), r.fx.wantEv, r.present.evidence)}})
	if w.intent.Profile == mdbx.StorageProfileArchiveV1 {
		return records
	}
	var headers []mdbx.TreeImageRecordV1
	for height := range w.path.baseHeight + 1 {
		quartet, fact := mdbx.TreeImageRecordV1{Kind: 2}, w.facts[height]
		for i, rank := range []uint8{2, 2, 7, 7} {
			stored := w.indexRow(t, rank, historyRoles[i%2], height)
			quartet.Rows[i] = row(int(rank), stored.Key, stored.Value, r.present.quartets[height])
		}
		records = append(records, quartet)
		headers = append(headers, mdbx.TreeImageRecordV1{Kind: 3, Rows: [4]mdbx.Mutation{row(3, fact.Hash[:], fact.RawHeader[:], r.present.headers[height])}})
	}
	slices.SortFunc(headers, func(a, b mdbx.TreeImageRecordV1) int { return bytes.Compare(a.Rows[0].Key, b.Rows[0].Key) })
	return append(records, headers...)
}

// atHeight5 lets change edit the header of height 5 that the first pass reads before the quartet or, with headers, before the shared header. It returns the
// number of offers before that lookup.
func (r *completeRun) atHeight5(headers bool, change func(*ImageCompleteHeaderFactV1)) (offers int) {
	lookups := 0
	r.header = func(fact *ImageCompleteHeaderFactV1) {
		if lookups++; fact.Height == 5 && (lookups > 721) == headers {
			change(fact)
		}
	}
	if headers {
		return r.headerOffer(5)
	}
	return 11
}

// headerOffer returns the position of the shared header of height among the expected offers.
func (r *completeRun) headerOffer(height uint64) int {
	return slices.IndexFunc(r.want, func(record mdbx.TreeImageRecordV1) bool {
		return record.Kind == 3 && record.Rows[0].DBI.Rank == 3 && bytes.Equal(record.Rows[0].Key, r.w.facts[height].Hash[:])
	})
}

func completeRecordBytes(record mdbx.TreeImageRecordV1) int {
	size := len(record.Consulted.Key)
	for _, row := range record.Rows {
		size += len(row.Key) + len(row.Literal)
	}
	return size
}

// construct runs CheckHistoryMDBX, WalkImageSeedsMDBX and PlanImageCompleteMDBX (or the isolated constructor path when ctorOnly is set) inside one planner.
func (r *completeRun) construct(t testing.TB, reader *mdbx.Reader, account *mdbx.OperationAccount, grow func(uint64) error) (publication mdbx.TreeImagePublicationV1, err error) {
	t.Helper()
	if r.ctorOnly {
		return r.constructCtor(t, reader, account, grow)
	}
	return r.constructPlan(t, reader, account, grow)
}

func (r *completeRun) wrapGrowth(grow func(uint64) error) func(uint64) error {
	growth := r.growth
	return func(bytes uint64) error {
		r.grown = append(r.grown, bytes)
		if growth != nil {
			return growth(grow, bytes)
		}
		return grow(bytes)
	}
}

func (r *completeRun) invokePlan(t testing.TB, reader *mdbx.Reader, account *mdbx.OperationAccount, in *historyInput, req *ImageCompletePlanRequestV1) (publication mdbx.TreeImagePublicationV1, err error) {
	t.Helper()
	var planFailure *ImageCompleteHistoryFailureV1
	run := func() error {
		publication, planFailure, err = PlanImageCompleteMDBX(r, req)
		return err
	}
	if r.beside != nil {
		err = r.beside(account, run)
	} else {
		err = run()
	}
	r.lastFailure = planFailure
	logicalMDBXAssert(t, (planFailure == nil) == (err == nil), "plan result mismatch: failure=%+v err=%v", planFailure, err)
	if err != nil {
		logicalMDBXAssert(t, reflect.DeepEqual(publication, mdbx.TreeImagePublicationV1{}), "failed plan returned %+v", publication)
	}
	if allImageChecks(r.editInput == nil, r.editPlan == nil, !r.edited) {
		logicalMDBXAssert(t, reflect.DeepEqual(historyValues(*in), historyValues(r.input(reader, account))), "the attempt changed its input: %+v", *in)
	}
	if r.afterPlan != nil {
		r.afterPlan(t, req, publication, planFailure, err)
	}
	if r.retryPlan != nil {
		publication, err = r.retryPlan(t, req, planFailure, err)
	}
	if r.drop != nil {
		r.drop(in, &ImageCompleteInputV1{WalkRequest: req.WalkRequest, WalkOutcome: req.WalkOutcome})
	}
	return publication, err
}

func (r *completeRun) constructPlan(t testing.TB, reader *mdbx.Reader, account *mdbx.OperationAccount, grow func(uint64) error) (publication mdbx.TreeImagePublicationV1, err error) {
	t.Helper()
	in := r.input(reader, account)
	if r.editInput != nil {
		r.editInput(&in)
	}
	receipt, failure, err := in.CheckHistoryMDBX(r)
	logicalMDBXAssert(t, allImageChecks(err == nil, failure == nil, receipt.use != nil), "history check: %v %+v", err, failure)
	walkReq := r.fx.input.WalkRequest
	logicalMDBXAssert(t, allImageChecks(walkReq.Limits == ImageSeedWalkLimitsV1{1, 65_604, 1, 186, 64, 64 << 20}, r.alias.state.admit(completeWalkCost, true) == nil), "allowance of the walk %+v", walkReq.Limits)
	err = account.WithReservation(ImageSeedWalkResultBytesV1, func() error {
		walkOut := WalkImageSeedsMDBX(r, reader, account, &walkReq)
		defer func() { walkOut = ImageSeedWalkOutcomeV1{} }()
		logicalMDBXAssert(t, walkOut.Accepted, "seed walk: %+v", walkOut)
		if r.stopAfterWalk {
			return errHistoryStop
		}
		ownership, ownErr := NewImageCompleteOwnershipViewV1(reader, in.DatabaseID, in.Attempt, in.ExpectedOriginal.Destination, r.hdrDuties, r.evDuties)
		logicalMDBXAssert(t, ownErr == nil, "ownership view: %v", ownErr)
		req := ImageCompletePlanRequestV1{
			Input: &in, Receipt: receipt, WalkRequest: walkReq, WalkOutcome: walkOut,
			Ownership: ownership, RecordBound: r.bound, Grow: r.wrapGrowth(grow),
		}
		if r.editPlan != nil {
			r.editPlan(&req)
		}
		publication, err = r.invokePlan(t, reader, account, &in, &req)
		return err
	})
	return publication, err
}

// constructCtor runs the isolated constructor boundary directly after CheckHistoryMDBX and WalkImageSeedsMDBX.
func (r *completeRun) constructCtor(t testing.TB, reader *mdbx.Reader, account *mdbx.OperationAccount, grow func(uint64) error) (publication mdbx.TreeImagePublicationV1, err error) {
	t.Helper()
	raw, in, law := r.prepareCtorInputs(t, reader, account)
	receipt, failure, err := in.CheckHistoryMDBX(r)
	logicalMDBXAssert(t, allImageChecks(err == nil, failure == nil, receipt.use != nil), "history check: %v", err)
	logicalMDBXAssert(t, allImageChecks(law.WalkRequest.Limits == ImageSeedWalkLimitsV1{1, 65_604, 1, 186, 64, 64 << 20}, r.alias.state.admit(completeWalkCost, true) == nil), "allowance of the walk %+v", law.WalkRequest.Limits)
	err = account.WithReservation(ImageSeedWalkResultBytesV1, func() error {
		defer func() { law.WalkOutcome = ImageSeedWalkOutcomeV1{} }() // the reservation covers the outcome up to here
		law.WalkOutcome = WalkImageSeedsMDBX(r, reader, account, &law.WalkRequest)
		logicalMDBXAssert(t, law.WalkOutcome.Accepted, "seed walk: %+v", law.WalkOutcome)
		scope, err := enterImageHistory(r, &in)
		logicalMDBXAssert(t, allImageChecks(err == nil, checkImageCompleteBound(r.bound) == nil), "scope of the constructor: %v", err)
		facts, history := completeFacts{}, receipt.use.scope.Load()
		total := facts.add(&raw, &in, &law, &receipt, history, scope)
		logicalMDBXAssert(t, allImageChecks(history != nil, total <= completeHoldFacts/2), "history and constructor inputs: %d bytes", total)
		facts.check(t, total, raw, &in, &law, scope)
		run := func() error {
			publication, err = r.runCtorHold(t, reader, account, scope, raw, &in, &law, r.wrapGrowth(grow))
			return err
		}
		if r.beside != nil {
			err = r.beside(account, run)
		} else {
			err = run()
		}
		if r.drop != nil {
			r.drop(&in, &law)
		}
		return err
	})
	return publication, err
}

func (r *completeRun) prepareCtorInputs(t testing.TB, reader *mdbx.Reader, account *mdbx.OperationAccount) ([]byte, historyInput, ImageCompleteInputV1) {
	t.Helper()
	logicalMDBXAssert(t, allImageChecks(len(r.fx.oldRaw) <= 1_461, len(r.fx.partCPBytes) <= 771), "authority %d, checkpoint %d", len(r.fx.oldRaw), len(r.fx.partCPBytes))
	before := r.alias.Spent()
	err := r.alias.state.admit(historyPoints(1), true)
	logicalMDBXAssert(t, allImageChecks(err == nil, r.alias.Spent() == historySum(before, historyPoints(1))), "authority read debit: %v, spent %+v after %+v", err, r.alias.Spent(), before)
	raw, present, err := reader.Get(mdbx.TreeSchemaV1DBIs()[0], []byte{2})
	logicalMDBXAssert(t, allImageChecks(err == nil, present, bytes.Equal(raw, r.fx.oldRaw)), "stored authority: %v", err)
	in := r.input(reader, account)
	law := ImageCompleteInputV1{OuterIntent: in.OuterIntent, ExpectedOriginal: in.ExpectedOriginal, TerminalSummary: in.TerminalSummary, WalkRequest: r.fx.input.WalkRequest}
	law.StoredAuthority, err = mdbx.DecodeTreeAuthorityV1(raw)
	logicalMDBXAssert(t, err == nil, "decode authority: %v", err)
	return raw, in, law
}

func (r *completeRun) runCtorHold(t testing.TB, reader *mdbx.Reader, account *mdbx.OperationAccount, scope *imageHistoryScope, raw []byte, in *historyInput, law *ImageCompleteInputV1, request func(uint64) error) (publication mdbx.TreeImagePublicationV1, err error) {
	t.Helper()
	reach := func(step string) {
		if r.reach != nil {
			r.reach(step)
		}
	}
	err = scope.hold(func() error {
		reach("law")
		if err := scope.prepayCompleteLaw(law.StoredAuthority.Progress.Payload, raw); err != nil {
			return err
		}
		derived, err := DeriveImageCompleteV1(*law)
		logicalMDBXAssert(t, err == nil, "law: %v", err)
		stage, err := scope.stageComplete()
		if err != nil {
			return err
		}
		stage.evidence = r.present.evidence
		for height := range stage.heights {
			stage.mark(height, r.present.quartets[height], r.present.headers[height])
		}
		reach("constructor")
		publication, err = stage.publication(r.bound, derived, request)
		logicalMDBXAssert(t, reflect.DeepEqual(historyValues(*in), historyValues(r.input(reader, account))), "the attempt changed its input: %+v", *in)
		if r.lent != nil {
			r.lent(stage, derived)
		}
		return err
	})
	return publication, err
}

// add adds the backings that the pointers in held lead to, each once and slices by capacity, and returns their bytes. The Reader, the Account and the grant
// belong to others, like what the interfaces refer to, and completeHoldSource has the backing of the source.
func (f completeFacts) add(held ...any) (added uint64) {
	handles := []reflect.Type{reflect.TypeFor[*mdbx.Reader](), reflect.TypeFor[*mdbx.OperationAccount](), reflect.TypeFor[mdbx.OperationAccount](), reflect.TypeFor[*ImageCompleteHistoryGrantV1](), reflect.TypeFor[*imageHistoryGrantState]()}
	backing := func(v reflect.Value, size uintptr) bool {
		if f[v.Pointer()] > 0 || size == 0 {
			return false
		}
		f[v.Pointer()] = uint64(size)
		added += uint64(size)
		return true
	}
	var walk func(v reflect.Value)
	walk = func(v reflect.Value) {
		if slices.Contains(handles, v.Type()) {
			return
		}
		switch v.Kind() {
		case reflect.Pointer:
			if !v.IsNil() && backing(v, v.Type().Elem().Size()) {
				walk(v.Elem())
			}
		case reflect.Slice:
			if backing(v, uintptr(v.Cap())*v.Type().Elem().Size()) {
				for i := range v.Len() {
					walk(v.Index(i))
				}
			}
		case reflect.Struct:
			for i := range v.NumField() {
				walk(v.Field(i))
			}
		default: // no backing of its own
		}
	}
	for _, pointer := range held {
		walk(reflect.ValueOf(pointer))
	}
	return added
}

// check verifies the listed input and scope backings by address and minimum length, then compares their charge table with total.
func (f completeFacts) check(t testing.TB, total uint64, raw []byte, in *historyInput, law *ImageCompleteInputV1, scope *imageHistoryScope) {
	t.Helper()
	parts := map[string]any{"stored authority": raw, "stored checkpoint": law.StoredAuthority.Progress.Payload, "history input": in, "law input": law, "scope": scope}
	for owner, facts := range map[string]*historyInput{"given": in, "detached": &scope.facts} {
		summary := facts.TerminalSummary
		parts[owner+" outer intent"], parts[owner+" last key"], parts[owner+" top node"] = facts.OuterIntent, summary.LastKey, summary.Top.Node
		parts[owner+" frontier"], parts[owner+" supply"], parts[owner+" supply words"] = summary.Frontier.Levels, summary.AfterBaseSupply, summary.AfterBaseSupply.Bits()
	}
	for name, part := range parts {
		v, size := reflect.ValueOf(part), uintptr(0)
		if v.Kind() == reflect.Slice {
			size = uintptr(v.Len()) * v.Type().Elem().Size()
		} else if !v.IsNil() {
			size = v.Type().Elem().Size()
		}
		logicalMDBXAssert(t, size == 0 || f[v.Pointer()] >= uint64(size), "the %s of %d bytes is charged with %d", name, size, f[v.Pointer()])
	}
	for _, size := range f {
		total -= size
	}
	logicalMDBXAssert(t, total == 0, "the charge differs from its parts by %d bytes", int64(total))
}

// completeHoldSource is the backing of the headers that the source of an attempt on w reads.
func completeHoldSource(w *historyTestWorld) uint64 {
	return uint64(cap(w.facts)) * uint64(reflect.TypeFor[ImageCompleteHeaderFactV1]().Size())
}

// held is what the account of an attempt has charged beside the holds of the calls under test.
func (r *completeRun) held() uint64 { return completeHoldSource(r.w) + completeHoldFacts }

// launch runs the attempt that begin prepared in one update, with the backing of its source charged on the same account. use runs after the temporary holds
// ended. Without use the attempt must fail.
func (r *completeRun) launch(t testing.TB, use completeUse) (truth mdbx.CommitTruth, stage mdbx.UpdateStage, err error) {
	t.Helper()
	planner := func(reader *mdbx.Reader, account *mdbx.OperationAccount, grow func(uint64) error) (mdbx.TreeImagePublicationV1, error) {
		r.w.planner = reader
		publication, err := r.construct(t, reader, account, grow)
		if err != nil {
			logicalMDBXAssert(t, reflect.DeepEqual(publication, mdbx.TreeImagePublicationV1{}), "the failed constructor returned %+v", publication)
			return publication, err
		}
		logicalMDBXAssert(t, use != nil, "the constructor returned a descriptor with limit %d after requests for %v bytes, want a refusal", publication.RecordLimit, r.grown)
		logicalMDBXAssert(t, publication.Tag == 4 && publication.RecordLimit == uint64(len(r.want)) && bytes.Equal(publication.Authority, r.fx.wantAuth), "descriptor: tag=%d limit=%d authority=%x", publication.Tag, publication.RecordLimit, publication.Authority)
		return use(publication, reader)
	}
	var index int
	call := func(account *mdbx.OperationAccount) error {
		return account.WithReservation(r.held(), func() error {
			return account.WithGrowingReservationV1(func(grow func(uint64) error) error {
				truth, stage, index, err = r.w.store.UpdateImageV1(account, func(reader *mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
					return planner(reader, account, grow)
				})
				return nil
			})
		})
	}
	update := func() {
		defer r.assertReplay(t)
		logicalMDBXAssert(t, r.w.owner.WithOperation(mdbx.LaneOperation, call) == nil, "operation of the update")
	}
	if r.arm != nil {
		r.arm(update)
	} else {
		update()
	}
	r.arm = nil
	logicalMDBXAssert(t, index == -1, "update index %d", index)
	return truth, stage, err
}

// readCompleteRows runs read in the next update of w, which then stops in its planner.
func readCompleteRows(t *testing.T, w *historyTestWorld, read func(get func(rank int, key []byte) ([]byte, bool), reader *mdbx.Reader)) {
	t.Helper()
	err := w.owner.WithOperation(mdbx.LaneOperation, func(account *mdbx.OperationAccount) error {
		truth, stage, index, err := w.store.UpdateImageV1(account, func(reader *mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
			logicalMDBXAssert(t, reader != w.planner, "the update got the reader of the attempt")
			read(func(rank int, key []byte) ([]byte, bool) {
				value, present, err := reader.Get(mdbx.TreeSchemaV1DBIs()[rank], key)
				logicalMDBXAssert(t, err == nil, "stored row of rank %d: %v", rank, err)
				return value, present
			}, reader)
			return mdbx.TreeImagePublicationV1{}, errHistoryStop
		})
		logicalMDBXAssert(t, truth == mdbx.CommitTruthOld && stage == mdbx.UpdateStagePrewrite && index == -1, "tuple of the reading update: %v %v %d", truth, stage, index)
		return err
	})
	logicalMDBXAssert(t, any(err) == any(errHistoryStop), "read stored rows: %v", err)
}

// readCompleteOld reads rank 0 keys 0 through 3, generation rows for IDs 1 through 6, selected bodies, headers and evidence
// in the next update on the store. It counts the stored rows afterwards.
func readCompleteOld(t *testing.T, w *historyTestWorld) (old completeOld) {
	t.Helper()
	hash, headers := sha3.New256(), []byte(nil)
	put := func(present bool, raw []byte) {
		_, err := fmt.Fprintf(hash, "%t/%d/%s;", present, len(raw), raw)
		logicalMDBXAssert(t, err == nil, "hash stored row: %v", err)
	}
	readCompleteRows(t, w, func(get func(int, []byte) ([]byte, bool), reader *mdbx.Reader) {
		keep := func(rank int, key []byte) []byte {
			value, present := get(rank, key)
			put(present, value)
			return value
		}
		for i := range byte(4) {
			if raw := keep(0, []byte{i}); i == 2 {
				old.authority = string(raw)
			}
		}
		for generation := uint64(1); generation <= 6; generation++ {
			keep(0, btMeta(0x10, generation))
			keep(0, btMeta(0x11, generation))
			for _, rank := range []int{1, 2, 6, 7, 8} {
				page, err := reader.PrefixPage(mdbx.TreeSchemaV1DBIs()[rank], binary.BigEndian.AppendUint64(nil, generation), nil, 1_440, 1<<20)
				logicalMDBXAssert(t, err == nil && page.Stop == mdbx.PrefixPageExhausted, "stored page of rank %d: %v", rank, err)
				for _, row := range page.Rows {
					put(true, row.Key)
					put(true, row.Value)
				}
			}
		}
		heights := []uint64{0, 1, 720}
		if committed := w.checkpoint.ArchiveBodyCount; committed != nil {
			for height := range *committed + 1 {
				heights = append(heights, height)
			}
		}
		for _, height := range heights {
			block := w.facts[height].Hash
			keep(3, block[:])
			err := reader.VisitLargeImageV1(mdbx.LargeImageSelectorV1{Kind: mdbx.LargeImageBlockBodyV1, Hash: block}, func(row mdbx.LargeImageRowV1) error {
				end := make([]byte, min(row.Length(), 65_536))
				for _, offset := range []uint64{0, row.Length() - uint64(len(end))} {
					n, err := row.ReadAt(end, offset)
					logicalMDBXAssert(t, err == nil && n == len(end), "stored body %d at %d: %v", height, offset, err)
					put(row.Present(), end)
				}
				put(true, binary.BigEndian.AppendUint64(nil, row.Length()))
				return nil
			})
			logicalMDBXAssert(t, err == nil, "stored body %d: %v", height, err)
		}
		for height := range w.path.baseHeight + 1 {
			header, shared := get(3, w.facts[height].Hash[:])
			headers = append(append(headers, boolByte(shared)), header...)
			if w.intent.Profile == mdbx.StorageProfilePrunedV1 {
				_, quartet := get(2, w.indexRow(t, 2, ImageSeedRoleCurrentV1, height).Key)
				old.present += string([]byte{boolByte(quartet), boolByte(shared)})
			}
		}
		r := newCompleteRun(w, 1)
		r.oracle(t, []byte(old.authority))
		evidence, present := get(0, slices.Concat([]byte{0x12}, r.fx.wantEvID[:]))
		old.evidence, old.present = string(evidence), old.present+string(boolByte(present))
	})
	copy(old.captured[:], hash.Sum(nil))
	old.headers = sha3.Sum256(headers)
	inspection, err := w.store.Inspect()
	logicalMDBXAssert(t, err == nil, "count rows: %v", err)
	for i, family := range inspection.DBIs {
		old.rows[i] = family.Entries
	}
	return old
}

// next requires the next update to find old or, on a consumed store, to return the retained error without a planner.
func (r *completeRun) next(t *testing.T, old completeOld, retained error) {
	t.Helper()
	if retained != nil {
		r.historyRun.next(t, old.captured, retained)
		return
	}
	got := readCompleteOld(t, r.w)
	logicalMDBXAssert(t, got == old, "the next update found another stored state: rows %v, want %v", got.rows, old.rows)
	rtCharges(t, r.w.owner, mdbx.MinReservationLimit, func() {})
}

// plan is the plan of the history run with a look at the whole stored state in the next update.
func (r *completeRun) plan(t *testing.T, edit func(*historyInput), run func(*historyInput, *imageHistoryScope) error) error {
	t.Helper()
	old := readCompleteOld(t, r.w)
	err := r.attempt(t, edit, run)
	r.next(t, old, nil)
	return err
}

// flags lists p like the presence of a stored state.
func (p completePresence) flags(w *historyTestWorld) (flags string) {
	if w.intent.Profile == mdbx.StorageProfilePrunedV1 {
		for height := range w.path.baseHeight + 1 {
			flags += string([]byte{boolByte(p.quartets[height]), boolByte(p.headers[height])})
		}
	}
	return flags + string(boolByte(p.evidence))
}

// stopped requires the attempt to expect the presence that its old state lists, to end before the write and to leave that state to the next update.
func (r *completeRun) stopped(t *testing.T, use completeUse) error {
	t.Helper()
	old := r.begin(t)
	logicalMDBXAssert(t, r.present.flags(r.w) == old.present, "the attempt expects another presence than that of the stored rows: %+v", r.present)
	truth, stage, err := r.launch(t, use)
	logicalMDBXAssert(t, truth == mdbx.CommitTruthOld && stage == mdbx.UpdateStagePrewrite && err != nil, "update tuple: %v %v %v", truth, stage, err)
	r.next(t, old, nil)
	return err
}

// direct lets use read the descriptor inside the planner, which then stops the update.
func (r *completeRun) direct(t *testing.T, use func(publication mdbx.TreeImagePublicationV1, reader *mdbx.Reader)) {
	t.Helper()
	err := r.stopped(t, func(publication mdbx.TreeImagePublicationV1, reader *mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
		use(publication, reader)
		return mdbx.TreeImagePublicationV1{}, errHistoryStop
	})
	logicalMDBXAssert(t, any(err) == any(errHistoryStop), "direct attempt: %v", err)
}

// failReplay stops forwarding and preserves the first failed check until the update joins its worker.
func (r *completeRun) failReplay(err error) error {
	if r.failure == nil {
		r.failure = err
	}
	return r.failure
}

func (r *completeRun) assertReplay(t testing.TB) {
	t.Helper()
	if err := r.failure; err != nil {
		r.failure = nil // a direct pass reports before the update unwinds
		t.Fatalf("replay: %v", err)
	}
}

// pass checks a direct replay on the test goroutine.
func (r *completeRun) pass(t testing.TB, replay completeReplay, reader *mdbx.Reader, on func(at int, record mdbx.TreeImageRecordV1) error) (completeCount, error) {
	t.Helper()
	defer r.assertReplay(t)
	return r.observePass(replay, reader, on)
}

// observePass compares offers before forwarding on the calling goroutine, including the native writer. Unwinding also checks the grant.
func (r *completeRun) observePass(replay completeReplay, reader *mdbx.Reader, on func(at int, record mdbx.TreeImageRecordV1) error) (count completeCount, err error) {
	balance := r.alias.snapshot()
	defer func() {
		if r.expired { // by the test
			balance.deadline = r.now
		}
		if got := r.alias.snapshot(); got != balance {
			err = r.failReplay(fmt.Errorf("a pass changed the grant to %+v, want %+v", got, balance))
		}
	}()
	err = replay(reader, func(record mdbx.TreeImageRecordV1) error {
		if r.failure != nil {
			return r.failure
		}
		at := count.offers
		if at >= len(r.want) {
			return r.failReplay(fmt.Errorf("offer %d of kind %d follows the last expected record", at, record.Kind))
		}
		if err := checkCompleteRecord(at, record, r.want[at]); err != nil {
			return r.failReplay(err)
		}
		count.offers++
		count.bytes += completeRecordBytes(record)
		if on != nil {
			return on(at, record)
		}
		return nil
	})
	return count, err
}

func checkCompleteRecord(at int, got, want mdbx.TreeImageRecordV1) error {
	for i := range want.Rows {
		if got.Rows[i].BeforePresent != want.Rows[i].BeforePresent {
			return fmt.Errorf("offer %d row %d: BeforePresent = %t", at, i, got.Rows[i].BeforePresent)
		}
		if !reflect.DeepEqual(got.Rows[i], want.Rows[i]) {
			return fmt.Errorf("offer %d row %d = %+v, want %+v", at, i, got.Rows[i], want.Rows[i])
		}
	}
	if !reflect.DeepEqual(got, want) {
		return fmt.Errorf("offer %d = %+v, want %+v", at, got, want)
	}
	return nil
}

// whole requires one more complete pass.
func (r *completeRun) whole(t *testing.T, replay completeReplay, reader *mdbx.Reader) (count completeCount) {
	t.Helper()
	count, err := r.pass(t, replay, reader, nil)
	logicalMDBXAssert(t, err == nil && count.offers == len(r.want), "whole pass: %v after %d of %d offers", err, count.offers, len(r.want))
	return count
}

// exhausted checks the capacity refusal, unchanged grant and absence of offers and history callbacks on the sixth pass.
func (r *completeRun) exhausted(t *testing.T, replay completeReplay, reader *mdbx.Reader) {
	t.Helper()
	calls := len(r.calls)
	count, err := r.pass(t, replay, reader, nil)
	logicalMDBXAssert(t, err != nil && count.offers == 0 && len(r.calls) == calls, "sixth pass: %v after %d offers and the callbacks %v", err, count.offers, r.calls[calls:])
	assertHistoryRefusal(t, err, imageHistoryCapacity, nil)
}

// native hands the descriptor to the update after edit. on decides each offer after the comparison and can forward it.
func (r *completeRun) native(edit func(*mdbx.TreeImagePublicationV1), on func(pass, at int, forward func() error) error) completeUse {
	passes := 0
	return func(publication mdbx.TreeImagePublicationV1, _ *mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
		replay := publication.Replay
		publication.Replay = func(reader *mdbx.Reader, yield func(mdbx.TreeImageRecordV1) error) error {
			passes++
			pass := passes
			_, err := r.observePass(replay, reader, func(at int, record mdbx.TreeImageRecordV1) error {
				return on(pass, at, func() error { return yield(record) })
			})
			return err
		}
		if edit != nil {
			edit(&publication)
		}
		return publication, nil
	}
}

// preflight requires the native update to accept every offer and stops it after the last one, so nothing is written.
func (r *completeRun) preflight(t *testing.T) {
	t.Helper()
	accepted := 0
	err := r.stopped(t, r.native(nil, func(_, at int, forward func() error) error {
		if err := forward(); err != nil {
			return err
		}
		if accepted++; at == len(r.want)-1 {
			return errHistoryStop
		}
		return nil
	}))
	logicalMDBXAssert(t, any(err) == any(errHistoryStop) && accepted == len(r.want), "preflight: %v after %d of %d offers", err, accepted, len(r.want))
}

// refused requires the constructor to fail and returns its error.
func (r *completeRun) refused(t *testing.T) error {
	t.Helper()
	return r.stopped(t, nil)
}

// planCost computes the exact budget debits and observed counts of one PlanImageCompleteMDBX run on r.
func (s completeShape) planCost(r *completeRun) (historyBudget, ImageCompleteHistoryObservedV1) {
	fold := max(uint64(19), 121*uint64(len(r.w.entries.frontier.Levels)))
	payload := uint64(len(logicalMDBXMust(r.w.checkpoint.Encode())))
	match := historyBudget{HashBytes: fold + payload, Work: 1}
	prior := historyPoints(5) // 2x 0x10, 2x 0x11, 1x 0x12
	var observed ImageCompleteHistoryObservedV1
	if s.profile == mdbx.StorageProfilePrunedV1 {
		n := s.base + 1
		headers := historyBudget{HeaderLookups: n, HashBytes: n * mdbx.Initial148HeaderBytes, Comparisons: n, Work: 2 * n}
		pages, obs := historyPagesCost(uint64(len(r.present.quartets)), 4, r.limits)
		prior = historySum(prior, headers, historyPoints(5*n), pages)
		observed = obs
	}
	return historySum(historyPoints(4), match, s.law, prior, s.constructor), observed
}

// assertPaid requires the debits of whole attempts, each with its own history check and walk allowance, and nothing else.
func (s completeShape) assertPaid(t *testing.T, r *completeRun, attempts int) {
	t.Helper()
	history, observed := r.coverageCost()
	var want historyBudget
	var rows ImageCompleteHistoryObservedV1
	if r.ctorOnly {
		for range attempts {
			want = historySum(want, historyPoints(1), history, completeWalkCost, s.law, s.constructor)
			rows.CompletedRows += observed.CompletedRows
			rows.ObservedPulls += observed.ObservedPulls
		}
		r.assertSpent(t, want, rows)
		return
	}
	plan, planObs := s.planCost(r)
	for range attempts {
		want = historySum(want, history, completeWalkCost, plan)
		rows.CompletedRows += observed.CompletedRows + planObs.CompletedRows
		rows.ObservedPulls += observed.ObservedPulls + planObs.ObservedPulls
	}
	r.assertSpent(t, want, rows)
}

// planRefused runs a failing PlanImageCompleteMDBX attempt without requiring r.present to match the damaged store.
func (r *completeRun) planRefused(t *testing.T, consumes bool) (*ImageCompleteHistoryFailureV1, error) {
	t.Helper()
	var old completeOld
	if !consumes {
		old = r.begin(t)
	} else {
		r.oracle(t, rtImageRow(t, &btWorld{s: r.w.store}, []byte{2}))
		r.want = r.records(t)
	}
	truth, stage, err := r.launch(t, nil)
	logicalMDBXAssert(t, truth == mdbx.CommitTruthOld && stage == mdbx.UpdateStagePrewrite && err != nil, "refused tuple: %v %v %v", truth, stage, err)
	if consumes {
		r.next(t, old, err)
	} else {
		r.next(t, old, nil)
	}
	return r.lastFailure, err
}

// check runs one attempt with a direct pass and one whose offers a native update accepts, and requires the literal totals of s in both.
func (s completeShape) check(t *testing.T, w *historyTestWorld, present completePresence, hdrDuties ...ImageCompleteOwnershipDutyV1) *completeRun {
	t.Helper()
	r := newCompleteRun(w, uint64(s.records))
	r.present, r.hdrDuties = present, hdrDuties
	r.direct(t, func(publication mdbx.TreeImagePublicationV1, reader *mdbx.Reader) {
		logicalMDBXAssert(t, r.whole(t, publication.Replay, reader) == completeCount{s.records, s.bytes}, "one pass must have %d records and %d bytes", s.records, s.bytes)
	})
	s.assertPaid(t, r, 1)
	r = newCompleteRun(w, uint64(s.records))
	r.present, r.hdrDuties = present, hdrDuties
	r.preflight(t)
	s.assertPaid(t, r, 1)
	logicalMDBXAssert(t, len(r.fx.wantAuth) == s.authority && len(r.fx.wantEv) == s.evidence, "authority %d, evidence %d", len(r.fx.wantAuth), len(r.fx.wantEv))
	return r
}

// unwound runs call in its own goroutine and requires leave to end it by a panic or by Goexit. call must make its checks on child.
func unwound(t *testing.T, exit string, call func(child testing.TB, leave func())) {
	t.Helper()
	child, done, returned, recovered := &completeChild{}, make(chan struct{}), false, any(nil)
	go func() {
		defer close(done)
		defer func() { recovered = recover() }()
		call(child, func() {
			if exit == "panic" {
				panic(errHistoryEffect)
			}
			runtime.Goexit()
		})
		returned = true
	}()
	logicalMDBXAssert(t, waitImageEntryDone(t, done, "unwound attempt"), "the attempt did not finish")
	logicalMDBXAssert(t, child.failure == "", "the attempt failed before its exit: %s", child.failure)
	want := any(nil)
	if exit == "panic" {
		want = errHistoryEffect
	}
	logicalMDBXAssert(t, !returned && recovered == want, "the attempt returned: %t, recovered %v, want %v", returned, recovered, want)
}

func TestImageCompleteMDBXPruned(t *testing.T) {
	for i, s := range []completeShape{completeBase720, completeBase720None, completeBase720One, completeBase0, completeBase1440} {
		t.Run(s.name, func(t *testing.T) {
			w := s.world(t, 0x91+byte(i))
			r, heights := s.check(t, w, completePresence{}), int(s.base)+1
			rows := map[string]bool{}
			for _, record := range r.want[6 : 6+heights] {
				for _, row := range record.Rows {
					rows[fmt.Sprintf("%d/%x", row.DBI.Rank, row.Key)] = true
				}
			}
			first := r.want[6+heights].Rows[0]
			logicalMDBXAssert(t, len(rows) == 4*heights && r.want[6].Kind == 2 && first.DBI.Rank == 3, "%d distinct index rows below the first header %x", len(rows), first.Key)
			logicalMDBXAssert(t, heights == 1 || !bytes.Equal(first.Key, w.facts[0].Hash[:]), "the headers start with that of height 0 in both orders")
			assertCompleteDecodedOutputs(t, w, r)
		})
	}
}

func TestImageCompleteMDBXArchive(t *testing.T) {
	s := completeArchive
	stored := s.world(t, 0x97).keep(t)
	for name, present := range map[string]completePresence{"clean": {}, "stored_evidence": {evidence: true}} {
		t.Run(name, func(t *testing.T) {
			w := stored.open(t)
			present.seed(t, w, func(rows []mdbx.Mutation) { completeStore(t, w, rows) })
			t.Run("descriptor", func(t *testing.T) {
				r := s.check(t, w, present)
				tree, err := mdbx.DecodeTreeAuthorityV1(r.fx.wantAuth)
				logicalMDBXAssert(t, err == nil, "decode authority: %v", err)
				checkpoint, err := DecodeImageCheckpointV1(tree.Progress.Payload)
				logicalMDBXAssert(t, err == nil && *checkpoint.ArchiveBodyCount == 721, "checkpoint: %v %+v", err, checkpoint)
			})
			t.Run("passes", func(t *testing.T) {
				testCompletePasses(t, s, w, present, completeCount{24, 9_256}, completeCount{30, 11_570})
			})
		})
	}
}

// completeStore prepares the stored state before an attempt and is not itself an attempt under test. It stores rows by ordinary updates. A pair update cannot
// write an evidence row. So a whole descriptor is committed first, then a pair update puts the old authority back and deletes every other row that the commit
// added. The remaining rows follow in a pair update of their own.
func completeStore(t *testing.T, w *historyTestWorld, rows []mdbx.Mutation) {
	t.Helper()
	tree := &btWorld{s: w.store, owner: w.owner}
	if rows[0].DBI.Rank == 0 {
		r := newCompleteRun(w, math.MaxUint64)
		old := r.begin(t)
		authority := btMutation(0, []byte{2}, []byte(old.authority))
		truth, stage, err := r.launch(t, r.native(nil, func(_, _ int, forward func() error) error { return forward() }))
		logicalMDBXAssert(t, truth == mdbx.CommitTruthNew && stage == mdbx.UpdateStageCommitMayHaveCrossed && err == nil, "commit of the descriptor: %v %v %v", truth, stage, err)
		authority.BeforePresent = true
		back := []mdbx.Mutation{authority}
		for _, record := range slices.Concat(r.want[4:5], r.want[6:]) { // the bindings, the quartets and the headers
			for _, row := range record.Rows {
				if row.Key != nil {
					back = append(back, mdbx.Mutation{DBI: row.DBI, Key: row.Key, BeforePresent: true, AfterKind: mdbx.AfterAbsent})
				}
			}
		}
		tree.pair(t, back...)
		old.evidence, old.present = string(rows[0].Literal), completePresence{evidence: true}.flags(w)
		old.rows[0]++
		logicalMDBXAssert(t, readCompleteOld(t, w) == old, "the commit left another change than the evidence row")
		rows = rows[1:]
	}
	if len(rows) > 0 {
		tree.pair(t, rows...)
	}
}

// completeEvidenceRow is the evidence row that an attempt on w adds.
func completeEvidenceRow(t *testing.T, w *historyTestWorld) mdbx.Mutation {
	t.Helper()
	r := newCompleteRun(w, 1)
	r.oracle(t, rtImageRow(t, &btWorld{s: w.store}, []byte{2}))
	return btMutation(0, slices.Concat([]byte{0x12}, r.fx.wantEvID[:]), r.fx.wantEv)
}

// seed stores the rows that p names through store, the evidence row first.
func (p completePresence) seed(t *testing.T, w *historyTestWorld, store func([]mdbx.Mutation)) {
	t.Helper()
	var rows []mdbx.Mutation
	if p.evidence {
		rows = append(rows, completeEvidenceRow(t, w))
	}
	for height := range p.quartets {
		for i, rank := range []uint8{2, 2, 7, 7} {
			row := w.indexRow(t, rank, historyRoles[i%2], height)
			rows = append(rows, btMutation(int(rank), row.Key, row.Value))
		}
	}
	for height := range p.headers {
		rows = append(rows, btMutation(3, w.facts[height].Hash[:], w.facts[height].RawHeader[:]))
	}
	if len(rows) > 0 {
		store(rows)
	}
}

// testCompleteSeeds runs an attempt on a clean copy and on copies where store put rows that the descriptor names.
func testCompleteSeeds(t *testing.T, stored *historyStored, store func(*testing.T, *historyTestWorld, []mdbx.Mutation), after func(*testing.T, *historyTestWorld, []mdbx.Mutation)) {
	genesis := map[uint64]bool{0: true}
	for _, tc := range []struct {
		name    string
		present completePresence
		hdrDuty bool
	}{
		{"clean", completePresence{}, false},
		{"quartet_header_and_evidence", completePresence{genesis, genesis, true}, false},
		{"existing_header_without_quartet", completePresence{headers: genesis}, true},
		{"evidence", completePresence{evidence: true}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, seeded := stored.open(t), []mdbx.Mutation(nil)
			tc.present.seed(t, w, func(rows []mdbx.Mutation) {
				seeded = rows
				store(t, w, slices.Clone(rows))
			})
			before := w.image(t)
			var hdrDuties []ImageCompleteOwnershipDutyV1
			if tc.hdrDuty {
				hdrDuties = []ImageCompleteOwnershipDutyV1{{Digest: w.facts[0].Hash, Owner: "other-owner"}}
			}
			r := completeBase720.check(t, w, tc.present, hdrDuties...)
			logicalMDBXAssert(t, w.image(t) == before, "the attempt changed the stored bytes")
			evidence, headers := r.want[5].Rows[0], []byte(nil)
			logicalMDBXAssert(t, evidence.BeforePresent == tc.present.evidence, "expected presence: %+v", evidence)
			for _, row := range r.want[6].Rows {
				logicalMDBXAssert(t, row.BeforePresent == tc.present.quartets[0], "expected presence: %+v", row)
			}
			for height := range uint64(721) {
				header, stored := r.want[r.headerOffer(height)].Rows[0], tc.present.headers[height]
				logicalMDBXAssert(t, header.BeforePresent == stored, "expected presence at height %d: %+v", height, header)
				if headers = append(headers, boolByte(stored)); stored {
					headers = append(headers, w.facts[height].RawHeader[:]...)
				}
			}
			old, quartets := readCompleteOld(t, w), uint64(len(tc.present.quartets))
			logicalMDBXAssert(t, old.headers == sha3.Sum256(headers) && old.rows[2] == 2*quartets && old.rows[7] == 2*quartets && old.rows[3] == uint64(len(tc.present.headers)), "stored headers differ from the seeded ones, or rows %v", old.rows)
			after(t, w, seeded)
		})
	}
}

func TestImageCompleteMDBXPrior(t *testing.T) {
	stored := completeBase720.world(t, 0x98).keep(t)
	t.Run("scattered", func(t *testing.T) { testCompleteScattered(t, stored.open(t)) })
	testCompleteSeeds(t, stored, completeStore, func(*testing.T, *historyTestWorld, []mdbx.Mutation) {})
	t.Run("sparse_0_and_2", func(t *testing.T) { testCompleteSparse0And2(t, stored.open(t)) })
	t.Run("sparse_at_base", func(t *testing.T) { testCompleteSparseAtBase(t, stored.open(t)) })
	t.Run("ownership_header", func(t *testing.T) { testCompleteOwnershipHeader(t, stored.open(t)) })
	t.Run("ownership_evidence", func(t *testing.T) { testCompleteOwnershipEvidence(t, stored.open(t)) })
}

// testCompleteScattered stores rows at both ends of the flag vector at the constructor boundary.
func testCompleteScattered(t *testing.T, w *historyTestWorld) {
	present := completePresence{
		quartets: map[uint64]bool{0: true, 3: true, 4: true, 6: true, 361: true, 720: true},
		headers:  map[uint64]bool{0: true, 1: true, 4: true, 5: true, 361: true, 362: true, 719: true, 720: true},
	}
	present.seed(t, w, func(rows []mdbx.Mutation) { completeStore(t, w, rows) })
	r := newCompleteRun(w, uint64(completeBase720.records))
	r.ctorOnly, r.present = true, present
	r.direct(t, func(publication mdbx.TreeImagePublicationV1, reader *mdbx.Reader) {
		logicalMDBXAssert(t, r.whole(t, publication.Replay, reader) == completeCount{completeBase720.records, completeBase720.bytes}, "scattered pass totals")
	})
	completeBase720.assertPaid(t, r, 1)
	r = newCompleteRun(w, uint64(completeBase720.records))
	r.ctorOnly, r.present = true, present
	r.preflight(t)
	completeBase720.assertPaid(t, r, 1)
}

func TestImageCompleteMDBXBindings(t *testing.T) {
	for i, s := range []completeShape{completeDrained, completeEconomy, completeRetainedOld} {
		t.Run(s.name, func(t *testing.T) {
			w := s.world(t, 0xa1+byte(i))
			r, pair := s.check(t, w, completePresence{}), [2]uint64{3, 4}
			if s.drained {
				pair = [2]uint64{5, 6}
			}
			for at, tag := range map[int]byte{3: 0x10, 4: 0x11} {
				rows := r.want[at].Rows
				logicalMDBXAssert(t, bytes.Equal(rows[0].Key, btMeta(tag, pair[0])) && bytes.Equal(rows[1].Key, btMeta(tag, pair[1])), "role keys of offer %d: %x %x", at, rows[0].Key, rows[1].Key)
			}
			logicalMDBXAssert(t, !bytes.Equal(r.fx.wantCurBind, r.fx.wantLagBind), "both roles have one binding")
			tree, err := mdbx.DecodeTreeAuthorityV1(r.fx.wantAuth)
			logicalMDBXAssert(t, err == nil && (tree.SourceIntent == nil) == (s.mode != ImageReplacementNoneV1), "carrier: %v %+v", err, tree.SourceIntent)
			logicalMDBXAssert(t, !s.drained || tree.Authority.NextGenerationID == 7, "next generation %d", tree.Authority.NextGenerationID)
			checkpoint, err := DecodeImageCheckpointV1(tree.Progress.Payload)
			original := checkpoint.OriginalSourceIntent
			logicalMDBXAssert(t, err == nil && checkpoint.Status == mdbx.TreeProgressCompleteV1 && reflect.DeepEqual(original, w.intent) && original.ReplacementMode == s.mode, "checkpoint: %v %+v", err, checkpoint)
			logicalMDBXAssert(t, *checkpoint.TailCursor == ImageTailCursorV1{Height: 720, BlockHash: w.facts[720].Hash}, "tail cursor: %+v", checkpoint.TailCursor)
		})
	}
	t.Run("drained/surplus_target_index", testCompleteDrainedSurplusTargetIndex)
	t.Run("owned", func(t *testing.T) {
		present := completePresence{quartets: map[uint64]bool{0: true, 2: true}, headers: map[uint64]bool{0: true, 1: true, 2: true}, evidence: true}
		testCompleteOwned(t, completeBase720.world(t, 0xa4), present, 14)
	})
	t.Run("owned_archive", func(t *testing.T) { // without flags
		testCompleteOwned(t, newCompleteSmallArchive(t, 0xa5), completePresence{evidence: true}, 13)
	})
	t.Run("scope_bindings", testCompleteScopeBindings)
	t.Run("qualification_bindings", testCompleteQualificationBindings)
	t.Run("receipt_copies", testCompleteReceiptCopies)
	t.Run("supply_and_match_work", testCompleteSupplyAndMatchWork)
}

func testCompleteDrainedSurplusTargetIndex(t *testing.T) {
	for i, tc := range []struct {
		name string
		role ImageSeedRoleV1
		gen  uint64
	}{
		{"current", ImageSeedRoleCurrentV1, 5},
		{"lag", ImageSeedRoleLagV1, 6},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := completeDrained.world(t, 0xce+byte(i))
			row, owner := w.indexRow(t, 2, tc.role, 721), w.indexRow(t, 7, tc.role, 721)
			completeStore(t, w, []mdbx.Mutation{btMutation(2, row.Key, row.Value), btMutation(7, owner.Key, owner.Value)})
			wantRow := w.historyPoint(t, 2, tc.role, 721)
			logicalMDBXAssert(t, wantRow.generation == tc.gen, "drained generation = %d, want %d", wantRow.generation, tc.gen)
			r := newCompleteRun(w, 1_448)
			failure, err := r.planRefused(t, false)
			assertHistoryEvidence(t, failure, err, wantRow, imageHistoryVerdict{imageHistoryStoredRow, imageHistorySurplusRow, imageHistoryIntegrity, imageHistoryTargetIndex}, nil)
			logicalMDBXAssert(t, allImageChecks(failure.ordinal == 0, len(r.grown) == 0), "surplus target index: ordinal=%d grown=%v", failure.ordinal, r.grown)
		})
	}
}

// testCompleteOwned spoils the mutable authority, evidence, bindings, checkpoint, presence flags and walk tops before the walk hold ends.
// After the update it checks that the descriptor retains none of the observed backings, caller input, scope, stage, Reader, Account or request capture.
func testCompleteOwned(t *testing.T, w *historyTestWorld, present completePresence, objects int) {
	present.seed(t, w, func(rows []mdbx.Mutation) { completeStore(t, w, rows) })
	for name, passes := range map[string]int{"unused": 0, "two_passes": 2, "refused_pass": -1} {
		t.Run(name, func(t *testing.T) {
			r, gone, descriptor := newCompleteRun(w, uint64(completeRecords(w))), map[string]func() bool{}, mdbx.TreeImagePublicationV1{}
			r.ctorOnly, r.present = true, present
			requested := new([64]byte) // only the request function refers to it
			gone["request function"] = completeGone(requested)
			r.growth = func(grow func(uint64) error, bytes uint64) error {
				requested[0]++
				return grow(bytes)
			}
			overwrite := func(name string, raw []byte) {
				logicalMDBXAssert(t, len(raw) > 0, "empty %s", name)
				gone[name] = completeGone(&raw[0])
				for i := range raw {
					raw[i] ^= 0xff
				}
			}
			r.lent = func(stage *imageCompleteStage, derived ImageCompleteDerivedV1) {
				gone["scope"], gone["stage"] = completeGone(stage.imageHistoryScope), completeGone(stage)
				overwrite("authority", derived.Authority)
				overwrite("evidence", derived.Evidence)
				overwrite("current binding", derived.CurrentRootBinding)
				overwrite("lag binding", derived.LagRootBinding)
				if w.intent.Profile == mdbx.StorageProfilePrunedV1 {
					overwrite("flags", stage.flags)
				}
				stage.evidence = false
			}
			r.drop = func(in *historyInput, law *ImageCompleteInputV1) {
				current, lag := law.WalkOutcome.Current.Top.Node, law.WalkOutcome.Lag.Top.Node
				gone["caller"] = completeGone(in)
				gone["reader"], gone["account"] = completeGone(in.Reader), completeGone(in.Account)
				gone["current top"], gone["lag top"] = completeGone(current), completeGone(lag)
				overwrite("stored checkpoint", law.StoredAuthority.Progress.Payload)
				*current, *lag = mdbx.TreeNodeIDV1{}, mdbx.TreeNodeIDV1{}
				historySpoil(in)
				*in, *law = historyInput{}, ImageCompleteInputV1{}
			}
			r.direct(t, func(publication mdbx.TreeImagePublicationV1, reader *mdbx.Reader) {
				logicalMDBXAssert(t, len(gone) == objects, "the inputs are still intact")
				descriptor = publication
				for range passes {
					r.whole(t, publication.Replay, reader)
				}
				if passes < 0 {
					r.revoked = true
					_, err := r.pass(t, publication.Replay, reader, nil)
					assertHistoryRefusal(t, err, imageHistoryStaleGuard, nil)
				}
			})
			w.planner, *r = nil, completeRun{historyRun: r.historyRun}
			for range 10 { // one collection need not clear every weak pointer
				runtime.GC()
				maps.DeleteFunc(gone, func(_ string, collected func() bool) bool { return collected() })
			}
			logicalMDBXAssert(t, len(gone) == 0, "the descriptor keeps %q of the caller", slices.Sorted(maps.Keys(gone)))
			runtime.KeepAlive(descriptor)
		})
	}
}

// completeGone reports whether the object at p was collected.
func completeGone[T any](p *T) func() bool {
	pointer := weak.Make(p)
	return func() bool { return pointer.Value() == nil }
}

func TestImageCompleteMDBXLimits(t *testing.T) {
	pruned, archive := completeBase720.world(t, 0xb1), completeArchive.world(t, 0xb2)
	old := readCompleteOld(t, pruned)
	for _, tc := range []struct {
		shape completeShape
		world *historyTestWorld
	}{
		{completeBase720, pruned},
		{completeArchive, archive},
		{completeBase0, completeBase0.world(t, 0xb3)},
		{completeBase1440, completeBase1440.world(t, 0xb4)},
	} {
		t.Run("exact_cost/"+tc.shape.name, func(t *testing.T) { testCompleteExactCost(t, tc.shape, tc.world) })
		t.Run("bound/"+tc.shape.name, func(t *testing.T) { testCompleteBound(t, tc.shape, tc.world) })
	}
	for _, tc := range []struct {
		shape    completeShape
		world    *historyTestWorld
		accepted int
	}{{completeBase720, pruned, 1_447}, {completeArchive, archive, 5}} {
		t.Run("charges/"+tc.shape.name, func(t *testing.T) { testCompleteCharges(t, tc.shape, tc.world) })
		t.Run("record_limit/"+tc.shape.name, func(t *testing.T) { testCompleteRecordLimit(t, tc.shape, tc.world, tc.accepted) })
	}
	t.Run("zero_bound", func(t *testing.T) { testCompleteZeroBound(t, pruned) })
	t.Run("plan_access_limits", func(t *testing.T) { testCompletePlanAccessLimits(t, pruned) })
	t.Run("plan_cancel_and_source", func(t *testing.T) { testCompletePlanCancelAndSource(t, pruned) })
	t.Run("damage_beats_late_cancel", func(t *testing.T) { testCompleteDamageBeatsLateCancel(t, pruned) })
	t.Run("same_grant", func(t *testing.T) { testCompleteSameGrant(t, pruned, archive) })
	t.Run("staging", func(t *testing.T) { testCompleteStaging(t, pruned) })
	t.Run("staging_archive", func(t *testing.T) { testCompleteStaging(t, archive) })
	t.Run("law_payload", func(t *testing.T) { testCompleteLawPayload(t, pruned) })
	t.Run("heights", func(t *testing.T) { testCompleteHeights(t, pruned) })
	t.Run("order", testCompleteOrder)
	logicalMDBXAssert(t, readCompleteOld(t, pruned) == old, "the attempts changed the stored state")
}

// testCompleteExactCost leaves the grant exactly the law and the constructor and counts the lookups that they cover.
func testCompleteExactCost(t *testing.T, s completeShape, w *historyTestWorld) {
	r, lookups, heights := newCompleteRun(w, uint64(s.records)), uint64(0), s.constructor.HeaderLookups/11
	r.ctorOnly = true
	r.reach = func(step string) {
		if step == "law" {
			r.leave(historySum(s.law, s.constructor))
			r.header = func(*ImageCompleteHeaderFactV1) { lookups++ }
			return
		}
		logicalMDBXAssert(t, r.alias.Remaining() == s.constructor && lookups == 0, "after the law %+v is left and %d headers were read", r.alias.Remaining(), lookups)
	}
	r.direct(t, func(publication mdbx.TreeImagePublicationV1, reader *mdbx.Reader) {
		logicalMDBXAssert(t, r.alias.Remaining() == historyBudget{} && lookups == heights, "after the constructor %+v is left and %d headers were read", r.alias.Remaining(), lookups)
		for pass := range uint64(5) {
			r.whole(t, publication.Replay, reader)
			logicalMDBXAssert(t, lookups == heights*(3+2*pass), "%d headers were read up to pass %d", lookups, pass+1)
		}
		logicalMDBXAssert(t, lookups == s.constructor.HeaderLookups && r.alias.Remaining() == historyBudget{}, "the passes read %d headers and left %+v", lookups, r.alias.Remaining())
	})
}

func testCompleteBound(t *testing.T, s completeShape, w *historyTestWorld) {
	r := newCompleteRun(w, uint64(s.records)-1)
	assertHistoryRefusal(t, r.refused(t), imageHistoryCapacity, nil)
	history, histObs := r.coverageCost()
	plan, planObs := s.planCost(r)
	spentBeforeBuild := historySum(history, completeWalkCost, plan)
	bc, cc := spentBeforeBuild.counters(), s.constructor.counters()
	for i := range bc {
		*bc[i] -= *cc[i]
	}
	r.assertSpent(t, spentBeforeBuild, ImageCompleteHistoryObservedV1{CompletedRows: histObs.CompletedRows + planObs.CompletedRows, ObservedPulls: histObs.ObservedPulls + planObs.ObservedPulls})
	logicalMDBXAssert(t, len(r.grown) == 0, "a small bound requested %v bytes", r.grown)
	for _, bound := range []uint64{uint64(s.records), uint64(s.records) + 1, math.MaxUint64} {
		r := newCompleteRun(w, bound)
		r.direct(t, func(publication mdbx.TreeImagePublicationV1, _ *mdbx.Reader) {
			logicalMDBXAssert(t, publication.RecordLimit == uint64(s.records), "limit %d under the bound %d", publication.RecordLimit, bound)
		})
		logicalMDBXAssert(t, slices.Equal(r.grown, []uint64{completeHold(w)}), "requests for %v bytes, want one for %d", r.grown, completeHold(w))
	}
}

// testCompleteCharges leaves one charged counter one unit short, or at its greatest value, before the law and before the constructor.
func testCompleteCharges(t *testing.T, s completeShape, w *historyTestWorld) {
	for step, cost := range map[string]historyBudget{"law": s.law, "constructor": s.constructor} {
		for i, charged := range cost.counters() {
			if *charged == 0 {
				continue
			}
			for _, tc := range []struct {
				name          string
				ceiling, left uint64
				kind          imageHistoryRefusalKind
			}{{"short", 1 << 30, *charged - 1, imageHistoryCapacity}, {"overflow", math.MaxUint64, 0, imageHistoryOverflow}} {
				t.Run(fmt.Sprintf("%s/%s_%d", step, tc.name, i), func(t *testing.T) {
					r, before, calls := newCompleteRun(w, uint64(s.records)), historyBudget{}, 0
					r.ctorOnly = true
					r.historyRun = newHistoryRead(w, historyUniformBudget(tc.ceiling))
					r.reach = func(at string) {
						if at != step {
							return
						}
						left := cost
						*left.counters()[i] = tc.left
						r.leave(left)
						before, calls = r.alias.Spent(), len(r.calls)
					}
					assertHistoryRefusal(t, r.refused(t), tc.kind, nil)
					logicalMDBXAssert(t, r.alias.Spent() == before && len(r.grown) == 0 && !slices.Contains(r.calls[calls:], "lookup"), "the refusal spent %+v, want %+v, and requested %v bytes", r.alias.Spent(), before, r.grown)
				})
			}
		}
	}
}

// testCompleteRecordLimit lowers the limit of the descriptor by one before the native update sees it.
func testCompleteRecordLimit(t *testing.T, s completeShape, w *historyTestWorld, want int) {
	r, accepted := newCompleteRun(w, uint64(s.records)), 0
	var last error
	err := r.stopped(t, r.native(func(publication *mdbx.TreeImagePublicationV1) { publication.RecordLimit-- }, func(pass, at int, forward func() error) error {
		if pass != 1 || last != nil {
			return r.failReplay(fmt.Errorf("pass %d offers %d after a refusal", pass, at))
		}
		if last = forward(); last == nil {
			accepted++
		}
		return last
	}))
	engine, ok := any(err).(*mdbx.EngineError)
	logicalMDBXAssert(t, ok && engine.Class == mdbx.EngineCapacity && engine.Code == -30_417 && any(err) == any(last) && accepted == want, "short record limit: %v after %d accepted offers", err, accepted)
}

// testCompleteSameGrant spends one grant on two attempts, and one on an unwound history call before an attempt.
func testCompleteSameGrant(t *testing.T, w, archive *historyTestWorld) {
	use := func(t *testing.T, r *completeRun) {
		r.direct(t, func(publication mdbx.TreeImagePublicationV1, reader *mdbx.Reader) {
			r.whole(t, publication.Replay, reader)
		})
	}
	twice := func(t *testing.T, s completeShape, w *historyTestWorld) {
		r := newCompleteRun(w, uint64(s.records))
		r.ctorOnly = true
		use(t, r)
		s.assertPaid(t, r, 1)
		use(t, r)
		s.assertPaid(t, r, 2)
	}
	twice(t, completeBase720, w)
	t.Run("archive", func(t *testing.T) { twice(t, completeArchive, archive) })
	for _, exit := range []string{"panic", "goexit"} {
		t.Run(exit, func(t *testing.T) {
			r, history := newCompleteRun(w, 1_448), historySum(historyPoints(1), w.openingCost())
			r.ctorOnly = true
			old := r.begin(t)
			unwound(t, exit, func(child testing.TB, leave func()) {
				r.hook = func(site string) {
					if site == "guard" && r.alias.Spent() == history {
						r.hook = nil
						leave()
					}
				}
				_, _, _ = r.launch(child, nil)
			})
			r.next(t, old, nil)
			r.assertSpent(t, history, ImageCompleteHistoryObservedV1{})
			use(t, r)
			r.assertSpent(t, historySum(history, history, completeWalkCost, completeBase720.law, completeBase720.constructor), ImageCompleteHistoryObservedV1{})
		})
	}
}

// testCompleteStaging checks that presence staging, law prepayment and construction refuse a released hold without spending.
// It also checks staging after guard loss.
func testCompleteStaging(t *testing.T, w *historyTestWorld) {
	presence := func(t *testing.T, s *imageHistoryScope, _ *imageCompleteStage) error {
		stage, err := s.stageComplete()
		logicalMDBXAssert(t, stage == nil, "staged %+v", stage)
		return err
	}
	for _, tc := range []struct {
		name string
		run  func(t *testing.T, s *imageHistoryScope, held *imageCompleteStage) error
	}{
		{"presence", presence},
		{"law", func(_ *testing.T, s *imageHistoryScope, _ *imageCompleteStage) error {
			return s.prepayCompleteLaw(make([]byte, 549), nil)
		}},
		{"constructor", func(t *testing.T, _ *imageHistoryScope, held *imageCompleteStage) error {
			_, err := held.publication(math.MaxUint64, ImageCompleteDerivedV1{}, func(bytes uint64) error {
				logicalMDBXAssert(t, false, "request for %d bytes after the hold", bytes)
				return nil
			})
			return err
		}},
	} {
		t.Run("released/"+tc.name, func(t *testing.T) {
			r := newCompleteRun(w, 1)
			err := r.plan(t, nil, func(_ *historyInput, s *imageHistoryScope) error {
				var stage *imageCompleteStage
				err := s.hold(func() (err error) {
					stage, err = s.stageComplete()
					return err
				})
				logicalMDBXAssert(t, err == nil, "stage: %v", err)
				return tc.run(t, s, stage)
			})
			assertHistoryRefusal(t, err, imageHistoryInvalidInput, nil)
			r.assertSpent(t, historyBudget{}, ImageCompleteHistoryObservedV1{})
			logicalMDBXAssert(t, !slices.Contains(r.calls, "lookup"), "callbacks %v", r.calls)
		})
	}
	t.Run("revoked", func(t *testing.T) {
		r := newCompleteRun(w, 1)
		assertHistoryRefusal(t, r.plan(t, nil, historyHeld(func(s *imageHistoryScope) error {
			r.revoked = true
			return presence(t, s, nil)
		})), imageHistoryStaleGuard, nil)
		r.assertSpent(t, historyBudget{}, ImageCompleteHistoryObservedV1{})
	})
}

// testCompleteLawPayload prepays the law for the shortest stored checkpoint, of no entry, and for terminal ones with 127 and 128 frontier levels. The charge
// counts 34 bytes of the payload as one level, 287 and 289 here, and at most 288. A payload of less than one level, which no stored checkpoint has, is charged
// the least fold.
func testCompleteLawPayload(t *testing.T, w *historyTestWorld) {
	for _, tc := range []struct {
		payload int
		hash    uint64
	}{{33, 1_150}, {549, 6_901}, {9_763, 105_274}, {9_835, 105_637}} {
		t.Run(fmt.Sprint(tc.payload), func(t *testing.T) {
			r := newCompleteRun(w, 1)
			err := r.plan(t, nil, historyHeld(func(s *imageHistoryScope) error {
				return s.prepayCompleteLaw(make([]byte, tc.payload), make([]byte, 1_000))
			}))
			logicalMDBXAssert(t, err == nil, "prepayment: %v", err)
			r.assertSpent(t, completeLawCost(tc.hash), ImageCompleteHistoryObservedV1{})
		})
	}
}

// testCompleteHeights stages small and extreme base heights and measures allocations at the reservation request.
func testCompleteHeights(t *testing.T, w *historyTestWorld) {
	derived := ImageCompleteDerivedV1{
		Authority: make([]byte, mdbx.MaxMetadataBytes), Evidence: make([]byte, mdbx.MaxMetadataBytes),
		CurrentRootBinding: make([]byte, mdbx.MaxMetadataBytes), LagRootBinding: make([]byte, mdbx.MaxMetadataBytes),
	}
	run := func() *completeRun { return &completeRun{historyRun: newHistoryRun(w, historyUniformBudget(1<<60))} }
	for _, tc := range []struct {
		name  string
		base  uint64
		flags int
		bytes uint64
		fits  bool
	}{
		{"archive", 720, 0, completeHoldArchive, true},
		{"0", 0, 1, 4_325_376, true},
		{"720", 720, 181, 4_325_376, true},
		{"1440", 1_440, 361, 4_325_376, true},
		{"3944160", 3_944_160, 986_041, 146_210_816, true}, // with both temporary holds 154599936 bytes, the last step within the lane
		{"3944880", 3_944_880, 986_221, 146_276_352, false},
		{"4194720", 4_194_720, 0, 155_320_320, false},            // the first step whose flags exceed their share of 1 MiB
		{"4294951920", 4_294_951_920, 0, 154_622_558_208, false}, // the base of the greatest target height 2^32-1
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, requests := run(), []uint64(nil)
			change := func(in *historyInput) {
				if in.ExpectedOriginal.Intent.Base.Height = tc.base; tc.name == "archive" {
					in.ExpectedOriginal.Intent.Profile = mdbx.StorageProfileArchiveV1
				}
			}
			err := r.plan(t, change, historyHeld(func(s *imageHistoryScope) error {
				return s.facts.Account.WithReservation(ImageSeedWalkResultBytesV1, func() error {
					return s.facts.Account.WithGrowingReservationV1(func(grow func(uint64) error) error {
						before, priorLarge := completeAllocated(t)
						rate := runtime.MemProfileRate
						defer func() { runtime.MemProfileRate = rate }()
						runtime.MemProfileRate = 1
						logicalMDBXAssert(t, s.prepayCompleteLaw(make([]byte, 549), nil) == nil, "prepayment")
						stage, err := s.stageComplete()
						logicalMDBXAssert(t, err == nil && len(stage.flags) == tc.flags, "flags: %v %d", err, len(stage.flags))
						stage.mark(tc.base, true, true)
						_, err = stage.publication(math.MaxUint64, derived, func(bytes uint64) error {
							total, large := completeAllocated(t)
							allocated := total - before
							logicalMDBXAssert(t, allocated > int64(tc.flags) && allocated < int64(tc.flags)+12<<10, "%d bytes were allocated before the request for the reservation", allocated)
							// The fixed stream with six metadata records can exceed the threshold. Only the funded flags may also do so.
							limit := int64(1)
							if tc.flags >= completeOrderBytes {
								limit++
							}
							logicalMDBXAssert(t, large-priorLarge <= limit, "%d allocations of at least %d bytes before the reservation, limit %d", large-priorLarge, completeOrderBytes, limit)
							requests = append(requests, bytes)
							if err := grow(bytes); err != nil {
								return err
							}
							return errHistoryEffect
						})
						return err
					})
				})
			}))
			kind, cause := imageHistoryCapacity, errors.Unwrap(err)
			if tc.fits {
				kind = imageHistoryInvalidInput
			}
			assertHistoryRefusal(t, err, kind, cause)
			logicalMDBXAssert(t, slices.Equal(requests, []uint64{tc.bytes}) && (any(cause) == any(errHistoryEffect)) == tc.fits && mdbx.IsOperationReservationCapacity(cause) == !tc.fits, "requests for %v bytes: %v", requests, cause)
		})
	}
	t.Run("closed_hold", func(t *testing.T) {
		var closed func(uint64) error
		err := run().plan(t, nil, historyHeld(func(s *imageHistoryScope) error {
			_ = s.facts.Account.WithGrowingReservationV1(func(grow func(uint64) error) error { closed = grow; return nil })
			stage, err := s.stageComplete()
			logicalMDBXAssert(t, err == nil, "stage: %v", err)
			_, err = stage.publication(math.MaxUint64, ImageCompleteDerivedV1{}, closed)
			return err
		}))
		cause := closed(1)
		logicalMDBXAssert(t, cause != nil && !mdbx.IsOperationReservationCapacity(cause), "closed hold: %v", cause)
		assertHistoryRefusal(t, err, imageHistoryInvalidInput, cause)
	})
	t.Run("overflow", func(t *testing.T) {
		change := func(in *historyInput) { in.ExpectedOriginal.Intent.Base.Height = math.MaxUint32 + 1 }
		err := run().plan(t, change, historyHeld(func(s *imageHistoryScope) error {
			stage, err := s.stageComplete()
			logicalMDBXAssert(t, stage == nil, "staged %+v", stage)
			return err
		}))
		assertHistoryRefusal(t, err, imageHistoryOverflow, nil)
	})
}

// A uint32 permutation at base 720 spans 721 heights. Its backing alone can fit inside the fixed preparation allowance.
const completeOrderBytes = 4 * 721

// completeAllocated sums profiled bytes under the preparation calls and counts objects large enough for the permutation.
// Two collections bring the profile up to date. Exclude the observation itself when measuring inside the grow callback.
func completeAllocated(t *testing.T) (bytes, large int64) {
	t.Helper()
	name := func(method any) string {
		fn := runtime.FuncForPC(reflect.ValueOf(method).Pointer())
		logicalMDBXAssert(t, fn != nil && fn.Name() != "", "missing allocation frame for %T", method)
		return fn.Name()
	}
	tested := []string{name((*imageHistoryScope).prepayCompleteLaw), name((*imageHistoryScope).stageComplete), name((*imageCompleteStage).publication)}
	observer := name(completeAllocated)
	runtime.GC()
	runtime.GC()
	count, _ := runtime.MemProfile(nil, true)
	records := make([]runtime.MemProfileRecord, count+1_000) // other allocations add records
	count, ok := runtime.MemProfile(records, true)
	logicalMDBXAssert(t, ok, "the profile grew to %d records", count)
	for _, record := range records[:count] {
		frames := runtime.CallersFrames(record.Stack())
		for more := true; more; {
			var frame runtime.Frame
			frame, more = frames.Next()
			if frame.Function == observer {
				break
			}
			if slices.Contains(tested, frame.Function) {
				bytes += record.AllocBytes
				// The heap profile groups objects by allocation size and stack.
				if record.AllocBytes >= completeOrderBytes*record.AllocObjects {
					large += record.AllocObjects
				}
				break
			}
		}
	}
	return bytes, large
}

// testCompleteOrder counts the comparisons of the sort and stops it at the first one above its charge.
func testCompleteOrder(t *testing.T) {
	stream := func(hashes [][32]byte) *imageCompleteStream {
		d := &imageCompleteStream{hashes: hashes, order: make([]uint32, len(hashes))}
		for i := range d.order {
			d.order[i] = uint32(i)
		}
		return d
	}
	for _, tc := range []struct{ count, bound int }{{1, 3}, {2, 10}, {3, 15}, {721, 15_141}, {1_441, 33_143}} {
		for name, key := range map[string]func(i int) uint64{
			"ascending":  func(i int) uint64 { return uint64(i) },
			"descending": func(i int) uint64 { return math.MaxUint64 - uint64(i) },
			"mixed":      func(i int) uint64 { return uint64(i+1) * 0x9e37_79b9_7f4a_7c15 },
		} {
			t.Run(fmt.Sprintf("%s_%d", name, tc.count), func(t *testing.T) {
				hashes := make([][32]byte, tc.count)
				for i := range hashes {
					binary.BigEndian.PutUint64(hashes[i][:], key(i))
				}
				d, comparisons := stream(hashes), 0
				err := d.sort(func(a, b uint32) bool {
					comparisons++
					logicalMDBXAssert(t, comparisons <= tc.bound, "comparison %d, at most %d are charged", comparisons, tc.bound)
					return d.less(a, b)
				})
				logicalMDBXAssert(t, err == nil && len(d.order) == tc.count, "sort of %d heights: %v", len(d.order), err)
				for i := 1; i < tc.count; i++ {
					logicalMDBXAssert(t, bytes.Compare(hashes[d.order[i-1]][:], hashes[d.order[i]][:]) < 0, "the hashes do not increase at %d", i)
				}
			})
		}
	}
	for name, hashes := range map[string][][32]byte{
		"lowest":  {testHashByte(4), testHashByte(1), testHashByte(9), testHashByte(1), testHashByte(7)},
		"middle":  {testHashByte(9), testHashByte(4), testHashByte(1), testHashByte(4), testHashByte(7)},
		"highest": {testHashByte(4), testHashByte(9), testHashByte(1), testHashByte(9), testHashByte(7)},
	} {
		t.Run("equal_hashes/"+name, func(t *testing.T) {
			d := stream(hashes)
			err := d.sort(d.less)
			failure, ok := any(err).(*imageHistoryFailure)
			logicalMDBXAssert(t, ok && (failure.height == 1 || failure.height == 3), "equal hashes: %v", err)
			assertCompleteChanged(t, err, failure.height)
		})
	}
}

// assertCompleteChanged requires the local contradiction of the protected header at height.
func assertCompleteChanged(t *testing.T, err error, height uint64) {
	t.Helper()
	failure, ok := any(err).(*imageHistoryFailure)
	logicalMDBXAssert(t, ok, "changed header: %v", err)
	assertHistoryEvidence(t, failure, err, imageHistoryRow{known: true, height: height}, imageHistoryVerdict{"input contradiction", "protected header", "local invariant", ""}, nil)
}

func TestImageCompleteMDBXReplay(t *testing.T) {
	w := completeBase720.world(t, 0xc1)
	quiet := func(testing.TB, uint64) {}
	t.Run("passes/base_720", func(t *testing.T) {
		testCompletePasses(t, completeBase720, w, completePresence{}, completeCount{5_792, 1_497_368}, completeCount{7_240, 1_871_710})
	})
	t.Run("passes/base_1440", func(t *testing.T) {
		testCompletePasses(t, completeBase1440, completeBase1440.world(t, 0xc2), completePresence{}, completeCount{11_552, 2_983_448}, completeCount{14_440, 3_729_310})
	})
	for _, group := range []struct {
		name string
		run  func(*testing.T, *historyTestWorld)
	}{
		{"broken_first_pass", testCompleteBrokenPass},
		{"lost_source", testCompleteLostSource},
		{"fault_in_yield", testCompleteFaultInYield},
		{"fault_in_lookup", testCompleteFaultInLookup},
		{"every_callback", func(t *testing.T, _ *historyTestWorld) {
			testCompleteEveryCallback(t, completeBase0.world(t, 0xc3), 392)
		}},
		{"fifth_pass", testCompleteFifthPass},
		{"changed_header", testCompleteChangedHeader},
		{"constructor", testCompleteConstructorFault},
		{"constructor_steps", testCompleteStepFault},
		{"rejected_offer", func(t *testing.T, w *historyTestWorld) { testCompleteRejection(t, w, quiet) }},
		{"unwound_offer", func(t *testing.T, w *historyTestWorld) { testCompleteUnwoundOffer(t, w, quiet) }},
	} {
		t.Run(group.name, func(t *testing.T) { group.run(t, w) })
	}
	t.Run("archive", func(t *testing.T) {
		w := newCompleteSmallArchive(t, 0xc4)
		t.Run("broken_first_pass", func(t *testing.T) { testCompleteBrokenPass(t, w) })
		t.Run("fault_in_yield", func(t *testing.T) { testCompleteFaultInYield(t, w) })
		t.Run("every_callback", func(t *testing.T) { testCompleteEveryCallback(t, w, 248) })
		t.Run("fifth_pass", func(t *testing.T) { testCompleteFifthPass(t, w) })
		t.Run("constructor_steps", func(t *testing.T) { testCompleteStepFault(t, w) })
	})
}

// testCompletePasses runs five passes of one descriptor through its copies and requires the totals of four and of five, including at zero remaining credit.
func testCompletePasses(t *testing.T, s completeShape, w *historyTestWorld, present completePresence, four, five completeCount) {
	r := newCompleteRun(w, uint64(s.records))
	r.present = present
	r.direct(t, func(publication mdbx.TreeImagePublicationV1, reader *mdbx.Reader) {
		r.leave(historyBudget{}) // passes run with zero remaining credit
		other, total := publication, completeCount{}
		for pass, replay := range []completeReplay{publication.Replay, other.Replay, publication.Replay, other.Replay, publication.Replay} {
			count := r.whole(t, replay, reader)
			total.offers += count.offers
			total.bytes += count.bytes
			logicalMDBXAssert(t, count == completeCount{s.records, s.bytes}, "pass %d: %+v", pass+1, count)
			logicalMDBXAssert(t, pass != 3 || total == four, "four passes: %+v, want %+v", total, four)
		}
		logicalMDBXAssert(t, total == five, "five passes: %+v, want %+v", total, five)
		r.exhausted(t, other.Replay, reader)
	})
}

// testCompleteBrokenPass ends the first pass early, by an error that Replay returns or by a panic that it lets through, and requires exactly four more.
func testCompleteBrokenPass(t *testing.T, w *historyTestWorld) {
	for name, panics := range map[string]bool{"rejected": false, "unwound": true} {
		t.Run(name, func(t *testing.T) {
			r := newCompleteRun(w, uint64(completeRecords(w)))
			r.direct(t, func(publication mdbx.TreeImagePublicationV1, reader *mdbx.Reader) {
				offers, returned, err, recovered := 0, false, error(nil), any(nil)
				func() {
					defer func() { recovered = recover() }()
					_, err = r.pass(t, publication.Replay, reader, func(int, mdbx.TreeImageRecordV1) error {
						offers++
						if panics {
							panic(errHistoryEffect)
						}
						return errHistoryEffect
					})
					returned = true
				}()
				if panics {
					logicalMDBXAssert(t, !returned && err == nil && recovered == any(errHistoryEffect), "first pass: returned %t with %v, recovered %v", returned, err, recovered)
				} else {
					logicalMDBXAssert(t, returned && any(err) == any(errHistoryEffect) && recovered == nil, "first pass: returned %t with %v, recovered %v", returned, err, recovered)
				}
				logicalMDBXAssert(t, offers == 1, "first pass: %d offers", offers)
				for range 4 {
					r.whole(t, publication.Replay, reader)
				}
				r.exhausted(t, publication.Replay, reader)
			})
		})
	}
}

// testCompleteLostSource revokes the guard after the constructor while the incarnation stays, with a readable and with a closed source.
func testCompleteLostSource(t *testing.T, w *historyTestWorld) {
	for name, closed := range map[string]bool{"readable": false, "closed": true} {
		t.Run(name, func(t *testing.T) {
			r := newCompleteRun(w, 1_448)
			r.direct(t, func(publication mdbx.TreeImagePublicationV1, reader *mdbx.Reader) {
				r.revoked = true
				if closed {
					r.lookup = func() error { return errHistoryEffect }
				}
				calls := len(r.calls)
				_, err := r.pass(t, publication.Replay, reader, func(at int, _ mdbx.TreeImageRecordV1) error {
					logicalMDBXAssert(t, false, "offer %d from a lost source", at)
					return nil
				})
				assertHistoryRefusal(t, err, imageHistoryStaleGuard, nil)
				logicalMDBXAssert(t, r.incarnation == 7 && !slices.Contains(r.calls[calls:], "lookup"), "callbacks after the loss: %v", r.calls[calls:])
			})
		})
	}
}

// testCompleteFaultInYield ends the source or the context inside the first and inside the last offer of a pass.
func testCompleteFaultInYield(t *testing.T, w *historyTestWorld) {
	for _, fault := range historyStops() {
		for _, at := range []int{0, completeRecords(w) - 1} {
			for name, result := range map[string]error{"accepted": nil, "rejected": errHistoryEffect} {
				t.Run(fmt.Sprintf("%s/%d_%s", fault.name, at, name), func(t *testing.T) {
					r := newCompleteRun(w, uint64(completeRecords(w)))
					r.direct(t, func(publication mdbx.TreeImagePublicationV1, reader *mdbx.Reader) {
						calls := 0
						count, err := r.pass(t, publication.Replay, reader, func(got int, _ mdbx.TreeImageRecordV1) error {
							logicalMDBXAssert(t, got <= at, "offer %d follows the fault in offer %d", got, at)
							if got < at {
								return nil
							}
							fault.apply(r.historyRun)
							calls = len(r.calls)
							return result
						})
						after := r.calls[calls:]
						if result != nil {
							logicalMDBXAssert(t, any(err) == any(result) && len(after) == 0, "rejected offer: %v with the callbacks %v", err, after)
						} else {
							assertHistoryRefusal(t, err, fault.kind, fault.cause)
						}
						logicalMDBXAssert(t, count.offers == at+1 && !slices.Contains(after, "lookup"), "%d offers, then the callbacks %v", count.offers, after)
					})
				})
			}
		}
	}
}

// testCompleteFaultInLookup ends the source or the context, or fails the lookup itself, at one height of either phase.
func testCompleteFaultInLookup(t *testing.T, w *historyTestWorld) {
	failed := historyFault{"error", func(r *historyRun) { r.end(context.Canceled); r.revoked = true }, "", errHistoryEffect}
	for _, fault := range append(historyStops(), failed) {
		for phase, headers := range map[string]bool{"quartet": false, "header": true} {
			t.Run(fault.name+"/"+phase, func(t *testing.T) {
				r := newCompleteRun(w, 1_448)
				r.direct(t, func(publication mdbx.TreeImagePublicationV1, reader *mdbx.Reader) {
					calls, result := 0, error(nil)
					want := r.atHeight5(headers, func(*ImageCompleteHeaderFactV1) {
						fault.apply(r.historyRun)
						if calls = len(r.calls); fault.kind == "" {
							result = fault.cause
						}
					})
					r.lookup = func() error { return result }
					count, err := r.pass(t, publication.Replay, reader, nil)
					after := r.calls[calls:]
					if fault.kind == "" {
						logicalMDBXAssert(t, any(err) == any(fault.cause) && slices.Equal(after, []string{"lookup"}), "failed lookup: %v with the callbacks %v", err, after)
					} else {
						assertHistoryRefusal(t, err, fault.kind, fault.cause)
					}
					logicalMDBXAssert(t, count.offers == want && after[0] == "lookup" && !slices.Contains(after[1:], "lookup"), "%d offers, want %d, then the callbacks %v", count.offers, want, after)
				})
			})
		}
	}
}

// testCompleteEveryCallback varies the fault position across observed callbacks and offers in four ordinary passes.
// Revocation skips incarnation reads, including the last read of a poll. A changed header is paired with revocation only at lookups.
func testCompleteEveryCallback(t *testing.T, w *historyTestWorld, events int) {
	type callbackFault struct {
		historyFault
		unseen  string // no fault at these calls: the last one of a poll is passive
		changed bool   // the fault comes only inside a lookup, together with a changed header
		events  int
	}
	faults := []callbackFault{
		{historyFault{"revoked", func(r *historyRun) { r.revoked = true }, imageHistoryStaleGuard, nil}, "incarnation", false, events},
		{historyFault{"canceled", func(r *historyRun) { r.end(context.Canceled) }, imageHistoryCanceled, context.Canceled}, "", false, events},
		{historyFault{"deadline", (*historyRun).expire, imageHistoryCanceled, context.DeadlineExceeded}, "", false, events},
	}
	if w.intent.Profile == mdbx.StorageProfilePrunedV1 {
		faults = append(faults, callbackFault{historyFault{"revoked_with_changed_header", func(r *historyRun) { r.revoked = true }, imageHistoryStaleGuard, nil}, "", true, 8})
	}
	for _, tc := range faults {
		t.Run(tc.name, func(t *testing.T) {
			for at := range tc.events + 1 { // the last run has no fault
				r, events, applied := newCompleteRun(w, uint64(completeRecords(w))), 0, false
				event := func(site string) {
					if events++; events == at+1 && site != tc.unseen {
						applied = true
						tc.apply(r.historyRun)
					}
				}
				r.direct(t, func(publication mdbx.TreeImagePublicationV1, reader *mdbx.Reader) {
					r.header = func(fact *ImageCompleteHeaderFactV1) {
						logicalMDBXAssert(t, !applied, "a lookup follows event %d", at)
						if !tc.changed {
							return
						}
						if event("header"); applied {
							completeRenonce(t, fact, false)
						}
					}
					if !tc.changed {
						r.hook = event
					}
					var err error
					for pass := 0; pass < 4 && err == nil; pass++ {
						_, err = r.pass(t, publication.Replay, reader, func(int, mdbx.TreeImageRecordV1) error {
							logicalMDBXAssert(t, !applied, "an offer follows event %d", at)
							if !tc.changed {
								event("offer")
							}
							return nil
						})
					}
					r.hook = nil
					if applied && at < tc.events {
						assertHistoryRefusal(t, err, tc.kind, tc.cause)
						return
					}
					logicalMDBXAssert(t, err == nil && (at < tc.events || events == tc.events), "without a fault: %v after %d events, want %d", err, events, tc.events)
				})
			}
		})
	}
}

// testCompleteFifthPass checks that the fifth pass ignores cancellation and expiry but stops on a source or sink error.
func testCompleteFifthPass(t *testing.T, w *historyTestWorld) {
	canceled := func(_ *testing.T, r *historyRun) { r.end(context.Canceled) }
	revoked := func(_ *testing.T, r *historyRun) { r.revoked = true }
	fifth := func(change func(*testing.T, *historyRun, *ImageCompleteHeaderFactV1)) func(*testing.T, *historyRun) {
		return func(t *testing.T, r *historyRun) {
			r.header = func(fact *ImageCompleteHeaderFactV1) {
				if fact.Height == 5 {
					change(t, r, fact)
				}
			}
		}
	}
	stale := func(t *testing.T, err error) { assertHistoryRefusal(t, err, imageHistoryStaleGuard, nil) }
	type fifthFault struct {
		name   string
		at     int // the offer in which the fault comes, or -1 before the pass
		apply  func(*testing.T, *historyRun)
		offers int
		stop   func(*testing.T, error) // checks the error, or nil for a whole pass
	}
	whole := completeRecords(w)
	faults := []fifthFault{
		{"canceled", -1, canceled, whole, nil},
		{"deadline", -1, func(_ *testing.T, r *historyRun) { r.expire() }, whole, nil},
		{"past_deadline", -1, func(t *testing.T, r *historyRun) {
			before := r.alias.snapshot()
			r.now = historyDeadline.Add(time.Nanosecond)
			logicalMDBXAssert(t, before.deadline.Equal(historyDeadline) && r.clock().After(before.deadline) && r.alias.snapshot() == before, "clock %v, original grant %+v", r.now, before)
		}, whole, nil},
		{"canceled_in_offer", 0, canceled, whole, nil},
		{"revoked", -1, revoked, 0, stale},
		{"canceled_and_revoked", -1, func(t *testing.T, r *historyRun) { canceled(t, r); revoked(t, r) }, 0, stale},
		{"revoked_in_offer", 0, revoked, 1, stale},
		{"incarnation_in_last_offer", whole - 1, func(_ *testing.T, r *historyRun) { r.incarnation++ }, whole, stale},
	}
	lookups := []fifthFault{
		{"failed_lookup", -1, fifth(func(_ *testing.T, r *historyRun, _ *ImageCompleteHeaderFactV1) {
			r.lookup = func() error { return errHistoryEffect }
		}), 11, func(t *testing.T, err error) {
			logicalMDBXAssert(t, any(err) == any(errHistoryEffect), "failed lookup: %v", err)
		}},
		{"failed_lookup_of_lost_source", -1, fifth(func(t *testing.T, r *historyRun, _ *ImageCompleteHeaderFactV1) {
			revoked(t, r)
			r.lookup = func() error { return errHistoryEffect }
		}), 11, func(t *testing.T, err error) {
			logicalMDBXAssert(t, any(err) == any(errHistoryEffect), "failed lookup of a lost source: %v", err)
		}},
		{"revoked_with_changed_header", -1, fifth(func(t *testing.T, r *historyRun, fact *ImageCompleteHeaderFactV1) {
			revoked(t, r)
			completeRenonce(t, fact, false)
		}), 11, stale},
		{"changed_header", -1, fifth(func(t *testing.T, _ *historyRun, fact *ImageCompleteHeaderFactV1) { completeRenonce(t, fact, false) }), 11, func(t *testing.T, err error) {
			assertCompleteChanged(t, err, 5)
		}},
	}
	if w.intent.Profile == mdbx.StorageProfilePrunedV1 {
		faults = append(faults, lookups...)
	}
	for _, tc := range faults {
		t.Run(tc.name, func(t *testing.T) {
			r := newCompleteRun(w, uint64(completeRecords(w)))
			r.direct(t, func(publication mdbx.TreeImagePublicationV1, reader *mdbx.Reader) {
				for range 4 {
					r.whole(t, publication.Replay, reader)
				}
				if tc.at < 0 {
					tc.apply(t, r.historyRun)
				}
				count, err := r.pass(t, publication.Replay, reader, func(at int, _ mdbx.TreeImageRecordV1) error {
					if at == tc.at {
						tc.apply(t, r.historyRun)
					}
					return nil
				})
				logicalMDBXAssert(t, (err != nil) == (tc.stop != nil) && count.offers == tc.offers, "fifth pass: %v after %d offers, want %d", err, count.offers, tc.offers)
				if tc.stop != nil {
					tc.stop(t, err)
				}
				r.heal()
				r.exhausted(t, publication.Replay, reader)
			})
		})
	}
	t.Run("rejected_offer", func(t *testing.T) {
		r := newCompleteRun(w, uint64(whole))
		r.direct(t, func(publication mdbx.TreeImagePublicationV1, reader *mdbx.Reader) {
			for range 4 {
				r.whole(t, publication.Replay, reader)
			}
			calls := 0
			count, err := r.pass(t, publication.Replay, reader, func(at int, _ mdbx.TreeImageRecordV1) error {
				logicalMDBXAssert(t, at == 0, "offer %d follows the rejected consultation on the fifth pass", at)
				calls = len(r.calls)
				return errHistoryEffect
			})
			logicalMDBXAssert(t, any(err) == any(errHistoryEffect) && count.offers == 1, "fifth pass: %v after %d offers", err, count.offers)
			logicalMDBXAssert(t, len(r.calls) == calls, "callbacks after the rejected consultation: %v", r.calls[calls:])
			r.exhausted(t, publication.Replay, reader)
		})
	})
}

// completeRenonce changes the raw header of fact and, when linked is set, the hash that the source reports for it.
func completeRenonce(t *testing.T, fact *ImageCompleteHeaderFactV1, linked bool) {
	t.Helper()
	fact.RawHeader[140]++
	hash, err := Initial148BlockHash(fact.RawHeader[:])
	logicalMDBXAssert(t, err == nil && hash != fact.Hash, "changed header: %v", err)
	if linked {
		fact.Hash = hash
	}
}

// testCompleteChangedHeader changes the source at height 5 after the constructor, in the quartets or in the shared headers.
func testCompleteChangedHeader(t *testing.T, w *historyTestWorld) {
	raw := func(t *testing.T, fact *ImageCompleteHeaderFactV1) { completeRenonce(t, fact, false) }
	for _, tc := range []struct {
		name    string
		headers bool
		change  func(*testing.T, *ImageCompleteHeaderFactV1)
	}{
		{"raw_before_quartet", false, raw},
		{"work_before_quartet", false, func(_ *testing.T, fact *ImageCompleteHeaderFactV1) { fact.CumulativeChainwork[39]++ }},
		{"consistent_before_quartet", false, func(t *testing.T, fact *ImageCompleteHeaderFactV1) { completeRenonce(t, fact, true) }}, // still on its parent and with the right work
		{"raw_before_header", true, raw},
		{"height_before_header", true, func(_ *testing.T, fact *ImageCompleteHeaderFactV1) { fact.Height++ }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newCompleteRun(w, 1_448)
			r.direct(t, func(publication mdbx.TreeImagePublicationV1, reader *mdbx.Reader) {
				want := r.atHeight5(tc.headers, func(fact *ImageCompleteHeaderFactV1) { tc.change(t, fact) })
				count, err := r.pass(t, publication.Replay, reader, nil)
				logicalMDBXAssert(t, err != nil && count.offers == want, "changed header: %v after %d offers, want %d", err, count.offers, want)
				assertCompleteChanged(t, err, 5)
			})
		})
	}
}

// testCompleteStepFault applies a fault before the law, before the constructor or inside its request for the reservation. The first two are refused without a
// debit and without a request. A fault in the request keeps the debit, and a request that fails there itself gives its own refusal. No lookup follows a fault.
func testCompleteStepFault(t *testing.T, w *historyTestWorld) {
	for _, tc := range []struct {
		name, site string
		requests   []uint64
		failure    error // of the request
	}{
		{"law", "law", nil, nil},
		{"constructor", "constructor", nil, nil},
		{"request", "request", []uint64{completeHold(w)}, nil},
		{"failed_request", "request", []uint64{completeHold(w)}, errHistoryEffect},
	} {
		for _, fault := range historyFaults() {
			t.Run(tc.name+"/"+fault.name, func(t *testing.T) {
				r, spent, calls := newCompleteRun(w, uint64(completeRecords(w))), historyBudget{}, 0
				r.ctorOnly = true
				reach := func(step string) {
					if step == tc.site {
						spent, calls = r.alias.Spent(), len(r.calls)
						fault.apply(r.historyRun)
					}
				}
				r.reach = reach
				r.growth = func(grow func(uint64) error, bytes uint64) error {
					reach("request")
					if tc.failure != nil {
						return tc.failure
					}
					return grow(bytes)
				}
				kind, cause := fault.kind, fault.cause
				if tc.failure != nil {
					kind, cause = imageHistoryInvalidInput, tc.failure
				}
				assertHistoryRefusal(t, r.refused(t), kind, cause)
				logicalMDBXAssert(t, calls > 0 && r.alias.Spent() == spent, "spent %+v, want %+v", r.alias.Spent(), spent)
				logicalMDBXAssert(t, slices.Equal(r.grown, tc.requests) && !slices.Contains(r.calls[calls:], "lookup"), "requests for %v bytes and then the callbacks %v", r.grown, r.calls[calls:])
			})
		}
	}
}

// testCompleteConstructorFault stops the constructor in its sixth lookup, after the reservation grew. An error of the lookup comes before a fault of the
// source, and that before a changed header. The attempt keeps its debits.
func testCompleteConstructorFault(t *testing.T, w *historyTestWorld) {
	type lookupFault struct {
		historyFault
		failed, changed bool // the lookup returns the cause as its error, or a changed header
	}
	intact := func(*historyRun) {}
	faults := []lookupFault{
		{historyFault{"lookup_error", intact, "", errHistoryEffect}, true, false},
		{historyFault{"lookup_error_with_lost_source", func(r *historyRun) { r.end(context.Canceled); r.revoked = true }, "", errHistoryEffect}, true, false},
		{historyFault{"changed_header", intact, "", nil}, false, true},
		{historyFault{"revoked_with_changed_header", func(r *historyRun) { r.revoked = true }, imageHistoryStaleGuard, nil}, false, true},
	}
	for _, fault := range historyFaults() {
		faults = append(faults, lookupFault{historyFault: fault})
	}
	for _, fault := range faults {
		t.Run(fault.name, func(t *testing.T) {
			r, lookups, result := newCompleteRun(w, 1_448), 0, error(nil)
			r.ctorOnly = true
			r.reach = func(step string) {
				if step != "constructor" {
					return
				}
				r.lookup = func() error { return result }
				r.header = func(fact *ImageCompleteHeaderFactV1) {
					lookups++
					logicalMDBXAssert(t, lookups <= 6, "lookup %d follows the fault", lookups)
					if fact.Height != 5 {
						return
					}
					fault.apply(r.historyRun)
					if fault.failed {
						result = fault.cause
					}
					if fault.changed {
						completeRenonce(t, fact, false)
					}
				}
			}
			switch err := r.refused(t); {
			case fault.kind != "":
				assertHistoryRefusal(t, err, fault.kind, fault.cause)
			case fault.failed:
				logicalMDBXAssert(t, any(err) == any(fault.cause), "failed lookup: %v", err)
			default:
				assertCompleteChanged(t, err, 5)
			}
			logicalMDBXAssert(t, lookups == 6 && slices.Equal(r.grown, []uint64{completeHoldPruned}), "%d lookups after requests for %v bytes", lookups, r.grown)
			completeBase720.assertPaid(t, r, 1)
		})
	}
}

// testCompleteRejection rejects one offer. live observes the reservation that the descriptor holds.
func testCompleteRejection(t *testing.T, w *historyTestWorld, live func(t testing.TB, want uint64)) {
	for _, tc := range []struct {
		name  string
		at    int
		cause error
	}{
		{"consultation/direct", 0, errHistoryEffect},
		{"consultation/wrapped", 0, fmt.Errorf("rejected offer: %w", errHistoryEffect)},
		{"consultation/typed_nil", 0, (*mdbx.EngineError)(nil)},
		{"quartet", 6, errHistoryEffect},
		{"header", 727, errHistoryEffect},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newCompleteRun(w, 1_448)
			r.direct(t, func(publication mdbx.TreeImagePublicationV1, reader *mdbx.Reader) {
				rejected, calls := false, 0
				live(t, r.held()+completeHoldPruned)
				count, err := r.pass(t, publication.Replay, reader, func(at int, _ mdbx.TreeImageRecordV1) error {
					logicalMDBXAssert(t, !rejected, "offer %d follows the rejected offer %d", at, tc.at)
					if at < tc.at {
						return nil
					}
					rejected, calls = true, len(r.calls)
					return tc.cause
				})
				logicalMDBXAssert(t, any(err) == any(tc.cause) && count.offers == tc.at+1, "rejected offer: %#v after %d offers", err, count.offers)
				logicalMDBXAssert(t, len(r.calls) == calls, "callbacks after the rejection: %v", r.calls[calls:])
				live(t, r.held()+completeHoldPruned)
			})
			live(t, 0)
		})
	}
}

// testCompleteUnwoundOffer leaves a native update from the first quartet. The store and a new attempt on it must stay usable.
func testCompleteUnwoundOffer(t *testing.T, w *historyTestWorld, live func(t testing.TB, want uint64)) {
	for _, exit := range []string{"panic", "goexit"} {
		t.Run(exit, func(t *testing.T) {
			r, left := newCompleteRun(w, 1_448), false
			old := r.begin(t)
			unwound(t, exit, func(child testing.TB, leave func()) {
				_, _, _ = r.launch(child, r.native(nil, func(pass, at int, forward func() error) error {
					logicalMDBXAssert(child, !left && pass == 1, "pass %d offers %d after the exit", pass, at)
					if at == 6 {
						live(child, r.held()+completeHoldNative)
						left = true
						leave()
					}
					return forward()
				}))
			})
			logicalMDBXAssert(t, left, "the attempt ended before the first quartet")
			r.next(t, old, nil)
			live(t, 0)
			completeBase720.assertPaid(t, r, 1)
			newCompleteRun(w, 1_448).preflight(t)
		})
	}
}

func assertCompleteDecodedOutputs(t *testing.T, w *historyTestWorld, r *completeRun) {
	t.Helper()
	tree, err := mdbx.DecodeTreeAuthorityV1(r.fx.wantAuth)
	logicalMDBXAssert(t, allImageChecks(err == nil, tree.Authority.Replay != nil, tree.Authority.Replay.Cursor == (mdbx.ReplayCursorV1{})), "decoded authority: %v %+v", err, tree)
	cp, err := DecodeImageCheckpointV1(tree.Progress.Payload)
	logicalMDBXAssert(t, allImageChecks(err == nil, cp.Status == mdbx.TreeProgressCompleteV1, cp.OriginalSourceIntent.Profile == w.intent.Profile, cp.TailCursor != nil), "decoded checkpoint: %v %+v", err, cp)
	logicalMDBXAssert(t, *cp.TailCursor == (ImageTailCursorV1{Height: w.path.baseHeight, BlockHash: w.path.baseHash}), "tail cursor: %+v", cp.TailCursor)
	ev, err := mdbx.DecodeTreeEvidenceV1(r.fx.wantEv)
	logicalMDBXAssert(t, allImageChecks(err == nil, ev.OriginalDatabaseID == w.dbID, ev.OriginalCurrentID == w.checkpoint.Destination.TargetCurrentID, ev.OriginalLagID == w.checkpoint.Destination.TargetLagID, bytes.Equal(ev.Payload, r.fx.wantAuth)), "decoded evidence: %v %+v", err, ev)
	for i, role := range []mdbx.TreeOriginalRoleV1{mdbx.TreeOriginalCurrentV1, mdbx.TreeOriginalLagV1} {
		bind, err := mdbx.DecodeRootBindingV1(r.want[4].Rows[i].Literal)
		wantEP := mdbx.TreeEndpointV1{Kind: mdbx.TreeEndpointAppliedV1, Height: w.path.baseHeight, BlockHash: w.path.baseHash, CumulativeChainwork: w.path.baseWork}
		logicalMDBXAssert(t, allImageChecks(err == nil, bind.DatabaseID == w.dbID, bind.Endpoint == wantEP, bind.RootDigest == w.entries.root, imageCompleteTopEqual(bind.Top, w.entries.top)), "decoded binding %d: %v %+v", i, err, bind)
		logicalMDBXAssert(t, allImageChecks(bind.Assurance.Kind == mdbx.TreeAssuranceImportedBaseV1, bind.Assurance.Import != nil), "binding assurance kind %d: %+v", i, bind.Assurance)
		logicalMDBXAssert(t, allImageChecks(bind.Assurance.Import.OriginalRole == role, bind.Assurance.Import.EvidenceID == r.fx.wantEvID), "binding import %d: %+v", i, bind.Assurance.Import)
	}
}

func completeMust[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func assertCompleteReceiptRefusal(t *testing.T, failure *ImageCompleteHistoryFailureV1, err error) {
	t.Helper()
	assertHistoryEvidence(t, failure, err, imageHistoryRow{key: []byte{2}}, imageHistoryVerdict{imageHistoryInputContradiction, imageHistoryReceipt, imageHistoryLocalInvariant, ""}, nil)
}

func assertCompletePreHoldReceiptRefusal(t *testing.T, failure *ImageCompleteHistoryFailureV1, err error) {
	t.Helper()
	assertHistoryEvidence(t, failure, err, imageHistoryRow{}, imageHistoryVerdict{imageHistoryInputContradiction, imageHistoryReceipt, imageHistoryLocalInvariant, ""}, nil)
}

func assertCompleteStorePlannerUsable(t *testing.T, w *historyTestWorld) {
	t.Helper()
	var entered bool
	var truth mdbx.CommitTruth
	var stage mdbx.UpdateStage
	var index int
	err := w.owner.WithOperation(mdbx.LaneOperation, func(acct *mdbx.OperationAccount) error {
		var uErr error
		truth, stage, index, uErr = w.store.UpdateImageV1(acct, func(*mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
			entered = true
			return mdbx.TreeImagePublicationV1{}, errHistoryStop
		})
		return uErr
	})
	logicalMDBXAssert(t, allImageChecks(entered, truth == mdbx.CommitTruthOld, stage == mdbx.UpdateStagePrewrite, index == -1, any(err) == any(errHistoryStop)),
		"store planner unusable: entered=%t (%v,%v,%d,%v)", entered, truth, stage, index, err)
}

func completeMatchCost(w *historyTestWorld) historyBudget {
	fold := max(uint64(19), 121*uint64(len(w.entries.frontier.Levels)))
	payload := uint64(len(logicalMDBXMust(w.checkpoint.Encode())))
	return historyBudget{HashBytes: fold + payload, Work: 1}
}

// testCompleteSparse0And2 seeds quartets and headers at heights 0 and 2 while leaving height 1 and evidence absent.
func testCompleteSparse0And2(t *testing.T, w *historyTestWorld) {
	present := completePresence{quartets: map[uint64]bool{0: true, 2: true}, headers: map[uint64]bool{0: true, 2: true}}
	present.seed(t, w, func(rows []mdbx.Mutation) { completeStore(t, w, rows) })
	r := completeBase720.check(t, w, present)
	logicalMDBXAssert(t, !r.want[5].Rows[0].BeforePresent, "evidence presence: %+v", r.want[5].Rows[0])
	for h := range uint64(721) {
		want := h == 0 || h == 2
		for _, row := range r.want[6+h].Rows {
			logicalMDBXAssert(t, row.BeforePresent == want, "quartet presence at %d: %+v", h, row)
		}
		hdr := r.want[r.headerOffer(h)].Rows[0]
		logicalMDBXAssert(t, hdr.BeforePresent == want, "header presence at %d: %+v", h, hdr)
	}
	old := readCompleteOld(t, w)
	logicalMDBXAssert(t, old.rows[2] == 4 && old.rows[7] == 4 && old.rows[3] == 2, "sparse rows: %v", old.rows)
}

func testCompleteSparseAtBase(t *testing.T, w *historyTestWorld) {
	present := completePresence{quartets: map[uint64]bool{720: true}, headers: map[uint64]bool{720: true}}
	present.seed(t, w, func(rows []mdbx.Mutation) { completeStore(t, w, rows) })
	r := completeBase720.check(t, w, present)
	for _, row := range r.want[6+720].Rows {
		logicalMDBXAssert(t, row.BeforePresent, "base quartet presence: %+v", row)
	}
	logicalMDBXAssert(t, r.want[r.headerOffer(720)].Rows[0].BeforePresent, "base header presence")
	logicalMDBXAssert(t, !r.want[6].Rows[0].BeforePresent && !r.want[5].Rows[0].BeforePresent, "absent genesis or evidence marked present")
}

func testCompleteZeroBound(t *testing.T, pruned *historyTestWorld) {
	assertHistoryRefusal(t, checkImageCompleteBound(0), imageHistoryLimits, nil)
	logicalMDBXAssert(t, checkImageCompleteBound(1) == nil && checkImageCompleteBound(math.MaxUint64) == nil, "a positive bound was refused")
	r := newCompleteRun(pruned, 0)
	var beforeSpent historyBudget
	var beforeCalls, afterCalls int
	var eligible bool
	r.editPlan = func(*ImageCompletePlanRequestV1) { beforeSpent, beforeCalls = r.alias.Spent(), len(r.calls) }
	r.afterPlan = func(_ testing.TB, req *ImageCompletePlanRequestV1, _ mdbx.TreeImagePublicationV1, _ *ImageCompleteHistoryFailureV1, _ error) {
		afterCalls = len(r.calls)
		eligible = req.Receipt.MatchesScope(req.Input)
	}
	failure, err := r.planRefused(t, false)
	assertHistoryStopped(t, failure, err, imageHistoryRow{}, imageHistoryLimits, nil)
	logicalMDBXAssert(t, allImageChecks(r.alias.Spent() == beforeSpent, afterCalls == beforeCalls, eligible, len(r.grown) == 0), "zero bound spent=%+v calls=%d/%d eligible=%t grown=%v", r.alias.Spent(), afterCalls, beforeCalls, eligible, r.grown)
}

func assertCompleteInvalidOwnershipView(t *testing.T, w *historyTestWorld, view ImageCompleteOwnershipViewV1) {
	t.Helper()
	r := newCompleteRun(w, 1_448)
	var beforeSpent historyBudget
	var beforeCalls, afterCalls int
	var stillEligible bool
	r.editPlan = func(req *ImageCompletePlanRequestV1) {
		beforeSpent, beforeCalls = r.alias.Spent(), len(r.calls)
		req.Ownership = view
	}
	r.afterPlan = func(_ testing.TB, req *ImageCompletePlanRequestV1, _ mdbx.TreeImagePublicationV1, _ *ImageCompleteHistoryFailureV1, _ error) {
		afterCalls = len(r.calls)
		stillEligible = req.Receipt.MatchesScope(req.Input)
	}
	failure, err := r.planRefused(t, false)
	assertHistoryStopped(t, failure, err, imageHistoryRow{}, imageHistoryInvalidInput, nil)
	logicalMDBXAssert(t, allImageChecks(r.alias.Spent() == beforeSpent, afterCalls == beforeCalls, len(r.grown) == 0, stillEligible),
		"ownership refusal: spent=%+v/%+v calls=%d/%d grown=%v eligible=%t",
		r.alias.Spent(), beforeSpent, afterCalls, beforeCalls, r.grown, stillEligible)
}

func testCompleteOwnershipConstructorRefusals(t *testing.T, w *historyTestWorld) {
	r := newCompleteRun(w, 1_448)
	var ran bool
	err := r.plan(t, nil, func(in *historyInput, _ *imageHistoryScope) error {
		badDest := in.ExpectedOriginal.Destination
		badDest.TargetCurrentID = 0
		check := func(reader *mdbx.Reader, attempt any, dest ImageDestinationV1, hdr, ev []ImageCompleteOwnershipDutyV1) {
			_, err := NewImageCompleteOwnershipViewV1(reader, in.DatabaseID, attempt, dest, hdr, ev)
			assertHistoryRefusal(t, err, imageHistoryInvalidInput, nil)
		}
		d := in.ExpectedOriginal.Destination
		check(nil, in.Attempt, d, nil, nil)
		check(in.Reader, uint64(0), d, nil, nil)
		check(in.Reader, []int{1}, d, nil, nil)
		check(in.Reader, in.Attempt, badDest, nil, nil)
		check(in.Reader, in.Attempt, d, []ImageCompleteOwnershipDutyV1{{Digest: w.facts[0].Hash}}, nil)
		check(in.Reader, in.Attempt, d, []ImageCompleteOwnershipDutyV1{{Digest: w.facts[0].Hash, Owner: (*int)(nil)}}, nil)
		check(in.Reader, in.Attempt, d, nil, []ImageCompleteOwnershipDutyV1{{Digest: w.facts[0].Hash, Owner: []int{1}}})
		unsorted := []ImageCompleteOwnershipDutyV1{{Digest: testHashByte(0xee), Owner: "owner-hi"}, {Digest: testHashByte(0x11), Owner: "owner-lo"}}
		check(in.Reader, in.Attempt, d, unsorted, nil)
		check(in.Reader, in.Attempt, d, nil, unsorted)
		ran = true
		return nil
	})
	logicalMDBXAssert(t, err == nil && ran, "ownership constructor refusals plan: err=%v ran=%t", err, ran)
}

func testCompleteInvalidPlanRequest(t *testing.T, w *historyTestWorld) {
	t.Run("nil_request", func(t *testing.T) {
		r := newCompleteRun(w, 1_448)
		var ran bool
		err := r.plan(t, nil, func(_ *historyInput, _ *imageHistoryScope) error {
			beforeSpent, beforeCalls := r.alias.Spent(), len(r.calls)
			pub, failure, err := PlanImageCompleteMDBX(r, nil)
			logicalMDBXAssert(t, reflect.DeepEqual(pub, mdbx.TreeImagePublicationV1{}), "nil request returned %+v", pub)
			assertHistoryStopped(t, failure, err, imageHistoryRow{}, imageHistoryInvalidInput, nil)
			logicalMDBXAssert(t, allImageChecks(r.alias.Spent() == beforeSpent, len(r.calls) == beforeCalls, len(r.grown) == 0), "nil request spent or called")
			ran = true
			return nil
		})
		logicalMDBXAssert(t, err == nil && ran, "nil request plan: err=%v ran=%t", err, ran)
	})
	for _, tc := range []struct {
		name string
		edit func(*ImageCompletePlanRequestV1)
	}{
		{"nil_input", func(req *ImageCompletePlanRequestV1) { req.Input = nil }},
		{"nil_grow", func(req *ImageCompletePlanRequestV1) { req.Grow = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newCompleteRun(w, 1_448)
			var origIn historyInput
			var beforeSpent historyBudget
			var beforeCalls, afterCalls int
			var eligible bool
			r.editPlan = func(req *ImageCompletePlanRequestV1) {
				origIn, beforeSpent, beforeCalls = *req.Input, r.alias.Spent(), len(r.calls)
				tc.edit(req)
			}
			r.afterPlan = func(_ testing.TB, req *ImageCompletePlanRequestV1, pub mdbx.TreeImagePublicationV1, _ *ImageCompleteHistoryFailureV1, _ error) {
				afterCalls = len(r.calls)
				logicalMDBXAssert(t, reflect.DeepEqual(pub, mdbx.TreeImagePublicationV1{}), "%s returned %+v", tc.name, pub)
				eligible = req.Receipt.MatchesScope(&origIn)
			}
			failure, err := r.planRefused(t, false)
			assertHistoryStopped(t, failure, err, imageHistoryRow{}, imageHistoryInvalidInput, nil)
			logicalMDBXAssert(t, allImageChecks(r.alias.Spent() == beforeSpent, afterCalls == beforeCalls, eligible, len(r.grown) == 0), "%s spent=%+v calls=%d/%d eligible=%t grown=%v", tc.name, r.alias.Spent(), afterCalls, beforeCalls, eligible, r.grown)
		})
	}
}

func testCompleteForeignOwnershipViews(t *testing.T, w *historyTestWorld) {
	t.Run("zero_view", func(t *testing.T) { assertCompleteInvalidOwnershipView(t, w, ImageCompleteOwnershipViewV1{}) })
	for _, tc := range []struct {
		name string
		make func(req *ImageCompletePlanRequestV1) ImageCompleteOwnershipViewV1
	}{
		{"foreign_database", func(req *ImageCompletePlanRequestV1) ImageCompleteOwnershipViewV1 {
			d := req.Input.ExpectedOriginal.Destination
			d.DatabaseID = testHashByte(0xef)
			return completeMust(NewImageCompleteOwnershipViewV1(req.Input.Reader, d.DatabaseID, req.Input.Attempt, d, nil, nil))
		}},
		{"mismatched_input_database", func(req *ImageCompletePlanRequestV1) ImageCompleteOwnershipViewV1 {
			d := req.Input.ExpectedOriginal.Destination
			d.DatabaseID = testHashByte(0xef)
			req.Input.ExpectedOriginal.Destination = d
			return completeMust(NewImageCompleteOwnershipViewV1(req.Input.Reader, d.DatabaseID, req.Input.Attempt, d, nil, nil))
		}},
		{"foreign_attempt", func(req *ImageCompletePlanRequestV1) ImageCompleteOwnershipViewV1 {
			return completeMust(NewImageCompleteOwnershipViewV1(req.Input.Reader, req.Input.DatabaseID, uint64(10), req.Input.ExpectedOriginal.Destination, nil, nil))
		}},
		{"foreign_destination", func(req *ImageCompletePlanRequestV1) ImageCompleteOwnershipViewV1 {
			d := req.Input.ExpectedOriginal.Destination
			d.TargetCurrentID, d.TargetLagID = 5, 6
			return completeMust(NewImageCompleteOwnershipViewV1(req.Input.Reader, req.Input.DatabaseID, req.Input.Attempt, d, nil, nil))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newCompleteRun(w, 1_448)
			var origIn historyInput
			var beforeSpent historyBudget
			var beforeCalls, afterCalls int
			var stillEligible bool
			r.editPlan = func(req *ImageCompletePlanRequestV1) {
				origIn, beforeSpent, beforeCalls = *req.Input, r.alias.Spent(), len(r.calls)
				req.Ownership = tc.make(req)
			}
			r.afterPlan = func(_ testing.TB, req *ImageCompletePlanRequestV1, _ mdbx.TreeImagePublicationV1, _ *ImageCompleteHistoryFailureV1, _ error) {
				afterCalls = len(r.calls)
				stillEligible = req.Receipt.MatchesScope(&origIn)
			}
			failure, err := r.planRefused(t, false)
			assertHistoryStopped(t, failure, err, imageHistoryRow{}, imageHistoryInvalidInput, nil)
			logicalMDBXAssert(t, allImageChecks(r.alias.Spent() == beforeSpent, afterCalls == beforeCalls, len(r.grown) == 0, stillEligible),
				"foreign view %s: spent=%+v/%+v calls=%d/%d grown=%v eligible=%t",
				tc.name, r.alias.Spent(), beforeSpent, afterCalls, beforeCalls, r.grown, stillEligible)
		})
	}
	t.Run("foreign_reader", func(t *testing.T) { testCompleteForeignReaderOwnership(t, w) })
}

func testCompleteForeignReaderOwnership(t *testing.T, w *historyTestWorld) {
	other := completeBase0.world(t, 0x99)
	err := other.owner.WithOperation(mdbx.LaneOperation, func(otherAcct *mdbx.OperationAccount) error {
		_, _, _, uErr := other.store.UpdateImageV1(otherAcct, func(otherReader *mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
			view := completeMust(NewImageCompleteOwnershipViewV1(otherReader, w.dbID, uint64(9), w.checkpoint.Destination, nil, nil))
			assertCompleteInvalidOwnershipView(t, w, view)
			return mdbx.TreeImagePublicationV1{}, errHistoryStop
		})
		logicalMDBXAssert(t, any(uErr) == any(errHistoryStop), "foreign reader update: %v", uErr)
		return nil
	})
	logicalMDBXAssert(t, err == nil, "foreign reader op: %v", err)
}

// testCompleteOwnershipHeader verifies known-empty, unrelated, missing/foreign, immutable and matching header ownership views.
func testCompleteOwnershipHeader(t *testing.T, w *historyTestWorld) {
	genesisHash := w.facts[0].Hash
	t.Run("empty_view", func(t *testing.T) {
		r := completeBase720.check(t, w, completePresence{})
		logicalMDBXAssert(t, !r.want[r.headerOffer(0)].Rows[0].BeforePresent, "genesis header must be absent")
	})
	t.Run("unrelated_duty", func(t *testing.T) {
		r := newCompleteRun(w, 1_448)
		r.hdrDuties = []ImageCompleteOwnershipDutyV1{{Digest: testHashByte(0xee), Owner: "unrelated-owner"}}
		r.direct(t, func(pub mdbx.TreeImagePublicationV1, reader *mdbx.Reader) { r.whole(t, pub.Replay, reader) })
	})
	t.Run("sorted_multi_owner", func(t *testing.T) {
		lo, hi := [32]byte{}, testHashByte(0xff)
		logicalMDBXAssert(t, bytes.Compare(lo[:], genesisHash[:]) < 0 && bytes.Compare(genesisHash[:], hi[:]) < 0, "digest ordering")
		unrelated := []ImageCompleteOwnershipDutyV1{{Digest: lo, Owner: "owner-a"}, {Digest: lo, Owner: "owner-b"}, {Digest: hi, Owner: "owner-c"}}
		evUnrelated := []ImageCompleteOwnershipDutyV1{{Digest: lo, Owner: "ev-a"}, {Digest: lo, Owner: "ev-b"}}
		r := newCompleteRun(w, 1_448)
		r.hdrDuties, r.evDuties = unrelated, evUnrelated
		var checkedPtrs bool
		r.editPlan = func(req *ImageCompletePlanRequestV1) {
			logicalMDBXAssert(t, reflect.ValueOf(req.Ownership.headers).Pointer() == reflect.ValueOf(unrelated).Pointer() &&
				reflect.ValueOf(req.Ownership.evidence).Pointer() == reflect.ValueOf(evUnrelated).Pointer(), "ownership view copied caller slices")
			checkedPtrs = true
		}
		r.direct(t, func(pub mdbx.TreeImagePublicationV1, reader *mdbx.Reader) { r.whole(t, pub.Replay, reader) })
		logicalMDBXAssert(t, checkedPtrs, "pointer sharing check did not run")
		rMatch := newCompleteRun(w, 1_448)
		rMatch.hdrDuties = []ImageCompleteOwnershipDutyV1{
			{Digest: lo, Owner: "owner-a"},
			{Digest: genesisHash, Owner: "owner-b"},
			{Digest: genesisHash, Owner: "owner-c"},
			{Digest: hi, Owner: "owner-d"},
		}
		failure, err := rMatch.planRefused(t, false)
		assertHistoryEvidence(t, failure, err, sharedImageHistoryRow(3, 0, genesisHash), imageHistoryVerdict{imageHistorySharedDamage, imageHistoryMissingRow, imageHistoryIntegrity, imageHistoryNonLocalizable}, nil)
		logicalMDBXAssert(t, len(rMatch.grown) == 0, "sorted multi-owner duty grew %v", rMatch.grown)
	})
	t.Run("constructor_refusals", func(t *testing.T) { testCompleteOwnershipConstructorRefusals(t, w) })
	t.Run("invalid_request_fields", func(t *testing.T) { testCompleteInvalidPlanRequest(t, w) })
	t.Run("invalid_and_foreign", func(t *testing.T) { testCompleteForeignOwnershipViews(t, w) })
	t.Run("matching_duty", func(t *testing.T) {
		r := newCompleteRun(w, 1_448)
		r.hdrDuties = []ImageCompleteOwnershipDutyV1{{Digest: genesisHash, Owner: "active-chain"}}
		failure, err := r.planRefused(t, false)
		assertHistoryEvidence(t, failure, err, sharedImageHistoryRow(3, 0, genesisHash), imageHistoryVerdict{imageHistorySharedDamage, imageHistoryMissingRow, imageHistoryIntegrity, imageHistoryNonLocalizable}, nil)
		logicalMDBXAssert(t, len(r.grown) == 0, "matching header duty grew %v", r.grown)
	})
}

// testCompleteOwnershipEvidence verifies known-empty, unrelated and matching evidence retention obligations on clean absent storage.
func testCompleteOwnershipEvidence(t *testing.T, w *historyTestWorld) {
	evRow := completeEvidenceRow(t, w)
	var evID [32]byte
	copy(evID[:], evRow.Key[1:])
	t.Run("empty_view", func(t *testing.T) {
		r := completeBase720.check(t, w, completePresence{})
		logicalMDBXAssert(t, !r.want[5].Rows[0].BeforePresent, "evidence must be absent")
	})
	t.Run("unrelated_duty", func(t *testing.T) {
		r := newCompleteRun(w, 1_448)
		r.evDuties = []ImageCompleteOwnershipDutyV1{{Digest: testHashByte(0xdd), Owner: "unrelated-evidence"}}
		r.direct(t, func(pub mdbx.TreeImagePublicationV1, reader *mdbx.Reader) { r.whole(t, pub.Replay, reader) })
	})
	t.Run("matching_duty", func(t *testing.T) {
		r := newCompleteRun(w, 1_448)
		r.evDuties = []ImageCompleteOwnershipDutyV1{{Digest: evID, Owner: "retained-evidence"}}
		failure, err := r.planRefused(t, false)
		assertHistoryEvidence(t, failure, err, imageHistoryRow{key: bytes.Clone(evRow.Key)}, imageHistoryVerdict{imageHistoryControlDamage, imageHistoryMissingRow, imageHistoryIntegrity, imageHistoryNonLocalizable}, nil)
		logicalMDBXAssert(t, len(r.grown) == 0, "matching evidence duty grew %v", r.grown)
	})
}

func completePlanHeaderCost(heights uint64) historyBudget {
	return historyBudget{HeaderLookups: heights, HashBytes: heights * mdbx.Initial148HeaderBytes, Comparisons: heights, Work: 2 * heights}
}

func completeCountLookups(calls []string) (n int) {
	for _, c := range calls {
		if c == "lookup" {
			n++
		}
	}
	return n
}

func testCompletePlanAccessLimits(t *testing.T, w *historyTestWorld) {
	t.Run("control_point_short", func(t *testing.T) { testCompletePlanControlPointShort(t, w) })
	t.Run("control_opening_config_mismatch", func(t *testing.T) { testCompletePlanControlConfigMismatch(t, w) })
	t.Run("counter_point_short", func(t *testing.T) { testCompletePlanCounterPointShort(t, w) })
	t.Run("first_page_one_pull", func(t *testing.T) { testCompletePlanFirstPagePull(t, w) })
	t.Run("first_header_lookup_zero", func(t *testing.T) { testCompletePlanHeaderLookupZero(t, w) })
	t.Run("first_header_hash_147", func(t *testing.T) { testCompletePlanHeaderHashShort(t, w) })
	t.Run("overflow_no_wrap", func(t *testing.T) { testCompletePlanOverflow(t, w) })
	t.Run("expired_deadline", func(t *testing.T) { testCompletePlanExpiredDeadline(t, w) })
}

func testCompletePlanControlPointShort(t *testing.T, w *historyTestWorld) {
	for _, tc := range []struct {
		name   string
		points uint64
		key    byte
	}{{"0x00", 0, 0}, {"0x01", 1, 1}, {"0x03", 2, 3}, {"0x02", 3, 2}} {
		t.Run(tc.name, func(t *testing.T) {
			r := newCompleteRun(w, 1_448)
			var before, planSpent historyBudget
			var eligible bool
			r.editPlan = func(*ImageCompletePlanRequestV1) {
				left := historyUniformBudget(10_000)
				left.PointReads = tc.points
				r.leave(left)
				before = r.alias.Spent()
			}
			r.afterPlan = func(_ testing.TB, req *ImageCompletePlanRequestV1, _ mdbx.TreeImagePublicationV1, _ *ImageCompleteHistoryFailureV1, _ error) {
				planSpent, eligible = r.alias.Spent(), req.Receipt.MatchesScope(req.Input)
			}
			failure, err := r.planRefused(t, false)
			assertHistoryStopped(t, failure, err, imageHistoryControlRow(tc.key), imageHistoryCapacity, nil)
			logicalMDBXAssert(t, allImageChecks(planSpent == historySum(before, historyPoints(tc.points)), eligible, len(r.grown) == 0),
				"control short %s: spent=%+v before=%+v eligible=%t grown=%v", tc.name, planSpent, before, eligible, r.grown)
		})
	}
}

func testCompletePlanControlConfigMismatch(t *testing.T, w *historyTestWorld) {
	r := newCompleteRun(w, 1_448)
	var origIn historyInput
	var before, planSpent historyBudget
	var eligible bool
	r.editPlan = func(req *ImageCompletePlanRequestV1) {
		origIn, before = *req.Input, r.alias.Spent()
		req.Input.OpeningConfig.MaxReaders++
	}
	r.afterPlan = func(_ testing.TB, req *ImageCompletePlanRequestV1, _ mdbx.TreeImagePublicationV1, _ *ImageCompleteHistoryFailureV1, _ error) {
		planSpent, eligible = r.alias.Spent(), req.Receipt.MatchesScope(&origIn)
	}
	failure, err := r.planRefused(t, false)
	assertHistoryEvidence(t, failure, err, imageHistoryControlRow(1), imageHistoryVerdict{imageHistoryControlDamage, imageHistoryOpeningConfig, imageHistoryIntegrity, imageHistoryNonLocalizable}, nil)
	logicalMDBXAssert(t, allImageChecks(planSpent == historySum(before, historyPoints(2)), eligible, len(r.grown) == 0),
		"control config mismatch: spent=%+v before=%+v eligible=%t grown=%v", planSpent, before, eligible, r.grown)
}

func testCompletePlanCounterPointShort(t *testing.T, w *historyTestWorld) {
	baseMatchLaw := historySum(historyPoints(4), completeMatchCost(w), completeBase720.law)
	r := newCompleteRun(w, 1_448)
	var alias ImageCompleteHistoryCoverageV1
	var before, firstSpent historyBudget
	var retried bool
	r.editPlan = func(req *ImageCompletePlanRequestV1) {
		alias = req.Receipt
		left := historySum(baseMatchLaw, historyUniformBudget(10_000))
		left.PointReads = baseMatchLaw.PointReads
		r.leave(left)
		before = r.alias.Spent()
	}
	r.afterPlan = func(_ testing.TB, req *ImageCompletePlanRequestV1, _ mdbx.TreeImagePublicationV1, _ *ImageCompleteHistoryFailureV1, _ error) {
		logicalMDBXAssert(t, !req.Receipt.MatchesScope(req.Input) && !alias.MatchesScope(req.Input), "counter shortage left receipt unspent")
		firstSpent = r.alias.Spent()
		pub2, fail2, retryErr := PlanImageCompleteMDBX(r, req)
		logicalMDBXAssert(t, reflect.DeepEqual(pub2, mdbx.TreeImagePublicationV1{}) && r.alias.Spent() == firstSpent && r.alias.Remaining().PointReads == 0 && len(r.grown) == 0, "counter retry changed balance: %v rem=%+v", retryErr, r.alias.Remaining())
		assertCompletePreHoldReceiptRefusal(t, fail2, retryErr)
		retried = true
	}
	failure, err := r.planRefused(t, false)
	wantRow := imageHistoryRow{rank: 0, role: ImageSeedRoleCurrentV1, generation: 3, key: btMeta(0x10, 3)}
	assertHistoryStopped(t, failure, err, wantRow, imageHistoryCapacity, nil)
	logicalMDBXAssert(t, retried && firstSpent == historySum(before, baseMatchLaw) && r.alias.Spent() == firstSpent && len(r.grown) == 0, "counter shortage spent %+v grown %v", r.alias.Spent(), r.grown)
}

func testCompletePlanFirstPagePull(t *testing.T, w *historyTestWorld) {
	beforePages := historySum(historyPoints(4), completeMatchCost(w), completeBase720.law, historyPoints(4), completePlanHeaderCost(721), historyPoints(5*721))
	r := newCompleteRun(w, 1_448)
	var before, firstSpent historyBudget
	var retried bool
	r.editPlan = func(*ImageCompletePlanRequestV1) {
		left := historySum(beforePages, historyUniformBudget(10_000))
		left.CursorPulls = beforePages.CursorPulls + 1
		r.leave(left)
		before = r.alias.Spent()
	}
	r.afterPlan = func(_ testing.TB, req *ImageCompletePlanRequestV1, _ mdbx.TreeImagePublicationV1, _ *ImageCompleteHistoryFailureV1, _ error) {
		firstSpent = r.alias.Spent()
		pub2, fail2, retryErr := PlanImageCompleteMDBX(r, req)
		logicalMDBXAssert(t, reflect.DeepEqual(pub2, mdbx.TreeImagePublicationV1{}) && r.alias.Spent() == firstSpent &&
			r.alias.Remaining().CursorPulls == 1 && r.alias.Observed() == (ImageCompleteHistoryObservedV1{}) && len(r.grown) == 0, "page pull retry: err=%v rem=%+v obs=%+v", retryErr, r.alias.Remaining(), r.alias.Observed())
		assertCompletePreHoldReceiptRefusal(t, fail2, retryErr)
		retried = true
	}
	failure, err := r.planRefused(t, false)
	assertHistoryStopped(t, failure, err, w.historyPrefix(2, ImageSeedRoleCurrentV1), imageHistoryCapacity, nil)
	logicalMDBXAssert(t, retried && firstSpent == historySum(before, beforePages) && r.alias.Observed() == (ImageCompleteHistoryObservedV1{}) && len(r.grown) == 0, "page pull shortage")
}

func testCompletePlanHeaderLookupZero(t *testing.T, w *historyTestWorld) {
	beforeHeaders := historySum(historyPoints(4), completeMatchCost(w), completeBase720.law, historyPoints(4))
	r := newCompleteRun(w, 1_448)
	var beforeLookups int
	var before, firstSpent historyBudget
	var retried bool
	r.editPlan = func(*ImageCompletePlanRequestV1) {
		left := historySum(beforeHeaders, historyUniformBudget(10_000))
		left.HeaderLookups = beforeHeaders.HeaderLookups
		r.leave(left)
		before, beforeLookups = r.alias.Spent(), completeCountLookups(r.calls)
	}
	r.afterPlan = func(_ testing.TB, req *ImageCompletePlanRequestV1, _ mdbx.TreeImagePublicationV1, _ *ImageCompleteHistoryFailureV1, _ error) {
		firstSpent = r.alias.Spent()
		pub2, fail2, retryErr := PlanImageCompleteMDBX(r, req)
		logicalMDBXAssert(t, reflect.DeepEqual(pub2, mdbx.TreeImagePublicationV1{}) && r.alias.Spent() == firstSpent &&
			r.alias.Remaining().HeaderLookups == 0 && completeCountLookups(r.calls) == beforeLookups && len(r.grown) == 0, "header lookup retry: err=%v rem=%+v", retryErr, r.alias.Remaining())
		assertCompletePreHoldReceiptRefusal(t, fail2, retryErr)
		retried = true
	}
	failure, err := r.planRefused(t, false)
	assertHistoryStopped(t, failure, err, imageHistoryRow{known: true, height: 0}, imageHistoryCapacity, nil)
	logicalMDBXAssert(t, retried && completeCountLookups(r.calls) == beforeLookups && firstSpent == historySum(before, beforeHeaders) && len(r.grown) == 0, "header lookup zero ran %d lookups", completeCountLookups(r.calls)-beforeLookups)
}

func testCompletePlanHeaderHashShort(t *testing.T, w *historyTestWorld) {
	beforeHeaders := historySum(historyPoints(4), completeMatchCost(w), completeBase720.law, historyPoints(4))
	r := newCompleteRun(w, 1_448)
	var beforeLookups int
	var before, firstSpent historyBudget
	var retried bool
	r.editPlan = func(*ImageCompletePlanRequestV1) {
		left := historySum(beforeHeaders, historyUniformBudget(10_000))
		left.HashBytes = beforeHeaders.HashBytes + 147
		r.leave(left)
		before, beforeLookups = r.alias.Spent(), completeCountLookups(r.calls)
	}
	r.afterPlan = func(_ testing.TB, req *ImageCompletePlanRequestV1, _ mdbx.TreeImagePublicationV1, _ *ImageCompleteHistoryFailureV1, _ error) {
		firstSpent = r.alias.Spent()
		pub2, fail2, retryErr := PlanImageCompleteMDBX(r, req)
		logicalMDBXAssert(t, reflect.DeepEqual(pub2, mdbx.TreeImagePublicationV1{}) && r.alias.Spent() == firstSpent &&
			r.alias.Remaining().HashBytes == 147 && completeCountLookups(r.calls) == beforeLookups+1 && len(r.grown) == 0, "header hash retry: err=%v rem=%+v", retryErr, r.alias.Remaining())
		assertCompletePreHoldReceiptRefusal(t, fail2, retryErr)
		retried = true
	}
	failure, err := r.planRefused(t, false)
	assertHistoryStopped(t, failure, err, imageHistoryRow{known: true, height: 0}, imageHistoryCapacity, nil)
	want := historySum(before, beforeHeaders, historyBudget{HeaderLookups: 1, Work: 1})
	logicalMDBXAssert(t, retried && completeCountLookups(r.calls) == beforeLookups+1 && firstSpent == want && r.alias.Remaining().HashBytes == 147 && len(r.grown) == 0, "header hash 147 spent %+v left %+v", firstSpent, r.alias.Remaining())
}

func testCompletePlanOverflow(t *testing.T, w *historyTestWorld) {
	r := newCompleteRun(w, 1_448)
	r.historyRun = newHistoryRead(w, historyUniformBudget(math.MaxUint64))
	var eligible bool
	r.editPlan = func(*ImageCompletePlanRequestV1) { r.alias.state.balance.spent.PointReads = math.MaxUint64 }
	r.afterPlan = func(_ testing.TB, req *ImageCompletePlanRequestV1, _ mdbx.TreeImagePublicationV1, _ *ImageCompleteHistoryFailureV1, _ error) {
		eligible = req.Receipt.MatchesScope(req.Input)
	}
	failure, err := r.planRefused(t, false)
	assertHistoryStopped(t, failure, err, imageHistoryControlRow(0), imageHistoryOverflow, nil)
	logicalMDBXAssert(t, r.alias.Spent().PointReads == math.MaxUint64 && eligible && len(r.grown) == 0, "overflow wrapped or spent receipt")
}

func testCompletePlanExpiredDeadline(t *testing.T, w *historyTestWorld) {
	r := newCompleteRun(w, 1_448)
	var before historyBudget
	var eligible bool
	r.editPlan = func(*ImageCompletePlanRequestV1) { before = r.alias.Spent(); r.expire() }
	r.afterPlan = func(_ testing.TB, req *ImageCompletePlanRequestV1, _ mdbx.TreeImagePublicationV1, _ *ImageCompleteHistoryFailureV1, _ error) {
		eligible = req.Receipt.MatchesScope(req.Input)
	}
	failure, err := r.planRefused(t, false)
	assertHistoryStopped(t, failure, err, imageHistoryRow{}, imageHistoryCanceled, context.DeadlineExceeded)
	logicalMDBXAssert(t, r.alias.Spent() == before && eligible && len(r.grown) == 0, "expired deadline spent or consumed receipt")
}

func testCompletePlanCancelAndSource(t *testing.T, w *historyTestWorld) {
	t.Run("canceled_after_walk", func(t *testing.T) {
		r := newCompleteRun(w, 1_448)
		var before historyBudget
		var eligible bool
		r.editPlan = func(*ImageCompletePlanRequestV1) { before = r.alias.Spent(); r.end(context.Canceled) }
		r.afterPlan = func(_ testing.TB, req *ImageCompletePlanRequestV1, _ mdbx.TreeImagePublicationV1, _ *ImageCompleteHistoryFailureV1, _ error) {
			eligible = req.Receipt.MatchesScope(req.Input)
		}
		failure, err := r.planRefused(t, false)
		assertHistoryStopped(t, failure, err, imageHistoryRow{}, imageHistoryCanceled, context.Canceled)
		logicalMDBXAssert(t, r.alias.Spent() == before && eligible && len(r.grown) == 0, "canceled after walk spent %+v", r.alias.Spent())
	})
	t.Run("revoked_after_walk", func(t *testing.T) {
		r := newCompleteRun(w, 1_448)
		var before historyBudget
		r.editPlan = func(*ImageCompletePlanRequestV1) { before = r.alias.Spent(); r.revoked = true }
		failure, err := r.planRefused(t, false)
		assertHistoryStopped(t, failure, err, imageHistoryRow{}, imageHistoryStaleGuard, nil)
		logicalMDBXAssert(t, r.alias.Spent() == before && len(r.grown) == 0, "revoked after walk spent %+v", r.alias.Spent())
	})
	t.Run("lookup_eof_qualification_h0", func(t *testing.T) { testCompletePlanLookupEOFQual(t, w) })
	t.Run("lookup_eof_fill_h5", func(t *testing.T) { testCompletePlanLookupEOFFill(t, w) })
}

// testCompleteDamageBeatsLateCancel verifies that established optional-row damage stops before trailing liveness while lawful absence runs trailing liveness.
func testCompleteDamageBeatsLateCancel(t *testing.T, w *historyTestWorld) {
	genesisHash := w.facts[0].Hash
	evRow := completeEvidenceRow(t, w)
	var evID [32]byte
	copy(evID[:], evRow.Key[1:])
	armCancelAt := func(r *completeRun, delta uint64) (*uint64, *bool) {
		var target uint64
		var fired bool
		r.editPlan = func(*ImageCompletePlanRequestV1) {
			target = r.alias.Spent().PointReads + delta
			r.hook = func(site string) {
				if site == "context" && r.alias.Spent().PointReads == target {
					fired = true
					r.end(context.Canceled)
				}
			}
		}
		return &target, &fired
	}
	t.Run("missing_required_header", func(t *testing.T) {
		r := newCompleteRun(w, 1_448)
		r.hdrDuties = []ImageCompleteOwnershipDutyV1{{Digest: genesisHash, Owner: "active-chain"}}
		target, fired := armCancelAt(r, 13)
		failure, err := r.planRefused(t, false)
		assertHistoryEvidence(t, failure, err, sharedImageHistoryRow(3, 0, genesisHash), imageHistoryVerdict{imageHistorySharedDamage, imageHistoryMissingRow, imageHistoryIntegrity, imageHistoryNonLocalizable}, nil)
		logicalMDBXAssert(t, !*fired && r.alias.Spent().PointReads == *target && len(r.grown) == 0, "missing header: fired=%t points=%d/%d", *fired, r.alias.Spent().PointReads, *target)
	})
	t.Run("missing_required_evidence", func(t *testing.T) {
		r := newCompleteRun(w, 1_448)
		r.evDuties = []ImageCompleteOwnershipDutyV1{{Digest: evID, Owner: "retained-evidence"}}
		target, fired := armCancelAt(r, 3_614)
		failure, err := r.planRefused(t, false)
		assertHistoryEvidence(t, failure, err, imageHistoryRow{key: bytes.Clone(evRow.Key)}, imageHistoryVerdict{imageHistoryControlDamage, imageHistoryMissingRow, imageHistoryIntegrity, imageHistoryNonLocalizable}, nil)
		logicalMDBXAssert(t, !*fired && r.alias.Spent().PointReads == *target && len(r.grown) == 0, "missing evidence: fired=%t points=%d/%d", *fired, r.alias.Spent().PointReads, *target)
	})
	t.Run("absent_binding_runs_liveness", func(t *testing.T) {
		r := newCompleteRun(w, 1_448)
		target, fired := armCancelAt(r, 7)
		failure, err := r.planRefused(t, false)
		wantRow := imageHistoryRow{rank: 0, role: ImageSeedRoleCurrentV1, generation: 3, key: btMeta(0x11, 3)}
		assertHistoryStopped(t, failure, err, wantRow, imageHistoryCanceled, context.Canceled)
		logicalMDBXAssert(t, *fired && r.alias.Spent().PointReads == *target && len(r.grown) == 0, "absent binding: fired=%t points=%d/%d", *fired, r.alias.Spent().PointReads, *target)
	})
}

func testCompletePlanLookupEOFQual(t *testing.T, w *historyTestWorld) {
	r := newCompleteRun(w, 1_448)
	wrapped := fmt.Errorf("source lookup h0: %w", io.ErrUnexpectedEOF)
	var before historyBudget
	r.editPlan = func(*ImageCompletePlanRequestV1) {
		before = r.alias.Spent()
		r.lookup = func() error { r.end(context.Canceled); r.revoked = true; return wrapped }
	}
	failure, err := r.planRefused(t, false)
	assertHistoryEvidence(t, failure, err, imageHistoryRow{known: true, height: 0}, imageHistoryVerdict{imageHistorySourceLookup, "", imageHistoryIncompleteRead, ""}, wrapped)
	want := historySum(before, historyPoints(4), completeMatchCost(w), completeBase720.law, historyPoints(4), historyBudget{HeaderLookups: 1, Work: 1})
	logicalMDBXAssert(t, any(err) == any(wrapped) && errors.Is(err, io.ErrUnexpectedEOF) && r.alias.Spent() == want && len(r.grown) == 0, "qualification h0 eof: spent %+v want %+v grown %v", r.alias.Spent(), want, r.grown)
}

func testCompletePlanLookupEOFFill(t *testing.T, w *historyTestWorld) {
	r := newCompleteRun(w, 1_448)
	wrapped := fmt.Errorf("source fill h5: %w", io.ErrUnexpectedEOF)
	lookups := 0
	r.editPlan = func(*ImageCompletePlanRequestV1) {
		r.header = func(fact *ImageCompleteHeaderFactV1) {
			if lookups++; lookups == 727 {
				logicalMDBXAssert(t, fact.Height == 5, "fill lookup height %d", fact.Height)
				r.lookup = func() error { r.end(context.Canceled); r.revoked = true; return wrapped }
			}
		}
	}
	failure, err := r.planRefused(t, false)
	assertHistoryEvidence(t, failure, err, imageHistoryRow{known: true, height: 5}, imageHistoryVerdict{imageHistorySourceLookup, "", imageHistoryIncompleteRead, ""}, wrapped)
	logicalMDBXAssert(t, any(err) == any(wrapped) && errors.Is(err, io.ErrUnexpectedEOF) && slices.Equal(r.grown, []uint64{completeHoldPruned}), "fill h5 eof: grown %v", r.grown)
	completeBase720.assertPaid(t, r, 1)
}

func testCompleteScopeBindingsReplacement(t *testing.T, s completeShape, tag byte) {
	w := s.world(t, tag)
	costs := w.openingCosts()
	t.Run(s.name+"/omitted_outer", func(t *testing.T) {
		r := newCompleteRun(w, 1_448)
		var origIn historyInput
		var before, planSpent historyBudget
		var eligible bool
		r.editPlan = func(req *ImageCompletePlanRequestV1) {
			origIn, before = *req.Input, r.alias.Spent()
			req.Input.OuterIntent = nil
		}
		r.afterPlan = func(_ testing.TB, req *ImageCompletePlanRequestV1, _ mdbx.TreeImagePublicationV1, _ *ImageCompleteHistoryFailureV1, _ error) {
			planSpent, eligible = r.alias.Spent(), req.Receipt.MatchesScope(&origIn)
		}
		failure, err := r.planRefused(t, false)
		assertHistoryLaw(t, failure, err, historyLawError(ImageCompleteFailureMissingQualificationV1, ImageCompleteSourceOuterIntentV1, ImageCompleteFieldOuterIntentV1, nil), imageHistoryRecoveryArtifact)
		wantSpent := historySum(before, costs[0], costs[1])
		logicalMDBXAssert(t, allImageChecks(planSpent == wantSpent, eligible, len(r.grown) == 0), "omitted outer: spent=%+v want=%+v eligible=%t grown=%v", planSpent, wantSpent, eligible, r.grown)
	})
	t.Run(s.name+"/conflicting_outer", func(t *testing.T) {
		r := newCompleteRun(w, 1_448)
		var origIn historyInput
		var before, planSpent historyBudget
		var eligible bool
		r.editPlan = func(req *ImageCompletePlanRequestV1) {
			origIn, before = *req.Input, r.alias.Spent()
			bad := *req.Input.OuterIntent
			bad.Context.ReleasePinDigest = testHashByte(0x56)
			req.Input.OuterIntent = &bad
		}
		r.afterPlan = func(_ testing.TB, req *ImageCompletePlanRequestV1, _ mdbx.TreeImagePublicationV1, _ *ImageCompleteHistoryFailureV1, _ error) {
			planSpent, eligible = r.alias.Spent(), req.Receipt.MatchesScope(&origIn)
		}
		failure, err := r.planRefused(t, false)
		assertHistoryLaw(t, failure, err, historyLawError(ImageCompleteFailureContradictionV1, ImageCompleteSourceOuterIntentV1, ImageCompleteFieldOuterIntentV1, errImageEnvelopeInvalid), imageHistoryIntegrity)
		wantSpent := historySum(before, costs[0], costs[1])
		logicalMDBXAssert(t, allImageChecks(planSpent == wantSpent, eligible, len(r.grown) == 0), "conflicting outer: spent=%+v want=%+v eligible=%t grown=%v", planSpent, wantSpent, eligible, r.grown)
	})
}

type completeForeignCase struct {
	name    string
	edit    func(r *completeRun, req *ImageCompletePlanRequestV1)
	restore func(r *completeRun)
}

func testCompleteScopeBindingsForeign(t *testing.T, w *historyTestWorld) {
	for _, tc := range []completeForeignCase{
		{"zero_receipt", func(_ *completeRun, req *ImageCompletePlanRequestV1) { req.Receipt = ImageCompleteHistoryCoverageV1{} }, nil},
		{"different_attempt", func(_ *completeRun, req *ImageCompletePlanRequestV1) {
			req.Input.Attempt = uint64(10)
			req.Ownership = completeMust(NewImageCompleteOwnershipViewV1(req.Input.Reader, req.Input.DatabaseID, uint64(10), req.Input.ExpectedOriginal.Destination, nil, nil))
		}, nil},
		{"independent_grant", func(r *completeRun, req *ImageCompletePlanRequestV1) {
			alt := newImageHistoryGrant(historyDeadline, r.alias.Initial(), r.clock)
			alt.state.balance.spent = r.alias.Spent()
			req.Input.Grant = alt
		}, nil},
		{"grant_pointer_alias", func(_ *completeRun, req *ImageCompletePlanRequestV1) {
			alias := *req.Input.Grant
			req.Input.Grant = &alias
		}, nil},
		{"account_pointer_alias", func(_ *completeRun, req *ImageCompletePlanRequestV1) {
			alias := *req.Input.Account
			req.Input.Account = &alias
		}, nil},
		{"different_incarnation", func(r *completeRun, _ *ImageCompletePlanRequestV1) { r.incarnation = 8 }, func(r *completeRun) { r.incarnation = 7 }},
	} {
		t.Run(tc.name, func(t *testing.T) { runCompleteForeignCase(t, w, tc) })
	}
	t.Run("different_reader", func(t *testing.T) { testCompleteScopeBindingsDifferentReader(t, w) })
	t.Run("same_address_grant", func(t *testing.T) { testCompleteScopeBindingsSameAddrGrant(t, w) })
	t.Run("other_account", func(t *testing.T) { testCompleteScopeBindingsOtherAccount(t, w) })
	t.Run("independent_grant_one_point_left", func(t *testing.T) { testCompleteScopeBindingsOnePointGrant(t, w) })
	t.Run("other_account_short_t", func(t *testing.T) { testCompleteScopeBindingsOtherAccountShortT(t, w) })
	t.Run("different_attempt_short_t", func(t *testing.T) { testCompleteScopeBindingsDiffAttemptShortT(t, w) })
}

func runCompleteForeignCase(t *testing.T, w *historyTestWorld, tc completeForeignCase) {
	r := newCompleteRun(w, 1_448)
	var origIn historyInput
	var origReceipt ImageCompleteHistoryCoverageV1
	var before, planSpent historyBudget
	var eligible bool
	r.editPlan = func(req *ImageCompletePlanRequestV1) {
		origIn, origReceipt, before = *req.Input, req.Receipt, r.alias.Spent()
		tc.edit(r, req)
	}
	r.afterPlan = func(_ testing.TB, req *ImageCompletePlanRequestV1, _ mdbx.TreeImagePublicationV1, _ *ImageCompleteHistoryFailureV1, _ error) {
		planSpent = req.Input.Grant.Spent()
		if tc.restore != nil {
			tc.restore(r)
		}
		eligible = origReceipt.MatchesScope(&origIn)
	}
	failure, err := r.planRefused(t, false)
	assertCompletePreHoldReceiptRefusal(t, failure, err)
	wantSpent := before
	origOK := tc.name != "independent_grant" || r.alias.Spent() == before
	logicalMDBXAssert(t, allImageChecks(planSpent == wantSpent, origOK, eligible, len(r.grown) == 0), "foreign receipt %s: spent=%+v want=%+v orig=%+v eligible=%t grown=%v", tc.name, planSpent, wantSpent, r.alias.Spent(), eligible, r.grown)
}

func testCompleteScopeBindingsDifferentReader(t *testing.T, w *historyTestWorld) {
	w2 := completeBase720.world(t, w.dbID[0])
	r := newCompleteRun(w, 1_448)
	var captured *ImageCompletePlanRequestV1
	var origIn historyInput
	var origReceipt ImageCompleteHistoryCoverageV1
	var before, planSpent historyBudget
	var eligible, distinctReader bool
	var secondTruth mdbx.CommitTruth
	var secondStage mdbx.UpdateStage
	var secondIndex int
	var secondErr error
	r.editPlan = func(req *ImageCompletePlanRequestV1) {
		captured, origIn, origReceipt, before = req, *req.Input, req.Receipt, r.alias.Spent()
	}
	r.beside = func(_ *mdbx.OperationAccount, run func() error) error {
		var planErr error
		secondErr = w2.owner.WithOperation(mdbx.LaneOperation, func(otherAcct *mdbx.OperationAccount) error {
			var err error
			secondTruth, secondStage, secondIndex, err = w2.store.UpdateImageV1(otherAcct, func(reader2 *mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
				distinctReader = reader2 != origIn.Reader
				origReader, origOwn := captured.Input.Reader, captured.Ownership
				captured.Input.Reader = reader2
				captured.Ownership = completeMust(NewImageCompleteOwnershipViewV1(reader2, origIn.DatabaseID, origIn.Attempt, origIn.ExpectedOriginal.Destination, nil, nil))
				defer func() { captured.Input.Reader, captured.Ownership = origReader, origOwn }()
				planErr = run()
				return mdbx.TreeImagePublicationV1{}, errHistoryStop
			})
			return err
		})
		return planErr
	}
	r.afterPlan = func(_ testing.TB, req *ImageCompletePlanRequestV1, _ mdbx.TreeImagePublicationV1, _ *ImageCompleteHistoryFailureV1, _ error) {
		planSpent = req.Input.Grant.Spent()
		eligible = origReceipt.MatchesScope(&origIn)
	}
	failure, err := r.planRefused(t, false)
	assertCompletePreHoldReceiptRefusal(t, failure, err)
	wantSpent := before
	logicalMDBXAssert(t, allImageChecks(distinctReader, secondTruth == mdbx.CommitTruthOld, secondStage == mdbx.UpdateStagePrewrite, secondIndex == -1,
		any(secondErr) == any(errHistoryStop), planSpent == wantSpent, eligible, len(r.grown) == 0),
		"different reader refusal: distinct=%t second=(%v,%v,%d,%v) spent=%+v want=%+v eligible=%t grown=%v",
		distinctReader, secondTruth, secondStage, secondIndex, secondErr, planSpent, wantSpent, eligible, r.grown)
	assertCompleteStorePlannerUsable(t, w2)
}

func testCompleteScopeBindingsSameAddrGrant(t *testing.T, w *historyTestWorld) {
	r := newCompleteRun(w, 1_448)
	var captured *ImageCompletePlanRequestV1
	var origIn historyInput
	var before historyBudget
	var alt *ImageCompleteHistoryGrantV1
	var eligible bool
	r.editPlan = func(req *ImageCompletePlanRequestV1) {
		captured, origIn, before = req, *req.Input, r.alias.Spent()
	}
	r.beside = func(_ *mdbx.OperationAccount, run func() error) error {
		alt = newImageHistoryGrant(historyDeadline, r.alias.Initial(), r.clock)
		alt.state.balance.spent = before
		origGrant := *captured.Input.Grant
		*captured.Input.Grant = *alt
		defer func() { *captured.Input.Grant = origGrant }()
		return run()
	}
	r.afterPlan = func(_ testing.TB, req *ImageCompletePlanRequestV1, _ mdbx.TreeImagePublicationV1, _ *ImageCompleteHistoryFailureV1, _ error) {
		eligible = req.Receipt.MatchesScope(&origIn)
	}
	failure, err := r.planRefused(t, false)
	assertCompletePreHoldReceiptRefusal(t, failure, err)
	logicalMDBXAssert(t, allImageChecks(alt.Spent() == before, r.alias.Spent() == before, eligible, len(r.grown) == 0), "same address grant refusal: alt=%+v orig=%+v", alt.Spent(), r.alias.Spent())
}

func testCompleteScopeBindingsOtherAccount(t *testing.T, w *historyTestWorld) {
	for _, sameAddr := range []bool{false, true} {
		name := "different_pointer"
		if sameAddr {
			name = "same_address"
		}
		t.Run(name, func(t *testing.T) {
			otherOwner := completeMust(mdbx.NewOperationReservationOwner(mdbx.MinReservationLimit))
			r := newCompleteRun(w, 1_448)
			var captured *ImageCompletePlanRequestV1
			var origIn historyInput
			var before historyBudget
			var eligible bool
			r.editPlan = func(req *ImageCompletePlanRequestV1) {
				captured, origIn, before = req, *req.Input, r.alias.Spent()
			}
			r.beside = func(_ *mdbx.OperationAccount, run func() error) error {
				return otherOwner.WithOperation(mdbx.LaneOperation, func(otherAcct *mdbx.OperationAccount) error {
					if sameAddr {
						origAcct := *captured.Input.Account
						*captured.Input.Account = *otherAcct
						defer func() { *captured.Input.Account = origAcct }()
					} else {
						origAcct := captured.Input.Account
						captured.Input.Account = otherAcct
						defer func() { captured.Input.Account = origAcct }()
					}
					return run()
				})
			}
			r.afterPlan = func(_ testing.TB, req *ImageCompletePlanRequestV1, _ mdbx.TreeImagePublicationV1, _ *ImageCompleteHistoryFailureV1, _ error) {
				eligible = req.Receipt.MatchesScope(&origIn)
			}
			failure, err := r.planRefused(t, false)
			assertCompletePreHoldReceiptRefusal(t, failure, err)
			logicalMDBXAssert(t, allImageChecks(r.alias.Spent() == before, eligible, len(r.grown) == 0), "other account %s refusal: spent=%+v", name, r.alias.Spent())
		})
	}
}

func testCompleteScopeBindingsOnePointGrant(t *testing.T, w *historyTestWorld) {
	r := newCompleteRun(w, 1_448)
	var origIn historyInput
	var before historyBudget
	var alt *ImageCompleteHistoryGrantV1
	var eligible bool
	r.editPlan = func(req *ImageCompletePlanRequestV1) {
		origIn, before = *req.Input, r.alias.Spent()
		initial := r.alias.Initial()
		initial.PointReads = before.PointReads + 1
		alt = newImageHistoryGrant(historyDeadline, initial, r.clock)
		alt.state.balance.spent = before
		req.Input.Grant = alt
	}
	r.afterPlan = func(_ testing.TB, req *ImageCompletePlanRequestV1, _ mdbx.TreeImagePublicationV1, _ *ImageCompleteHistoryFailureV1, _ error) {
		eligible = req.Receipt.MatchesScope(&origIn)
	}
	failure, err := r.planRefused(t, false)
	assertCompletePreHoldReceiptRefusal(t, failure, err)
	logicalMDBXAssert(t, allImageChecks(alt.Spent() == before, alt.Remaining().PointReads == 1, r.alias.Spent() == before, eligible, len(r.grown) == 0),
		"one-point grant refusal: alt=%+v rem=%d orig=%+v eligible=%t grown=%v", alt.Spent(), alt.Remaining().PointReads, r.alias.Spent(), eligible, r.grown)
}

func testCompleteScopeBindingsOtherAccountShortT(t *testing.T, w *historyTestWorld) {
	otherOwner := completeMust(mdbx.NewOperationReservationOwner(mdbx.MinReservationLimit))
	r := newCompleteRun(w, 1_448)
	var captured *ImageCompletePlanRequestV1
	var origIn historyInput
	var before historyBudget
	var eligible bool
	r.editPlan = func(req *ImageCompletePlanRequestV1) {
		captured, origIn, before = req, *req.Input, r.alias.Spent()
	}
	r.beside = func(_ *mdbx.OperationAccount, run func() error) error {
		return otherOwner.WithOperation(mdbx.LaneOperation, func(otherAcct *mdbx.OperationAccount) error {
			return otherAcct.WithReservation(mdbx.LaneMaxBytes-(imageHistoryTempHoldV1-1), func() error {
				origAcct := captured.Input.Account
				captured.Input.Account = otherAcct
				defer func() { captured.Input.Account = origAcct }()
				return run()
			})
		})
	}
	r.afterPlan = func(_ testing.TB, req *ImageCompletePlanRequestV1, _ mdbx.TreeImagePublicationV1, _ *ImageCompleteHistoryFailureV1, _ error) {
		eligible = req.Receipt.MatchesScope(&origIn)
	}
	failure, err := r.planRefused(t, false)
	assertCompletePreHoldReceiptRefusal(t, failure, err)
	logicalMDBXAssert(t, allImageChecks(r.alias.Spent() == before, eligible, len(r.grown) == 0),
		"other account short T refusal: spent=%+v eligible=%t grown=%v", r.alias.Spent(), eligible, r.grown)
}

func testCompleteScopeBindingsDiffAttemptShortT(t *testing.T, w *historyTestWorld) {
	r := newCompleteRun(w, 1_448)
	var origIn historyInput
	var origReceipt ImageCompleteHistoryCoverageV1
	var before historyBudget
	var eligible bool
	r.editPlan = func(req *ImageCompletePlanRequestV1) {
		origIn, origReceipt, before = *req.Input, req.Receipt, r.alias.Spent()
		req.Input.Attempt = uint64(10)
		req.Ownership = completeMust(NewImageCompleteOwnershipViewV1(req.Input.Reader, req.Input.DatabaseID, uint64(10), req.Input.ExpectedOriginal.Destination, nil, nil))
	}
	r.beside = func(account *mdbx.OperationAccount, run func() error) error {
		competitor := mdbx.LaneMaxBytes - r.held() - ImageSeedWalkResultBytesV1 - (imageHistoryTempHoldV1 - 1)
		return account.WithReservation(competitor, run)
	}
	r.afterPlan = func(_ testing.TB, _ *ImageCompletePlanRequestV1, _ mdbx.TreeImagePublicationV1, _ *ImageCompleteHistoryFailureV1, _ error) {
		eligible = origReceipt.MatchesScope(&origIn)
	}
	failure, err := r.planRefused(t, false)
	assertCompletePreHoldReceiptRefusal(t, failure, err)
	logicalMDBXAssert(t, allImageChecks(r.alias.Spent() == before, eligible, len(r.grown) == 0),
		"different attempt short T refusal: spent=%+v eligible=%t grown=%v", r.alias.Spent(), eligible, r.grown)
}

func testCompleteScopeBindings(t *testing.T) {
	w := completeBase720.world(t, 0xa6)
	costs := w.openingCosts()
	for _, tc := range []struct {
		name    string
		nilLast bool
	}{{"release_pin_only", false}, {"release_pin_beats_nil_last_key", true}} {
		t.Run(tc.name, func(t *testing.T) {
			r := newCompleteRun(w, 1_448)
			var origIn historyInput
			var before, planSpent historyBudget
			var eligible bool
			r.editPlan = func(req *ImageCompletePlanRequestV1) {
				origIn, before = *req.Input, r.alias.Spent()
				req.Input.ExpectedOriginal.Intent.Context.ReleasePinDigest = testHashByte(0x56)
				if tc.nilLast {
					req.Input.TerminalSummary.LastKey = nil
				}
			}
			r.afterPlan = func(_ testing.TB, req *ImageCompletePlanRequestV1, _ mdbx.TreeImagePublicationV1, _ *ImageCompleteHistoryFailureV1, _ error) {
				planSpent, eligible = r.alias.Spent(), req.Receipt.MatchesScope(&origIn)
			}
			failure, err := r.planRefused(t, false)
			assertHistoryLaw(t, failure, err, historyLawError(ImageCompleteFailureContradictionV1, ImageCompleteSourceExpectedFactsV1, ImageCompleteFieldReleasePinDigestV1, nil), imageHistoryLocalInvariant)
			wantSpent := historySum(before, costs[0], costs[1])
			logicalMDBXAssert(t, allImageChecks(planSpent == wantSpent, eligible, len(r.grown) == 0), "%s refusal: spent=%+v want=%+v eligible=%t grown=%v", tc.name, planSpent, wantSpent, eligible, r.grown)
		})
	}
	testCompleteScopeBindingsReplacement(t, completeEconomy, 0xa7)
	testCompleteScopeBindingsReplacement(t, completeRetainedOld, 0xa8)
	testCompleteScopeBindingsForeign(t, w)
	testCompleteOpeningRefusals(t, w)
	t.Run("ordinary_omitted_outer_then_restore", func(t *testing.T) {
		r := newCompleteRun(w, 1_448)
		var origOuter *ImageSourceIntentV1
		var before historyBudget
		var retried, replayed bool
		r.editPlan = func(req *ImageCompletePlanRequestV1) {
			origOuter, before = req.Input.OuterIntent, r.alias.Spent()
			req.Input.OuterIntent = nil
			logicalMDBXAssert(t, req.Receipt.MatchesScope(req.Input), "MatchesScope must accept omitted optional outer")
		}
		r.retryPlan = func(tb testing.TB, req *ImageCompletePlanRequestV1, firstFail *ImageCompleteHistoryFailureV1, firstErr error) (mdbx.TreeImagePublicationV1, error) {
			assertCompleteReceiptRefusal(t, firstFail, firstErr)
			wantSpent := historySum(before, costs[0], costs[1], costs[2])
			logicalMDBXAssert(tb, allImageChecks(r.alias.Spent() == wantSpent, len(r.grown) == 0, req.Receipt.MatchesScope(req.Input)), "omitted outer: spent=%+v want=%+v grown=%v", r.alias.Spent(), wantSpent, r.grown)
			req.Input.OuterIntent = origOuter
			pub, f2, err2 := PlanImageCompleteMDBX(r, req)
			logicalMDBXAssert(tb, err2 == nil && f2 == nil && !req.Receipt.MatchesScope(req.Input), "restored outer retry: %v %+v", err2, f2)
			*req.WalkOutcome.Current.Top.Node, *req.WalkOutcome.Lag.Top.Node = mdbx.TreeNodeIDV1{}, mdbx.TreeNodeIDV1{}
			req.WalkRequest, req.WalkOutcome = ImageSeedWalkConfigV1{}, ImageSeedWalkOutcomeV1{}
			retried = true
			return pub, nil
		}
		r.direct(t, func(pub mdbx.TreeImagePublicationV1, reader *mdbx.Reader) {
			logicalMDBXAssert(t, r.whole(t, pub.Replay, reader) == completeCount{1_448, 374_342}, "restored outer replay")
			replayed = true
		})
		logicalMDBXAssert(t, retried && replayed, "restored outer retry/replay did not run: %t %t", retried, replayed)
	})
}

func testCompleteOpeningRefusals(t *testing.T, w *historyTestWorld) {
	t.Run("opening_foreign_database", func(t *testing.T) {
		r := newCompleteRun(w, 1_448)
		var origIn historyInput
		var before, planSpent historyBudget
		var eligible bool
		r.editPlan = func(req *ImageCompletePlanRequestV1) {
			origIn, before = *req.Input, r.alias.Spent()
			badDB := testHashByte(0xef)
			d := req.Input.ExpectedOriginal.Destination
			d.DatabaseID = badDB
			req.Input.DatabaseID, req.Input.ExpectedOriginal.Destination = badDB, d
			req.Ownership = completeMust(NewImageCompleteOwnershipViewV1(req.Input.Reader, badDB, req.Input.Attempt, d, nil, nil))
		}
		r.afterPlan = func(_ testing.TB, req *ImageCompletePlanRequestV1, _ mdbx.TreeImagePublicationV1, _ *ImageCompleteHistoryFailureV1, _ error) {
			planSpent, eligible = r.alias.Spent(), req.Receipt.MatchesScope(&origIn)
		}
		failure, err := r.planRefused(t, false)
		assertHistoryEvidence(t, failure, err, imageHistoryRow{}, imageHistoryVerdict{imageHistoryInputContradiction, imageHistoryDatabaseID, imageHistoryLocalInvariant, ""}, nil)
		logicalMDBXAssert(t, allImageChecks(planSpent == before, eligible, len(r.grown) == 0), "opening foreign database: spent=%+v before=%+v eligible=%t grown=%v", planSpent, before, eligible, r.grown)
	})
	t.Run("opening_invalid_config", func(t *testing.T) {
		_, wantCause := (mdbx.ConfigV1{}).Encode()
		logicalMDBXAssert(t, wantCause != nil, "zero config encode returned nil")
		r := newCompleteRun(w, 1_448)
		var origIn historyInput
		var before, planSpent historyBudget
		var eligible bool
		r.editPlan = func(req *ImageCompletePlanRequestV1) {
			origIn, before = *req.Input, r.alias.Spent()
			req.Input.OpeningConfig = mdbx.ConfigV1{}
		}
		r.afterPlan = func(_ testing.TB, req *ImageCompletePlanRequestV1, _ mdbx.TreeImagePublicationV1, _ *ImageCompleteHistoryFailureV1, _ error) {
			planSpent, eligible = r.alias.Spent(), req.Receipt.MatchesScope(&origIn)
		}
		failure, err := r.planRefused(t, false)
		assertHistoryStopped(t, failure, err, imageHistoryRow{}, imageHistoryInvalidInput, wantCause)
		logicalMDBXAssert(t, allImageChecks(planSpent == before, eligible, len(r.grown) == 0), "opening invalid config: spent=%+v before=%+v eligible=%t grown=%v", planSpent, before, eligible, r.grown)
	})
}

func newCompleteBaseRootWorld(t *testing.T, tag byte, elsewhere, pinAtBase bool) *historyTestWorld {
	t.Helper()
	p1 := &historyTestWorld{entries: buildImageCompleteEntries(t, 1)}
	p1.buildPath(t, 15_840, false)
	baseHash := p1.path.baseHash
	if elsewhere {
		baseHash = p1.facts[1].Hash
	}
	w := newHistorySpecWorld(t, tag, historyWorldSpec{count: 6, profile: mdbx.StorageProfilePrunedV1, change: func(in *ImageSourceIntentV1) {
		in.Context.PinBlockHash, in.Base.BlockHash, in.Target.TipHash = p1.path.pinHash100, baseHash, p1.path.tipHash
		if pinAtBase {
			in.Context.PinHeight, in.Context.PinBlockHash = 720, p1.path.baseHash
		}
	}})
	w.facts, w.path = p1.facts, p1.path
	return w
}

func newCompleteGenesisSyntheticWorld(t *testing.T, tag byte, kind string) *historyTestWorld {
	t.Helper()
	if kind == "base_root_at_genesis" {
		return newHistorySpecWorld(t, tag, historyWorldSpec{count: 1, profile: mdbx.StorageProfilePrunedV1, foreignRoot: true, change: func(in *ImageSourceIntentV1) {
			in.Context.PinHeight, in.Context.PinBlockHash = 0, in.Base.BlockHash
		}})
	}
	base0 := completeBase0.world(t, tag+0x20)
	return newHistorySpecWorld(t, tag, historyWorldSpec{count: 1, profile: mdbx.StorageProfilePrunedV1, genesisBase: true, change: func(in *ImageSourceIntentV1) {
		f := base0.facts[0]
		completeRenonce(t, &f, true)
		in.Context.GenesisHash, in.Target.GenesisHash, in.Base.BlockHash = f.Hash, f.Hash, f.Hash
		in.Context.PinHeight, in.Context.PinBlockHash = 0, f.Hash
	}})
}

func newCompleteSyntheticWorld(t *testing.T, tag byte, kind string) *historyTestWorld {
	t.Helper()
	switch kind {
	case "base_root", "base_root_elsewhere", "base_root_pin_at_base":
		return newCompleteBaseRootWorld(t, tag, kind == "base_root_elsewhere", kind == "base_root_pin_at_base")
	case "base_hash_at_genesis", "base_root_at_genesis":
		return newCompleteGenesisSyntheticWorld(t, tag, kind)
	case "clean", "base_work":
		return completeBase720.world(t, tag)
	}
	base := completeBase720.world(t, tag+0x20)
	edits := map[string]func(*ImageSourceIntentV1){
		"base_hash": func(in *ImageSourceIntentV1) {
			f := base.facts[720]
			completeRenonce(t, &f, true)
			in.Base.BlockHash = f.Hash
		},
		"base_hash_pin_at_base": func(in *ImageSourceIntentV1) {
			f := base.facts[720]
			completeRenonce(t, &f, true)
			in.Context.PinHeight, in.Context.PinBlockHash, in.Base.BlockHash = 720, f.Hash, f.Hash
		},
		"target_work": func(in *ImageSourceIntentV1) {
			over := new(big.Int).Lsh(big.NewInt(15_840-720), 256)
			over.Add(over, big.NewInt(722))
			in.Target.CumulativeChainwork = imageCompleteWork40FromBig(over)
		},
		"base_height":   func(in *ImageSourceIntentV1) { in.Base.BlockHash = base.facts[1].Hash },
		"pin_height":    func(in *ImageSourceIntentV1) { in.Context.PinBlockHash = base.facts[1].Hash },
		"target_height": func(in *ImageSourceIntentV1) { in.Target.TipHash = base.facts[1].Hash },
	}
	return newHistorySpecWorld(t, tag, historyWorldSpec{count: 6, profile: mdbx.StorageProfilePrunedV1, change: edits[kind]})
}

type completeSyntheticCase struct {
	name       string
	world      string
	tag        byte
	bound      uint64
	baseWork   uint64
	editHeight uint64
	editHeader func(*testing.T, *ImageCompleteHeaderFactV1)
	row        imageHistoryRow
	verdict    imageHistoryVerdict
	planReads  uint64
}

func runCompleteSyntheticCase(t *testing.T, tc completeSyntheticCase) {
	t.Helper()
	w := newCompleteSyntheticWorld(t, tc.tag, tc.world)
	bound := tc.bound
	if bound == 0 {
		bound = 1_448
	}
	r := newCompleteRun(w, bound)
	if tc.baseWork != 0 {
		r.editInput = func(in *historyInput) { in.ExpectedOriginal.BaseWork = imageCompleteWork40FromUint64(tc.baseWork) }
	}
	var beforePoints uint64
	var edited, spentAfter bool
	r.editPlan = func(*ImageCompletePlanRequestV1) {
		beforePoints = r.alias.Spent().PointReads
		if tc.editHeader != nil {
			r.header = func(fact *ImageCompleteHeaderFactV1) {
				if fact.Height == tc.editHeight {
					edited = true
					tc.editHeader(t, fact)
				}
			}
		}
	}
	r.afterPlan = func(_ testing.TB, req *ImageCompletePlanRequestV1, _ mdbx.TreeImagePublicationV1, _ *ImageCompleteHistoryFailureV1, _ error) {
		spentAfter = !req.Receipt.MatchesScope(req.Input)
	}
	failure, err := r.planRefused(t, false)
	assertHistoryEvidence(t, failure, err, tc.row, tc.verdict, nil)
	gotReads := r.alias.Spent().PointReads - beforePoints
	editedOK := tc.editHeader == nil || edited
	logicalMDBXAssert(t, allImageChecks(editedOK, spentAfter, gotReads == tc.planReads, len(r.grown) == 0), "synthetic %s: edited=%t spent=%t reads=%d want=%d grown=%v", tc.name, edited, spentAfter, gotReads, tc.planReads, r.grown)
}

func testCompleteSyntheticQualification(t *testing.T) {
	baseRootVerdict := imageHistoryVerdict{imageHistoryControlDamage, imageHistoryBaseRoot, imageHistoryIntegrity, imageHistoryNonLocalizable}
	baseHashVerdict := imageHistoryVerdict{imageHistoryInputContradiction, imageHistoryBaseHash, imageHistoryLocalInvariant, ""}
	baseWorkVerdict := imageHistoryVerdict{imageHistoryInputContradiction, imageHistoryBaseWork, imageHistoryLocalInvariant, ""}
	row0, ctrl0 := imageHistoryRow{known: true, height: 0}, imageHistoryRow{known: true, height: 0, key: []byte{2}}
	row720 := imageHistoryRow{known: true, height: 720}
	ctrl720 := imageHistoryRow{known: true, height: 720, key: []byte{2}}
	ctrl1 := imageHistoryRow{known: true, height: 1, key: []byte{2}}
	for _, tc := range []completeSyntheticCase{
		{"base_hash", "base_hash", 0xb5, 0, 0, 0, nil, row720, baseHashVerdict, 3_608},
		{"base_work", "base_work", 0xb6, 0, 722, 0, nil, row720, baseWorkVerdict, 3_608},
		{"base_root", "base_root", 0xb7, 0, 0, 0, nil, ctrl720, baseRootVerdict, 3_608},
		{"target_work", "target_work", 0xb8, 0, 0, 0, nil, ctrl720, imageHistoryVerdict{imageHistoryControlDamage, imageHistoryTargetWork, imageHistoryIntegrity, imageHistoryNonLocalizable}, 3_608},
		{"base_height", "base_height", 0xb9, 0, 0, 0, nil, ctrl1, imageHistoryVerdict{imageHistoryControlDamage, imageHistoryBaseHeight, imageHistoryIntegrity, imageHistoryNonLocalizable}, 13},
		{"pin_height", "pin_height", 0xba, 0, 0, 0, nil, ctrl1, imageHistoryVerdict{imageHistoryControlDamage, imageHistoryPinHeight, imageHistoryIntegrity, imageHistoryNonLocalizable}, 13},
		{"target_height", "target_height", 0xbb, 0, 0, 0, nil, ctrl1, imageHistoryVerdict{imageHistoryControlDamage, imageHistoryTargetHeight, imageHistoryIntegrity, imageHistoryNonLocalizable}, 13},
		{"protected_header_h1", "clean", 0xbc, 0, 0, 1, func(t *testing.T, fact *ImageCompleteHeaderFactV1) { completeRenonce(t, fact, false) }, imageHistoryRow{known: true, height: 1}, imageHistoryVerdict{imageHistoryInputContradiction, imageHistoryProtectedHeader, imageHistoryLocalInvariant, ""}, 13},
		{"base_root_elsewhere", "base_root_elsewhere", 0xc5, 0, 0, 0, nil, ctrl1, baseRootVerdict, 13},
		{"base_root_before_base_work", "base_root", 0xc6, 0, 722, 0, nil, ctrl720, baseRootVerdict, 3_608},
		{"base_root_before_protected_header", "base_root", 0xc9, 0, 0, 720, func(_ *testing.T, fact *ImageCompleteHeaderFactV1) {
			fact.Height++
			fact.Hash[0] ^= 1
			fact.CumulativeChainwork = imageCompleteWork40FromUint64(2)
		}, ctrl720, baseRootVerdict, 3_608},
		{"base_work_before_target_work", "target_work", 0xc7, 0, 722, 0, nil, row720, baseWorkVerdict, 3_608},
		{"base_hash_before_base_work", "base_hash", 0xc8, 0, 722, 0, nil, row720, baseHashVerdict, 3_608},
		{"base_hash_pin_at_base", "base_hash_pin_at_base", 0xca, 1_448, 0, 0, nil, row720, baseHashVerdict, 3_608},
		{"base_root_pin_at_base", "base_root_pin_at_base", 0xcb, 1_448, 0, 0, nil, ctrl720, baseRootVerdict, 3_608},
		{"base_hash_at_genesis", "base_hash_at_genesis", 0xcc, 8, 0, 0, nil, row0, baseHashVerdict, 8},
		{"base_root_at_genesis", "base_root_at_genesis", 0xcd, 8, 0, 0, nil, ctrl0, baseRootVerdict, 8},
	} {
		t.Run("synthetic/"+tc.name, func(t *testing.T) { runCompleteSyntheticCase(t, tc) })
	}
}

func testCompleteQualificationBindings(t *testing.T) {
	w := completeBase720.world(t, 0xa9)
	t.Run("base_work_changed_after_issuance", func(t *testing.T) { testCompleteBaseWorkAfterIssuance(t, w) })
	t.Run("summary_contradictions", func(t *testing.T) { testCompleteSummaryContradictionsPreSpend(t, w) })
	t.Run("plan_bind_guards", func(t *testing.T) { testCompletePlanBindGuards(t, w) })
	testCompleteSyntheticQualification(t)
}

type completePlanBindCase struct {
	name       string
	editHeight uint64
	height     uint64
	reads      uint64
	edit       func(*testing.T, *ImageCompleteHeaderFactV1)
}

func completeRehashFact(t *testing.T, fact *ImageCompleteHeaderFactV1) {
	t.Helper()
	hash, err := Initial148BlockHash(fact.RawHeader[:])
	logicalMDBXAssert(t, err == nil, "rehash header: %v", err)
	fact.Hash = hash
}

func completePlanBindGuardCases(t *testing.T, w *historyTestWorld) []completePlanBindCase {
	t.Helper()
	target720 := new(big.Int).Div(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(720))
	var targetBytes [32]byte
	target720.FillBytes(targetBytes[:])
	blkWork, workErr := WorkFromTarget(targetBytes)
	logicalMDBXAssert(t, workErr == nil && blkWork.Cmp(big.NewInt(720)) == 0, "target work: %v %v", blkWork, workErr)
	return []completePlanBindCase{
		{"unlinked_base_header_at_h1", 1, 1, 13, func(_ *testing.T, f *ImageCompleteHeaderFactV1) {
			f.RawHeader, f.Hash, f.Parent = w.facts[720].RawHeader, w.facts[720].Hash, w.facts[720].Parent
		}},
		{"unlinked_pin_header_at_h0", 0, 0, 8, func(_ *testing.T, f *ImageCompleteHeaderFactV1) {
			f.RawHeader, f.Hash, f.Parent = w.facts[100].RawHeader, w.facts[100].Hash, w.facts[100].Parent
		}},
		{"unlinked_base_at_h720", 719, 720, 3_608, func(t *testing.T, f *ImageCompleteHeaderFactV1) { completeRenonce(t, f, true) }},
		{"genesis_hash_mismatch_at_h0", 0, 0, 8, func(t *testing.T, f *ImageCompleteHeaderFactV1) { completeRenonce(t, f, true) }},
		{"fact_height_mismatch", 1, 1, 13, func(_ *testing.T, f *ImageCompleteHeaderFactV1) { f.Height = 2 }},
		{"fact_parent_mismatch", 1, 1, 13, func(_ *testing.T, f *ImageCompleteHeaderFactV1) { f.Parent[0] ^= 1 }},
		{"pin_hash_mismatch_at_h100", 100, 100, 508, func(t *testing.T, f *ImageCompleteHeaderFactV1) { completeRenonce(t, f, true) }},
		{"zero_target_work_err", 1, 1, 13, func(t *testing.T, f *ImageCompleteHeaderFactV1) {
			clear(f.RawHeader[76:108])
			completeRehashFact(t, f)
		}},
		{"work_reaches_base_below_base", 1, 1, 13, func(t *testing.T, f *ImageCompleteHeaderFactV1) {
			copy(f.RawHeader[76:108], targetBytes[:])
			completeRehashFact(t, f)
			f.CumulativeChainwork = imageCompleteWork40FromUint64(721)
		}},
		{"cumulative_sum_mismatch", 1, 1, 13, func(_ *testing.T, f *ImageCompleteHeaderFactV1) {
			f.CumulativeChainwork = imageCompleteWork40FromUint64(3)
		}},
	}
}

func testCompletePlanBindGuards(t *testing.T, w *historyTestWorld) {
	wantVerdict := imageHistoryVerdict{imageHistoryInputContradiction, imageHistoryProtectedHeader, imageHistoryLocalInvariant, ""}
	for _, tc := range completePlanBindGuardCases(t, w) {
		t.Run(tc.name, func(t *testing.T) {
			r := newCompleteRun(w, 1_448)
			var beforePoints uint64
			var edited, spentAfter bool
			r.editPlan = func(*ImageCompletePlanRequestV1) {
				beforePoints = r.alias.Spent().PointReads
				r.header = func(fact *ImageCompleteHeaderFactV1) {
					if fact.Height == tc.editHeight {
						edited = true
						tc.edit(t, fact)
					}
				}
			}
			r.afterPlan = func(_ testing.TB, req *ImageCompletePlanRequestV1, _ mdbx.TreeImagePublicationV1, _ *ImageCompleteHistoryFailureV1, _ error) {
				spentAfter = !req.Receipt.MatchesScope(req.Input)
			}
			failure, err := r.planRefused(t, false)
			assertHistoryEvidence(t, failure, err, imageHistoryRow{known: true, height: tc.height}, wantVerdict, nil)
			gotReads := r.alias.Spent().PointReads - beforePoints
			logicalMDBXAssert(t, allImageChecks(edited, spentAfter, gotReads == tc.reads, len(r.grown) == 0), "plan bind %s: edited=%t spent=%t reads=%d want=%d grown=%v", tc.name, edited, spentAfter, gotReads, tc.reads, r.grown)
		})
	}
}

func testCompleteBaseWorkAfterIssuance(t *testing.T, w *historyTestWorld) {
	costs := w.openingCosts()
	r := newCompleteRun(w, 1_448)
	var origIn historyInput
	var before historyBudget
	var retried, replayed bool
	r.editPlan = func(req *ImageCompletePlanRequestV1) {
		origIn, before = *req.Input, r.alias.Spent()
		req.Input.ExpectedOriginal.BaseWork = imageCompleteWork40FromUint64(722)
	}
	r.retryPlan = func(tb testing.TB, req *ImageCompletePlanRequestV1, f1 *ImageCompleteHistoryFailureV1, err1 error) (mdbx.TreeImagePublicationV1, error) {
		assertCompleteReceiptRefusal(t, f1, err1)
		wantSpent := historySum(before, costs[0], costs[1], costs[2])
		logicalMDBXAssert(tb, allImageChecks(r.alias.Spent() == wantSpent, r.alias.Spent().HeaderLookups == 0, len(r.grown) == 0, req.Receipt.MatchesScope(&origIn)), "base work change: spent=%+v want=%+v grown=%v", r.alias.Spent(), wantSpent, r.grown)
		req.Input.ExpectedOriginal.BaseWork = origIn.ExpectedOriginal.BaseWork
		pub, f2, err2 := PlanImageCompleteMDBX(r, req)
		logicalMDBXAssert(tb, allImageChecks(err2 == nil, f2 == nil, !req.Receipt.MatchesScope(&origIn)), "restored base work retry: %v", err2)
		*req.WalkOutcome.Current.Top.Node, *req.WalkOutcome.Lag.Top.Node = mdbx.TreeNodeIDV1{}, mdbx.TreeNodeIDV1{}
		req.WalkRequest, req.WalkOutcome = ImageSeedWalkConfigV1{}, ImageSeedWalkOutcomeV1{}
		retried = true
		return pub, nil
	}
	r.direct(t, func(pub mdbx.TreeImagePublicationV1, reader *mdbx.Reader) {
		logicalMDBXAssert(t, r.whole(t, pub.Replay, reader) == completeCount{1_448, 374_342}, "restored base work replay")
		replayed = true
	})
	logicalMDBXAssert(t, retried && replayed, "restore retry/replay did not run: %t %t", retried, replayed)
}

func testCompleteSummaryContradictionsPreSpend(t *testing.T, w *historyTestWorld) {
	costs := w.openingCosts()
	high, ok := new(big.Int).SetString("18446747437119276092", 10)
	logicalMDBXAssert(t, allImageChecks(ok, high.Uint64() == 3_363_409_724_476), "high supply value")
	for _, tc := range []struct {
		name        string
		kind        ImageCompleteFailureKindV1
		field       ImageCompleteFieldV1
		disposition string
		edit        func(*ImageCompletePlanRequestV1)
	}{
		{"entry_count", ImageCompleteFailureContradictionV1, ImageCompleteFieldEntryCountV1, imageHistoryLocalInvariant, func(req *ImageCompletePlanRequestV1) { req.Input.TerminalSummary.EntryCount = 5 }},
		{"logical_bytes_533", ImageCompleteFailureContradictionV1, ImageCompleteFieldLogicalBytesV1, imageHistoryLocalInvariant, func(req *ImageCompletePlanRequestV1) { req.Input.TerminalSummary.LogicalBytes = 533 }},
		{"last_key_flip", ImageCompleteFailureContradictionV1, ImageCompleteFieldLastKeyV1, imageHistoryLocalInvariant, func(req *ImageCompletePlanRequestV1) {
			k := *req.Input.TerminalSummary.LastKey
			k[0] ^= 0x01
			req.Input.TerminalSummary.LastKey = &k
		}},
		{"last_key_nil", ImageCompleteFailureContradictionV1, ImageCompleteFieldLastKeyV1, imageHistoryLocalInvariant, func(req *ImageCompletePlanRequestV1) { req.Input.TerminalSummary.LastKey = nil }},
		{"frontier_leaf_digest", ImageCompleteFailureContradictionV1, ImageCompleteFieldFrontierV1, imageHistoryLocalInvariant, func(req *ImageCompletePlanRequestV1) { req.Input.TerminalSummary.Frontier.LeafDigest[0] ^= 0x01 }},
		{"frontier_levels", ImageCompleteFailureContradictionV1, ImageCompleteFieldFrontierV1, imageHistoryLocalInvariant, func(req *ImageCompletePlanRequestV1) {
			lv := slices.Clone(req.Input.TerminalSummary.Frontier.Levels)
			lv[0].Zero.Digest[0] ^= 0x01
			req.Input.TerminalSummary.Frontier.Levels = lv
		}},
		{"utxo_root", ImageCompleteFailureContradictionV1, ImageCompleteFieldExpectedRootV1, imageHistoryLocalInvariant, func(req *ImageCompletePlanRequestV1) { req.Input.TerminalSummary.UTXORoot[0] ^= 0x01 }},
		{"top_kind", ImageCompleteFailureContradictionV1, ImageCompleteFieldExpectedTopV1, imageHistoryLocalInvariant, func(req *ImageCompletePlanRequestV1) { req.Input.TerminalSummary.Top.Kind = mdbx.TreeTopLeafV1 }},
		{"top_node", ImageCompleteFailureContradictionV1, ImageCompleteFieldExpectedTopV1, imageHistoryLocalInvariant, func(req *ImageCompletePlanRequestV1) {
			n := w.entries.altBranch
			req.Input.TerminalSummary.Top.Node = &n
		}},
		{"after_base_supply_high_word", ImageCompleteFailureContradictionV1, ImageCompleteFieldAfterBaseSupplyV1, imageHistoryLocalInvariant, func(req *ImageCompletePlanRequestV1) { req.Input.TerminalSummary.AfterBaseSupply = high }},
		{"after_base_supply_nil", ImageCompleteFailureMissingQualificationV1, ImageCompleteFieldAfterBaseSupplyV1, imageHistoryRecoveryArtifact, func(req *ImageCompletePlanRequestV1) { req.Input.TerminalSummary.AfterBaseSupply = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newCompleteRun(w, 1_448)
			var origIn historyInput
			var before, planSpent historyBudget
			var eligible bool
			r.editPlan = func(req *ImageCompletePlanRequestV1) { origIn, before = *req.Input, r.alias.Spent(); tc.edit(req) }
			r.afterPlan = func(_ testing.TB, req *ImageCompletePlanRequestV1, _ mdbx.TreeImagePublicationV1, _ *ImageCompleteHistoryFailureV1, _ error) {
				planSpent, eligible = r.alias.Spent(), req.Receipt.MatchesScope(&origIn)
			}
			failure, err := r.planRefused(t, false)
			assertHistoryLaw(t, failure, err, historyLawError(tc.kind, ImageCompleteSourceTerminalSummaryV1, tc.field, nil), tc.disposition)
			wantSpent := historySum(before, costs[0], costs[1], costs[2])
			logicalMDBXAssert(t, allImageChecks(planSpent == wantSpent, eligible, len(r.grown) == 0), "%s: spent=%+v want=%+v eligible=%t grown=%v", tc.name, planSpent, wantSpent, eligible, r.grown)
		})
	}
}

func assertCompleteSpentAliasRetry(t *testing.T, r *completeRun, req *ImageCompletePlanRequestV1, alias ImageCompleteHistoryCoverageV1, wantGrown int) {
	t.Helper()
	spentBefore := r.alias.Spent()
	req.Receipt = alias
	pub, f2, err2 := PlanImageCompleteMDBX(r, req)
	logicalMDBXAssert(t, reflect.DeepEqual(pub, mdbx.TreeImagePublicationV1{}) && len(r.grown) == wantGrown, "alias retry returned %+v grown %v", pub, r.grown)
	assertCompletePreHoldReceiptRefusal(t, f2, err2)
	logicalMDBXAssert(t, r.alias.Spent() == spentBefore, "alias retry debits: %+v after %+v", r.alias.Spent(), spentBefore)
}

func testCompleteReceiptCopies(t *testing.T) {
	w := completeBase720.world(t, 0xaa)
	t.Run("changed_lag_top", func(t *testing.T) { testCompleteChangedLagTopCopy(t, w) })
	t.Run("alias_after_success", func(t *testing.T) { testCompleteAliasAfterSuccess(t, w) })
	t.Run("done_hook_repairs_lag_node", func(t *testing.T) { testCompleteDoneHookNodeRepair(t, w, ImageSeedRoleLagV1) })
	t.Run("done_hook_repairs_current_node", func(t *testing.T) { testCompleteDoneHookNodeRepair(t, w, ImageSeedRoleCurrentV1) })
	t.Run("done_hook_repairs_walk_request", func(t *testing.T) { testCompleteDoneHookWalkRequestRepair(t, w) })
}

func testCompleteChangedLagTopCopy(t *testing.T, w *historyTestWorld) {
	wantLagErr := ImageCompleteErrorV1{Kind: ImageCompleteFailureContradictionV1, Source: ImageCompleteSourceRoleVerdictV1, Field: ImageCompleteFieldVerdictTopNodeV1, Role: ImageSeedRoleLagV1}
	r := newCompleteRun(w, 1_448)
	var alias ImageCompleteHistoryCoverageV1
	var origLag mdbx.TreeNodeIDV1
	var beforePoints uint64
	var retried bool
	r.editPlan = func(req *ImageCompletePlanRequestV1) {
		alias, origLag, beforePoints = req.Receipt, *req.WalkOutcome.Lag.Top.Node, r.alias.Spent().PointReads
		*req.WalkOutcome.Lag.Top.Node = w.entries.altBranch
	}
	r.afterPlan = func(_ testing.TB, req *ImageCompletePlanRequestV1, _ mdbx.TreeImagePublicationV1, f1 *ImageCompleteHistoryFailureV1, err1 error) {
		assertHistoryLaw(t, f1, err1, wantLagErr, imageHistoryLocalInvariant)
		logicalMDBXAssert(t, r.alias.Spent().PointReads == beforePoints+4 && len(r.grown) == 0, "changed lag top read counters or grew")
		*req.WalkOutcome.Lag.Top.Node = origLag
		assertCompleteSpentAliasRetry(t, r, req, alias, 0)
		retried = true
	}
	_, _ = r.planRefused(t, false)
	logicalMDBXAssert(t, retried, "spent alias retry did not run")
}

func testCompleteAliasAfterSuccess(t *testing.T, w *historyTestWorld) {
	r := newCompleteRun(w, 1_448)
	var alias ImageCompleteHistoryCoverageV1
	r.editPlan = func(req *ImageCompletePlanRequestV1) { alias = req.Receipt }
	r.afterPlan = func(_ testing.TB, req *ImageCompletePlanRequestV1, _ mdbx.TreeImagePublicationV1, _ *ImageCompleteHistoryFailureV1, err error) {
		logicalMDBXAssert(t, err == nil && len(r.grown) == 1, "first plan call: %v grown=%v", err, r.grown)
		assertCompleteSpentAliasRetry(t, r, req, alias, 1)
		*req.WalkOutcome.Current.Top.Node, *req.WalkOutcome.Lag.Top.Node = mdbx.TreeNodeIDV1{}, mdbx.TreeNodeIDV1{}
		req.WalkRequest, req.WalkOutcome = ImageSeedWalkConfigV1{}, ImageSeedWalkOutcomeV1{}
	}
	r.direct(t, func(pub mdbx.TreeImagePublicationV1, reader *mdbx.Reader) {
		for range 2 {
			logicalMDBXAssert(t, r.whole(t, pub.Replay, reader) == completeCount{1_448, 374_342}, "replay after walk release")
		}
	})
}

func testCompleteDoneHookNodeRepair(t *testing.T, w *historyTestWorld, role ImageSeedRoleV1) {
	wantErr := ImageCompleteErrorV1{Kind: ImageCompleteFailureContradictionV1, Source: ImageCompleteSourceRoleVerdictV1, Field: ImageCompleteFieldVerdictTopNodeV1, Role: role}
	r := newCompleteRun(w, 1_448)
	var alias ImageCompleteHistoryCoverageV1
	var orig mdbx.TreeNodeIDV1
	var hookRan, retried bool
	r.editPlan = func(req *ImageCompletePlanRequestV1) {
		target := &req.WalkOutcome.Lag.Top.Node
		if role == ImageSeedRoleCurrentV1 {
			target = &req.WalkOutcome.Current.Top.Node
		}
		alias, orig = req.Receipt, **target
		node := w.entries.altBranch
		*target = &node
		r.hook = func(site string) {
			if site == "done" && !hookRan {
				hookRan = true
				node = orig
			}
		}
	}
	r.afterPlan = func(_ testing.TB, req *ImageCompletePlanRequestV1, _ mdbx.TreeImagePublicationV1, f1 *ImageCompleteHistoryFailureV1, err1 error) {
		r.hook = nil
		logicalMDBXAssert(t, hookRan, "first plan done hook did not run")
		assertHistoryLaw(t, f1, err1, wantErr, imageHistoryLocalInvariant)
		assertCompleteSpentAliasRetry(t, r, req, alias, 0)
		retried = true
	}
	_, _ = r.planRefused(t, false)
	logicalMDBXAssert(t, retried, "done hook alias retry did not run")
}

func testCompleteDoneHookWalkRequestRepair(t *testing.T, w *historyTestWorld) {
	wantErr := ImageCompleteErrorV1{Kind: ImageCompleteFailureContradictionV1, Source: ImageCompleteSourceWalkRequestV1, Field: ImageCompleteFieldWalkExpectedBytesV1, Role: 0}
	r := newCompleteRun(w, 1_448)
	var alias ImageCompleteHistoryCoverageV1
	var beforePoints uint64
	var hookRan, retried bool
	r.editPlan = func(req *ImageCompletePlanRequestV1) {
		logicalMDBXAssert(t, req.WalkRequest.Expected.LogicalBytes == 534, "walk request logical bytes = %d, want 534", req.WalkRequest.Expected.LogicalBytes)
		alias, beforePoints = req.Receipt, r.alias.Spent().PointReads
		req.WalkRequest.Expected.LogicalBytes = 533
		r.hook = func(site string) {
			if site == "done" && !hookRan {
				hookRan = true
				req.WalkRequest.Expected.LogicalBytes = 534
			}
		}
	}
	r.afterPlan = func(_ testing.TB, req *ImageCompletePlanRequestV1, _ mdbx.TreeImagePublicationV1, f1 *ImageCompleteHistoryFailureV1, err1 error) {
		r.hook = nil
		logicalMDBXAssert(t, hookRan, "first plan done hook did not run")
		assertHistoryLaw(t, f1, err1, wantErr, imageHistoryLocalInvariant)
		logicalMDBXAssert(t, allImageChecks(r.alias.Spent().PointReads == beforePoints+4, len(r.grown) == 0, !req.Receipt.MatchesScope(req.Input), !alias.MatchesScope(req.Input)),
			"done hook walk request refusal: points=%d/%d grown=%v eligible=%t/%t", r.alias.Spent().PointReads, beforePoints+4, r.grown, req.Receipt.MatchesScope(req.Input), alias.MatchesScope(req.Input))
		assertCompleteSpentAliasRetry(t, r, req, alias, 0)
		retried = true
	}
	_, _ = r.planRefused(t, false)
	logicalMDBXAssert(t, retried, "done hook walk request retry did not run")
}

func testCompleteSupplyAndMatchWork(t *testing.T) {
	w := completeBase720.world(t, 0xab)
	t.Run("two_supply_prepayments", func(t *testing.T) {
		r := completeBase720.check(t, w, completePresence{})
		hist, _ := r.coverageCost()
		plan, _ := completeBase720.planCost(r)
		nonSupply := uint64(4+1+1) + uint64(4+1+1+5+2*721+5*721+8) + completeBase720.constructor.Work
		logicalMDBXAssert(t, allImageChecks(hist.Work == 262_150, completeBase720.law.Work == 262_145, hist.Work+plan.Work-nonSupply == 524_288), "supply work check: hist=%d plan=%d", hist.Work, plan.Work)
	})
	for _, tc := range []struct {
		name       string
		hash, work uint64
	}{{"match_short_hash_1004", 1_004, 1}, {"match_short_work_0", 1_005, 0}} {
		t.Run(tc.name, func(t *testing.T) {
			r := newCompleteRun(w, 1_448)
			var beforePoints uint64
			var eligible bool
			r.editPlan = func(*ImageCompletePlanRequestV1) {
				r.leave(historySum(historyPoints(4), historyBudget{HashBytes: tc.hash, Work: tc.work}))
				beforePoints = r.alias.Spent().PointReads
			}
			r.afterPlan = func(_ testing.TB, req *ImageCompletePlanRequestV1, _ mdbx.TreeImagePublicationV1, _ *ImageCompleteHistoryFailureV1, _ error) {
				eligible = req.Receipt.MatchesScope(req.Input)
			}
			failure, err := r.planRefused(t, false)
			assertHistoryStopped(t, failure, err, imageHistoryControlRow(2), imageHistoryCapacity, nil)
			rem := r.alias.Remaining()
			logicalMDBXAssert(t, allImageChecks(rem.HashBytes == tc.hash, rem.Work == tc.work, r.alias.Spent().PointReads == beforePoints+4, eligible, len(r.grown) == 0), "match shortage %s: rem=%+v eligible=%t", tc.name, rem, eligible)
		})
	}
	t.Run("law_one_work_short_after_match", func(t *testing.T) {
		r := newCompleteRun(w, 1_448)
		var beforePoints uint64
		var spentAfter bool
		r.editPlan = func(*ImageCompletePlanRequestV1) {
			r.leave(historySum(historyPoints(4), historyBudget{HashBytes: 1_005, Work: 1}, historyBudget{HashBytes: 9_532, Comparisons: 1, Work: 262_144}))
			beforePoints = r.alias.Spent().PointReads
		}
		r.afterPlan = func(_ testing.TB, req *ImageCompletePlanRequestV1, _ mdbx.TreeImagePublicationV1, _ *ImageCompleteHistoryFailureV1, _ error) {
			spentAfter = !req.Receipt.MatchesScope(req.Input)
		}
		failure, err := r.planRefused(t, false)
		assertHistoryStopped(t, failure, err, imageHistoryControlRow(2), imageHistoryCapacity, nil)
		logicalMDBXAssert(t, allImageChecks(r.alias.Remaining().Work == 262_144, r.alias.Spent().PointReads == beforePoints+4, spentAfter, len(r.grown) == 0), "law short: rem=%+v spent=%t", r.alias.Remaining(), spentAfter)
	})
}
