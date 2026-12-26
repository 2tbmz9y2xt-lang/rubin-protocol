//go:build cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"bytes"
	"context"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"math"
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
		present completePresence
		bound   uint64
		fx      imageCompleteFixture
		want    []mdbx.TreeImageRecordV1
		failure error                                                           // first failed replay check, reported after the update joins its worker
		grown   []uint64                                                        // the requests of the constructor
		growth  func(grow func(uint64) error, bytes uint64) error               // replaces a request
		reach   func(step string)                                               // runs before the law and before the constructor
		beside  func(account *mdbx.OperationAccount, run func() error) error    // wraps both of them
		lent    func(stage *imageCompleteStage, derived ImageCompleteDerivedV1) // runs after them, before the temporary hold ends
		drop    func(in *historyInput, law *ImageCompleteInputV1)               // runs after it, before the hold of the walk ends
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

// construct reads the stored authority and runs the history check, the seed walk, the law and the constructor in one planner. This is the only place where
// these tests run them together. The stored authority, both inputs and the scope of the constructor, with the facts that they refer to, are charged until
// the account unwinds. The expected bytes in r.fx and r.want belong to the test.
func (r *completeRun) construct(t testing.TB, reader *mdbx.Reader, account *mdbx.OperationAccount, grow func(uint64) error) (publication mdbx.TreeImagePublicationV1, err error) {
	t.Helper()
	logicalMDBXAssert(t, len(r.fx.oldRaw) <= 1_461 && len(r.fx.partCPBytes) <= 771, "authority %d, checkpoint %d", len(r.fx.oldRaw), len(r.fx.partCPBytes))
	before := r.alias.Spent()
	err = r.alias.state.admit(historyPoints(1), true)
	logicalMDBXAssert(t, err == nil && r.alias.Spent() == historySum(before, historyPoints(1)), "authority read debit: %v, spent %+v after %+v", err, r.alias.Spent(), before)
	raw, present, err := reader.Get(mdbx.TreeSchemaV1DBIs()[0], []byte{2})
	logicalMDBXAssert(t, err == nil && present && bytes.Equal(raw, r.fx.oldRaw), "stored authority: %v", err)
	in, growth := r.input(reader, account), r.growth
	law := ImageCompleteInputV1{OuterIntent: in.OuterIntent, ExpectedOriginal: in.ExpectedOriginal, TerminalSummary: in.TerminalSummary, WalkRequest: r.fx.input.WalkRequest}
	law.StoredAuthority, err = mdbx.DecodeTreeAuthorityV1(raw)
	logicalMDBXAssert(t, err == nil, "decode authority: %v", err)
	request := func(bytes uint64) error {
		r.grown = append(r.grown, bytes)
		if growth != nil {
			return growth(grow, bytes)
		}
		return grow(bytes)
	}
	reach := func(step string) {
		if r.reach != nil {
			r.reach(step)
		}
	}
	receipt, failure, err := in.CheckHistoryMDBX(r)
	logicalMDBXAssert(t, err == nil && failure == nil && receipt.use != nil, "history check: %v", err)
	logicalMDBXAssert(t, law.WalkRequest.Limits == ImageSeedWalkLimitsV1{1, 65_604, 1, 186, 64, 64 << 20} && r.alias.state.admit(completeWalkCost, true) == nil, "allowance of the walk %+v", law.WalkRequest.Limits)
	err = account.WithReservation(ImageSeedWalkResultBytesV1, func() error {
		defer func() { law.WalkOutcome = ImageSeedWalkOutcomeV1{} }() // the reservation covers the outcome up to here
		law.WalkOutcome = WalkImageSeedsMDBX(r, reader, account, &law.WalkRequest)
		logicalMDBXAssert(t, law.WalkOutcome.Accepted, "seed walk: %+v", law.WalkOutcome)
		scope, err := enterImageHistory(r, &in)
		logicalMDBXAssert(t, err == nil && checkImageCompleteBound(r.bound) == nil, "scope of the constructor: %v", err)
		facts := completeFacts{}
		history := receipt.use.scope.Load()
		total := facts.add(&raw, &in, &law, &receipt, history, scope)
		logicalMDBXAssert(t, history != nil && total <= completeHoldFacts/2, "history and constructor inputs: %d bytes", total)
		facts.check(t, total, raw, &in, &law, scope)
		run := func() error {
			return scope.hold(func() error {
				reach("law")
				if err := scope.prepayCompleteLaw(law.StoredAuthority.Progress.Payload, raw); err != nil {
					return err
				}
				derived, err := DeriveImageCompleteV1(law)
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
				logicalMDBXAssert(t, reflect.DeepEqual(historyValues(in), historyValues(r.input(reader, account))), "the attempt changed its input: %+v", in)
				if r.lent != nil {
					r.lent(stage, derived)
				}
				return err
			})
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

// assertPaid requires the debits of whole attempts, each with its own history check and walk allowance, and nothing else.
func (s completeShape) assertPaid(t *testing.T, r *completeRun, attempts int) {
	t.Helper()
	history, observed := r.coverageCost()
	var want historyBudget
	var rows ImageCompleteHistoryObservedV1
	for range attempts {
		want = historySum(want, historyPoints(1), history, completeWalkCost, s.law, s.constructor)
		rows.CompletedRows += observed.CompletedRows
		rows.ObservedPulls += observed.ObservedPulls
	}
	r.assertSpent(t, want, rows)
}

// check runs one attempt with a direct pass and one whose offers a native update accepts, and requires the literal totals of s in both.
func (s completeShape) check(t *testing.T, w *historyTestWorld, present completePresence) *completeRun {
	t.Helper()
	r := newCompleteRun(w, uint64(s.records))
	r.present = present
	r.direct(t, func(publication mdbx.TreeImagePublicationV1, reader *mdbx.Reader) {
		logicalMDBXAssert(t, r.whole(t, publication.Replay, reader) == completeCount{s.records, s.bytes}, "one pass must have %d records and %d bytes", s.records, s.bytes)
	})
	s.assertPaid(t, r, 1)
	r = newCompleteRun(w, uint64(s.records))
	r.present = present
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
	}{
		{"clean", completePresence{}},
		{"quartet_header_and_evidence", completePresence{genesis, genesis, true}},
		{"existing_header_without_quartet", completePresence{headers: genesis}},
		{"evidence", completePresence{evidence: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, seeded := stored.open(t), []mdbx.Mutation(nil)
			tc.present.seed(t, w, func(rows []mdbx.Mutation) {
				seeded = rows
				store(t, w, slices.Clone(rows))
			})
			before := w.image(t)
			r := completeBase720.check(t, w, tc.present)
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
}

// testCompleteScattered stores rows at both ends of the flag vector. Heights 0 to 3 share one of its bytes, 4 to 7 the next, and each of the two has a height
// with both kinds of rows, with the header alone, with the quartet alone and with neither.
func testCompleteScattered(t *testing.T, w *historyTestWorld) {
	present := completePresence{
		quartets: map[uint64]bool{0: true, 3: true, 4: true, 6: true, 361: true, 720: true},
		headers:  map[uint64]bool{0: true, 1: true, 4: true, 5: true, 361: true, 362: true, 719: true, 720: true},
	}
	present.seed(t, w, func(rows []mdbx.Mutation) { completeStore(t, w, rows) })
	completeBase720.check(t, w, present)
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
	t.Run("owned", func(t *testing.T) {
		present := completePresence{quartets: map[uint64]bool{0: true, 2: true}, headers: map[uint64]bool{0: true, 1: true, 2: true}, evidence: true}
		testCompleteOwned(t, completeBase720.world(t, 0xa4), present, 14)
	})
	t.Run("owned_archive", func(t *testing.T) { // without flags
		testCompleteOwned(t, newCompleteSmallArchive(t, 0xa5), completePresence{evidence: true}, 13)
	})
}

// testCompleteOwned spoils the mutable authority, evidence, bindings, checkpoint, presence flags and walk tops before the walk hold ends.
// After the update it checks that the descriptor retains none of the observed backings, caller input, scope, stage, Reader, Account or request capture.
func testCompleteOwned(t *testing.T, w *historyTestWorld, present completePresence, objects int) {
	present.seed(t, w, func(rows []mdbx.Mutation) { completeStore(t, w, rows) })
	for name, passes := range map[string]int{"unused": 0, "two_passes": 2, "refused_pass": -1} {
		t.Run(name, func(t *testing.T) {
			r, gone, descriptor := newCompleteRun(w, uint64(completeRecords(w))), map[string]func() bool{}, mdbx.TreeImagePublicationV1{}
			r.present = present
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
	t.Run("zero_bound", func(t *testing.T) {
		assertHistoryRefusal(t, checkImageCompleteBound(0), imageHistoryLimits, nil)
		logicalMDBXAssert(t, checkImageCompleteBound(1) == nil && checkImageCompleteBound(math.MaxUint64) == nil, "a positive bound was refused")
	})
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
	var spent historyBudget
	r.reach = func(string) { spent = r.alias.Spent() }
	assertHistoryRefusal(t, r.refused(t), imageHistoryCapacity, nil)
	logicalMDBXAssert(t, len(r.grown) == 0 && r.alias.Spent() == spent, "a small bound requested %v bytes and spent %+v, want %+v", r.grown, r.alias.Spent(), spent)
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

// testCompletePasses runs five passes of one descriptor through its copies and requires the totals of four and of five.
func testCompletePasses(t *testing.T, s completeShape, w *historyTestWorld, present completePresence, four, five completeCount) {
	r := newCompleteRun(w, uint64(s.records))
	r.present = present
	r.direct(t, func(publication mdbx.TreeImagePublicationV1, reader *mdbx.Reader) {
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
