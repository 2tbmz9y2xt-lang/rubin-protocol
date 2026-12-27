//go:build cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

const (
	historyLaneFreeForHold      uint64 = 146_222_575
	historyLaneFreeForBody      uint64 = 9_759_265
	historyAggregateFreeForHold uint64 = 796_917_760
	historyAggregateFreeForBody uint64 = 660_454_450
)

var (
	errHistoryStop   = errors.New("history test stop before write")
	errHistoryEffect = errors.New("history test effect failure")
	errHistoryCtx    = errors.New("history test context failure")
	historyNow       = time.Date(2200, 1, 1, 0, 0, 0, 0, time.UTC) // far from the system clock, which the scope reads too
	historyDeadline  = historyNow.Add(time.Hour)
)

type (
	historyBudget = ImageCompleteHistoryBudgetV1
	historyInput  = ImageCompletePlanInputV1

	historyTestWorld struct {
		dir        string
		cfg        mdbx.ConfigV1
		dbID       [32]byte
		store      *mdbx.Store
		owner      *mdbx.OperationReservationOwner
		intent     ImageSourceIntentV1
		entries    imageCompleteEntryFixture
		path       imageCompletePathFixture
		facts      []ImageCompleteHeaderFactV1
		genesis    []byte
		large      []byte // the block at height 1, when it is not a copy of the genesis suffix
		authority  []byte
		checkpoint ImageCheckpointV1
		old        [32]byte
		planner    *mdbx.Reader // of the last attempt, kept so that no later reader can reuse its address
	}
	historyWorldSpec struct {
		count       int
		profile     mdbx.StorageProfileV1
		genesisBase bool
		large       bool
		foreignRoot bool // a base at genesis whose header commits another root than its one entry
		drained     bool // the entry is retried on a second target pair after the first one was drained
		entryOnly   bool // no entry chunk follows the empty target pair
		mode        ImageReplacementModeV1
		change      func(*ImageSourceIntentV1) // edits the intent before it is stored
	}
	// historyRun is one planner attempt with observable callbacks. It serves as its own context and source.
	historyRun struct {
		context.Context
		w                *historyTestWorld
		grant            *ImageCompleteHistoryGrantV1
		alias            ImageCompleteHistoryGrantV1
		limits           ImageCompleteHistoryLimitsV1
		incarnation      uint64
		revoked          bool
		now              time.Time
		err              error // set by end
		cancel           context.CancelFunc
		hook             func(site string)
		lookup           func() error
		header           func(*ImageCompleteHeaderFactV1) // changes the returned headers
		calls            []string
		edited           bool // the test itself changes the input during the run
		expired          bool // expire moved the deadline of the grant onto now
		lane, competitor uint64
		arm              func(run func()) // wraps the UpdateImageV1 call
	}
	historyStep struct {
		label      string
		debit, dry historyBudget
	}
	historyOp struct {
		name  string
		steps []historyStep
		run   func(s *imageHistoryScope, effect func(label string) error) error
	}
	historyFault struct {
		name  string
		apply func(*historyRun)
		kind  imageHistoryRefusalKind
		cause error
	}
	historyTokenBox   struct{ X any }
	historyValueInput struct{ *historyRun }
)

func (r *historyRun) observe(site string) {
	if !r.alias.state.mu.TryLock() {
		panic(site + " called under the grant mutex")
	}
	r.alias.state.mu.Unlock()
	r.calls = append(r.calls, site)
	if r.hook != nil {
		r.hook(site)
	}
}

func (r *historyRun) Err() error {
	r.observe("context")
	return r.err
}

func (r *historyRun) Done() <-chan struct{} {
	r.observe("done")
	return r.Context.Done()
}

func (r *historyRun) GuardCurrentV1() bool {
	r.observe("guard")
	return !r.revoked
}

func (r *historyRun) IncarnationV1() uint64 {
	r.observe("incarnation")
	return r.incarnation
}

func (r *historyRun) clock() time.Time {
	r.observe("clock")
	return r.now
}

func (r *historyRun) QualifiedHeaderAtV1(height uint64) (ImageCompleteHeaderFactV1, error) {
	defer r.observe("lookup")
	fact := r.w.facts[height&math.MaxUint32]
	fact.Height = height
	if r.header != nil {
		r.header(&fact)
	}
	if r.lookup != nil {
		return fact, r.lookup()
	}
	return fact, nil
}

func (r *historyRun) end(err error) {
	r.err = err
	r.cancel()
}

func (r *historyRun) expire() {
	r.now, r.expired = time.Now(), true
	r.alias.state.balance.deadline = r.now
}

func (r *historyRun) heal() {
	r.Context, r.cancel = context.WithCancel(context.Background())
	r.err, r.revoked, r.now, r.incarnation = nil, false, historyNow, 7
	if r.expired {
		r.alias.state.balance.deadline, r.expired = historyDeadline, false
	}
}

func historyGenerousBudget() historyBudget {
	return historyBudget{
		PointReads: 100_000, RangePages: 100_000, CursorPulls: 200_000, HeaderLookups: 10_000, BodyVisits: 10_000,
		PageBytes: 1 << 26, BodyBytes: 1 << 26, HashBytes: 1 << 26, Comparisons: 200_000, Work: 500_000,
	}
}

func historyHashBudget(hash uint64) historyBudget {
	ceilings := historyGenerousBudget()
	ceilings.HashBytes = hash
	return ceilings
}

// historyTwoPassBudget funds two passes of one operation up front.
func historyTwoPassBudget() historyBudget {
	return historySum(historyGenerousBudget(), historyGenerousBudget())
}

func historyUniformBudget(value uint64) historyBudget {
	var budget historyBudget
	for _, counter := range budget.counters() {
		*counter = value
	}
	return budget
}

func historySum(budgets ...historyBudget) historyBudget {
	var sum historyBudget
	for _, budget := range budgets {
		added := budget.counters()
		for i, counter := range sum.counters() {
			*counter += *added[i]
		}
	}
	return sum
}

func newHistoryRun(w *historyTestWorld, ceilings historyBudget) *historyRun {
	r := &historyRun{w: w, limits: ImageCompleteHistoryLimitsV1{IndexPageRows: 3, OwnerPageRows: 1, IndexPageBytes: 360, OwnerPageBytes: 48}}
	r.grant = newImageHistoryGrant(historyDeadline, ceilings, r.clock)
	r.alias = *r.grant
	r.heal()
	return r
}

// leave spends the grant down to the given remainder of generous ceilings.
func (r *historyRun) leave(remaining historyBudget) {
	left, spent := remaining.counters(), r.alias.state.balance.initial
	for i, counter := range spent.counters() {
		*counter -= *left[i]
	}
	r.alias.state.balance.spent = spent
}

func newHistoryWorld(t *testing.T, tag byte, count int, profile mdbx.StorageProfileV1, genesisBase bool) *historyTestWorld {
	t.Helper()
	return newHistorySpecWorld(t, tag, historyWorldSpec{count: count, profile: profile, genesisBase: genesisBase})
}

func newHistorySpecWorld(t *testing.T, tag byte, spec historyWorldSpec) *historyTestWorld {
	t.Helper()
	w := &historyTestWorld{
		dir:  filepath.Join(t.TempDir(), "image-tree"),
		dbID: testHashByte(tag),
		cfg:  mdbx.ConfigV1{Lower: 1 << 20, Now: 2 << 20, Upper: 256 << 20, Growth: 1 << 20, Shrink: 2 << 20, PageSize: 4096, MaxReaders: 492},
	}
	tipHeight := uint64(15_840)
	if spec.genesisBase {
		w.entries, tipHeight = buildImageCompleteGenesisEntries(t), 15_120
	} else {
		w.entries = buildImageCompleteEntries(t, spec.count)
	}
	if spec.foreignRoot {
		created := testP2PKEntry(Outpoint{Txid: testHashByte(1)}, SUITE_ID_ML_DSA_87, 10, 0, false)
		w.entries, tipHeight = buildImageCompleteEntryFixture(t, []UTXOImageEntry{created}), 15_120
	}
	w.buildPath(t, tipHeight, spec.large)
	var err error
	w.store, err = mdbx.CreateTreeV1(w.dir, w.cfg, w.dbID)
	logicalMDBXAssert(t, err == nil, "create store: %v", err)
	t.Cleanup(func() { _ = w.store.Close() })
	w.owner, err = mdbx.NewOperationReservationOwner(mdbx.MinReservationLimit)
	logicalMDBXAssert(t, err == nil, "create owner: %v", err)
	w.intent = testValidImageSourceIntent(spec.profile, spec.mode != ImageReplacementNoneV1, spec.mode)
	in, p := &w.intent, w.path
	in.DatabaseID, in.Context.ChainID, in.Target.ChainID = w.dbID, p.chainID, p.chainID
	in.Context.GenesisHash, in.Target.GenesisHash = p.genesisHash, p.genesisHash
	in.Context.ReleasePinDigest, in.Context.PinHeight, in.Context.PinBlockHash, in.Context.MinChainWork = testHashByte(0x55), 100, p.pinHash100, p.tipWork
	in.Target.TipHeight, in.Target.TipHash, in.Target.CumulativeChainwork = p.tipHeight, p.tipHash, p.tipWork
	in.Base = ImageBaseV1{Height: p.baseHeight, BlockHash: p.baseHash, UTXORoot: w.entries.root}
	if spec.change != nil {
		spec.change(in)
	}
	w.importEntries(t, spec)
	w.old = w.captureOld(t)
	return w
}

// buildPath builds the header path to tipHeight. A large path has a two-transaction block of 65537 bytes and another UTXO root at height 1.
func (w *historyTestWorld) buildPath(t *testing.T, tipHeight uint64, large bool) {
	t.Helper()
	w.path = buildImageCompletePath(t, tipHeight, w.entries.root)
	w.genesis = initial148Hex(t, initial148GenesisBlockHex)
	first, err := ParseInitial148HeaderBytes(w.genesis[:Initial148HeaderBytes])
	logicalMDBXAssert(t, err == nil && len(w.genesis) == 298 && ValidateInitial148BlockBodyCommitments(w.genesis) == nil, "genesis block: %v len=%d", err, len(w.genesis))
	raw, parent := w.genesis[:Initial148HeaderBytes], [32]byte{}
	for height := uint64(0); height <= tipHeight; height++ {
		if height > 0 {
			head := initial148BlockHead{
				version: first.Version, parent: parent, merkle: first.MerkleRoot, target: first.Target,
				root: w.entries.root, timestamp: first.Timestamp + 121*height, nonce: height,
			}
			if large && height == 1 {
				payload := bytes.Repeat([]byte{0x42}, 65_194)
				chunk := blockStepsChunk(testHashByte(0x71), 0, payload, sha3_256(payload))
				txs := [][]byte{initial148BlockCoinbase(t, chunk), chunk}
				head.merkle, head.root = initial148BlockTaggedRoot(initial148BlockTxIDs(t, txs), 0x00, 0x01), testHashByte(0x73)
				w.large = slices.Concat(initial148BlockHeaderBytes(head), []byte{2}, txs[0], txs[1])
				logicalMDBXAssert(t, len(txs[0]) == 105 && len(chunk) == 65_283 && len(w.large) == 65_537 && ValidateInitial148BlockBodyCommitments(w.large) == nil, "large block: %d+%d", len(txs[0]), len(chunk))
			}
			raw = initial148BlockHeaderBytes(head)
		}
		hash, hashErr := Initial148BlockHash(raw)
		logicalMDBXAssert(t, hashErr == nil && Initial148PowCheck(raw, first.Target) == nil, "header %d: %v", height, hashErr)
		w.facts = append(w.facts, ImageCompleteHeaderFactV1{
			Height: height, Hash: hash, Parent: parent,
			CumulativeChainwork: imageCompleteWork40FromUint64(height + 1), RawHeader: [mdbx.Initial148HeaderBytes]byte(raw),
		})
		parent = hash
	}
	base, tip := w.facts[w.path.baseHeight], w.facts[tipHeight]
	if large {
		w.path.pinHash100 = initial148Array(t, "a47892f2740a4daed9302a981c56977afc95d5a69e885d665ce7a7a7dba71035")
		w.path.baseHash = initial148Array(t, "f5f14d98e297d71e8f7b3bb629522db292a4f7ea93891c9ade9f7574bb96bbb5")
		w.path.tipHash = initial148Array(t, "16df6d64a222953a073b3163c5e2643dc18ac65e6021b8de4f9b9cdef1009fd3")
	}
	logicalMDBXAssert(t, w.facts[0].Hash == w.path.genesisHash && w.facts[100].Hash == w.path.pinHash100, "path genesis and pin")
	logicalMDBXAssert(t, base.Hash == w.path.baseHash && base.CumulativeChainwork == w.path.baseWork, "path base")
	logicalMDBXAssert(t, tip.Hash == w.path.tipHash && tip.CumulativeChainwork == w.path.tipWork, "path tip")
}

func (w *historyTestWorld) drain(t *testing.T) {
	t.Helper()
	tree := &btWorld{s: w.store, owner: w.owner}
	first := (&imageEntryWorld{store: w.store, owner: w.owner}).run(t, context.Background(), &imageEntryView{version: 5}, imageEntryOwnerConfig(&w.intent, 5, false), 0)
	logicalMDBXAssert(t, first.Err == nil && first.Truth == mdbx.CommitTruthNew && first.Session.IsValid() && first.Decision == ImageEntryDecisionFirstInstallV1, "first entry: %+v", first)
	converted := rtWholePlan(t, tree, rtWholeInput(rtEnvelope(t, tree), ReplayTargetConversionTargetLocalV1, nil), nil)
	logicalMDBXAssert(t, converted.err == nil && converted.truth == mdbx.CommitTruthNew, "conversion: %v %v", converted.truth, converted.err)
	drained, meta := rtEnvelope(t, tree), mdbx.TreeSchemaV1DBIs()[0]
	logicalMDBXAssert(t, drained.Authority.Phase == mdbx.StoragePhasePruneGCV1, "converted authority: %+v", drained)
	drained.Authority.Phase, drained.Authority.Lifecycle = mdbx.StoragePhaseNoneV1, mdbx.StorageLifecycleRecoveryRequiredV1
	drained.Authority.PendingTargetProfile, drained.Authority.Cleanup = new(w.intent.Profile), nil
	rtSet(t, tree, drained,
		mdbx.Mutation{DBI: meta, Key: btMeta(0x10, 3), BeforePresent: true, AfterKind: mdbx.AfterAbsent},
		mdbx.Mutation{DBI: meta, Key: btMeta(0x10, 4), BeforePresent: true, AfterKind: mdbx.AfterAbsent})
}

func (w *historyTestWorld) importEntries(t *testing.T, spec historyWorldSpec) {
	t.Helper()
	base := w.intent.Base
	query := UTXOImageQuery{RequestID: 9, Height: base.Height, BlockHash: base.BlockHash, Root: base.UTXORoot, ByteLimit: 2_097_152}
	raw, ok, reason := EncodeUTXOImageChunk(query, w.entries.entries, nil, nil, nil)
	logicalMDBXAssert(t, ok, "encode chunk: %s", reason)
	decision, pair := ImageEntryDecisionFirstInstallV1, [2]uint64{3, 4}
	if spec.drained {
		w.drain(t)
		decision, pair = ImageEntryDecisionRetryV1, [2]uint64{5, 6}
	}
	var entry ImageEntryOutcomeV1
	err := w.owner.WithOperation(mdbx.LaneOperation, func(account *mdbx.OperationAccount) error {
		entry = EnterImageMDBX(context.Background(), w.store, account, &imageEntryView{version: 7}, imageEntryOwnerConfig(&w.intent, 7, w.intent.Replacement))
		return nil
	})
	logicalMDBXAssert(t, err == nil && entry.Err == nil && entry.Truth == mdbx.CommitTruthNew && entry.Session.IsValid() && entry.Decision == decision, "entry: %v %+v", err, entry)
	if spec.entryOnly {
		w.checkpoint = *entry.Checkpoint
		return
	}
	cfg := ImageChunkConfigV1{
		Session: entry.Session, Choice: NewImageChunkChoiceV1(base, w.intent.Context),
		Window:   NewImageChunkWindowV1(time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC), chunkCredit()),
		Limits:   ImageChunkLimitsV1{Scratch: mdbx.LaneMaxBytes, Payload: 2_097_152, Entries: 40_000, LogicalBytes: 1 << 30, Nodes: 80_000, OldRows: 1_000, CandidateRows: 10_000, Published: 4},
		Expected: query, ReplyContext: w.intent.Context, ExpectedViewVersion: 7, Rotation: DefaultRotationProvider{},
	}
	var out ImageChunkOutcomeV1
	err = w.owner.WithOperation(mdbx.LaneOperation, func(account *mdbx.OperationAccount) error {
		out = AppendImageChunkMDBX(context.Background(), w.store, account, &imageEntryView{version: 7}, &cfg, chunkCommand, raw)
		return nil
	})
	logicalMDBXAssert(t, err == nil && out.Err == nil && out.Truth == mdbx.CommitTruthNew && out.Checkpoint != nil && !entry.Session.IsValid(), "chunk: %v %+v", err, out)
	w.checkpoint = *out.Checkpoint
	target, original := w.checkpoint.Destination, w.checkpoint.OriginalSourceIntent
	logicalMDBXAssert(t, [2]uint64{target.TargetCurrentID, target.TargetLagID} == pair && target.ActiveCurrentID == 1 && target.ActiveLagID == 2 && original.Base == base && w.checkpoint.Status == mdbx.TreeProgressPartialV1, "checkpoint identity: %+v", w.checkpoint)
	logicalMDBXAssert(t, w.checkpoint.Terminal && len(w.checkpoint.RightEdge) == 0 && reflect.DeepEqual(w.checkpoint.Frontier, w.entries.frontier), "terminal checkpoint: %+v", w.checkpoint)
}

// captureOld hashes the control, metadata, generation, header and body rows that the fresh reader of an UpdateImageV1 planner finds before it stops.
// It reads six generations and the blocks at the committed heights, the next one and 0, 1 and 720. Of a body it hashes the width and both ends.
func (w *historyTestWorld) captureOld(t *testing.T) (digest [32]byte) {
	t.Helper()
	hash := sha3.New256()
	put := func(present bool, raw []byte) {
		_, err := fmt.Fprintf(hash, "%t/%d/%s;", present, len(raw), raw)
		logicalMDBXAssert(t, err == nil, "hash stored row: %v", err)
	}
	dbis := mdbx.TreeSchemaV1DBIs()
	entered := false
	capture := func(reader *mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
		logicalMDBXAssert(t, reader != w.planner, "the capture got the reader of the attempt")
		entered = true
		get := func(rank int, key []byte) {
			value, ok, err := reader.Get(dbis[rank], key)
			logicalMDBXAssert(t, err == nil, "capture rank %d: %v", rank, err)
			put(ok, value)
		}
		for i := range byte(4) {
			get(0, []byte{i})
		}
		for generation := uint64(1); generation <= 6; generation++ {
			get(0, btMeta(0x10, generation))
			get(0, btMeta(0x11, generation))
			for _, rank := range []int{1, 2, 6, 7, 8} {
				page, err := reader.PrefixPage(dbis[rank], binary.BigEndian.AppendUint64(nil, generation), nil, 1_440, 1<<20)
				logicalMDBXAssert(t, err == nil && page.Stop == mdbx.PrefixPageExhausted, "capture page %d: %v", rank, err)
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
			get(3, block[:])
			err := reader.VisitLargeImageV1(mdbx.LargeImageSelectorV1{Kind: mdbx.LargeImageBlockBodyV1, Hash: block}, func(row mdbx.LargeImageRowV1) error {
				end := make([]byte, min(row.Length(), 65_536))
				for _, offset := range []uint64{0, row.Length() - uint64(len(end))} {
					n, err := row.ReadAt(end, offset)
					logicalMDBXAssert(t, err == nil && n == len(end), "capture body %d at %d: %v", height, offset, err)
					put(row.Present(), end)
				}
				put(true, binary.BigEndian.AppendUint64(nil, row.Length()))
				return nil
			})
			logicalMDBXAssert(t, err == nil, "capture body %d: %v", height, err)
		}
		return mdbx.TreeImagePublicationV1{}, errHistoryStop
	}
	err := w.owner.WithOperation(mdbx.LaneOperation, func(account *mdbx.OperationAccount) error {
		truth, stage, index, err := w.store.UpdateImageV1(account, capture)
		logicalMDBXAssert(t, truth == mdbx.CommitTruthOld && stage == mdbx.UpdateStagePrewrite && index == -1, "capture tuple: %v %v %d", truth, stage, index)
		return err
	})
	logicalMDBXAssert(t, entered && any(err) == any(errHistoryStop), "capture: %v entered=%t", err, entered)
	copy(digest[:], hash.Sum(nil))
	return digest
}

func (r *historyRun) input(reader *mdbx.Reader, account *mdbx.OperationAccount) historyInput {
	w := r.w
	return historyInput{
		Reader: reader, Account: account, Attempt: uint64(9), OpeningConfig: w.cfg, DatabaseID: w.dbID, OuterIntent: new(w.intent),
		ExpectedOriginal: ImageCompleteExpectedOriginalV1{Intent: w.intent, Destination: w.checkpoint.Destination, BaseWork: w.path.baseWork},
		TerminalSummary: ImageCompleteTerminalSummaryV1{
			EntryCount: w.entries.entryCount, LogicalBytes: w.entries.logicalBytes, LastKey: imageCompleteCloneKeyPtr(w.entries.lastKey),
			Frontier: imageCompleteCloneFrontier(w.entries.frontier), UTXORoot: w.entries.root, Top: imageCompleteCloneTop(w.entries.top),
			AfterBaseSupply: new(big.Int).Set(w.path.afterSupply),
		},
		Source: r, Grant: r.grant, Limits: r.limits,
	}
}

// plan enters the history scope inside a real UpdateImageV1 planner and returns the planner cause, or nil after a success.
// Handles that the test replaced are restored before the planner returns, and the store and the owner are checked for a clean abort.
// The run itself must keep the input, the scope and the bounds of the grant.
func (r *historyRun) plan(t *testing.T, edit func(*historyInput), run func(*historyInput, *imageHistoryScope) error) error {
	t.Helper()
	err := r.attempt(t, edit, run)
	r.assertClean(t)
	return err
}

// attempt is plan without a look at the store after the attempt.
func (r *historyRun) attempt(t *testing.T, edit func(*historyInput), run func(*historyInput, *imageHistoryScope) error) error {
	t.Helper()
	return r.update(t, edit, func(in *historyInput, intact func(historyInput) bool) error {
		before := r.alias.snapshot()
		scope, err := enterImageHistory(r, in)
		if err != nil {
			logicalMDBXAssert(t, scope == nil && r.alias.Spent() == before.spent && r.alias.Observed() == before.observed, "refused entry returned %p and %+v", scope, r.alias.snapshot())
			return err
		}
		entered := *scope
		err = run(in, scope)
		logicalMDBXAssert(t, reflect.DeepEqual(historyScopeValues(*scope), historyScopeValues(entered)) && intact(scope.facts) && !*scope.held, "the run changed its scope: %+v", scope)
		return err
	})
}

func (r *historyRun) update(t *testing.T, edit func(*historyInput), run func(in *historyInput, intact func(historyInput) bool) error) error {
	t.Helper()
	var result error
	planner := func(account *mdbx.OperationAccount, reader *mdbx.Reader) error {
		r.w.planner = reader
		in, saved := r.input(reader, account), *account
		before := r.alias.snapshot()
		intact := func(got historyInput) bool {
			return edit != nil || reflect.DeepEqual(historyValues(got), historyValues(r.input(reader, account)))
		}
		defer func() { // takes no grant lock, so a panic under the mutex still ends the test
			kept := *account == saved && *r.grant == r.alias && intact(in)
			*account, *r.grant = saved, r.alias
			logicalMDBXAssert(t, kept || r.edited, "the run changed its input: %+v", in)
			after, deadline := r.alias.state.balance, before.deadline
			if r.expired {
				deadline = r.now
			}
			logicalMDBXAssert(t, after.initial == before.initial && after.deadline.Equal(deadline), "the run changed its bounds")
		}()
		if edit != nil {
			edit(&in)
		}
		return run(&in, intact)
	}
	update := func(account *mdbx.OperationAccount) error {
		var truth mdbx.CommitTruth
		var stage mdbx.UpdateStage
		var index int
		var err error
		publish := func(reader *mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
			attempt := func() error { return planner(account, reader) }
			if r.lane > 0 {
				result = account.WithReservation(r.lane, attempt)
			} else {
				result = attempt()
			}
			if result != nil {
				return mdbx.TreeImagePublicationV1{}, result
			}
			return mdbx.TreeImagePublicationV1{}, errHistoryStop
		}
		call := func() { truth, stage, index, err = r.w.store.UpdateImageV1(account, publish) }
		if r.arm != nil {
			r.arm(call)
		} else {
			call()
		}
		want := result
		if want == nil {
			want = errHistoryStop
		}
		logicalMDBXAssert(t, truth == mdbx.CommitTruthOld && stage == mdbx.UpdateStagePrewrite && index == -1 && any(err) == any(want), "update tuple: %v %v %d %v", truth, stage, index, err)
		return nil
	}
	rtCharges(t, r.w.owner, r.competitor, func() {
		err := r.w.owner.WithOperation(mdbx.LaneOperation, update)
		logicalMDBXAssert(t, err == nil, "operation: %v", err)
	})
	return result
}

func (r *historyRun) assertClean(t *testing.T) {
	t.Helper()
	logicalMDBXAssert(t, r.w.captureOld(t) == r.w.old, "stored state changed")
	rtCharges(t, r.w.owner, mdbx.MinReservationLimit, func() {})
}

func historyHeld(run func(*imageHistoryScope) error) func(*historyInput, *imageHistoryScope) error {
	return func(_ *historyInput, s *imageHistoryScope) error { return s.hold(func() error { return run(s) }) }
}

func assertHistoryRefusal(t *testing.T, err error, kind imageHistoryRefusalKind, cause error) {
	t.Helper()
	refusal, ok := errors.AsType[*imageHistoryRefusal](err)
	logicalMDBXAssert(t, ok && any(refusal) == any(err) && refusal.kind == kind && any(errors.Unwrap(err)) == any(cause) && strings.Contains(err.Error(), string(kind)), "refusal = %v, want %s: %v", err, kind, cause)
}

func historyPage(rows int, stop mdbx.PrefixPageStop) mdbx.PrefixPage {
	page := mdbx.PrefixPage{Rows: make([]mdbx.PrefixRow, rows), Stop: stop}
	for i := range page.Rows {
		page.Rows[i] = mdbx.PrefixRow{Key: binary.BigEndian.AppendUint32(nil, uint32(i)), Value: []byte{byte(i)}}
	}
	return page
}

func historyBodyOp(length uint64, reads []historyStep, hash uint64) historyOp {
	windows := uint64(len(reads))
	steps := slices.Concat([]historyStep{
		{label: "visit", debit: historyBudget{PointReads: 1, BodyVisits: 1, Work: 1}},
		{label: "begin", dry: historyBudget{PointReads: windows, BodyBytes: length, HashBytes: hash, Comparisons: 1, Work: windows}},
	}, reads, []historyStep{
		{label: "bind", debit: historyBudget{Comparisons: 1}},
		{label: "validate", debit: historyBudget{HashBytes: hash}},
	})
	return historyOp{fmt.Sprintf("body_%d", length), steps, func(s *imageHistoryScope, effect func(string) error) error {
		step := func(label string) func() error { return func() error { return effect(label) } }
		return s.body(func(_ *mdbx.Reader, body *imageHistoryBody) error {
			if err := effect("visit"); err != nil {
				return err
			}
			read := func(offset, size uint64) error { return effect(fmt.Sprintf("read %d+%d", offset, size)) }
			return body.admit(length, step("begin"), read, step("bind"), step("validate"))
		})
	}}
}

// historyOps lists the operations with literal debits. dry is the part that must fit without a debit yet.
func historyOps() []historyOp {
	single := func(name string, debit historyBudget, run func(*imageHistoryScope, func() error) error) historyOp {
		return historyOp{name, []historyStep{{label: name, debit: debit}}, func(s *imageHistoryScope, effect func(string) error) error {
			return run(s, func() error { return effect(name) })
		}}
	}
	page := func(owner bool, wantRows uint32, wantBytes uint64) func(*imageHistoryScope, func() error) error {
		return func(s *imageHistoryScope, effect func() error) error {
			_, err := s.page(owner, func(reader *mdbx.Reader, rows uint32, bytes uint64) (mdbx.PrefixPage, error) {
				if reader != s.facts.Reader || rows != wantRows || bytes != wantBytes {
					return mdbx.PrefixPage{}, fmt.Errorf("page arguments: rows=%d bytes=%d", rows, bytes)
				}
				return historyPage(1, mdbx.PrefixPageRowLimit), effect()
			})
			return err
		}
	}
	return []historyOp{
		single("point", historyBudget{PointReads: 1, Comparisons: 1, Work: 1}, func(s *imageHistoryScope, effect func() error) error {
			return s.point(func(reader *mdbx.Reader) error {
				if reader != s.facts.Reader {
					return errors.New("point reader")
				}
				return effect()
			})
		}),
		{"header", []historyStep{
			{label: "lookup", debit: historyBudget{HeaderLookups: 1, Work: 1}},
			{label: "bind", debit: historyBudget{HashBytes: 148, Comparisons: 1, Work: 1}},
		}, func(s *imageHistoryScope, effect func(string) error) error {
			source, ok := s.facts.Source.(*historyRun)
			if !ok {
				return fmt.Errorf("header source: %T", s.facts.Source)
			}
			source.lookup = func() error { return effect("lookup") }
			return s.header(1<<32+3, func(fact ImageCompleteHeaderFactV1) error {
				if fact.Height != 1<<32+3 || fact.Hash == ([32]byte{}) {
					return fmt.Errorf("header fact: %+v", fact)
				}
				return effect("bind")
			})
		}},
		single("authority", historyBudget{HashBytes: 5_324, Comparisons: 1, Work: 1}, func(s *imageHistoryScope, effect func() error) error { return s.authority(771, effect) }),
		single("terminal", historyBudget{Work: 262_144}, (*imageHistoryScope).terminal),
		single("checkpoint", historyBudget{HashBytes: 763, Work: 1}, func(s *imageHistoryScope, effect func() error) error { return s.checkpoint(763, effect) }),
		single("index_page", historyBudget{RangePages: 1, CursorPulls: 4, PageBytes: 360, Work: 4}, page(false, 3, 360)),
		single("owner_page", historyBudget{RangePages: 1, CursorPulls: 2, PageBytes: 48, Work: 2}, page(true, 1, 48)),
		single("row", historyBudget{Comparisons: 1, Work: 1}, (*imageHistoryScope).row),
		historyBodyOp(298, []historyStep{{label: "read 0+298", debit: historyBudget{PointReads: 1, BodyBytes: 298, Work: 1}}}, 1_586),
		historyBodyOp(65_537, []historyStep{
			{label: "read 0+65536", debit: historyBudget{PointReads: 1, BodyBytes: 65_536, Work: 1}},
			{label: "read 65536+1", debit: historyBudget{PointReads: 1, BodyBytes: 1, Work: 1}},
		}, 740_840),
		{"unread_body", []historyStep{{label: "visit", debit: historyBudget{PointReads: 1, BodyVisits: 1, Work: 1}}}, func(s *imageHistoryScope, effect func(string) error) error {
			return s.body(func(*mdbx.Reader, *imageHistoryBody) error { return effect("visit") })
		}},
	}
}

// drive runs op once in a held scope and checks labels and committed debits at the effects themselves. fault runs inside
// the effect of step at, or not at all for a negative at.
func (r *historyRun) drive(t *testing.T, op historyOp, at int, fault func() error) (reached int, err error) {
	t.Helper()
	r.alias.state.observe(4)
	spent, observed := r.alias.Spent(), r.alias.Observed()
	r.hook = func(site string) {
		logicalMDBXAssert(t, r.alias.Spent() == spent, "%s sees the debit %+v, want %+v", site, r.alias.Spent(), spent)
	}
	defer func() { r.hook = nil }()
	var opErr error
	err = r.plan(t, nil, historyHeld(func(s *imageHistoryScope) error {
		opErr = op.run(s, func(label string) error {
			logicalMDBXAssert(t, reached < len(op.steps) && op.steps[reached].label == label, "effect %d = %s", reached, label)
			spent = historySum(spent, op.steps[reached].debit)
			logicalMDBXAssert(t, r.alias.Spent() == spent, "%s debit = %+v, want %+v", label, r.alias.Spent(), spent)
			logicalMDBXAssert(t, r.alias.Observed() == observed, "%s observed before return", label)
			reached++
			if reached-1 == at {
				if err := fault(); err != nil {
					return err
				}
			}
			pages := op.steps[reached-1].debit.RangePages
			observed.CompletedRows, observed.ObservedPulls = observed.CompletedRows+pages, observed.ObservedPulls+2*pages
			return nil
		})
		refusal, refused := errors.AsType[*imageHistoryRefusal](opErr)
		logicalMDBXAssert(t, *s.held && *s.invalid == (refused && refusal.kind == imageHistoryInvalidInput), "scope after %v: held=%t invalid=%t", opErr, *s.held, *s.invalid)
		return opErr
	}))
	logicalMDBXAssert(t, any(opErr) == any(err), "operation returned %v before the final check returned %v", opErr, err)
	logicalMDBXAssert(t, r.alias.Spent() == spent, "final debit = %+v, want %+v", r.alias.Spent(), spent)
	logicalMDBXAssert(t, r.alias.Observed() == observed, "final pages = %+v, want %+v", r.alias.Observed(), observed)
	return reached, err
}

func TestImageCompleteHistoryMDBXGrant(t *testing.T) {
	w := newHistoryWorld(t, 0x31, 6, mdbx.StorageProfilePrunedV1, false)
	for _, group := range []struct {
		name string
		run  func(*testing.T, *historyTestWorld)
	}{
		{"stored_worlds", testHistoryStoredWorlds},
		{"exact_fit", testHistoryExactFit},
		{"shortage", testHistoryShortage},
		{"next_calls", testHistoryNextCalls},
		{"pages", testHistoryPages},
		{"tariffs", testHistoryTariffs},
		{"body_handle", testHistoryBodyHandle},
		{"snapshots", testHistorySnapshots},
		{"public_grant", testHistoryPublicGrant},
		{"invalid_input", testHistoryInvalidInput},
		{"attempt_token", testHistoryAttemptToken},
		{"invalid_bounds", testHistoryInvalidBounds},
		{"entry_faults", testHistoryEntryFaults},
		{"effect_faults", testHistoryEffectFaults},
		{"observations", testHistoryObservations},
		{"every_callback", testHistoryEveryCallback},
		{"replaced_handles", testHistoryReplacedHandles},
		{"frozen_facts", testHistoryFrozenFacts},
		{"frozen_effects", testHistoryFrozenEffects},
		{"frozen_bounds", testHistoryFrozenBounds},
		{"unwind", testHistoryUnwind},
	} {
		t.Run(group.name, func(t *testing.T) { group.run(t, w) })
	}
}

func testHistoryStoredWorlds(t *testing.T, _ *historyTestWorld) {
	archiveBodies := uint64(721)
	for i, tc := range []struct {
		name                       string
		count                      int
		profile                    mdbx.StorageProfileV1
		genesisBase                bool
		bodies                     *uint64
		logical, checkpoint, baseH uint64
		supply                     int64
	}{
		{"empty", 0, mdbx.StorageProfilePrunedV1, false, nil, 0, 549, 720, 3_363_409_724_476},
		{"one_entry", 1, mdbx.StorageProfilePrunedV1, false, nil, 89, 619, 720, 3_363_409_724_476},
		{"six_entries", 6, mdbx.StorageProfilePrunedV1, false, nil, 534, 763, 720, 3_363_409_724_476},
		{"archive", 6, mdbx.StorageProfileArchiveV1, false, &archiveBodies, 534, 771, 720, 3_363_409_724_476},
		{"genesis_base", 1, mdbx.StorageProfilePrunedV1, true, nil, 89, 619, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newHistoryWorld(t, 0x41+byte(i), tc.count, tc.profile, tc.genesisBase)
			checkpoint := w.checkpoint
			checkpoint.ArchiveBodyCount = tc.bodies
			raw, err := checkpoint.Encode()
			logicalMDBXAssert(t, err == nil && w.path.baseHeight == tc.baseH && w.path.afterSupply.Int64() == tc.supply, "world: %v %+v", err, w.path)
			logicalMDBXAssert(t, uint64(len(raw)) == tc.checkpoint && w.checkpoint.LogicalBytes == tc.logical, "checkpoint: %d/%d", len(raw), w.checkpoint.LogicalBytes)
			r := newHistoryRun(w, historyGenerousBudget())
			var authority []byte
			walk := func(s *imageHistoryScope) error {
				dbis, generation := mdbx.TreeSchemaV1DBIs(), binary.BigEndian.AppendUint64(nil, w.checkpoint.Destination.ActiveCurrentID)
				page := func(rank int) func() error {
					return func() error {
						got, err := s.page(rank == 7, func(reader *mdbx.Reader, maxRows uint32, maxBytes uint64) (mdbx.PrefixPage, error) {
							return reader.PrefixPage(dbis[rank], generation, nil, maxRows, maxBytes)
						})
						logicalMDBXAssert(t, err != nil || len(got.Rows) == 0 && got.Stop == mdbx.PrefixPageExhausted, "stored rank %d page: %+v", rank, got)
						return err
					}
				}
				return imageHistorySteps(func() error {
					return s.point(func(reader *mdbx.Reader) error {
						value, ok, err := reader.Get(dbis[0], []byte{2})
						logicalMDBXAssert(t, err == nil && ok, "stored authority: %v %v", ok, err)
						authority = slices.Clone(value)
						return nil
					})
				}, func() error {
					return s.authority(uint64(len(authority)), func() error {
						_, err := mdbx.DecodeTreeAuthorityV1(authority)
						return err
					})
				}, func() error {
					return s.terminal(func() error {
						supply, err := ImageAfterBaseSupplyV1(s.facts.ExpectedOriginal.Intent.Base.Height)
						logicalMDBXAssert(t, err == nil && supply.Cmp(s.facts.TerminalSummary.AfterBaseSupply) == 0, "supply: %v %v", supply, err)
						return nil
					})
				}, func() error {
					return s.checkpoint(uint64(len(raw)), func() error { _, err := DecodeImageCheckpointV1(raw); return err })
				}, func() error {
					return s.header(tc.baseH, func(fact ImageCompleteHeaderFactV1) error {
						logicalMDBXAssert(t, fact == w.facts[tc.baseH], "base fact: %+v", fact)
						return nil
					})
				}, page(2), page(7), func() error {
					return s.body(func(_ *mdbx.Reader, body *imageHistoryBody) error {
						var raw []byte
						return body.admit(298, func() error { raw = make([]byte, 298); return nil },
							func(offset, size uint64) error { copy(raw[offset:], w.genesis[offset:offset+size]); return nil },
							func() error { return nil }, func() error { return ValidateInitial148BlockBodyCommitments(raw) })
					})
				})
			}
			logicalMDBXAssert(t, r.plan(t, nil, historyHeld(walk)) == nil, "stored walk")
			hash := 2*max(19, 121*min(288, uint64(len(authority))/34)) + uint64(len(raw)) + 148 + 1_586
			want := historyBudget{
				PointReads: 3, RangePages: 2, CursorPulls: 6, HeaderLookups: 1, BodyVisits: 1, PageBytes: 408,
				BodyBytes: 298, HashBytes: hash, Comparisons: 4, Work: 262_144 + 13,
			}
			logicalMDBXAssert(t, r.alias.Spent() == want, "walk debit = %+v, want %+v", r.alias.Spent(), want)
			logicalMDBXAssert(t, r.alias.Observed() == ImageCompleteHistoryObservedV1{0, 2}, "walk pages: %+v", r.alias.Observed())
		})
	}
}

func testHistoryExactFit(t *testing.T, w *historyTestWorld) {
	for _, op := range historyOps() {
		needsBody := op.steps[0].label == "visit"
		for _, funding := range []struct {
			name             string
			lane, competitor uint64
		}{
			{"lane", map[bool]uint64{false: historyLaneFreeForHold, true: historyLaneFreeForBody}[needsBody], 0},
			{"aggregate", 0, map[bool]uint64{false: historyAggregateFreeForHold, true: historyAggregateFreeForBody}[needsBody]},
		} {
			t.Run(op.name+"/"+funding.name, func(t *testing.T) {
				r := newHistoryRun(w, historyGenerousBudget())
				r.lane, r.competitor = funding.lane, funding.competitor
				var total historyBudget
				for _, step := range op.steps {
					total = historySum(total, step.debit)
				}
				r.leave(total)
				if funding.lane > 0 {
					r.lane++
				} else {
					r.competitor++
				}
				err := r.plan(t, nil, historyHeld(func(s *imageHistoryScope) error {
					return op.run(s, func(string) error { t.Error("unfunded effect ran"); return nil })
				}))
				assertHistoryRefusal(t, err, imageHistoryCapacity, errors.Unwrap(err))
				logicalMDBXAssert(t, mdbx.IsOperationReservationCapacity(errors.Unwrap(err)), "one byte over: %v", err)
				r.lane, r.competitor = funding.lane, funding.competitor
				reached, err := r.drive(t, op, -1, nil)
				logicalMDBXAssert(t, err == nil && reached == len(op.steps) && r.alias.Remaining() == historyBudget{}, "exact fit: %v reached=%d left=%+v", err, reached, r.alias.Remaining())
			})
		}
	}
}

func testHistoryShortage(t *testing.T, w *historyTestWorld) {
	names := reflect.TypeFor[historyBudget]()
	for _, op := range historyOps() {
		var spent, fitted historyBudget
		for i, step := range op.steps {
			before := spent
			spent = historySum(spent, step.debit)
			need := historySum(spent, step.dry)
			for c, counter := range need.counters() {
				if *counter <= *fitted.counters()[c] {
					continue
				}
				*fitted.counters()[c] = *counter
				t.Run(fmt.Sprintf("%s/%s/%s", op.name, step.label, names.Field(c).Name), func(t *testing.T) {
					r, left := newHistoryRun(w, historyUniformBudget(1<<26)), historyUniformBudget(1_000_000)
					*left.counters()[c] = *counter - 1
					r.leave(left)
					prior := r.alias.Spent()
					reached, err := r.drive(t, op, -1, nil)
					assertHistoryRefusal(t, err, imageHistoryCapacity, nil)
					logicalMDBXAssert(t, reached == i && r.alias.Spent() == historySum(prior, before), "shortage reached %d effects, want %d", reached, i)
					funded := r.funded(op)
					reached, err = r.drive(t, op, -1, nil)
					assertHistoryRefusal(t, err, imageHistoryCapacity, nil)
					logicalMDBXAssert(t, reached == funded, "repeated shortage reached %d effects, want %d", reached, funded)
				})
			}
		}
	}
	for c := range names.NumField() {
		t.Run("overflow/"+names.Field(c).Name, func(t *testing.T) {
			g, cost := newImageHistoryGrant(historyDeadline, historyUniformBudget(math.MaxUint64), time.Now), historyBudget{}
			*g.state.balance.spent.counters()[c] = math.MaxUint64
			*cost.counters()[c] = 1
			before := g.Spent()
			assertHistoryRefusal(t, g.state.admit(cost, true), imageHistoryOverflow, nil)
			logicalMDBXAssert(t, g.Spent() == before, "overflow debit: %+v", g.Spent())
			cost = historyBudget{}
			*cost.counters()[(c+1)%names.NumField()] = 1
			logicalMDBXAssert(t, g.state.admit(cost, true) == nil && g.Spent() == historySum(before, cost), "next debit after an overflow: %+v", g.Spent())
		})
	}
	t.Run("overflow/in_scope", func(t *testing.T) {
		r := newHistoryRun(w, historyUniformBudget(math.MaxUint64))
		r.alias.state.balance.spent.Work = math.MaxUint64
		reached, err := r.drive(t, historyOps()[0], -1, nil)
		assertHistoryRefusal(t, err, imageHistoryOverflow, nil)
		logicalMDBXAssert(t, reached == 0, "overflow reached %d effects", reached)
	})
	for reached, tc := range []struct {
		label string
		left  historyBudget
	}{
		{"read", historyBudget{Work: 2}}, {"bind", historyBudget{Comparisons: 1}}, {"validate", historyBudget{HashBytes: 154}},
	} {
		t.Run("spent_inside_begin/"+tc.label, func(t *testing.T) {
			r, left, steps := newHistoryRun(w, historyUniformBudget(1<<26)), historyUniformBudget(1_000), 0
			for c, counter := range tc.left.counters() {
				if *counter > 0 {
					*left.counters()[c] = *counter
				}
			}
			r.leave(left)
			var spent historyBudget
			seen := func() error { spent = r.alias.Spent(); return nil }
			step := func() error { steps++; return seen() }
			err := r.plan(t, nil, historyHeld(func(s *imageHistoryScope) error {
				err := s.body(func(_ *mdbx.Reader, body *imageHistoryBody) error {
					begin := func() error { return s.authority(0, seen) }
					return body.admit(170, begin, func(uint64, uint64) error { return step() }, step, step)
				})
				assertHistoryRefusal(t, err, imageHistoryCapacity, nil)
				logicalMDBXAssert(t, steps == reached && r.alias.Spent() == spent, "body ran %d steps, want %d, debit %+v, want %+v", steps, reached, r.alias.Spent(), spent)
				return s.checkpoint(5, seen)
			}))
			if reached == 0 {
				assertHistoryRefusal(t, err, imageHistoryCapacity, nil)
				err = nil
			}
			logicalMDBXAssert(t, err == nil && r.alias.Spent() == spent, "operation after the refused step: %v %+v", err, r.alias.Spent())
		})
	}
	t.Run("first_counter_decides", func(t *testing.T) {
		g := newImageHistoryGrant(historyDeadline, historyUniformBudget(math.MaxUint64), time.Now)
		g.state.balance.initial.PointReads, g.state.balance.spent.Work = 1, math.MaxUint64
		assertHistoryRefusal(t, g.state.admit(historyBudget{PointReads: 2, Work: 1}, true), imageHistoryCapacity, nil)
		assertHistoryRefusal(t, g.state.admit(historyBudget{PointReads: 1, Work: 1}, true), imageHistoryOverflow, nil)
	})
}

// funded counts the leading steps of op that the remaining balance covers.
func (r *historyRun) funded(op historyOp) int {
	left, spent := r.alias.Remaining(), historyBudget{}
	for i, step := range op.steps {
		spent = historySum(spent, step.debit)
		need := historySum(spent, step.dry)
		for c, counter := range need.counters() {
			if *counter > *left.counters()[c] {
				return i
			}
		}
	}
	return len(op.steps)
}

// testHistoryNextCalls makes the next call on the same scope after a refused hold, body frame, debit and body length.
func testHistoryNextCalls(t *testing.T, w *historyTestWorld) {
	r, effects, left := newHistoryRun(w, historyUniformBudget(1_000)), 0, historyUniformBudget(100)
	left.HashBytes = 37
	r.leave(left)
	prior := r.alias.Spent()
	effect := func() error { effects++; return nil }
	visit := func(*mdbx.Reader, *imageHistoryBody) error { return effect() }
	err := r.plan(t, nil, func(in *historyInput, s *imageHistoryScope) error {
		short := func(free uint64, run func() error) {
			err := in.Account.WithReservation(free+1, run)
			assertHistoryRefusal(t, err, imageHistoryCapacity, errors.Unwrap(err))
			logicalMDBXAssert(t, mdbx.IsOperationReservationCapacity(errors.Unwrap(err)), "reservation cause: %v", err)
		}
		short(historyLaneFreeForHold, func() error { return s.hold(effect) })
		assertHistoryRefusal(t, s.row(effect), imageHistoryInvalidInput, nil)
		return s.hold(func() error {
			short(historyLaneFreeForBody, func() error { return s.body(visit) })
			assertHistoryRefusal(t, s.authority(0, effect), imageHistoryCapacity, nil)
			err := s.body(func(_ *mdbx.Reader, body *imageHistoryBody) error { return body.admit(0, effect, nil, nil, nil) })
			assertHistoryRefusal(t, err, imageHistoryLimits, nil)
			logicalMDBXAssert(t, effects == 0, "refused calls ran %d effects", effects)
			return imageHistorySteps(func() error { return s.row(effect) }, func() error { return s.body(visit) })
		})
	})
	want := historySum(prior, historyBudget{PointReads: 2, BodyVisits: 2, Comparisons: 1, Work: 3})
	logicalMDBXAssert(t, err == nil && effects == 2 && r.alias.Spent() == want, "next calls: %v effects=%d spent=%+v", err, effects, r.alias.Spent())
}

func testHistoryPages(t *testing.T, w *historyTestWorld) {
	r := newHistoryRun(w, historyGenerousBudget())
	r.limits = ImageCompleteHistoryLimitsV1{IndexPageRows: 1_440, OwnerPageRows: 1_440, IndexPageBytes: 4_194_304, OwnerPageBytes: 4_194_304}
	pages := []mdbx.PrefixPage{
		historyPage(0, mdbx.PrefixPageExhausted), historyPage(1_440, mdbx.PrefixPageRowLimit), historyPage(2, mdbx.PrefixPageByteLimit),
	}
	observed, charged := ImageCompleteHistoryObservedV1{}, historyBudget{}
	err := r.plan(t, nil, historyHeld(func(s *imageHistoryScope) error {
		for i, want := range pages {
			charged = historySum(charged, historyBudget{RangePages: 1, CursorPulls: 1_441, PageBytes: 4_194_304, Work: 1_441})
			got, err := s.page(i == 1, func(_ *mdbx.Reader, rows uint32, size uint64) (mdbx.PrefixPage, error) {
				logicalMDBXAssert(t, r.alias.Spent() == charged && r.alias.Observed() == observed && rows == 1_440 && size == 4_194_304, "page %d at entry: %d rows, %d bytes, %+v %+v", i, rows, size, r.alias.Spent(), r.alias.Observed())
				return want, nil
			})
			observed.CompletedRows += uint64(len(want.Rows))
			observed.ObservedPulls += uint64(len(want.Rows)) + 1
			logicalMDBXAssert(t, err == nil && reflect.DeepEqual(got, want) && r.alias.Observed() == observed, "page %d: %v %+v", i, err, r.alias.Observed())
		}
		page, err := s.page(false, func(*mdbx.Reader, uint32, uint64) (mdbx.PrefixPage, error) {
			return historyPage(1, 1), errHistoryEffect
		})
		logicalMDBXAssert(t, any(err) == any(errHistoryEffect) && len(page.Rows) == 0 && r.alias.Observed() == observed, "failed page: %v %+v", err, r.alias.Observed())
		page, err = s.page(true, func(*mdbx.Reader, uint32, uint64) (mdbx.PrefixPage, error) { return historyPage(1_500, 1), nil })
		assertHistoryRefusal(t, err, imageHistoryInvalidInput, nil)
		logicalMDBXAssert(t, len(page.Rows) == 0 && r.alias.Observed() == observed, "oversized page: %+v", r.alias.Observed())
		page, err = s.page(true, func(*mdbx.Reader, uint32, uint64) (mdbx.PrefixPage, error) {
			r.revoked = true
			return historyPage(2, 1), nil
		})
		logicalMDBXAssert(t, len(page.Rows) == 0 && r.alias.Observed() == ImageCompleteHistoryObservedV1{1_444, 1_448}, "revoked page: %+v", r.alias.Observed())
		return err
	}))
	assertHistoryRefusal(t, err, imageHistoryStaleGuard, nil)
	logicalMDBXAssert(t, observed == ImageCompleteHistoryObservedV1{1_442, 1_445} && r.alias.Spent().RangePages == 6, "pages: %+v", observed)
	r = newHistoryRun(w, historyGenerousBudget())
	err = r.plan(t, nil, historyHeld(func(s *imageHistoryScope) error {
		_, err := s.page(false, func(*mdbx.Reader, uint32, uint64) (mdbx.PrefixPage, error) { return historyPage(4, 1), nil })
		return err
	}))
	assertHistoryRefusal(t, err, imageHistoryInvalidInput, nil)
	want := historyBudget{RangePages: 1, CursorPulls: 4, PageBytes: 360, Work: 4}
	logicalMDBXAssert(t, r.alias.Observed() == ImageCompleteHistoryObservedV1{} && r.alias.Spent() == want, "page above its row limit: %+v %+v", r.alias.Observed(), r.alias.Spent())
}

func testHistoryTariffs(t *testing.T, w *historyTestWorld) {
	r := newHistoryRun(w, historyUniformBudget(math.MaxUint64))
	run := func(op historyOp) {
		var total historyBudget
		for _, step := range op.steps {
			total = historySum(total, step.debit)
		}
		r.leave(total)
		reached, err := r.drive(t, op, -1, nil)
		logicalMDBXAssert(t, err == nil && reached == len(op.steps) && r.alias.Remaining() == historyBudget{}, "%s: %v reached=%d", op.name, err, reached)
	}
	for _, tc := range [][2]uint64{{0, 38}, {33, 38}, {34, 242}, {771, 5_324}, {9_791, 69_454}, {9_792, 69_696}, {1 << 20, 69_696}, {34 << 32, 69_696}} {
		step := historyStep{label: fmt.Sprintf("authority %d", tc[0]), debit: historyBudget{HashBytes: tc[1], Comparisons: 1, Work: 1}}
		run(historyOp{step.label, []historyStep{step}, func(s *imageHistoryScope, effect func(string) error) error {
			return s.authority(tc[0], func() error { return effect(step.label) })
		}})
	}
	for _, tc := range [][3]uint64{{1, 0, 1}, {169, 0, 1}, {170, 154, 1}, {190, 194, 1}, {298, 1_586, 1}, {65_536, 740_838, 1}, {65_537, 740_840, 2}, {68_000_157, 770_666_552, 1_038}} {
		var reads []historyStep
		for offset := uint64(0); offset < tc[0]; offset += 65_536 {
			size := min(65_536, tc[0]-offset)
			reads = append(reads, historyStep{label: fmt.Sprintf("read %d+%d", offset, size), debit: historyBudget{PointReads: 1, BodyBytes: size, Work: 1}})
		}
		logicalMDBXAssert(t, uint64(len(reads)) == tc[2], "body %d windows: %d", tc[0], len(reads))
		run(historyBodyOp(tc[0], reads, tc[1]))
	}
	for _, left := range []uint64{153, 154} {
		short := newHistoryRun(w, historyGenerousBudget())
		remaining := historyUniformBudget(10_000)
		remaining.HashBytes = left
		short.leave(remaining)
		reached, err := short.drive(t, historyBodyOp(170, []historyStep{{label: "read 0+170", debit: historyBudget{PointReads: 1, BodyBytes: 170, Work: 1}}}, 154), -1, nil)
		if left == 154 {
			logicalMDBXAssert(t, err == nil && reached == 5 && short.alias.Remaining().HashBytes == 0, "170 bytes with 154: %v %d", err, reached)
			continue
		}
		assertHistoryRefusal(t, err, imageHistoryCapacity, nil)
		logicalMDBXAssert(t, reached == 1 && short.alias.Remaining().HashBytes == 153, "170 bytes with 153 reached %d effects", reached)
	}
}

func testHistoryBodyHandle(t *testing.T, w *historyTestWorld) {
	r, effects := newHistoryRun(w, historyGenerousBudget()), 0
	effect := func() error { effects++; return nil }
	admit := func(body *imageHistoryBody, length uint64) error {
		before := r.alias.Spent()
		err := body.admit(length, effect, func(uint64, uint64) error { return effect() }, effect, effect)
		logicalMDBXAssert(t, err == nil || r.alias.Spent() == before, "refused admission debit: %+v, want %+v", r.alias.Spent(), before)
		return err
	}
	absorb := func(run func() error) {
		defer func() { logicalMDBXAssert(t, recover() == any(errHistoryEffect), "panic was not raised") }()
		logicalMDBXAssert(t, run() == nil, "panicking call returned")
	}
	var detached imageHistoryScope
	var escaped *imageHistoryBody
	err := r.plan(t, nil, func(in *historyInput, s *imageHistoryScope) error {
		for _, op := range historyOps() {
			run := func() error { return op.run(s, func(string) error { return effect() }) }
			assertHistoryRefusal(t, run(), imageHistoryInvalidInput, nil)
			assertHistoryRefusal(t, run(), imageHistoryInvalidInput, nil)
		}
		err := in.Account.WithReservation(mdbx.LaneMaxBytes, func() error {
			return s.body(func(*mdbx.Reader, *imageHistoryBody) error { return effect() })
		})
		assertHistoryRefusal(t, err, imageHistoryInvalidInput, nil)
		err = s.hold(func() error {
			assertHistoryRefusal(t, s.hold(effect), imageHistoryInvalidInput, nil)
			detached = *s
			for _, length := range []uint64{0, 68_000_158, 1<<32 + 1} {
				err := s.body(func(_ *mdbx.Reader, body *imageHistoryBody) error {
					err := admit(body, length)
					assertHistoryRefusal(t, admit(body, 1), imageHistoryInvalidInput, nil)
					return err
				})
				assertHistoryRefusal(t, err, imageHistoryLimits, nil)
			}
			logicalMDBXAssert(t, effects == 0, "refused calls ran %d effects", effects)
			err := s.body(func(reader *mdbx.Reader, body *imageHistoryBody) error {
				copied := *body
				err := in.Account.WithReservation(historyLaneFreeForBody+1, effect)
				logicalMDBXAssert(t, mdbx.IsOperationReservationCapacity(err) && effects == 0, "reservation beside the hold and the frame: %v", err)
				logicalMDBXAssert(t, reader == in.Reader && admit(body, 1) == nil && effects == 4, "first admission ran %d effects", effects)
				assertHistoryRefusal(t, admit(body, 1), imageHistoryInvalidInput, nil)
				assertHistoryRefusal(t, admit(&copied, 1), imageHistoryInvalidInput, nil)
				return nil
			})
			logicalMDBXAssert(t, err == nil, "single admission: %v", err)
			err = s.body(func(_ *mdbx.Reader, body *imageHistoryBody) error {
				again := func() error {
					assertHistoryRefusal(t, admit(body, 1), imageHistoryInvalidInput, nil)
					return errHistoryEffect
				}
				logicalMDBXAssert(t, any(body.admit(1, again, nil, nil, nil)) == any(errHistoryEffect), "nested admission changed the effect error")
				return again()
			})
			logicalMDBXAssert(t, any(err) == any(errHistoryEffect) && effects == 4, "repeated admission: %v effects=%d", err, effects)
			err = s.body(func(_ *mdbx.Reader, body *imageHistoryBody) error { escaped = new(*body); return nil })
			logicalMDBXAssert(t, err == nil, "unused body: %v", err)
			assertHistoryRefusal(t, admit(escaped, 1), imageHistoryInvalidInput, nil)
			absorb(func() error {
				return s.body(func(_ *mdbx.Reader, body *imageHistoryBody) error { escaped = new(*body); panic(errHistoryEffect) })
			})
			assertHistoryRefusal(t, admit(escaped, 1), imageHistoryInvalidInput, nil)
			return in.Account.WithReservation(historyLaneFreeForHold, effect)
		})
		logicalMDBXAssert(t, err == nil && effects == 5, "held calls: %v effects=%d", err, effects)
		assertHistoryRefusal(t, admit(escaped, 1), imageHistoryInvalidInput, nil)
		assertHistoryRefusal(t, s.row(effect), imageHistoryInvalidInput, nil)
		assertHistoryRefusal(t, detached.row(effect), imageHistoryInvalidInput, nil)
		absorb(func() error { return s.hold(func() error { panic(errHistoryEffect) }) })
		assertHistoryRefusal(t, s.row(effect), imageHistoryInvalidInput, nil)
		return in.Account.WithReservation(mdbx.LaneMaxBytes, effect)
	})
	logicalMDBXAssert(t, err == nil && effects == 6, "released holds: %v effects=%d", err, effects)
}

func testHistorySnapshots(t *testing.T, w *historyTestWorld) {
	ceilings := historyGenerousBudget()
	r := newHistoryRun(w, ceilings)
	op := historyOps()[5]
	for i := range uint64(2) {
		logicalMDBXAssert(t, r.alias.Observed() == ImageCompleteHistoryObservedV1{5 * i, 7 * i}, "observed before pass %d: %+v", i, r.alias.Observed())
		_, err := r.drive(t, op, -1, nil)
		spent, left := historyBudget{RangePages: i + 1, CursorPulls: 4 * (i + 1), PageBytes: 360 * (i + 1), Work: 4 * (i + 1)}, r.alias.Remaining()
		logicalMDBXAssert(t, err == nil && r.alias.Spent() == spent && historySum(left, spent) == ceilings, "pass %d: %v %+v %+v", i, err, spent, left)
		logicalMDBXAssert(t, r.alias.Initial() == ceilings && r.alias.Deadline().Equal(historyDeadline), "pass %d changed the original bounds", i)
		logicalMDBXAssert(t, r.alias.Observed() == ImageCompleteHistoryObservedV1{5 * (i + 1), 7 * (i + 1)}, "observed after pass %d: %+v", i, r.alias.Observed())
	}
	r.now = historyDeadline
	assertHistoryRefusal(t, r.plan(t, nil, historyNoRun(t)), imageHistoryCanceled, context.DeadlineExceeded)
	for _, g := range []*ImageCompleteHistoryGrantV1{nil, {}} {
		logicalMDBXAssert(t, g.Initial() == historyBudget{} && g.Spent() == historyBudget{} && g.Remaining() == historyBudget{} && g.Deadline().IsZero() && g.Observed() == ImageCompleteHistoryObservedV1{}, "empty grant snapshots")
	}
	testHistorySharedBalance(t)
}

// testHistoryPublicGrant checks the bounds and the system clock of the public constructor and runs one operation on its grant.
func testHistoryPublicGrant(t *testing.T, w *historyTestWorld) {
	var distinct historyBudget
	for i, counter := range distinct.counters() {
		*counter = uint64(i)
	}
	expiry := time.Now().Add(time.Hour)
	public := NewImageCompleteHistoryGrantV1(expiry, distinct)
	before, read, after := time.Now(), public.state.clock(), time.Now()
	logicalMDBXAssert(t, public.Initial() == distinct && public.Deadline().Equal(expiry), "public bounds: %+v %v", public.Initial(), public.Deadline())
	logicalMDBXAssert(t, !read.Before(before) && !read.After(after), "public clock %v outside %v to %v", read, before, after)
	public = NewImageCompleteHistoryGrantV1(expiry, historyGenerousBudget())
	r := newHistoryRun(w, historyBudget{})
	*r.grant, r.alias = *public, *public
	_, err := r.drive(t, historyOps()[5], -1, nil)
	logicalMDBXAssert(t, err == nil, "system clock grant: %v", err)
}

// testHistorySharedBalance debits copies of one grant from several goroutines past its ceilings and compares their snapshots.
// A single processor rarely interleaves them inside an update.
func testHistorySharedBalance(t *testing.T) {
	const funded = 50_000
	g := newImageHistoryGrant(historyDeadline, historyUniformBudget(funded), time.Now)
	var admitted atomic.Uint64
	var workers sync.WaitGroup
	for range 4 {
		alias := *g
		workers.Go(func() {
			for range funded / 2 {
				if alias.state.admit(historyUniformBudget(1), true) == nil {
					admitted.Add(1)
					alias.state.observe(1)
				}
				spent, seen := alias.Spent(), alias.Observed()
				if spent != historyUniformBudget(spent.Work) || seen.ObservedPulls != 2*seen.CompletedRows {
					t.Errorf("torn snapshot: %+v %+v", spent, seen)
					return
				}
			}
		})
	}
	done := make(chan struct{})
	go func() { workers.Wait(); close(done) }()
	logicalMDBXAssert(t, waitImageEntryDone(t, done, "concurrent debits"), "concurrent debits did not finish")
	want := ImageCompleteHistoryObservedV1{funded, 2 * funded}
	logicalMDBXAssert(t, admitted.Load() == funded && g.Remaining() == historyBudget{} && g.Observed() == want, "shared balance: admitted=%d left=%+v observed=%+v", admitted.Load(), g.Remaining(), g.Observed())
}

// assertUntouched requires a refusal before the first context call, guard observation, debit or hold, then uses the grant again.
func (r *historyRun) assertUntouched(t *testing.T, err error, kind imageHistoryRefusalKind) {
	t.Helper()
	assertHistoryRefusal(t, err, kind, nil)
	logicalMDBXAssert(t, len(r.calls) == 0 && r.alias.Spent() == historyBudget{}, "refused entry called %v and spent %+v", r.calls, r.alias.Spent())
	r.assertUsable(t, historyOps()[0])
}

func historyNoRun(t *testing.T) func(*historyInput, *imageHistoryScope) error {
	return func(*historyInput, *imageHistoryScope) error {
		t.Error("refused entry returned a scope")
		return nil
	}
}

func testHistoryInvalidInput(t *testing.T, w *historyTestWorld) {
	var typedNil *historyRun
	var noContext context.Context
	for _, tc := range []struct {
		name string
		edit func(*historyInput)
	}{
		{"nil_reader", func(in *historyInput) { in.Reader, in.Limits = nil, ImageCompleteHistoryLimitsV1{} }},
		{"nil_account", func(in *historyInput) { in.Account = nil }},
		{"zero_account", func(in *historyInput) { in.Account = new(mdbx.OperationAccount) }},
		{"nil_source", func(in *historyInput) { in.Source = nil }},
		{"typed_nil_source", func(in *historyInput) { in.Source = typedNil }},
		{"nil_grant", func(in *historyInput) { in.Grant = nil }},
		{"zero_grant", func(in *historyInput) { in.Grant = new(ImageCompleteHistoryGrantV1) }},
		{"tree_account", func(in *historyInput) {
			err := w.owner.WithOperation(mdbx.TreeOperation, func(account *mdbx.OperationAccount) error { in.Account = account; return nil })
			logicalMDBXAssert(t, err == nil, "tree operation: %v", err)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newHistoryRun(w, historyGenerousBudget())
			r.assertUntouched(t, r.plan(t, tc.edit, historyNoRun(t)), imageHistoryInvalidInput)
		})
	}
	for name, enter := range map[string]func(*historyRun, *historyInput) (*imageHistoryScope, error){
		"nil_context": func(_ *historyRun, in *historyInput) (*imageHistoryScope, error) {
			return enterImageHistory(noContext, in)
		},
		"typed_nil_context": func(_ *historyRun, in *historyInput) (*imageHistoryScope, error) {
			return enterImageHistory(typedNil, in)
		},
		"nil_input": func(r *historyRun, _ *historyInput) (*imageHistoryScope, error) { return enterImageHistory(r, nil) },
	} {
		t.Run(name, func(t *testing.T) {
			r := newHistoryRun(w, historyGenerousBudget())
			err := r.plan(t, nil, func(in *historyInput, _ *imageHistoryScope) error {
				r.calls = nil
				_, err := enter(r, in)
				return err
			})
			r.assertUntouched(t, err, imageHistoryInvalidInput)
		})
	}
	t.Run("value_handles", func(t *testing.T) {
		r := newHistoryRun(w, historyGenerousBudget())
		err := r.plan(t, func(in *historyInput) { in.Source = historyValueInput{r} }, func(in *historyInput, _ *imageHistoryScope) error {
			_, err := enterImageHistory(historyValueInput{r}, in)
			return err
		})
		logicalMDBXAssert(t, err == nil, "value handles: %v", err)
		for _, empty := range []any{nil, (*int)(nil), (func())(nil), map[int]int(nil), []int(nil), (chan int)(nil)} {
			logicalMDBXAssert(t, !imageHistoryPresent(empty), "%T reported present", empty)
		}
	})
	t.Run("closed_account", func(t *testing.T) {
		r, probe := newHistoryRun(w, historyGenerousBudget()), error(nil)
		err := r.plan(t, func(in *historyInput) {
			err := w.owner.WithOperation(mdbx.LaneOperation, func(account *mdbx.OperationAccount) error { in.Account = account; return nil })
			logicalMDBXAssert(t, err == nil, "closed operation: %v", err)
			probe = in.Account.WithReservation(1, func() error { return nil })
		}, historyHeld(func(*imageHistoryScope) error { t.Error("closed account ran an effect"); return nil }))
		logicalMDBXAssert(t, probe != nil, "closed account accepted a reservation")
		assertHistoryRefusal(t, err, imageHistoryInvalidInput, probe)
		logicalMDBXAssert(t, r.alias.Spent() == historyBudget{}, "closed account spent %+v", r.alias.Spent())
		r.assertUsable(t, historyOps()[0])
	})
}

func testHistoryAttemptToken(t *testing.T, w *historyTestWorld) {
	type box = historyTokenBox
	bad := struct {
		n int
		_ [0][1]func()
	}{n: 1}
	good := struct {
		n int
		_ [0][1]int
	}{n: 1}
	for _, tc := range []struct {
		name  string
		token any
		ok    bool
	}{
		{"empty_func_array", bad, false},
		{"wrapped_empty_func_array", box{bad}, false},
		{"array_wrapped_empty_func_array", [1]any{bad}, false},
		{"slice", []byte{1}, false},
		{"wrapped_slice", box{[]byte{1}}, false},
		{"second_element_slice", [2]any{1, []byte{1}}, false},
		{"nil", nil, false},
		{"typed_nil", (*int)(nil), false},
		{"zero", 0, false},
		{"zero_struct", box{}, false},
		{"nan", math.NaN(), false},
		{"wrapped_nan", box{math.NaN()}, false},
		{"empty_int_array", good, true},
		{"wrapped_empty_int_array", box{good}, true},
		{"nil_second_element", [2]any{1, nil}, true},
		{"pointer", new(int), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, entered := newHistoryRun(w, historyGenerousBudget()), false
			err := r.plan(t, func(in *historyInput) { in.Attempt = tc.token }, func(*historyInput, *imageHistoryScope) error { entered = true; return nil })
			logicalMDBXAssert(t, entered == tc.ok, "token accepted = %t, want %t", entered, tc.ok)
			if !tc.ok {
				r.assertUntouched(t, err, imageHistoryInvalidInput)
				return
			}
			logicalMDBXAssert(t, err == nil, "accepted token: %v", err)
		})
	}
	for i := range 10 {
		token := [10]any{}
		token[i] = []byte{1}
		logicalMDBXAssert(t, !validImageHistoryAttempt(token), "slice accepted at element %d", i)
	}
}

func testHistoryInvalidBounds(t *testing.T, w *historyTestWorld) {
	names := reflect.TypeFor[historyBudget]()
	for c := range names.NumField() {
		t.Run("zero_"+names.Field(c).Name, func(t *testing.T) {
			r, ceilings := newHistoryRun(w, historyGenerousBudget()), historyGenerousBudget()
			*ceilings.counters()[c] = 0
			err := r.plan(t, func(in *historyInput) { in.Grant = newImageHistoryGrant(historyDeadline, ceilings, r.clock) }, historyNoRun(t))
			r.assertUntouched(t, err, imageHistoryLimits)
		})
	}
	limits := func(edit func(*ImageCompleteHistoryLimitsV1)) func(*historyInput) {
		return func(in *historyInput) { edit(&in.Limits) }
	}
	for _, tc := range []struct {
		name string
		edit func(*historyInput)
		ok   bool
	}{
		{"zero_deadline", func(in *historyInput) {
			in.Grant = newImageHistoryGrant(time.Time{}, historyGenerousBudget(), time.Now)
		}, false},
		{"index_rows_0", limits(func(l *ImageCompleteHistoryLimitsV1) { l.IndexPageRows = 0 }), false},
		{"index_rows_1441", limits(func(l *ImageCompleteHistoryLimitsV1) { l.IndexPageRows = 1_441 }), false},
		{"owner_rows_0", limits(func(l *ImageCompleteHistoryLimitsV1) { l.OwnerPageRows = 0 }), false},
		{"owner_rows_1441", limits(func(l *ImageCompleteHistoryLimitsV1) { l.OwnerPageRows = 1_441 }), false},
		{"index_bytes_119", limits(func(l *ImageCompleteHistoryLimitsV1) { l.IndexPageBytes = 119 }), false},
		{"index_bytes_4194305", limits(func(l *ImageCompleteHistoryLimitsV1) { l.IndexPageBytes = 4_194_305 }), false},
		{"owner_bytes_47", limits(func(l *ImageCompleteHistoryLimitsV1) { l.OwnerPageBytes = 47 }), false},
		{"owner_bytes_4194305", limits(func(l *ImageCompleteHistoryLimitsV1) { l.OwnerPageBytes = 4_194_305 }), false},
		{"minimum", limits(func(l *ImageCompleteHistoryLimitsV1) { *l = ImageCompleteHistoryLimitsV1{1, 1, 120, 48} }), true},
		{"maximum", limits(func(l *ImageCompleteHistoryLimitsV1) {
			*l = ImageCompleteHistoryLimitsV1{1_440, 1_440, 4_194_304, 4_194_304}
		}), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, entered := newHistoryRun(w, historyGenerousBudget()), false
			err := r.plan(t, tc.edit, func(*historyInput, *imageHistoryScope) error { entered = true; return nil })
			logicalMDBXAssert(t, entered == tc.ok, "bounds accepted = %t, want %t", entered, tc.ok)
			if !tc.ok {
				r.assertUntouched(t, err, imageHistoryLimits)
			}
		})
	}
}

// replace zeroes the caller's grant.
func (r *historyRun) replace() { *r.grant, r.edited = ImageCompleteHistoryGrantV1{}, true }

func historyFaults() []historyFault {
	return []historyFault{
		{"canceled", func(r *historyRun) { r.end(context.Canceled) }, imageHistoryCanceled, context.Canceled},
		{"context_error", func(r *historyRun) { r.end(errHistoryCtx) }, imageHistoryCanceled, errHistoryCtx},
		{"canceled_and_revoked", func(r *historyRun) { r.end(context.Canceled); r.revoked = true }, imageHistoryCanceled, context.Canceled},
		{"deadline_equality", (*historyRun).expire, imageHistoryCanceled, context.DeadlineExceeded},
		{"revoked", func(r *historyRun) { r.revoked = true }, imageHistoryStaleGuard, nil},
		{"incarnation", func(r *historyRun) { r.incarnation = 6 }, imageHistoryStaleGuard, nil},
		{"replaced_grant", (*historyRun).replace, imageHistoryInvalidInput, nil},
		{"revoked_at_deadline", func(r *historyRun) { r.expire(); r.revoked = true }, imageHistoryStaleGuard, nil},
		{"replaced_at_deadline", func(r *historyRun) { r.expire(); r.replace() }, imageHistoryCanceled, context.DeadlineExceeded},
	}
}

func testHistoryEntryFaults(t *testing.T, w *historyTestWorld) {
	// The first five faults are refused before a zero incarnation is.
	for _, fault := range append(historyFaults()[:5], historyFault{"live", func(*historyRun) {}, imageHistoryInvalidInput, nil}) {
		t.Run("zero_incarnation/"+fault.name, func(t *testing.T) {
			r := newHistoryRun(w, historyGenerousBudget())
			fault.apply(r)
			r.incarnation = 0
			assertHistoryRefusal(t, r.plan(t, nil, historyNoRun(t)), fault.kind, fault.cause)
			r.assertUsable(t, historyOps()[0])
		})
	}
	t.Run("past_deadline", func(t *testing.T) {
		r := newHistoryRun(w, historyGenerousBudget())
		*r.grant = *NewImageCompleteHistoryGrantV1(time.Now().Add(-time.Hour), historyGenerousBudget())
		r.alias = *r.grant
		assertHistoryRefusal(t, r.plan(t, nil, historyNoRun(t)), imageHistoryCanceled, context.DeadlineExceeded)
	})
	t.Run("one_tick_left", func(t *testing.T) {
		r := newHistoryRun(w, historyGenerousBudget())
		r.now = historyDeadline.Add(-1)
		_, err := r.drive(t, historyOps()[0], -1, nil)
		logicalMDBXAssert(t, err == nil, "tick before the deadline: %v", err)
	})
	for _, fault := range historyFaults() {
		t.Run("entry/"+fault.name, func(t *testing.T) {
			r := newHistoryRun(w, historyGenerousBudget())
			armed := false
			r.hook = func(site string) {
				if site == "context" && !armed {
					armed = true
					fault.apply(r)
				}
			}
			assertHistoryRefusal(t, r.plan(t, nil, historyNoRun(t)), fault.kind, fault.cause)
			logicalMDBXAssert(t, r.alias.Spent() == historyBudget{}, "entry spent %+v", r.alias.Spent())
		})
		t.Run("before_hold/"+fault.name, func(t *testing.T) {
			r := newHistoryRun(w, historyGenerousBudget())
			r.lane = mdbx.LaneMaxBytes
			err := r.plan(t, nil, func(_ *historyInput, s *imageHistoryScope) error {
				fault.apply(r)
				return s.hold(func() error { t.Error("faulted hold ran"); return nil })
			})
			assertHistoryRefusal(t, err, fault.kind, fault.cause)
		})
	}
}

func testHistoryEffectFaults(t *testing.T, w *historyTestWorld) {
	for _, op := range historyOps() {
		for at, step := range op.steps {
			for _, fault := range historyFaults() {
				t.Run(op.name+"/"+step.label+"/"+fault.name, func(t *testing.T) {
					r := newHistoryRun(w, historyTwoPassBudget())
					reached, err := r.drive(t, op, at, func() error { fault.apply(r); return nil })
					assertHistoryRefusal(t, err, fault.kind, fault.cause)
					logicalMDBXAssert(t, reached == at+1, "effects after the fault: %d", reached-at-1)
					r.assertUnwound(t, op, at)
				})
			}
			for _, final := range []string{"hold", "later_check"} {
				t.Run(op.name+"/"+step.label+"/dropped_refusal/"+final, func(t *testing.T) {
					r, reached := newHistoryRun(w, historyGenerousBudget()), 0
					err := r.plan(t, nil, func(_ *historyInput, s *imageHistoryScope) error {
						err := s.hold(func() error {
							_ = op.run(s, func(string) error {
								if reached++; reached-1 != at {
									return nil
								}
								r.replace()
								assertHistoryRefusal(t, s.live(), imageHistoryInvalidInput, nil)
								*r.grant = r.alias
								return errHistoryEffect
							})
							if final == "hold" {
								return nil
							}
							return errHistoryEffect
						})
						if final == "hold" {
							return err
						}
						return s.live()
					})
					assertHistoryRefusal(t, err, imageHistoryInvalidInput, nil)
				})
			}
		}
	}
	t.Run("before_body_frame", func(t *testing.T) {
		r := newHistoryRun(w, historyGenerousBudget())
		r.lane = historyLaneFreeForHold
		err := r.plan(t, nil, historyHeld(func(s *imageHistoryScope) error {
			r.revoked = true
			return s.body(func(*mdbx.Reader, *imageHistoryBody) error { t.Error("revoked body ran"); return nil })
		}))
		assertHistoryRefusal(t, err, imageHistoryStaleGuard, nil)
	})
	t.Run("between_body_frame_checks", func(t *testing.T) {
		r, late := newHistoryRun(w, historyGenerousBudget()), false
		err := r.plan(t, nil, historyHeld(func(s *imageHistoryScope) error {
			r.hook = func(site string) {
				late = late || site == "clock"
				r.revoked = r.revoked || late && site == "incarnation"
			}
			return s.body(func(*mdbx.Reader, *imageHistoryBody) error { t.Error("revoked body ran"); return nil })
		}))
		assertHistoryRefusal(t, err, imageHistoryStaleGuard, nil)
		logicalMDBXAssert(t, r.revoked && r.alias.Spent() == historyBudget{}, "revoked=%t spent=%+v", r.revoked, r.alias.Spent())
	})
}

// testHistoryObservations injects one fault, starting at one callback of the check, at the listed stages and requires that check to refuse.
// Site "any" is the first context or guard call of that check, and a "late_" site is the first such call after its clock call.
func testHistoryObservations(t *testing.T, w *historyTestWorld) {
	type observation struct {
		site string
		historyFault
	}
	cancel, revoke := func(r *historyRun) { r.end(context.Canceled) }, func(r *historyRun) { r.revoked = true }
	late := func(r *historyRun) { r.expire(); cancel(r) }
	advance, replace := func(r *historyRun) { r.incarnation++ }, (*historyRun).replace
	cases := []observation{
		{"clock", historyFault{"clock_revokes", revoke, imageHistoryStaleGuard, nil}},
		{"clock", historyFault{"clock_changes_incarnation", advance, imageHistoryStaleGuard, nil}},
		{"clock", historyFault{"clock_cancels", cancel, imageHistoryCanceled, context.Canceled}},
		{"guard", historyFault{"guard_cancels", cancel, imageHistoryCanceled, context.Canceled}},
		{"guard", historyFault{"guard_reaches_deadline", (*historyRun).expire, imageHistoryCanceled, context.DeadlineExceeded}},
		{"guard", historyFault{"guard_cancels_at_deadline", late, imageHistoryCanceled, context.Canceled}},
		{"clock", historyFault{"clock_cancels_revokes_and_replaces", func(r *historyRun) { cancel(r); revoke(r); replace(r) }, imageHistoryCanceled, context.Canceled}},
		{"guard", historyFault{"revoked_from_context_to_clock_at_deadline", func(r *historyRun) {
			r.now, r.hook = historyDeadline, func(site string) {
				if r.revoked = r.revoked || site == "context"; site == "clock" {
					r.revoked, r.hook = false, nil
				}
			}
		}, imageHistoryCanceled, context.DeadlineExceeded}},
		{"late_context", historyFault{"late_context_revokes_and_replaces", func(r *historyRun) { revoke(r); replace(r) }, imageHistoryStaleGuard, nil}},
		{"late_context", historyFault{"late_context_revokes", revoke, imageHistoryStaleGuard, nil}},
		{"late_context", historyFault{"late_context_changes_incarnation", advance, imageHistoryStaleGuard, nil}},
		{"late_guard", historyFault{"late_guard_replaces", replace, imageHistoryInvalidInput, nil}},
		{"late_incarnation", historyFault{"late_incarnation_replaces", replace, imageHistoryInvalidInput, nil}},
		{"late_incarnation", historyFault{"late_incarnation_cancels_at_deadline", late, imageHistoryCanceled, context.Canceled}},
	}
	for _, fault := range historyFaults() {
		cases = append(cases, observation{"any", fault})
	}
	for _, tc := range cases {
		for at, stage := range []string{"entry", "before_hold", "before_effect", "before_frame", "after_effect", "after_release"} {
			t.Run(tc.name+"/"+stage, func(t *testing.T) { testHistoryObservation(t, w, tc.site, tc.historyFault, at, stage) })
		}
	}
}

func testHistoryObservation(t *testing.T, w *historyTestWorld, site string, fault historyFault, at int, stage string) {
	r, armed, runs, effects := newHistoryRun(w, historyTwoPassBudget()), stage == "entry", 0, 0
	site, late := strings.CutPrefix(site, "late_")
	var account *mdbx.OperationAccount
	r.hook = func(called string) {
		if !armed {
			return
		}
		late = late && called != "clock"
		if late || site != called && (site != "any" || called == "done" || called == "incarnation") {
			return
		}
		armed = false
		if stage == "after_release" {
			err := account.WithReservation(mdbx.LaneMaxBytes, func() error { return nil })
			logicalMDBXAssert(t, err == nil, "hold still live at the observation: %v", err)
		}
		fault.apply(r)
	}
	if stage == "before_frame" {
		r.lane = historyLaneFreeForHold
	}
	r.leave(historyGenerousBudget())
	prior := r.alias.Spent()
	effect := func() error { effects++; armed = stage == "after_effect"; return nil }
	visit := func(*mdbx.Reader, *imageHistoryBody) error { return effect() }
	err := r.plan(t, nil, func(in *historyInput, s *imageHistoryScope) error {
		logicalMDBXAssert(t, stage != "entry", "refused entry returned a scope")
		account, armed = in.Account, stage == "before_hold"
		err := s.hold(func() error {
			runs++
			armed = stage == "before_effect" || stage == "before_frame"
			call := func() error { return s.row(effect) }
			if stage == "before_frame" {
				call = func() error { return s.body(visit) }
			}
			err := call()
			if stage != "after_release" {
				assertHistoryRefusal(t, err, fault.kind, fault.cause)
				assertHistoryRefusal(t, call(), fault.kind, fault.cause)
			}
			armed = stage == "after_release"
			return err
		})
		if stage == "before_hold" {
			assertHistoryRefusal(t, s.row(effect), imageHistoryInvalidInput, nil)
			assertHistoryRefusal(t, s.body(visit), imageHistoryInvalidInput, nil)
			assertHistoryRefusal(t, s.hold(effect), fault.kind, fault.cause)
		}
		return err
	})
	assertHistoryRefusal(t, err, fault.kind, fault.cause)
	want := historySum(prior, historyBudget{Comparisons: uint64(effects), Work: uint64(effects)})
	logicalMDBXAssert(t, !armed && runs == min(1, at/2) && effects == at/4 && r.alias.Spent() == want, "runs=%d effects=%d spent=%+v", runs, effects, r.alias.Spent())
	r.assertUsable(t, historyOps()[0])
}

// testHistoryEveryCallback applies one fault at each callback in turn and requires that neither an effect nor success follows it.
func testHistoryEveryCallback(t *testing.T, w *historyTestWorld) {
	for _, tc := range []struct {
		historyFault
		unseen string // no fault at these calls: the last one of a check is passive
	}{
		{historyFault{"revoked", func(r *historyRun) { r.revoked = true }, imageHistoryStaleGuard, nil}, "incarnation"},
		{historyFault{"canceled", func(r *historyRun) { r.end(context.Canceled) }, imageHistoryCanceled, context.Canceled}, ""},
		{historyFault{"deadline", (*historyRun).expire, imageHistoryCanceled, context.DeadlineExceeded}, ""},
		{historyFault{"replaced", (*historyRun).replace, imageHistoryInvalidInput, nil}, ""},
	} {
		for _, op := range historyOps() {
			t.Run(tc.name+"/"+op.name, func(t *testing.T) {
				for at, reached := 0, true; reached; at++ {
					r, calls, applied := newHistoryRun(w, historyGenerousBudget()), 0, false
					r.hook = func(site string) {
						if calls++; calls == at+1 && site != tc.unseen {
							applied = true
							tc.apply(r)
						}
					}
					err := r.plan(t, nil, historyHeld(func(s *imageHistoryScope) error {
						return op.run(s, func(label string) error {
							logicalMDBXAssert(t, !applied, "%s ran after callback %d", label, at)
							return nil
						})
					}))
					if reached = calls > at; applied {
						assertHistoryRefusal(t, err, tc.kind, tc.cause)
						continue
					}
					logicalMDBXAssert(t, err == nil, "without a fault: %v", err)
				}
			})
		}
	}
}

// testHistoryReplacedHandles replaces one handle inside a callback and requires the scope to stay refused after its restoration.
func testHistoryReplacedHandles(t *testing.T, w *historyTestWorld) {
	for _, replacement := range []string{"lane_value", "tree_value", "zero_account_value", "fresh_grant_value", "zero_grant_value", "reader_field", "account_field", "grant_field", "zero_input"} {
		for _, site := range []string{"context", "guard", "incarnation", "clock"} {
			for _, stage := range []string{"entry", "before_hold", "before_frame", "before_effect", "after_release"} {
				t.Run(replacement+"/"+site+"/"+stage, func(t *testing.T) { testHistoryReplacedHandle(t, w, replacement, site, stage) })
			}
		}
	}
}

func testHistoryReplacedHandle(t *testing.T, w *historyTestWorld, replacement, site, stage string) {
	r, fresh := newHistoryRun(w, historyGenerousBudget()), newImageHistoryGrant(historyDeadline, historyGenerousBudget(), func() time.Time { return historyNow })
	kind := mdbx.LaneOperation
	if replacement == "tree_value" {
		kind = mdbx.TreeOperation
	}
	entered, effects := false, 0
	r.edited = true
	withOtherHistoryAccount(t, kind, func(_ *mdbx.OperationReservationOwner, other *mdbx.OperationAccount) {
		var in *historyInput
		armed := false
		r.hook = func(at string) {
			if !armed || at != site {
				return
			}
			armed = false
			switch replacement {
			case "lane_value", "tree_value":
				*in.Account = *other
			case "zero_account_value":
				*in.Account = mdbx.OperationAccount{}
			case "fresh_grant_value":
				*in.Grant = *fresh
			case "zero_grant_value":
				*in.Grant = ImageCompleteHistoryGrantV1{}
			case "reader_field":
				in.Reader = new(mdbx.Reader)
			case "account_field":
				in.Account = new(*in.Account)
			case "grant_field":
				in.Grant = new(*in.Grant)
			case "zero_input":
				*in = historyInput{}
			}
		}
		effect := func() error { effects++; return nil }
		err := r.plan(t, func(edited *historyInput) { in, armed = edited, stage == "entry" }, func(_ *historyInput, s *imageHistoryScope) error {
			entered = true
			original, account, detached := *in, *in.Account, *s
			refuse := func(run func(func() error) error) error {
				armed = stage != "after_release"
				err := run(effect)
				logicalMDBXAssert(t, effects == 0 && !armed, "replacement was followed by %d effects", effects)
				assertHistoryRefusal(t, err, imageHistoryInvalidInput, nil)
				*in, *original.Account, *original.Grant = original, account, r.alias
				assertHistoryRefusal(t, s.hold(effect), imageHistoryInvalidInput, nil)
				assertHistoryRefusal(t, run(effect), imageHistoryInvalidInput, nil)
				assertHistoryRefusal(t, detached.live(), imageHistoryInvalidInput, nil)
				return err
			}
			if stage == "before_hold" {
				return refuse(s.hold)
			}
			if stage == "after_release" {
				return refuse(func(func() error) error { return s.hold(func() error { armed = true; return nil }) })
			}
			if stage == "before_frame" {
				visited := func(run func() error) error {
					return s.body(func(*mdbx.Reader, *imageHistoryBody) error { return run() })
				}
				return s.hold(func() error { return refuse(visited) })
			}
			return s.hold(func() error { return refuse(s.row) })
		})
		assertHistoryRefusal(t, err, imageHistoryInvalidInput, nil)
	})
	logicalMDBXAssert(t, entered == (stage != "entry") && effects == 0 && r.alias.Spent() == historyBudget{} && fresh.Spent() == historyBudget{}, "replacement: effects=%d spent=%+v fresh=%+v", effects, r.alias.Spent(), fresh.Spent())
}

// historyAtFirstCall runs change at the first call of site, enters the scope and returns its frozen facts.
func historyAtFirstCall(t *testing.T, w *historyTestWorld, first string, edit, change func(*historyInput)) (facts historyInput) {
	t.Helper()
	r, called := newHistoryRun(w, historyGenerousBudget()), false
	var in *historyInput
	r.hook = func(site string) {
		if site == first && !called {
			called = true
			change(in)
		}
	}
	err := r.plan(t, func(edited *historyInput) {
		in = edited
		if edit != nil {
			edit(in)
		}
	}, historyHeld(func(s *imageHistoryScope) error {
		return s.row(func() error { facts = s.facts; return nil })
	}))
	logicalMDBXAssert(t, err == nil && called, "frozen entry: %v called=%t", err, called)
	return facts
}

func testHistoryFrozenFacts(t *testing.T, w *historyTestWorld) {
	invalidKey, invalidNode := [36]byte{0xff}, mdbx.TreeNodeIDV1{Kind: 9}
	for _, tc := range []struct {
		name   string
		change func(*historyInput)
	}{
		{"config", func(in *historyInput) { in.OpeningConfig.PageSize++ }},
		{"database", func(in *historyInput) { in.DatabaseID[0]++ }},
		{"attempt", func(in *historyInput) { in.Attempt = uint64(10) }},
		{"limits", func(in *historyInput) { in.Limits.IndexPageRows++ }},
		{"expected", func(in *historyInput) { in.ExpectedOriginal.BaseWork[39]++ }},
		{"outer_intent", func(in *historyInput) { in.OuterIntent.Base.Height++ }},
		{"outer_intent_handle", func(in *historyInput) { in.OuterIntent = nil }},
		{"entry_count", func(in *historyInput) { in.TerminalSummary.EntryCount++ }},
		{"logical_bytes", func(in *historyInput) { in.TerminalSummary.LogicalBytes++ }},
		{"top_kind", func(in *historyInput) { in.TerminalSummary.Top.Kind++ }},
		{"root", func(in *historyInput) { in.TerminalSummary.UTXORoot[0]++ }},
		{"last_key", func(in *historyInput) { *in.TerminalSummary.LastKey = invalidKey }},
		{"top_node", func(in *historyInput) { *in.TerminalSummary.Top.Node = invalidNode }},
		{"leaf_digest", func(in *historyInput) { in.TerminalSummary.Frontier.LeafDigest[0]++ }},
		{"level", func(in *historyInput) { in.TerminalSummary.Frontier.Levels[0].Depth = 999 }},
		{"supply", func(in *historyInput) { in.TerminalSummary.AfterBaseSupply.SetInt64(-1) }},
	} {
		for _, site := range []string{"done", "incarnation", "context"} {
			t.Run(tc.name+"/"+site+"/changed", func(t *testing.T) {
				var original historyInput
				facts := historyAtFirstCall(t, w, site, func(in *historyInput) { original = historyDetachedInput(w, in) }, tc.change)
				logicalMDBXAssert(t, reflect.DeepEqual(historyValues(facts), historyValues(original)), "facts followed the caller:\n%+v\n%+v", facts, original)
			})
			t.Run(tc.name+"/"+site+"/repaired", func(t *testing.T) {
				var changed historyInput
				facts := historyAtFirstCall(t, w, site, func(in *historyInput) {
					changed = historyDetachedInput(w, in)
					tc.change(&changed)
					tc.change(in)
				}, func(in *historyInput) { historyRepair(w, in) })
				logicalMDBXAssert(t, reflect.DeepEqual(historyValues(facts), historyValues(changed)), "repaired facts reached the scope:\n%+v\n%+v", facts, changed)
			})
		}
	}
}

// testHistoryFrozenEffects clears the caller's limits and source after entry and requires the effects to use the captured ones.
func testHistoryFrozenEffects(t *testing.T, w *historyTestWorld) {
	r, ops, effects, spent := newHistoryRun(w, historyGenerousBudget()), historyOps(), 0, historyBudget{}
	err := r.plan(t, nil, func(in *historyInput, s *imageHistoryScope) error {
		in.Limits, in.Source, r.edited = ImageCompleteHistoryLimitsV1{}, nil, true
		return s.hold(func() error {
			for _, op := range []historyOp{ops[1], ops[5], ops[6]} {
				for _, step := range op.steps {
					spent = historySum(spent, step.debit)
				}
				if err := op.run(s, func(string) error { effects++; return nil }); err != nil {
					return err
				}
			}
			return nil
		})
	})
	logicalMDBXAssert(t, err == nil && effects == 4 && r.alias.Spent() == spent, "frozen effects: %v effects=%d spent=%+v", err, effects, r.alias.Spent())
}

// historyValues lists the fields of in for DeepEqual, with the supply as text because equal integers can differ in representation.
func historyValues(in historyInput) []any {
	supply := in.TerminalSummary.AfterBaseSupply.String()
	in.TerminalSummary.AfterBaseSupply = nil
	return []any{
		in.Reader, in.Account, in.Attempt, in.OpeningConfig, in.DatabaseID, in.OuterIntent,
		in.ExpectedOriginal, in.TerminalSummary, supply, in.Source, in.Grant, in.Limits,
	}
}

func historyScopeValues(s imageHistoryScope) []any {
	return append(historyValues(s.facts), s.ctx, s.caller, s.account, s.grant, s.done, s.incarnation, s.held, s.invalid)
}

// historyDetachedInput rebuilds the original input with its own nested facts and the handles of in.
func historyDetachedInput(w *historyTestWorld, in *historyInput) historyInput {
	detached := newHistoryRun(w, historyGenerousBudget()).input(in.Reader, in.Account)
	detached.Source, detached.Grant = in.Source, in.Grant
	return detached
}

// historyRepair restores the original facts of in, writing through the nested pointers that in still holds.
func historyRepair(w *historyTestWorld, in *historyInput) {
	clean := historyDetachedInput(w, in)
	if in.OuterIntent != nil {
		*in.OuterIntent = *clean.OuterIntent
	}
	held, original := &in.TerminalSummary, clean.TerminalSummary
	*held.LastKey, *held.Top.Node = *original.LastKey, *original.Top.Node
	copy(held.Frontier.Levels, original.Frontier.Levels)
	held.AfterBaseSupply.Set(original.AfterBaseSupply)
	*in = clean
}

func testHistoryFrozenBounds(t *testing.T, w *historyTestWorld) {
	for _, tc := range [][2]int{{0, 0}, {288, 288}, {289, 289}, {1_000, 289}} {
		t.Run(fmt.Sprintf("levels_%d", tc[0]), func(t *testing.T) {
			levels := make([]ImageFrontierLevelV1, tc[0])
			for i := range levels {
				levels[i].Depth = uint16(i)
			}
			facts := historyAtFirstCall(t, w, "context", func(in *historyInput) { in.TerminalSummary.Frontier.Levels = levels }, func(*historyInput) { clear(levels) })
			got := facts.TerminalSummary.Frontier.Levels
			logicalMDBXAssert(t, len(got) == tc[1] && cap(got) <= 2*tc[1], "frozen levels len=%d cap=%d, want %d", len(got), cap(got), tc[1])
			for i := range got {
				logicalMDBXAssert(t, got[i].Depth == uint16(i), "level %d = %d", i, got[i].Depth)
			}
		})
	}
	power := func(bits uint) *big.Int { return new(big.Int).Lsh(big.NewInt(1), bits) }
	above64 := new(big.Int).Add(power(64), big.NewInt(3_363_409_724_476))
	logicalMDBXAssert(t, above64.String() == "18446747437119276092", "supply above 64 bits: %v", above64)
	for _, tc := range []struct {
		name         string
		supply, want *big.Int
	}{
		{"zero", big.NewInt(0), big.NewInt(0)},
		{"above_64_bits", above64, new(big.Int).Set(above64)},
		{"maximum", new(big.Int).Sub(power(128), big.NewInt(1)), new(big.Int).Sub(power(128), big.NewInt(1))},
		{"minus_one", big.NewInt(-1), big.NewInt(-1)},
		{"minus_five", big.NewInt(-5), big.NewInt(-1)},
		{"large_negative", new(big.Int).Neg(power(200)), big.NewInt(-1)},
		{"above_maximum", power(128), big.NewInt(-1)},
		{"nil", nil, nil},
	} {
		t.Run("supply_"+tc.name, func(t *testing.T) {
			facts := historyAtFirstCall(t, w, "context", func(in *historyInput) { in.TerminalSummary.AfterBaseSupply = tc.supply }, func(in *historyInput) {
				if tc.supply != nil {
					tc.supply.SetUint64(3_363_409_724_476)
				}
				in.TerminalSummary.AfterBaseSupply = big.NewInt(5)
			})
			got := facts.TerminalSummary.AfterBaseSupply
			logicalMDBXAssert(t, (got == nil) == (tc.want == nil) && (got == nil || got.Cmp(tc.want) == 0), "frozen supply = %v, want %v", got, tc.want)
		})
	}
	t.Run("absent_pointers", func(t *testing.T) {
		facts := historyAtFirstCall(t, w, "context", func(in *historyInput) {
			in.OuterIntent, in.TerminalSummary.LastKey, in.TerminalSummary.Top.Node, in.TerminalSummary.Frontier.Levels = nil, nil, nil, nil
		}, func(in *historyInput) {
			in.OuterIntent, in.TerminalSummary.LastKey, in.TerminalSummary.Top.Node = new(w.intent), new([36]byte), new(mdbx.TreeNodeIDV1)
		})
		summary := facts.TerminalSummary
		logicalMDBXAssert(t, facts.OuterIntent == nil && summary.LastKey == nil && summary.Top.Node == nil && summary.Frontier.Levels == nil, "absent facts: %+v", facts)
	})
}

func testHistoryUnwind(t *testing.T, w *historyTestWorld) {
	var shortage error
	err := w.owner.WithOperation(mdbx.LaneOperation, func(account *mdbx.OperationAccount) error {
		shortage = account.WithReservation(mdbx.LaneMaxBytes+1, func() error { return nil })
		return nil
	})
	logicalMDBXAssert(t, err == nil && mdbx.IsOperationReservationCapacity(shortage), "reservation cause: %v %v", err, shortage)
	causes := []struct {
		name string
		err  error
	}{
		{"error", errHistoryEffect},
		{"canceled", context.Canceled},
		{"refusal", refuseImageHistory(imageHistoryLimits, errHistoryEffect)},
		{"reservation", shortage},
	}
	for _, op := range historyOps() {
		for at, step := range op.steps {
			prefix := op.name + "/" + step.label
			for _, cause := range causes {
				t.Run(prefix+"/"+cause.name, func(t *testing.T) {
					r := newHistoryRun(w, historyTwoPassBudget())
					reached, err := r.drive(t, op, at, func() error {
						r.end(errHistoryCtx)
						r.revoked = true
						return cause.err
					})
					logicalMDBXAssert(t, any(err) == any(cause.err) && reached == at+1, "effect error: %v reached=%d", err, reached)
					r.assertUnwound(t, op, at)
				})
			}
			t.Run(prefix+"/panic", func(t *testing.T) {
				r := newHistoryRun(w, historyTwoPassBudget())
				var got any
				func() {
					defer func() { got = recover() }()
					_, _ = r.drive(t, op, at, func() error { panic(errHistoryEffect) })
				}()
				logicalMDBXAssert(t, got == any(errHistoryEffect) && r.alias.Observed() == ImageCompleteHistoryObservedV1{4, 5}, "recovered %v", got)
				r.assertUnwound(t, op, at)
			})
			t.Run(prefix+"/goexit", func(t *testing.T) {
				r, done, returned := newHistoryRun(w, historyTwoPassBudget()), make(chan struct{}), false
				go func() {
					defer close(done)
					_, _ = r.drive(t, op, at, func() error { runtime.Goexit(); return nil })
					returned = true
				}()
				logicalMDBXAssert(t, waitImageEntryDone(t, done, "unwound worker") && !returned && r.alias.Observed() == ImageCompleteHistoryObservedV1{4, 5}, "Goexit was absorbed")
				r.assertUnwound(t, op, at)
			})
		}
	}
}

// assertUnwound requires the debits up to step at, a clean abort and a usable store and grant.
func (r *historyRun) assertUnwound(t *testing.T, op historyOp, at int) {
	t.Helper()
	var want historyBudget
	for _, step := range op.steps[:at+1] {
		want = historySum(want, step.debit)
	}
	logicalMDBXAssert(t, r.alias.Spent() == want, "debit after unwind = %+v, want %+v", r.alias.Spent(), want)
	r.assertClean(t)
	r.assertUsable(t, op)
}

// assertUsable clears the faults and requires the next attempt on the same grant to run op, and an attempt at the original deadline to be refused.
func (r *historyRun) assertUsable(t *testing.T, op historyOp) {
	t.Helper()
	r.heal()
	r.lane, r.edited = 0, false
	reached, err := r.drive(t, op, -1, nil)
	logicalMDBXAssert(t, err == nil && reached == len(op.steps), "next attempt: %v reached=%d", err, reached)
	r.now = historyDeadline
	assertHistoryRefusal(t, r.plan(t, nil, historyNoRun(t)), imageHistoryCanceled, context.DeadlineExceeded)
}

type (
	historyStored struct {
		world    historyTestWorld
		dat, lck []byte
	}
	historyRead func(*imageHistoryScope) (*imageHistoryFailure, error)
)

var historyRoles = []ImageSeedRoleV1{ImageSeedRoleCurrentV1, ImageSeedRoleLagV1}

// newHistoryArchives commits one height at a time and keeps the closed store at each of the ascending committed counts.
func newHistoryArchives(t *testing.T, tag byte, large bool, counts ...uint64) map[uint64]*historyStored {
	t.Helper()
	return newHistorySpecWorld(t, tag, historyWorldSpec{count: 6, profile: mdbx.StorageProfileArchiveV1, large: large}).archives(t, counts...)
}

func (w *historyTestWorld) archives(t *testing.T, counts ...uint64) map[uint64]*historyStored {
	t.Helper()
	archives := map[uint64]*historyStored{}
	for _, count := range counts {
		w.archive(t, count)
		archives[count] = w.keep(t)
		w = archives[count].open(t)
	}
	return archives
}

func (w *historyTestWorld) keep(t *testing.T) *historyStored {
	t.Helper()
	logicalMDBXAssert(t, w.store.Close() == nil, "close store")
	stored, errs := &historyStored{world: *w}, [2]error{}
	stored.dat, errs[0] = os.ReadFile(filepath.Join(w.dir, "mdbx.dat"))
	stored.lck, errs[1] = os.ReadFile(filepath.Join(w.dir, "mdbx.lck"))
	logicalMDBXAssert(t, errors.Join(errs[:]...) == nil, "read store: %v", errs)
	return stored
}

func (h *historyStored) open(t *testing.T) *historyTestWorld {
	t.Helper()
	w := h.world
	w.dir = filepath.Join(t.TempDir(), "image-tree")
	err := os.Mkdir(w.dir, 0o700)
	for name, raw := range map[string][]byte{"mdbx.dat": h.dat, "mdbx.lck": h.lck, "rubin-writer.lock": nil} {
		err = errors.Join(err, os.WriteFile(filepath.Join(w.dir, name), raw, 0o600))
	}
	logicalMDBXAssert(t, err == nil, "copy store: %v", err)
	w.store, err = mdbx.OpenTreeV1(w.dir, w.cfg, w.dbID)
	logicalMDBXAssert(t, err == nil, "open copy: %v", err)
	t.Cleanup(func() { _ = w.store.Close() })
	w.owner, err = mdbx.NewOperationReservationOwner(mdbx.MinReservationLimit)
	logicalMDBXAssert(t, err == nil, "copy owner: %v", err)
	return &w
}

// body returns the stored block at height.
func (w *historyTestWorld) body(height uint64) []byte {
	if height == 1 && w.large != nil {
		return slices.Clone(w.large)
	}
	return slices.Concat(w.facts[height].RawHeader[:], w.genesis[mdbx.Initial148HeaderBytes:])
}

func (w *historyTestWorld) generation(role ImageSeedRoleV1) uint64 {
	if role == ImageSeedRoleCurrentV1 {
		return w.checkpoint.Destination.TargetCurrentID
	}
	return w.checkpoint.Destination.TargetLagID
}

// indexRow returns the stored rank 2 or rank 7 row of height.
func (w *historyTestWorld) indexRow(t *testing.T, rank uint8, role ImageSeedRoleV1, height uint64) mdbx.PrefixRow {
	t.Helper()
	fact, row, err := w.facts[height], mdbx.PrefixRow{}, error(nil)
	if rank == 2 {
		row.Key, err = mdbx.HeightKey(w.generation(role), height)
		row.Value = mdbx.ChainValue(fact.Hash, fact.Parent, fact.CumulativeChainwork)
	} else {
		row.Key, err = mdbx.CanonicalOwnerKey(w.generation(role), fact.Hash)
		row.Value = mdbx.CanonicalOwnerValue(height)
	}
	logicalMDBXAssert(t, err == nil, "row codec: %v", err)
	return row
}

// indexRows returns the rank 2 or rank 7 rows below count in key order.
func (w *historyTestWorld) indexRows(t *testing.T, rank uint8, role ImageSeedRoleV1, count uint64) []mdbx.PrefixRow {
	t.Helper()
	rows := make([]mdbx.PrefixRow, 0, count)
	for height := range count {
		rows = append(rows, w.indexRow(t, rank, role, height))
	}
	slices.SortFunc(rows, func(a, b mdbx.PrefixRow) int { return bytes.Compare(a.Key, b.Key) })
	return rows
}

// publish commits the index pairs, the header and the body of height, and returns the stored checkpoint that it replaced.
func (w *historyTestWorld) publish(t *testing.T, height uint64) (before ImageCheckpointV1) {
	t.Helper()
	dbis, fact := mdbx.TreeSchemaV1DBIs(), w.facts[height]
	mutation := func(rank int, key, value []byte) mdbx.Mutation {
		return mdbx.Mutation{DBI: dbis[rank], Key: key, AfterKind: mdbx.AfterLiteral, Literal: value}
	}
	quartet := mdbx.TreeImageRecordV1{Kind: 2}
	for i, rank := range []uint8{2, 2, 7, 7} {
		row := w.indexRow(t, rank, historyRoles[i%2], height)
		quartet.Rows[i] = mutation(int(rank), row.Key, row.Value)
	}
	records := []mdbx.TreeImageRecordV1{
		quartet,
		{Kind: 3, Rows: [4]mdbx.Mutation{mutation(3, fact.Hash[:], fact.RawHeader[:])}},
		{Kind: 3, Rows: [4]mdbx.Mutation{mutation(4, fact.Hash[:], w.body(height))}},
	}
	err := w.owner.WithOperation(mdbx.LaneOperation, func(account *mdbx.OperationAccount) error {
		truth, stage, index, err := w.store.UpdateImageV1(account, func(reader *mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
			tree, present, err := reader.ReadTreeAuthorityV1()
			logicalMDBXAssert(t, err == nil && present, "read authority at %d: %v", height, err)
			before, err = DecodeImageCheckpointV1(tree.Progress.Payload)
			logicalMDBXAssert(t, err == nil, "decode checkpoint at %d: %v", height, err)
			w.checkpoint.ArchiveBodyCount = new(height + 1)
			w.authority, err = EncodeImageAuthorityEnvelopeV1(tree, w.checkpoint, !w.intent.Replacement)
			return mdbx.TreeImagePublicationV1{Tag: 3, Authority: w.authority, RecordLimit: 3, Replay: func(_ *mdbx.Reader, yield func(mdbx.TreeImageRecordV1) error) error {
				for _, record := range records {
					if err := yield(record); err != nil {
						return err
					}
				}
				return nil
			}}, err
		})
		logicalMDBXAssert(t, truth == mdbx.CommitTruthNew && stage == mdbx.UpdateStageCommitMayHaveCrossed && index == -1, "publish %d: %v %v %d %v", height, truth, stage, index, err)
		return err
	})
	logicalMDBXAssert(t, err == nil, "publish %d: %v", height, err)
	return before
}

// archive publishes the heights below count that the store does not hold yet.
func (w *historyTestWorld) archive(t *testing.T, count uint64) {
	t.Helper()
	for height := *w.checkpoint.ArchiveBodyCount; height < count; height++ {
		before := w.publish(t, height)
		logicalMDBXAssert(t, before.ArchiveBodyCount != nil && *before.ArchiveBodyCount == height, "stored count before %d: %+v", height, before)
	}
	err := w.owner.WithOperation(mdbx.LaneOperation, func(account *mdbx.OperationAccount) error {
		_, _, _, err := w.store.UpdateImageV1(account, func(reader *mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
			value, present, err := reader.Get(mdbx.TreeSchemaV1DBIs()[0], []byte{2})
			logicalMDBXAssert(t, err == nil && present, "stored authority: %v", err)
			tree, err := mdbx.DecodeTreeAuthorityV1(value)
			logicalMDBXAssert(t, err == nil && (w.authority == nil || bytes.Equal(value, w.authority)), "authority bytes: %v", err)
			stored, err := DecodeImageCheckpointV1(tree.Progress.Payload)
			logicalMDBXAssert(t, err == nil && reflect.DeepEqual(stored, w.checkpoint) && *stored.ArchiveBodyCount == count, "stored checkpoint: %v %+v", err, stored)
			w.authority = value
			return mdbx.TreeImagePublicationV1{}, errHistoryStop
		})
		return err
	})
	logicalMDBXAssert(t, any(err) == any(errHistoryStop), "archive check: %v", err)
}

// image digests the whole data file, so it covers every stored row and every absence.
func (w *historyTestWorld) image(t *testing.T) (digest [32]byte) {
	t.Helper()
	file, err := os.Open(filepath.Join(w.dir, "mdbx.dat"))
	logicalMDBXAssert(t, err == nil, "open data file: %v", err)
	hash := sha256.New()
	_, err = io.Copy(hash, file)
	logicalMDBXAssert(t, errors.Join(err, file.Close()) == nil, "digest data file: %v", err)
	copy(digest[:], hash.Sum(nil))
	return digest
}

// next requires the next UpdateImageV1 to find old through its fresh reader or, on a consumed store, to return the retained error without a planner.
func (r *historyRun) next(t *testing.T, old [32]byte, retained error) {
	t.Helper()
	if retained == nil {
		logicalMDBXAssert(t, r.w.captureOld(t) == old, "the next update found another stored state")
	} else {
		err := r.w.owner.WithOperation(mdbx.LaneOperation, func(account *mdbx.OperationAccount) error {
			truth, stage, index, err := r.w.store.UpdateImageV1(account, func(*mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
				t.Error("a consumed store entered its planner")
				return mdbx.TreeImagePublicationV1{}, errHistoryStop
			})
			logicalMDBXAssert(t, truth == mdbx.CommitTruthOld && stage == mdbx.UpdateStagePrewrite && index == -1 && any(err) == any(retained), "next update: %v %v %d %v, want %v", truth, stage, index, err, retained)
			return nil
		})
		logicalMDBXAssert(t, err == nil, "next operation: %v", err)
	}
	rtCharges(t, r.w.owner, mdbx.MinReservationLimit, func() {})
}

// read runs one read in a held scope of a real planner and returns its evidence and error, which must come together.
// The next call must find the stored state of before the read, or a consumed store when consumes is set, and the data file must keep its bytes.
func (r *historyRun) read(t *testing.T, consumes bool, call historyRead) (failure *imageHistoryFailure, err error) {
	t.Helper()
	var old [32]byte
	if !consumes { // a row that consumes the store would also stop the capture
		old = r.w.captureOld(t)
	}
	before := r.w.image(t)
	var direct error
	err = r.attempt(t, nil, historyHeld(func(s *imageHistoryScope) error {
		failure, direct = call(s)
		return direct
	}))
	r.arm = nil
	var retained error
	if consumes {
		retained = err
	}
	r.next(t, old, retained)
	logicalMDBXAssert(t, r.w.image(t) == before, "stored bytes changed")
	logicalMDBXAssert(t, any(err) == any(direct) && (failure == nil) == (err == nil), "read returned %v with %+v, the planner %v", direct, failure, err)
	return failure, err
}

func historyRowLimits(indexRows, ownerRows uint32, indexBytes, ownerBytes uint64) ImageCompleteHistoryLimitsV1 {
	return ImageCompleteHistoryLimitsV1{IndexPageRows: indexRows, OwnerPageRows: ownerRows, IndexPageBytes: indexBytes, OwnerPageBytes: ownerBytes}
}

// newHistoryRead returns a run with one-row pages.
func newHistoryRead(w *historyTestWorld, ceilings historyBudget) *historyRun {
	r := newHistoryRun(w, ceilings)
	r.limits = historyRowLimits(1, 1, 120, 48)
	return r
}

// ending requires exactly calls callbacks at spent, the balance of the failure, so nothing follows it. A live check makes eight, the entry two more.
func (r *historyRun) ending(t *testing.T, spent historyBudget, calls int) *historyRun {
	var sites []string
	r.hook = func(site string) {
		if r.alias.Spent() == spent {
			sites = append(sites, site)
		}
	}
	t.Cleanup(func() {
		logicalMDBXAssert(t, len(sites) == calls, "callbacks at the balance of the failure = %v, want %d", sites, calls)
	})
	return r
}

// historyPoint is the expected location of one stored row. A rank 0 row has only its key.
func (w *historyTestWorld) historyPoint(t *testing.T, rank uint8, role ImageSeedRoleV1, height uint64) imageHistoryRow {
	t.Helper()
	hash := w.facts[height].Hash
	row := imageHistoryRow{rank: rank, known: true, height: height, hash: hash, key: hash[:]}
	if rank == 2 || rank == 7 {
		row.role, row.generation, row.key = role, w.generation(role), w.indexRow(t, rank, role, height).Key
	}
	return row
}

// historyPrefix is the expected location of a whole target generation.
func (w *historyTestWorld) historyPrefix(rank uint8, role ImageSeedRoleV1) imageHistoryRow {
	return imageHistoryRow{rank: rank, role: role, generation: w.generation(role), key: binary.BigEndian.AppendUint64(nil, w.generation(role))}
}

func assertHistoryEvidence(t *testing.T, failure *imageHistoryFailure, err error, row imageHistoryRow, verdict imageHistoryVerdict, cause error) {
	t.Helper()
	logicalMDBXAssert(t, failure != nil && reflect.DeepEqual(failure.imageHistoryRow, row), "evidence location = %+v, want %+v", failure, row)
	logicalMDBXAssert(t, failure.imageHistoryVerdict == verdict && any(failure.cause) == any(cause) && any(errors.Unwrap(failure)) == any(cause), "evidence = %+v, want %+v cause %v", failure, verdict, cause)
	want := cause
	if slices.Contains([]string{"stored row", "shared damage", "control damage", "input contradiction"}, verdict.origin) {
		want = failure
	}
	logicalMDBXAssert(t, any(err) == any(want) && strings.Contains(failure.Error(), verdict.origin+": "+verdict.field), "read error = %v, want %v", err, want)
}

func historyReadDone() (failure *imageHistoryFailure, err error) { return failure, err }

func historyApplication(err error) (imageHistoryVerdict, error) {
	return imageHistoryVerdict{origin: "application"}, err
}

// expectRows returns a consumer that compares each row and its ordinal with want, then overwrites the delivered bytes.
func expectRows(t *testing.T, want []mdbx.PrefixRow, delivered *int) func(uint64, mdbx.PrefixRow) error {
	*delivered = 0
	return func(ordinal uint64, row mdbx.PrefixRow) error {
		at := *delivered
		logicalMDBXAssert(t, at < len(want) && ordinal == uint64(at) && reflect.DeepEqual(row, want[at]), "row %d with ordinal %d = %x", at, ordinal, row.Key)
		*delivered++
		clear(row.Key)
		clear(row.Value)
		return nil
	}
}

func TestImageCompleteHistoryMDBXReads(t *testing.T) {
	small, large := newHistoryArchives(t, 0x61, false, 0, 720, 721), newHistoryArchives(t, 0x62, true, 2, 721)
	for _, group := range []struct {
		name string
		run  func(t *testing.T, small, large map[uint64]*historyStored)
	}{
		{"streams", testHistoryStreams},
		{"points", testHistoryPoints},
		{"bodies", testHistoryBodies},
		{"consumer_stop", testHistoryConsumerStop},
		{"window_stop", testHistoryWindowStop},
		{"shortage", testHistoryReadShortage},
		{"every_callback", testHistoryReadCallbacks},
		{"unwind", testHistoryReadUnwind},
		{"refused_location", testHistoryRefusedLocation},
		{"captured_generations", testHistoryCapturedGenerations},
		{"genesis_base", testHistoryGenesisBase},
		{"repeated_reads", testHistoryRepeatedReads},
		{"native_evidence", testHistoryNativeEvidence},
		{"short_window", testHistoryShortWindow},
	} {
		t.Run(group.name, func(t *testing.T) { group.run(t, small, large) })
	}
}

func testHistoryStreams(t *testing.T, small, large map[uint64]*historyStored) {
	page := func(pages, pulls, bytes uint64) historyBudget {
		return historyBudget{RangePages: pages, CursorPulls: pulls, PageBytes: bytes}
	}
	one := historyRowLimits(1, 1, 120, 48)
	for _, tc := range []struct {
		name         string
		stored       *historyStored
		count        uint64
		limits       ImageCompleteHistoryLimitsV1
		index, owner historyBudget // charged pages of one stream
	}{
		{"empty", small[0], 0, one, page(1, 2, 120), page(1, 2, 48)},
		{"one_row/720", small[720], 720, one, page(720, 1_440, 86_400), page(720, 1_440, 34_560)},
		{"one_row/721", small[721], 721, one, page(721, 1_442, 86_520), page(721, 1_442, 34_608)},
		{"rows_64", small[721], 721, historyRowLimits(64, 64, 16_384, 16_384), page(12, 780, 196_608), page(12, 780, 196_608)},
		{"byte_limited", small[721], 721, historyRowLimits(64, 64, 240, 96), page(361, 23_465, 86_640), page(361, 23_465, 34_656)},
		{"asymmetric", small[721], 721, historyRowLimits(64, 32, 8_192, 2_048), page(12, 780, 98_304), page(23, 759, 47_104)},
		{"large_block/721", large[721], 721, one, page(721, 1_442, 86_520), page(721, 1_442, 34_608)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := tc.stored.open(t)
			r := newHistoryRun(w, historyGenerousBudget())
			r.limits = tc.limits
			failure, err := r.read(t, false, func(s *imageHistoryScope) (*imageHistoryFailure, error) {
				var spent historyBudget
				var observed ImageCompleteHistoryObservedV1
				for _, role := range historyRoles {
					for _, rank := range []uint8{2, 7} {
						delivered, cost := 0, tc.index
						if rank == 7 {
							cost = tc.owner
						}
						failure, err := s.stream(rank == 7, role, expectRows(t, w.indexRows(t, rank, role, tc.count), &delivered))
						if err != nil {
							return failure, err
						}
						spent = historySum(spent, cost, historyBudget{Comparisons: tc.count, Work: cost.CursorPulls + tc.count})
						observed.CompletedRows, observed.ObservedPulls = observed.CompletedRows+tc.count, observed.ObservedPulls+tc.count+cost.RangePages
						logicalMDBXAssert(t, failure == nil && uint64(delivered) == tc.count, "rank %d role %d delivered %d rows with %+v", rank, role, delivered, failure)
						logicalMDBXAssert(t, r.alias.Spent() == spent && r.alias.Observed() == observed, "rank %d role %d: spent %+v observed %+v, want %+v %+v", rank, role, r.alias.Spent(), r.alias.Observed(), spent, observed)
					}
				}
				return historyReadDone()
			})
			logicalMDBXAssert(t, err == nil && failure == nil, "streams: %v", err)
		})
	}
}

func testHistoryPoints(t *testing.T, small, _ map[uint64]*historyStored) {
	w := small[721].open(t)
	config, err := w.cfg.Encode()
	logicalMDBXAssert(t, err == nil, "encode config: %v", err)
	r, points := newHistoryRead(w, historyGenerousBudget()), uint64(0)
	failure, err := r.read(t, false, func(s *imageHistoryScope) (*imageHistoryFailure, error) {
		expect := func(row imageHistoryRow, want []byte) {
			for range 2 {
				var got []byte
				calls, request := 0, row
				request.key = bytes.Clone(row.key)
				r.hook = func(string) { clear(request.key) }
				failure, err := s.get(request, func(value []byte) error {
					calls, points = calls+1, points+1
					got = slices.Clone(value)
					clear(value)
					logicalMDBXAssert(t, r.alias.Spent() == historyBudget{PointReads: points, Comparisons: points, Work: points}, "debit at point %d: %+v", points, r.alias.Spent())
					return nil
				})
				logicalMDBXAssert(t, failure == nil && err == nil && calls == 1 && bytes.Equal(got, want), "rank %d key %x: %v calls=%d value=%x", row.rank, row.key, err, calls, got)
			}
		}
		for key, want := range [][]byte{mdbx.TreeSchemaVersionValue(), config, w.authority, w.dbID[:]} {
			expect(imageHistoryRow{key: []byte{byte(key)}}, want)
		}
		body := w.historyPoint(t, 4, 0, 1)
		failure, err := s.get(body, func([]byte) error { t.Error("body reached the consumer of a point read"); return nil })
		assertHistoryRefusal(t, err, imageHistoryInvalidInput, nil)
		verdict, cause := historyApplication(err)
		assertHistoryEvidence(t, failure, err, body, verdict, cause)
		for _, height := range []uint64{0, 1, 719, 720} {
			fact := w.facts[height]
			for _, role := range historyRoles {
				for _, rank := range []uint8{2, 7} {
					row := s.indexRow(rank == 7, role, height, fact.Hash)
					logicalMDBXAssert(t, reflect.DeepEqual(row, w.historyPoint(t, rank, role, height)), "row location: %+v", row)
					expect(row, w.indexRow(t, rank, role, height).Value)
				}
			}
			row := sharedImageHistoryRow(3, height, fact.Hash)
			logicalMDBXAssert(t, reflect.DeepEqual(row, w.historyPoint(t, 3, 0, height)), "header location: %+v", row)
			expect(row, fact.RawHeader[:])
		}
		return historyReadDone()
	})
	want := historyBudget{PointReads: 48, Comparisons: 48, Work: 48}
	logicalMDBXAssert(t, err == nil && failure == nil && r.alias.Spent() == want && r.alias.Observed() == ImageCompleteHistoryObservedV1{}, "points: %v spent=%+v", err, r.alias.Spent())
}

// historyBodyCost is the whole debit of one verified body of 298 or 65537 bytes.
func historyBodyCost(length uint64) historyBudget {
	if length == 65_537 {
		return historyBudget{PointReads: 3, BodyVisits: 1, BodyBytes: 65_537, HashBytes: 740_840, Comparisons: 1, Work: 3}
	}
	return historyBudget{PointReads: 2, BodyVisits: 1, BodyBytes: 298, HashBytes: 1_586, Comparisons: 1, Work: 2}
}

func verifyHistoryBody(fact ImageCompleteHeaderFactV1) historyRead {
	return func(s *imageHistoryScope) (*imageHistoryFailure, error) { return s.verifyBody(fact) }
}

func testHistoryBodies(t *testing.T, small, large map[uint64]*historyStored) {
	for _, tc := range []struct {
		name           string
		stored         *historyStored
		height, length uint64
	}{
		{"genesis", small[720], 0, 298},
		{"last", small[721], 720, 298},
		{"two_windows", large[2], 1, 65_537},
		{"two_windows/721", large[721], 1, 65_537},
		{"after_two_windows", large[721], 2, 298},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := tc.stored.open(t)
			r := newHistoryRead(w, historyGenerousBudget())
			r.leave(historyBodyCost(tc.length))
			failure, err := r.read(t, false, verifyHistoryBody(w.facts[tc.height]))
			logicalMDBXAssert(t, err == nil && failure == nil && r.alias.Remaining() == historyBudget{}, "exact fit: %v left=%+v", err, r.alias.Remaining())
		})
	}
	t.Run("one_scope", func(t *testing.T) {
		w := large[2].open(t)
		r := newHistoryRead(w, historyGenerousBudget())
		r.leave(historySum(historyBodyCost(65_537), historyBodyCost(298), historyBodyCost(65_537)))
		failure, err := r.read(t, false, func(s *imageHistoryScope) (*imageHistoryFailure, error) {
			for _, height := range []uint64{1, 0, 1} {
				if failure, err := s.verifyBody(w.facts[height]); err != nil {
					return failure, err
				}
			}
			return historyReadDone()
		})
		logicalMDBXAssert(t, err == nil && failure == nil && r.alias.Remaining() == historyBudget{}, "bodies in turn: %v left=%+v", err, r.alias.Remaining())
	})
}

// historySingleStops lists the stops of historyStops that set one condition, so that their refusal does not depend on the callback that applies them.
func historySingleStops() []historyFault {
	return slices.DeleteFunc(historyStops(), func(fault historyFault) bool {
		return fault.name == "canceled_and_revoked" || fault.name == "revoked_at_deadline"
	})
}

// historyStops lists faults that a consumer or a callback can cause between two effects, with the refusal of the scope that follows.
func historyStops() []historyFault {
	faults := historyFaults()
	return slices.DeleteFunc(faults, func(fault historyFault) bool { return strings.HasPrefix(fault.name, "replaced") })
}

func testHistoryConsumerStop(t *testing.T, small, _ map[uint64]*historyStored) {
	w := small[721].open(t)
	native := &mdbx.EngineError{Class: mdbx.EngineIntegrity, Operation: "get", Code: -30796, Diagnostic: "invalid tree native representation", Cause: errHistoryEffect}
	quiet := historyFault{name: "quiet", apply: func(*historyRun) {}}
	refused := []struct {
		ordinal  uint64
		spent    historyBudget
		observed ImageCompleteHistoryObservedV1
	}{
		{1, historyBudget{RangePages: 1, CursorPulls: 65, PageBytes: 16_384, Comparisons: 2, Work: 67}, ImageCompleteHistoryObservedV1{64, 65}},
		{720, historyBudget{RangePages: 12, CursorPulls: 780, PageBytes: 196_608, Comparisons: 721, Work: 1_501}, ImageCompleteHistoryObservedV1{721, 733}},
	}
	for _, stop := range []error{errHistoryEffect, native, context.Canceled} {
		for _, fault := range append(historyStops(), quiet) {
			t.Run(fmt.Sprintf("%T/%s", stop, fault.name), func(t *testing.T) {
				r := newHistoryRun(w, historyGenerousBudget())
				r.limits = historyRowLimits(64, 64, 16_384, 16_384)
				want, delivered := w.indexRows(t, 2, ImageSeedRoleLagV1, 721), 0
				verdict, cause := historyApplication(stop)
				var spent historyBudget
				var observed ImageCompleteHistoryObservedV1
				for _, at := range refused {
					rows := expectRows(t, want, &delivered)
					failure, err := r.read(t, false, func(s *imageHistoryScope) (*imageHistoryFailure, error) {
						return s.stream(false, ImageSeedRoleLagV1, func(ordinal uint64, row mdbx.PrefixRow) error {
							if err := rows(ordinal, row); err != nil || ordinal < at.ordinal {
								return err
							}
							fault.apply(r)
							return stop
						})
					})
					assertHistoryEvidence(t, failure, err, w.historyPrefix(2, ImageSeedRoleLagV1), verdict, cause)
					spent = historySum(spent, at.spent)
					observed.CompletedRows, observed.ObservedPulls = observed.CompletedRows+at.observed.CompletedRows, observed.ObservedPulls+at.observed.ObservedPulls
					logicalMDBXAssert(t, uint64(delivered) == at.ordinal+1 && r.alias.Spent() == spent && r.alias.Observed() == observed, "stop after %d rows: spent %+v", delivered, r.alias.Spent())
					r.heal()
				}

				calls := 0
				row := w.historyPoint(t, 7, ImageSeedRoleCurrentV1, 3)
				failure, err := r.read(t, false, func(s *imageHistoryScope) (*imageHistoryFailure, error) {
					return s.get(row, func([]byte) error { calls++; fault.apply(r); return stop })
				})
				assertHistoryEvidence(t, failure, err, row, verdict, cause)
				spent = historySum(spent, historyBudget{PointReads: 1, Comparisons: 1, Work: 1})
				logicalMDBXAssert(t, calls == 1 && r.alias.Spent() == spent, "stopped point: calls=%d spent=%+v", calls, r.alias.Spent())

				r.heal()
				failure, err = r.read(t, false, func(s *imageHistoryScope) (*imageHistoryFailure, error) {
					return s.stream(false, ImageSeedRoleLagV1, expectRows(t, want, &delivered))
				})
				logicalMDBXAssert(t, err == nil && failure == nil && delivered == 721, "stream after a stop: %v rows=%d", err, delivered)
			})
		}
	}
}

func testHistoryWindowStop(t *testing.T, _, large map[uint64]*historyStored) {
	w := large[2].open(t)
	for _, fault := range historyStops() {
		t.Run(fault.name, func(t *testing.T) {
			r, stopped := newHistoryRead(w, historyTwoPassBudget()), 0
			r.hook = func(string) {
				if r.alias.Spent().BodyBytes == 65_536 {
					stopped++
					fault.apply(r)
				}
			}
			failure, err := r.read(t, false, verifyHistoryBody(w.facts[1]))
			assertHistoryRefusal(t, err, fault.kind, fault.cause)
			verdict, cause := historyApplication(err)
			assertHistoryEvidence(t, failure, err, w.historyPoint(t, 4, 0, 1), verdict, cause)
			spent := historyBudget{PointReads: 2, BodyVisits: 1, BodyBytes: 65_536, Work: 2}
			logicalMDBXAssert(t, stopped > 0 && r.alias.Spent() == spent, "stop between windows: spent %+v", r.alias.Spent())
			r.hook = nil
			r.heal()
			failure, err = r.read(t, false, verifyHistoryBody(w.facts[1]))
			logicalMDBXAssert(t, err == nil && failure == nil && r.alias.Spent() == historySum(spent, historyBodyCost(65_537)), "body after a stop: %v spent=%+v", err, r.alias.Spent())
		})
	}
}

// testHistoryReadShortage leaves one unit too little of one counter, requires the capacity refusal at the read that needs it, and repeats the
// read on the same grant and on a fresh one.
func testHistoryReadShortage(t *testing.T, _, large map[uint64]*historyStored) {
	w := large[2].open(t)
	fact, delivered := w.facts[1], 0
	stream := func(owner bool, rank uint8) historyRead {
		return func(s *imageHistoryScope) (*imageHistoryFailure, error) {
			return s.stream(owner, ImageSeedRoleCurrentV1, expectRows(t, w.indexRows(t, rank, ImageSeedRoleCurrentV1, 2), &delivered))
		}
	}
	point := func(s *imageHistoryScope) (*imageHistoryFailure, error) {
		return s.get(s.indexRow(false, ImageSeedRoleLagV1, 1, fact.Hash), func([]byte) error { delivered++; return nil })
	}
	page, visit := historyBudget{RangePages: 1, CursorPulls: 2, PageBytes: 120, Work: 2}, historyBudget{PointReads: 1, BodyVisits: 1, Work: 1}
	for _, tc := range []struct {
		name          string
		read          historyRead
		row           imageHistoryRow
		left          func(*historyBudget)
		rows          int
		first, second historyBudget // debits of the refused read and of its repetition
	}{
		{"point_reads", point, w.historyPoint(t, 2, ImageSeedRoleLagV1, 1), func(b *historyBudget) { b.PointReads = 0 }, 0, historyBudget{}, historyBudget{}},
		{"index_page_bytes", stream(false, 2), w.historyPrefix(2, ImageSeedRoleCurrentV1), func(b *historyBudget) { b.PageBytes = 119 }, 0, historyBudget{}, historyBudget{}},
		{"owner_page_bytes", stream(true, 7), w.historyPrefix(7, ImageSeedRoleCurrentV1), func(b *historyBudget) { b.PageBytes = 47 }, 0, historyBudget{}, historyBudget{}},
		{"first_row", stream(false, 2), w.historyPrefix(2, ImageSeedRoleCurrentV1), func(b *historyBudget) { b.Comparisons = 0 }, 0, page, page},
		{"second_page", stream(false, 2), w.historyPrefix(2, ImageSeedRoleCurrentV1), func(b *historyBudget) { b.CursorPulls = 3 }, 1, historySum(page, historyBudget{Comparisons: 1, Work: 1}), historyBudget{}},
		{"body_visits", verifyHistoryBody(fact), w.historyPoint(t, 4, 0, 1), func(b *historyBudget) { b.BodyVisits = 0 }, 0, historyBudget{}, historyBudget{}},
		{"body_bytes", verifyHistoryBody(fact), w.historyPoint(t, 4, 0, 1), func(b *historyBudget) { b.BodyBytes = 65_536 }, 0, visit, visit},
		{"body_hash", verifyHistoryBody(fact), w.historyPoint(t, 4, 0, 1), func(b *historyBudget) { b.HashBytes = 740_839 }, 0, visit, visit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, left := newHistoryRead(w, historyTwoPassBudget()), historyGenerousBudget()
			tc.left(&left)
			r.leave(left)
			spent := r.alias.Spent()
			for i, debit := range []historyBudget{tc.first, tc.second} {
				delivered = 0
				failure, err := r.read(t, false, tc.read)
				assertHistoryRefusal(t, err, imageHistoryCapacity, nil)
				verdict, cause := historyApplication(err)
				assertHistoryEvidence(t, failure, err, tc.row, verdict, cause)
				spent = historySum(spent, debit)
				logicalMDBXAssert(t, r.alias.Spent() == spent && delivered == tc.rows*(1-i), "attempt %d: rows=%d spent=%+v, want %+v", i, delivered, r.alias.Spent(), spent)
			}
			failure, err := newHistoryRead(w, historyGenerousBudget()).read(t, false, tc.read)
			logicalMDBXAssert(t, err == nil && failure == nil, "fresh grant: %v", err)
		})
	}
}

func testHistoryReadCallbacks(t *testing.T, small, large map[uint64]*historyStored) {
	w, empty := large[2].open(t), small[0].open(t)
	before, header := w.image(t), w.historyPoint(t, 3, 0, 1)
	old := map[*historyTestWorld][32]byte{w: w.captureOld(t), empty: empty.captureOld(t)}
	unseen := map[string]int{"revoked": 1} // a source that closes in the last call of a check: one more effect, or the read succeeds
	stream := func(s *imageHistoryScope, deliver func() error) (*imageHistoryFailure, error) {
		return s.stream(true, ImageSeedRoleLagV1, func(uint64, mdbx.PrefixRow) error { return deliver() })
	}
	for _, tc := range []struct {
		name string
		w    *historyTestWorld
		rows uint32 // rows of one page
		row  imageHistoryRow
		read func(*imageHistoryScope, func() error) (*imageHistoryFailure, error)
	}{
		{"get", w, 1, header, func(s *imageHistoryScope, deliver func() error) (*imageHistoryFailure, error) {
			return s.get(header, func([]byte) error { return deliver() })
		}},
		{"stream", w, 1, w.historyPrefix(7, ImageSeedRoleLagV1), stream},
		{"stream_one_page", w, 2, w.historyPrefix(7, ImageSeedRoleLagV1), stream},
		{"stream_empty", empty, 1, empty.historyPrefix(7, ImageSeedRoleLagV1), stream},
		{"body", w, 1, w.historyPoint(t, 4, 0, 1), func(s *imageHistoryScope, _ func() error) (*imageHistoryFailure, error) {
			return s.verifyBody(w.facts[1])
		}},
	} {
		for _, fault := range historySingleStops() {
			t.Run(tc.name+"/"+fault.name, func(t *testing.T) {
				accepted := 0
				for at, reached := 1, true; reached; at++ {
					r, calls, late := newHistoryRead(tc.w, historyGenerousBudget()), 0, 0
					r.limits.OwnerPageRows, r.limits.OwnerPageBytes = tc.rows, 48*uint64(tc.rows)
					reached = false
					var failure *imageHistoryFailure
					var direct error
					err := r.attempt(t, nil, historyHeld(func(s *imageHistoryScope) error {
						r.hook = func(string) {
							if calls++; calls == at {
								reached = true
								fault.apply(r)
							}
						}
						failure, direct = tc.read(s, func() error {
							if reached {
								late++
							}
							r.observe("delivery")
							return nil
						})
						r.hook = nil
						return direct
					}))
					if !reached {
						logicalMDBXAssert(t, err == nil && failure == nil && at > 16, "without a fault: %v after %d callbacks", err, calls)
						continue
					}
					assertHistoryRefusal(t, err, fault.kind, fault.cause)
					r.next(t, old[tc.w], nil)
					logicalMDBXAssert(t, late <= unseen[fault.name] && (at > 1 || direct != nil && r.alias.Spent() == historyBudget{}), "callback %d: late=%d spent=%+v", at, late, r.alias.Spent())
					if direct == nil {
						accepted++
						continue
					}
					verdict, cause := historyApplication(err)
					assertHistoryEvidence(t, failure, direct, tc.row, verdict, cause)
				}
				logicalMDBXAssert(t, accepted == unseen[fault.name], "the read succeeded after %d faults, want %d", accepted, unseen[fault.name])
			})
		}
	}
	logicalMDBXAssert(t, w.image(t) == before, "stored bytes changed")
}

func testHistoryReadUnwind(t *testing.T, small, _ map[uint64]*historyStored) {
	w := small[721].open(t)
	stream := func(consume func() error) historyRead {
		return func(s *imageHistoryScope) (*imageHistoryFailure, error) {
			return s.stream(true, ImageSeedRoleCurrentV1, func(uint64, mdbx.PrefixRow) error { return consume() })
		}
	}
	point := func(consume func() error) historyRead {
		return func(s *imageHistoryScope) (*imageHistoryFailure, error) {
			return s.get(w.historyPoint(t, 2, ImageSeedRoleCurrentV1, 0), func([]byte) error { return consume() })
		}
	}
	for _, tc := range []struct {
		name  string
		read  func(func() error) historyRead
		at    int
		spent historyBudget
	}{
		{"stream", stream, 2, historyBudget{RangePages: 1, CursorPulls: 65, PageBytes: 16_384, Comparisons: 2, Work: 67}},
		{"get", point, 1, historyBudget{PointReads: 1, Comparisons: 1, Work: 1}},
	} {
		for _, exit := range []struct {
			name string
			run  func()
			want any
		}{{"panic", func() { panic(errHistoryEffect) }, errHistoryEffect}, {"goexit", runtime.Goexit, nil}} {
			t.Run(tc.name+"/"+exit.name, func(t *testing.T) {
				old, before := w.captureOld(t), w.image(t)
				r, done, calls, returned := newHistoryRun(w, historyGenerousBudget()), make(chan struct{}), 0, false
				r.limits = historyRowLimits(64, 64, 16_384, 16_384)
				var got any
				go func() {
					defer close(done)
					defer func() { got = recover() }()
					_ = r.attempt(t, nil, historyHeld(func(s *imageHistoryScope) error {
						_, err := tc.read(func() error {
							if calls++; calls == tc.at {
								exit.run()
							}
							return nil
						})(s)
						return err
					}))
					returned = true
				}()
				logicalMDBXAssert(t, waitImageEntryDone(t, done, "unwound reader"), "reader did not exit")
				logicalMDBXAssert(t, got == exit.want && !returned && calls == tc.at && r.alias.Spent() == tc.spent, "exit = %v returned=%t calls=%d spent=%+v", got, returned, calls, r.alias.Spent())
				r.next(t, old, nil)
				logicalMDBXAssert(t, w.image(t) == before, "stored bytes changed")
				failure, err := r.read(t, false, tc.read(func() error { calls++; return nil }))
				logicalMDBXAssert(t, err == nil && failure == nil, "read after an unwind: %v", err)
			})
		}
	}
}

// testHistoryRefusedLocation requires the reader's own refusal of a location without a target generation.
func testHistoryRefusedLocation(t *testing.T, small, _ map[uint64]*historyStored) {
	w := small[721].open(t)
	hash, old := w.facts[1].Hash, w.captureOld(t)
	for _, role := range []ImageSeedRoleV1{ImageSeedRoleCurrentV1, ImageSeedRoleLagV1, 3} {
		for _, owner := range []bool{false, true} {
			t.Run(fmt.Sprintf("role_%d/owner_%t", role, owner), func(t *testing.T) {
				r, rank := newHistoryRead(w, historyGenerousBudget()), uint8(2)
				minBytes := uint64(120)
				if owner {
					rank, minBytes = 7, 48
				}
				zero := func(in *historyInput) {
					in.ExpectedOriginal.Destination.TargetCurrentID, in.ExpectedOriginal.Destination.TargetLagID = 0, 0
				}
				if role == 3 {
					zero = func(*historyInput) {}
				}
				verdict := imageHistoryVerdict{origin: "native read", disposition: "local invariant"}
				refused := func(row imageHistoryRow, call historyRead) {
					var failure *imageHistoryFailure
					err := r.attempt(t, zero, historyHeld(func(s *imageHistoryScope) (err error) {
						failure, err = call(s)
						return err
					}))
					engine, ok := any(err).(*mdbx.EngineError)
					logicalMDBXAssert(t, ok && engine.Class == mdbx.EngineInvalidInput, "refused location: %v", err)
					assertHistoryEvidence(t, failure, err, row, verdict, err)
					r.next(t, old, nil)
				}
				consumed := func() error { t.Error("refused location delivered a row"); return nil }
				refused(imageHistoryRow{rank: rank, role: role, known: true, height: 1, hash: hash}, func(s *imageHistoryScope) (*imageHistoryFailure, error) {
					return s.get(s.indexRow(owner, role, 1, hash), func([]byte) error { return consumed() })
				})
				refused(imageHistoryRow{rank: rank, role: role, key: make([]byte, 8)}, func(s *imageHistoryScope) (*imageHistoryFailure, error) {
					return s.stream(owner, role, func(uint64, mdbx.PrefixRow) error { return consumed() })
				})
				want := historyBudget{PointReads: 1, RangePages: 1, CursorPulls: 2, PageBytes: minBytes, Comparisons: 1, Work: 3}
				logicalMDBXAssert(t, r.alias.Spent() == want && r.alias.Observed() == ImageCompleteHistoryObservedV1{}, "refused locations: spent %+v", r.alias.Spent())
			})
		}
	}
}

// testHistoryCapturedGenerations clears the caller's destination after entry and requires the index reads to use the captured generations.
func testHistoryCapturedGenerations(t *testing.T, small, _ map[uint64]*historyStored) {
	w := small[721].open(t)
	r, reads, old := newHistoryRun(w, historyGenerousBudget()), 0, w.captureOld(t)
	r.limits = historyRowLimits(64, 64, 16_384, 16_384)
	err := r.attempt(t, nil, func(in *historyInput, s *imageHistoryScope) error {
		in.ExpectedOriginal.Destination, r.edited = ImageDestinationV1{}, true
		return s.hold(func() error {
			for _, role := range historyRoles {
				for _, rank := range []uint8{2, 7} {
					delivered, row := 0, w.indexRow(t, rank, role, 1)
					_, err := s.stream(rank == 7, role, expectRows(t, w.indexRows(t, rank, role, 721), &delivered))
					logicalMDBXAssert(t, err == nil && delivered == 721, "rank %d role %d: %v rows=%d", rank, role, err, delivered)
					_, err = s.get(s.indexRow(rank == 7, role, 1, w.facts[1].Hash), func(value []byte) error {
						reads++
						logicalMDBXAssert(t, bytes.Equal(value, row.Value), "rank %d role %d value = %x", rank, role, value)
						return nil
					})
					logicalMDBXAssert(t, err == nil, "rank %d role %d point: %v", rank, role, err)
				}
			}
			return nil
		})
	})
	logicalMDBXAssert(t, err == nil && reads == 4, "captured generations: %v reads=%d", err, reads)
	r.next(t, old, nil)
}

// testHistoryGenesisBase reads the only archived height of an image whose base is the genesis block.
func testHistoryGenesisBase(t *testing.T, _, _ map[uint64]*historyStored) {
	w := newHistoryWorld(t, 0x63, 1, mdbx.StorageProfileArchiveV1, true)
	w.archive(t, 1)
	r, delivered, header := newHistoryRead(w, historyGenerousBudget()), 0, []byte(nil)
	failure, err := r.read(t, false, func(s *imageHistoryScope) (*imageHistoryFailure, error) {
		for _, role := range historyRoles {
			for _, rank := range []uint8{2, 7} {
				_, err := s.stream(rank == 7, role, expectRows(t, w.indexRows(t, rank, role, 1), &delivered))
				logicalMDBXAssert(t, err == nil && delivered == 1, "rank %d role %d: %v rows=%d", rank, role, err, delivered)
			}
		}
		if failure, err := s.get(w.historyPoint(t, 3, 0, 0), func(value []byte) error { header = value; return nil }); err != nil {
			return failure, err
		}
		return s.verifyBody(w.facts[0])
	})
	logicalMDBXAssert(t, err == nil && failure == nil && bytes.Equal(header, w.genesis[:mdbx.Initial148HeaderBytes]), "genesis base: %v header=%x", err, header)
}

// testHistoryRepeatedReads repeats complete, stopped, missing, damaged and refused reads in one scope, with a point read inside each delivery of a
// stream. Every read starts anew and leaves the delivered bytes and the evidence of the earlier ones as they were.
func testHistoryRepeatedReads(t *testing.T, small, _ map[uint64]*historyStored) {
	w, role := small[720].open(t), ImageSeedRoleLagV1
	r := newHistoryRun(w, historyGenerousBudget())
	r.limits = historyRowLimits(64, 64, 16_384, 16_384)
	point, opened := historyBudget{PointReads: 1, Comparisons: 1, Work: 1}, historyBudget{PointReads: 1, BodyVisits: 1, Work: 1}
	stopped := historyBudget{RangePages: 1, CursorPulls: 65, PageBytes: 16_384, Comparisons: 1, Work: 66}
	complete := historyBudget{PointReads: 720, RangePages: 12, CursorPulls: 780, PageBytes: 196_608, Comparisons: 1_440, Work: 2_220}
	r.leave(historySum(complete, stopped, point, point, opened, complete, stopped, point, point, opened, complete, point))
	prefix, owners := w.historyPrefix(7, role), w.indexRows(t, 7, role, 720)
	present, missing := w.historyPoint(t, 2, role, 1), w.historyPoint(t, 2, role, 720)
	failure, err := r.read(t, false, func(s *imageHistoryScope) (*imageHistoryFailure, error) {
		var checks []func()
		ended := func(row imageHistoryRow, verdict imageHistoryVerdict, cause error) func(*imageHistoryFailure, error) {
			return func(failure *imageHistoryFailure, err error) {
				check := func() { assertHistoryEvidence(t, failure, err, row, verdict, cause) }
				check()
				checks = append(checks, check)
			}
		}
		all := func() {
			var rows, want []mdbx.PrefixRow
			failure, err := s.stream(true, role, func(ordinal uint64, row mdbx.PrefixRow) error {
				logicalMDBXAssert(t, ordinal == uint64(len(rows)/2), "row %d has ordinal %d", len(rows)/2, ordinal)
				index := w.indexRow(t, 2, role, binary.BigEndian.Uint64(row.Value))
				want = append(want, owners[ordinal], index)
				_, err := s.get(imageHistoryRow{rank: 2, key: index.Key}, func(value []byte) error {
					rows = append(rows, row, mdbx.PrefixRow{Key: index.Key, Value: value})
					return nil
				})
				return err
			})
			logicalMDBXAssert(t, err == nil && failure == nil && len(rows) == 2*720 && reflect.DeepEqual(rows, want), "repeated stream: %v rows=%d", err, len(rows)/2)
		}
		stop := func([]byte) error { return errHistoryEffect }
		verdict, cause := historyApplication(errHistoryEffect)
		for range 2 {
			all()
			ended(prefix, verdict, cause)(s.stream(true, role, func(uint64, mdbx.PrefixRow) error { return errHistoryEffect }))
			ended(missing, imageHistoryVerdict{origin: "stored row", field: "missing row"}, nil)(s.get(missing, stop))
			ended(present, verdict, cause)(s.get(present, stop))
			ended(w.historyPoint(t, 4, 0, 720), imageHistoryVerdict{"shared damage", "missing row", "integrity", "nonlocalizable"}, nil)(s.verifyBody(w.facts[720]))
		}
		all()
		refused := func(row imageHistoryRow) func(*imageHistoryFailure, error) {
			return func(failure *imageHistoryFailure, err error) {
				assertHistoryRefusal(t, err, imageHistoryCapacity, nil)
				verdict, cause := historyApplication(err)
				ended(row, verdict, cause)(failure, err)
			}
		}
		refused(prefix)(s.stream(true, role, func(uint64, mdbx.PrefixRow) error { return errHistoryEffect }))
		refused(w.historyPoint(t, 4, 0, 719))(s.verifyBody(w.facts[719]))
		failure, err := s.get(present, func([]byte) error { return nil })
		for _, check := range checks {
			check()
		}
		return failure, err
	})
	observed := ImageCompleteHistoryObservedV1{CompletedRows: 3*720 + 2*64, ObservedPulls: 3*732 + 2*65}
	logicalMDBXAssert(t, err == nil && failure == nil && r.alias.Remaining() == historyBudget{} && r.alias.Observed() == observed, "repeated reads: %v left=%+v observed=%+v", err, r.alias.Remaining(), r.alias.Observed())
}

func testHistoryNativeEvidence(t *testing.T, small, _ map[uint64]*historyStored) {
	w := &small[721].world
	pointWidth := mdbx.EngineError{Class: mdbx.EngineIntegrity, Operation: "get", Code: -30796, Diagnostic: "invalid tree native representation", Cause: errHistoryEffect}
	pageWidth := mdbx.EngineError{Class: mdbx.EngineIntegrity, Operation: "prefix-page", Code: -30793, Diagnostic: "stored value width outside SchemaV2 bound", ReopenRequired: true}
	changed := func(engine mdbx.EngineError, change func(*mdbx.EngineError)) error {
		change(&engine)
		return &engine
	}
	classify := func(t *testing.T, row imageHistoryRow, native error, want imageHistoryVerdict) {
		f := &imageHistoryFailure{imageHistoryRow: row}
		failure, err := f.finish(f.native(native))
		c := imageHistoryCheck{failure: failure}
		c.classify()
		assertHistoryEvidence(t, failure, err, row, want, native)
	}
	verdict := func(field, disposition, localization string) imageHistoryVerdict {
		return imageHistoryVerdict{"native read", field, disposition, localization}
	}
	target, damage := verdict("row width", "integrity", "target index candidate"), verdict("", "integrity", "nonlocalizable")
	incomplete, local, capacity := verdict("", "incomplete read", ""), verdict("", "local invariant", ""), verdict("", "storage capacity", "")
	index, prefix := w.historyPoint(t, 2, ImageSeedRoleCurrentV1, 5), w.historyPrefix(2, ImageSeedRoleLagV1)
	control, header, body := imageHistoryRow{key: []byte{0}}, w.historyPoint(t, 3, 0, 5), w.historyPoint(t, 4, 0, 5)
	rows := []imageHistoryRow{control, header, body}
	for _, role := range historyRoles {
		for _, rank := range []uint8{2, 7} {
			point, page := w.historyPoint(t, rank, role, 5), w.historyPrefix(rank, role)
			rows = append(rows, point, page)
			t.Run(fmt.Sprintf("target_width/rank_%d/role_%d", rank, role), func(t *testing.T) {
				classify(t, point, &pointWidth, target)
				classify(t, page, &pageWidth, target)
			})
		}
	}
	// Codes that the engine gives to each class. Neither the code, the operation, a cause nor the row changes the disposition of a class.
	for _, shape := range []struct {
		mdbx.EngineError
		want imageHistoryVerdict
	}{
		{mdbx.EngineError{Class: mdbx.EngineCapacity, Code: 12}, capacity},
		{mdbx.EngineError{Class: mdbx.EngineCapacity, Code: -30792}, capacity},
		{mdbx.EngineError{Class: mdbx.EngineCapacity, Code: -30785, ReopenRequired: true}, capacity},
		{mdbx.EngineError{Class: mdbx.EngineInvalidInput, Code: 22}, local},
		{mdbx.EngineError{Class: mdbx.EngineInvalidInput, Code: -30781}, local},
		{mdbx.EngineError{Class: mdbx.EngineLocalInvariant, Code: -30779}, local},
		{mdbx.EngineError{Class: mdbx.EngineLocalInvariant, Code: -30416, ReopenRequired: true}, local},
		{mdbx.EngineError{Class: mdbx.EngineIO, Code: 5}, incomplete},
		{mdbx.EngineError{Class: mdbx.EngineConcurrency, Code: 35}, incomplete},
		{mdbx.EngineError{Class: mdbx.EngineConcurrency, Code: -30778}, incomplete},
		{mdbx.EngineError{Class: mdbx.EngineTransaction, Code: -30788}, incomplete},
		{mdbx.EngineError{Class: mdbx.EngineStateMismatch, Code: -30779}, incomplete},
		{mdbx.EngineError{Class: "Unknown", Code: -30796}, incomplete},
		{mdbx.EngineError{Class: mdbx.EngineIntegrity, Code: -30797, ReopenRequired: true}, damage},
		{mdbx.EngineError{Class: mdbx.EngineIntegrity, Code: -30796, ReopenRequired: true}, damage},
		{mdbx.EngineError{Class: mdbx.EngineIntegrity, Code: -30793}, damage},
	} {
		t.Run(fmt.Sprintf("%s/%d", shape.Class, shape.Code), func(t *testing.T) {
			for _, row := range rows {
				for _, operation := range []string{"get", "prefix-page"} {
					for _, cause := range []error{nil, errHistoryEffect} {
						engine := shape.EngineError
						engine.Operation, engine.Diagnostic, engine.Cause = operation, "native refusal", cause
						classify(t, row, &engine, shape.want)
					}
				}
			}
		})
	}
	for _, tc := range []struct {
		name string
		row  imageHistoryRow
		err  error
		want imageHistoryVerdict
	}{
		{"control_width", control, &pointWidth, damage},
		{"header_width", header, &pointWidth, damage},
		{"body_width", body, &pointWidth, damage},
		{"prefix_without_generation", imageHistoryRow{rank: 2, key: make([]byte, 8)}, &pageWidth, damage},
		{"backend_get", index, changed(pointWidth, func(e *mdbx.EngineError) { e.Diagnostic, e.ReopenRequired, e.Cause = "MDBX_CORRUPTED", true, nil }), damage},
		{"point_operation", index, changed(pointWidth, func(e *mdbx.EngineError) { e.Operation = "prefix-page" }), damage},
		{"point_code", index, changed(pointWidth, func(e *mdbx.EngineError) { e.Code = -30793 }), damage},
		{"point_diagnostic", index, changed(pointWidth, func(e *mdbx.EngineError) { e.Diagnostic = "MDBX_CORRUPTED" }), damage},
		{"point_reopen", index, changed(pointWidth, func(e *mdbx.EngineError) { e.ReopenRequired = true }), damage},
		{"point_cause", index, changed(pointWidth, func(e *mdbx.EngineError) { e.Cause = nil }), damage},
		{"point_observation", index, changed(pointWidth, func(e *mdbx.EngineError) { e.TreeObservation = &mdbx.TreeObservationV1{} }), damage},
		{"page_operation", prefix, changed(pageWidth, func(e *mdbx.EngineError) { e.Operation = "get" }), damage},
		{"page_code", prefix, changed(pageWidth, func(e *mdbx.EngineError) { e.Code = -30796 }), damage},
		{"page_diagnostic", prefix, changed(pageWidth, func(e *mdbx.EngineError) { e.Diagnostic = "stored key outside SchemaV2 prefix-page domain" }), damage},
		{"page_reopen", prefix, changed(pageWidth, func(e *mdbx.EngineError) { e.ReopenRequired = false }), damage},
		{"page_cause", prefix, changed(pageWidth, func(e *mdbx.EngineError) { e.Cause = errHistoryEffect }), damage},
		{"page_observation", prefix, changed(pageWidth, func(e *mdbx.EngineError) { e.TreeObservation = &mdbx.TreeObservationV1{} }), damage},
		{"point_class", index, changed(pointWidth, func(e *mdbx.EngineError) { e.Class = mdbx.EngineIO }), incomplete},
		{"page_class", prefix, changed(pageWidth, func(e *mdbx.EngineError) { e.Class = mdbx.EngineIO }), incomplete},
		{"wrapped_width", index, fmt.Errorf("wrapped: %w", &pointWidth), incomplete},
		{"joined_page_width", prefix, errors.Join(&pageWidth), incomplete},
	} {
		t.Run(tc.name, func(t *testing.T) { classify(t, tc.row, tc.err, tc.want) })
	}
}

func testHistoryShortWindow(t *testing.T, _, _ map[uint64]*historyStored) {
	for _, tc := range []struct {
		n    int
		err  error
		want error
	}{{4, nil, nil}, {3, nil, io.ErrUnexpectedEOF}, {0, nil, io.ErrUnexpectedEOF}, {3, io.EOF, io.EOF}, {4, errHistoryEffect, errHistoryEffect}} {
		t.Run(fmt.Sprintf("%d/%v", tc.n, tc.err), func(t *testing.T) {
			f, dst := &imageHistoryFailure{imageHistoryRow: sharedImageHistoryRow(4, 1, testHashByte(1))}, make([]byte, 4)
			row := f.imageHistoryRow
			failure, err := f.finish(f.window(func(got []byte, offset uint64) (int, error) {
				logicalMDBXAssert(t, len(got) == 4 && &got[0] == &dst[0] && offset == 9, "window: %d at %d", len(got), offset)
				return tc.n, tc.err
			}, dst, 9))
			if tc.want == nil {
				logicalMDBXAssert(t, failure == nil && err == nil, "full window: %v", err)
				return
			}
			assertHistoryEvidence(t, failure, err, row, imageHistoryVerdict{origin: "native read", disposition: "incomplete read"}, tc.want)
		})
	}
}

type (
	historyReceipt = ImageCompleteHistoryCoverageV1
	historyLaw     = ImageCompleteErrorV1
	historyUse     func(in *historyInput, receipt historyReceipt)
)

func (r *historyRun) verify(t *testing.T, edit func(*historyInput), use historyUse) (failure *imageHistoryFailure, err error) {
	t.Helper()
	var direct error
	err = r.update(t, edit, func(in *historyInput, _ func(historyInput) bool) error {
		var receipt historyReceipt
		receipt, failure, direct = in.CheckHistoryMDBX(r)
		r.hook = nil
		accepted := direct == nil
		logicalMDBXAssert(t, (failure == nil) == accepted && (receipt == historyReceipt{}) == !accepted, "result: receipt=%+v failure=%+v err=%v", receipt, failure, direct)
		logicalMDBXAssert(t, (failure.Error() == "<nil>" && failure.Unwrap() == nil) == accepted, "text of the evidence: %v for %v", failure, direct)
		logicalMDBXAssert(t, receipt.MatchesScope(in) == accepted && receipt.MatchesCheckpoint(r.w.checkpoint) == accepted, "receipt matches: %v", direct)
		logicalMDBXAssert(t, accepted || !receipt.expire(), "the zero receipt expired")
		if use != nil {
			use(in, receipt)
		}
		return direct
	})
	logicalMDBXAssert(t, any(err) == any(direct), "planner error = %v, want %v", err, direct)
	return failure, err
}

// check is verify between two looks at the store. The next update must find the state of before the call or, on a consumed store, its retained error.
func (r *historyRun) check(t *testing.T, consumes bool, edit func(*historyInput), use historyUse) (failure *imageHistoryFailure, err error) {
	t.Helper()
	var old [32]byte
	if !consumes {
		old = r.w.captureOld(t)
	}
	failure, err = r.verify(t, edit, use)
	r.arm = nil
	var retained error
	if consumes {
		retained = err
	}
	r.next(t, old, retained)
	return failure, err
}

func (r *historyRun) accept(t *testing.T, edit func(*historyInput), use historyUse) {
	t.Helper()
	failure, err := r.check(t, false, edit, use)
	logicalMDBXAssert(t, err == nil && failure == nil, "complete call: %v", err)
}

func (r *historyRun) stops(t *testing.T, edit func(*historyInput), row imageHistoryRow, kind imageHistoryRefusalKind, cause error, spent historyBudget, observed ImageCompleteHistoryObservedV1) {
	t.Helper()
	failure, err := r.check(t, false, edit, nil)
	assertHistoryStopped(t, failure, err, row, kind, cause)
	r.assertSpent(t, spent, observed)
}

func (r *historyRun) assertSpent(t *testing.T, want historyBudget, observed ImageCompleteHistoryObservedV1) {
	t.Helper()
	logicalMDBXAssert(t, r.alias.Spent() == want && r.alias.Observed() == observed, "spent %+v observed %+v, want %+v %+v", r.alias.Spent(), r.alias.Observed(), want, observed)
}

func historyLawError(kind ImageCompleteFailureKindV1, source ImageCompleteSourceV1, field ImageCompleteFieldV1, cause error) historyLaw {
	return historyLaw{Kind: kind, Source: source, Field: field, Cause: cause}
}

func assertHistoryLaw(t *testing.T, failure *imageHistoryFailure, err error, want historyLaw, disposition string) {
	t.Helper()
	law, direct := any(err).(*historyLaw)
	logicalMDBXAssert(t, direct && *law == want, "validator error = %+v, want %+v", err, want)
	localization := ""
	if disposition == "integrity" {
		localization = "nonlocalizable"
	}
	assertHistoryEvidence(t, failure, err, imageHistoryRow{key: []byte{2}}, imageHistoryVerdict{"qualification", "", disposition, localization}, err)
}

func assertHistoryStopped(t *testing.T, failure *imageHistoryFailure, err error, row imageHistoryRow, kind imageHistoryRefusalKind, cause error) {
	t.Helper()
	assertHistoryRefusal(t, err, kind, cause)
	disposition := map[imageHistoryRefusalKind]string{
		"invalid input": "local invariant", "invalid bound": "storage capacity", "charge overflow": "storage capacity",
		"insufficient capacity": "storage capacity", "canceled": "local canceled", "stale source guard": "stale local plan",
	}[kind]
	assertHistoryEvidence(t, failure, err, row, imageHistoryVerdict{origin: string(kind), disposition: disposition}, err)
}

func historyShortPrefix() historyLaw {
	return historyLawError(ImageCompleteFailureUnfinishedHistoryV1, ImageCompleteSourceStoredCheckpointV1, ImageCompleteFieldArchiveBodyCountV1, nil)
}

func historySummaryConflict(field ImageCompleteFieldV1) historyLaw {
	return historyLawError(ImageCompleteFailureContradictionV1, ImageCompleteSourceTerminalSummaryV1, field, nil)
}

func historyPoints(count uint64) historyBudget {
	return historyBudget{PointReads: count, Comparisons: count, Work: count}
}

func (w *historyTestWorld) openingCosts() []historyBudget {
	payload := uint64(len(logicalMDBXMust(w.checkpoint.Encode())))
	return []historyBudget{historyPoints(4), {HashBytes: 242 * (payload / 34), Comparisons: 1, Work: 1}, {HashBytes: max(19, 121*uint64(len(w.entries.frontier.Levels))), Work: 262_144}, {HashBytes: payload, Work: 1}}
}

func (w *historyTestWorld) openingCost() historyBudget {
	return historySum(w.openingCosts()...)
}

func historyHeaderCost() historyBudget {
	return historyBudget{HeaderLookups: 1, HashBytes: 148, Comparisons: 1, Work: 2}
}

func (w *historyTestWorld) heightsCost(count uint64) (sum historyBudget) {
	for height := range count {
		sum = historySum(sum, historyHeaderCost(), historyPoints(5), historyBodyCost(uint64(len(w.body(height)))))
	}
	return sum
}

func historyPrefixCost(owner bool, count, pages, rows uint64, limits ImageCompleteHistoryLimitsV1) (cost historyBudget, observed ImageCompleteHistoryObservedV1) {
	cost, maxRows, maxBytes := historyBudget{Comparisons: rows, Work: rows}, uint64(limits.IndexPageRows), limits.IndexPageBytes
	if owner {
		cost = historySum(cost, historyPoints(rows))
		maxRows, maxBytes = uint64(limits.OwnerPageRows), limits.OwnerPageBytes
	}
	pulls, returned := pages*(maxRows+1), min(count, pages*historyPageRows(owner, limits))
	cost = historySum(cost, historyBudget{RangePages: pages, CursorPulls: pulls, PageBytes: pages * maxBytes, Work: pulls})
	return cost, ImageCompleteHistoryObservedV1{CompletedRows: returned, ObservedPulls: returned + pages}
}

func historyPageRows(owner bool, limits ImageCompleteHistoryLimitsV1) uint64 {
	if owner {
		return min(uint64(limits.OwnerPageRows), limits.OwnerPageBytes/48)
	}
	return min(uint64(limits.IndexPageRows), limits.IndexPageBytes/120)
}

func historyPagesCost(count uint64, prefixes int, limits ImageCompleteHistoryLimitsV1) (cost historyBudget, observed ImageCompleteHistoryObservedV1) {
	for i := range prefixes {
		owner := i >= 2
		size := historyPageRows(owner, limits)
		part, rows := historyPrefixCost(owner, count, max(1, (count+size-1)/size), count, limits)
		cost = historySum(cost, part)
		observed.CompletedRows += rows.CompletedRows
		observed.ObservedPulls += rows.ObservedPulls
	}
	return cost, observed
}

func (r *historyRun) coverageCost() (historyBudget, ImageCompleteHistoryObservedV1) {
	committed := r.w.checkpoint.ArchiveBodyCount
	if committed == nil {
		return r.w.openingCost(), ImageCompleteHistoryObservedV1{}
	}
	pages, observed := historyPagesCost(*committed, 4, r.limits)
	return historySum(r.w.openingCost(), r.w.heightsCost(*committed), pages), observed
}

func assertHistoryCovered(t *testing.T, w *historyTestWorld, limits ImageCompleteHistoryLimitsV1, edit func(*historyInput)) (spent historyBudget, observed ImageCompleteHistoryObservedV1) {
	t.Helper()
	for range 2 {
		r, lookups := newHistoryRead(w, historyGenerousBudget()), uint64(0)
		r.limits = limits
		r.header = func(fact *ImageCompleteHeaderFactV1) {
			logicalMDBXAssert(t, fact.Height == lookups, "lookup %d of height %d", lookups, fact.Height)
			lookups++
		}
		r.accept(t, edit, nil)
		spent, observed = r.coverageCost()
		logicalMDBXAssert(t, lookups == spent.HeaderLookups, "coverage: lookups=%d", lookups)
		r.assertSpent(t, spent, observed)
	}
	return spent, observed
}

func TestImageCompleteHistoryMDBXCoverage(t *testing.T) {
	single := historyRowLimits(1, 1, 120, 48)
	for _, tc := range []struct {
		name     string
		spec     historyWorldSpec
		want     historyBudget
		observed ImageCompleteHistoryObservedV1
	}{
		{"pruned_empty", historyWorldSpec{profile: mdbx.StorageProfilePrunedV1}, historyBudget{PointReads: 4, HashBytes: 4_440, Comparisons: 5, Work: 262_150}, ImageCompleteHistoryObservedV1{}},
		{"pruned_one", historyWorldSpec{count: 1, profile: mdbx.StorageProfilePrunedV1}, historyBudget{PointReads: 4, HashBytes: 4_994, Comparisons: 5, Work: 262_150}, ImageCompleteHistoryObservedV1{}},
		{"pruned_six", historyWorldSpec{count: 6, profile: mdbx.StorageProfilePrunedV1}, historyBudget{PointReads: 4, HashBytes: 6_329, Comparisons: 5, Work: 262_150}, ImageCompleteHistoryObservedV1{}},
		{"pruned_genesis_base", historyWorldSpec{profile: mdbx.StorageProfilePrunedV1, genesisBase: true}, historyBudget{PointReads: 4, HashBytes: 4_994, Comparisons: 5, Work: 262_150}, ImageCompleteHistoryObservedV1{}},
		{"archive_genesis_base", historyWorldSpec{profile: mdbx.StorageProfileArchiveV1, genesisBase: true}, historyBudget{
			PointReads: 13, RangePages: 4, CursorPulls: 8, HeaderLookups: 1, BodyVisits: 1, PageBytes: 336, BodyBytes: 298, HashBytes: 6_736, Comparisons: 18, Work: 262_173,
		}, ImageCompleteHistoryObservedV1{CompletedRows: 4, ObservedPulls: 8}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newHistorySpecWorld(t, 0x64, tc.spec)
			if tc.spec.profile == mdbx.StorageProfileArchiveV1 {
				w.archive(t, 1)
			}
			for name, edit := range map[string]func(*historyInput){"outer_intent": nil, "carrier_only": func(in *historyInput) { in.OuterIntent = nil }} {
				spent, observed := assertHistoryCovered(t, w, single, edit)
				logicalMDBXAssert(t, spent == tc.want && observed == tc.observed, "%s: totals %+v %+v", name, spent, observed)
			}
		})
	}
	small, large := newHistoryArchives(t, 0x65, false, 721)[721], newHistoryArchives(t, 0x66, true, 721)[721]
	complete := historyBudget{
		PointReads: 6_493, RangePages: 2_884, CursorPulls: 5_768, HeaderLookups: 721, BodyVisits: 721,
		PageBytes: 242_256, BodyBytes: 214_858, HashBytes: 1_256_551, Comparisons: 9_378, Work: 278_733,
	}
	paged := func(pages, pulls, bytes, work uint64) historyBudget {
		budget := complete
		budget.RangePages, budget.CursorPulls, budget.PageBytes, budget.Work = pages, pulls, bytes, work
		return budget
	}
	wide := complete
	wide.PointReads, wide.BodyBytes, wide.HashBytes, wide.Work = 6_494, 280_097, 1_995_805, 278_734
	for _, tc := range []struct {
		name   string
		stored *historyStored
		limits ImageCompleteHistoryLimitsV1
		want   historyBudget
		pulls  uint64
	}{
		{"one_row_pages", small, single, complete, 5_768},
		{"row_limited_pages", small, historyRowLimits(64, 64, 16_384, 16_384), paged(48, 3_120, 786_432, 276_085), 2_932},
		{"byte_limited_pages", small, historyRowLimits(64, 64, 240, 96), paged(1_444, 93_860, 242_592, 366_825), 4_328},
		{"asymmetric_pages", small, historyRowLimits(64, 32, 8_192, 2_048), paged(70, 3_078, 290_816, 276_043), 2_954},
		{"two_window_body", large, single, wide, 5_768},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spent, observed := assertHistoryCovered(t, tc.stored.open(t), tc.limits, nil)
			logicalMDBXAssert(t, spent == tc.want && observed == ImageCompleteHistoryObservedV1{CompletedRows: 2_884, ObservedPulls: tc.pulls}, "totals %+v %+v", spent, observed)
		})
	}
}

type historyLawCase struct {
	name        string
	edit        func(*historyInput)
	want        historyLaw
	disposition string
	paid        int // opening debits before the refusal
}

func testHistoryLawCases(t *testing.T, w *historyTestWorld, cases []historyLawCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in, costs := newHistoryRead(w, historyGenerousBudget()).input(nil, nil), w.openingCosts()
			tc.edit(&in) // the supplied levels set the price of the fold
			costs[2].HashBytes = max(19, 121*uint64(min(288, len(in.TerminalSummary.Frontier.Levels))))
			for range 2 {
				spent := historySum(costs[:tc.paid]...)
				r := newHistoryRead(w, historyGenerousBudget()).ending(t, spent, 0)
				failure, err := r.check(t, false, tc.edit, nil)
				assertHistoryLaw(t, failure, err, tc.want, tc.disposition)
				r.assertSpent(t, spent, ImageCompleteHistoryObservedV1{})
			}
		})
	}
}

func historyOuterCause(t *testing.T, w *historyTestWorld, change func(*ImageSourceIntentV1)) error {
	t.Helper()
	outer := w.intent
	change(&outer)
	tree, present := (&imageEntryWorld{store: w.store}).readAuthority(t)
	_, cause := ClassifyImageSourceAuthorityV1(tree, &outer)
	logicalMDBXAssert(t, present && cause != nil, "classified outer intent: cause=%v", cause)
	return cause
}

func TestImageCompleteHistoryMDBXControls(t *testing.T) {
	t.Run("drained_pair", testHistoryDrainedPair)
	w := newHistoryWorld(t, 0x68, 6, mdbx.StorageProfilePrunedV1, false)
	t.Run("opening", func(t *testing.T) { testHistoryOpening(t, w) })
	t.Run("validators", func(t *testing.T) { testHistoryValidators(t, w) })
	t.Run("small_image", func(t *testing.T) {
		testHistoryLawCases(t, newHistoryWorld(t, 0x69, 0, mdbx.StorageProfilePrunedV1, false), []historyLawCase{
			{"key_without_entries", func(in *historyInput) { in.TerminalSummary.LastKey = new([36]byte) }, historySummaryConflict(ImageCompleteFieldLastKeyV1), "local invariant", 3},
			{"entry_of_empty_root", func(in *historyInput) {
				in.TerminalSummary.EntryCount, in.TerminalSummary.LogicalBytes, in.TerminalSummary.LastKey = 1, 56, new([36]byte)
				in.TerminalSummary.Frontier.LeafDigest = in.TerminalSummary.UTXORoot
				in.TerminalSummary.Top = mdbx.TreeTopV1{Kind: mdbx.TreeTopLeafV1, Node: &mdbx.TreeNodeIDV1{Kind: mdbx.TreeNodeLeafV1, Depth: 288}}
			}, historySummaryConflict(ImageCompleteFieldEntryCountV1), "local invariant", 3},
		})
		one := []historyLawCase{
			{"other_image", func(in *historyInput) {
				in.TerminalSummary.LogicalBytes, in.TerminalSummary.Frontier.LeafDigest, in.TerminalSummary.UTXORoot = 90, testHashByte(0x71), testHashByte(0x71)
			}, historySummaryConflict(ImageCompleteFieldLogicalBytesV1), "local invariant", 3},
			{"key_off_its_top", func(in *historyInput) { in.TerminalSummary.LastKey[35]++ }, historySummaryConflict(ImageCompleteFieldLastKeyV1), "local invariant", 3},
			{"key_of_one_entry", func(in *historyInput) { in.TerminalSummary.LastKey[35]++; in.TerminalSummary.Top.Node.RoutingKey[35]++ }, historySummaryConflict(ImageCompleteFieldLastKeyV1), "local invariant", 3},
			{"lower_key_of_one_entry", func(in *historyInput) { in.TerminalSummary.LastKey[0]--; in.TerminalSummary.Top.Node.RoutingKey[0]-- }, historySummaryConflict(ImageCompleteFieldLastKeyV1), "local invariant", 3},
			{"added_entry", func(in *historyInput) {
				in.TerminalSummary.EntryCount, in.TerminalSummary.LogicalBytes = 2, 178
				in.TerminalSummary.Frontier.Levels = []ImageFrontierLevelV1{{Depth: 7, Zero: mdbx.TreeChildV1{ID: mdbx.TreeNodeIDV1{Kind: mdbx.TreeNodeLeafV1, Depth: 288}}}}
			}, historySummaryConflict(ImageCompleteFieldEntryCountV1), "local invariant", 3},
		}
		for _, length := range []uint64{90, 308, 309, 310, 311, 65_593, 65_594, 65_595, 65_596} { // no entry has 309, 310, 65594 or 65595 bytes
			one = append(one, historyLawCase{fmt.Sprintf("length_%d", length), func(in *historyInput) { in.TerminalSummary.LogicalBytes = length }, historySummaryConflict(ImageCompleteFieldLogicalBytesV1), "local invariant", 3})
		}
		testHistoryLawCases(t, newHistoryWorld(t, 0x70, 1, mdbx.StorageProfilePrunedV1, false), one)
	})
	small := newHistoryArchives(t, 0x6a, false, 719, 720, 721)
	t.Run("protected_headers", func(t *testing.T) { testHistoryProtectedHeaders(t, small) })
	t.Run("source_error", func(t *testing.T) { testHistorySourceError(t, small[720].open(t)) })
	t.Run("wide_work", func(t *testing.T) { testHistoryWideWork(t, &small[720].world) })
}

func testHistoryDrainedPair(t *testing.T) {
	limits := historyRowLimits(64, 64, 16_384, 16_384)
	assertHistoryCovered(t, newHistorySpecWorld(t, 0x6b, historyWorldSpec{count: 6, profile: mdbx.StorageProfilePrunedV1, drained: true}), limits, nil)
	w := newHistorySpecWorld(t, 0x6c, historyWorldSpec{count: 6, profile: mdbx.StorageProfileArchiveV1, drained: true})
	w.archive(t, 721)
	assertHistoryCovered(t, w, limits, nil)
	newHistoryRead(w, historyGenerousBudget()).accept(t, nil, func(in *historyInput, receipt historyReceipt) {
		target := in.ExpectedOriginal.Destination
		logicalMDBXAssert(t, target.TargetCurrentID == 5 && target.TargetLagID == 6, "target pair: %+v", target)
		other := *in
		other.ExpectedOriginal.Destination.TargetCurrentID, other.ExpectedOriginal.Destination.TargetLagID = 3, 4
		logicalMDBXAssert(t, !receipt.MatchesScope(&other), "the receipt matches the drained pair")
	})
}

type historyOpeningFault struct {
	name  string
	calls int
	apply func(*historyRun, *historyInput)
	check func(t *testing.T, failure *imageHistoryFailure, err error)
}

func historyOpeningFaults(stale *mdbx.Reader) []historyOpeningFault {
	stopped := func(kind imageHistoryRefusalKind, cause error) func(*testing.T, *imageHistoryFailure, error) {
		return func(t *testing.T, failure *imageHistoryFailure, err error) {
			assertHistoryStopped(t, failure, err, imageHistoryRow{}, kind, cause)
		}
	}
	config := mdbx.ConfigV1{}
	_, unencodable := config.Encode()
	return []historyOpeningFault{
		{"canceled", 3, func(r *historyRun, _ *historyInput) { r.end(context.Canceled) }, stopped("canceled", context.Canceled)},
		{"canceled_at_deadline", 3, func(r *historyRun, _ *historyInput) { r.end(errHistoryCtx); r.now = historyDeadline }, stopped("canceled", errHistoryCtx)},
		{"deadline_equality", 7, func(r *historyRun, _ *historyInput) { r.now = historyDeadline }, stopped("canceled", context.DeadlineExceeded)},
		{"past_deadline_on_system_clock", 6, func(r *historyRun, in *historyInput) {
			*r.grant = *NewImageCompleteHistoryGrantV1(time.Unix(1, 0), historyGenerousBudget())
			r.edited, in.Grant = true, r.grant
		}, stopped("canceled", context.DeadlineExceeded)},
		{"closed_source", 4, func(r *historyRun, _ *historyInput) { r.revoked = true }, stopped("stale source guard", nil)},
		{"config", 10, func(_ *historyRun, in *historyInput) { in.OpeningConfig = config }, stopped("invalid input", unencodable)},
		{"config_and_database", 10, func(_ *historyRun, in *historyInput) { in.OpeningConfig = config; in.DatabaseID[0]++ }, stopped("invalid input", unencodable)},
		{"ended_reader", 10, func(_ *historyRun, in *historyInput) { in.Reader = stale }, func(t *testing.T, failure *imageHistoryFailure, err error) {
			assertHistoryStopped(t, failure, err, imageHistoryRow{}, "invalid input", errors.Unwrap(err))
			engine, direct := any(errors.Unwrap(err)).(*mdbx.EngineError)
			logicalMDBXAssert(t, direct && engine.Class == mdbx.EngineInvalidInput && engine.Diagnostic == "Reader is not active", "reader cause = %#v", errors.Unwrap(err))
		}},
		{"other_database", 10, func(_ *historyRun, in *historyInput) { in.DatabaseID[0]++ }, func(t *testing.T, failure *imageHistoryFailure, err error) {
			assertHistoryEvidence(t, failure, err, imageHistoryRow{}, imageHistoryVerdict{"input contradiction", "database id", "local invariant", ""}, nil)
		}},
	}
}

func testHistoryOpening(t *testing.T, w *historyTestWorld) {
	newHistoryRead(w, historyGenerousBudget()).accept(t, nil, nil)
	for _, tc := range historyOpeningFaults(w.planner) {
		for _, short := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/short_hold_%t", tc.name, short), func(t *testing.T) {
				r := newHistoryRead(w, historyGenerousBudget()).ending(t, historyBudget{}, tc.calls)
				if short {
					r.lane = historyLaneFreeForHold + 1
				}
				failure, err := r.check(t, false, func(in *historyInput) { tc.apply(r, in) }, nil)
				tc.check(t, failure, err)
				r.assertSpent(t, historyBudget{}, ImageCompleteHistoryObservedV1{})
			})
		}
	}
	r := newHistoryRead(w, historyGenerousBudget()).ending(t, historyBudget{}, 2+2*8)
	r.lane = historyLaneFreeForHold + 1
	failure, err := r.check(t, false, nil, nil)
	assertHistoryStopped(t, failure, err, imageHistoryRow{}, "insufficient capacity", errors.Unwrap(err))
	logicalMDBXAssert(t, mdbx.IsOperationReservationCapacity(errors.Unwrap(err)), "short hold: %v", err)
	r.assertSpent(t, historyBudget{}, ImageCompleteHistoryObservedV1{})
}

func historyLevels(in *historyInput, n int) {
	in.TerminalSummary.Frontier.Levels = slices.Repeat(in.TerminalSummary.Frontier.Levels[:1], n)
}

func testHistoryValidators(t *testing.T, w *historyTestWorld) {
	const expected, summary, outer = ImageCompleteSourceExpectedFactsV1, ImageCompleteSourceTerminalSummaryV1, ImageCompleteSourceOuterIntentV1
	const contradiction, invalid = ImageCompleteFailureContradictionV1, ImageCompleteFailureInvalidExpectedV1
	const local, artifact = "local invariant", "recovery artifact"
	law := historyLawError
	other, target, root := w.dbID, w.intent.Target.CumulativeChainwork, w.intent.Base.UTXORoot
	other[0]++
	release := func(intent *ImageSourceIntentV1) { intent.Context.ReleasePinDigest = testHashByte(0x99) }
	foreign := func(intent *ImageSourceIntentV1) { intent.DatabaseID = other }
	replace := func(in *ImageSourceIntentV1) { in.Replacement, in.ReplacementMode = true, ImageReplacementEconomyV1 }
	cases := []historyLawCase{
		{"expected_database", func(in *historyInput) {
			in.ExpectedOriginal.Intent.DatabaseID, in.ExpectedOriginal.Destination.DatabaseID = other, other
		}, law(contradiction, expected, ImageCompleteFieldDatabaseIDV1, nil), local, 2},
		{"outer_release", func(in *historyInput) { release(in.OuterIntent) }, law(contradiction, outer, ImageCompleteFieldOuterIntentV1, historyOuterCause(t, w, release)), artifact, 2},
		{"outer_database", func(in *historyInput) { foreign(in.OuterIntent) }, law(contradiction, outer, ImageCompleteFieldOuterIntentV1, historyOuterCause(t, w, foreign)), local, 2},
		{"outer_replacement", func(in *historyInput) { replace(in.OuterIntent) }, law(contradiction, outer, ImageCompleteFieldOuterIntentV1, historyOuterCause(t, w, replace)), artifact, 2},
		{"outer_version", func(in *historyInput) { in.OuterIntent.Version = 0 }, law(invalid, outer, ImageCompleteFieldOuterIntentV1, errImageIntentInvalid), local, 2},
		{"expected_version", func(in *historyInput) { in.ExpectedOriginal.Intent.Version = 0 }, law(invalid, expected, ImageCompleteFieldExpectedIntentV1, errImageIntentInvalid), local, 2},
		{"expected_pair", func(in *historyInput) { in.ExpectedOriginal.Destination.TargetLagID-- }, law(invalid, expected, ImageCompleteFieldDestinationPairV1, nil), local, 2},
		{"zero_base_work", func(in *historyInput) { in.ExpectedOriginal.BaseWork = [40]byte{} }, law(invalid, expected, ImageCompleteFieldBaseWorkV1, nil), local, 2},
		{"target_base_work", func(in *historyInput) { in.ExpectedOriginal.BaseWork = target }, law(invalid, expected, ImageCompleteFieldBaseWorkV1, nil), local, 2},
		{"entry_count", func(in *historyInput) { in.TerminalSummary.EntryCount-- }, law(contradiction, summary, ImageCompleteFieldEntryCountV1, nil), local, 3},
		{"count_below_levels", func(in *historyInput) { in.TerminalSummary.EntryCount = 3 }, law(contradiction, summary, ImageCompleteFieldEntryCountV1, nil), local, 3},
		{"no_entries", func(in *historyInput) { in.TerminalSummary = ImageCompleteTerminalSummaryV1{UTXORoot: root} }, law(contradiction, summary, ImageCompleteFieldEntryCountV1, nil), local, 3},
		{"one_entry", func(in *historyInput) {
			in.TerminalSummary.EntryCount, in.TerminalSummary.LogicalBytes, in.TerminalSummary.Frontier = 1, 56, ImageFrontierStateV1{LeafDigest: root}
			in.TerminalSummary.Top = mdbx.TreeTopV1{Kind: mdbx.TreeTopLeafV1, Node: &mdbx.TreeNodeIDV1{Kind: mdbx.TreeNodeLeafV1, Depth: 288, RoutingKey: *in.TerminalSummary.LastKey}}
		}, law(contradiction, summary, ImageCompleteFieldEntryCountV1, nil), local, 3},
		{"logical_bytes", func(in *historyInput) { in.TerminalSummary.LogicalBytes-- }, law(contradiction, summary, ImageCompleteFieldLogicalBytesV1, nil), local, 3},
		{"no_bytes", func(in *historyInput) { in.TerminalSummary.LogicalBytes = 0 }, law(contradiction, summary, ImageCompleteFieldLogicalBytesV1, nil), local, 3},
		{"last_key", func(in *historyInput) {
			in.TerminalSummary.LastKey[1]++
			in.TerminalSummary.Frontier.Levels[1].Zero.ID.RoutingKey[1]++
		}, law(contradiction, summary, ImageCompleteFieldLastKeyV1, nil), local, 3},
		{"last_key_off_frontier", func(in *historyInput) { in.TerminalSummary.LastKey[35]++ }, law(contradiction, summary, ImageCompleteFieldLastKeyV1, nil), local, 3},
		{"no_last_key", func(in *historyInput) { in.TerminalSummary.LastKey = nil }, law(contradiction, summary, ImageCompleteFieldLastKeyV1, nil), local, 3},
		{"level", func(in *historyInput) { in.TerminalSummary.Frontier.Levels[0].Zero.Digest[0]++ }, law(contradiction, summary, ImageCompleteFieldFrontierV1, nil), local, 3},
		{"level_node", func(in *historyInput) { in.TerminalSummary.Frontier.Levels[0].Zero.ID.Depth++ }, law(contradiction, summary, ImageCompleteFieldFrontierV1, nil), local, 3},
		{"level_depth", func(in *historyInput) { in.TerminalSummary.Frontier.Levels[0].Depth++ }, law(contradiction, summary, ImageCompleteFieldFrontierV1, nil), local, 3},
		{"first_level_past_key", func(in *historyInput) { historyLevels(in, 288); in.TerminalSummary.Frontier.Levels[0].Depth = 289 }, law(contradiction, summary, ImageCompleteFieldFrontierV1, nil), local, 3},
		{"last_level_past_key", func(in *historyInput) { historyLevels(in, 288); in.TerminalSummary.Frontier.Levels[287].Depth = 289 }, law(contradiction, summary, ImageCompleteFieldFrontierV1, nil), local, 3},
		{"levels_288", func(in *historyInput) { historyLevels(in, 288) }, law(contradiction, summary, ImageCompleteFieldFrontierV1, nil), local, 3},
		{"levels_289", func(in *historyInput) { historyLevels(in, 289) }, law(contradiction, summary, ImageCompleteFieldFrontierV1, nil), local, 3},
		{"levels_300", func(in *historyInput) { historyLevels(in, 300) }, law(contradiction, summary, ImageCompleteFieldFrontierV1, nil), local, 3},
		{"root", func(in *historyInput) { in.TerminalSummary.UTXORoot[0]++ }, law(contradiction, summary, ImageCompleteFieldExpectedRootV1, nil), local, 3},
		{"top", func(in *historyInput) { in.TerminalSummary.Top.Node.Depth++ }, law(contradiction, summary, ImageCompleteFieldExpectedTopV1, nil), local, 3},
		{"supply", func(in *historyInput) { in.TerminalSummary.AfterBaseSupply.SetInt64(0) }, law(contradiction, summary, ImageCompleteFieldAfterBaseSupplyV1, nil), local, 3},
		{"no_supply", func(in *historyInput) { in.TerminalSummary.AfterBaseSupply = nil }, law(ImageCompleteFailureMissingQualificationV1, summary, ImageCompleteFieldAfterBaseSupplyV1, nil), artifact, 3},
		{"expected_other_pair", func(in *historyInput) {
			in.ExpectedOriginal.Destination.TargetCurrentID, in.ExpectedOriginal.Destination.TargetLagID = 5, 6
		}, law(contradiction, expected, ImageCompleteFieldDestinationPairV1, nil), local, 2},
	}
	for field, change := range map[ImageCompleteFieldV1]func(*ImageSourceIntentV1){ // valid intents that differ from the stored one
		ImageCompleteFieldReplacementModeV1:  replace,
		ImageCompleteFieldProfileV1:          func(in *ImageSourceIntentV1) { in.Profile = mdbx.StorageProfileArchiveV1 },
		ImageCompleteFieldGenesisHashV1:      func(in *ImageSourceIntentV1) { in.Context.GenesisHash[0]++; in.Target.GenesisHash[0]++ },
		ImageCompleteFieldChainIDV1:          func(in *ImageSourceIntentV1) { in.Context.ChainID[0]++; in.Target.ChainID[0]++ },
		ImageCompleteFieldLawPinDigestV1:     func(in *ImageSourceIntentV1) { in.Context.LawPinDigest[0]++ },
		ImageCompleteFieldReleasePinDigestV1: release,
		ImageCompleteFieldPinHeightV1:        func(in *ImageSourceIntentV1) { in.Context.PinHeight++ },
		ImageCompleteFieldPinBlockHashV1:     func(in *ImageSourceIntentV1) { in.Context.PinBlockHash[0]++ },
		ImageCompleteFieldMinChainWorkV1:     func(in *ImageSourceIntentV1) { in.Context.MinChainWork[39]-- },
		ImageCompleteFieldBaseHeightV1: func(in *ImageSourceIntentV1) {
			in.Base.Height, in.Target.TipHeight, in.Target.CumulativeChainwork = 1_440, 16_560, imageCompleteWork40FromUint64(16_561)
		},
		ImageCompleteFieldBaseBlockHashV1: func(in *ImageSourceIntentV1) { in.Base.BlockHash[0]++ },
		ImageCompleteFieldBaseUTXORootV1:  func(in *ImageSourceIntentV1) { in.Base.UTXORoot[0]++ },
		ImageCompleteFieldTargetHeightV1:  func(in *ImageSourceIntentV1) { in.Target.TipHeight++; in.Target.CumulativeChainwork[39]++ },
		ImageCompleteFieldTargetHashV1:    func(in *ImageSourceIntentV1) { in.Target.TipHash[0]++ },
		ImageCompleteFieldTargetWorkV1:    func(in *ImageSourceIntentV1) { in.Target.CumulativeChainwork = imageCompleteWork40FromUint64(21_602) }, // two for each block from 10080 on
	} {
		edit := func(in *historyInput) { change(&in.ExpectedOriginal.Intent) }
		cases = append(cases, historyLawCase{fmt.Sprintf("expected_field_%d", field), edit, law(contradiction, expected, field, nil), local, 2})
	}
	for _, tc := range cases { // a second wrong or missing fact of the summary changes neither the field nor the class of the first one
		for _, also := range cases {
			if slices.Contains([]string{"entry_count", "logical_bytes", "level_node"}, tc.name) && slices.Contains([]string{"root", "top", "supply", "no_supply"}, also.name) {
				cases = append(cases, historyLawCase{tc.name + "_and_" + also.name, func(in *historyInput) { tc.edit(in); also.edit(in) }, tc.want, tc.disposition, tc.paid})
			}
		}
	}
	testHistoryLawCases(t, w, cases)
}

func testHistoryProtectedHeaders(t *testing.T, small map[uint64]*historyStored) {
	work := imageCompleteWork40FromUint64
	proven := map[*historyTestWorld]string{} // the stored fact that the headers prove wrong
	wrong := func(field string, count uint64, spec historyWorldSpec) *historyTestWorld {
		spec.profile = mdbx.StorageProfileArchiveV1
		w := newHistorySpecWorld(t, 0x6d, spec)
		w.archive(t, count)
		w.path.baseWork, proven[w] = work(count), field // the work of the last committed block, which no block below the base may reach
		return w
	}
	foreign := wrong("base root", 1, historyWorldSpec{foreignRoot: true})
	rehashed := func(fact *ImageCompleteHeaderFactV1, at int) {
		var err error
		fact.RawHeader[at]++
		fact.Hash, err = Initial148BlockHash(fact.RawHeader[:])
		logicalMDBXAssert(t, err == nil, "hash header: %v", err)
	}
	renonced := func(fact *ImageCompleteHeaderFactV1) { rehashed(fact, 140) }
	reparented := func(fact *ImageCompleteHeaderFactV1) { rehashed(fact, 4) }
	rerooted := func(fact *ImageCompleteHeaderFactV1) { rehashed(fact, 108) }
	complete, early, late, fork := small[721].open(t), small[721].open(t), small[721].open(t), small[719].open(t)
	early.path.baseWork, late.path.baseWork, fork.path.baseWork = work(720), work(722), work(721) // early reaches the base work one height below the base, late one above it
	fork.facts = slices.Clone(fork.facts)
	renonced(&fork.facts[719]) // a sibling of the parent of the base, stored with its rows
	fork.archive(t, 721)
	other, third := complete.facts[1], wrong("stored height", 5, historyWorldSpec{count: 6, change: func(in *ImageSourceIntentV1) { in.Base.BlockHash = complete.facts[3].Hash }})
	rerooted(&other)
	bare, another, heavy := ImageCompleteHeaderFactV1{RawHeader: complete.facts[3].RawHeader, CumulativeChainwork: work(5)}, ImageCompleteHeaderFactV1{RawHeader: complete.facts[720].RawHeader, CumulativeChainwork: work(722)}, complete.facts[0]
	renonced(&another)
	heavy.RawHeader[76], heavy.CumulativeChainwork = 127, work(2) // the target 2^255-1 is worth 2
	renonced(&heavy)
	below := wrong("target work", 0, historyWorldSpec{genesisBase: true, change: func(in *ImageSourceIntentV1) {
		in.Context.GenesisHash, in.Target.GenesisHash, in.Base.BlockHash = heavy.Hash, heavy.Hash, heavy.Hash
	}}) // 15121, one below 2 and the 15120 blocks above the base
	below.facts[0], below.path.baseWork = heavy, heavy.CumulativeChainwork
	below.archive(t, 1)
	for _, tc := range []struct {
		name    string
		w       *historyTestWorld
		heights []uint64
		change  func(*ImageCompleteHeaderFactV1)
	}{
		{"height", complete, []uint64{0, 5, 100, 720}, func(fact *ImageCompleteHeaderFactV1) { fact.Height++ }},
		{"height_of_short_prefix", small[720].open(t), []uint64{0}, func(fact *ImageCompleteHeaderFactV1) { fact.Height++ }}, // 6337 hash bytes before the header and 6485 with it
		{"raw_nonce", complete, []uint64{0, 5, 719}, func(fact *ImageCompleteHeaderFactV1) { hash := fact.Hash; renonced(fact); fact.Hash = hash }},
		{"hash_field", complete, []uint64{0, 5, 720}, func(fact *ImageCompleteHeaderFactV1) { fact.Hash[31]++ }},
		{"raw_parent", complete, []uint64{1, 5, 719}, reparented},
		{"parent_field", fork, []uint64{0, 1, 5, 720}, func(fact *ImageCompleteHeaderFactV1) { fact.Parent = fork.facts[719].Hash }},
		{"other_parent", complete, []uint64{1, 5, 719}, func(fact *ImageCompleteHeaderFactV1) { reparented(fact); fact.Parent[0]++ }},
		{"genesis", complete, []uint64{0}, renonced},
		{"pin", complete, []uint64{100}, renonced},
		{"equal_work", complete, []uint64{0, 2, 719}, func(fact *ImageCompleteHeaderFactV1) { fact.CumulativeChainwork = work(fact.Height) }},
		{"declining_work", complete, []uint64{2, 719}, func(fact *ImageCompleteHeaderFactV1) { fact.CumulativeChainwork = work(fact.Height - 1) }},
		{"work_over_target", late, []uint64{0, 5, 719, 720}, func(fact *ImageCompleteHeaderFactV1) { fact.CumulativeChainwork = work(fact.Height + 2) }},
		{"work_under_target", complete, []uint64{5, 719}, func(fact *ImageCompleteHeaderFactV1) { rehashed(fact, 76) }},
		{"zero_target", complete, []uint64{5, 719}, func(fact *ImageCompleteHeaderFactV1) { clear(fact.RawHeader[76:108]); renonced(fact) }},
		{"base_work_below_base", early, []uint64{719}, func(*ImageCompleteHeaderFactV1) {}},
		{"wide_work", complete, []uint64{5, 720}, func(fact *ImageCompleteHeaderFactV1) { fact.CumulativeChainwork[0] = 1 }},
		{"base_hash", complete, []uint64{720}, renonced},
		{"base_hash_and_root", complete, []uint64{720}, rerooted},
		{"raw_base_root", complete, []uint64{720}, func(fact *ImageCompleteHeaderFactV1) { hash := fact.Hash; rerooted(fact); fact.Hash = hash }},
		{"base_parent", fork, []uint64{720}, func(*ImageCompleteHeaderFactV1) {}},
		{"base_header", complete, []uint64{0, 5}, func(fact *ImageCompleteHeaderFactV1) { fact.RawHeader = complete.facts[720].RawHeader }},
		{"pin_header", complete, []uint64{0, 5}, func(fact *ImageCompleteHeaderFactV1) { fact.RawHeader = complete.facts[100].RawHeader }},
		{"target_header", complete, []uint64{0, 5}, func(fact *ImageCompleteHeaderFactV1) { fact.RawHeader = complete.facts[15_840].RawHeader }},
		{"base_hash_field", complete, []uint64{0, 5}, func(fact *ImageCompleteHeaderFactV1) { fact.Hash = complete.facts[720].Hash }},
		{"base_root", foreign, []uint64{0}, func(*ImageCompleteHeaderFactV1) {}},
		{"base_root_and_height", foreign, []uint64{0}, func(fact *ImageCompleteHeaderFactV1) { fact.Height++ }},
		{"base_root_and_hash", foreign, []uint64{0}, func(fact *ImageCompleteHeaderFactV1) { fact.Hash[0]++ }},
		{"base_root_and_work", foreign, []uint64{0}, func(fact *ImageCompleteHeaderFactV1) { fact.CumulativeChainwork = work(2) }},
		{"base_root_elsewhere", wrong("base root", 4, historyWorldSpec{count: 6, change: func(in *ImageSourceIntentV1) { in.Base.BlockHash = other.Hash }}), []uint64{0, 1, 2}, func(fact *ImageCompleteHeaderFactV1) { *fact = other }},
		{"base_height", third, []uint64{3}, func(*ImageCompleteHeaderFactV1) {}},
		{"base_height_and_fields", third, []uint64{3}, func(fact *ImageCompleteHeaderFactV1) { *fact = bare; fact.Height = 720 }},
		{"pin_height", wrong("stored height", 4, historyWorldSpec{count: 6, change: func(in *ImageSourceIntentV1) { in.Context.PinBlockHash = complete.facts[3].Hash }}), []uint64{3}, func(fact *ImageCompleteHeaderFactV1) { *fact = bare; fact.Height = 100 }},
		{"pin_and_target_at_pin", wrong("stored height", 101, historyWorldSpec{count: 6, change: func(in *ImageSourceIntentV1) {
			in.Context.PinBlockHash, in.Target.TipHash = in.Target.TipHash, in.Context.PinBlockHash
		}}), []uint64{100}, func(*ImageCompleteHeaderFactV1) {}},
		{"target_height", wrong("stored height", 5, historyWorldSpec{count: 6, change: func(in *ImageSourceIntentV1) { in.Target.TipHash = complete.facts[3].Hash }}), []uint64{3}, func(*ImageCompleteHeaderFactV1) {}},
		{"pin_height_at_base", wrong("stored height", 721, historyWorldSpec{count: 6, change: func(in *ImageSourceIntentV1) { in.Context.PinHeight, in.Context.PinBlockHash = 15_000, another.Hash }}), []uint64{720}, func(fact *ImageCompleteHeaderFactV1) { *fact = another; clear(fact.CumulativeChainwork[:]) }},
		{"target_height_at_base", wrong("stored height", 721, historyWorldSpec{count: 6, change: func(in *ImageSourceIntentV1) { in.Target.TipHash = another.Hash }}), []uint64{720}, func(fact *ImageCompleteHeaderFactV1) { *fact = another; fact.Height = 15_840; fact.Hash[0]++ }},
		{"target_work_below", below, []uint64{0}, func(*ImageCompleteHeaderFactV1) {}},
		{"target_work_above", wrong("target work", 721, historyWorldSpec{count: 6, change: func(in *ImageSourceIntentV1) { in.Target.CumulativeChainwork = [40]byte{6: 59, 7: 16, 38: 2, 39: 210} }}), []uint64{720}, func(*ImageCompleteHeaderFactV1) {}},       // one above 15120 * 2^256 and the work of the base
		{"target_work_above_genesis_bound", wrong("target work", 721, historyWorldSpec{count: 6, change: func(in *ImageSourceIntentV1) { in.Target.CumulativeChainwork = [40]byte{6: 61, 7: 224, 39: 2} }}), []uint64{720}, func(*ImageCompleteHeaderFactV1) {}}, // two above 15840 * 2^256, one more than a genesis worth 1 admits
	} {
		for _, height := range tc.heights {
			t.Run(fmt.Sprintf("%s/%d", tc.name, height), func(t *testing.T) {
				spent := historySum(tc.w.openingCost(), tc.w.heightsCost(height), historyHeaderCost())
				change := func(fact *ImageCompleteHeaderFactV1) {
					if fact.Height == height {
						tc.change(fact)
					}
				}
				r := newHistoryRead(tc.w, historyHashBudget(spent.HashBytes-1))
				r.header = change
				r.stops(t, nil, imageHistoryRow{known: true, height: height}, "insufficient capacity", nil, historySum(tc.w.openingCost(), tc.w.heightsCost(height), historyBudget{HeaderLookups: 1, Work: 1}), ImageCompleteHistoryObservedV1{})
				r = newHistoryRead(tc.w, historyHashBudget(spent.HashBytes)).ending(t, spent, 0)
				r.header = change
				failure, err := r.check(t, false, nil, nil)
				row, verdict := imageHistoryRow{known: true, height: height}, imageHistoryVerdict{"input contradiction", "protected header", "local invariant", ""}
				if field := proven[tc.w]; field != "" {
					row, verdict = imageHistoryRow{key: []byte{2}}, imageHistoryVerdict{"control damage", field, "integrity", "nonlocalizable"}
				}
				assertHistoryEvidence(t, failure, err, row, verdict, nil)
				r.assertSpent(t, spent, ImageCompleteHistoryObservedV1{})
			})
		}
	}
}

func testHistoryWideWork(t *testing.T, w *historyTestWorld) {
	worth := func(blocks int64) [40]byte { // synthetic numbers for the width of the comparison: no chain has the target 3, and binds checks no proof of work
		third := new(big.Int).SetBytes(bytes.Repeat([]byte{0x55}, 32))
		return imageCompleteWork40FromBig(third.Mul(third, big.NewInt(blocks)))
	}
	intent, below, next := w.intent, w.facts[3_071], w.facts[3_072] // both of one window, so of one target
	intent.Base.Height, intent.Target.TipHeight, intent.Target.CumulativeChainwork = 3_600, 18_720, worth(18_721)
	for i, fact := range []*ImageCompleteHeaderFactV1{&below, &next} {
		copy(fact.RawHeader[76:108], append(make([]byte, 31), 3))
		copy(next.RawHeader[4:36], below.Hash[:])
		fact.Hash, next.Parent = sha3.Sum256(fact.RawHeader[:]), below.Hash
		fact.CumulativeChainwork = worth(3_072 + int64(i)) // 2^266-1024 and one block more, which differ in the lowest 34 bytes
	}
	c := &imageHistoryCheck{imageHistoryScope: new(imageHistoryScope), fact: below}
	c.facts.ExpectedOriginal = ImageCompleteExpectedOriginalV1{Intent: intent, BaseWork: worth(3_601)}
	logicalMDBXAssert(t, c.binds(3_072, next) == nil, "growing wide work is refused")
	next.CumulativeChainwork[6] = 0 // right in the lowest 264 bits
	logicalMDBXAssert(t, c.binds(3_072, next) != nil, "falling wide work is bound for its last bytes")
}

func testHistorySourceError(t *testing.T, w *historyTestWorld) {
	engine, shortage := &mdbx.EngineError{Class: mdbx.EngineIntegrity, Operation: "get", Code: -30796, Diagnostic: "MDBX_CORRUPTED"}, error(nil)
	err := w.owner.WithOperation(mdbx.LaneOperation, func(account *mdbx.OperationAccount) error {
		shortage = account.WithReservation(mdbx.LaneMaxBytes+1, func() error { return nil })
		return nil
	})
	logicalMDBXAssert(t, err == nil && mdbx.IsOperationReservationCapacity(shortage), "reservation cause: %v %v", err, shortage)
	for _, cause := range []error{
		errHistoryEffect, context.Canceled, &historyLaw{Kind: ImageCompleteFailureInvalidStoredV1},
		engine, fmt.Errorf("source: %w", engine), shortage, fmt.Errorf("source: %w", shortage), fmt.Errorf("source: %w", refuseImageHistory(imageHistoryCanceled, nil)),
		&ImageCompleteHistoryFailureV1{imageHistoryVerdict: imageHistoryVerdict{"control damage", "database id", "integrity", "nonlocalizable"}},
		refuseImageHistory(imageHistoryCanceled, context.Canceled), refuseImageHistory(imageHistoryCapacity, shortage), refuseImageHistory(imageHistoryStaleGuard, nil),
	} {
		for _, height := range []uint64{0, 2} {
			spent := historySum(w.openingCost(), w.heightsCost(height), historyBudget{HeaderLookups: 1, Work: 1})
			r := newHistoryRead(w, historyGenerousBudget()).ending(t, spent, 1) // the failing lookup
			r.lookup = func() error {
				if r.alias.Spent() == spent {
					return cause
				}
				return nil
			}
			failure, err := r.check(t, false, nil, nil)
			assertHistoryEvidence(t, failure, err, imageHistoryRow{known: true, height: height}, imageHistoryVerdict{"source lookup", "", "incomplete read", ""}, cause)
			r.assertSpent(t, spent, ImageCompleteHistoryObservedV1{})
		}
	}
}

type historyCallStep struct {
	row        imageHistoryRow // named by a refusal of the debit
	debit, dry historyBudget   // dry must fit without a debit yet
}

func (w *historyTestWorld) callSteps(t *testing.T) (steps []historyCallStep) {
	t.Helper()
	add := func(row imageHistoryRow, debits ...historyBudget) {
		for _, debit := range debits {
			steps = append(steps, historyCallStep{row: row, debit: debit})
		}
	}
	for _, key := range []byte{0, 1, 3, 2} {
		add(imageHistoryRow{key: []byte{key}}, historyPoints(1))
	}
	opening := w.openingCosts()
	add(imageHistoryRow{key: []byte{2}}, opening[1], historyBudget{HashBytes: opening[2].HashBytes}, historyBudget{Work: opening[2].Work}, opening[3])
	for height := range *w.checkpoint.ArchiveBodyCount {
		add(imageHistoryRow{known: true, height: height}, historyBudget{HeaderLookups: 1, Work: 1}, historyBudget{HashBytes: 148, Comparisons: 1, Work: 1})
		for i, rank := range []uint8{2, 2, 7, 7, 3} {
			add(w.historyPoint(t, rank, historyRoles[i%2], height), historyPoints(1))
		}
		steps[len(steps)-1].row = w.historyPoint(t, 3, 0, height)
		for _, op := range historyOps() {
			if op.name == fmt.Sprintf("body_%d", len(w.body(height))) {
				for _, step := range op.steps {
					steps = append(steps, historyCallStep{w.historyPoint(t, 4, 0, height), step.debit, step.dry})
				}
			}
		}
	}
	for i, rank := range []uint8{2, 2, 7, 7} {
		role, page := historyRoles[i%2], historyBudget{RangePages: 1, CursorPulls: 2, PageBytes: map[uint8]uint64{2: 120, 7: 48}[rank], Work: 2}
		for _, row := range w.indexRows(t, rank, role, *w.checkpoint.ArchiveBodyCount) {
			add(w.historyPrefix(rank, role), page, historyBudget{Comparisons: 1, Work: 1})
			if rank == 7 {
				add(w.historyPoint(t, 2, role, binary.BigEndian.Uint64(row.Value)), historyPoints(1))
			}
		}
	}
	return steps
}

func testHistoryEveryDebit(t *testing.T, w *historyTestWorld) {
	var spent, admitted historyBudget
	wrong := map[int]func(*historyInput){ // by the debit that funds the check of it, 9 for the first header
		4: func(in *historyInput) { in.OuterIntent.Version, in.ExpectedOriginal.Intent.Version = 0, 0 },
		6: func(in *historyInput) { in.TerminalSummary.LastKey = new([36]byte) },
	}
	steps, seen := w.callSteps(t), map[historyBudget]int{}
	whole := newHistoryRead(w, historyGenerousBudget())
	whole.hook = func(string) { seen[whole.alias.Spent()]++ }
	_, _ = whole.verify(t, nil, nil)
	for at, step := range steps {
		for c := range spent.counters() {
			short := *spent.counters()[c] + max(*step.debit.counters()[c], *step.dry.counters()[c]) - 1
			if short+1 == *spent.counters()[c] || short < *admitted.counters()[c] || short == 0 {
				continue // not needed here, refused at an earlier admission or not a ceiling
			}
			ceilings := historyGenerousBudget()
			*ceilings.counters()[c] = short
			for _, due := range []int{4, 6, 9, len(steps)} {
				if at > due {
					continue
				}
				r := newHistoryRead(w, ceilings).ending(t, spent, seen[spent]-2*8*int(step.dry.Comparisons)) // two live checks follow a dry admission
				if due == 9 {
					r.header = func(fact *ImageCompleteHeaderFactV1) { fact.Height++ }
				}
				failure, err := r.verify(t, wrong[due], nil)
				logicalMDBXAssert(t, err != nil && r.alias.Spent() == spent, "debit %d, counter %d: %v spent %+v, want %+v", at, c, err, r.alias.Spent(), spent)
				assertHistoryStopped(t, failure, err, step.row, "insufficient capacity", nil)
			}
		}
		if step.dry != (historyBudget{}) {
			admitted = historySum(spent, step.dry)
		}
		spent = historySum(spent, step.debit)
	}
	r := newHistoryRead(w, spent) // the exact sum is enough
	failure, err := r.verify(t, nil, nil)
	if *w.checkpoint.ArchiveBodyCount > w.path.baseHeight {
		logicalMDBXAssert(t, err == nil, "complete history at its exact sum: %v", err)
	} else {
		assertHistoryLaw(t, failure, err, historyShortPrefix(), "recovery artifact")
	}
	cost, observed := r.coverageCost()
	logicalMDBXAssert(t, spent == cost, "debits of the call = %+v, want %+v", spent, cost)
	r.assertSpent(t, cost, observed)
}

func TestImageCompleteHistoryMDBXUnfinished(t *testing.T) {
	small, large := newHistoryArchives(t, 0x6e, false, 0, 720), newHistoryArchives(t, 0x6f, true, 2)
	totals := map[uint64]historyBudget{
		0: {PointReads: 4, RangePages: 4, CursorPulls: 8, PageBytes: 336, HashBytes: 6_337, Comparisons: 5, Work: 262_158},
		2: {PointReads: 23, RangePages: 8, CursorPulls: 16, HeaderLookups: 2, BodyVisits: 2, PageBytes: 672, BodyBytes: 65_835, HashBytes: 749_059, Comparisons: 31, Work: 262_197},
		720: {
			PointReads: 6_484, RangePages: 2_880, CursorPulls: 5_760, HeaderLookups: 720, BodyVisits: 720,
			PageBytes: 241_920, BodyBytes: 214_560, HashBytes: 1_254_817, Comparisons: 9_365, Work: 278_710,
		},
	}
	for count, stored := range map[uint64]*historyStored{0: small[0], 2: large[2], 720: small[720]} {
		t.Run(fmt.Sprintf("committed_%d", count), func(t *testing.T) {
			w := stored.open(t)
			r := newHistoryRead(w, historyTwoPassBudget())
			initial, deadline := r.alias.Initial(), r.alias.Deadline()
			var spent historyBudget
			for _, pass := range []uint64{1, 2} {
				failure, err := r.check(t, false, nil, nil)
				assertHistoryLaw(t, failure, err, historyShortPrefix(), "recovery artifact")
				cost, rows := r.coverageCost()
				logicalMDBXAssert(t, cost == totals[count], "cost of the prefix = %+v", cost)
				spent = historySum(spent, cost)
				r.assertSpent(t, spent, ImageCompleteHistoryObservedV1{CompletedRows: pass * rows.CompletedRows, ObservedPulls: pass * rows.ObservedPulls})
				logicalMDBXAssert(t, r.alias.Initial() == initial && r.alias.Deadline().Equal(deadline), "the grant got other bounds")
			}
			r = newHistoryRead(w, historyGenerousBudget())
			r.alias.state.balance.initial.CursorPulls = 1 // half of the first page
			r.stops(t, nil, w.historyPrefix(2, ImageSeedRoleCurrentV1), "insufficient capacity", nil, historySum(w.openingCost(), w.heightsCost(count)), ImageCompleteHistoryObservedV1{})
		})
	}
	t.Run("shortage", func(t *testing.T) { testHistoryUnfinishedShortage(t, small, totals[720]) })
	t.Run("every_debit", func(t *testing.T) { testHistoryEveryDebit(t, large[2].open(t)) })
}

func testHistoryUnfinishedShortage(t *testing.T, small map[uint64]*historyStored, complete historyBudget) {
	w := small[720].open(t)
	lag := w.historyPrefix(7, ImageSeedRoleLagV1)
	owners := w.indexRows(t, 7, ImageSeedRoleLagV1, 720)
	observed := ImageCompleteHistoryObservedV1{CompletedRows: 2_880, ObservedPulls: 5_760}
	points, pages := historySum(complete, complete), historySum(complete, complete)
	points.PointReads, pages.RangePages = 6_483, 2_879
	last := w.historyPoint(t, 2, ImageSeedRoleLagV1, binary.BigEndian.Uint64(owners[719].Value))
	for _, tc := range []struct {
		name              string
		ceilings, unspent historyBudget
		rows              uint64
		stop, retry       imageHistoryRow
		again             historyBudget // cost of the retry
	}{
		{"last_point", points, historyPoints(1), 2_880, last, imageHistoryRow{key: []byte{0}}, historyBudget{}},
		{"last_page", pages, historyBudget{PointReads: 1, RangePages: 1, CursorPulls: 2, PageBytes: 48, Comparisons: 2, Work: 4}, 2_879, lag, w.historyPrefix(2, ImageSeedRoleCurrentV1), historySum(w.openingCost(), w.heightsCost(720))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newHistoryRead(w, tc.ceilings)
			failure, err := r.check(t, false, nil, nil)
			assertHistoryStopped(t, failure, err, tc.stop, "insufficient capacity", nil)
			spent, observed := r.alias.Spent(), ImageCompleteHistoryObservedV1{CompletedRows: tc.rows, ObservedPulls: 2 * tc.rows}
			logicalMDBXAssert(t, historySum(spent, tc.unspent) == complete && r.alias.Observed() == observed, "spent %+v observed %+v", spent, r.alias.Observed())
			r.stops(t, nil, tc.retry, "insufficient capacity", nil, historySum(spent, tc.again), observed)
		})
	}
	names := reflect.TypeFor[historyBudget]()
	for c := range names.NumField() {
		t.Run("retry_"+names.Field(c).Name, func(t *testing.T) {
			ceilings := historySum(complete, complete, complete)
			*ceilings.counters()[c] = *complete.counters()[c]
			r := newHistoryRead(w, ceilings)
			failure, err := r.check(t, false, nil, nil)
			assertHistoryLaw(t, failure, err, historyShortPrefix(), "recovery artifact")
			r.assertSpent(t, complete, observed)
			for range 2 {
				failure, err = r.check(t, false, nil, nil)
				refusal, refused := any(err).(*imageHistoryRefusal)
				logicalMDBXAssert(t, refused && refusal.kind == "insufficient capacity" && failure.disposition == "storage capacity", "retry: %v %+v", err, failure)
				spent := r.alias.Spent()
				logicalMDBXAssert(t, *spent.counters()[c] == *ceilings.counters()[c], "retry spent %+v of %+v", spent, ceilings)
				logicalMDBXAssert(t, r.alias.Initial() == ceilings, "retry got other ceilings: %+v", r.alias.Initial())
			}
		})
	}
}

func TestImageCompleteHistoryMDBXScope(t *testing.T) {
	w := newHistoryWorld(t, 0x74, 6, mdbx.StorageProfilePrunedV1, false)
	base := newHistoryWorld(t, 0x75, 1, mdbx.StorageProfileArchiveV1, true)
	base.archive(t, 1)
	small := newHistoryArchives(t, 0x76, false, 0, 720, 721)
	t.Run("validator_order", func(t *testing.T) { testHistoryValidatorOrder(t, w, small[720].open(t)) })
	t.Run("outer_owner", testHistoryOuterOwner)
	t.Run("invalid_input", func(t *testing.T) { testHistoryRefusedInput(t, w) })
	t.Run("attempt_token", func(t *testing.T) { testHistoryCheckedToken(t, w) })
	t.Run("stopped_lookup", func(t *testing.T) { testHistoryStoppedLookup(t, small[721].open(t)) })
	t.Run("unwound", func(t *testing.T) { testHistoryUnwoundCall(t, base) })
	t.Run("retained_memory", func(t *testing.T) { testHistoryRetainedMemory(t, small[721].open(t)) })
	t.Run("outer_observations", func(t *testing.T) { testHistoryOuterObservations(t, w, small[0].open(t), small[720].open(t)) })
	t.Run("every_debit", func(t *testing.T) { testHistoryEveryDebit(t, base) })
	for _, fault := range historySingleStops() {
		t.Run("callbacks/"+fault.name, func(t *testing.T) { testHistoryCheckedCallback(t, base, fault) })
	}
	t.Run("system_clock", func(t *testing.T) { testHistorySystemClock(t, w) })
	t.Run("receipt_lifetime", func(t *testing.T) { testHistoryReceiptLifetime(t, w) })
	t.Run("entry_facts", func(t *testing.T) { testHistoryEntryFacts(t, w, small[721].open(t)) })
	t.Run("replaced_handles", func(t *testing.T) { testHistoryCheckedHandles(t, w, small[721].open(t)) })
	t.Run("receipt_scope", func(t *testing.T) { testHistoryReceiptScope(t, w) })
	t.Run("receipt_checkpoint", func(t *testing.T) { testHistoryReceiptCheckpoint(t, w, small[721].open(t)) })
	t.Run("shared_checkpoint", func(t *testing.T) { testHistorySharedCheckpoint(t, small[721].open(t)) })
	t.Run("receipt_use", func(t *testing.T) { testHistoryReceiptUse(t, w) })
	t.Run("replaced_binding", func(t *testing.T) { testHistoryReplacedBinding(t, w) })
	t.Run("exchanged_facts", func(t *testing.T) { testHistoryExchangedFacts(t, w) })
	t.Run("funded_checkpoint", func(t *testing.T) { testHistoryFundedCheckpoint(t, w, small[721].open(t)) })
}

func testHistoryValidatorOrder(t *testing.T, pruned, archive *historyTestWorld) {
	release := historyLawError(ImageCompleteFailureContradictionV1, ImageCompleteSourceExpectedFactsV1, ImageCompleteFieldReleasePinDigestV1, nil)
	changed := func(in *historyInput) { in.ExpectedOriginal.Intent.Context.ReleasePinDigest = testHashByte(0x99) }
	cases := []historyLawCase{
		{"release_before_last_key", func(in *historyInput) { changed(in); in.TerminalSummary.LastKey = nil }, release, "local invariant", 2},
		{"supply_past_64_bits", func(in *historyInput) {
			wide, ok := new(big.Int).SetString("18446747437119276092", 10)
			logicalMDBXAssert(t, ok && wide.Uint64() == in.TerminalSummary.AfterBaseSupply.Uint64() && !wide.IsUint64(), "wide supply = %v", wide)
			in.TerminalSummary.AfterBaseSupply = wide
		}, historySummaryConflict(ImageCompleteFieldAfterBaseSupplyV1), "local invariant", 3},
	}
	testHistoryLawCases(t, pruned, cases)
	testHistoryLawCases(t, archive, []historyLawCase{
		{"release_before_short_prefix", changed, release, "local invariant", 2},
		{"last_key_before_short_prefix", func(in *historyInput) { in.TerminalSummary.LastKey = nil }, historySummaryConflict(ImageCompleteFieldLastKeyV1), "local invariant", 3},
		{"supply_before_short_prefix", cases[1].edit, historySummaryConflict(ImageCompleteFieldAfterBaseSupplyV1), "local invariant", 3},
		{"no_supply_before_short_prefix", func(in *historyInput) { in.TerminalSummary.AfterBaseSupply = nil }, historyLawError(ImageCompleteFailureMissingQualificationV1, ImageCompleteSourceTerminalSummaryV1, ImageCompleteFieldAfterBaseSupplyV1, nil), "recovery artifact", 3},
	})
}

func testHistoryOuterOwner(t *testing.T) {
	const outer = ImageCompleteSourceOuterIntentV1
	for _, mode := range []ImageReplacementModeV1{ImageReplacementEconomyV1, ImageReplacementRetainedOldV1} {
		w := newHistorySpecWorld(t, 0x77, historyWorldSpec{count: 6, profile: mdbx.StorageProfilePrunedV1, mode: mode})
		assertHistoryCovered(t, w, historyRowLimits(1, 1, 120, 48), nil)
		differs := func(name, disposition string, change func(*ImageSourceIntentV1)) historyLawCase {
			law := historyLawError(ImageCompleteFailureContradictionV1, outer, ImageCompleteFieldOuterIntentV1, historyOuterCause(t, w, change))
			return historyLawCase{fmt.Sprintf("%s_%d", name, mode), func(in *historyInput) { change(in.OuterIntent) }, law, disposition, 2}
		}
		testHistoryLawCases(t, w, []historyLawCase{
			{fmt.Sprintf("other_database_and_expected_version_%d", mode), func(in *historyInput) { in.OuterIntent.DatabaseID[0]++; in.ExpectedOriginal.Intent.Version = 0 }, differs("", "", func(in *ImageSourceIntentV1) { in.DatabaseID[0]++ }).want, "integrity", 2},
			{fmt.Sprintf("absent_%d", mode), func(in *historyInput) { in.OuterIntent = nil }, historyLawError(ImageCompleteFailureMissingQualificationV1, outer, ImageCompleteFieldOuterIntentV1, nil), "recovery artifact", 2},
			differs("other_release", "integrity", func(in *ImageSourceIntentV1) { in.Context.ReleasePinDigest = testHashByte(0x99) }),
			differs("other_database", "integrity", func(in *ImageSourceIntentV1) { in.DatabaseID[0]++ }),
			{fmt.Sprintf("invalid_%d", mode), func(in *historyInput) { in.OuterIntent.Version = 0 }, historyLawError(ImageCompleteFailureInvalidExpectedV1, outer, ImageCompleteFieldOuterIntentV1, errImageIntentInvalid), "local invariant", 2},
			differs("ordinary", "integrity", func(in *ImageSourceIntentV1) { in.Replacement, in.ReplacementMode = false, ImageReplacementNoneV1 }),
			{fmt.Sprintf("expected_version_%d", mode), func(in *historyInput) { in.ExpectedOriginal.Intent.Version = 0 }, historyLawError(ImageCompleteFailureInvalidExpectedV1, ImageCompleteSourceExpectedFactsV1, ImageCompleteFieldExpectedIntentV1, errImageIntentInvalid), "local invariant", 2},
		})
	}
}

func (r *historyRun) assertRefusedEntry(t *testing.T, edit func(*historyInput), kind imageHistoryRefusalKind) {
	t.Helper()
	r.stops(t, edit, imageHistoryRow{}, kind, nil, historyBudget{}, ImageCompleteHistoryObservedV1{})
	logicalMDBXAssert(t, len(r.calls) == 0, "refused entry called %v", r.calls)
}

func testHistoryRefusedInput(t *testing.T, w *historyTestWorld) {
	var typedNil *historyRun
	for _, tc := range []struct {
		name string
		edit func(*historyInput)
		kind imageHistoryRefusalKind
	}{
		{"nil_reader", func(in *historyInput) { in.Reader = nil }, "invalid input"},
		{"zero_account", func(in *historyInput) { in.Account = new(mdbx.OperationAccount) }, "invalid input"},
		{"typed_nil_source", func(in *historyInput) { in.Source = typedNil }, "invalid input"},
		{"zero_grant", func(in *historyInput) { in.Grant = new(ImageCompleteHistoryGrantV1) }, "invalid input"},
		{"short_index_page", func(in *historyInput) { in.Limits.IndexPageBytes = 119 }, "invalid bound"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			newHistoryRead(w, historyGenerousBudget()).assertRefusedEntry(t, tc.edit, tc.kind)
		})
	}
	contexts := map[string]context.Context{"nil_context": nil, "typed_nil_context": typedNil, "nil_input": context.Background()}
	for name := range contexts {
		t.Run(name, func(t *testing.T) {
			r := newHistoryRead(w, historyGenerousBudget())
			r.accept(t, nil, func(in *historyInput, receipt historyReceipt) {
				spent, calls, refused := r.alias.Spent(), len(r.calls), in
				if name == "nil_input" {
					refused = nil
				}
				got, failure, err := refused.CheckHistoryMDBX(contexts[name])
				assertHistoryStopped(t, failure, err, imageHistoryRow{}, "invalid input", nil)
				logicalMDBXAssert(t, got == historyReceipt{} && r.alias.Spent() == spent && len(r.calls) == calls, "refused call: receipt=%+v spent=%+v", got, r.alias.Spent())
				logicalMDBXAssert(t, !receipt.MatchesScope(nil) && receipt.MatchesScope(in), "the receipt matches a nil input")
			})
		})
	}
}

func testHistoryCheckedToken(t *testing.T, w *historyTestWorld) {
	bad := struct {
		n int
		_ [0][1]func()
	}{n: 1}
	good := struct {
		n int
		_ [0][1]int
	}{n: 1}
	first, second := new(int), new(int)
	for _, tc := range []struct {
		name            string
		accepted, other any
		refused         bool
	}{
		{"func_array", good, bad, true},
		{"wrapped_func_array", historyTokenBox{good}, historyTokenBox{bad}, true},
		{"slice", historyTokenBox{1}, historyTokenBox{[]byte{1}}, true},
		{"equal_pointees", first, second, false},
		{"other_type", uint64(9), int64(9), false},
		{"zero", uint64(9), uint64(0), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.refused {
				newHistoryRead(w, historyGenerousBudget()).assertRefusedEntry(t, func(in *historyInput) { in.Attempt = tc.other }, "invalid input")
			}
			newHistoryRead(w, historyGenerousBudget()).accept(t, func(in *historyInput) { in.Attempt = tc.accepted }, func(in *historyInput, receipt historyReceipt) {
				alias, other := receipt, *in
				other.Attempt = tc.other
				for _, live := range []historyReceipt{receipt, alias} {
					logicalMDBXAssert(t, live.MatchesScope(in) && !live.MatchesScope(&other) && live.MatchesScope(in), "the receipt matches %T %+v", tc.other, tc.other)
				}
			})
		})
	}
}

func testHistoryStoppedLookup(t *testing.T, w *historyTestWorld) {
	for _, fault := range historySingleStops() {
		for _, height := range []uint64{0, 1, 720} {
			t.Run(fmt.Sprintf("%s/%d", fault.name, height), func(t *testing.T) {
				r := newHistoryRead(w, historyGenerousBudget())
				r.header = func(fact *ImageCompleteHeaderFactV1) {
					if fact.Height == height {
						fault.apply(r)
					}
				}
				spent := historySum(w.openingCost(), w.heightsCost(height), historyBudget{HeaderLookups: 1, Work: 1})
				r.stops(t, nil, imageHistoryRow{known: true, height: height}, fault.kind, fault.cause, spent, ImageCompleteHistoryObservedV1{})
			})
		}
	}
}

func testHistoryUnwoundCall(t *testing.T, w *historyTestWorld) {
	for _, site := range []string{"context", "clock", "guard", "incarnation", "lookup"} {
		for name, exit := range map[string]func(){"panic": func() { panic(errHistoryEffect) }, "goexit": runtime.Goexit} {
			t.Run(site+"/"+name, func(t *testing.T) {
				old, paid := w.captureOld(t), historySum(w.openingCost(), historyBudget{HeaderLookups: 1, Work: 1})
				r, done, got := newHistoryRead(w, historyTwoPassBudget()), make(chan struct{}), any(nil)
				var returned, kept bool
				r.hook = func(at string) {
					if at == site && r.alias.Spent() == paid && !kept {
						exit()
					}
				}
				go func() {
					defer close(done)
					defer func() { got = recover() }()
					_ = w.owner.WithOperation(mdbx.LaneOperation, func(account *mdbx.OperationAccount) error {
						_, _, _, err := w.store.UpdateImageV1(account, func(reader *mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
							in, saved := r.input(reader, account), *account
							defer func() {
								kept = *account == saved && *r.grant == r.alias && reflect.DeepEqual(historyValues(in), historyValues(r.input(reader, account)))
							}()
							_, _, err := in.CheckHistoryMDBX(r)
							return mdbx.TreeImagePublicationV1{}, err
						})
						return err
					})
					returned = true
				}()
				logicalMDBXAssert(t, waitImageEntryDone(t, done, "unwound call") && !returned, "the call absorbed the exit")
				logicalMDBXAssert(t, (got == any(errHistoryEffect)) == (name == "panic") && r.alias.Spent() == paid && kept, "recovered %v, spent %+v, input kept %t", got, r.alias.Spent(), kept)
				r.next(t, old, nil)
				r.accept(t, nil, nil) // on the same grant
			})
		}
	}
}

func testHistoryRetainedMemory(t *testing.T, w *historyTestWorld) {
	r, heap := newHistoryRead(w, historyGenerousBudget()), []uint64(nil)
	whole, _ := r.coverageCost()
	r.hook = func(string) {
		r.calls = nil
		if spent := r.alias.Spent(); len(heap) < 2 && spent.HeaderLookups == []uint64{10, 710}[len(heap)] || len(heap) == 2 && spent == whole {
			var stats runtime.MemStats
			runtime.GC()
			runtime.GC()
			runtime.ReadMemStats(&stats)
			heap = append(heap, stats.HeapAlloc)
		}
	}
	_, err := r.check(t, false, nil, nil)
	logicalMDBXAssert(t, err == nil && len(heap) == 3 && max(heap[1], heap[2]) < heap[0]+32<<10, "live heap = %v: %v", heap, err)
}

func testHistoryOuterObservations(t *testing.T, pruned, empty, short *historyTestWorld) {
	for name, w := range map[string]*historyTestWorld{"entry": pruned, "pruned": pruned, "no_height": empty, "short_prefix": short} {
		for _, fault := range historySingleStops() {
			for _, site := range []string{"context", "clock", "guard", "incarnation"} {
				if name == "entry" && fault.name == "incarnation" {
					continue // the entry reads the incarnation that the later checks require
				}
				t.Run(name+"/"+fault.name+"/"+site, func(t *testing.T) {
					r := newHistoryRead(w, historyGenerousBudget())
					spent, observed := r.coverageCost()
					if name == "entry" {
						spent = historyBudget{}
					}
					var in *historyInput
					stopped := false
					r.hook = func(at string) {
						if !stopped && at == site && r.alias.Spent() == spent && in.Account.WithReservation(mdbx.LaneMaxBytes, func() error { return nil }) == nil {
							stopped = true
							fault.apply(r)
						}
					}
					r.stops(t, func(edited *historyInput) { in = edited }, imageHistoryRow{}, fault.kind, fault.cause, spent, observed)
					logicalMDBXAssert(t, stopped, "the call ended without this observation")
				})
			}
		}
	}
}

func testHistoryCheckedCallback(t *testing.T, w *historyTestWorld, fault historyFault) {
	steps := w.callSteps(t)
	sites, trace := map[string]int{}, []historyBudget{{}}
	clean := newHistoryRead(w, historyGenerousBudget())
	clean.hook = func(string) { trace = append(trace, clean.alias.Spent()) }
	_, err := clean.verify(t, nil, nil)
	logicalMDBXAssert(t, err == nil, "call without a fault: %v", err)
	old := w.captureOld(t)
	for at := 1; ; at++ {
		r := newHistoryRead(w, historyGenerousBudget())
		calls, stopped, spent, unseen := 0, "", historyBudget{}, false
		r.hook = func(site string) {
			if calls++; calls != at {
				return
			}
			stopped, spent = site, r.alias.Spent()
			// The last incarnation call of a check is passive, so no source closes in one, and the first one is the reference of the later ones.
			if unseen = fault.name == "revoked" && site == "incarnation"; !unseen {
				fault.apply(r)
				unseen = fault.name == "incarnation" && at <= 2
			}
		}
		failure, err := r.verify(t, nil, nil)
		if stopped == "" {
			logicalMDBXAssert(t, err == nil && failure == nil, "call without a fault: %v", err)
			break
		}
		if unseen {
			logicalMDBXAssert(t, err == nil && failure == nil, "%s at callback %d: %v", stopped, at, err)
			continue
		}
		sites[stopped]++
		assertHistoryRefusal(t, err, fault.kind, fault.cause)
		logicalMDBXAssert(t, failure.origin == string(fault.kind) && failure.localization == "" && any(failure.cause) == any(err), "%s at callback %d: %+v", stopped, at, failure)
		logicalMDBXAssert(t, r.alias.Spent() == spent, "%s at callback %d: spent %+v, want %+v", stopped, at, r.alias.Spent(), spent)
		paid, sum := 0, historyBudget{}
		for paid < len(steps) && sum != spent {
			sum = historySum(sum, steps[paid].debit)
			paid++
		}
		near := steps[max(0, paid-2):min(len(steps), paid+2)] // the debit before the stop, the page that holds its row and the debit after it
		held := slices.ContainsFunc(near, func(step historyCallStep) bool { return reflect.DeepEqual(step.row, failure.imageHistoryRow) })
		if paid < len(steps) && trace[at+1] != spent { // the last callback before a debit belongs to the row of that debit
			held = reflect.DeepEqual(steps[paid].row, failure.imageHistoryRow)
		}
		outside := reflect.DeepEqual(failure.imageHistoryRow, imageHistoryRow{}) && (paid == 0 || paid == len(steps))
		logicalMDBXAssert(t, sum == spent && (held || outside), "%s at callback %d: location %+v after %d debits", stopped, at, failure.imageHistoryRow, paid)
	}
	source := sites["incarnation"] > 50 || fault.name == "revoked"
	logicalMDBXAssert(t, source && min(sites["context"], sites["clock"], sites["guard"]) > 50 && sites["lookup"] == 1, "stopped callbacks: %v", sites)
	logicalMDBXAssert(t, w.captureOld(t) == old, "stored state changed")
}

func testHistorySystemClock(t *testing.T, w *historyTestWorld) {
	synctest.Test(t, func(t *testing.T) {
		for at, reached := 1, true; reached; at++ {
			r, calls, spent := newHistoryRead(w, historyGenerousBudget()), 0, historyBudget{}
			*r.grant = *NewImageCompleteHistoryGrantV1(time.Now().Add(time.Hour), historyGenerousBudget())
			r.alias, reached = *r.grant, false
			r.hook = func(string) {
				if calls++; calls == at {
					reached, spent = true, r.alias.Spent()
					synctest.Sleep(time.Hour)
				}
			}
			failure, err := r.verify(t, nil, nil)
			if !reached {
				logicalMDBXAssert(t, err == nil && at > 100, "without the deadline: %v after %d callbacks", err, calls)
				return
			}
			assertHistoryRefusal(t, err, "canceled", context.DeadlineExceeded)
			logicalMDBXAssert(t, failure.disposition == "local canceled" && r.alias.Spent() == spent, "callback %d: %+v spent %+v, want %+v", at, failure, r.alias.Spent(), spent)
		}
	})
}

// testHistoryReceiptLifetime ends a complete call inside its planner: by the deadline, on the clock of the grant and on the system clock, or by its context,
// in its error and in its channel. The receipt lives until the planner returns.
func testHistoryReceiptLifetime(t *testing.T, w *historyTestWorld) {
	for _, tc := range []struct {
		name  string
		end   func(*historyRun)
		poll  func(*imageHistoryScope) error
		cause error
	}{
		{"deadline", func(*historyRun) { synctest.Sleep(time.Hour) }, (*imageHistoryScope).timely, context.DeadlineExceeded},
		{"context", func(r *historyRun) { r.end(errHistoryCtx); synctest.Wait() }, (*imageHistoryScope).canceled, errHistoryCtx},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newHistoryRead(w, historyGenerousBudget())
				*r.grant = *NewImageCompleteHistoryGrantV1(time.Now().Add(time.Hour), historyGenerousBudget())
				r.alias = *r.grant
				var kept historyReceipt
				var original historyInput
				r.accept(t, nil, func(in *historyInput, receipt historyReceipt) {
					kept, original = receipt, *in
					scope, before := receipt.use.scope.Load(), r.alias.snapshot()
					tc.end(r)
					assertHistoryRefusal(t, tc.poll(scope), "canceled", tc.cause)
					assertHistoryRefusal(t, scope.ended(), "canceled", tc.cause)
					logicalMDBXAssert(t, receipt.MatchesScope(in), "the receipt lost its input at the end of the %s", tc.name)
					logicalMDBXAssert(t, receipt.MatchesCheckpoint(w.checkpoint), "the receipt lost its checkpoint at the end of the %s", tc.name)
					logicalMDBXAssert(t, r.alias.snapshot() == before, "the balance changed: %+v, want %+v", r.alias.snapshot(), before)
				})
				logicalMDBXAssert(t, !kept.MatchesScope(&original) && !kept.MatchesCheckpoint(w.checkpoint), "the receipt matches after its planner")
			})
		})
	}
}

func historySpoil(in *historyInput) {
	summary, original := &in.TerminalSummary, &in.ExpectedOriginal
	in.OpeningConfig.PageSize++
	in.DatabaseID[0]++
	in.Limits, in.Attempt = ImageCompleteHistoryLimitsV1{}, uint64(10)
	if in.OuterIntent != nil {
		in.OuterIntent.DatabaseID[1]++
	}
	if summary.LastKey != nil {
		summary.LastKey[35]++
	}
	summary.Top.Node.Depth++
	clear(summary.Frontier.Levels)
	summary.AfterBaseSupply.SetInt64(1)
	in.OuterIntent, *summary = nil, ImageCompleteTerminalSummaryV1{EntryCount: summary.EntryCount + 1}
	original.Intent.Context.GenesisHash[0]++
	original.Intent.Context.PinBlockHash[0]++
	original.Intent.Base = ImageBaseV1{Height: original.Intent.Base.Height + 1}
	original.Intent.Profile = mdbx.StorageProfilePrunedV1
	original.Destination.TargetCurrentID, original.Destination.TargetLagID = 1, 2
	original.BaseWork[39]++
}

func testHistoryEntryFacts(t *testing.T, pruned, archive *historyTestWorld) {
	const law, local, artifact = "qualification", "local invariant", "recovery artifact"
	replacement := newHistorySpecWorld(t, 0x73, historyWorldSpec{count: 6, profile: mdbx.StorageProfilePrunedV1, mode: ImageReplacementEconomyV1})
	for _, tc := range []struct {
		name                string
		w                   *historyTestWorld
		change              func(*historyInput)
		origin, disposition string
	}{
		{"intact", pruned, func(*historyInput) {}, "", ""},
		{"intact_archive", archive, func(*historyInput) {}, "", ""},
		{"config", pruned, func(in *historyInput) { in.OpeningConfig.PageSize++ }, "invalid input", local},
		{"database", pruned, func(in *historyInput) { in.DatabaseID[0]++ }, "input contradiction", local},
		{"expected_original", pruned, func(in *historyInput) { in.ExpectedOriginal.Intent.Context.LawPinDigest[0]++ }, law, local},
		{"zero_base_work", pruned, func(in *historyInput) { in.ExpectedOriginal.BaseWork = [40]byte{} }, law, local},
		{"base_work", archive, func(in *historyInput) { in.ExpectedOriginal.BaseWork[39]++ }, "input contradiction", local},
		{"low_base_work", archive, func(in *historyInput) { in.ExpectedOriginal.BaseWork = imageCompleteWork40FromUint64(5) }, "input contradiction", local},
		{"outer_release", pruned, func(in *historyInput) { in.OuterIntent.Context.ReleasePinDigest[0]++ }, law, artifact},
		{"outer_database", pruned, func(in *historyInput) { in.OuterIntent.DatabaseID[0]++ }, law, local},
		{"no_outer_intent", replacement, func(in *historyInput) { in.OuterIntent = nil }, law, artifact},
		{"other_outer_intent", replacement, func(in *historyInput) { in.OuterIntent.Context.ReleasePinDigest[0]++ }, law, "integrity"},
		{"entry_count", pruned, func(in *historyInput) { in.TerminalSummary.EntryCount++ }, law, local},
		{"last_key", pruned, func(in *historyInput) { in.TerminalSummary.LastKey[35]++ }, law, local},
		{"no_last_key", pruned, func(in *historyInput) { in.TerminalSummary.LastKey = nil }, law, local},
		{"top_node", pruned, func(in *historyInput) { in.TerminalSummary.Top.Node.Depth++ }, law, local},
		{"level", pruned, func(in *historyInput) { in.TerminalSummary.Frontier.Levels[0].Depth++ }, law, local},
		{"levels_300", pruned, func(in *historyInput) { historyLevels(in, 300) }, law, local},
		{"supply", pruned, func(in *historyInput) { in.TerminalSummary.AfterBaseSupply.SetInt64(1) }, law, local},
	} {
		t.Run(tc.name, func(t *testing.T) {
			call := func(during func(*historyInput)) (failure *imageHistoryFailure, spent historyBudget) {
				r := newHistoryRead(tc.w, historyGenerousBudget())
				err := r.update(t, tc.change, func(in *historyInput, _ func(historyInput) bool) error {
					entered, called := *in, false
					r.hook = func(site string) {
						if site == "context" && !called {
							called = true
							during(in)
						}
					}
					receipt, evidence, err := in.CheckHistoryMDBX(r)
					r.hook, failure = nil, evidence
					changed := in.Attempt != entered.Attempt
					logicalMDBXAssert(t, called && receipt.MatchesScope(in) == (err == nil && !changed) && receipt.MatchesScope(&entered) == (err == nil), "receipt of the entry: %v", err)
					return err
				})
				logicalMDBXAssert(t, (err == nil) == (tc.origin == "") && (failure == nil) == (err == nil), "facts of the entry: %v %+v", err, failure)
				logicalMDBXAssert(t, failure == nil || failure.origin == tc.origin && failure.disposition == tc.disposition, "evidence = %+v", failure)
				return failure, r.alias.Spent()
			}
			want, cost := call(func(*historyInput) {})
			for name, during := range map[string]func(*historyInput){"spoiled": historySpoil, "repaired": func(in *historyInput) { *in = historyDetachedInput(tc.w, in) }} {
				failure, spent := call(during)
				logicalMDBXAssert(t, reflect.DeepEqual([]any{failure, spent}, []any{want, cost}), "%s facts: %+v spent %+v, want %+v spent %+v", name, failure, spent, want, cost)
			}
		})
	}
}

func withOtherHistoryAccount(t *testing.T, kind mdbx.OperationKind, use func(*mdbx.OperationReservationOwner, *mdbx.OperationAccount)) {
	t.Helper()
	owner, err := mdbx.NewOperationReservationOwner(mdbx.MinReservationLimit)
	logicalMDBXAssert(t, err == nil, "second owner: %v", err)
	err = owner.WithOperation(kind, func(account *mdbx.OperationAccount) error {
		return account.WithReservation(mdbx.LaneMaxBytes, func() error {
			use(owner, account)
			return nil
		})
	})
	logicalMDBXAssert(t, err == nil, "second operation: %v", err)
}

func testHistoryCheckedHandles(t *testing.T, w, archive *historyTestWorld) {
	lookup := historySum(archive.openingCost(), historyBudget{HeaderLookups: 1, Work: 1})
	for _, kind := range []mdbx.OperationKind{mdbx.LaneOperation, mdbx.TreeOperation} {
		withOtherHistoryAccount(t, kind, func(_ *mdbx.OperationReservationOwner, replacement *mdbx.OperationAccount) {
			for _, tc := range []struct {
				at    string
				w     *historyTestWorld
				row   imageHistoryRow
				spent historyBudget
			}{{"context", w, imageHistoryRow{}, historyBudget{}}, {"lookup", archive, imageHistoryRow{known: true}, lookup}} {
				t.Run(fmt.Sprintf("account_%d/%s", kind, tc.at), func(t *testing.T) {
					r := newHistoryRead(tc.w, historyGenerousBudget())
					r.edited = true
					var in *historyInput
					r.hook = func(site string) {
						if site == tc.at {
							*in.Account = *replacement
						}
					}
					r.stops(t, func(edited *historyInput) { in = edited }, tc.row, "invalid input", nil, tc.spent, ImageCompleteHistoryObservedV1{})
				})
			}
		})
	}
	other := newHistoryRead(w, historyGenerousBudget())
	for name, grant := range map[string]ImageCompleteHistoryGrantV1{"zero": {}, "independent": other.alias} {
		t.Run("grant_after_one_read/"+name, func(t *testing.T) {
			ceilings := historyGenerousBudget()
			ceilings.PointReads = 1
			r := newHistoryRead(w, ceilings)
			r.edited = true
			r.hook = func(string) {
				if r.alias.Spent() == historyPoints(1) {
					*r.grant = grant
				}
			}
			r.stops(t, nil, imageHistoryRow{key: []byte{0}}, "invalid input", nil, historyPoints(1), ImageCompleteHistoryObservedV1{})
			other.assertSpent(t, historyBudget{}, ImageCompleteHistoryObservedV1{})
		})
	}
}

type historyOtherSource struct{ *historyRun }

func (historyOtherSource) IncarnationV1() uint64 { return 8 }

func testHistoryReceiptScope(t *testing.T, w *historyTestWorld) {
	var typedNil *historyRun
	r, closedSource := newHistoryRead(w, historyGenerousBudget()), newHistoryRead(w, historyGenerousBudget())
	closedSource.revoked = true
	var kept historyReceipt
	var original historyInput
	r.accept(t, nil, func(in *historyInput, receipt historyReceipt) {
		kept, original = receipt, *in
		for name, change := range map[string]func(*historyInput){
			"reader":            func(other *historyInput) { other.Reader = new(mdbx.Reader) },
			"nil_reader":        func(other *historyInput) { other.Reader = nil },
			"account_copy":      func(other *historyInput) { other.Account = new(*in.Account) },
			"nil_account":       func(other *historyInput) { other.Account = nil },
			"grant_copy":        func(other *historyInput) { other.Grant = new(*in.Grant) },
			"nil_grant":         func(other *historyInput) { other.Grant = nil },
			"nil_attempt":       func(other *historyInput) { other.Attempt = nil },
			"attempt":           func(other *historyInput) { other.Attempt = uint64(10) },
			"current_target":    func(other *historyInput) { other.ExpectedOriginal.Destination.TargetCurrentID++ },
			"lag_target":        func(other *historyInput) { other.ExpectedOriginal.Destination.TargetLagID++ },
			"active_current":    func(other *historyInput) { other.ExpectedOriginal.Destination.ActiveCurrentID++ },
			"active_lag":        func(other *historyInput) { other.ExpectedOriginal.Destination.ActiveLagID++ },
			"database":          func(other *historyInput) { other.DatabaseID[0]++ },
			"opening_config":    func(other *historyInput) { other.OpeningConfig.MaxReaders++ },
			"destination_store": func(other *historyInput) { other.ExpectedOriginal.Destination.DatabaseID[0]++ },
			"base_work":         func(other *historyInput) { other.ExpectedOriginal.BaseWork[39]++ },
			"release":           func(other *historyInput) { other.ExpectedOriginal.Intent.Context.ReleasePinDigest[0]++ },
			"intent_database":   func(other *historyInput) { other.ExpectedOriginal.Intent.DatabaseID[0]++ },
			"intent_version":    func(other *historyInput) { other.ExpectedOriginal.Intent.Version++ },
			"intent_profile":    func(other *historyInput) { other.ExpectedOriginal.Intent.Profile = mdbx.StorageProfileArchiveV1 },
			"intent_target":     func(other *historyInput) { other.ExpectedOriginal.Intent.Target.TipHeight++ },
			"intent_base":       func(other *historyInput) { other.ExpectedOriginal.Intent.Base.UTXORoot[0]++ },
			"replacement":       func(other *historyInput) { other.ExpectedOriginal.Intent.Replacement = true },
			"replacement_mode":  func(other *historyInput) { other.ExpectedOriginal.Intent.ReplacementMode++ },
			"lag_disposition":   func(other *historyInput) { other.ExpectedOriginal.Intent.LagDisposition++ },
			"nil_source":        func(other *historyInput) { other.Source = nil },
			"typed_nil_source":  func(other *historyInput) { other.Source = typedNil },
			"incarnation":       func(other *historyInput) { other.Source = historyOtherSource{r} },
			"closed_source":     func(other *historyInput) { other.Source = closedSource },
		} {
			other := *in
			change(&other)
			logicalMDBXAssert(t, !receipt.MatchesScope(&other) && receipt.MatchesScope(in), "%s: the receipt matches a changed input or lost its own", name)
			change(in)
			changed := receipt.MatchesScope(in)
			*in = original
			logicalMDBXAssert(t, !changed && receipt.MatchesScope(in), "%s: the receipt follows its input", name)
		}
		r.revoked = true
		closed := receipt.MatchesScope(in) || receipt.MatchesCheckpoint(w.checkpoint)
		r.revoked, r.incarnation = false, 8
		closed = closed || receipt.MatchesScope(in) || receipt.MatchesCheckpoint(w.checkpoint)
		r.incarnation = 7
		logicalMDBXAssert(t, !closed && receipt.MatchesScope(in) && receipt.MatchesCheckpoint(w.checkpoint), "closed source: match=%t", closed)
	})
	r.calls = nil
	logicalMDBXAssert(t, !kept.MatchesScope(&original) && !kept.MatchesCheckpoint(w.checkpoint) && r.calls == nil, "the receipt matches or calls %v after its planner", r.calls)
}

func testHistoryReceiptCheckpoint(t *testing.T, pruned, archive *historyTestWorld) {
	for _, w := range []*historyTestWorld{pruned, archive} {
		newHistoryRead(w, historyGenerousBudget()).accept(t, func(*historyInput) {}, func(in *historyInput, receipt historyReceipt) {
			size, chain, genesis := w.checkpoint, w.checkpoint, w.checkpoint
			size.LogicalBytes = 533
			chain.OriginalSourceIntent.Context.ChainID[0]++
			chain.OriginalSourceIntent.Target.ChainID[0]++
			genesis.OriginalSourceIntent.Context.GenesisHash[0]++
			genesis.OriginalSourceIntent.Target.GenesisHash[0]++
			complete, base := w.checkpoint, w.checkpoint.OriginalSourceIntent.Base
			complete.Status, complete.TailCursor = mdbx.TreeProgressCompleteV1, &ImageTailCursorV1{Height: base.Height, BlockHash: base.BlockHash}
			for i, other := range []ImageCheckpointV1{size, chain, genesis, complete} {
				_, encodeErr := other.Encode()
				logicalMDBXAssert(t, encodeErr == nil && other.Destination == w.checkpoint.Destination, "checkpoint %d: %v", i, encodeErr)
				logicalMDBXAssert(t, !receipt.MatchesCheckpoint(other) && receipt.MatchesCheckpoint(w.checkpoint), "checkpoint %d matches or ended the receipt", i)
			}
			raw, encoded := logicalMDBXMust(w.checkpoint.Encode()), 0
			for bit := range 8 * len(raw) { // each checkpoint that differs in one bit and still decodes
				changed := bytes.Clone(raw)
				changed[bit/8] ^= 1 << (bit % 8)
				if other, err := DecodeImageCheckpointV1(changed); err == nil {
					encoded++
					logicalMDBXAssert(t, !receipt.MatchesCheckpoint(other), "the checkpoint with another bit %d matches", bit)
				}
			}
			logicalMDBXAssert(t, encoded > 1_000 && !receipt.MatchesCheckpoint(ImageCheckpointV1{}), "%d checkpoints, or the zero checkpoint matches", encoded)
			in.TerminalSummary.LastKey[0]++
			clear(in.TerminalSummary.Frontier.Levels)
			in.OuterIntent.Version = 0
			logicalMDBXAssert(t, receipt.MatchesScope(in) && receipt.MatchesCheckpoint(w.checkpoint), "the receipt follows caller memory")
		})
	}
}

func testHistorySharedCheckpoint(t *testing.T, w *historyTestWorld) {
	raw, r := logicalMDBXMust(w.checkpoint.Encode()), newHistoryRead(w, historyGenerousBudget())
	r.accept(t, nil, func(_ *historyInput, receipt historyReceipt) {
		for name, flip := range map[string]func(ImageCheckpointV1){
			"last_key": func(cp ImageCheckpointV1) { cp.LastKey[0] ^= 1 },
			"level":    func(cp ImageCheckpointV1) { cp.Frontier.Levels[0].Zero.Digest[0] ^= 1 },
			"count":    func(cp ImageCheckpointV1) { *cp.ArchiveBodyCount ^= 1 },
		} {
			for _, site := range []string{"guard", "incarnation"} {
				for _, right := range []bool{true, false} {
					checkpoint, err := DecodeImageCheckpointV1(raw)
					if !right {
						flip(checkpoint)
					}
					r.hook = func(called string) {
						if called == site {
							flip(checkpoint)
						}
					}
					matched := receipt.MatchesCheckpoint(checkpoint)
					r.hook = nil
					logicalMDBXAssert(t, err == nil && matched == right, "%s changed by the %s: a checkpoint that is right %t at the call matches %t", name, site, right, matched)
				}
			}
		}
	})
}

func testHistoryReceiptUse(t *testing.T, w *historyTestWorld) {
	newHistoryRead(w, historyGenerousBudget()).accept(t, nil, func(in *historyInput, receipt historyReceipt) {
		value, boxed, pointer := receipt, struct{ historyReceipt }{receipt}, &receipt
		match := func(want bool) {
			for i, alias := range []historyReceipt{receipt, value, boxed.historyReceipt, *pointer} {
				logicalMDBXAssert(t, alias.MatchesScope(in) == want && alias.MatchesCheckpoint(w.checkpoint) == want, "alias %d, want %t", i, want)
			}
		}
		match(true)
		logicalMDBXAssert(t, value.expire(), "the first use failed")
		match(false)
		logicalMDBXAssert(t, !boxed.expire() && !pointer.expire() && !value.expire(), "a second use succeeded")
		var zero historyReceipt
		var won, arrived atomic.Uint64
		var users sync.WaitGroup
		uses := make([]imageHistoryCoverage, 1<<8)
		for i := range uses {
			uses[i].scope.Store(new(imageHistoryScope))
		}
		for range 2 { // concurrent copies of each receipt have one use together
			users.Go(func() {
				for i := range uses {
					receipt := historyReceipt{use: &uses[i]}
					arrived.Add(1)
					for spin := 1; arrived.Load() < uint64(2*(i+1)); spin++ { // both copies start together
						if spin%1024 == 0 {
							runtime.Gosched()
						}
					}
					if receipt.expire() {
						won.Add(1)
					}
				}
			})
		}
		done := make(chan struct{})
		go func() { users.Wait(); close(done) }()
		logicalMDBXAssert(t, waitImageEntryDone(t, done, "concurrent uses"), "concurrent uses did not finish")
		logicalMDBXAssert(t, won.Load() == uint64(len(uses)), "%d uses of %d receipts", won.Load(), len(uses))
		logicalMDBXAssert(t, !zero.MatchesScope(&historyInput{}) && !zero.MatchesScope(in) && !zero.MatchesCheckpoint(ImageCheckpointV1{}) && !zero.expire(), "the zero receipt has a use")
	})
}

func testHistoryReplacedBinding(t *testing.T, w *historyTestWorld) {
	prior := newHistoryRead(w, historyGenerousBudget())
	prior.accept(t, func(in *historyInput) { in.Attempt = uint64(8) }, func(_ *historyInput, receipt historyReceipt) {
		logicalMDBXAssert(t, receipt.expire(), "the prior receipt has no use")
	})
	ended := w.planner
	for handle, replace := range map[string]func(*historyInput, *mdbx.OperationAccount, historyReceipt){
		"grant":   func(in *historyInput, _ *mdbx.OperationAccount, _ historyReceipt) { *in.Grant = prior.alias },
		"account": func(in *historyInput, other *mdbx.OperationAccount, _ historyReceipt) { *in.Account = *other },
		"input":   func(in *historyInput, _ *mdbx.OperationAccount, _ historyReceipt) { in.DatabaseID[0]++ },
		"source":  func(in *historyInput, _ *mdbx.OperationAccount, _ historyReceipt) { in.Source = nil },
		"use":     func(_ *historyInput, _ *mdbx.OperationAccount, used historyReceipt) { used.expire() },
		"reader": func(in *historyInput, _ *mdbx.OperationAccount, used historyReceipt) {
			in.Reader, used.use.scope.Load().facts.Reader = ended, ended
		},
	} {
		r := newHistoryRead(w, historyGenerousBudget())
		r.accept(t, nil, func(in *historyInput, receipt historyReceipt) {
			alias, account, saved, other, scope := receipt, *in.Account, *in.Grant, prior.alias, receipt.use.scope.Load()
			logicalMDBXAssert(t, other.Initial() == saved.Initial() && other.Deadline().Equal(saved.Deadline()) && other.Spent() == saved.Spent(), "grants differ: %+v %+v", other.Spent(), saved.Spent())
			logicalMDBXAssert(t, other.Remaining() == saved.Remaining() && other.Observed() == saved.Observed() && other.Spent() == w.openingCost(), "grants differ: %+v %+v", other.Remaining(), saved.Remaining())
			withOtherHistoryAccount(t, mdbx.LaneOperation, func(_ *mdbx.OperationReservationOwner, replacement *mdbx.OperationAccount) {
				for i, matches := range []func() bool{
					func() bool { return receipt.MatchesScope(in) }, func() bool { return receipt.MatchesCheckpoint(w.checkpoint) }, func() bool { return alias.MatchesScope(in) },
				} {
					for at, last := -1, 0; at <= last; at++ { // without a replacement, before the check and in each of its callbacks
						calls := 0
						r.hook = func(string) {
							if calls++; calls == at {
								replace(in, replacement, alias)
							}
						}
						if at == 0 {
							replace(in, replacement, alias)
						}
						matched := matches()
						*in.Account, *in.Grant, in.DatabaseID, in.Source = account, saved, w.dbID, r
						in.Reader, scope.facts.Reader = w.planner, w.planner
						receipt.use.scope.Store(scope)
						last = max(last, calls)
						logicalMDBXAssert(t, matched == (at < 0 || handle == "input" && i == 1 || handle == "source" && (i == 1 || at > 2)) && last > 0, "check %d matches %t with the %s replaced at callback %d of %d", i, matched, handle, at, last)
					}
				}
			})
		})
	}
}

func testHistoryExchangedFacts(t *testing.T, w *historyTestWorld) {
	r := newHistoryRead(w, historyGenerousBudget())
	r.accept(t, nil, func(in *historyInput, receipt historyReceipt) {
		original, account, scope := *in, *in.Account, receipt.use.scope.Load()
		restore := func() {
			*in, *original.Account, *original.Grant, r.calls, r.revoked = original, account, r.alias, nil, false
			receipt.use.scope.Store(scope)
		}
		wrong := []func(){
			func() { in.Reader = new(mdbx.Reader) },
			func() { in.Account = new(account) },
			func() { in.Grant = new(r.alias) },
			func() { *in.Account = mdbx.OperationAccount{} },
			func() { *in.Grant = ImageCompleteHistoryGrantV1{} },
			func() { in.DatabaseID[0]++ },
			func() { in.OpeningConfig.MaxReaders++ },
			func() { in.ExpectedOriginal.BaseWork[39]++ },
			func() { in.Attempt = uint64(10) },
			func() { in.Source = nil },
			func() { in.Source = historyOtherSource{r} },
			func() { r.revoked = true },
			func() { receipt.expire() },
		}
		match := func(first, second, third, i, j int) bool {
			calls := 0
			exchange := func(string) {
				calls++
				if next, due := map[int]int{i: second, j: third}[calls]; due {
					restore()
					wrong[next]()
				}
			}
			wrong[first]()
			r.hook = exchange
			matched := receipt.MatchesScope(in)
			r.hook = nil
			restore()
			return matched
		}
		for first := range wrong[:11] {
			for second := range wrong[:11] {
				for third := range wrong {
					for i := 1; i <= 4; i++ {
						for j := i + 1; j <= 5; j++ { // the fifth callback does not come
							logicalMDBXAssert(t, !match(first, second, third, i, j), "facts %d, %d and %d are wrong in turn, exchanged at callbacks %d and %d", first, second, third, i, j)
						}
					}
				}
			}
			logicalMDBXAssert(t, receipt.MatchesScope(in), "the restored input does not match after fact %d", first)
		}
	})
}

type (
	historyFundedCounts struct {
		cancelInGuard                              bool
		receiptGuards, guards, contexts, postPolls int
	}
	historyFundedBalance struct {
		left, spent historyBudget
		observed    ImageCompleteHistoryObservedV1
	}
	historyFundedCase struct {
		name                       string
		w                          *historyTestWorld
		entries                    int
		wantLevels, wantPayload    int
		logicalBytes               uint64
		leftHash, leftWork         uint64
		cancelBefore               bool
		wantMatch                  bool
		wantKind                   imageHistoryRefusalKind
		wantCause                  error
		wantHashCost, wantWorkCost uint64
		wantCounts                 historyFundedCounts
	}
	historyFundedObs struct {
		counts  historyFundedCounts
		atGuard historyFundedBalance
	}
)

func (o *historyFundedObs) onGuard(r *historyRun, cancelInGuard bool) {
	o.counts.guards++
	if o.counts.contexts != 3 || o.counts.guards <= 2 {
		return
	}
	o.counts.receiptGuards++
	if o.counts.receiptGuards != 1 {
		return
	}
	o.atGuard = historyFundedBalance{r.alias.Remaining(), r.alias.Spent(), r.alias.Observed()}
	if cancelInGuard {
		o.counts.cancelInGuard = true
		r.end(context.Canceled)
	}
}

func (o *historyFundedObs) hook(r *historyRun, cancelInGuard bool) func(string) {
	return func(site string) {
		switch site {
		case "guard":
			o.onGuard(r, cancelInGuard)
		case "context":
			o.counts.contexts++
			if o.counts.receiptGuards > 0 {
				o.counts.postPolls++
			}
		}
	}
}

func testHistoryFundedCheckpoint(t *testing.T, pruned, archive *historyTestWorld) {
	empty := completeBase720None.world(t, 0x78)
	one := completeBase720One.world(t, 0x79)
	normal := historyFundedCounts{receiptGuards: 1, guards: 5, contexts: 6, postPolls: 3}
	short := historyFundedCounts{guards: 2, contexts: 3}
	cancelBefore := historyFundedCounts{contexts: 1}
	cancelDuring := historyFundedCounts{cancelInGuard: true, receiptGuards: 1, guards: 3, contexts: 4, postPolls: 1}
	cases := []historyFundedCase{
		{name: "exact_six", w: pruned, wantLevels: 2, wantPayload: 763, leftHash: 1005, leftWork: 1, wantMatch: true, wantHashCost: 1005, wantWorkCost: 1, wantCounts: normal},
		{name: "exact_empty", w: empty, wantLevels: 0, wantPayload: 549, leftHash: 568, leftWork: 1, wantMatch: true, wantHashCost: 568, wantWorkCost: 1, wantCounts: normal},
		{name: "exact_archive", w: archive, wantLevels: 2, wantPayload: 771, leftHash: 1013, leftWork: 1, wantMatch: true, wantHashCost: 1013, wantWorkCost: 1, wantCounts: normal},
		{name: "one_surplus", w: one, wantLevels: 0, wantPayload: 619, leftHash: 675, leftWork: 3, wantMatch: true, wantHashCost: 638, wantWorkCost: 1, wantCounts: normal},
		{name: "hash_short", w: pruned, wantLevels: 2, wantPayload: 763, leftHash: 1004, leftWork: 1, wantKind: imageHistoryCapacity, wantCounts: short},
		{name: "work_short", w: pruned, wantLevels: 2, wantPayload: 763, leftHash: 1005, leftWork: 0, wantKind: imageHistoryCapacity, wantCounts: short},
		{name: "different", w: pruned, wantLevels: 2, wantPayload: 763, logicalBytes: 533, leftHash: 1005, leftWork: 1, wantHashCost: 1005, wantWorkCost: 1, wantCounts: normal},
		{name: "canceled_before", w: pruned, wantLevels: 2, wantPayload: 763, leftHash: 1004, leftWork: 1, cancelBefore: true, wantKind: imageHistoryCanceled, wantCause: context.Canceled, wantCounts: cancelBefore},
		{name: "canceled_during", w: pruned, wantLevels: 2, wantPayload: 763, leftHash: 1005, leftWork: 1, wantKind: imageHistoryCanceled, wantCause: context.Canceled, wantHashCost: 1005, wantWorkCost: 1, wantCounts: cancelDuring},
		{name: "different_cancel", w: pruned, wantLevels: 2, wantPayload: 763, logicalBytes: 533, leftHash: 1005, leftWork: 1, wantKind: imageHistoryCanceled, wantCause: context.Canceled, wantHashCost: 1005, wantWorkCost: 1, wantCounts: cancelDuring},
		{name: "different_frontier", w: pruned, entries: 8, wantLevels: 3, wantPayload: 835, leftHash: 1198, leftWork: 1, wantHashCost: 1198, wantWorkCost: 1, wantCounts: normal},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { runHistoryFundedCheckpoint(t, tc) })
	}
}

func historyFundedFrontier(t *testing.T, count int) (uint64, uint64, *[36]byte, ImageFrontierStateV1, [32]byte) {
	t.Helper()
	f := NewImageFrontierV1()
	utxoMap := make(map[Outpoint]UtxoEntry, count)
	for i := range count {
		tx0 := byte(1 + 80*(i/2))
		e := testP2PKEntry(Outpoint{Txid: [32]byte{0: tx0}, Vout: uint32(i % 2)}, SUITE_ID_ML_DSA_87, 10, 1, false)
		utxoMap[e.Outpoint] = e.Entry
		_, err := f.PushStateEntryBytes(logicalStateEntryBytes(e.Outpoint, e.Entry))
		logicalMDBXAssert(t, err == nil, "push frontier entry %d: %v", i, err)
	}
	root, _, err := f.Finalize()
	lk, ok := f.LastKey()
	logicalMDBXAssert(t, allImageChecks(err == nil, ok, root == canonicalUTXORoot(utxoMap)), "finalize frontier: err=%v lastKey=%t", err, ok)
	return f.Count(), f.Bytes(), &lk, f.State(), root
}

func prepareHistoryFundedCheckpoint(t *testing.T, tc historyFundedCase) (ImageCheckpointV1, []byte) {
	t.Helper()
	cp := tc.w.checkpoint
	if tc.entries > 0 {
		cp.EntryCount, cp.LogicalBytes, cp.LastKey, cp.Frontier, cp.OriginalSourceIntent.Base.UTXORoot = historyFundedFrontier(t, tc.entries)
		logicalMDBXAssert(t, len(cp.Frontier.Levels) != len(tc.w.checkpoint.Frontier.Levels), "different frontier levels equal fixture %d", len(cp.Frontier.Levels))
	}
	if tc.logicalBytes > 0 {
		logicalMDBXAssert(t, cp.LogicalBytes != tc.logicalBytes, "different logical bytes equal fixture %d", cp.LogicalBytes)
		cp.LogicalBytes = tc.logicalBytes
	}
	raw, err := cp.Encode()
	logicalMDBXAssert(t, allImageChecks(err == nil, len(cp.Frontier.Levels) == tc.wantLevels, len(raw) == tc.wantPayload), "checkpoint fixture: err=%v levels=%d len=%d", err, len(cp.Frontier.Levels), len(raw))
	return cp, raw
}

func setupHistoryFundedScope(t *testing.T, tc historyFundedCase, r *historyRun, in *historyInput) (historyReceipt, historyFundedBalance, *imageHistoryScope) {
	t.Helper()
	receipt, failure, err := in.CheckHistoryMDBX(r)
	logicalMDBXAssert(t, allImageChecks(err == nil, failure == nil, receipt != (historyReceipt{})), "history check: err=%v failure=%+v", err, failure)
	issuedSpent, issuedObserved := r.coverageCost()
	r.assertSpent(t, issuedSpent, issuedObserved)
	left := r.alias.Remaining()
	logicalMDBXAssert(t, allImageChecks(left.HashBytes > tc.leftHash, left.Work > tc.leftWork), "issued remainder %+v does not exceed (%d,%d)", left, tc.leftHash, tc.leftWork)
	left.HashBytes, left.Work = tc.leftHash, tc.leftWork
	r.leave(left)
	before := historyFundedBalance{r.alias.Remaining(), r.alias.Spent(), r.alias.Observed()}
	logicalMDBXAssert(t, allImageChecks(before.left == left, before.observed == issuedObserved), "prepared balance = %+v, want left=%+v observed=%+v", before, left, issuedObserved)
	scope, err := enterImageHistory(r, in)
	logicalMDBXAssert(t, allImageChecks(err == nil, scope != nil), "enter comparison scope: %v", err)
	want := historyFundedBalance{
		left:     before.left,
		spent:    historySum(before.spent, historyBudget{HashBytes: tc.wantHashCost, Work: tc.wantWorkCost}),
		observed: before.observed,
	}
	want.left.HashBytes -= tc.wantHashCost
	want.left.Work -= tc.wantWorkCost
	return receipt, want, scope
}

func assertHistoryFundedResult(t *testing.T, tc historyFundedCase, r *historyRun, matched bool, callErr error, obs historyFundedObs, want historyFundedBalance) {
	t.Helper()
	logicalMDBXAssert(t, matched == tc.wantMatch, "match = %t, want %t (err=%v)", matched, tc.wantMatch, callErr)
	if tc.wantKind == "" {
		logicalMDBXAssert(t, callErr == nil, "match error = %v, want nil", callErr)
	} else {
		assertHistoryRefusal(t, callErr, tc.wantKind, tc.wantCause)
	}
	if tc.wantCounts.receiptGuards > 0 {
		logicalMDBXAssert(t, obs.counts.receiptGuards == tc.wantCounts.receiptGuards, "receipt guards = %d, want %d", obs.counts.receiptGuards, tc.wantCounts.receiptGuards)
		logicalMDBXAssert(t, obs.atGuard.left.HashBytes == want.left.HashBytes, "receipt guard hash bytes = %d, want %d", obs.atGuard.left.HashBytes, want.left.HashBytes)
		logicalMDBXAssert(t, obs.atGuard == want, "receipt guard balance = %+v, want %+v", obs.atGuard, want)
	}
	after := historyFundedBalance{r.alias.Remaining(), r.alias.Spent(), r.alias.Observed()}
	logicalMDBXAssert(t, after.left.HashBytes == want.left.HashBytes, "remaining hash bytes = %d, want %d", after.left.HashBytes, want.left.HashBytes)
	logicalMDBXAssert(t, after == want, "final balance = %+v, want %+v", after, want)
	logicalMDBXAssert(t, obs.counts == tc.wantCounts, "callbacks = %+v, want %+v", obs.counts, tc.wantCounts)
}

func assertHistoryFundedPostHold(t *testing.T, tc historyFundedCase, r *historyRun, in *historyInput, scope *imageHistoryScope, receipt, alias historyReceipt, holdErr, callErr error, want historyFundedBalance) {
	t.Helper()
	after := historyFundedBalance{r.alias.Remaining(), r.alias.Spent(), r.alias.Observed()}
	logicalMDBXAssert(t, allImageChecks(any(holdErr) == any(callErr), !*scope.held, r.grant.state == r.alias.state), "hold returned %v, want %v (held=%t)", holdErr, callErr, *scope.held)
	logicalMDBXAssert(t, after == want, "balance after hold = %+v, want %+v", after, want)
	logicalMDBXAssert(t, allImageChecks(receipt.MatchesScope(in), alias.MatchesScope(in)), "receipt lost scope eligibility")
	logicalMDBXAssert(t, allImageChecks(receipt.MatchesCheckpoint(tc.w.checkpoint), alias.MatchesCheckpoint(tc.w.checkpoint)), "receipt lost checkpoint eligibility")
	if tc.cancelBefore || tc.wantCounts.cancelInGuard {
		logicalMDBXAssert(t, any(r.Context.Err()) == any(context.Canceled), "context error = %v, want canceled", r.Context.Err())
	}
}

func runHistoryFundedCheckpoint(t *testing.T, tc historyFundedCase) {
	cp, raw := prepareHistoryFundedCheckpoint(t, tc)
	old := tc.w.captureOld(t)
	r := newHistoryRead(tc.w, historyUniformBudget(1_073_741_824))
	r.lane = completeHoldSource(tc.w) + completeHoldFacts
	var callErr error
	ran := false
	planErr := r.update(t, nil, func(in *historyInput, _ func(historyInput) bool) error {
		receipt, want, scope := setupHistoryFundedScope(t, tc, r, in)
		alias := receipt
		holdErr := scope.hold(func() error {
			var obs historyFundedObs
			r.hook = obs.hook(r, tc.wantCounts.cancelInGuard)
			defer func() { r.hook = nil }()
			if tc.cancelBefore {
				r.end(context.Canceled)
			}
			matched, err := scope.matchCompleteCheckpoint(receipt, cp, raw)
			r.hook = nil
			ran, callErr = true, err
			assertHistoryFundedResult(t, tc, r, matched, callErr, obs, want)
			return callErr
		})
		assertHistoryFundedPostHold(t, tc, r, in, scope, receipt, alias, holdErr, callErr, want)
		return holdErr
	})
	logicalMDBXAssert(t, allImageChecks(ran, any(planErr) == any(callErr)), "planner ran=%t err=%v, want %v", ran, planErr, callErr)
	r.next(t, old, nil)
}
