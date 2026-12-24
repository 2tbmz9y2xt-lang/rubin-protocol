//go:build cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"math"
	"path/filepath"
	"reflect"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

const (
	seedWalkMinFrameBytes    uint64 = 598_462
	seedWalkTightFrameBytes  uint64 = 107_334_848
	seedWalkMaxFrameBytes    uint64 = 154_610_671
	seedWalkTwoRowFrameBytes uint64 = 606_750
)

var errSeedWalkTestStop = errors.New("seed walk test stop")

type seedWalkWorld struct {
	*chunkWorld
	curGen    uint64
	lagGen    uint64
	expected  ImageSeedExpectedV1
	oracleTop mdbx.TreeTopV1
}

type seedWalkHookCtx struct {
	context.Context
	calls atomic.Int64
	onErr func(call int64) error
}

func (c *seedWalkHookCtx) Err() error {
	n := c.calls.Add(1)
	if c.onErr != nil {
		return c.onErr(n)
	}
	return c.Context.Err()
}

func seedWalkSixEntries() []UTXOImageEntry {
	return []UTXOImageEntry{
		testP2PKEntry(Outpoint{Txid: [32]byte{31: 0x01}, Vout: 0}, SUITE_ID_ML_DSA_87, 10, 1, false),
		testP2PKEntry(Outpoint{Txid: [32]byte{31: 0x01}, Vout: 1}, SUITE_ID_ML_DSA_87, 20, 2, false),
		testP2PKEntry(Outpoint{Txid: [32]byte{31: 0x02}, Vout: 0}, SUITE_ID_ML_DSA_87, 30, 3, false),
		testP2PKEntry(Outpoint{Txid: [32]byte{0: 0x40}, Vout: 7}, SUITE_ID_ML_DSA_87, 40, 4, false),
		testP2PKEntry(Outpoint{Txid: [32]byte{0: 0x80}, Vout: 256}, SUITE_ID_ML_DSA_87, 50, 5, false),
		testP2PKEntry(Outpoint{Txid: testHashByte(0xff), Vout: ^uint32(0)}, SUITE_ID_ML_DSA_87, 60, 6, true),
	}
}

func seedWalkDepthOneEntries() []UTXOImageEntry {
	return []UTXOImageEntry{
		testP2PKEntry(Outpoint{Txid: [32]byte{0: 0x10}, Vout: 0}, SUITE_ID_ML_DSA_87, 15, 1, false),
		testP2PKEntry(Outpoint{Txid: [32]byte{0: 0x20}, Vout: 0}, SUITE_ID_ML_DSA_87, 25, 2, false),
		testP2PKEntry(Outpoint{Txid: [32]byte{0: 0x40}, Vout: 0}, SUITE_ID_ML_DSA_87, 35, 3, false),
	}
}

func seedWalkHighPrefixEntries() []UTXOImageEntry {
	return []UTXOImageEntry{
		testP2PKEntry(Outpoint{Txid: [32]byte{0: 0x90}, Vout: 0}, SUITE_ID_ML_DSA_87, 15, 1, false),
		testP2PKEntry(Outpoint{Txid: [32]byte{0: 0xa0}, Vout: 0}, SUITE_ID_ML_DSA_87, 25, 2, false),
		testP2PKEntry(Outpoint{Txid: [32]byte{0: 0xc0}, Vout: 0}, SUITE_ID_ML_DSA_87, 35, 3, false),
	}
}

func seedWalkVaultEntries() []UTXOImageEntry {
	cov := testMaxVaultCovData()
	mk := func(b byte) UTXOImageEntry {
		return UTXOImageEntry{
			Outpoint: Outpoint{Txid: [32]byte{0: b}, Vout: 0},
			Entry: UtxoEntry{
				Value:             100,
				CovenantType:      COV_TYPE_VAULT,
				CovenantData:      bytes.Clone(cov),
				CreationHeight:    10,
				CreatedByCoinbase: false,
			},
		}
	}
	return []UTXOImageEntry{mk(0x10), mk(0x20), mk(0x80)}
}

func seedWalkExpectedAndTop(entries []UTXOImageEntry) (ImageSeedExpectedV1, mdbx.TreeTopV1) {
	tree := chunkOracle(entries)
	var logical uint64
	for _, e := range entries {
		logical += uint64(len(chunkBytes(e)))
	}
	expected := ImageSeedExpectedV1{
		UTXORoot:     tree.child.Digest,
		EntryCount:   uint64(len(entries)),
		LogicalBytes: logical,
	}
	if len(entries) == 0 {
		return expected, mdbx.TreeTopV1{Kind: mdbx.TreeTopEmptyV1}
	}
	id := tree.child.ID
	return expected, mdbx.TreeTopV1{Kind: mdbx.TreeTopKindV1(id.Kind), Node: &id}
}

func newSeedWalkTerminalWorld(t *testing.T, entries []UTXOImageEntry, mode string) *seedWalkWorld {
	t.Helper()
	w := newChunk(t, entries, mode)
	in := w.input(t, 0, len(entries), false)
	out := w.attempt(t.Context(), in)
	logicalMDBXAssert(t, out.Result == "" && out.Err == nil && out.Truth == mdbx.CommitTruthNew && out.Stage == mdbx.UpdateStageCommitMayHaveCrossed, "terminal chunk commit: %+v", out)
	logicalMDBXAssert(t, out.Terminal && out.Session == nil && out.Checkpoint != nil, "terminal chunk state: %+v", out)
	exp, top := seedWalkExpectedAndTop(entries)
	return &seedWalkWorld{
		chunkWorld: w,
		curGen:     w.initial.Destination.TargetCurrentID,
		lagGen:     w.initial.Destination.TargetLagID,
		expected:   exp,
		oracleTop:  top,
	}
}

func newSeedWalkRetryWorld(t *testing.T, entries []UTXOImageEntry, nextGen uint64) *seedWalkWorld {
	t.Helper()
	w := &chunkWorld{entries: entries, view: chunkVersionView{imageReleaseView: imageReleaseView{imageEntryView: &imageEntryView{version: 7}}}}
	w.imageEntryWorld, w.claimCleanup = newImageEntryDetachedWorld(t, 0x71)
	profile := mdbx.StorageProfileArchiveV1
	in := imageEntryIntentFor(w.dbID, profile, false, imageEntryMode(false))
	in.Target.TipHeight, in.Target.CumulativeChainwork, in.Base.Height, in.Base.UTXORoot = 15840, imageCompleteWork40FromUint64(15841), 720, chunkOracle(entries).child.Digest
	cfg := imageEntryOwnerConfig(&in, 7, false)
	excl := &mdbx.InvalidBranchV1{FirstInvalidHeight: 9, FirstInvalidBlockHash: testHashByte(0xab), ExactConsensusError: []byte("BLOCK_ERR_POW_INVALID")}
	imageEntrySeedPendingState(t, w.imageEntryWorld, mdbx.StorageProfilePrunedV1, profile, 3, 4, 1, 13681, nextGen, logicalMDBXMust(in.Encode()), excl)
	cfg.OuterIntent = nil
	entryOut := w.run(t, t.Context(), &imageEntryView{version: 7}, cfg, 0)
	logicalMDBXAssert(t, entryOut.Err == nil && entryOut.Truth == mdbx.CommitTruthNew && entryOut.Session.IsValid() && entryOut.Checkpoint != nil, "retry entry setup %+v", entryOut)
	w.initial = *entryOut.Checkpoint
	w.base, _ = w.readAuthority(t)
	d := w.initial.Destination
	logicalMDBXAssert(t, d.ActiveCurrentID == 3 && d.ActiveLagID == 4 && d.TargetCurrentID == nextGen && d.TargetLagID == nextGen+1, "retry target generations %+v want %#x/%#x", d, nextGen, nextGen+1)
	w.cfg = ImageChunkConfigV1{
		Session: entryOut.Session, Choice: NewImageChunkChoiceV1(in.Base, in.Context), Window: NewImageChunkWindowV1(time.Now().Add(time.Hour), chunkCredit()),
		Limits:       ImageChunkLimitsV1{Scratch: 154611183, Payload: 2097152, Entries: 40000, LogicalBytes: 1 << 30, Nodes: 80000, OldRows: 1000, CandidateRows: 10000, Published: 4},
		ReplyContext: in.Context, ExpectedViewVersion: 7, Rotation: DefaultRotationProvider{},
	}
	chunkOut := w.attempt(t.Context(), w.input(t, 0, len(entries), false))
	logicalMDBXAssert(t, chunkOut.Result == "" && chunkOut.Err == nil && chunkOut.Truth == mdbx.CommitTruthNew && chunkOut.Stage == mdbx.UpdateStageCommitMayHaveCrossed, "retry terminal chunk commit: %+v", chunkOut)
	logicalMDBXAssert(t, chunkOut.Terminal && chunkOut.Session == nil && chunkOut.Checkpoint != nil, "retry terminal chunk state: %+v", chunkOut)
	exp, top := seedWalkExpectedAndTop(entries)
	return &seedWalkWorld{chunkWorld: w, curGen: d.TargetCurrentID, lagGen: d.TargetLagID, expected: exp, oracleTop: top}
}

func seedWalkMinimalLimits(maxPages, maxBytes uint64) ImageSeedWalkLimitsV1 {
	return ImageSeedWalkLimitsV1{
		EntryPageRows:  1,
		EntryPageBytes: 65_604,
		NodePageRows:   1,
		NodePageBytes:  186,
		MaxTotalPages:  maxPages,
		MaxReadBytes:   maxBytes,
	}
}

func (w *seedWalkWorld) config(limits ImageSeedWalkLimitsV1) ImageSeedWalkConfigV1 {
	return ImageSeedWalkConfigV1{
		CurrentGeneration: w.curGen,
		LagGeneration:     w.lagGen,
		Expected:          w.expected,
		Limits:            limits,
	}
}

func (w *seedWalkWorld) runInPlanner(
	t *testing.T,
	ctx context.Context,
	cfg *ImageSeedWalkConfigV1,
	callerHold uint64,
	afterWalk func(r *mdbx.Reader, out ImageSeedWalkOutcomeV1),
	afterHold func(out ImageSeedWalkOutcomeV1, truth mdbx.CommitTruth, stage mdbx.UpdateStage, uErr error),
) (mdbx.CommitTruth, mdbx.UpdateStage, error) {
	t.Helper()
	var truth mdbx.CommitTruth
	var stage mdbx.UpdateStage
	var updateErr error
	plannerRan := false
	afterHoldRan := afterHold == nil
	opErr := w.owner.WithOperation(mdbx.LaneOperation, func(account *mdbx.OperationAccount) error {
		return account.WithReservation(callerHold, func() error {
			var out ImageSeedWalkOutcomeV1
			truth, stage, _, updateErr = w.store.UpdateImageV1(account, func(r *mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
				plannerRan = true
				out = WalkImageSeedsMDBX(ctx, r, account, cfg)
				if afterWalk != nil {
					afterWalk(r, out)
				}
				if out.Origin == ImageSeedWalkOriginNativeV1 {
					return mdbx.TreeImagePublicationV1{}, out.Err
				}
				return mdbx.TreeImagePublicationV1{}, errSeedWalkTestStop
			})
			if afterHold != nil {
				afterHoldRan = true
				afterHold(out, truth, stage, updateErr)
			}
			return nil
		})
	})
	logicalMDBXAssert(t, opErr == nil && plannerRan && afterHoldRan, "operation wrapper error=%v plannerRan=%v afterHoldRan=%v", opErr, plannerRan, afterHoldRan)
	return truth, stage, updateErr
}

func seedWalkAssertActiveReader(t *testing.T, r *mdbx.Reader, dbID [32]byte) {
	t.Helper()
	raw, found, err := r.Get(mdbx.TreeSchemaV1DBIs()[0], []byte{3})
	logicalMDBXAssert(t, err == nil && found && bytes.Equal(raw, dbID[:]), "reader follow-up get failed: found=%v err=%v", found, err)
}

func seedWalkAssertTopEqual(t *testing.T, got, want mdbx.TreeTopV1) {
	t.Helper()
	logicalMDBXAssert(t, got.Kind == want.Kind, "top kind %d want %d", got.Kind, want.Kind)
	if want.Node == nil {
		logicalMDBXAssert(t, got.Node == nil, "expected nil top node, got %+v", got.Node)
		return
	}
	logicalMDBXAssert(t, got.Node != nil && *got.Node == *want.Node, "top node %+v want %+v", got.Node, want.Node)
}

func seedWalkAssertAccepted(t *testing.T, w *seedWalkWorld, out ImageSeedWalkOutcomeV1) {
	t.Helper()
	logicalMDBXAssert(t, out.Accepted && out.Origin == ImageSeedWalkOriginNoneV1 && out.Role == 0 && out.Stream == ImageSeedWalkStreamNoneV1 && out.Mismatch == nil && out.Err == nil, "unexpected accept header: %+v", out)
	seedWalkAssertRoleVerdict(t, out.Current, ImageSeedRoleCurrentV1, w.curGen, w.expected, w.oracleTop)
	seedWalkAssertRoleVerdict(t, out.Lag, ImageSeedRoleLagV1, w.lagGen, w.expected, w.oracleTop)
	if w.expected.EntryCount > 0 {
		logicalMDBXAssert(t, out.Current.Top.Node != out.Lag.Top.Node, "top node pointers aliased between roles")
	}
}

func seedWalkAssertRoleVerdict(t *testing.T, v ImageSeedRoleVerdictV1, role ImageSeedRoleV1, gen uint64, exp ImageSeedExpectedV1, top mdbx.TreeTopV1) {
	t.Helper()
	logicalMDBXAssert(t, v.Verified && v.Role == role && v.Generation == gen && v.Root == exp.UTXORoot && v.EntryCount == exp.EntryCount && v.LogicalBytes == exp.LogicalBytes, "role verdict mismatch: %+v", v)
	seedWalkAssertTopEqual(t, v.Top, top)
}

func seedWalkAssertRefused(t *testing.T, out ImageSeedWalkOutcomeV1, origin ImageSeedWalkOriginV1, role ImageSeedRoleV1, stream ImageSeedWalkStreamV1) {
	t.Helper()
	zeroVerdict := ImageSeedRoleVerdictV1{}
	logicalMDBXAssert(t, !out.Accepted && out.Origin == origin && out.Role == role && out.Stream == stream, "refusal header %+v want origin=%d role=%d stream=%d", out, origin, role, stream)
	logicalMDBXAssert(t, out.Current == zeroVerdict && out.Lag == zeroVerdict, "non-zero verdict on refusal: cur=%+v lag=%+v", out.Current, out.Lag)
	if origin == ImageSeedWalkOriginMismatchV1 {
		logicalMDBXAssert(t, out.Mismatch != nil && out.Err == nil, "mismatch invariants violated: %+v", out)
		return
	}
	logicalMDBXAssert(t, out.Mismatch == nil && out.Err != nil, "error refusal invariants violated: %+v", out)
}

func seedWalkAssertEngineErr(t *testing.T, err error, class mdbx.EngineClass, op string, code int, diag string) {
	t.Helper()
	ee, ok := any(err).(*mdbx.EngineError)
	logicalMDBXAssert(t, ok && ee != nil, "expected direct EngineError, got %T (%v)", err, err)
	logicalMDBXAssert(t, ee.Class == class && ee.Operation == op, "engine class/op %s/%s want %s/%s", ee.Class, ee.Operation, class, op)
	if code != 0 {
		logicalMDBXAssert(t, ee.Code == code, "engine code %d want %d", ee.Code, code)
	}
	if diag != "" {
		logicalMDBXAssert(t, ee.Diagnostic == diag, "engine diagnostic %q want %q", ee.Diagnostic, diag)
	}
}

func seedWalkOpenFormat2WithUTXO(t *testing.T, curGen, lagGen uint64) *mdbx.Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), "db")
	store, err := mdbx.Create(path, sideWorldConfig)
	logicalMDBXAssert(t, err == nil, "create format-2 store: %v", err)
	t.Cleanup(func() { _ = store.Close() })
	dbis := mdbx.SchemaV2DBIs()
	val := chunkBytes(testP2PKEntry(Outpoint{Vout: 1}, SUITE_ID_ML_DSA_87, 10, 1, false))[36:]
	muts := []mdbx.Mutation{
		{DBI: dbis[1], Key: btUTXOKey(curGen, Outpoint{Vout: 1}), AfterKind: mdbx.AfterLiteral, Literal: val},
		{DBI: dbis[1], Key: btUTXOKey(lagGen, Outpoint{Vout: 1}), AfterKind: mdbx.AfterLiteral, Literal: val},
	}
	truth, _, uErr := store.Update(func(*mdbx.Reader) (mdbx.Batch, error) {
		return mdbx.Batch{Mutations: muts}, nil
	})
	logicalMDBXAssert(t, uErr == nil && truth == mdbx.CommitTruthNew, "seed format-2 utxo: truth=%v err=%v", truth, uErr)
	return store
}

func TestImageSeedWalkFrameBytes(t *testing.T) {
	logicalMDBXAssert(t, ImageSeedWalkResultBytesV1 == 512, "result bytes %d want 512", ImageSeedWalkResultBytesV1)
	validCases := []struct {
		name   string
		limits ImageSeedWalkLimitsV1
		want   uint64
	}{
		{"minimal", ImageSeedWalkLimitsV1{1, 65_604, 1, 186, 1, 1}, seedWalkMinFrameBytes},
		{"tight_rows", ImageSeedWalkLimitsV1{1440, 94_469_760, 1440, 267_840, 1, 1}, seedWalkTightFrameBytes},
		{"exact_ceiling", ImageSeedWalkLimitsV1{1, 154_077_813, 1, 186, 1, 1}, seedWalkMaxFrameBytes},
		{"two_entry_rows", ImageSeedWalkLimitsV1{2, 65_604, 1, 186, 1, 1}, seedWalkTwoRowFrameBytes},
	}
	for _, tc := range validCases {
		t.Run("valid_"+tc.name, func(t *testing.T) {
			got, err := imageSeedWalkFrameBytes(tc.limits)
			logicalMDBXAssert(t, err == nil && got == tc.want, "frame=%d err=%v want=%d", got, err, tc.want)
			logicalMDBXAssert(t, ImageSeedWalkResultBytesV1+got <= mdbx.LaneMaxBytes, "combined exceeds lane ceiling")
		})
	}
	invalidCases := seedWalkInvalidLimitCases()
	for _, tc := range invalidCases {
		t.Run("invalid_"+tc.name, func(t *testing.T) {
			got, err := imageSeedWalkFrameBytes(tc.limits)
			logicalMDBXAssert(t, got == 0 && any(err) == any(ErrImageSeedWalkLimitsV1), "got=(%d,%v) want ErrImageSeedWalkLimitsV1", got, err)
		})
	}
}

type seedWalkLimitCase struct {
	name   string
	limits ImageSeedWalkLimitsV1
}

func seedWalkInvalidLimitCases() []seedWalkLimitCase {
	return []seedWalkLimitCase{
		{"entry_rows_zero", ImageSeedWalkLimitsV1{0, 65_604, 1, 186, 1, 1}},
		{"entry_rows_over", ImageSeedWalkLimitsV1{1441, 65_604, 1, 186, 1, 1}},
		{"node_rows_zero", ImageSeedWalkLimitsV1{1, 65_604, 0, 186, 1, 1}},
		{"node_rows_over", ImageSeedWalkLimitsV1{1, 65_604, 1441, 186, 1, 1}},
		{"entry_bytes_zero", ImageSeedWalkLimitsV1{1, 0, 1, 186, 1, 1}},
		{"entry_bytes_below_min", ImageSeedWalkLimitsV1{1, 65_603, 1, 186, 1, 1}},
		{"entry_bytes_over_max", ImageSeedWalkLimitsV1{1, 154_611_152, 1, 186, 1, 1}},
		{"entry_bytes_max_u64", ImageSeedWalkLimitsV1{1, math.MaxUint64, 1, 186, 1, 1}},
		{"node_bytes_zero", ImageSeedWalkLimitsV1{1, 65_604, 1, 0, 1, 1}},
		{"node_bytes_below_min", ImageSeedWalkLimitsV1{1, 65_604, 1, 185, 1, 1}},
		{"node_bytes_over_max", ImageSeedWalkLimitsV1{1, 65_604, 1, 154_611_152, 1, 1}},
		{"node_bytes_max_u64", ImageSeedWalkLimitsV1{1, 65_604, 1, math.MaxUint64, 1, 1}},
		{"max_pages_zero", ImageSeedWalkLimitsV1{1, 65_604, 1, 186, 0, 1}},
		{"max_read_bytes_zero", ImageSeedWalkLimitsV1{1, 65_604, 1, 186, 1, 0}},
		{"combined_over_by_one", ImageSeedWalkLimitsV1{1, 154_077_814, 1, 186, 1, 1}},
		{"frame_equals_lane_max", ImageSeedWalkLimitsV1{1, 154_078_325, 1, 186, 1, 1}},
		{"entry_max_plus_overhead", ImageSeedWalkLimitsV1{1, 154_611_151, 1, 186, 1, 1}},
		{"large_sum_over_lane", ImageSeedWalkLimitsV1{1, 100_000_000, 1, 60_000_000, 1, 1}},
	}
}

func TestImageSeedWalkTerminalPartialShapes(t *testing.T) {
	shapes := []struct {
		name    string
		entries []UTXOImageEntry
	}{
		{"empty_n0", nil},
		{"single_n1", seedWalkSixEntries()[:1]},
		{"six_with_splits_and_ff", seedWalkSixEntries()},
	}
	for _, profile := range []string{"pruned", "archive"} {
		for _, shape := range shapes {
			t.Run(profile+"_"+shape.name, func(t *testing.T) {
				w := newSeedWalkTerminalWorld(t, shape.entries, profile)
				before := w.image(t)
				cfg := w.config(ImageSeedWalkLimitsV1{16, 1 << 20, 16, 1 << 20, 64, 64 << 20})
				afterWalkRan := false
				truth, stage, uErr := w.runInPlanner(t, t.Context(), &cfg, ImageSeedWalkResultBytesV1, func(r *mdbx.Reader, o ImageSeedWalkOutcomeV1) {
					afterWalkRan = true
					seedWalkAssertActiveReader(t, r, w.dbID)
					if len(shape.entries) > 0 && o.Accepted {
						seedWalkAssertAccepted(t, w, o)
						origCur := *o.Current.Top.Node
						origLag := *o.Lag.Top.Node
						o.Current.Top.Node.RoutingKey[0] ^= 0xff
						o.Current.Top.Node.Prefix[0] ^= 0xff
						o.Current.Top.Node.Depth ^= 1
						logicalMDBXAssert(t, *o.Lag.Top.Node == origLag, "mutating current top changed lag top")
						*o.Current.Top.Node = origCur
					}
				}, func(out ImageSeedWalkOutcomeV1, _ mdbx.CommitTruth, _ mdbx.UpdateStage, _ error) {
					seedWalkAssertAccepted(t, w, out)
				})
				logicalMDBXAssert(t, afterWalkRan, "afterWalk callback did not run")
				logicalMDBXAssert(t, truth == mdbx.CommitTruthOld && stage == mdbx.UpdateStagePrewrite && any(uErr) == any(errSeedWalkTestStop), "planner abort mismatch: %v %v %v", truth, stage, uErr)
				logicalMDBXAssert(t, w.store.IsOpenV1() && reflect.DeepEqual(before, w.image(t)), "store closed or mutated after read-only walk")
			})
		}
	}
	t.Run("retry_64bit_high_prefix", func(t *testing.T) {
		const retryCurGen uint64 = 0x1_0000_0003
		w := newSeedWalkRetryWorld(t, seedWalkHighPrefixEntries(), retryCurGen)
		before := w.image(t)
		cfg := w.config(ImageSeedWalkLimitsV1{16, 1 << 20, 16, 1 << 20, 64, 64 << 20})
		truth, stage, uErr := w.runInPlanner(t, t.Context(), &cfg, ImageSeedWalkResultBytesV1, func(r *mdbx.Reader, _ ImageSeedWalkOutcomeV1) {
			seedWalkAssertActiveReader(t, r, w.dbID)
		}, func(out ImageSeedWalkOutcomeV1, _ mdbx.CommitTruth, _ mdbx.UpdateStage, _ error) {
			seedWalkAssertAccepted(t, w, out)
			logicalMDBXAssert(t, out.Current.Generation == retryCurGen && out.Lag.Generation == retryCurGen+1, "retry generations cur=%#x lag=%#x", out.Current.Generation, out.Lag.Generation)
			logicalMDBXAssert(t, out.Current.Top.Kind == mdbx.TreeTopBranchV1 && out.Current.Top.Node != nil && out.Current.Top.Node.Depth == 1 && out.Current.Top.Node.Prefix == [36]byte{0x80}, "retry current top=%+v node=%+v", out.Current.Top, out.Current.Top.Node)
			logicalMDBXAssert(t, out.Lag.Top.Kind == mdbx.TreeTopBranchV1 && out.Lag.Top.Node != nil && out.Lag.Top.Node.Depth == 1 && out.Lag.Top.Node.Prefix == [36]byte{0x80}, "retry lag top=%+v node=%+v", out.Lag.Top, out.Lag.Top.Node)
			logicalMDBXAssert(t, out.Current.Top.Node != out.Lag.Top.Node, "retry top node pointers aliased")
		})
		logicalMDBXAssert(t, truth == mdbx.CommitTruthOld && stage == mdbx.UpdateStagePrewrite && any(uErr) == any(errSeedWalkTestStop), "retry planner abort mismatch: %v %v %v", truth, stage, uErr)
		logicalMDBXAssert(t, w.store.IsOpenV1() && reflect.DeepEqual(before, w.image(t)), "store closed or mutated after retry walk")
	})
}

func TestImageSeedWalkMultiPageAndVaultByteLimits(t *testing.T) {
	six := newSeedWalkTerminalWorld(t, seedWalkSixEntries(), "pruned")
	rowConfigs := []struct {
		name   string
		limits ImageSeedWalkLimitsV1
	}{
		{"entry1_node1", ImageSeedWalkLimitsV1{1, 65_604, 1, 186, 128, 64 << 20}},
		{"entry1_node2", ImageSeedWalkLimitsV1{1, 65_604, 2, 4096, 128, 64 << 20}},
		{"node_byte_limit_186", ImageSeedWalkLimitsV1{10, 1 << 20, 10, 186, 128, 64 << 20}},
	}
	for _, tc := range rowConfigs {
		t.Run("six_"+tc.name, func(t *testing.T) {
			cfg := six.config(tc.limits)
			_, _, _ = six.runInPlanner(t, t.Context(), &cfg, ImageSeedWalkResultBytesV1, func(r *mdbx.Reader, _ ImageSeedWalkOutcomeV1) {
				seedWalkAssertActiveReader(t, r, six.dbID)
			}, func(out ImageSeedWalkOutcomeV1, _ mdbx.CommitTruth, _ mdbx.UpdateStage, _ error) {
				seedWalkAssertAccepted(t, six, out)
			})
		})
	}
	vault := newSeedWalkTerminalWorld(t, seedWalkVaultEntries(), "archive")
	before := vault.image(t)
	cfg := vault.config(ImageSeedWalkLimitsV1{10, 65_604, 10, 186, 64, 64 << 20})
	_, _, _ = vault.runInPlanner(t, t.Context(), &cfg, ImageSeedWalkResultBytesV1, func(r *mdbx.Reader, _ ImageSeedWalkOutcomeV1) {
		seedWalkAssertActiveReader(t, r, vault.dbID)
	}, func(out ImageSeedWalkOutcomeV1, _ mdbx.CommitTruth, _ mdbx.UpdateStage, _ error) {
		seedWalkAssertAccepted(t, vault, out)
	})
	logicalMDBXAssert(t, vault.store.IsOpenV1() && reflect.DeepEqual(before, vault.image(t)), "vault walk altered store")
}

func TestImageSeedWalkArgsAndDomainRefusals(t *testing.T) {
	w := newSeedWalkTerminalWorld(t, seedWalkSixEntries()[:1], "pruned")
	validCfg := w.config(seedWalkMinimalLimits(32, 32<<20))
	var closedLane *mdbx.OperationAccount
	closedRan := false
	closedErr := w.owner.WithOperation(mdbx.LaneOperation, func(a *mdbx.OperationAccount) error {
		closedRan = true
		closedLane = a
		return nil
	})
	logicalMDBXAssert(t, closedErr == nil && closedRan, "closed lane setup err=%v ran=%v", closedErr, closedRan)

	var expiredReader *mdbx.Reader
	expiredRan := false
	expiredErr := w.store.View(func(r *mdbx.Reader) error {
		expiredRan = true
		expiredReader = r
		return nil
	})
	logicalMDBXAssert(t, expiredErr == nil && expiredRan, "expired reader setup err=%v ran=%v", expiredErr, expiredRan)

	treeRan, laneRan, viewRan, holdRan := false, false, false, false
	opErr := w.owner.WithOperation(mdbx.TreeOperation, func(treeAcc *mdbx.OperationAccount) error {
		treeRan = true
		return w.owner.WithOperation(mdbx.LaneOperation, func(lane *mdbx.OperationAccount) error {
			laneRan = true
			return w.store.View(func(r *mdbx.Reader) error {
				viewRan = true
				holdErr := lane.WithReservation(ImageSeedWalkResultBytesV1, func() error {
					holdRan = true
					seedWalkCheckInputArgs(t, r, lane, treeAcc, &validCfg)
					seedWalkCheckGenDomain(t, r, lane, validCfg)
					return nil
				})
				logicalMDBXAssert(t, holdErr == nil && holdRan, "args hold err=%v ran=%v", holdErr, holdRan)
				seedWalkCheckClosedAndExpired(t, w, r, expiredReader, lane, closedLane, &validCfg)
				return nil
			})
		})
	})
	logicalMDBXAssert(t, opErr == nil && treeRan && laneRan && viewRan && holdRan, "domain refusal wrapper err=%v ran=%v/%v/%v/%v", opErr, treeRan, laneRan, viewRan, holdRan)
}

func seedWalkCheckInputArgs(t *testing.T, r *mdbx.Reader, lane, treeAcc *mdbx.OperationAccount, cfg *ImageSeedWalkConfigV1) {
	t.Helper()
	var nilCtx context.Context
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	zeroLimitsCfg := *cfg
	zeroLimitsCfg.Limits = ImageSeedWalkLimitsV1{}
	cases := []struct {
		name string
		ctx  context.Context
		r    *mdbx.Reader
		acc  *mdbx.OperationAccount
		cfg  *ImageSeedWalkConfigV1
	}{
		{"nil_ctx", nilCtx, r, lane, &zeroLimitsCfg},
		{"nil_reader", canceled, nil, lane, &zeroLimitsCfg},
		{"nil_cfg", canceled, r, lane, nil},
		{"nil_account", canceled, r, nil, &zeroLimitsCfg},
		{"zero_account", canceled, r, &mdbx.OperationAccount{}, &zeroLimitsCfg},
		{"tree_account", canceled, r, treeAcc, &zeroLimitsCfg},
	}
	for _, tc := range cases {
		t.Run("arg_"+tc.name, func(t *testing.T) {
			out := WalkImageSeedsMDBX(tc.ctx, tc.r, tc.acc, tc.cfg)
			seedWalkAssertRefused(t, out, ImageSeedWalkOriginDomainV1, 0, ImageSeedWalkStreamNoneV1)
			logicalMDBXAssert(t, any(out.Err) == any(ErrImageSeedWalkInputV1), "arg err %v", out.Err)
		})
	}
}

func seedWalkCheckGenDomain(t *testing.T, r *mdbx.Reader, lane *mdbx.OperationAccount, base ImageSeedWalkConfigV1) {
	t.Helper()
	cases := []struct {
		name     string
		cur, lag uint64
	}{
		{"zero_cur", 0, base.LagGeneration},
		{"zero_lag", base.CurrentGeneration, 0},
		{"equal_gens", base.CurrentGeneration, base.CurrentGeneration},
	}
	for _, tc := range cases {
		t.Run("gen_"+tc.name, func(t *testing.T) {
			canceled, cancel := context.WithCancel(t.Context())
			cancel()
			hook := &seedWalkHookCtx{Context: canceled}
			cfg := base
			cfg.CurrentGeneration, cfg.LagGeneration = tc.cur, tc.lag
			cfg.Limits = ImageSeedWalkLimitsV1{}
			out := WalkImageSeedsMDBX(hook, r, lane, &cfg)
			seedWalkAssertRefused(t, out, ImageSeedWalkOriginDomainV1, 0, ImageSeedWalkStreamNoneV1)
			logicalMDBXAssert(t, any(out.Err) == any(ErrImageSeedCompareDomainV1) && hook.calls.Load() == 0, "gen domain err=%v ctxCalls=%d", out.Err, hook.calls.Load())
		})
	}
}

func seedWalkCheckClosedAndExpired(t *testing.T, w *seedWalkWorld, r, expired *mdbx.Reader, lane, closedLane *mdbx.OperationAccount, cfg *ImageSeedWalkConfigV1) {
	t.Helper()
	wantClosedErr := closedLane.WithReservation(1, func() error { return nil })
	logicalMDBXAssert(t, wantClosedErr != nil && !mdbx.IsOperationReservationCapacity(wantClosedErr), "closed lane probe err=%v", wantClosedErr)
	outClosed := WalkImageSeedsMDBX(t.Context(), r, closedLane, cfg)
	seedWalkAssertRefused(t, outClosed, ImageSeedWalkOriginDomainV1, ImageSeedRoleCurrentV1, ImageSeedWalkStreamNoneV1)
	logicalMDBXAssert(t, any(outClosed.Err) == any(wantClosedErr), "closed account err=%v want=%v", outClosed.Err, wantClosedErr)

	holdRan := false
	holdErr := lane.WithReservation(ImageSeedWalkResultBytesV1, func() error {
		holdRan = true
		outExp := WalkImageSeedsMDBX(t.Context(), expired, lane, cfg)
		seedWalkAssertRefused(t, outExp, ImageSeedWalkOriginNativeV1, 0, ImageSeedWalkStreamNoneV1)
		seedWalkAssertEngineErr(t, outExp.Err, mdbx.EngineInvalidInput, "get", 0, "Reader is not active")

		outValid := WalkImageSeedsMDBX(t.Context(), r, lane, cfg)
		seedWalkAssertAccepted(t, w, outValid)
		return nil
	})
	logicalMDBXAssert(t, holdErr == nil && holdRan, "follow-up result hold err=%v ran=%v", holdErr, holdRan)
}

func TestImageSeedWalkLimitsAndFormat2PreflightOrder(t *testing.T) {
	w := newSeedWalkTerminalWorld(t, seedWalkSixEntries()[:1], "pruned")
	// Out-of-contract capacity probe: owner limit below MinReservationLimit refuses positive caller holds.
	lowOwner, err := mdbx.NewOperationReservationOwner(mdbx.MinReservationLimit - 1)
	logicalMDBXAssert(t, err == nil, "low owner: %v", err)
	f2 := seedWalkOpenFormat2WithUTXO(t, w.curGen, w.lagGen)

	t.Run("limits_before_cancel_and_capacity", func(t *testing.T) {
		seedWalkCheckLimitsBeforeCancel(t, w, lowOwner)
	})
	t.Run("combined_ceiling_active_ctx_normal_owner", func(t *testing.T) {
		cfgOver := w.config(ImageSeedWalkLimitsV1{1, 154_077_814, 1, 186, 4, 308_156_000})
		truth, stage, uErr := w.runInPlanner(t, t.Context(), &cfgOver, ImageSeedWalkResultBytesV1, func(r *mdbx.Reader, _ ImageSeedWalkOutcomeV1) {
			seedWalkAssertActiveReader(t, r, w.dbID)
		}, func(out ImageSeedWalkOutcomeV1, _ mdbx.CommitTruth, _ mdbx.UpdateStage, _ error) {
			seedWalkAssertRefused(t, out, ImageSeedWalkOriginLimitsV1, 0, ImageSeedWalkStreamNoneV1)
			logicalMDBXAssert(t, any(out.Err) == any(ErrImageSeedWalkLimitsV1), "combined ceiling err=%v", out.Err)
		})
		logicalMDBXAssert(t, truth == mdbx.CommitTruthOld && stage == mdbx.UpdateStagePrewrite && any(uErr) == any(errSeedWalkTestStop) && w.store.IsOpenV1(), "combined ceiling planner abort=%v/%v/%v open=%v", truth, stage, uErr, w.store.IsOpenV1())
	})
	t.Run("cancel_before_format2_and_closed", func(t *testing.T) {
		seedWalkCheckCancelBeforeFormat2(t, w, lowOwner, f2)
	})
	t.Run("format2_before_capacity", func(t *testing.T) {
		seedWalkCheckFormat2BeforeCapacity(t, w, lowOwner, f2)
	})
	cfgOK := w.config(seedWalkMinimalLimits(32, 32<<20))
	_, _, _ = w.runInPlanner(t, t.Context(), &cfgOK, ImageSeedWalkResultBytesV1, nil, func(out ImageSeedWalkOutcomeV1, _ mdbx.CommitTruth, _ mdbx.UpdateStage, _ error) {
		seedWalkAssertAccepted(t, w, out)
	})
}

func seedWalkCheckLimitsBeforeCancel(t *testing.T, w *seedWalkWorld, lowOwner *mdbx.OperationReservationOwner) {
	t.Helper()
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	for _, tc := range seedWalkInvalidLimitCases() {
		hook := &seedWalkHookCtx{Context: canceled}
		cfg := w.config(tc.limits)
		ran := false
		opErr := lowOwner.WithOperation(mdbx.LaneOperation, func(acc *mdbx.OperationAccount) error {
			return w.store.View(func(r *mdbx.Reader) error {
				ran = true
				out := WalkImageSeedsMDBX(hook, r, acc, &cfg)
				seedWalkAssertRefused(t, out, ImageSeedWalkOriginLimitsV1, 0, ImageSeedWalkStreamNoneV1)
				logicalMDBXAssert(t, any(out.Err) == any(ErrImageSeedWalkLimitsV1) && hook.calls.Load() == 0, "limit case %s err=%v ctxCalls=%d", tc.name, out.Err, hook.calls.Load())
				seedWalkAssertActiveReader(t, r, w.dbID)
				return nil
			})
		})
		logicalMDBXAssert(t, opErr == nil && ran, "limit case %s wrapper err=%v ran=%v", tc.name, opErr, ran)
	}
	logicalMDBXAssert(t, w.store.IsOpenV1(), "store closed after limit refusal")
}

func seedWalkCheckCancelBeforeFormat2(t *testing.T, w *seedWalkWorld, lowOwner *mdbx.OperationReservationOwner, f2 *mdbx.Store) {
	t.Helper()
	var closedLane *mdbx.OperationAccount
	closedRan := false
	closedErr := lowOwner.WithOperation(mdbx.LaneOperation, func(a *mdbx.OperationAccount) error {
		closedRan = true
		closedLane = a
		return nil
	})
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	cfg := w.config(seedWalkMinimalLimits(32, 32<<20))
	viewRan := false
	viewErr := f2.View(func(r *mdbx.Reader) error {
		viewRan = true
		out := WalkImageSeedsMDBX(canceled, r, closedLane, &cfg)
		seedWalkAssertRefused(t, out, ImageSeedWalkOriginCanceledV1, 0, ImageSeedWalkStreamNoneV1)
		logicalMDBXAssert(t, any(out.Err) == any(context.Canceled), "cancel identity %v", out.Err)
		return nil
	})
	logicalMDBXAssert(t, closedErr == nil && closedRan && viewErr == nil && viewRan, "cancel preflight wrapper closed=%v/%v view=%v/%v", closedErr, closedRan, viewErr, viewRan)
}

func seedWalkCheckFormat2BeforeCapacity(t *testing.T, w *seedWalkWorld, lowOwner *mdbx.OperationReservationOwner, f2 *mdbx.Store) {
	t.Helper()
	cfg := w.config(seedWalkMinimalLimits(32, 32<<20))
	ran := false
	opErr := lowOwner.WithOperation(mdbx.LaneOperation, func(acc *mdbx.OperationAccount) error {
		return f2.View(func(r *mdbx.Reader) error {
			ran = true
			out := WalkImageSeedsMDBX(t.Context(), r, acc, &cfg)
			seedWalkAssertRefused(t, out, ImageSeedWalkOriginNativeV1, 0, ImageSeedWalkStreamNoneV1)
			seedWalkAssertEngineErr(t, out.Err, mdbx.EngineInvalidInput, "get", 0, "tree Reader required")
			return nil
		})
	})
	logicalMDBXAssert(t, opErr == nil && ran, "format-2 preflight wrapper err=%v ran=%v", opErr, ran)
}

func TestImageSeedWalkCapacityAndBudgetRefusals(t *testing.T) {
	w := newSeedWalkTerminalWorld(t, seedWalkSixEntries(), "pruned")
	t.Run("owner_below_min_limit", func(t *testing.T) {
		// Out-of-contract capacity probe: owner limit below MinReservationLimit refuses positive caller holds.
		lowOwner, err := mdbx.NewOperationReservationOwner(mdbx.MinReservationLimit - 1)
		logicalMDBXAssert(t, err == nil, "low owner: %v", err)
		cfg := w.config(seedWalkMinimalLimits(64, 64<<20))
		ran := false
		opErr := lowOwner.WithOperation(mdbx.LaneOperation, func(acc *mdbx.OperationAccount) error {
			return w.store.View(func(r *mdbx.Reader) error {
				ran = true
				out := WalkImageSeedsMDBX(t.Context(), r, acc, &cfg)
				seedWalkAssertActiveReader(t, r, w.dbID)
				seedWalkAssertRefused(t, out, ImageSeedWalkOriginCapacityV1, ImageSeedRoleCurrentV1, ImageSeedWalkStreamNoneV1)
				logicalMDBXAssert(t, mdbx.IsOperationReservationCapacity(out.Err), "expected direct capacity refusal, got %v", out.Err)
				return nil
			})
		})
		logicalMDBXAssert(t, opErr == nil && ran, "low owner wrapper err=%v ran=%v", opErr, ran)
	})

	t.Run("exact_frame_headroom_lane_and_aggregate", func(t *testing.T) {
		seedWalkCheckHeadroomPair(t, w, seedWalkMinimalLimits(64, 64<<20), seedWalkMinFrameBytes)
		twoRow := seedWalkMinimalLimits(64, 64<<20)
		twoRow.EntryPageRows = 2
		seedWalkCheckHeadroomPair(t, w, twoRow, seedWalkTwoRowFrameBytes)
	})

	t.Run("inter_role_competing_growth_refuses_lag", func(t *testing.T) {
		seedWalkCheckMidWalkContention(t, w)
	})

	t.Run("cumulative_budget_boundaries", func(t *testing.T) {
		seedWalkCheckCumulativeBudgets(t, w)
	})

	t.Run("cancel_wins_over_budget_at_page_and_inter_role", func(t *testing.T) {
		seedWalkCheckCancelBeatsBudget(t, w)
	})
	cfgOK := w.config(seedWalkMinimalLimits(64, 64<<20))
	_, _, _ = w.runInPlanner(t, t.Context(), &cfgOK, ImageSeedWalkResultBytesV1, nil, func(out ImageSeedWalkOutcomeV1, _ mdbx.CommitTruth, _ mdbx.UpdateStage, _ error) {
		seedWalkAssertAccepted(t, w, out)
	})
}

func seedWalkCheckHeadroomPair(t *testing.T, w *seedWalkWorld, limits ImageSeedWalkLimitsV1, frame uint64) {
	t.Helper()
	cfg := w.config(limits)
	_, _, _ = w.runInPlanner(t, t.Context(), &cfg, mdbx.LaneMaxBytes-frame+1, nil, func(outDeny ImageSeedWalkOutcomeV1, _ mdbx.CommitTruth, _ mdbx.UpdateStage, _ error) {
		seedWalkAssertRefused(t, outDeny, ImageSeedWalkOriginCapacityV1, ImageSeedRoleCurrentV1, ImageSeedWalkStreamNoneV1)
		logicalMDBXAssert(t, mdbx.IsOperationReservationCapacity(outDeny.Err), "lane deny err %v", outDeny.Err)
	})
	_, _, _ = w.runInPlanner(t, t.Context(), &cfg, mdbx.LaneMaxBytes-frame, nil, func(outFit ImageSeedWalkOutcomeV1, _ mdbx.CommitTruth, _ mdbx.UpdateStage, _ error) {
		seedWalkAssertAccepted(t, w, outFit)
	})

	aggBase := mdbx.MinReservationLimit - ImageSeedWalkResultBytesV1 - frame
	rtCharges(t, w.owner, aggBase+1, func() {
		_, _, _ = w.runInPlanner(t, t.Context(), &cfg, ImageSeedWalkResultBytesV1, nil, func(out ImageSeedWalkOutcomeV1, _ mdbx.CommitTruth, _ mdbx.UpdateStage, _ error) {
			seedWalkAssertRefused(t, out, ImageSeedWalkOriginCapacityV1, ImageSeedRoleCurrentV1, ImageSeedWalkStreamNoneV1)
			logicalMDBXAssert(t, mdbx.IsOperationReservationCapacity(out.Err), "aggregate deny err %v", out.Err)
		})
	})
	rtCharges(t, w.owner, aggBase, func() {
		_, _, _ = w.runInPlanner(t, t.Context(), &cfg, ImageSeedWalkResultBytesV1, nil, func(out ImageSeedWalkOutcomeV1, _ mdbx.CommitTruth, _ mdbx.UpdateStage, _ error) {
			seedWalkAssertAccepted(t, w, out)
		})
	})
}

func seedWalkCheckMidWalkContention(t *testing.T, w *seedWalkWorld) {
	t.Helper()
	cfg := w.config(seedWalkMinimalLimits(64, 64<<20))
	aggHold := mdbx.MinReservationLimit - ImageSeedWalkResultBytesV1 - seedWalkMinFrameBytes
	// Current uses 6 entry pages and 11 node pages: 1 preflight poll + 34 role polls, so call 36 is the inter-role poll.
	const interRoleCall int64 = 1 + 2*(6+11) + 1
	for _, growByte := range []bool{true, false} {
		rtCharges(t, w.owner, aggHold, func() {
			compRan := false
			err := w.owner.WithOperation(mdbx.LaneOperation, func(other *mdbx.OperationAccount) error {
				return other.WithGrowingReservationV1(func(grow func(uint64) error) error {
					compRan = true
					var grewErr error
					grew := false
					hook := &seedWalkHookCtx{Context: t.Context(), onErr: func(call int64) error {
						if growByte && call == interRoleCall {
							grew = true
							grewErr = grow(1)
						}
						return nil
					}}
					_, _, _ = w.runInPlanner(t, hook, &cfg, ImageSeedWalkResultBytesV1, nil, func(out ImageSeedWalkOutcomeV1, _ mdbx.CommitTruth, _ mdbx.UpdateStage, _ error) {
						logicalMDBXAssert(t, grew == growByte && grewErr == nil, "competing grow ran=%v want=%v err=%v", grew, growByte, grewErr)
						if growByte {
							seedWalkAssertRefused(t, out, ImageSeedWalkOriginCapacityV1, ImageSeedRoleLagV1, ImageSeedWalkStreamNoneV1)
							logicalMDBXAssert(t, mdbx.IsOperationReservationCapacity(out.Err) && w.store.IsOpenV1(), "lag contention err=%v", out.Err)
							return
						}
						seedWalkAssertAccepted(t, w, out)
					})
					return nil
				})
			})
			logicalMDBXAssert(t, err == nil && compRan, "competing op err=%v ran=%v", err, compRan)
		})
	}
}

func seedWalkCheckCumulativeBudgets(t *testing.T, w *seedWalkWorld) {
	t.Helper()
	const eBytes, nBytes = uint64(65_604), uint64(186)
	// Current with 1 row/page on 6 entries takes 6 entry pages + 11 node pages = 17 pages;
	// entry page 1 emits leaf 1 immediately, so node page 1 precedes entry page 2.
	cases := []struct {
		name      string
		pages     uint64
		readBytes uint64
		role      ImageSeedRoleV1
		stream    ImageSeedWalkStreamV1
	}{
		{"before_cur_entry1_bytes", 64, eBytes - 1, ImageSeedRoleCurrentV1, ImageSeedWalkStreamEntryV1},
		{"before_cur_node1_pages", 1, 64 << 20, ImageSeedRoleCurrentV1, ImageSeedWalkStreamNodeV1},
		{"before_cur_node1_bytes", 64, eBytes + nBytes - 1, ImageSeedRoleCurrentV1, ImageSeedWalkStreamNodeV1},
		{"before_cur_entry2_pages", 2, 64 << 20, ImageSeedRoleCurrentV1, ImageSeedWalkStreamEntryV1},
		{"before_cur_entry2_bytes", 64, 2*eBytes + nBytes - 1, ImageSeedRoleCurrentV1, ImageSeedWalkStreamEntryV1},
		{"inter_role_pages", 17, 64 << 20, ImageSeedRoleLagV1, ImageSeedWalkStreamNoneV1},
		{"inter_role_bytes", 64, 6*eBytes + 11*nBytes + eBytes - 1, ImageSeedRoleLagV1, ImageSeedWalkStreamNoneV1},
		{"before_lag_node1_pages", 18, 64 << 20, ImageSeedRoleLagV1, ImageSeedWalkStreamNodeV1},
		{"before_lag_node1_bytes", 64, 7*eBytes + 11*nBytes + nBytes - 1, ImageSeedRoleLagV1, ImageSeedWalkStreamNodeV1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := w.config(seedWalkMinimalLimits(tc.pages, tc.readBytes))
			_, _, _ = w.runInPlanner(t, t.Context(), &cfg, ImageSeedWalkResultBytesV1, func(r *mdbx.Reader, _ ImageSeedWalkOutcomeV1) {
				seedWalkAssertActiveReader(t, r, w.dbID)
			}, func(out ImageSeedWalkOutcomeV1, _ mdbx.CommitTruth, _ mdbx.UpdateStage, _ error) {
				seedWalkAssertRefused(t, out, ImageSeedWalkOriginCapacityV1, tc.role, tc.stream)
				logicalMDBXAssert(t, any(out.Err) == any(ErrImageSeedWalkBudgetV1) && w.store.IsOpenV1(), "budget err=%v", out.Err)
			})
		})
	}
}

func seedWalkCheckCancelBeatsBudget(t *testing.T, w *seedWalkWorld) {
	t.Helper()
	const eBytes, nBytes = uint64(65_604), uint64(186)
	cases := []struct {
		name       string
		pages      uint64
		readBytes  uint64
		atCall     int64
		cancelErr  error
		wantRole   ImageSeedRoleV1
		wantStream ImageSeedWalkStreamV1
	}{
		{"page_read_bytes", 64, eBytes - 1, 2, context.Canceled, ImageSeedRoleCurrentV1, ImageSeedWalkStreamEntryV1},
		{"page_total_pages", 1, 64 << 20, 4, context.Canceled, ImageSeedRoleCurrentV1, ImageSeedWalkStreamNodeV1},
		{"inter_role_total_pages", 17, 64 << 20, 36, context.DeadlineExceeded, ImageSeedRoleLagV1, ImageSeedWalkStreamNoneV1},
		{"inter_role_read_bytes", 64, 6*eBytes + 11*nBytes + eBytes - 1, 36, context.DeadlineExceeded, ImageSeedRoleLagV1, ImageSeedWalkStreamNoneV1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := w.config(seedWalkMinimalLimits(tc.pages, tc.readBytes))
			hook := &seedWalkHookCtx{Context: t.Context(), onErr: func(call int64) error {
				if call == tc.atCall {
					return tc.cancelErr
				}
				return nil
			}}
			afterRan := false
			_, _, _ = w.runInPlanner(t, hook, &cfg, ImageSeedWalkResultBytesV1, func(r *mdbx.Reader, _ ImageSeedWalkOutcomeV1) {
				afterRan = true
				seedWalkAssertActiveReader(t, r, w.dbID)
			}, func(out ImageSeedWalkOutcomeV1, _ mdbx.CommitTruth, _ mdbx.UpdateStage, _ error) {
				logicalMDBXAssert(t, afterRan && hook.calls.Load() == tc.atCall, "cancel beats budget %s afterRan=%v calls=%d want=%d", tc.name, afterRan, hook.calls.Load(), tc.atCall)
				seedWalkAssertRefused(t, out, ImageSeedWalkOriginCanceledV1, tc.wantRole, tc.wantStream)
				logicalMDBXAssert(t, any(out.Err) == any(tc.cancelErr) && w.store.IsOpenV1(), "cancel beats budget %s err=%v want=%v open=%v", tc.name, out.Err, tc.cancelErr, w.store.IsOpenV1())
			})
		})
	}
}

func TestImageSeedWalkCancellationUnwindAndConfigIsolation(t *testing.T) {
	w := newSeedWalkTerminalWorld(t, seedWalkSixEntries(), "pruned")
	t.Run("preflight_and_midwalk_cancel", func(t *testing.T) {
		seedWalkCheckCancelPositions(t, w)
	})
	t.Run("panic_and_goexit_unwind", func(t *testing.T) {
		seedWalkCheckUnwindHygiene(t, w)
	})
	t.Run("caller_cfg_mutation_isolated", func(t *testing.T) {
		seedWalkCheckConfigMutationIsolation(t, w)
	})
	t.Run("account_substitution_isolated", func(t *testing.T) {
		seedWalkCheckAccountSubstitution(t, w)
	})
}

func seedWalkCheckCancelPositions(t *testing.T, w *seedWalkWorld) {
	t.Helper()
	// With 1 row/page on 6 entries:
	// poll 1: preflight; poll 2/3: cur entry page 1 before/after;
	// poll 4/5: cur node page 1 before/after; poll 6/7: cur entry page 2 before/after;
	// poll 36: inter-role; poll 37: lag entry page 1 before.
	cases := []struct {
		name   string
		atCall int64
		errVal error
		role   ImageSeedRoleV1
		stream ImageSeedWalkStreamV1
	}{
		{"preflight_canceled", 1, context.Canceled, 0, ImageSeedWalkStreamNoneV1},
		{"preflight_deadline", 1, context.DeadlineExceeded, 0, ImageSeedWalkStreamNoneV1},
		{"cur_entry1_before", 2, context.Canceled, ImageSeedRoleCurrentV1, ImageSeedWalkStreamEntryV1},
		{"cur_entry1_after", 3, context.DeadlineExceeded, ImageSeedRoleCurrentV1, ImageSeedWalkStreamEntryV1},
		{"cur_node1_before", 4, context.Canceled, ImageSeedRoleCurrentV1, ImageSeedWalkStreamNodeV1},
		{"cur_node1_after", 5, context.DeadlineExceeded, ImageSeedRoleCurrentV1, ImageSeedWalkStreamNodeV1},
		{"cur_entry2_before", 6, context.Canceled, ImageSeedRoleCurrentV1, ImageSeedWalkStreamEntryV1},
		{"inter_role", 36, context.Canceled, ImageSeedRoleLagV1, ImageSeedWalkStreamNoneV1},
		{"lag_entry1_before", 37, context.DeadlineExceeded, ImageSeedRoleLagV1, ImageSeedWalkStreamEntryV1},
	}
	cfg := w.config(seedWalkMinimalLimits(64, 64<<20))
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hook := &seedWalkHookCtx{Context: t.Context(), onErr: func(call int64) error {
				if call >= tc.atCall {
					return tc.errVal
				}
				return nil
			}}
			_, _, _ = w.runInPlanner(t, hook, &cfg, ImageSeedWalkResultBytesV1, func(r *mdbx.Reader, _ ImageSeedWalkOutcomeV1) {
				seedWalkAssertActiveReader(t, r, w.dbID)
			}, func(out ImageSeedWalkOutcomeV1, _ mdbx.CommitTruth, _ mdbx.UpdateStage, _ error) {
				seedWalkAssertRefused(t, out, ImageSeedWalkOriginCanceledV1, tc.role, tc.stream)
				logicalMDBXAssert(t, any(out.Err) == any(tc.errVal) && w.store.IsOpenV1(), "cancel err=%v want=%v", out.Err, tc.errVal)
			})
		})
	}
}

func seedWalkCheckUnwindHygiene(t *testing.T, w *seedWalkWorld) {
	t.Helper()
	seedWalkCheckPanicUnwind(t, w)
	seedWalkCheckGoexitUnwind(t)
}

func seedWalkCheckPanicUnwind(t *testing.T, w *seedWalkWorld) {
	t.Helper()
	cfg := w.config(seedWalkMinimalLimits(64, 64<<20))
	var plannerReader *mdbx.Reader
	var recovered any
	func() {
		defer func() { recovered = recover() }()
		hook := &seedWalkHookCtx{Context: t.Context(), onErr: func(call int64) error {
			if call == 2 {
				panic("seed walk panic probe")
			}
			return nil
		}}
		_ = w.owner.WithOperation(mdbx.LaneOperation, func(acc *mdbx.OperationAccount) error {
			return acc.WithReservation(ImageSeedWalkResultBytesV1, func() error {
				_, _, _, _ = w.store.UpdateImageV1(acc, func(r *mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
					plannerReader = r
					_ = WalkImageSeedsMDBX(hook, r, acc, &cfg)
					return mdbx.TreeImagePublicationV1{}, errSeedWalkTestStop
				})
				return nil
			})
		})
	}()
	logicalMDBXAssert(t, recovered == "seed walk panic probe", "panic unwind mismatch: %v", recovered)
	seedWalkAssertPostUnwindHealthy(t, w, plannerReader, &cfg)
}

func seedWalkAssertPostUnwindHealthy(t *testing.T, w *seedWalkWorld, unwoundReader *mdbx.Reader, cfg *ImageSeedWalkConfigV1) {
	t.Helper()
	logicalMDBXAssert(t, w.store.IsOpenV1() && unwoundReader != nil, "store closed or missing reader after unwind")
	_, expErr := unwoundReader.MatchesTreeDatabaseIDV1(w.dbID)
	seedWalkAssertEngineErr(t, expErr, mdbx.EngineInvalidInput, "get", 0, "Reader is not active")
	viewRan := false
	viewErr := w.store.View(func(r *mdbx.Reader) error {
		viewRan = true
		seedWalkAssertActiveReader(t, r, w.dbID)
		return nil
	})
	logicalMDBXAssert(t, viewErr == nil && viewRan, "post-unwind view err=%v ran=%v", viewErr, viewRan)
	_, _, _ = w.runInPlanner(t, t.Context(), cfg, mdbx.LaneMaxBytes-seedWalkMinFrameBytes, nil, func(outAfter ImageSeedWalkOutcomeV1, _ mdbx.CommitTruth, _ mdbx.UpdateStage, _ error) {
		seedWalkAssertAccepted(t, w, outAfter)
	})
}

func seedWalkCheckGoexitUnwind(t *testing.T) {
	t.Helper()
	w := newSeedWalkTerminalWorld(t, seedWalkSixEntries()[:1], "pruned")
	cleanup := w.claimCleanup()
	cfg := w.config(seedWalkMinimalLimits(64, 64<<20))
	done, abandoned := make(chan struct{}), make(chan struct{})
	var goexitReader *mdbx.Reader
	var goexited, returnedNormal bool
	go func() {
		defer func() {
			select {
			case done <- struct{}{}:
			case <-abandoned:
				cleanup()
			}
		}()
		hook := &seedWalkHookCtx{Context: t.Context(), onErr: func(call int64) error {
			if call == 2 {
				goexited = true
				runtime.Goexit()
			}
			return nil
		}}
		_ = w.owner.WithOperation(mdbx.LaneOperation, func(acc *mdbx.OperationAccount) error {
			return acc.WithReservation(ImageSeedWalkResultBytesV1, func() error {
				_, _, _, _ = w.store.UpdateImageV1(acc, func(r *mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
					goexitReader = r
					_ = WalkImageSeedsMDBX(hook, r, acc, &cfg)
					returnedNormal = true
					return mdbx.TreeImagePublicationV1{}, errSeedWalkTestStop
				})
				return nil
			})
		})
	}()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case <-done:
		t.Cleanup(cleanup)
	case <-timer.C:
		close(abandoned)
		t.Fatal("goexit worker did not complete within 5s")
	}
	logicalMDBXAssert(t, goexited && !returnedNormal, "goexit probe did not unwind: goexited=%v returned=%v", goexited, returnedNormal)
	seedWalkAssertPostUnwindHealthy(t, w, goexitReader, &cfg)
}

func seedWalkCheckConfigMutationIsolation(t *testing.T, w *seedWalkWorld) {
	t.Helper()
	cfg := w.config(seedWalkMinimalLimits(64, 64<<20))
	mutated := false
	hook := &seedWalkHookCtx{Context: t.Context(), onErr: func(call int64) error {
		if call == 1 {
			mutated = true
			cfg.CurrentGeneration = 999
			cfg.LagGeneration = 998
			cfg.Expected.EntryCount = 999
			cfg.Expected.LogicalBytes = 999
			cfg.Expected.UTXORoot[0] ^= 0xff
			cfg.Limits = ImageSeedWalkLimitsV1{}
		}
		return nil
	}}
	_, _, _ = w.runInPlanner(t, hook, &cfg, ImageSeedWalkResultBytesV1, nil, func(out ImageSeedWalkOutcomeV1, _ mdbx.CommitTruth, _ mdbx.UpdateStage, _ error) {
		logicalMDBXAssert(t, mutated, "config mutation hook did not run")
		seedWalkAssertAccepted(t, w, out)
	})
}

func seedWalkCheckAccountSubstitution(t *testing.T, w *seedWalkWorld) {
	t.Helper()
	seedWalkCheckPreflightAccountSwap(t, w)
	seedWalkCheckInterRoleAccountSwap(t, w)
	cfgAfter := w.config(seedWalkMinimalLimits(64, 64<<20))
	aggHold := mdbx.MinReservationLimit - ImageSeedWalkResultBytesV1 - seedWalkMinFrameBytes
	rtCharges(t, w.owner, aggHold, func() {
		afterWalkRan := false
		truth, stage, uErr := w.runInPlanner(t, t.Context(), &cfgAfter, ImageSeedWalkResultBytesV1, func(r *mdbx.Reader, _ ImageSeedWalkOutcomeV1) {
			afterWalkRan = true
			seedWalkAssertActiveReader(t, r, w.dbID)
		}, func(out ImageSeedWalkOutcomeV1, _ mdbx.CommitTruth, _ mdbx.UpdateStage, _ error) {
			seedWalkAssertAccepted(t, w, out)
		})
		logicalMDBXAssert(t, afterWalkRan && truth == mdbx.CommitTruthOld && stage == mdbx.UpdateStagePrewrite && any(uErr) == any(errSeedWalkTestStop), "post-swap accept ran=%v truth=%v stage=%v err=%v", afterWalkRan, truth, stage, uErr)
	})
}

func seedWalkCheckPreflightAccountSwap(t *testing.T, w *seedWalkWorld) {
	t.Helper()
	cfg := w.config(seedWalkMinimalLimits(64, 64<<20))
	for _, swapKind := range []string{"fresh_lane", "tree_account"} {
		t.Run("preflight_"+swapKind, func(t *testing.T) {
			laneARan, laneBRan, treeRan, plannerRan, swapped := false, false, false, false, false
			err := w.owner.WithOperation(mdbx.LaneOperation, func(laneA *mdbx.OperationAccount) error {
				laneARan = true
				return laneA.WithReservation(mdbx.LaneMaxBytes-seedWalkMinFrameBytes+1, func() error {
					return w.owner.WithOperation(mdbx.LaneOperation, func(laneB *mdbx.OperationAccount) error {
						laneBRan = true
						return w.owner.WithOperation(mdbx.TreeOperation, func(treeAcc *mdbx.OperationAccount) error {
							treeRan = true
							accArg := *laneA
							hook := &seedWalkHookCtx{Context: t.Context(), onErr: func(call int64) error {
								if call == 1 {
									swapped = true
									if swapKind == "fresh_lane" {
										accArg = *laneB
									} else {
										accArg = *treeAcc
									}
								}
								return nil
							}}
							var out ImageSeedWalkOutcomeV1
							truth, stage, _, uErr := w.store.UpdateImageV1(laneA, func(r *mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
								plannerRan = true
								out = WalkImageSeedsMDBX(hook, r, &accArg, &cfg)
								seedWalkAssertActiveReader(t, r, w.dbID)
								return mdbx.TreeImagePublicationV1{}, errSeedWalkTestStop
							})
							logicalMDBXAssert(t, truth == mdbx.CommitTruthOld && stage == mdbx.UpdateStagePrewrite && any(uErr) == any(errSeedWalkTestStop), "preflight swap abort %v %v %v", truth, stage, uErr)
							seedWalkAssertRefused(t, out, ImageSeedWalkOriginCapacityV1, ImageSeedRoleCurrentV1, ImageSeedWalkStreamNoneV1)
							logicalMDBXAssert(t, mdbx.IsOperationReservationCapacity(out.Err) && w.store.IsOpenV1(), "preflight swap err=%v open=%v", out.Err, w.store.IsOpenV1())
							return nil
						})
					})
				})
			})
			logicalMDBXAssert(t, err == nil && laneARan && laneBRan && treeRan && plannerRan && swapped, "preflight swap flags err=%v ran=%v/%v/%v/%v swapped=%v", err, laneARan, laneBRan, treeRan, plannerRan, swapped)
		})
	}
}

func seedWalkCheckInterRoleAccountSwap(t *testing.T, w *seedWalkWorld) {
	t.Helper()
	cfg := w.config(seedWalkMinimalLimits(64, 64<<20))
	// Current uses 6 entry pages and 11 node pages: 1 preflight poll + 34 role polls, so call 36 is the inter-role poll.
	const interRoleCall int64 = 1 + 2*(6+11) + 1
	initGrow := mdbx.LaneMaxBytes - ImageSeedWalkResultBytesV1 - seedWalkMinFrameBytes
	laneARan, resRan, growRan, laneBRan, plannerRan, swapped := false, false, false, false, false, false
	var initErr, growErr error
	err := w.owner.WithOperation(mdbx.LaneOperation, func(laneA *mdbx.OperationAccount) error {
		laneARan = true
		return laneA.WithReservation(ImageSeedWalkResultBytesV1, func() error {
			resRan = true
			var out ImageSeedWalkOutcomeV1
			innerErr := laneA.WithGrowingReservationV1(func(grow func(uint64) error) error {
				growRan = true
				initErr = grow(initGrow)
				if initErr != nil {
					return initErr
				}
				return w.owner.WithOperation(mdbx.LaneOperation, func(laneB *mdbx.OperationAccount) error {
					laneBRan = true
					accArg := *laneA
					hook := &seedWalkHookCtx{Context: t.Context(), onErr: func(call int64) error {
						if call == interRoleCall {
							swapped = true
							growErr = grow(1)
							accArg = *laneB
						}
						return nil
					}}
					truth, stage, _, uErr := w.store.UpdateImageV1(laneA, func(r *mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
						plannerRan = true
						out = WalkImageSeedsMDBX(hook, r, &accArg, &cfg)
						seedWalkAssertActiveReader(t, r, w.dbID)
						return mdbx.TreeImagePublicationV1{}, errSeedWalkTestStop
					})
					logicalMDBXAssert(t, truth == mdbx.CommitTruthOld && stage == mdbx.UpdateStagePrewrite && any(uErr) == any(errSeedWalkTestStop), "inter-role swap abort %v %v %v", truth, stage, uErr)
					return nil
				})
			})
			logicalMDBXAssert(t, innerErr == nil, "inter-role grow wrapper err=%v", innerErr)
			seedWalkAssertRefused(t, out, ImageSeedWalkOriginCapacityV1, ImageSeedRoleLagV1, ImageSeedWalkStreamNoneV1)
			logicalMDBXAssert(t, mdbx.IsOperationReservationCapacity(out.Err) && w.store.IsOpenV1(), "inter-role swap err=%v open=%v", out.Err, w.store.IsOpenV1())
			return nil
		})
	})
	logicalMDBXAssert(t, err == nil && initErr == nil && growErr == nil && laneARan && resRan && growRan && laneBRan && plannerRan && swapped, "inter-role swap flags err=%v init=%v grow=%v ran=%v/%v/%v/%v/%v swapped=%v", err, initErr, growErr, laneARan, resRan, growRan, laneBRan, plannerRan, swapped)
}

func TestImageSeedWalkAcceptPageDefenses(t *testing.T) {
	rejectCases := []struct {
		name   string
		stream ImageSeedWalkStreamV1
		page   mdbx.PrefixPage
	}{
		{
			name:   "empty_row_limit",
			stream: ImageSeedWalkStreamEntryV1,
			page:   mdbx.PrefixPage{Stop: mdbx.PrefixPageRowLimit},
		},
		{
			name:   "empty_byte_limit",
			stream: ImageSeedWalkStreamEntryV1,
			page:   mdbx.PrefixPage{Stop: mdbx.PrefixPageByteLimit},
		},
		{
			name:   "unknown_stop_code",
			stream: ImageSeedWalkStreamNodeV1,
			page: mdbx.PrefixPage{
				Stop: mdbx.PrefixPageStop(255),
				Rows: []mdbx.PrefixRow{{Key: []byte{1}, Value: []byte{2}}},
			},
		},
	}
	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			var fault imageSeedWalkFault
			p := imageSeedPager{stream: tc.stream, fault: &fault}
			err := p.acceptPage(tc.page)
			logicalMDBXAssert(t, any(err) == any(ErrImageSeedWalkInputV1), "acceptPage err=%v want ErrImageSeedWalkInputV1", err)
			logicalMDBXAssert(t, fault.origin == ImageSeedWalkOriginDomainV1 && fault.stream == tc.stream, "fault=%+v want domain/%d", fault, tc.stream)
			logicalMDBXAssert(t, !p.exhausted && p.rows == nil && p.after == nil, "rejected page mutated pager state")
		})
	}
	t.Run("exhausted_control", func(t *testing.T) {
		var fault imageSeedWalkFault
		p := imageSeedPager{stream: ImageSeedWalkStreamEntryV1, fault: &fault}
		err := p.acceptPage(mdbx.PrefixPage{Stop: mdbx.PrefixPageExhausted})
		logicalMDBXAssert(t, err == nil && p.exhausted, "exhausted acceptPage err=%v exhausted=%v", err, p.exhausted)
		logicalMDBXAssert(t, fault.origin == ImageSeedWalkOriginNoneV1 && fault.stream == ImageSeedWalkStreamNoneV1, "exhausted fault=%+v", fault)
	})
}

func TestImageSeedWalkScalarMismatches(t *testing.T) {
	w := newSeedWalkTerminalWorld(t, seedWalkSixEntries(), "pruned")
	cases := []struct {
		name   string
		mutate func(*ImageSeedExpectedV1)
		kind   ImageSeedMismatchKindV1
	}{
		{"count", func(e *ImageSeedExpectedV1) { e.EntryCount++ }, ImageSeedMismatchCountV1},
		{"bytes", func(e *ImageSeedExpectedV1) { e.LogicalBytes++ }, ImageSeedMismatchBytesV1},
		{"root", func(e *ImageSeedExpectedV1) { e.UTXORoot[0] ^= 0xff }, ImageSeedMismatchRootV1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := w.config(ImageSeedWalkLimitsV1{16, 1 << 20, 16, 1 << 20, 32, 32 << 20})
			tc.mutate(&cfg.Expected)
			_, _, _ = w.runInPlanner(t, t.Context(), &cfg, ImageSeedWalkResultBytesV1, func(r *mdbx.Reader, _ ImageSeedWalkOutcomeV1) {
				seedWalkAssertActiveReader(t, r, w.dbID)
			}, func(out ImageSeedWalkOutcomeV1, _ mdbx.CommitTruth, _ mdbx.UpdateStage, _ error) {
				seedWalkAssertRefused(t, out, ImageSeedWalkOriginMismatchV1, ImageSeedRoleCurrentV1, ImageSeedWalkStreamNoneV1)
				logicalMDBXAssert(t, out.Mismatch.Role == ImageSeedRoleCurrentV1 && out.Mismatch.Kind == tc.kind && out.Mismatch.Key == nil && w.store.IsOpenV1(), "scalar mismatch %+v", out.Mismatch)
			})
		})
	}
	cfgOK := w.config(ImageSeedWalkLimitsV1{16, 1 << 20, 16, 1 << 20, 32, 32 << 20})
	_, _, _ = w.runInPlanner(t, t.Context(), &cfgOK, ImageSeedWalkResultBytesV1, nil, func(outOK ImageSeedWalkOutcomeV1, _ mdbx.CommitTruth, _ mdbx.UpdateStage, _ error) {
		seedWalkAssertAccepted(t, w, outOK)
	})
}

func seedWalkU64Key(gen uint64) []byte {
	return binary.BigEndian.AppendUint64(nil, gen)
}
