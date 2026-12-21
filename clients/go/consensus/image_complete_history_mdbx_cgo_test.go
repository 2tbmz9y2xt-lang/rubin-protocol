//go:build cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"bytes"
	"context"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

var (
	errHistoryTestStop   = errors.New("history test stop before write")
	historyFixedNow      = time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	historyFixedDeadline = historyFixedNow.Add(time.Hour)
	historyArchiveOnce   sync.Once
	historyArchiveCached historyArchiveCache
)

type historyArchiveCache struct {
	err                            error
	dbID                           [32]byte
	cfg                            mdbx.ConfigV1
	path                           historyTestPath
	intent                         ImageSourceIntentV1
	dest                           ImageDestinationV1
	fx                             imageCompleteEntryFixture
	dat720, lck720, dat721, lck721 []byte
}

type historyTestPath struct {
	summary imageCompletePathFixture
	facts   []ImageCompleteHeaderFactV1
	bodies  [][]byte
	suffix  []byte
}

type historyTestWorld struct {
	dir, path string
	cfg       mdbx.ConfigV1
	dbID      [32]byte
	store     *mdbx.Store
	owner     *mdbx.OperationReservationOwner
	intent    ImageSourceIntentV1
	dest      ImageDestinationV1
	entries   imageCompleteEntryFixture
	hpath     historyTestPath
	cp        ImageCheckpointV1
	outer     *ImageSourceIntentV1
}

type historyTestSource struct {
	incarnation atomic.Uint64
	current     atomic.Bool
	facts       []ImageCompleteHeaderFactV1
	calls       atomic.Uint64
	onGuard     func()
	hook        func(height uint64, def ImageCompleteHeaderFactV1) (ImageCompleteHeaderFactV1, error)
}

func newHistoryTestSource(inc uint64, facts []ImageCompleteHeaderFactV1) *historyTestSource {
	s := &historyTestSource{facts: facts}
	s.incarnation.Store(inc)
	s.current.Store(true)
	return s
}

func (s *historyTestSource) IncarnationV1() uint64 { return s.incarnation.Load() }
func (s *historyTestSource) GuardCurrentV1() bool {
	if s.onGuard != nil {
		s.onGuard()
	}
	return s.current.Load()
}

func (s *historyTestSource) QualifiedHeaderAtV1(height uint64) (ImageCompleteHeaderFactV1, error) {
	s.calls.Add(1)
	var def ImageCompleteHeaderFactV1
	if int(height) < len(s.facts) {
		def = s.facts[height]
	}
	if s.hook != nil {
		return s.hook(height, def)
	}
	if int(height) >= len(s.facts) {
		return ImageCompleteHeaderFactV1{}, errors.New("missing qualified header")
	}
	return def, nil
}

func historyDefaultConfig() mdbx.ConfigV1 {
	return mdbx.ConfigV1{Lower: 1 << 20, Now: 2 << 20, Upper: 256 << 20, Growth: 1 << 20, Shrink: 2 << 20, PageSize: 4096, MaxReaders: 492}
}

func historyGenerousBudget() ImageCompleteHistoryBudgetV1 {
	return ImageCompleteHistoryBudgetV1{
		PointReads: 100_000, RangePages: 100_000, CursorPulls: 200_000,
		HeaderLookups: 10_000, BodyVisits: 10_000, PageBytes: 1 << 26,
		BodyBytes: 1 << 26, HashBytes: 1 << 26, Comparisons: 200_000, Work: 500_000,
	}
}

func historyOneRowLimits() ImageCompleteHistoryLimitsV1 {
	return ImageCompleteHistoryLimitsV1{IndexPageRows: 1, OwnerPageRows: 1, IndexPageBytes: 120, OwnerPageBytes: 48}
}

func historyFixedClock() time.Time { return historyFixedNow }

func historyCheckpointLen(t *testing.T, cp ImageCheckpointV1) uint64 {
	t.Helper()
	raw, err := cp.Encode()
	logicalMDBXAssert(t, err == nil, "encode checkpoint: %v", err)
	return uint64(len(raw))
}

const historyBody298MaxHash, historyBodyWindowBytes uint64 = 1586, 65_536

func historyFrontierBound(cpLen uint64) uint64 {
	return 2 * max(uint64(19), min(uint64(288), cpLen/34)*121)
}
func historyStep2Hash(cpLen uint64) uint64 { return historyFrontierBound(cpLen) + cpLen }

func newHistoryTestGrant(budget ImageCompleteHistoryBudgetV1) *ImageCompleteHistoryGrantV1 {
	return NewImageCompleteHistoryGrantWithClockV1(historyFixedDeadline, budget, historyFixedClock)
}

func buildHistoryTestPath(t *testing.T, tipHeight uint64, utxoRoot [32]byte) historyTestPath {
	t.Helper()
	summary := buildImageCompletePath(t, tipHeight, utxoRoot)
	genBlock := initial148Hex(t, initial148GenesisBlockHex)
	genRaw := genBlock[:Initial148HeaderBytes]
	genHdr, err := ParseInitial148HeaderBytes(genRaw)
	logicalMDBXAssert(t, err == nil && len(genBlock) == 298, "genesis parse: %v len=%d", err, len(genBlock))
	suffix := bytes.Clone(genBlock[Initial148HeaderBytes:])
	n := int(summary.baseHeight) + 1
	facts, bodies := make([]ImageCompleteHeaderFactV1, n), make([][]byte, n)
	raw0 := [mdbx.Initial148HeaderBytes]byte(genRaw)
	facts[0] = ImageCompleteHeaderFactV1{Height: 0, Hash: summary.genesisHash, CumulativeChainwork: imageCompleteWork40FromUint64(1), RawHeader: raw0}
	bodies[0] = bytes.Clone(genBlock)
	logicalMDBXAssert(t, ValidateInitial148BlockBodyCommitments(bodies[0]) == nil, "genesis body invalid")
	prev := summary.genesisHash
	for h := uint64(1); h <= summary.baseHeight; h++ {
		raw := initial148BlockHeaderBytes(initial148BlockHead{
			version: genHdr.Version, parent: prev, merkle: genHdr.MerkleRoot,
			target: genHdr.Target, root: utxoRoot, timestamp: genHdr.Timestamp + 121*h, nonce: h,
		})
		hash, hErr := Initial148BlockHash(raw)
		logicalMDBXAssert(t, hErr == nil && Initial148PowCheck(raw, genHdr.Target) == nil, "header %d pow/hash: %v", h, hErr)
		body := append(bytes.Clone(raw), suffix...)
		logicalMDBXAssert(t, ValidateInitial148BlockBodyCommitments(body) == nil, "body %d commitments invalid", h)
		facts[h] = ImageCompleteHeaderFactV1{Height: h, Hash: hash, Parent: prev, CumulativeChainwork: imageCompleteWork40FromUint64(h + 1), RawHeader: [mdbx.Initial148HeaderBytes]byte(raw)}
		bodies[h] = body
		prev = hash
	}
	if summary.baseHeight >= 100 {
		logicalMDBXAssert(t, facts[100].Hash == summary.pinHash100, "pin 100 mismatch")
	}
	logicalMDBXAssert(t, facts[summary.baseHeight].Hash == summary.baseHash && facts[summary.baseHeight].CumulativeChainwork == summary.baseWork, "base header mismatch")
	return historyTestPath{summary: summary, facts: facts, bodies: bodies, suffix: suffix}
}

func makeHistoryIntent(dbID [32]byte, profile mdbx.StorageProfileV1, rep bool, mode ImageReplacementModeV1, hp historyTestPath, utxoRoot [32]byte) ImageSourceIntentV1 {
	in := testValidImageSourceIntent(profile, rep, mode)
	in.DatabaseID, in.Context.ChainID, in.Target.ChainID = dbID, hp.summary.chainID, hp.summary.chainID
	in.Context.GenesisHash, in.Target.GenesisHash = hp.summary.genesisHash, hp.summary.genesisHash
	in.Context.ReleasePinDigest, in.Context.PinHeight, in.Context.PinBlockHash, in.Context.MinChainWork = testHashByte(0x55), 100, hp.summary.pinHash100, hp.summary.tipWork
	in.Target.TipHeight, in.Target.TipHash, in.Target.CumulativeChainwork = hp.summary.tipHeight, hp.summary.tipHash, hp.summary.tipWork
	in.Base = ImageBaseV1{Height: hp.summary.baseHeight, BlockHash: hp.summary.baseHash, UTXORoot: utxoRoot}
	return in
}

func openHistoryStore(t *testing.T, dbTag byte) (string, string, mdbx.ConfigV1, [32]byte, *mdbx.Store, *mdbx.OperationReservationOwner) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "image-tree")
	cfg, dbID := historyDefaultConfig(), testHashByte(dbTag)
	store, err := mdbx.CreateTreeV1(path, cfg, dbID)
	logicalMDBXAssert(t, err == nil, "CreateTreeV1: %v", err)
	t.Cleanup(func() { _ = store.Close() })
	owner, err := mdbx.NewOperationReservationOwner(mdbx.MinReservationLimit)
	logicalMDBXAssert(t, err == nil, "NewOperationReservationOwner: %v", err)
	return dir, path, cfg, dbID, store, owner
}

func finishHistoryChunk(t *testing.T, store *mdbx.Store, owner *mdbx.OperationReservationOwner, sess *ImagePrefixSessionV1, intent ImageSourceIntentV1, entries []UTXOImageEntry) ImageCheckpointV1 {
	t.Helper()
	q := UTXOImageQuery{RequestID: 9, Height: intent.Base.Height, BlockHash: intent.Base.BlockHash, Root: intent.Base.UTXORoot, ByteLimit: 2097152}
	raw, ok, reason := EncodeUTXOImageChunk(q, entries, nil, nil, nil)
	logicalMDBXAssert(t, ok && reason == "", "EncodeUTXOImageChunk: %s", reason)
	cfg := ImageChunkConfigV1{
		Session: sess, Choice: NewImageChunkChoiceV1(intent.Base, intent.Context),
		Window:       NewImageChunkWindowV1(time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC), chunkCredit()),
		Limits:       ImageChunkLimitsV1{Scratch: mdbx.LaneMaxBytes, Payload: 2097152, Entries: 40000, LogicalBytes: 1 << 30, Nodes: 80000, OldRows: 1000, CandidateRows: 10000, Published: 4},
		Expected:     q,
		ReplyContext: intent.Context, ExpectedViewVersion: 7, Rotation: DefaultRotationProvider{},
	}
	var out ImageChunkOutcomeV1
	err := owner.WithOperation(mdbx.LaneOperation, func(a *mdbx.OperationAccount) error {
		out = AppendImageChunkMDBX(context.Background(), store, a, &imageEntryView{version: 7}, &cfg, chunkCommand, raw)
		return nil
	})
	logicalMDBXAssert(t, err == nil && out.Err == nil && out.Truth == mdbx.CommitTruthNew && out.Stage == mdbx.UpdateStageCommitMayHaveCrossed && out.Checkpoint != nil && out.Checkpoint.Terminal && len(out.Checkpoint.RightEdge) == 0 && !sess.IsValid(), "AppendImageChunkMDBX: err=%v out=%+v", err, out)
	return *out.Checkpoint
}

func newHistoryTerminalWorld(t *testing.T, dbTag byte, count int, profile mdbx.StorageProfileV1, genesisBase, rep bool, mode ImageReplacementModeV1) *historyTestWorld {
	t.Helper()
	var fx imageCompleteEntryFixture
	tipHeight := uint64(15840)
	if genesisBase {
		fx = buildImageCompleteGenesisEntries(t)
		tipHeight = 15120
	} else {
		fx = buildImageCompleteEntries(t, count)
	}
	hp := buildHistoryTestPath(t, tipHeight, fx.root)
	dir, path, cfg, dbID, store, owner := openHistoryStore(t, dbTag)
	intent := makeHistoryIntent(dbID, profile, rep, mode, hp, fx.root)
	entryCfg := imageEntryOwnerConfig(&intent, 7, rep)
	var entryOut ImageEntryOutcomeV1
	err := owner.WithOperation(mdbx.LaneOperation, func(a *mdbx.OperationAccount) error {
		entryOut = EnterImageMDBX(context.Background(), store, a, &imageEntryView{version: 7}, entryCfg)
		return nil
	})
	logicalMDBXAssert(t, err == nil && entryOut.Err == nil && entryOut.Truth == mdbx.CommitTruthNew && entryOut.Session != nil && entryOut.Session.IsValid(), "EnterImageMDBX: err=%v out=%+v", err, entryOut)
	cp := finishHistoryChunk(t, store, owner, entryOut.Session, intent, fx.entries)
	var outer *ImageSourceIntentV1
	if rep {
		outer = new(intent)
	}
	return &historyTestWorld{
		dir: dir, path: path, cfg: cfg, dbID: dbID, store: store, owner: owner,
		intent: intent, dest: cp.Destination, entries: fx, hpath: hp, cp: cp, outer: outer,
	}
}

func readHistoryTreeAuth(t *testing.T, store *mdbx.Store) mdbx.TreeAuthorityV1 {
	t.Helper()
	var tree mdbx.TreeAuthorityV1
	err := store.View(func(r *mdbx.Reader) error {
		var ok bool
		var rErr error
		tree, ok, rErr = r.ReadTreeAuthorityV1()
		logicalMDBXAssert(t, rErr == nil && ok, "read tree auth: %v %v", ok, rErr)
		return nil
	})
	logicalMDBXAssert(t, err == nil, "view tree auth: %v", err)
	return tree
}

func readHistoryStoreFiles(path string) ([]byte, []byte, error) {
	dat, err1 := os.ReadFile(filepath.Join(path, "mdbx.dat"))
	lck, err2 := os.ReadFile(filepath.Join(path, "mdbx.lck"))
	if err1 != nil || err2 != nil {
		return nil, nil, errors.New("cache store file read failed")
	}
	return dat, lck, nil
}

func commitHistoryTag3Height(t *testing.T, store *mdbx.Store, owner *mdbx.OperationReservationOwner, cp *ImageCheckpointV1, fact ImageCompleteHeaderFactV1, body []byte) {
	t.Helper()
	dbis, dest, h := mdbx.TreeSchemaV1DBIs(), cp.Destination, fact.Height
	nextQ := h + 1
	cp.ArchiveBodyCount = &nextQ
	curHK, err := mdbx.HeightKey(dest.TargetCurrentID, h)
	lagHK, err2 := mdbx.HeightKey(dest.TargetLagID, h)
	cv := mdbx.ChainValue(fact.Hash, fact.Parent, fact.CumulativeChainwork)
	curOK, err4 := mdbx.CanonicalOwnerKey(dest.TargetCurrentID, fact.Hash)
	lagOK, err5 := mdbx.CanonicalOwnerKey(dest.TargetLagID, fact.Hash)
	ov := mdbx.CanonicalOwnerValue(h)
	logicalMDBXAssert(t, err == nil && err2 == nil && err4 == nil && err5 == nil, "tag3 codecs failed")
	recs := [3]mdbx.TreeImageRecordV1{
		{Kind: 2, Rows: [4]mdbx.Mutation{
			{DBI: dbis[2], Key: curHK, AfterKind: mdbx.AfterLiteral, Literal: cv},
			{DBI: dbis[2], Key: lagHK, AfterKind: mdbx.AfterLiteral, Literal: cv},
			{DBI: dbis[7], Key: curOK, AfterKind: mdbx.AfterLiteral, Literal: ov},
			{DBI: dbis[7], Key: lagOK, AfterKind: mdbx.AfterLiteral, Literal: ov},
		}},
		{Kind: 3, Rows: [4]mdbx.Mutation{{DBI: dbis[3], Key: bytes.Clone(fact.Hash[:]), AfterKind: mdbx.AfterLiteral, Literal: bytes.Clone(fact.RawHeader[:])}}},
		{Kind: 3, Rows: [4]mdbx.Mutation{{DBI: dbis[4], Key: bytes.Clone(fact.Hash[:]), AfterKind: mdbx.AfterLiteral, Literal: bytes.Clone(body)}}},
	}
	opErr := owner.WithOperation(mdbx.LaneOperation, func(acc *mdbx.OperationAccount) error {
		truth, stage, idx, uErr := store.UpdateImageV1(acc, func(r *mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
			tree, present, rErr := r.ReadTreeAuthorityV1()
			if rErr != nil || !present {
				return mdbx.TreeImagePublicationV1{}, errors.New("read authority for tag3 failed")
			}
			auth, eErr := EncodeImageAuthorityEnvelopeV1(tree, *cp, true)
			if eErr != nil {
				return mdbx.TreeImagePublicationV1{}, eErr
			}
			return mdbx.TreeImagePublicationV1{
				Tag: 3, Authority: auth, RecordLimit: 3,
				Replay: func(_ *mdbx.Reader, yield func(mdbx.TreeImageRecordV1) error) error {
					for i := range recs {
						if yErr := yield(recs[i]); yErr != nil {
							return yErr
						}
					}
					return nil
				},
			}, nil
		})
		logicalMDBXAssert(t, uErr == nil && truth == mdbx.CommitTruthNew && stage == mdbx.UpdateStageCommitMayHaveCrossed && idx == -1, "tag3 h=%d commit: %v %v %d %v", h, truth, stage, idx, uErr)
		return nil
	})
	logicalMDBXAssert(t, opErr == nil, "tag3 h=%d op: %v", h, opErr)
	tree := readHistoryTreeAuth(t, store)
	dec, dErr := DecodeImageCheckpointV1(tree.Progress.Payload)
	logicalMDBXAssert(t, dErr == nil && dec.ArchiveBodyCount != nil && *dec.ArchiveBodyCount == nextQ, "tag3 q readback h=%d: err=%v cp=%+v", h, dErr, dec)
}

func buildHistoryArchiveCache(t *testing.T) (historyArchiveCache, error) {
	dir, err := os.MkdirTemp("", "rubin-hist-cache-*")
	if err != nil {
		return historyArchiveCache{}, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	fx := buildImageCompleteEntries(t, 6)
	hp := buildHistoryTestPath(t, 15840, fx.root)
	cfg, dbID, path := historyDefaultConfig(), testHashByte(0x61), filepath.Join(dir, "image-tree")
	store, err := mdbx.CreateTreeV1(path, cfg, dbID)
	if err != nil {
		return historyArchiveCache{}, err
	}
	defer func() {
		if store != nil {
			_ = store.Close()
		}
	}()
	owner, err := mdbx.NewOperationReservationOwner(mdbx.MinReservationLimit)
	if err != nil {
		return historyArchiveCache{}, err
	}
	intent := makeHistoryIntent(dbID, mdbx.StorageProfileArchiveV1, false, ImageReplacementNoneV1, hp, fx.root)
	var entryOut ImageEntryOutcomeV1
	if err = owner.WithOperation(mdbx.LaneOperation, func(a *mdbx.OperationAccount) error {
		entryOut = EnterImageMDBX(context.Background(), store, a, &imageEntryView{version: 7}, imageEntryConfigFor(&intent, 7))
		return nil
	}); err != nil || entryOut.Err != nil || entryOut.Session == nil {
		return historyArchiveCache{}, errors.New("cache entry failed")
	}
	cp := finishHistoryChunk(t, store, owner, entryOut.Session, intent, fx.entries)
	for h := uint64(0); h < 720; h++ {
		commitHistoryTag3Height(t, store, owner, &cp, hp.facts[h], hp.bodies[h])
	}
	closeAndRead := func() ([]byte, []byte, error) {
		s := store
		store = nil
		if cErr := s.Close(); cErr != nil {
			return nil, nil, cErr
		}
		return readHistoryStoreFiles(path)
	}
	dat720, lck720, err := closeAndRead()
	if err != nil {
		return historyArchiveCache{}, err
	}
	if store, err = mdbx.OpenTreeV1(path, cfg, dbID); err != nil {
		return historyArchiveCache{}, err
	}
	commitHistoryTag3Height(t, store, owner, &cp, hp.facts[720], hp.bodies[720])
	dat721, lck721, err := closeAndRead()
	if err != nil {
		return historyArchiveCache{}, err
	}
	return historyArchiveCache{dbID: dbID, cfg: cfg, path: hp, intent: intent, dest: cp.Destination, fx: fx, dat720: dat720, lck720: lck720, dat721: dat721, lck721: lck721}, nil
}

func loadHistoryArchiveCache(t *testing.T) *historyArchiveCache {
	t.Helper()
	historyArchiveOnce.Do(func() {
		historyArchiveCached.err = errors.New("history archive cache initialization aborted")
		cache, err := buildHistoryArchiveCache(t)
		cache.err = err
		historyArchiveCached = cache
	})
	logicalMDBXAssert(t, historyArchiveCached.err == nil, "archive cache setup: %v", historyArchiveCached.err)
	return &historyArchiveCached
}

func cloneHistoryArchiveWorld(t *testing.T, q uint64) *historyTestWorld {
	t.Helper()
	logicalMDBXAssert(t, q == 720 || q == 721, "unsupported cached q=%d", q)
	c := loadHistoryArchiveCache(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "image-tree")
	logicalMDBXAssert(t, os.Mkdir(path, 0o700) == nil, "mkdir clone dir")
	dat, lck := c.dat720, c.lck720
	if q == 721 {
		dat, lck = c.dat721, c.lck721
	}
	logicalMDBXAssert(t, os.WriteFile(filepath.Join(path, "mdbx.dat"), dat, 0o600) == nil, "write mdbx.dat")
	logicalMDBXAssert(t, os.WriteFile(filepath.Join(path, "mdbx.lck"), lck, 0o600) == nil, "write mdbx.lck")
	logicalMDBXAssert(t, os.WriteFile(filepath.Join(path, "rubin-writer.lock"), nil, 0o600) == nil, "write rubin-writer.lock")
	store, err := mdbx.OpenTreeV1(path, c.cfg, c.dbID)
	logicalMDBXAssert(t, err == nil, "OpenTreeV1 clone: %v", err)
	t.Cleanup(func() { _ = store.Close() })
	owner, err := mdbx.NewOperationReservationOwner(mdbx.MinReservationLimit)
	logicalMDBXAssert(t, err == nil, "owner clone: %v", err)
	cp, dErr := DecodeImageCheckpointV1(readHistoryTreeAuth(t, store).Progress.Payload)
	logicalMDBXAssert(t, dErr == nil && cp.ArchiveBodyCount != nil && *cp.ArchiveBodyCount == q, "clone cp: %v", dErr)
	return &historyTestWorld{
		dir: dir, path: path, cfg: c.cfg, dbID: c.dbID, store: store, owner: owner,
		intent: c.intent, dest: c.dest, entries: c.fx, hpath: c.path, cp: cp,
	}
}

func (w *historyTestWorld) planInput(r *mdbx.Reader, acc *mdbx.OperationAccount, attempt any, src ImageCompleteHistorySourceV1, grant *ImageCompleteHistoryGrantV1, limits ImageCompleteHistoryLimitsV1) ImageCompletePlanInputV1 {
	return ImageCompletePlanInputV1{
		Reader: r, Account: acc, Attempt: attempt, OpeningConfig: w.cfg, DatabaseID: w.dbID,
		OuterIntent: w.outer,
		ExpectedOriginal: ImageCompleteExpectedOriginalV1{
			Intent: w.intent, Destination: w.dest, BaseWork: w.hpath.summary.baseWork,
		},
		TerminalSummary: ImageCompleteTerminalSummaryV1{
			EntryCount: w.entries.entryCount, LogicalBytes: w.entries.logicalBytes,
			LastKey: imageCompleteCloneKeyPtr(w.entries.lastKey), Frontier: imageCompleteCloneFrontier(w.entries.frontier),
			UTXORoot: w.entries.root, Top: imageCompleteCloneTop(w.entries.top),
			AfterBaseSupply: new(big.Int).Set(w.hpath.summary.afterSupply),
		},
		Source: src, Grant: grant, Limits: limits,
	}
}

type historyOldSnapshot struct {
	ctrl          [4][]byte
	ctrlOK        [4]bool
	metaRows      [32]byte
	rows          [4][5][32]byte
	sharedHeaders [32]byte
	sharedBodies  [32]byte
}

func (w *historyTestWorld) captureOld(t *testing.T) historyOldSnapshot {
	t.Helper()
	var snap historyOldSnapshot
	opErr := w.owner.WithOperation(mdbx.LaneOperation, func(acc *mdbx.OperationAccount) error {
		truth, stage, idx, uErr := w.store.UpdateImageV1(acc, func(r *mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
			dbis := mdbx.TreeSchemaV1DBIs()
			var lenBuf [8]byte
			writeH := func(h *sha3.SHA3, b []byte) {
				_, err := h.Write(b)
				logicalMDBXAssert(t, err == nil, "hash old bytes: %v", err)
			}
			putU64 := func(h *sha3.SHA3, v uint64) { binary.BigEndian.PutUint64(lenBuf[:], v); writeH(h, lenBuf[:]) }
			putBytes := func(h *sha3.SHA3, b []byte) { putU64(h, uint64(len(b))); writeH(h, b) }
			putOpt := func(h *sha3.SHA3, ok bool, b []byte) {
				if !ok {
					writeH(h, []byte{0})
					return
				}
				writeH(h, []byte{1})
				putBytes(h, b)
			}
			for i := range 4 {
				val, ok, err := r.Get(dbis[0], []byte{byte(i)})
				logicalMDBXAssert(t, err == nil, "capture ctrl %d: %v", i, err)
				snap.ctrl[i], snap.ctrlOK[i] = bytes.Clone(val), ok
			}
			gens := []uint64{1, 2, 3, 4, 5, 6, 7, 8}
			if tree, err := mdbx.DecodeTreeAuthorityV1(snap.ctrl[2]); err == nil && tree.Authority.NextGenerationID > 8 {
				gens = append(gens, tree.Authority.NextGenerationID)
			}
			hMeta := sha3.New256()
			for _, g := range gens {
				for _, kind := range [2]byte{0x10, 0x11} {
					val, ok, err := r.Get(dbis[0], btMeta(kind, g))
					logicalMDBXAssert(t, err == nil, "capture meta %x/%d: %v", kind, g, err)
					putOpt(hMeta, ok, val)
				}
			}
			hMeta.Sum(snap.metaRows[:0])
			for gi, g := range [4]uint64{w.dest.ActiveCurrentID, w.dest.ActiveLagID, w.dest.TargetCurrentID, w.dest.TargetLagID} {
				prefix := binary.BigEndian.AppendUint64(make([]byte, 0, 8), g)
				for ri, rank := range [5]uint8{1, 2, 6, 7, 8} {
					h, after := sha3.New256(), []byte(nil)
					for {
						page, pErr := r.PrefixPage(dbis[rank], prefix, after, 256, 1<<20)
						logicalMDBXAssert(t, pErr == nil, "capture old prefix g=%d rank=%d: %v", g, rank, pErr)
						for _, row := range page.Rows {
							putBytes(h, row.Key)
							putBytes(h, row.Value)
						}
						if page.Stop == mdbx.PrefixPageExhausted {
							break
						}
						after = page.Rows[len(page.Rows)-1].Key
					}
					h.Sum(snap.rows[gi][ri][:0])
				}
			}
			hHdr, hBody, buf := sha3.New256(), sha3.New256(), make([]byte, historyBodyWindowBytes)
			for _, fact := range w.hpath.facts {
				val, ok, err := r.Get(dbis[3], fact.Hash[:])
				logicalMDBXAssert(t, err == nil, "capture rank3 h=%d: %v", fact.Height, err)
				putOpt(hHdr, ok, val)
				vErr := r.VisitLargeImageV1(mdbx.LargeImageSelectorV1{Kind: mdbx.LargeImageBlockBodyV1, Hash: fact.Hash}, func(row mdbx.LargeImageRowV1) error {
					putOpt(hBody, row.Present(), nil)
					putU64(hBody, row.Length())
					if row.Present() && row.Length() <= 1<<20 {
						for off := uint64(0); off < row.Length(); off += historyBodyWindowBytes {
							end := min(off+historyBodyWindowBytes, row.Length())
							n, rErr := row.ReadAt(buf[:end-off], off)
							logicalMDBXAssert(t, rErr == nil && uint64(n) == end-off, "capture rank4 read h=%d: %v", fact.Height, rErr)
							writeH(hBody, buf[:n])
						}
					}
					return nil
				})
				logicalMDBXAssert(t, vErr == nil, "capture rank4 h=%d: %v", fact.Height, vErr)
			}
			hHdr.Sum(snap.sharedHeaders[:0])
			hBody.Sum(snap.sharedBodies[:0])
			return mdbx.TreeImagePublicationV1{}, errHistoryTestStop
		})
		logicalMDBXAssert(t, truth == mdbx.CommitTruthOld && stage == mdbx.UpdateStagePrewrite && idx == -1 && any(uErr) == any(errHistoryTestStop), "capture old: %v %v %d %v", truth, stage, idx, uErr)
		return nil
	})
	logicalMDBXAssert(t, opErr == nil, "capture old op: %v", opErr)
	return snap
}

func (w *historyTestWorld) assertUnchangedOld(t *testing.T, before historyOldSnapshot) {
	t.Helper()
	after := w.captureOld(t)
	logicalMDBXAssert(t, reflect.DeepEqual(before, after), "OLD state mutated across CheckHistoryMDBX")
	rtCharges(t, w.owner, mdbx.MinReservationLimit, func() {})
}

type historyRunResult struct {
	cov       ImageCompleteHistoryCoverageV1
	fail      *ImageCompleteHistoryFailureV1
	err, uErr error
	truth     mdbx.CommitTruth
	stage     mdbx.UpdateStage
	idx       int
}

func (w *historyTestWorld) runInPlanner(
	t *testing.T, ctx context.Context, attempt any, src ImageCompleteHistorySourceV1,
	grant *ImageCompleteHistoryGrantV1, limits ImageCompleteHistoryLimitsV1,
	mutate func(*ImageCompletePlanInputV1), inspect func(*mdbx.Reader, *mdbx.OperationAccount, historyRunResult),
) historyRunResult {
	t.Helper()
	var res historyRunResult
	var covValid bool
	opErr := w.owner.WithOperation(mdbx.LaneOperation, func(acc *mdbx.OperationAccount) error {
		res.truth, res.stage, res.idx, res.uErr = w.store.UpdateImageV1(acc, func(r *mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
			in := w.planInput(r, acc, attempt, src, grant, limits)
			if mutate != nil {
				mutate(&in)
			}
			res.cov, res.fail, res.err = in.CheckHistoryMDBX(ctx)
			covValid = res.cov.IsValid()
			if inspect != nil {
				inspect(r, acc, res)
			}
			if res.err != nil {
				return mdbx.TreeImagePublicationV1{}, res.err
			}
			return mdbx.TreeImagePublicationV1{}, errHistoryTestStop
		})
		return nil
	})
	logicalMDBXAssert(t, opErr == nil, "planner op wrapper: %v", opErr)
	logicalMDBXAssert(t, res.truth == mdbx.CommitTruthOld && res.stage == mdbx.UpdateStagePrewrite && res.idx == -1, "unexpected update tuple: %v %v %d err=%v", res.truth, res.stage, res.idx, res.uErr)
	if res.err == nil {
		logicalMDBXAssert(t, res.fail == nil && covValid && any(res.uErr) == any(errHistoryTestStop), "planner success invariant: fail=%+v valid=%v uErr=%v", res.fail, covValid, res.uErr)
	} else {
		logicalMDBXAssert(t, res.fail != nil && !covValid && res.cov == (ImageCompleteHistoryCoverageV1{}) && any(res.uErr) == any(res.err), "planner failure invariant: fail=%+v cov=%+v uErr=%v err=%v", res.fail, res.cov, res.uErr, res.err)
	}
	return res
}

func TestImageCompleteHistoryMDBXCoverage(t *testing.T) {
	t.Run("pruned_counts_0_1_6", func(t *testing.T) {
		for _, count := range []int{0, 1, 6} {
			w := newHistoryTerminalWorld(t, byte(0x20+count), count, mdbx.StorageProfilePrunedV1, false, false, ImageReplacementNoneV1)
			before := w.captureOld(t)
			src, grant := newHistoryTestSource(41, w.hpath.facts), newHistoryTestGrant(historyGenerousBudget())
			attempt := &struct{ tag int }{count + 1}
			res := w.runInPlanner(t, context.Background(), attempt, src, grant, historyOneRowLimits(), nil, func(rd *mdbx.Reader, acc *mdbx.OperationAccount, r historyRunResult) {
				logicalMDBXAssert(t, r.err == nil && r.fail == nil && r.cov.IsValid() && r.cov.MatchesCheckpoint(w.cp) && r.cov.MatchesScope(attempt, rd, acc, grant, 41), "pruned N=%d receipt binding: fail=%+v err=%v", count, r.fail, r.err)
				cp, ok := r.cov.Checkpoint()
				logicalMDBXAssert(t, ok && cp.ArchiveBodyCount == nil && cp.EntryCount == uint64(count) && r.cov.Expire() && !r.cov.IsValid(), "pruned N=%d cp=%+v", count, cp)
			})
			spent := grant.Spent()
			wantHash := historyStep2Hash(historyCheckpointLen(t, w.cp))
			logicalMDBXAssert(t, res.err == nil && src.calls.Load() == 0 && spent.PointReads == 4 && spent.RangePages == 0 && spent.CursorPulls == 0 && spent.PageBytes == 0 && spent.HeaderLookups == 0 && spent.BodyVisits == 0 && spent.BodyBytes == 0 && spent.HashBytes == wantHash && spent.Comparisons == 5 && spent.Work == 6, "pruned N=%d debits=%+v calls=%d wantHash=%d", count, spent, src.calls.Load(), wantHash)
			w.assertUnchangedOld(t, before)
		}
	})

	t.Run("pruned_genesis_base", func(t *testing.T) {
		w := newHistoryTerminalWorld(t, 0x29, 1, mdbx.StorageProfilePrunedV1, true, false, ImageReplacementNoneV1)
		before := w.captureOld(t)
		src, grant := newHistoryTestSource(42, w.hpath.facts), newHistoryTestGrant(historyGenerousBudget())
		attempt := &struct{ tag int }{99}
		res := w.runInPlanner(t, context.Background(), attempt, src, grant, historyOneRowLimits(), nil, func(_ *mdbx.Reader, _ *mdbx.OperationAccount, r historyRunResult) {
			logicalMDBXAssert(t, r.err == nil && r.fail == nil && r.cov.IsValid() && r.cov.MatchesCheckpoint(w.cp) && r.cov.Expire(), "genesis pruned failed: %+v %v", r.fail, r.err)
		})
		spent := grant.Spent()
		wantHash := historyStep2Hash(historyCheckpointLen(t, w.cp))
		logicalMDBXAssert(t, res.err == nil && src.calls.Load() == 0 && spent.PointReads == 4 && spent.RangePages == 0 && spent.CursorPulls == 0 && spent.PageBytes == 0 && spent.HeaderLookups == 0 && spent.BodyVisits == 0 && spent.BodyBytes == 0 && spent.HashBytes == wantHash && spent.Comparisons == 5 && spent.Work == 6, "genesis debits=%+v wantHash=%d", spent, wantHash)
		w.assertUnchangedOld(t, before)
	})

	t.Run("archive_complete_q721_one_row_pages", func(t *testing.T) {
		w := cloneHistoryArchiveWorld(t, 721)
		before := w.captureOld(t)
		src, grant := newHistoryTestSource(77, w.hpath.facts), newHistoryTestGrant(historyGenerousBudget())
		attempt := &struct{ tag int }{721}
		w.runInPlanner(t, context.Background(), attempt, src, grant, historyOneRowLimits(), nil, func(rd *mdbx.Reader, acc *mdbx.OperationAccount, r historyRunResult) {
			cp, ok := r.cov.Checkpoint()
			dest, okD := r.cov.Destination()
			inc, okI := r.cov.SourceIncarnation()
			logicalMDBXAssert(t, r.err == nil && r.fail == nil && r.cov.IsValid() && ok && cp.ArchiveBodyCount != nil && *cp.ArchiveBodyCount == 721 && r.cov.MatchesCheckpoint(w.cp) && r.cov.MatchesScope(attempt, rd, acc, grant, 77) && okD && dest == w.dest && okI && inc == 77 && r.cov.Expire(), "archive q=721 receipt: %+v %v", r.fail, r.err)
		})
		spent, obs := grant.Spent(), grant.Observed()
		wantHash := historyStep2Hash(historyCheckpointLen(t, w.cp)) + 721*(mdbx.Initial148HeaderBytes+historyBody298MaxHash)
		logicalMDBXAssert(t, src.calls.Load() == 721 && spent.PointReads == 4+721*9 && spent.HeaderLookups == 721 && spent.BodyVisits == 721 && spent.BodyBytes == 214_858 && spent.HashBytes == wantHash && spent.RangePages == 2884 && spent.CursorPulls == 5768 && spent.PageBytes == 1442*120+1442*48 && spent.Comparisons == 5+721*9+2884 && spent.Work == 6+721*11+5768+2884 && obs.CompletedRows == 2884 && obs.ObservedPulls == 5768, "archive q=721 accounting spent=%+v obs=%+v", spent, obs)
		w.assertUnchangedOld(t, before)
	})

	t.Run("archive_complete_q721_batched_and_byte_capped_pages", func(t *testing.T) {
		w := cloneHistoryArchiveWorld(t, 721)
		for _, tc := range []struct {
			name                                       string
			lim                                        ImageCompleteHistoryLimitsV1
			wantPages, wantPulls, wantBytes, wantObsPu uint64
		}{
			{"row_capped_64", ImageCompleteHistoryLimitsV1{IndexPageRows: 64, OwnerPageRows: 64, IndexPageBytes: 16384, OwnerPageBytes: 16384}, 48, 3120, 786432, 2932},
			{"byte_capped_2rows", ImageCompleteHistoryLimitsV1{IndexPageRows: 64, OwnerPageRows: 64, IndexPageBytes: 240, OwnerPageBytes: 96}, 1444, 93860, 242592, 4328},
		} {
			src, grant := newHistoryTestSource(78, w.hpath.facts), newHistoryTestGrant(historyGenerousBudget())
			w.runInPlanner(t, context.Background(), uint64(78), src, grant, tc.lim, nil, func(_ *mdbx.Reader, _ *mdbx.OperationAccount, r historyRunResult) {
				logicalMDBXAssert(t, r.err == nil && r.cov.IsValid() && r.cov.Expire(), "%s archive failed: %+v %v", tc.name, r.fail, r.err)
			})
			spent, obs := grant.Spent(), grant.Observed()
			logicalMDBXAssert(t, obs.CompletedRows == 2884 && obs.ObservedPulls == tc.wantObsPu && spent.PointReads == 4+721*9 && spent.RangePages == tc.wantPages && spent.CursorPulls == tc.wantPulls && spent.PageBytes == tc.wantBytes && spent.Comparisons == 5+721*9+2884 && spent.Work == 6+721*11+tc.wantPulls+2884, "%s spent=%+v obs=%+v", tc.name, spent, obs)
		}
	})
}

func TestImageCompleteHistoryMDBXControls(t *testing.T) {
	t.Run("replacement_economy_and_retained_old", func(t *testing.T) {
		for i, mode := range []ImageReplacementModeV1{ImageReplacementEconomyV1, ImageReplacementRetainedOldV1} {
			w := newHistoryTerminalWorld(t, byte(0x31+i), 6, mdbx.StorageProfilePrunedV1, false, true, mode)
			before := w.captureOld(t)
			logicalMDBXAssert(t, readHistoryTreeAuth(t, w.store).SourceIntent == nil, "replacement stored carrier must be absent")
			src, grant := newHistoryTestSource(51+uint64(i), w.hpath.facts), newHistoryTestGrant(historyGenerousBudget())
			w.runInPlanner(t, context.Background(), uint64(51+i), src, grant, historyOneRowLimits(), nil, func(_ *mdbx.Reader, _ *mdbx.OperationAccount, r historyRunResult) {
				logicalMDBXAssert(t, r.err == nil && r.fail == nil && r.cov.IsValid() && r.cov.MatchesCheckpoint(w.cp) && r.cov.Expire(), "replacement mode=%d failed: %+v %v", mode, r.fail, r.err)
			})
			w.assertUnchangedOld(t, before)
		}
	})

	t.Run("post_drain_retry_pair_5_6", func(t *testing.T) {
		fx := buildImageCompleteEntries(t, 6)
		hp := buildHistoryTestPath(t, 15840, fx.root)
		dir, path, cfg, dbID, store, owner := openHistoryStore(t, 0x39)
		intent := makeHistoryIntent(dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1, hp, fx.root)
		var firstOut ImageEntryOutcomeV1
		logicalMDBXAssert(t, owner.WithOperation(mdbx.LaneOperation, func(a *mdbx.OperationAccount) error {
			firstOut = EnterImageMDBX(context.Background(), store, a, &imageEntryView{version: 3}, imageEntryConfigFor(&intent, 3))
			return nil
		}) == nil, "post-drain first entry op")
		logicalMDBXAssert(t, firstOut.Decision == ImageEntryDecisionFirstInstallV1, "post-drain first entry: %+v", firstOut)
		convEnv := readHistoryTreeAuth(t, store)
		logicalMDBXAssert(t, owner.WithOperation(mdbx.LaneOperation, func(acc *mdbx.OperationAccount) error {
			tr, st, _, uErr := store.UpdateTreeV1(acc, func(r *mdbx.Reader) (mdbx.TreeOperationV1, error) {
				b, pErr := PlanReplayWholeTargetConversionMDBX(r, ReplayTargetConversionInputV1{Reader: r, Envelope: convEnv, ActiveTip: 0, Cause: ReplayTargetConversionTargetLocalV1})
				if pErr != nil {
					return mdbx.TreeOperationV1{}, pErr
				}
				return replayTreeOperation(b)
			})
			logicalMDBXAssert(t, uErr == nil && tr == mdbx.CommitTruthNew && st == mdbx.UpdateStageCommitMayHaveCrossed, "conversion commit: %v %v %v", tr, st, uErr)
			return nil
		}) == nil, "conversion op")
		postEnv := readHistoryTreeAuth(t, store)
		logicalMDBXAssert(t, postEnv.Authority.Phase == mdbx.StoragePhasePruneGCV1, "prune_gc env: %+v", postEnv)
		prof := mdbx.StorageProfilePrunedV1
		postEnv.Authority.Phase, postEnv.Authority.Lifecycle, postEnv.Authority.PendingTargetProfile, postEnv.Authority.Cleanup = mdbx.StoragePhaseNoneV1, mdbx.StorageLifecycleRecoveryRequiredV1, &prof, nil
		meta := mdbx.TreeSchemaV1DBIs()[0]
		logicalMDBXAssert(t, owner.WithOperation(mdbx.LaneOperation, func(acc *mdbx.OperationAccount) error {
			tr, st, _, uErr := store.UpdateTreeV1(acc, func(*mdbx.Reader) (mdbx.TreeOperationV1, error) {
				return mdbx.TreeOperationV1{Pair: mdbx.TreePairV1{Mutations: []mdbx.Mutation{
					{DBI: meta, Key: []byte{2}, BeforePresent: true, AfterKind: mdbx.AfterLiteral, Literal: logicalMDBXMust(postEnv.Encode())},
					{DBI: meta, Key: btMeta(0x10, 3), BeforePresent: true, AfterKind: mdbx.AfterAbsent},
					{DBI: meta, Key: btMeta(0x10, 4), BeforePresent: true, AfterKind: mdbx.AfterAbsent},
				}}}, nil
			})
			logicalMDBXAssert(t, uErr == nil && tr == mdbx.CommitTruthNew && st == mdbx.UpdateStageCommitMayHaveCrossed, "drain seed: %v %v %v", tr, st, uErr)
			return nil
		}) == nil, "drain seed op")
		var retryOut ImageEntryOutcomeV1
		logicalMDBXAssert(t, owner.WithOperation(mdbx.LaneOperation, func(a *mdbx.OperationAccount) error {
			retryOut = EnterImageMDBX(context.Background(), store, a, &imageEntryView{version: 7}, imageEntryConfigFor(&intent, 7))
			return nil
		}) == nil, "retry entry op")
		logicalMDBXAssert(t, retryOut.Err == nil && retryOut.Decision == ImageEntryDecisionRetryV1 && retryOut.Session != nil && retryOut.Checkpoint.Destination.TargetCurrentID == 5 && retryOut.Checkpoint.Destination.TargetLagID == 6, "retry entry: %+v", retryOut)
		cp := finishHistoryChunk(t, store, owner, retryOut.Session, intent, fx.entries)
		w := &historyTestWorld{dir: dir, path: path, cfg: cfg, dbID: dbID, store: store, owner: owner, intent: intent, dest: cp.Destination, entries: fx, hpath: hp, cp: cp}
		before := w.captureOld(t)
		w.runInPlanner(t, context.Background(), uint64(66), newHistoryTestSource(66, hp.facts), newHistoryTestGrant(historyGenerousBudget()), historyOneRowLimits(), nil, func(_ *mdbx.Reader, _ *mdbx.OperationAccount, r historyRunResult) {
			dest, ok := r.cov.Destination()
			logicalMDBXAssert(t, r.err == nil && r.cov.IsValid() && ok && dest.TargetCurrentID == 5 && dest.TargetLagID == 6 && r.cov.MatchesCheckpoint(cp) && r.cov.Expire(), "pair 5/6 receipt: %+v %v", r.fail, r.err)
		})
		w.assertUnchangedOld(t, before)
	})

	t.Run("preflight_input_and_limit_guards", func(t *testing.T) {
		w := newHistoryTerminalWorld(t, 0x3b, 1, mdbx.StorageProfilePrunedV1, false, false, ImageReplacementNoneV1)
		src := newHistoryTestSource(11, w.hpath.facts)
		var nilInput *ImageCompletePlanInputV1
		cov, fail, err := nilInput.CheckHistoryMDBX(context.Background())
		logicalMDBXAssert(t, cov == (ImageCompleteHistoryCoverageV1{}) && fail != nil && fail.Kind == ImageCompleteHistoryFailureInvalidInputV1 && err != nil, "nil receiver")
		var closedAcc *mdbx.OperationAccount
		logicalMDBXAssert(t, w.owner.WithOperation(mdbx.LaneOperation, func(a *mdbx.OperationAccount) error { closedAcc = a; return nil }) == nil, "capture closed lane account")
		var closedReader *mdbx.Reader
		logicalMDBXAssert(t, w.store.View(func(r *mdbx.Reader) error { closedReader = r; return nil }) == nil, "capture closed reader")
		var typedNilSrc *historyTestSource

		check := func(name string, ctx context.Context, wantKind ImageCompleteHistoryFailureKindV1, wantDisp ImageCompleteHistoryDispositionV1, mut func(*ImageCompletePlanInputV1)) historyRunResult {
			t.Helper()
			grant := newHistoryTestGrant(historyGenerousBudget())
			usedGrant := grant
			res := w.runInPlanner(t, ctx, uint64(1), src, grant, historyOneRowLimits(), func(in *ImageCompletePlanInputV1) {
				if mut != nil {
					mut(in)
					usedGrant = in.Grant
				}
			}, nil)
			logicalMDBXAssert(t, res.fail.Kind == wantKind && res.fail.Disposition == wantDisp && res.fail.Localization == ImageCompleteHistoryLocalizationNoneV1 && usedGrant.Spent() == (ImageCompleteHistoryBudgetV1{}), "%s: fail=%+v err=%v spent=%+v", name, res.fail, res.err, usedGrant.Spent())
			return res
		}
		var nilCtx context.Context
		check("nil_ctx", nilCtx, ImageCompleteHistoryFailureInvalidInputV1, ImageCompleteHistoryDispositionLocalInvariantV1, nil)
		logicalMDBXAssert(t, w.owner.WithOperation(mdbx.TreeOperation, func(treeAcc *mdbx.OperationAccount) error {
			check("non_lane_account", context.Background(), ImageCompleteHistoryFailureInvalidInputV1, ImageCompleteHistoryDispositionLocalInvariantV1, func(in *ImageCompletePlanInputV1) { in.Account = treeAcc })
			return nil
		}) == nil, "open tree account check")
		for _, tc := range []struct {
			name string
			mut  func(*ImageCompletePlanInputV1)
		}{
			{"nil_reader", func(in *ImageCompletePlanInputV1) { in.Reader = nil }},
			{"nil_account", func(in *ImageCompletePlanInputV1) { in.Account = nil }},
			{"closed_lane_account", func(in *ImageCompletePlanInputV1) { in.Account = closedAcc }},
			{"nil_grant", func(in *ImageCompletePlanInputV1) { in.Grant = nil }},
			{"zero_grant", func(in *ImageCompletePlanInputV1) { in.Grant = &ImageCompleteHistoryGrantV1{} }},
			{"nil_source", func(in *ImageCompletePlanInputV1) { in.Source = nil }},
			{"typed_nil_source", func(in *ImageCompletePlanInputV1) { in.Source = typedNilSrc }},
			{"nil_attempt", func(in *ImageCompletePlanInputV1) { in.Attempt = nil }},
			{"uncomparable_attempt", func(in *ImageCompletePlanInputV1) { in.Attempt = []byte{1} }},
			{"nan_attempt", func(in *ImageCompletePlanInputV1) { in.Attempt = math.NaN() }},
			{"nan_struct_attempt", func(in *ImageCompletePlanInputV1) { in.Attempt = struct{ F float64 }{F: math.NaN()} }},
			{"zero_attempt", func(in *ImageCompletePlanInputV1) { in.Attempt = uint64(0) }},
			{"zero_db_id", func(in *ImageCompletePlanInputV1) { in.DatabaseID = [32]byte{} }},
			{"invalid_config", func(in *ImageCompletePlanInputV1) { in.OpeningConfig.PageSize = 123 }},
			{"zero_incarnation", func(in *ImageCompletePlanInputV1) { in.Source = newHistoryTestSource(0, w.hpath.facts) }},
		} {
			check(tc.name, context.Background(), ImageCompleteHistoryFailureInvalidInputV1, ImageCompleteHistoryDispositionLocalInvariantV1, tc.mut)
		}
		check("wrong_db_id_reader", context.Background(), ImageCompleteHistoryFailureInputContradictionV1, ImageCompleteHistoryDispositionLocalInvariantV1, func(in *ImageCompletePlanInputV1) { in.DatabaseID = testHashByte(0xee) })
		rClosed := check("closed_reader", context.Background(), ImageCompleteHistoryFailureInvalidInputV1, ImageCompleteHistoryDispositionLocalInvariantV1, func(in *ImageCompletePlanInputV1) { in.Reader = closedReader })
		var eeClosed *mdbx.EngineError
		logicalMDBXAssert(t, errors.As(rClosed.err, &eeClosed) && eeClosed.Class == mdbx.EngineInvalidInput && eeClosed.Diagnostic == "Reader is not active" && any(rClosed.err) == any(error(eeClosed)) && any(rClosed.err) == any(rClosed.fail.Cause), "closed_reader err: %+v %v", rClosed.fail, rClosed.err)
		store2, err2 := mdbx.Create(filepath.Join(t.TempDir(), "fmt2"), w.cfg)
		logicalMDBXAssert(t, err2 == nil, "create fmt2 store: %v", err2)
		t.Cleanup(func() { _ = store2.Close() })
		logicalMDBXAssert(t, store2.View(func(r2 *mdbx.Reader) error {
			r := check("format2_reader", context.Background(), ImageCompleteHistoryFailureInvalidInputV1, ImageCompleteHistoryDispositionLocalInvariantV1, func(in *ImageCompletePlanInputV1) { in.Reader = r2 })
			var ee *mdbx.EngineError
			logicalMDBXAssert(t, errors.As(r.err, &ee) && ee.Class == mdbx.EngineInvalidInput && ee.Diagnostic == "tree Reader required" && any(r.err) == any(error(ee)) && any(r.err) == any(r.fail.Cause), "format2 err: %+v %v", r.fail, r.err)
			return nil
		}) == nil, "fmt2 view")

		for _, bl := range []ImageCompleteHistoryLimitsV1{
			{0, 1, 120, 48},
			{mdbx.MaxPrefixPageRows + 1, 1, 120, 48},
			{1, 0, 120, 48},
			{1, mdbx.MaxPrefixPageRows + 1, 120, 48},
			{1, 1, 119, 48},
			{1, 1, 4*mdbx.MaxMetadataBytes + 1, 48},
			{1, 1, 120, 47},
			{1, 1, 120, 4*mdbx.MaxMetadataBytes + 1},
		} {
			check("bad_limits", context.Background(), ImageCompleteHistoryFailureLimitsV1, ImageCompleteHistoryDispositionStorageCapacityV1, func(in *ImageCompletePlanInputV1) { in.Limits = bl })
		}
		check("zero_deadline", context.Background(), ImageCompleteHistoryFailureLimitsV1, ImageCompleteHistoryDispositionStorageCapacityV1, func(in *ImageCompletePlanInputV1) {
			in.Grant = NewImageCompleteHistoryGrantWithClockV1(time.Time{}, historyGenerousBudget(), historyFixedClock)
		})
		for idx := range 10 {
			b := historyGenerousBudget()
			*[10]*uint64{&b.PointReads, &b.RangePages, &b.CursorPulls, &b.HeaderLookups, &b.BodyVisits, &b.PageBytes, &b.BodyBytes, &b.HashBytes, &b.Comparisons, &b.Work}[idx] = 0
			check("zero_budget_field", context.Background(), ImageCompleteHistoryFailureLimitsV1, ImageCompleteHistoryDispositionStorageCapacityV1, func(in *ImageCompletePlanInputV1) { in.Grant = newHistoryTestGrant(b) })
		}
		defaultGrant := NewImageCompleteHistoryGrantV1(time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC), historyGenerousBudget())
		res := w.runInPlanner(t, context.Background(), uint64(99), src, defaultGrant, historyOneRowLimits(), nil, func(_ *mdbx.Reader, _ *mdbx.OperationAccount, r historyRunResult) {
			logicalMDBXAssert(t, r.err == nil && r.cov.IsValid() && r.cov.Expire(), "default clock grant failed: %+v %v", r.fail, r.err)
		})
		logicalMDBXAssert(t, res.err == nil, "default clock grant: %v", res.err)
	})

	t.Run("protected_source_refusal_and_incoherent_headers", func(t *testing.T) {
		w := cloneHistoryArchiveWorld(t, 721)
		// Both ordinary source errors and EngineIntegrity source errors stay RecoveryArtifactV1 / NoneV1.
		for _, tc := range []struct {
			name   string
			failAt uint64
			err    error
		}{
			{"ordinary_refusal", 2, errors.New("provider header unavailable")},
			{"engine_integrity_refusal", 0, &mdbx.EngineError{Class: mdbx.EngineIntegrity, Operation: "get", Code: 1, Diagnostic: "source integrity"}},
		} {
			src := newHistoryTestSource(81, w.hpath.facts)
			src.hook = func(h uint64, def ImageCompleteHeaderFactV1) (ImageCompleteHeaderFactV1, error) {
				if h == tc.failAt {
					return ImageCompleteHeaderFactV1{}, tc.err
				}
				return def, nil
			}
			g := newHistoryTestGrant(historyGenerousBudget())
			r := w.runInPlanner(t, context.Background(), uint64(81), src, g, historyOneRowLimits(), nil, nil)
			logicalMDBXAssert(t, r.fail.Kind == ImageCompleteHistoryFailureSourceRefusalV1 && r.fail.Disposition == ImageCompleteHistoryDispositionRecoveryArtifactV1 && r.fail.Localization == ImageCompleteHistoryLocalizationNoneV1 && r.fail.HasHeight && r.fail.Height == tc.failAt && any(r.err) == any(tc.err) && g.Spent().HeaderLookups == tc.failAt+1, "%s: fail=%+v err=%v spent=%+v", tc.name, r.fail, r.err, g.Spent())
		}

		rehash := func(f *ImageCompleteHeaderFactV1) {
			h, err := Initial148BlockHash(f.RawHeader[:])
			logicalMDBXAssert(t, err == nil, "rehash header: %v", err)
			f.Hash = h
		}
		for _, tc := range []struct {
			name string
			h    uint64
			edit func(*ImageCompleteHeaderFactV1)
		}{
			{"wrong_height", 0, func(f *ImageCompleteHeaderFactV1) { f.Height = 1 }},
			{"bad_hash_bind", 0, func(f *ImageCompleteHeaderFactV1) { f.RawHeader[0] ^= 0xff }},
			{"zero_work", 0, func(f *ImageCompleteHeaderFactV1) { f.CumulativeChainwork = [40]byte{} }},
			{"genesis_wrong_hash", 0, func(f *ImageCompleteHeaderFactV1) { f.RawHeader[68] ^= 0x01; rehash(f) }},
			{"header_parent_mismatch", 1, func(f *ImageCompleteHeaderFactV1) { b := testHashByte(0x03); copy(f.RawHeader[4:36], b[:]); rehash(f) }},
			{"child_wrong_parent", 1, func(f *ImageCompleteHeaderFactV1) {
				b := testHashByte(0x02)
				copy(f.RawHeader[4:36], b[:])
				f.Parent = b
				rehash(f)
			}},
			{"child_non_increasing_work", 1, func(f *ImageCompleteHeaderFactV1) { f.CumulativeChainwork = w.hpath.facts[0].CumulativeChainwork }},
			{"wrong_pin_hash", 100, func(f *ImageCompleteHeaderFactV1) { f.RawHeader[68] ^= 0x01; rehash(f) }},
			{"base_wrong_work", 720, func(f *ImageCompleteHeaderFactV1) { f.CumulativeChainwork = imageCompleteWork40FromUint64(999) }},
		} {
			s := newHistoryTestSource(82, w.hpath.facts)
			s.hook = func(h uint64, def ImageCompleteHeaderFactV1) (ImageCompleteHeaderFactV1, error) {
				if h == tc.h {
					tc.edit(&def)
				}
				return def, nil
			}
			r := w.runInPlanner(t, context.Background(), uint64(82), s, newHistoryTestGrant(historyGenerousBudget()), historyOneRowLimits(), nil, nil)
			logicalMDBXAssert(t, r.fail.Kind == ImageCompleteHistoryFailureInputContradictionV1 && r.fail.Disposition == ImageCompleteHistoryDispositionLocalInvariantV1 && r.fail.Field == ImageCompleteHistoryFieldProtectedHeaderV1 && r.fail.Height == tc.h, "%s: fail=%+v", tc.name, r.fail)
		}
		// Short ARCHIVE prefix q=720 <= b rejects protected header work >= BaseWork before rank-2 or unfinished-history.
		w720 := cloneHistoryArchiveWorld(t, 720)
		for _, startWork := range []uint64{721, 722} {
			sWork := newHistoryTestSource(83, w720.hpath.facts)
			sWork.hook = func(h uint64, def ImageCompleteHeaderFactV1) (ImageCompleteHeaderFactV1, error) {
				def.CumulativeChainwork = imageCompleteWork40FromUint64(startWork + h)
				return def, nil
			}
			rWork := w720.runInPlanner(t, context.Background(), uint64(83), sWork, newHistoryTestGrant(historyGenerousBudget()), historyOneRowLimits(), nil, nil)
			logicalMDBXAssert(t, !rWork.cov.IsValid() && rWork.fail != nil && rWork.fail.Kind == ImageCompleteHistoryFailureInputContradictionV1 && rWork.fail.Disposition == ImageCompleteHistoryDispositionLocalInvariantV1 && rWork.fail.Field == ImageCompleteHistoryFieldProtectedHeaderV1 && rWork.fail.Height == 0, "short prefix work %d: fail=%+v", startWork, rWork.fail)
		}
		// Direct isolated checks on validateImageCompleteProtectedHeader for genesis parent, base work bound, base hash, and base UTXO root.
		exp := ImageCompleteExpectedOriginalV1{Intent: w.intent, Destination: w.dest, BaseWork: w.hpath.summary.baseWork}
		badGen := w.hpath.facts[0]
		nonZero := testHashByte(0x01)
		copy(badGen.RawHeader[4:36], nonZero[:])
		badGen.Parent = nonZero
		rehash(&badGen)
		badGenCP := w.cp
		badGenCP.OriginalSourceIntent.Context.GenesisHash = badGen.Hash
		logicalMDBXAssert(t, !validateImageCompleteProtectedHeader(badGenCP, exp, 0, [32]byte{}, [40]byte{}, badGen), "genesis nonzero parent admitted")
		for _, badW := range []uint64{721, 722} {
			fEarly := w720.hpath.facts[0]
			fEarly.CumulativeChainwork = imageCompleteWork40FromUint64(badW)
			logicalMDBXAssert(t, !validateImageCompleteProtectedHeader(w720.cp, exp, 0, [32]byte{}, [40]byte{}, fEarly), "early work %d admitted", badW)
		}
		logicalMDBXAssert(t, validateImageCompleteProtectedHeader(w720.cp, exp, 0, [32]byte{}, [40]byte{}, w720.hpath.facts[0]), "valid genesis rejected")
		badBase := w.hpath.facts[720]
		badBase.RawHeader[68] ^= 0x01
		rehash(&badBase)
		logicalMDBXAssert(t, !validateImageCompleteProtectedHeader(w.cp, exp, 720, w.hpath.facts[719].Hash, w.hpath.facts[719].CumulativeChainwork, badBase), "base hash mismatch admitted")
		badRootCP := w.cp
		badRootCP.OriginalSourceIntent.Base.UTXORoot = testHashByte(0xfe)
		logicalMDBXAssert(t, !validateImageCompleteProtectedHeader(badRootCP, exp, 720, w.hpath.facts[719].Hash, w.hpath.facts[719].CumulativeChainwork, w.hpath.facts[720]), "base utxo root mismatch admitted")
	})

	t.Run("failure_and_grant_nil_safety", func(t *testing.T) {
		var nilFail *ImageCompleteHistoryFailureV1
		logicalMDBXAssert(t, nilFail.Error() == "<nil>" && nilFail.Unwrap() == nil, "nil failure formatting")
		noCause := &ImageCompleteHistoryFailureV1{Kind: ImageCompleteHistoryFailureInvalidInputV1}
		logicalMDBXAssert(t, noCause.Unwrap() == nil && len(noCause.Error()) > 0, "nil cause failure")
		var typedNil *imageCompletePanicErr
		typedFail := &ImageCompleteHistoryFailureV1{Kind: ImageCompleteHistoryFailureInvalidInputV1, Cause: typedNil}
		logicalMDBXAssert(t, len(typedFail.Error()) > 0 && any(typedFail.Unwrap()) == any(error(typedNil)), "typed-nil cause failure")
		var typedNilEE *mdbx.EngineError
		sess := &imageCompleteHistorySession{}
		retEE := sess.failAt(ImageCompleteHistoryFailureNativeReadV1, 0, ImageCompleteHistoryFailureV1{}, typedNilEE, typedNilEE)
		logicalMDBXAssert(t, any(retEE) == any(error(typedNilEE)) && sess.failure != nil && sess.failure.Disposition == ImageCompleteHistoryDispositionIncompleteReadV1 && sess.failure.Localization == ImageCompleteHistoryLocalizationNoneV1, "typed-nil EngineError failAt: %+v", sess.failure)
		realFail := &ImageCompleteHistoryFailureV1{Kind: ImageCompleteHistoryFailureInvalidInputV1, Cause: errHistoryTestStop}
		logicalMDBXAssert(t, errors.Is(realFail, errHistoryTestStop) && len(realFail.Error()) > 0, "concrete cause failure")
		for _, g := range []*ImageCompleteHistoryGrantV1{nil, {}} {
			logicalMDBXAssert(t, g.Initial() == (ImageCompleteHistoryBudgetV1{}) && g.Deadline().IsZero() && g.Spent() == (ImageCompleteHistoryBudgetV1{}) && g.Remaining() == (ImageCompleteHistoryBudgetV1{}) && g.Observed() == (ImageCompleteHistoryObservedV1{}), "nil/zero grant")
		}
	})
}

func TestImageCompleteHistoryMDBXUnfinished(t *testing.T) {
	t.Run("q720_defers_unfinished_history_after_full_validation", func(t *testing.T) {
		w := cloneHistoryArchiveWorld(t, 720)
		before := w.captureOld(t)
		initBudget := historyGenerousBudget()
		src, grant := newHistoryTestSource(91, w.hpath.facts), newHistoryTestGrant(initBudget)
		res := w.runInPlanner(t, context.Background(), uint64(91), src, grant, historyOneRowLimits(), nil, nil)
		var lawErr *ImageCompleteErrorV1
		logicalMDBXAssert(t, !res.cov.IsValid() && res.fail != nil && res.fail.Kind == ImageCompleteHistoryFailureUnfinishedHistoryV1 && res.fail.Disposition == ImageCompleteHistoryDispositionRecoveryArtifactV1 && errors.As(res.err, &lawErr) && lawErr == res.fail.LawErr && isDeferrableUnfinishedHistory(lawErr), "q=720 unfinished mismatch: fail=%+v err=%v", res.fail, res.err)
		spent, obs, rem := grant.Spent(), grant.Observed(), grant.Remaining()
		wantHash := historyStep2Hash(historyCheckpointLen(t, w.cp)) + 720*(mdbx.Initial148HeaderBytes+historyBody298MaxHash)
		logicalMDBXAssert(t, grant.Initial() == initBudget && grant.Deadline().Equal(historyFixedDeadline), "grant immutability")
		logicalMDBXAssert(t, src.calls.Load() == 720 && spent.PointReads == 4+720*9 && spent.HeaderLookups == 720 && spent.BodyVisits == 720 && spent.BodyBytes == 214_560 && spent.HashBytes == wantHash && spent.RangePages == 2880 && spent.CursorPulls == 5760 && spent.PageBytes == 1440*120+1440*48 && spent.Comparisons == 5+720*9+2880 && spent.Work == 6+720*11+5760+2880 && obs.CompletedRows == 2880 && obs.ObservedPulls == 5760, "q=720 debits spent=%+v obs=%+v", spent, obs)
		logicalMDBXAssert(t, rem.RangePages == initBudget.RangePages-2880 && rem.BodyBytes == initBudget.BodyBytes-214_560, "q=720 remaining=%+v", rem)
		w.assertUnchangedOld(t, before)

		// Fresh admission on the same Store with an exhausted nonreplenishing grant proves no refund.
		tightBudget := spent
		tightGrant := newHistoryTestGrant(tightBudget)
		r1 := w.runInPlanner(t, context.Background(), uint64(92), newHistoryTestSource(92, w.hpath.facts), tightGrant, historyOneRowLimits(), nil, nil)
		logicalMDBXAssert(t, r1.fail != nil && r1.fail.Kind == ImageCompleteHistoryFailureUnfinishedHistoryV1 && tightGrant.Remaining().RangePages == 0 && tightGrant.Remaining().BodyBytes == 0, "tight q=720 pass")
		r2 := w.runInPlanner(t, context.Background(), uint64(93), newHistoryTestSource(93, w.hpath.facts), tightGrant, historyOneRowLimits(), nil, nil)
		logicalMDBXAssert(t, !r2.cov.IsValid() && r2.fail != nil && r2.fail.Kind == ImageCompleteHistoryFailureCapacityV1 && tightGrant.Spent() == spent, "retry restored budget: %+v", r2.fail)
	})

	t.Run("q0_empty_committed_prefix", func(t *testing.T) {
		w := newHistoryTerminalWorld(t, 0x41, 6, mdbx.StorageProfileArchiveV1, false, false, ImageReplacementNoneV1)
		before := w.captureOld(t)
		src, grant := newHistoryTestSource(94, w.hpath.facts), newHistoryTestGrant(historyGenerousBudget())
		res := w.runInPlanner(t, context.Background(), uint64(94), src, grant, historyOneRowLimits(), nil, nil)
		var lawErr *ImageCompleteErrorV1
		logicalMDBXAssert(t, !res.cov.IsValid() && res.fail != nil && res.fail.Kind == ImageCompleteHistoryFailureUnfinishedHistoryV1 && errors.As(res.err, &lawErr) && isDeferrableUnfinishedHistory(lawErr), "q=0 unfinished: %+v %v", res.fail, res.err)
		spent, obs := grant.Spent(), grant.Observed()
		logicalMDBXAssert(t, src.calls.Load() == 0 && spent.PointReads == 4 && spent.HeaderLookups == 0 && spent.BodyVisits == 0 && spent.BodyBytes == 0 && spent.HashBytes == historyStep2Hash(historyCheckpointLen(t, w.cp)) && spent.RangePages == 4 && spent.CursorPulls == 8 && spent.PageBytes == 2*120+2*48 && spent.Comparisons == 5 && spent.Work == 6+8 && obs.CompletedRows == 0 && obs.ObservedPulls == 4, "q=0 debits spent=%+v obs=%+v", spent, obs)
		w.assertUnchangedOld(t, before)
	})

	t.Run("q720_one_fewer_range_page_no_refund", func(t *testing.T) {
		w := cloneHistoryArchiveWorld(t, 720)
		before := w.captureOld(t)
		b := historyGenerousBudget()
		b.RangePages = 2879
		grant := newHistoryTestGrant(b)
		res := w.runInPlanner(t, context.Background(), uint64(95), newHistoryTestSource(95, w.hpath.facts), grant, historyOneRowLimits(), nil, nil)
		logicalMDBXAssert(t, res.fail.Kind == ImageCompleteHistoryFailureCapacityV1 && res.fail.Disposition == ImageCompleteHistoryDispositionStorageCapacityV1 && res.fail.Rank == 7 && res.fail.Role == ImageSeedRoleLagV1 && res.fail.Generation == 4 && grant.Spent().RangePages == 2879 && grant.Remaining().RangePages == 0, "2879 pages refusal: %+v spent=%+v", res.fail, grant.Spent())
		w.assertUnchangedOld(t, before)
		// Retry on the same grant cannot recover the denied page.
		spentAfterFirst := grant.Spent()
		res2 := w.runInPlanner(t, context.Background(), uint64(96), newHistoryTestSource(96, w.hpath.facts), grant, historyOneRowLimits(), nil, nil)
		logicalMDBXAssert(t, res2.fail.Kind == ImageCompleteHistoryFailureCapacityV1 && res2.fail.Rank == 2 && res2.fail.Role == ImageSeedRoleCurrentV1 && grant.Spent().RangePages == 2879 && grant.Spent().BodyVisits == spentAfterFirst.BodyVisits+720, "retry range refusal: %+v", res2.fail)
		w.assertUnchangedOld(t, before)
	})

	t.Run("q0_one_cursor_pull_denies_first_page", func(t *testing.T) {
		w := newHistoryTerminalWorld(t, 0x43, 6, mdbx.StorageProfileArchiveV1, false, false, ImageReplacementNoneV1)
		before := w.captureOld(t)
		b := historyGenerousBudget()
		b.CursorPulls = 1
		grant := newHistoryTestGrant(b)
		res := w.runInPlanner(t, context.Background(), uint64(97), newHistoryTestSource(97, w.hpath.facts), grant, historyOneRowLimits(), nil, nil)
		logicalMDBXAssert(t, res.fail.Kind == ImageCompleteHistoryFailureCapacityV1 && res.fail.Rank == 2 && res.fail.Role == ImageSeedRoleCurrentV1 && res.fail.Generation == 3 && bytes.Equal(res.fail.Key, binary.BigEndian.AppendUint64(nil, 3)) && grant.Spent().RangePages == 0 && grant.Spent().CursorPulls == 0 && grant.Observed().ObservedPulls == 0, "1 pull denial: %+v spent=%+v obs=%+v", res.fail, grant.Spent(), grant.Observed())
		w.assertUnchangedOld(t, before)
	})

	t.Run("budget_shortages_temp_hold_and_overflow", func(t *testing.T) {
		w := cloneHistoryArchiveWorld(t, 720)
		before := w.captureOld(t)
		cpLen := historyCheckpointLen(t, w.cp)
		frontierHash, step2Hash := historyFrontierBound(cpLen), historyStep2Hash(cpLen)
		// Verify pre-admission denial at the listed accounting boundaries with exact localization.
		for _, tc := range []struct {
			name      string
			wantCalls uint64
			edit      func(*ImageCompleteHistoryBudgetV1)
			check     func(ImageCompleteHistoryBudgetV1, *ImageCompleteHistoryFailureV1) bool
		}{
			{"authority_comparisons", 0, func(b *ImageCompleteHistoryBudgetV1) { b.Comparisons = 4 }, func(s ImageCompleteHistoryBudgetV1, f *ImageCompleteHistoryFailureV1) bool {
				return s.HashBytes == 0 && s.HeaderLookups == 0 && bytes.Equal(f.Key, []byte{0x02})
			}},
			{"authority_frontier_hash_bytes", 0, func(b *ImageCompleteHistoryBudgetV1) { b.HashBytes = frontierHash - 1 }, func(s ImageCompleteHistoryBudgetV1, f *ImageCompleteHistoryFailureV1) bool {
				return s.HashBytes == 0 && s.HeaderLookups == 0 && bytes.Equal(f.Key, []byte{0x02})
			}},
			{"checkpoint_hash_bytes", 0, func(b *ImageCompleteHistoryBudgetV1) { b.HashBytes = step2Hash - 1 }, func(s ImageCompleteHistoryBudgetV1, f *ImageCompleteHistoryFailureV1) bool {
				return s.HashBytes == frontierHash && s.HeaderLookups == 0 && bytes.Equal(f.Key, []byte{0x02})
			}},
			{"header_lookups", 1, func(b *ImageCompleteHistoryBudgetV1) { b.HeaderLookups = 1 }, func(s ImageCompleteHistoryBudgetV1, f *ImageCompleteHistoryFailureV1) bool {
				return s.HeaderLookups == 1 && f.HasHeight && f.Height == 1
			}},
			{"hash_bytes_after_lookup", 1, func(b *ImageCompleteHistoryBudgetV1) { b.HashBytes = step2Hash + 147 }, func(s ImageCompleteHistoryBudgetV1, f *ImageCompleteHistoryFailureV1) bool {
				return s.HashBytes == step2Hash && s.HeaderLookups == 1 && f.HasHeight && f.Height == 0 && f.Hash == w.hpath.facts[0].Hash
			}},
			{"body_visits", 2, func(b *ImageCompleteHistoryBudgetV1) { b.BodyVisits = 1 }, func(s ImageCompleteHistoryBudgetV1, f *ImageCompleteHistoryFailureV1) bool {
				return s.BodyVisits == 1 && s.HeaderLookups == 2 && f.Rank == 4 && bytes.Equal(f.Key, w.hpath.facts[1].Hash[:]) && f.HasHeight && f.Height == 1 && f.Hash == w.hpath.facts[1].Hash
			}},
			{"body_commitments_hash_bytes", 1, func(b *ImageCompleteHistoryBudgetV1) {
				b.HashBytes = step2Hash + mdbx.Initial148HeaderBytes + historyBody298MaxHash - 1
			}, func(s ImageCompleteHistoryBudgetV1, f *ImageCompleteHistoryFailureV1) bool {
				return s.BodyVisits == 1 && s.BodyBytes == 0 && s.PointReads == 10 && s.HashBytes == step2Hash+mdbx.Initial148HeaderBytes && f.Rank == 4 && bytes.Equal(f.Key, w.hpath.facts[0].Hash[:]) && f.HasHeight && f.Height == 0 && f.Hash == w.hpath.facts[0].Hash
			}},
			{"prefix_row_comparisons", 720, func(b *ImageCompleteHistoryBudgetV1) { b.Comparisons = 5 + 720*7 }, func(s ImageCompleteHistoryBudgetV1, f *ImageCompleteHistoryFailureV1) bool {
				return s.RangePages == 1 && f.Rank == 2 && f.Role == ImageSeedRoleCurrentV1 && f.Generation == 3 && bytes.Equal(f.Key, historyHeightKey(3, 0))
			}},
		} {
			b := historyGenerousBudget()
			tc.edit(&b)
			g, src := newHistoryTestGrant(b), newHistoryTestSource(98, w.hpath.facts)
			r := w.runInPlanner(t, context.Background(), uint64(98), src, g, historyOneRowLimits(), nil, nil)
			logicalMDBXAssert(t, r.fail.Kind == ImageCompleteHistoryFailureCapacityV1 && tc.check(g.Spent(), r.fail) && src.calls.Load() == tc.wantCalls, "%s: fail=%+v spent=%+v calls=%d", tc.name, r.fail, g.Spent(), src.calls.Load())
		}
		// Temp hold T shortage on lane before controls.
		opErr := w.owner.WithOperation(mdbx.LaneOperation, func(acc *mdbx.OperationAccount) error {
			return acc.WithReservation(mdbx.LaneMaxBytes-8*mdbx.MaxMetadataBytes+1, func() error {
				tr, st, idx, uErr := w.store.UpdateImageV1(acc, func(r *mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
					g := newHistoryTestGrant(historyGenerousBudget())
					in := w.planInput(r, acc, uint64(99), newHistoryTestSource(99, w.hpath.facts), g, historyOneRowLimits())
					cov, fail, err := in.CheckHistoryMDBX(context.Background())
					logicalMDBXAssert(t, cov == (ImageCompleteHistoryCoverageV1{}) && fail != nil && fail.Kind == ImageCompleteHistoryFailureCapacityV1 && fail.Disposition == ImageCompleteHistoryDispositionStorageCapacityV1 && mdbx.IsOperationReservationCapacity(err) && g.Spent() == (ImageCompleteHistoryBudgetV1{}), "T hold shortage: fail=%+v err=%v", fail, err)
					return mdbx.TreeImagePublicationV1{}, err
				})
				logicalMDBXAssert(t, tr == mdbx.CommitTruthOld && st == mdbx.UpdateStagePrewrite && idx == -1 && mdbx.IsOperationReservationCapacity(uErr), "T hold update: %v %v %d %v", tr, st, idx, uErr)
				return nil
			})
		})
		logicalMDBXAssert(t, opErr == nil, "T hold op: %v", opErr)
		// Checked uint64 overflow when spent == MaxUint64.
		ovBudget := historyGenerousBudget()
		ovBudget.PointReads = math.MaxUint64
		ovGrant := newHistoryTestGrant(ovBudget)
		ovGrant.state.spent.PointReads = math.MaxUint64
		ovRes := w.runInPlanner(t, context.Background(), uint64(100), newHistoryTestSource(100, w.hpath.facts), ovGrant, historyOneRowLimits(), nil, nil)
		logicalMDBXAssert(t, ovRes.fail.Kind == ImageCompleteHistoryFailureOverflowV1 && ovRes.fail.Disposition == ImageCompleteHistoryDispositionStorageCapacityV1 && ovRes.fail.Localization == ImageCompleteHistoryLocalizationNoneV1 && bytes.Equal(ovRes.fail.Key, []byte{0x00}) && ovGrant.Spent().PointReads == math.MaxUint64, "overflow refusal: %+v", ovRes.fail)
		w.assertUnchangedOld(t, before)
	})
}

type mutatingErrCtx struct {
	context.Context
	onErr func()
}

func (c mutatingErrCtx) Err() error {
	c.onErr()
	return c.Context.Err()
}

func TestImageCompleteHistoryMDBXScope(t *testing.T) {
	t.Run("receipt_bindings_isolation_and_shared_expiry", func(t *testing.T) {
		var zero ImageCompleteHistoryCoverageV1
		_, okC := zero.Checkpoint()
		_, okD := zero.Destination()
		_, okI := zero.SourceIncarnation()
		logicalMDBXAssert(t, !zero.IsValid() && !zero.Expire() && !okC && !okD && !okI && !zero.MatchesCheckpoint(ImageCheckpointV1{}) && !zero.MatchesScope(uint64(1), nil, nil, nil, 1), "zero receipt")

		w := cloneHistoryArchiveWorld(t, 721)
		src := newHistoryTestSource(101, w.hpath.facts)
		grant, otherGrant := newHistoryTestGrant(historyGenerousBudget()), newHistoryTestGrant(historyGenerousBudget())
		attempt, otherAttempt := &struct{ id int }{101}, &struct{ id int }{102}
		var otherAcc *mdbx.OperationAccount
		logicalMDBXAssert(t, w.owner.WithOperation(mdbx.LaneOperation, func(a *mdbx.OperationAccount) error { otherAcc = a; return nil }) == nil, "other acc")
		var otherReader *mdbx.Reader
		logicalMDBXAssert(t, w.store.View(func(r *mdbx.Reader) error { otherReader = r; return nil }) == nil, "other reader")

		w.runInPlanner(t, context.Background(), attempt, src, grant, historyOneRowLimits(), nil, func(rd *mdbx.Reader, acc *mdbx.OperationAccount, r historyRunResult) {
			logicalMDBXAssert(t, r.err == nil && r.cov.IsValid(), "receipt issue: %+v %v", r.fail, r.err)
			cp1, ok := r.cov.Checkpoint()
			logicalMDBXAssert(t, ok && cp1.LastKey != nil && cp1.ArchiveBodyCount != nil && *cp1.ArchiveBodyCount == 721 && len(cp1.Frontier.Levels) > 0, "cp1")
			// Mutate returned copy and verify receipt checkpoint copy remains intact.
			cp1.LastKey[0] ^= 0xff
			*cp1.ArchiveBodyCount = 1
			cp1.Frontier.Levels[0].Depth = 999
			cp2, ok2 := r.cov.Checkpoint()
			badQ, q720 := w.cp, uint64(720)
			badQ.ArchiveBodyCount = &q720
			logicalMDBXAssert(t, ok2 && reflect.DeepEqual(cp2, w.cp) && r.cov.MatchesCheckpoint(w.cp) && !r.cov.MatchesCheckpoint(ImageCheckpointV1{}) && !r.cov.MatchesCheckpoint(badQ), "clone isolation: cp2=%+v want=%+v", cp2, w.cp)
			copyAcc := *acc
			logicalMDBXAssert(t, r.cov.MatchesScope(attempt, rd, acc, grant, 101), "exact scope")
			for _, bad := range []struct {
				name string
				ok   bool
			}{
				{"wrong_attempt", r.cov.MatchesScope(otherAttempt, rd, acc, grant, 101)},
				{"wrong_reader", r.cov.MatchesScope(attempt, otherReader, acc, grant, 101)},
				{"wrong_account", r.cov.MatchesScope(attempt, rd, otherAcc, grant, 101)},
				{"copied_account", r.cov.MatchesScope(attempt, rd, &copyAcc, grant, 101)},
				{"wrong_grant", r.cov.MatchesScope(attempt, rd, acc, otherGrant, 101)},
				{"wrong_incarnation", r.cov.MatchesScope(attempt, rd, acc, grant, 102)},
				{"nil_attempt", r.cov.MatchesScope(nil, rd, acc, grant, 101)},
				{"nil_reader", r.cov.MatchesScope(attempt, nil, acc, grant, 101)},
				{"nil_account", r.cov.MatchesScope(attempt, rd, nil, grant, 101)},
				{"nil_grant", r.cov.MatchesScope(attempt, rd, acc, nil, 101)},
				{"zero_grant", r.cov.MatchesScope(attempt, rd, acc, &ImageCompleteHistoryGrantV1{}, 101)},
				{"zero_incarnation", r.cov.MatchesScope(attempt, rd, acc, grant, 0)},
			} {
				logicalMDBXAssert(t, !bad.ok, "scope matched on %s", bad.name)
			}
			// Shared expiry across shallow copies and concurrent race safety.
			alias := r.cov
			start := make(chan struct{})
			var wins atomic.Int32
			var wg sync.WaitGroup
			for i := range 8 {
				wg.Add(1)
				go func(id int) {
					defer wg.Done()
					<-start
					if id%2 == 0 {
						if alias.Expire() {
							wins.Add(1)
						}
						return
					}
					_, _ = r.cov.Checkpoint()
					_, _ = r.cov.Destination()
					_, _ = r.cov.SourceIncarnation()
					_ = r.cov.MatchesCheckpoint(w.cp)
					_ = r.cov.MatchesScope(attempt, rd, acc, grant, 101)
					if r.cov.Expire() {
						wins.Add(1)
					}
				}(i)
			}
			close(start)
			wg.Wait()
			logicalMDBXAssert(t, wins.Load() == 1 && !r.cov.IsValid() && !alias.IsValid() && !alias.Expire(), "concurrent expire wins=%d", wins.Load())
			_, ok = alias.Checkpoint()
			destExp, okD := alias.Destination()
			incExp, okI := alias.SourceIncarnation()
			logicalMDBXAssert(t, !ok && !okD && destExp == (ImageDestinationV1{}) && !okI && incExp == 0 && !alias.MatchesCheckpoint(w.cp) && !alias.MatchesScope(attempt, rd, acc, grant, 101), "expired alias still matched")
		})
	})

	t.Run("cancellation_deadline_and_stale_guard", func(t *testing.T) {
		w := cloneHistoryArchiveWorld(t, 720)
		before := w.captureOld(t)

		// Pre-canceled ctx (beats expired deadline), expired deadline at equality, and pre-revoked source guard.
		cCtx, cancel := context.WithCancel(context.Background())
		cancel()
		staleSrc := newHistoryTestSource(112, w.hpath.facts)
		staleSrc.current.Store(false)
		for _, tc := range []struct {
			name    string
			ctx     context.Context
			src     *historyTestSource
			grant   *ImageCompleteHistoryGrantV1
			kind    ImageCompleteHistoryFailureKindV1
			disp    ImageCompleteHistoryDispositionV1
			wantErr error
		}{
			{"pre-cancel", cCtx, newHistoryTestSource(110, w.hpath.facts), NewImageCompleteHistoryGrantWithClockV1(historyFixedNow, historyGenerousBudget(), historyFixedClock), ImageCompleteHistoryFailureCanceledV1, ImageCompleteHistoryDispositionLocalCanceledV1, context.Canceled},
			{"pre-expired", context.Background(), newHistoryTestSource(111, w.hpath.facts), NewImageCompleteHistoryGrantWithClockV1(historyFixedNow, historyGenerousBudget(), historyFixedClock), ImageCompleteHistoryFailureCanceledV1, ImageCompleteHistoryDispositionLocalCanceledV1, context.DeadlineExceeded},
			{"pre-stale", context.Background(), staleSrc, newHistoryTestGrant(historyGenerousBudget()), ImageCompleteHistoryFailureStaleGuardV1, ImageCompleteHistoryDispositionStaleLocalPlanV1, nil},
		} {
			r := w.runInPlanner(t, tc.ctx, uint64(110), tc.src, tc.grant, historyOneRowLimits(), nil, nil)
			logicalMDBXAssert(t, r.fail.Kind == tc.kind && r.fail.Disposition == tc.disp && (tc.wantErr == nil || errors.Is(r.err, tc.wantErr)) && tc.grant.Spent() == (ImageCompleteHistoryBudgetV1{}), "%s: %+v %v", tc.name, r.fail, r.err)
		}

		// Synchronous cancel, CloseV1 guard drop (preserving incarnation), and incarnation bump during lookup h=2.
		step2Hash := historyStep2Hash(historyCheckpointLen(t, w.cp))
		for _, mode := range []string{"cancel", "close_guard", "incarnation_bump"} {
			ctx, stop := context.WithCancel(context.Background())
			src := newHistoryTestSource(113, w.hpath.facts)
			src.hook = func(h uint64, def ImageCompleteHeaderFactV1) (ImageCompleteHeaderFactV1, error) {
				if h == 2 {
					switch mode {
					case "cancel":
						stop()
					case "close_guard":
						src.current.Store(false)
					case "incarnation_bump":
						src.incarnation.Store(114)
					}
				}
				return def, nil
			}
			g := newHistoryTestGrant(historyGenerousBudget())
			r := w.runInPlanner(t, ctx, uint64(113), src, g, historyOneRowLimits(), nil, nil)
			stop()
			spent, wantKind := g.Spent(), ImageCompleteHistoryFailureStaleGuardV1
			if mode == "cancel" {
				wantKind = ImageCompleteHistoryFailureCanceledV1
			}
			logicalMDBXAssert(t, r.fail.Kind == wantKind && r.fail.HasHeight && r.fail.Height == 2 && r.fail.Hash == w.hpath.facts[2].Hash && spent.HeaderLookups == 3 && spent.BodyVisits == 2 && spent.PointReads == 4+2*7 && spent.BodyBytes == 2*298 && spent.HashBytes == step2Hash+2*(mdbx.Initial148HeaderBytes+historyBody298MaxHash) && spent.Comparisons == 5+2*7 && spent.Work == 6+2*9+1, "%s: fail=%+v spent=%+v", mode, r.fail, spent)
		}

		// Clock ticks expire deterministically at final checkLiveAt, post-guard deadline, pre-body hold, pre-body-debit, and post-PrefixPage.
		w0 := newHistoryTerminalWorld(t, 0x49, 6, mdbx.StorageProfilePrunedV1, false, false, ImageReplacementNoneV1)
		before0 := w0.captureOld(t)
		var ticks atomic.Int64
		clockAt := func(expireTick int64) func() time.Time {
			ticks.Store(0)
			return func() time.Time {
				if ticks.Add(1) >= expireTick {
					return historyFixedDeadline
				}
				return historyFixedNow
			}
		}
		// Pruned path ticks: 2(preflight) + 4*2(0x00,0x01,0x03,0x02) + 2(final checkLiveAt) = 12 (pre-guard final is tick 11).
		w0Step2Hash := historyStep2Hash(historyCheckpointLen(t, w0.cp))
		gFinal := NewImageCompleteHistoryGrantWithClockV1(historyFixedDeadline, historyGenerousBudget(), clockAt(11))
		rFinal := w0.runInPlanner(t, context.Background(), uint64(115), newHistoryTestSource(115, w0.hpath.facts), gFinal, historyOneRowLimits(), nil, nil)
		logicalMDBXAssert(t, rFinal.fail.Kind == ImageCompleteHistoryFailureCanceledV1 && errors.Is(rFinal.err, context.DeadlineExceeded) && gFinal.Spent().PointReads == 4 && gFinal.Spent().HashBytes == w0Step2Hash, "final checkLive expire: %+v spent=%+v", rFinal.fail, gFinal.Spent())

		// Post-callback ctx cancel inside clock() on final pre-guard tick 11.
		ctxClk, cancelClk := context.WithCancel(context.Background())
		var clkTicks atomic.Int64
		srcClk := newHistoryTestSource(119, w0.hpath.facts)
		gClk := NewImageCompleteHistoryGrantWithClockV1(historyFixedDeadline, historyGenerousBudget(), func() time.Time {
			if clkTicks.Add(1) == 11 {
				cancelClk()
				srcClk.current.Store(false)
			}
			return historyFixedNow
		})
		rClk := w0.runInPlanner(t, ctxClk, uint64(119), srcClk, gClk, historyOneRowLimits(), nil, nil)
		cancelClk()
		logicalMDBXAssert(t, rClk.fail.Kind == ImageCompleteHistoryFailureCanceledV1 && errors.Is(rClk.err, context.Canceled) && gClk.Spent().PointReads == 4, "clock post-callback cancel: %+v %v spent=%+v", rClk.fail, rClk.err, gClk.Spent())

		// Post-callback ctx cancel and deadline advance inside GuardCurrentV1() at preflight (call 1) and final checkLiveAt (call 6).
		for _, tc := range []struct {
			callAt, wantPR int64
			deadlineMode   bool
			mut            func(*ImageCompletePlanInputV1)
		}{
			{1, 0, false, func(in *ImageCompletePlanInputV1) { in.DatabaseID = testHashByte(0xee) }},
			{6, 4, false, nil},
			{1, 0, true, func(in *ImageCompletePlanInputV1) { in.DatabaseID = testHashByte(0xee) }},
			{6, 4, true, nil},
		} {
			ctxG, cancelG := context.WithCancel(context.Background())
			srcG := newHistoryTestSource(120, w0.hpath.facts)
			var guardCalls atomic.Int64
			var expired atomic.Bool
			srcG.onGuard = func() {
				if guardCalls.Add(1) == tc.callAt {
					if tc.deadlineMode {
						expired.Store(true)
					} else {
						cancelG()
					}
				}
			}
			gG := NewImageCompleteHistoryGrantWithClockV1(historyFixedDeadline, historyGenerousBudget(), func() time.Time {
				if expired.Load() {
					return historyFixedDeadline
				}
				return historyFixedNow
			})
			rG := w0.runInPlanner(t, ctxG, uint64(120), srcG, gG, historyOneRowLimits(), tc.mut, nil)
			cancelG()
			wantErr := context.Canceled
			if tc.deadlineMode {
				wantErr = context.DeadlineExceeded
			}
			logicalMDBXAssert(t, rG.fail.Kind == ImageCompleteHistoryFailureCanceledV1 && errors.Is(rG.err, wantErr) && gG.Spent().PointReads == uint64(tc.wantPR) && (tc.callAt != 6 || gG.Spent().HashBytes == w0Step2Hash), "guard post-callback call=%d deadline=%v: %+v %v spent=%+v", tc.callAt, tc.deadlineMode, rG.fail, rG.err, gG.Spent())
		}
		w0.assertUnchangedOld(t, before0)

		// Archive q=720 tick expirations: post-page (17293), pre-body hold (25), and pre-body-admit (29).
		for _, tc := range []struct {
			name string
			tick int64
			ok   func(ImageCompleteHistoryBudgetV1, ImageCompleteHistoryObservedV1, *ImageCompleteHistoryFailureV1) bool
		}{
			{"post-page", 17293, func(sp ImageCompleteHistoryBudgetV1, ob ImageCompleteHistoryObservedV1, f *ImageCompleteHistoryFailureV1) bool {
				return f.Rank == 2 && f.Role == ImageSeedRoleCurrentV1 && f.Generation == 3 && sp.RangePages == 1 && sp.CursorPulls == 2 && sp.Comparisons == 5+720*7 && sp.Work == 6+720*9+2 && ob.CompletedRows == 1 && ob.ObservedPulls == 2
			}},
			{"pre-body", 25, func(sp ImageCompleteHistoryBudgetV1, _ ImageCompleteHistoryObservedV1, f *ImageCompleteHistoryFailureV1) bool {
				return f.Rank == 4 && bytes.Equal(f.Key, w.hpath.facts[0].Hash[:]) && f.HasHeight && f.Height == 0 && f.Hash == w.hpath.facts[0].Hash && sp.HeaderLookups == 1 && sp.BodyVisits == 0 && sp.PointReads == 9 && sp.BodyBytes == 0 && sp.HashBytes == step2Hash+mdbx.Initial148HeaderBytes && sp.Comparisons == 11 && sp.Work == 13
			}},
			{"pre-body-admit", 29, func(sp ImageCompleteHistoryBudgetV1, _ ImageCompleteHistoryObservedV1, f *ImageCompleteHistoryFailureV1) bool {
				return f.Rank == 4 && bytes.Equal(f.Key, w.hpath.facts[0].Hash[:]) && f.HasHeight && f.Height == 0 && f.Hash == w.hpath.facts[0].Hash && sp.HeaderLookups == 1 && sp.BodyVisits == 1 && sp.PointReads == 10 && sp.BodyBytes == 0 && sp.HashBytes == step2Hash+mdbx.Initial148HeaderBytes && sp.Comparisons == 11 && sp.Work == 14
			}},
		} {
			gT := NewImageCompleteHistoryGrantWithClockV1(historyFixedDeadline, historyGenerousBudget(), clockAt(tc.tick))
			rT := w.runInPlanner(t, context.Background(), uint64(116), newHistoryTestSource(116, w.hpath.facts), gT, historyOneRowLimits(), nil, nil)
			logicalMDBXAssert(t, rT.fail.Kind == ImageCompleteHistoryFailureCanceledV1 && errors.Is(rT.err, context.DeadlineExceeded) && tc.ok(gT.Spent(), gT.Observed(), rT.fail), "%s expire: %+v spent=%+v obs=%+v", tc.name, rT.fail, gT.Spent(), gT.Observed())
		}
		w.assertUnchangedOld(t, before)
	})

	t.Run("outer_intent_release_pin_and_law_refusals", func(t *testing.T) {
		w := newHistoryTerminalWorld(t, 0x4c, 6, mdbx.StorageProfilePrunedV1, false, false, ImageReplacementNoneV1)
		before := w.captureOld(t)
		src := newHistoryTestSource(120, w.hpath.facts)
		g := newHistoryTestGrant(historyGenerousBudget())
		res := w.runInPlanner(t, context.Background(), uint64(120), src, g, historyOneRowLimits(), func(in *ImageCompletePlanInputV1) {
			in.ExpectedOriginal.Intent.Context.ReleasePinDigest = testHashByte(0x99)
		}, nil)
		var lawErr *ImageCompleteErrorV1
		logicalMDBXAssert(t, !res.cov.IsValid() && res.fail != nil && res.fail.Kind == ImageCompleteHistoryFailureLawV1 && res.fail.Disposition == ImageCompleteHistoryDispositionIntegrityV1 && errors.As(res.err, &lawErr) && lawErr.Kind == ImageCompleteFailureContradictionV1 && lawErr.Source == ImageCompleteSourceExpectedFactsV1 && lawErr.Field == ImageCompleteFieldReleasePinDigestV1 && lawErr.Role == 0 && lawErr.Cause == nil && src.calls.Load() == 0 && g.Spent().PointReads == 4 && g.Spent().RangePages == 0 && g.Spent().CursorPulls == 0 && g.Spent().HeaderLookups == 0 && g.Spent().BodyVisits == 0, "release pin conflict: fail=%+v law=%+v", res.fail, lawErr)

		// ECONOMY and RETAINED_OLD: omitted, invalid, and differing valid OuterIntent.
		for i, mode := range []ImageReplacementModeV1{ImageReplacementEconomyV1, ImageReplacementRetainedOldV1} {
			wr := newHistoryTerminalWorld(t, byte(0x50+i), 6, mdbx.StorageProfilePrunedV1, false, true, mode)
			beforeR := wr.captureOld(t)
			for j, tc := range []struct {
				name  string
				disp  ImageCompleteHistoryDispositionV1
				loc   ImageCompleteHistoryLocalizationV1
				kind  ImageCompleteFailureKindV1
				cause error
				mut   func(*ImageCompletePlanInputV1)
			}{
				{"omit", ImageCompleteHistoryDispositionRecoveryArtifactV1, ImageCompleteHistoryLocalizationNoneV1, ImageCompleteFailureMissingQualificationV1, nil, func(in *ImageCompletePlanInputV1) { in.OuterIntent = nil }},
				{"invalid", ImageCompleteHistoryDispositionLocalInvariantV1, ImageCompleteHistoryLocalizationNoneV1, ImageCompleteFailureInvalidExpectedV1, errImageIntentInvalid, func(in *ImageCompletePlanInputV1) { bad := ImageSourceIntentV1{}; in.OuterIntent = &bad }},
				{"diff", ImageCompleteHistoryDispositionIntegrityV1, ImageCompleteHistoryLocalizationNonLocalizableV1, ImageCompleteFailureContradictionV1, errImageEnvelopeInvalid, func(in *ImageCompletePlanInputV1) {
					diff := *in.OuterIntent
					diff.Context.ReleasePinDigest = testHashByte(0xaa)
					in.OuterIntent = &diff
				}},
			} {
				gO, srcO := newHistoryTestGrant(historyGenerousBudget()), newHistoryTestSource(121+uint64(j), wr.hpath.facts)
				rO := wr.runInPlanner(t, context.Background(), uint64(121+j), srcO, gO, historyOneRowLimits(), tc.mut, nil)
				var eO *ImageCompleteErrorV1
				spO := gO.Spent()
				logicalMDBXAssert(t, rO.fail.Disposition == tc.disp && rO.fail.Localization == tc.loc && errors.As(rO.err, &eO) && eO.Kind == tc.kind && eO.Source == ImageCompleteSourceOuterIntentV1 && eO.Field == ImageCompleteFieldOuterIntentV1 && eO.Role == 0 && any(eO.Cause) == any(tc.cause) && srcO.calls.Load() == 0 && spO.PointReads == 4 && spO.RangePages == 0 && spO.CursorPulls == 0 && spO.HeaderLookups == 0 && spO.BodyVisits == 0, "%s outer mode=%d: %+v %+v", tc.name, mode, rO.fail, eO)
			}
			wr.assertUnchangedOld(t, beforeR)
		}

		// Nil AfterBaseSupply -> MissingQualification / RecoveryArtifact / NoneV1.
		gSup := newHistoryTestGrant(historyGenerousBudget())
		rSup := w.runInPlanner(t, context.Background(), uint64(124), src, gSup, historyOneRowLimits(), func(in *ImageCompletePlanInputV1) { in.TerminalSummary.AfterBaseSupply = nil }, nil)
		logicalMDBXAssert(t, rSup.fail.Kind == ImageCompleteHistoryFailureLawV1 && rSup.fail.Disposition == ImageCompleteHistoryDispositionRecoveryArtifactV1 && rSup.fail.Localization == ImageCompleteHistoryLocalizationNoneV1 && rSup.fail.LawErr != nil && rSup.fail.LawErr.Kind == ImageCompleteFailureMissingQualificationV1 && rSup.fail.LawErr.Source == ImageCompleteSourceTerminalSummaryV1 && rSup.fail.LawErr.Field == ImageCompleteFieldAfterBaseSupplyV1, "nil supply: %+v", rSup.fail)

		// TerminalSummary contradictions: supply (small, negative, >128 bits), root, top, oversized frontier (>289), and logical bytes.
		for i, tc := range []struct {
			field ImageCompleteFieldV1
			disp  ImageCompleteHistoryDispositionV1
			mut   func(*ImageCompletePlanInputV1)
		}{
			{ImageCompleteFieldAfterBaseSupplyV1, ImageCompleteHistoryDispositionLocalInvariantV1, func(in *ImageCompletePlanInputV1) { in.TerminalSummary.AfterBaseSupply = big.NewInt(1) }},
			{ImageCompleteFieldAfterBaseSupplyV1, ImageCompleteHistoryDispositionLocalInvariantV1, func(in *ImageCompletePlanInputV1) { in.TerminalSummary.AfterBaseSupply = big.NewInt(-5) }},
			{ImageCompleteFieldAfterBaseSupplyV1, ImageCompleteHistoryDispositionLocalInvariantV1, func(in *ImageCompletePlanInputV1) {
				in.TerminalSummary.AfterBaseSupply = new(big.Int).Lsh(big.NewInt(1), 129)
			}},
			{ImageCompleteFieldExpectedRootV1, ImageCompleteHistoryDispositionLocalInvariantV1, func(in *ImageCompletePlanInputV1) { in.TerminalSummary.UTXORoot[0] ^= 1 }},
			{ImageCompleteFieldExpectedTopV1, ImageCompleteHistoryDispositionLocalInvariantV1, func(in *ImageCompletePlanInputV1) { in.TerminalSummary.Top.Kind = mdbx.TreeTopLeafV1 }},
			{ImageCompleteFieldFrontierV1, ImageCompleteHistoryDispositionIntegrityV1, func(in *ImageCompletePlanInputV1) {
				in.TerminalSummary.Frontier.Levels = make([]ImageFrontierLevelV1, 300)
			}},
			{ImageCompleteFieldLogicalBytesV1, ImageCompleteHistoryDispositionIntegrityV1, func(in *ImageCompletePlanInputV1) { in.TerminalSummary.LogicalBytes = 533 }},
		} {
			gTerm := newHistoryTestGrant(historyGenerousBudget())
			rTerm := w.runInPlanner(t, context.Background(), uint64(126+i), src, gTerm, historyOneRowLimits(), tc.mut, nil)
			var eTerm *ImageCompleteErrorV1
			wantLoc := ImageCompleteHistoryLocalizationNoneV1
			if tc.disp == ImageCompleteHistoryDispositionIntegrityV1 {
				wantLoc = ImageCompleteHistoryLocalizationNonLocalizableV1
			}
			logicalMDBXAssert(t, rTerm.fail.Kind == ImageCompleteHistoryFailureLawV1 && rTerm.fail.Disposition == tc.disp && rTerm.fail.Localization == wantLoc && errors.As(rTerm.err, &eTerm) && eTerm == rTerm.fail.LawErr && eTerm.Kind == ImageCompleteFailureContradictionV1 && eTerm.Source == ImageCompleteSourceTerminalSummaryV1 && eTerm.Field == tc.field && eTerm.Role == 0 && eTerm.Cause == nil && src.calls.Load() == 0 && gTerm.Spent().PointReads == 4, "terminal contradiction %d field=%d: fail=%+v law=%+v", i, tc.field, rTerm.fail, eTerm)
		}
		w.assertUnchangedOld(t, before)

		// Direct failLaw check: non-TerminalSummary source on AfterBaseSupply stays IntegrityV1 / NonLocalizableV1.
		lawSess := &imageCompleteHistorySession{}
		nonTermSupply := &ImageCompleteErrorV1{Kind: ImageCompleteFailureContradictionV1, Source: ImageCompleteSourceStoredCheckpointV1, Field: ImageCompleteFieldAfterBaseSupplyV1}
		retLaw := lawSess.failLaw(nonTermSupply)
		logicalMDBXAssert(t, any(retLaw) == any(error(nonTermSupply)) && lawSess.failure != nil && lawSess.failure.Disposition == ImageCompleteHistoryDispositionIntegrityV1 && lawSess.failure.Localization == ImageCompleteHistoryLocalizationNonLocalizableV1, "non-terminal supply source: %+v", lawSess.failure)

		// Non-terminal PARTIAL -> UnfinishedEntry / RecoveryArtifact.
		dir, path, cfg, dbID, store, owner := openHistoryStore(t, 0x55)
		fx := buildImageCompleteEntries(t, 6)
		hp := buildHistoryTestPath(t, 15840, fx.root)
		inNT := makeHistoryIntent(dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1, hp, fx.root)
		var eOut ImageEntryOutcomeV1
		logicalMDBXAssert(t, owner.WithOperation(mdbx.LaneOperation, func(a *mdbx.OperationAccount) error {
			eOut = EnterImageMDBX(context.Background(), store, a, &imageEntryView{version: 7}, imageEntryConfigFor(&inNT, 7))
			return nil
		}) == nil, "nonterminal entry op")
		logicalMDBXAssert(t, eOut.Err == nil && eOut.Checkpoint != nil, "nonterminal entry")
		wNT := &historyTestWorld{dir: dir, path: path, cfg: cfg, dbID: dbID, store: store, owner: owner, intent: inNT, dest: eOut.Checkpoint.Destination, entries: fx, hpath: hp, cp: *eOut.Checkpoint}
		beforeNT := wNT.captureOld(t)
		rNT := wNT.runInPlanner(t, context.Background(), uint64(125), newHistoryTestSource(125, hp.facts), newHistoryTestGrant(historyGenerousBudget()), historyOneRowLimits(), nil, nil)
		logicalMDBXAssert(t, rNT.fail != nil && rNT.fail.Disposition == ImageCompleteHistoryDispositionRecoveryArtifactV1 && rNT.fail.LawErr != nil && rNT.fail.LawErr.Kind == ImageCompleteFailureUnfinishedEntryV1, "nonterminal refusal: %+v", rNT.fail)
		wNT.assertUnchangedOld(t, beforeNT)

		// Direct unit check of isDeferrableUnfinishedHistory on the five fields.
		good := &ImageCompleteErrorV1{Kind: ImageCompleteFailureUnfinishedHistoryV1, Source: ImageCompleteSourceStoredCheckpointV1, Field: ImageCompleteFieldArchiveBodyCountV1}
		logicalMDBXAssert(t, isDeferrableUnfinishedHistory(good), "deferrable true")
		for _, bad := range []*ImageCompleteErrorV1{
			{Kind: ImageCompleteFailureContradictionV1, Source: ImageCompleteSourceStoredCheckpointV1, Field: ImageCompleteFieldArchiveBodyCountV1},
			{Kind: ImageCompleteFailureUnfinishedHistoryV1, Source: ImageCompleteSourceTerminalSummaryV1, Field: ImageCompleteFieldArchiveBodyCountV1},
			{Kind: ImageCompleteFailureUnfinishedHistoryV1, Source: ImageCompleteSourceStoredCheckpointV1, Field: ImageCompleteFieldLogicalBytesV1},
			{Kind: ImageCompleteFailureUnfinishedHistoryV1, Source: ImageCompleteSourceStoredCheckpointV1, Field: ImageCompleteFieldArchiveBodyCountV1, Role: ImageSeedRoleCurrentV1},
			{Kind: ImageCompleteFailureUnfinishedHistoryV1, Source: ImageCompleteSourceStoredCheckpointV1, Field: ImageCompleteFieldArchiveBodyCountV1, Cause: errHistoryTestStop},
		} {
			logicalMDBXAssert(t, !isDeferrableUnfinishedHistory(bad), "deferrable admitted %+v", bad)
		}
	})

	t.Run("input_snapshot_isolation", func(t *testing.T) {
		w := newHistoryTerminalWorld(t, 0x59, 6, mdbx.StorageProfilePrunedV1, false, true, ImageReplacementEconomyV1)
		var captured *ImageCompletePlanInputV1
		ctxMutated, mutated := false, false
		ctx := mutatingErrCtx{Context: context.Background(), onErr: func() {
			if !ctxMutated && captured != nil {
				captured.Reader, captured.Account, captured.Grant, captured.Source = nil, nil, nil, nil
				captured.Attempt, captured.OpeningConfig, captured.DatabaseID, captured.Limits, captured.ExpectedOriginal = nil, mdbx.ConfigV1{}, [32]byte{}, ImageCompleteHistoryLimitsV1{}, ImageCompleteExpectedOriginalV1{}
				ctxMutated = true
			}
		}}
		// First ctx.Err() mutates *in before withHold; first clock tick mutates cloned OuterIntent and TerminalSummary before authority validation.
		grant := NewImageCompleteHistoryGrantWithClockV1(historyFixedDeadline, historyGenerousBudget(), func() time.Time {
			if !mutated && captured != nil {
				logicalMDBXAssert(t, captured.OuterIntent != nil && captured.TerminalSummary.LastKey != nil && captured.TerminalSummary.Top.Node != nil && len(captured.TerminalSummary.Frontier.Levels) > 0 && captured.TerminalSummary.AfterBaseSupply != nil, "snapshot isolation preconditions")
				captured.OuterIntent.Context.ReleasePinDigest[0] ^= 0xff
				captured.TerminalSummary.LogicalBytes = 999
				captured.TerminalSummary.LastKey[0] ^= 0xff
				captured.TerminalSummary.Top.Node.Depth ^= 1
				captured.TerminalSummary.Frontier.Levels[0].Depth ^= 1
				captured.TerminalSummary.AfterBaseSupply.SetInt64(0)
				mutated = true
			}
			return historyFixedNow
		})
		w.runInPlanner(t, ctx, uint64(130), newHistoryTestSource(130, w.hpath.facts), grant, historyOneRowLimits(), func(in *ImageCompletePlanInputV1) { captured = in }, func(rd *mdbx.Reader, acc *mdbx.OperationAccount, r historyRunResult) {
			logicalMDBXAssert(t, r.err == nil && r.cov.IsValid() && r.cov.MatchesScope(uint64(130), rd, acc, grant, 130) && r.cov.Expire(), "snapshot isolation failed: %+v %v", r.fail, r.err)
		})
		logicalMDBXAssert(t, ctxMutated && mutated, "snapshot isolation callbacks did not run: ctx=%v clock=%v", ctxMutated, mutated)
	})
}
