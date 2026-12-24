package node

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/consensus"
)

func setupBlockStoreForP2P(t *testing.T, blockCount int) (*BlockStore, *SyncEngine, *ChainState) {
	t.Helper()
	dir := t.TempDir()
	bs, err := CreateBlockStore(BlockStorePath(dir))
	if err != nil {
		t.Fatalf("CreateBlockStore: %v", err)
	}
	cs := NewChainState()
	target := consensus.POW_LIMIT
	syncCfg := DefaultSyncConfig(&target, DevnetGenesisChainID(), ChainStatePath(dir))
	se, err := NewSyncEngine(cs, bs, syncCfg)
	if err != nil {
		t.Fatalf("NewSyncEngine: %v", err)
	}

	// Apply genesis
	if blockCount > 0 {
		if _, err := se.ApplyBlock(DevnetGenesisBlockBytes(), nil); err != nil {
			t.Fatalf("ApplyBlock(genesis): %v", err)
		}
	}
	// Mine additional blocks
	for i := 1; i < blockCount; i++ {
		minerCfg := DefaultMinerConfig()
		ts := uint64(1_777_000_000 + i)
		minerCfg.TimestampSource = func() uint64 { return ts }
		miner, err := NewMiner(cs, bs, se, minerCfg)
		if err != nil {
			t.Fatalf("NewMiner: %v", err)
		}
		if _, err := miner.MineOne(context.Background(), nil); err != nil {
			t.Fatalf("MineOne(block %d): %v", i, err)
		}
	}
	return bs, se, cs
}

func TestFindCanonicalHeight_Found(t *testing.T) {
	bs, _, _ := setupBlockStoreForP2P(t, 3)

	tipHeight, tipHash, ok, err := bs.Tip()
	if err != nil || !ok {
		t.Fatalf("Tip: err=%v ok=%v", err, ok)
	}

	height, found, err := bs.FindCanonicalHeight(tipHash)
	if err != nil {
		t.Fatalf("FindCanonicalHeight: %v", err)
	}
	if !found {
		t.Fatal("expected to find tip hash in canonical chain")
	}
	if height != tipHeight {
		t.Fatalf("height=%d, want %d", height, tipHeight)
	}
}

func TestFindCanonicalHeight_NotFound(t *testing.T) {
	bs, _, _ := setupBlockStoreForP2P(t, 2)

	var unknown [32]byte
	unknown[0] = 0xFF
	_, found, err := bs.FindCanonicalHeight(unknown)
	if err != nil {
		t.Fatalf("FindCanonicalHeight: %v", err)
	}
	if found {
		t.Fatal("should not find unknown hash")
	}
}

func TestFindCanonicalHeight_NilBlockStore(t *testing.T) {
	var bs *BlockStore
	_, _, err := bs.FindCanonicalHeight([32]byte{})
	if err == nil {
		t.Fatal("expected error for nil blockstore")
	}
}

func TestFindCanonicalHeight_ReorgRebuildsCache(t *testing.T) {
	store := mustCreateBlockStore(t, filepath.Join(t.TempDir(), "blockstore"))
	hash0, _ := mustPutBlock(t, store, 0, 0x10, 1, []byte("b0"))
	hash1a, _ := mustPutBlock(t, store, 1, 0x11, 2, []byte("b1a"))
	hash1b, _ := mustPutBlock(t, store, 1, 0x12, 3, []byte("b1b"))

	height, found, err := store.FindCanonicalHeight(hash1a)
	if err != nil {
		t.Fatalf("FindCanonicalHeight(first branch): %v", err)
	}
	if found {
		t.Fatalf("old branch should not remain canonical, got height=%d", height)
	}

	height, found, err = store.FindCanonicalHeight(hash1b)
	if err != nil {
		t.Fatalf("FindCanonicalHeight(reorg tip): %v", err)
	}
	if !found || height != 1 {
		t.Fatalf("reorg tip=(found=%v,height=%d), want true,1", found, height)
	}

	height, found, err = store.FindCanonicalHeight(hash0)
	if err != nil {
		t.Fatalf("FindCanonicalHeight(genesis): %v", err)
	}
	if !found || height != 0 {
		t.Fatalf("genesis=(found=%v,height=%d), want true,0", found, height)
	}
}

func TestFindCanonicalHeight_UsesCachedHeightAndRepairsStaleIndex(t *testing.T) {
	store := mustCreateBlockStore(t, filepath.Join(t.TempDir(), "blockstore"))
	_, _ = mustPutBlock(t, store, 0, 0x20, 1, []byte("b0"))
	hash1, _ := mustPutBlock(t, store, 1, 0x21, 2, []byte("b1"))

	height, found, err := store.FindCanonicalHeight(hash1)
	if err != nil {
		t.Fatalf("FindCanonicalHeight(initial): %v", err)
	}
	if !found || height != 1 {
		t.Fatalf("initial=(found=%v,height=%d), want true,1", found, height)
	}

	store.canonicalHeightByHash[hash1] = 0

	height, found, err = store.FindCanonicalHeight(hash1)
	if err != nil {
		t.Fatalf("FindCanonicalHeight(stale cache): %v", err)
	}
	if !found || height != 1 {
		t.Fatalf("stale cache=(found=%v,height=%d), want true,1", found, height)
	}

	height, found, err = store.FindCanonicalHeight(hash1)
	if err != nil {
		t.Fatalf("FindCanonicalHeight(cached hit): %v", err)
	}
	if !found || height != 1 {
		t.Fatalf("cached hit=(found=%v,height=%d), want true,1", found, height)
	}
}

func TestFindCanonicalHeight_PreservesCanonicalHashParsingSemantics(t *testing.T) {
	store := mustCreateBlockStore(t, filepath.Join(t.TempDir(), "blockstore"))
	hash0, _ := mustPutBlock(t, store, 0, 0x30, 1, []byte("b0"))

	store.index.Canonical[0] = strings.ToUpper(hex.EncodeToString(hash0[:]))
	height, found, err := store.FindCanonicalHeight(hash0)
	if err != nil {
		t.Fatalf("FindCanonicalHeight(mixed-case): %v", err)
	}
	if !found || height != 0 {
		t.Fatalf("mixed-case=(found=%v,height=%d), want true,0", found, height)
	}

	store.index.Canonical[0] = "zz"
	store.canonicalHeightByHash[hash0] = 0
	if _, _, err := store.FindCanonicalHeight(hash0); err == nil {
		t.Fatalf("expected malformed canonical entry error")
	}
}

func TestLocatorHashes_WithBlocks(t *testing.T) {
	bs, _, _ := setupBlockStoreForP2P(t, 5)

	locators, err := bs.LocatorHashes(10)
	if err != nil {
		t.Fatalf("LocatorHashes: %v", err)
	}
	if len(locators) == 0 {
		t.Fatal("expected non-empty locators")
	}
	// First locator should be the tip
	tipHeight, tipHash, ok, err := bs.Tip()
	if err != nil || !ok {
		t.Fatalf("Tip: err=%v ok=%v", err, ok)
	}
	if locators[0] != tipHash {
		t.Fatalf("first locator should be tip hash at height %d", tipHeight)
	}
}

func TestLocatorHashes_DefaultLimit(t *testing.T) {
	bs, _, _ := setupBlockStoreForP2P(t, 2)

	locators, err := bs.LocatorHashes(0) // should default to 32
	if err != nil {
		t.Fatalf("LocatorHashes: %v", err)
	}
	if len(locators) == 0 {
		t.Fatal("expected non-empty locators")
	}
}

func TestLocatorHashes_NilBlockStore(t *testing.T) {
	var bs *BlockStore
	_, err := bs.LocatorHashes(10)
	if err == nil {
		t.Fatal("expected error for nil blockstore")
	}
}

func snapshotCanonicalHashes(store *BlockStore, locators [][32]byte, stopHash [32]byte, limit uint64) ([][32]byte, error) {
	var out [][32]byte
	err := store.WithCanonicalSnapshot(func(snap *CanonicalSnapshot) error {
		if !snap.HasTip() {
			return nil
		}
		tipHeight := snap.TipHeight()
		startHeight := uint64(0)
		for _, locator := range locators {
			matchHeight, found, err := snap.LookupLocator(locator)
			if err != nil {
				return err
			}
			if found {
				if matchHeight >= tipHeight {
					return nil
				}
				startHeight = matchHeight + 1
				break
			}
		}
		var zero [32]byte
		for h := startHeight; ; h++ {
			hash, ok, err := snap.HashAt(h)
			if err != nil {
				return err
			}
			if !ok {
				break
			}
			out = append(out, hash)
			if (stopHash != zero && hash == stopHash) || (limit > 0 && uint64(len(out)) >= limit) || h == tipHeight {
				break
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func canonicalHexList(hashes ...[32]byte) []string {
	out := make([]string, len(hashes))
	for i, h := range hashes {
		out[i] = hex.EncodeToString(h[:])
	}
	return out
}

func TestBlockStoreCanonicalSnapshot_ConcurrentReorgCoherence(t *testing.T) {
	store := mustCreateBlockStore(t, filepath.Join(t.TempDir(), "blockstore"))
	genesisHash, _ := mustPutBlock(t, store, 0, 0x40, 1, []byte("g0"))
	alphaOne, _ := mustPutBlock(t, store, 1, 0x41, 2, []byte("a1"))
	alphaTwo, _ := mustPutBlock(t, store, 2, 0x42, 3, []byte("a2"))
	alphaThree, _ := mustPutBlock(t, store, 3, 0x43, 4, []byte("a3"))
	betaOne, _ := mustPutBlock(t, store, 1, 0x51, 5, []byte("b1"))
	betaTwo, _ := mustPutBlock(t, store, 2, 0x52, 6, []byte("b2"))
	betaThree, _ := mustPutBlock(t, store, 3, 0x53, 7, []byte("b3"))

	branchAlpha := canonicalHexList(genesisHash, alphaOne, alphaTwo, alphaThree)
	branchBeta := canonicalHexList(genesisHash, betaOne, betaTwo, betaThree)
	if err := store.RestoreCanonicalIndex(branchAlpha); err != nil {
		t.Fatalf("RestoreCanonicalIndex(initial): %v", err)
	}

	type querySpec struct {
		name              string
		locators          [][32]byte
		wantAlpha         [][32]byte
		wantBeta          [][32]byte
		sawAlpha, sawBeta atomic.Bool
	}
	queries := []*querySpec{
		{name: "genesis", locators: [][32]byte{genesisHash}, wantAlpha: [][32]byte{alphaOne, alphaTwo, alphaThree}, wantBeta: [][32]byte{betaOne, betaTwo, betaThree}},
		{name: "alpha1_genesis", locators: [][32]byte{alphaOne, genesisHash}, wantAlpha: [][32]byte{alphaTwo, alphaThree}, wantBeta: [][32]byte{betaOne, betaTwo, betaThree}},
		{name: "beta1_genesis", locators: [][32]byte{betaOne, genesisHash}, wantAlpha: [][32]byte{alphaOne, alphaTwo, alphaThree}, wantBeta: [][32]byte{betaTwo, betaThree}},
	}

	stop := make(chan struct{})
	errCh := make(chan error, 16)
	var wg sync.WaitGroup
	for _, q := range queries {
		for r := 0; r < 2; r++ {
			spec := q
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-stop:
						return
					default:
					}
					got, err := snapshotCanonicalHashes(store, spec.locators, [32]byte{}, 10)
					if err != nil {
						errCh <- fmt.Errorf("%s snapshot: %w", spec.name, err)
						return
					}
					switch {
					case slices.Equal(got, spec.wantAlpha):
						spec.sawAlpha.Store(true)
					case slices.Equal(got, spec.wantBeta):
						spec.sawBeta.Store(true)
					default:
						errCh <- fmt.Errorf("%s mixed branch page: %x", spec.name, got)
						return
					}
				}
			}()
		}
	}

	waitObserved := func(check func(*querySpec) bool, label string) {
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			select {
			case err := <-errCh:
				close(stop)
				wg.Wait()
				t.Fatalf("reader error while waiting for %s: %v", label, err)
			default:
			}
			ready := true
			for _, q := range queries {
				ready = ready && check(q)
			}
			if ready {
				return
			}
			runtime.Gosched()
		}
		close(stop)
		wg.Wait()
		t.Fatalf("timed out waiting for %s observations", label)
	}

	waitObserved(func(q *querySpec) bool { return q.sawAlpha.Load() }, "alpha")
	if err := store.RestoreCanonicalIndex(branchBeta); err != nil {
		close(stop)
		wg.Wait()
		t.Fatalf("RestoreCanonicalIndex(beta): %v", err)
	}
	waitObserved(func(q *querySpec) bool { return q.sawBeta.Load() }, "beta")

	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(stop)
		for i := 0; i < 150; i++ {
			target := branchAlpha
			if i%2 == 1 {
				target = branchBeta
			}
			if err := store.RestoreCanonicalIndex(target); err != nil {
				errCh <- fmt.Errorf("RestoreCanonicalIndex(%d): %w", i, err)
				return
			}
		}
	}()
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, q := range queries {
		if !q.sawAlpha.Load() || !q.sawBeta.Load() {
			t.Fatalf("%s missing observation: sawAlpha=%v sawBeta=%v", q.name, q.sawAlpha.Load(), q.sawBeta.Load())
		}
	}
}

func runSnapshotDrainProbe(store *BlockStore, wantHash [32]byte, next []string) error {
	stop := make(chan struct{})
	var stopOnce sync.Once
	closeStop := func() { stopOnce.Do(func() { close(stop) }) }
	defer closeStop()
	entered := make(chan struct{})
	errCh := make(chan error, 1)
	var wg sync.WaitGroup
	err := store.WithCanonicalSnapshot(func(snap *CanonicalSnapshot) error {
		copied := *snap
		var once sync.Once
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if err := probeSnapshotHeightOne(&copied, wantHash); err != nil {
					errCh <- err
					return
				}
				once.Do(func() { close(entered) })
			}
		}()
		select {
		case <-entered:
			return nil
		case err := <-errCh:
			return err
		}
	})
	if err != nil {
		closeStop()
		wg.Wait()
		return err
	}
	if err := store.RestoreCanonicalIndex(next); err != nil {
		closeStop()
		wg.Wait()
		return err
	}
	closeStop()
	wg.Wait()
	select {
	case err := <-errCh:
		return err
	default:
		return nil
	}
}

func probeSnapshotHeightOne(snap *CanonicalSnapshot, wantHash [32]byte) error {
	_ = snap.HasTip()
	_ = snap.TipHeight()
	h, found, err := snap.HashAt(1)
	if err != nil {
		if !errors.Is(err, errExpiredCanonicalSnapshot) {
			return err
		}
	} else if !found || h != wantHash {
		return fmt.Errorf("HashAt(1)=(%x,%v), want %x", h, found, wantHash)
	}
	locH, locFound, err := snap.LookupLocator(wantHash)
	if err != nil {
		if !errors.Is(err, errExpiredCanonicalSnapshot) {
			return err
		}
	} else if !locFound || locH != 1 {
		return fmt.Errorf("LookupLocator=(%d,%v), want 1", locH, locFound)
	}
	return nil
}

func TestBlockStoreCanonicalSnapshot_ReturnBoundaryDrain(t *testing.T) {
	store := mustCreateBlockStore(t, filepath.Join(t.TempDir(), "blockstore"))
	genesisHash, _ := mustPutBlock(t, store, 0, 0x80, 1, []byte("g0"))
	alphaOne, _ := mustPutBlock(t, store, 1, 0x81, 2, []byte("a1"))
	betaOne, _ := mustPutBlock(t, store, 1, 0x82, 3, []byte("b1"))
	branchAlpha := canonicalHexList(genesisHash, alphaOne)
	branchBeta := canonicalHexList(genesisHash, betaOne)

	for round := 0; round < 32; round++ {
		target, next, wantHash := branchAlpha, branchBeta, alphaOne
		if round%2 == 1 {
			target, next, wantHash = branchBeta, branchAlpha, betaOne
		}
		if err := store.RestoreCanonicalIndex(target); err != nil {
			t.Fatalf("RestoreCanonicalIndex(round=%d): %v", round, err)
		}
		if err := runSnapshotDrainProbe(store, wantHash, next); err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
	}
}

// restoreStallLimit bounds the waits on a concurrentRestore and the snapshot reads made
// while it is queued. It is far above the cost of one index save, so it ends a stalled run
// and not a slow one.
const restoreStallLimit = time.Minute

// concurrentRestore is one RestoreCanonicalIndex call on its own goroutine. err is
// readable once done is closed.
type concurrentRestore struct {
	done chan struct{}
	err  error
}

// startConcurrentRestore checks that stateMu admits another reader, then starts the restore
// and joins it at the latest in test cleanup.
func startConcurrentRestore(t *testing.T, store *BlockStore, canonical []string) *concurrentRestore {
	t.Helper()
	if !store.stateMu.TryRLock() {
		t.Fatal("stateMu refused a reader before the restore started")
	}
	store.stateMu.RUnlock()
	r := &concurrentRestore{done: make(chan struct{})}
	t.Cleanup(func() { r.join(t) })
	go func() {
		defer close(r.done)
		r.err = store.RestoreCanonicalIndex(canonical)
	}()
	return r
}

func (r *concurrentRestore) join(t *testing.T) {
	t.Helper()
	select {
	case <-r.done:
	case <-time.After(restoreStallLimit):
		t.Fatal("restore did not finish after the snapshot ended")
	}
}

func (r *concurrentRestore) requirePending(t *testing.T) {
	t.Helper()
	select {
	case <-r.done:
		t.Fatalf("restore finished during the active snapshot: err=%v", r.err)
	default:
	}
}

// waitQueued returns once stateMu refuses new readers. It admitted one before the restore
// started and the caller still holds the snapshot read lock, so the restore is waiting.
func (r *concurrentRestore) waitQueued(t *testing.T, store *BlockStore) {
	t.Helper()
	for deadline := time.Now().Add(restoreStallLimit); store.stateMu.TryRLock(); runtime.Gosched() {
		store.stateMu.RUnlock()
		r.requirePending(t)
		if time.Now().After(deadline) {
			t.Fatal("restore did not wait on stateMu.Lock during the active snapshot")
		}
	}
}

// requireSnapshotLocators checks the tip height and the locator heights of branch, the
// hashes above genesis.
func requireSnapshotLocators(t *testing.T, snap *CanonicalSnapshot, branch [][32]byte) {
	t.Helper()
	if got, want := snap.TipHeight(), uint64(len(branch)); !snap.HasTip() || got != want {
		t.Fatalf("HasTip=%v TipHeight=%d, want true and %d", snap.HasTip(), got, want)
	}
	height := uint64(0)
	for _, hash := range branch {
		height++
		if got, found, err := snap.LookupLocator(hash); err != nil || !found || got != height {
			t.Fatalf("LookupLocator(%x)=(%d,%v,%v), want height %d", hash, got, found, err, height)
		}
	}
}

func TestBlockStoreCanonicalSnapshotCoherence(t *testing.T) {
	t.Run("barrier blocks writer until single read lock finishes", func(t *testing.T) {
		store := mustCreateBlockStore(t, filepath.Join(t.TempDir(), "blockstore"))
		genesisHash, _ := mustPutBlock(t, store, 0, 0x60, 1, []byte("g0"))
		alphaOne, _ := mustPutBlock(t, store, 1, 0x61, 2, []byte("a1"))
		alphaTwo, _ := mustPutBlock(t, store, 2, 0x62, 3, []byte("a2"))
		betaOne, _ := mustPutBlock(t, store, 1, 0x63, 4, []byte("b1"))
		betaTwo, _ := mustPutBlock(t, store, 2, 0x64, 5, []byte("b2"))
		if err := store.RestoreCanonicalIndex(canonicalHexList(genesisHash, alphaOne, alphaTwo)); err != nil {
			t.Fatalf("RestoreCanonicalIndex(alpha): %v", err)
		}

		var restore *concurrentRestore
		err := store.WithCanonicalSnapshot(func(snap *CanonicalSnapshot) error {
			if store.stateMu.TryLock() {
				store.stateMu.Unlock()
				t.Fatal("stateMu not read-locked during snapshot")
			}
			restore = startConcurrentRestore(t, store, canonicalHexList(genesisHash, betaOne, betaTwo))
			restore.waitQueued(t, store)
			restore.requirePending(t)
			// A read that takes stateMu again blocks behind the restore and keeps the snapshot
			// from unwinding, so only a panic outside this goroutine can end the run.
			defer time.AfterFunc(restoreStallLimit, func() {
				panic("snapshot read blocked behind the queued restore")
			}).Stop()
			if h1, ok, err := snap.HashAt(1); err != nil || !ok || h1 != alphaOne {
				t.Fatalf("HashAt(1)=(%x,%v,%v), want %x", h1, ok, err, alphaOne)
			}
			if h2, ok, err := snap.HashAt(2); err != nil || !ok || h2 != alphaTwo {
				t.Fatalf("HashAt(2)=(%x,%v,%v), want %x", h2, ok, err, alphaTwo)
			}
			requireSnapshotLocators(t, snap, [][32]byte{alphaOne, alphaTwo})
			restore.requirePending(t)
			return nil
		})
		if err != nil || restore == nil {
			t.Fatalf("WithCanonicalSnapshot: err=%v, callback ran=%v", err, restore != nil)
		}
		restore.join(t)
		if restore.err != nil {
			t.Fatalf("RestoreCanonicalIndex(beta): %v", restore.err)
		}
		if after, err := snapshotCanonicalHashes(store, [][32]byte{genesisHash}, [32]byte{}, 10); err != nil || !slices.Equal(after, [][32]byte{betaOne, betaTwo}) {
			t.Fatalf("post-reorg hashes=(%x,%v), want %x", after, err, [][32]byte{betaOne, betaTwo})
		}
	})

	t.Run("stale cache resolves without lock upgrade", func(t *testing.T) {
		store := mustCreateBlockStore(t, filepath.Join(t.TempDir(), "blockstore"))
		genesisHash, _ := mustPutBlock(t, store, 0, 0x70, 1, []byte("g0"))
		oneHash, _ := mustPutBlock(t, store, 1, 0x71, 2, []byte("b1"))
		twoHash, _ := mustPutBlock(t, store, 2, 0x72, 3, []byte("b2"))
		unknown := [32]byte{0xee}

		if err := store.WithCanonicalSnapshot(func(snap *CanonicalSnapshot) error {
			if _, found, err := snap.LookupLocator(unknown); err != nil || found || snap.memo.byHash.Load() != nil {
				t.Fatalf("clean miss=(%v,%v,memo=%v)", found, err, snap.memo.byHash.Load())
			}
			return nil
		}); err != nil {
			t.Fatalf("WithCanonicalSnapshot(clean miss): %v", err)
		}

		store.canonicalHeightByHash[twoHash] = 0
		if err := store.WithCanonicalSnapshot(func(snap *CanonicalSnapshot) error {
			if h, found, err := snap.LookupLocator(twoHash); err != nil || !found || h != 2 {
				t.Fatalf("equal-len stale=(%d,%v,%v), want (2,true,nil)", h, found, err)
			}
			return nil
		}); err != nil {
			t.Fatalf("WithCanonicalSnapshot(equal-len stale): %v", err)
		}

		store.canonicalHeightByHash[unknown] = uint64(len(store.index.Canonical))
		if err := store.WithCanonicalSnapshot(func(snap *CanonicalSnapshot) error {
			if _, found, err := snap.LookupLocator(unknown); err != nil || found {
				t.Fatalf("LookupLocator(unknown)=(%v,%v), want (false,nil)", found, err)
			}
			if h, found, err := snap.LookupLocator(oneHash); err != nil || !found || h != 1 {
				t.Fatalf("LookupLocator(oneHash)=(%d,%v,%v), want (1,true,nil)", h, found, err)
			}
			return nil
		}); err != nil {
			t.Fatalf("WithCanonicalSnapshot: %v", err)
		}
		if store.canonicalHeightByHash[twoHash] != 0 {
			t.Fatalf("canonicalHeightByHash mutated under RLock: got %d, want 0", store.canonicalHeightByHash[twoHash])
		}
		if got, err := snapshotCanonicalHashes(store, [][32]byte{oneHash, genesisHash}, [32]byte{}, math.MaxUint64); err != nil || !slices.Equal(got, [][32]byte{twoHash}) {
			t.Fatalf("snapshotCanonicalHashes=(%x,%v), want [%x]", got, err, twoHash)
		}
		delete(store.canonicalHeightByHash, unknown)
		delete(store.canonicalHeightByHash, twoHash)
		if got, err := snapshotCanonicalHashes(store, [][32]byte{twoHash}, [32]byte{}, 10); err != nil || len(got) != 0 {
			t.Fatalf("incomplete cache=(%x,%v), want empty", got, err)
		}
	})

	t.Run("unwind and return expire snapshot and shallow copies", func(t *testing.T) {
		store := mustCreateBlockStore(t, filepath.Join(t.TempDir(), "blockstore"))
		genesisHash, _ := mustPutBlock(t, store, 0, 0x74, 1, []byte("g0"))
		oneHash, _ := mustPutBlock(t, store, 1, 0x75, 2, []byte("b1"))
		sentinel := errors.New("snapshot callback error")
		for _, wantErr := range []error{nil, sentinel} {
			var snapRef *CanonicalSnapshot
			var snapCopy CanonicalSnapshot
			err := store.WithCanonicalSnapshot(func(snap *CanonicalSnapshot) error {
				snapCopy, snapRef = *snap, snap
				if !snap.HasTip() || snap.TipHeight() != 1 {
					t.Fatalf("open snapshot HasTip=%v TipHeight=%d, want true,1", snap.HasTip(), snap.TipHeight())
				}
				return wantErr
			})
			if !errors.Is(err, wantErr) {
				t.Fatalf("WithCanonicalSnapshot=%v, want %v", err, wantErr)
			}
			assertSnapshotClosed(t, snapRef, oneHash)
			assertSnapshotClosed(t, &snapCopy, oneHash)
		}

		var leaked *CanonicalSnapshot
		var leakedCopy CanonicalSnapshot
		var recovered any
		func() {
			defer func() { recovered = recover() }()
			_ = store.WithCanonicalSnapshot(func(snap *CanonicalSnapshot) error {
				leakedCopy, leaked = *snap, snap
				if !snap.HasTip() || snap.TipHeight() != 1 {
					t.Fatalf("open panic snapshot HasTip=%v TipHeight=%d, want true,1", snap.HasTip(), snap.TipHeight())
				}
				panic("snapshot callback panic")
			})
		}()
		if recovered != "snapshot callback panic" {
			t.Fatalf("recovered=%v, want callback panic", recovered)
		}
		if !store.stateMu.TryLock() {
			t.Fatal("stateMu remained locked after callback panic")
		}
		store.stateMu.Unlock()
		assertSnapshotClosed(t, leaked, oneHash)
		assertSnapshotClosed(t, &leakedCopy, oneHash)

		var overwriteSnap *CanonicalSnapshot
		var overwriteCopy CanonicalSnapshot
		if err := store.WithCanonicalSnapshot(func(snap *CanonicalSnapshot) error {
			overwriteCopy, overwriteSnap = *snap, snap
			*snap = CanonicalSnapshot{}
			return nil
		}); err != nil {
			t.Fatalf("WithCanonicalSnapshot(overwrite): %v", err)
		}
		if err := store.RestoreCanonicalIndex(canonicalHexList(genesisHash, oneHash)); err != nil {
			t.Fatalf("RestoreCanonicalIndex after overwrite: %v", err)
		}
		assertSnapshotClosed(t, overwriteSnap, oneHash)
		assertSnapshotClosed(t, &overwriteCopy, oneHash)
	})

	t.Run("concurrent lookup memoization with nil cache", func(t *testing.T) {
		store := mustCreateBlockStore(t, filepath.Join(t.TempDir(), "blockstore"))
		genesisHash, _ := mustPutBlock(t, store, 0, 0x75, 1, []byte("g0"))
		oneHash, _ := mustPutBlock(t, store, 1, 0x76, 2, []byte("b1"))
		twoHash, _ := mustPutBlock(t, store, 2, 0x77, 3, []byte("b2"))
		store.canonicalHeightByHash = nil
		probes := []struct {
			hash  [32]byte
			wantH uint64
			found bool
		}{
			{genesisHash, 0, true},
			{oneHash, 1, true},
			{twoHash, 2, true},
			{[32]byte{0xdd}, 0, false},
		}

		err := store.WithCanonicalSnapshot(func(snap *CanonicalSnapshot) error {
			copied := *snap
			start := make(chan struct{})
			errCh := make(chan error, 8)
			var wg sync.WaitGroup
			for g := 0; g < 6; g++ {
				target := snap
				if g%2 == 1 {
					target = &copied
				}
				wg.Add(1)
				go func(s *CanonicalSnapshot) {
					defer wg.Done()
					<-start
					for _, pr := range probes {
						h, found, err := s.LookupLocator(pr.hash)
						if err != nil {
							errCh <- err
							return
						}
						if found != pr.found || h != pr.wantH {
							errCh <- fmt.Errorf("LookupLocator(%x)=(%d,%v), want (%d,%v)", pr.hash, h, found, pr.wantH, pr.found)
							return
						}
					}
				}(target)
			}
			close(start)
			wg.Wait()
			close(errCh)
			for err := range errCh {
				if err != nil {
					t.Fatal(err)
				}
			}
			if snap.memo.byHash.Load() == nil || copied.memo != snap.memo {
				t.Fatal("expected shared fallback memo after concurrent lookup")
			}
			return nil
		})
		if err != nil {
			t.Fatalf("WithCanonicalSnapshot(concurrent memo): %v", err)
		}
		if store.canonicalHeightByHash != nil {
			t.Fatal("canonicalHeightByHash mutated under RLock")
		}
	})

	t.Run("nil empty and boundary snapshot cases", func(t *testing.T) {
		var nilStore *BlockStore
		if err := nilStore.WithCanonicalSnapshot(func(*CanonicalSnapshot) error { return nil }); err == nil {
			t.Fatal("expected error for nil blockstore")
		}
		store := mustCreateBlockStore(t, filepath.Join(t.TempDir(), "blockstore"))
		if err := store.WithCanonicalSnapshot(nil); err == nil {
			t.Fatal("expected error for nil callback")
		}
		assertSnapshotClosed(t, nil, [32]byte{})
		assertSnapshotClosed(t, &CanonicalSnapshot{bs: store}, [32]byte{})
		assertSnapshotClosed(t, &CanonicalSnapshot{bs: store, memo: &canonicalSnapshotMemo{}, closed: &atomic.Bool{}}, [32]byte{})
		if hashes, err := snapshotCanonicalHashes(store, nil, [32]byte{}, 10); err != nil || len(hashes) != 0 {
			t.Fatalf("empty store snapshotCanonicalHashes=(%x,%v), want empty", hashes, err)
		}
		err := store.WithCanonicalSnapshot(func(snap *CanonicalSnapshot) error {
			if snap.HasTip() || snap.TipHeight() != 0 {
				t.Fatalf("empty snapshot HasTip=%v TipHeight=%d", snap.HasTip(), snap.TipHeight())
			}
			if _, found, err := snap.LookupLocator([32]byte{0x01}); err != nil || found {
				t.Fatalf("empty snapshot LookupLocator=(%v,%v)", found, err)
			}
			if _, ok, err := snap.HashAt(0); err != nil || ok {
				t.Fatalf("empty snapshot HashAt(0)=(%v,%v)", ok, err)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("WithCanonicalSnapshot(empty): %v", err)
		}

		genesisHash, _ := mustPutBlock(t, store, 0, 0x76, 1, []byte("g0"))
		oneHash, _ := mustPutBlock(t, store, 1, 0x77, 2, []byte("b1"))
		twoHash, _ := mustPutBlock(t, store, 2, 0x78, 3, []byte("b2"))
		if got, err := snapshotCanonicalHashes(store, [][32]byte{oneHash, genesisHash}, twoHash, 10); err != nil || !slices.Equal(got, [][32]byte{twoHash}) {
			t.Fatalf("stopHash snapshot got=%x err=%v, want [%x]", got, err, twoHash)
		}
		if got, err := snapshotCanonicalHashes(store, [][32]byte{genesisHash}, [32]byte{}, 1); err != nil || !slices.Equal(got, [][32]byte{oneHash}) {
			t.Fatalf("limit snapshot got=%x err=%v, want [%x]", got, err, oneHash)
		}
		if got, err := snapshotCanonicalHashes(store, [][32]byte{twoHash, genesisHash}, [32]byte{}, 10); err != nil || len(got) != 0 {
			t.Fatalf("tip-first locator fell through: got=%x err=%v", got, err)
		}
		store.index.Canonical[0] = "zz"
		if _, err := snapshotCanonicalHashes(store, [][32]byte{genesisHash}, [32]byte{}, 10); err == nil {
			t.Fatal("expected malformed cached canonical hex error")
		}
		store.canonicalHeightByHash = nil
		if _, err := snapshotCanonicalHashes(store, [][32]byte{{0x99}}, [32]byte{}, 10); err == nil {
			t.Fatal("expected malformed index build hex error")
		}
	})
}

func assertSnapshotClosed(t *testing.T, snap *CanonicalSnapshot, probeHash [32]byte) {
	t.Helper()
	if snap.HasTip() || snap.TipHeight() != 0 {
		t.Fatalf("closed snapshot HasTip=%v TipHeight=%d", snap.HasTip(), snap.TipHeight())
	}
	if _, _, err := snap.LookupLocator(probeHash); !errors.Is(err, errExpiredCanonicalSnapshot) {
		t.Fatalf("closed LookupLocator err=%v, want %v", err, errExpiredCanonicalSnapshot)
	}
	if _, _, err := snap.HashAt(0); !errors.Is(err, errExpiredCanonicalSnapshot) {
		t.Fatalf("closed HashAt err=%v, want %v", err, errExpiredCanonicalSnapshot)
	}
}
