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

func TestHashesAfterLocators_Full(t *testing.T) {
	bs, _, _ := setupBlockStoreForP2P(t, 5)

	// Get genesis hash as locator
	genesisHash, exists, err := bs.CanonicalHash(0)
	if err != nil || !exists {
		t.Fatalf("CanonicalHash(0): err=%v exists=%v", err, exists)
	}

	hashes, err := bs.HashesAfterLocators([][32]byte{genesisHash}, [32]byte{}, 100)
	if err != nil {
		t.Fatalf("HashesAfterLocators: %v", err)
	}
	// Should return hashes from height 1 onwards
	if len(hashes) == 0 {
		t.Fatal("expected non-empty hashes")
	}
	// First hash should be height 1
	h1, exists, err := bs.CanonicalHash(1)
	if err != nil || !exists {
		t.Fatalf("CanonicalHash(1): err=%v exists=%v", err, exists)
	}
	if hashes[0] != h1 {
		t.Fatalf("first hash should be height 1")
	}
}

func TestHashesAfterLocators_NoLocatorMatch(t *testing.T) {
	bs, _, _ := setupBlockStoreForP2P(t, 3)

	var unknown [32]byte
	unknown[0] = 0xFF
	hashes, err := bs.HashesAfterLocators([][32]byte{unknown}, [32]byte{}, 100)
	if err != nil {
		t.Fatalf("HashesAfterLocators: %v", err)
	}
	// When no locator matches, should start from height 0
	if len(hashes) == 0 {
		t.Fatal("expected hashes from height 0")
	}
}

func TestHashesAfterLocators_WithStopHash(t *testing.T) {
	bs, _, _ := setupBlockStoreForP2P(t, 5)

	genesisHash, _, _ := bs.CanonicalHash(0)
	stopHash, _, _ := bs.CanonicalHash(2)

	hashes, err := bs.HashesAfterLocators([][32]byte{genesisHash}, stopHash, 100)
	if err != nil {
		t.Fatalf("HashesAfterLocators: %v", err)
	}
	// Should stop at stopHash
	if len(hashes) == 0 {
		t.Fatal("expected non-empty hashes")
	}
	if hashes[len(hashes)-1] != stopHash {
		t.Fatal("last hash should be the stop hash")
	}
}

func TestHashesAfterLocators_WithLimit(t *testing.T) {
	bs, _, _ := setupBlockStoreForP2P(t, 5)

	genesisHash, _, _ := bs.CanonicalHash(0)
	hashes, err := bs.HashesAfterLocators([][32]byte{genesisHash}, [32]byte{}, 2)
	if err != nil {
		t.Fatalf("HashesAfterLocators: %v", err)
	}
	if len(hashes) != 2 {
		t.Fatalf("expected 2 hashes, got %d", len(hashes))
	}
}

func TestHashesAfterLocators_NilBlockStore(t *testing.T) {
	var bs *BlockStore
	_, err := bs.HashesAfterLocators(nil, [32]byte{}, 10)
	if err == nil {
		t.Fatal("expected error for nil blockstore")
	}
}

func TestHashesAfterLocators_EmptyLocators(t *testing.T) {
	bs, _, _ := setupBlockStoreForP2P(t, 3)

	hashes, err := bs.HashesAfterLocators(nil, [32]byte{}, 100)
	if err != nil {
		t.Fatalf("HashesAfterLocators: %v", err)
	}
	// Empty locators → start from 0
	if len(hashes) == 0 {
		t.Fatal("expected hashes")
	}
}

func TestHashesAfterLocators_ConcurrentReorgCoherence(t *testing.T) {
	store := mustCreateBlockStore(t, filepath.Join(t.TempDir(), "blockstore"))
	genesisHash, _ := mustPutBlock(t, store, 0, 0x40, 1, []byte("g0"))
	alphaOne, _ := mustPutBlock(t, store, 1, 0x41, 2, []byte("a1"))
	alphaTwo, _ := mustPutBlock(t, store, 2, 0x42, 3, []byte("a2"))
	alphaThree, _ := mustPutBlock(t, store, 3, 0x43, 4, []byte("a3"))
	betaOne, _ := mustPutBlock(t, store, 1, 0x51, 5, []byte("b1"))
	betaTwo, _ := mustPutBlock(t, store, 2, 0x52, 6, []byte("b2"))
	betaThree, _ := mustPutBlock(t, store, 3, 0x53, 7, []byte("b3"))

	branchAlpha := []string{
		hex.EncodeToString(genesisHash[:]),
		hex.EncodeToString(alphaOne[:]),
		hex.EncodeToString(alphaTwo[:]),
		hex.EncodeToString(alphaThree[:]),
	}
	branchBeta := []string{
		hex.EncodeToString(genesisHash[:]),
		hex.EncodeToString(betaOne[:]),
		hex.EncodeToString(betaTwo[:]),
		hex.EncodeToString(betaThree[:]),
	}
	wantAlpha := [][32]byte{alphaOne, alphaTwo, alphaThree}
	wantBeta := [][32]byte{betaOne, betaTwo, betaThree}

	if err := store.RestoreCanonicalIndex(branchAlpha); err != nil {
		t.Fatalf("RestoreCanonicalIndex(initial): %v", err)
	}

	stop := make(chan struct{})
	firstChecked := make(chan struct{})
	var firstCheckedOnce sync.Once
	markChecked := func() { firstCheckedOnce.Do(func() { close(firstChecked) }) }
	errCh := make(chan error, 8)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(stop)
		for i := 0; i < 150; i++ {
			target := branchBeta
			if i%2 == 1 {
				target = branchAlpha
			}
			if err := store.RestoreCanonicalIndex(target); err != nil {
				errCh <- fmt.Errorf("RestoreCanonicalIndex(%d): %w", i, err)
				return
			}
		}
		<-firstChecked
	}()

	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer markChecked()
			locators := [][32]byte{genesisHash}
			for {
				select {
				case <-stop:
					return
				default:
				}
				got, err := store.HashesAfterLocators(locators, [32]byte{}, 10)
				if err != nil {
					markChecked()
					errCh <- fmt.Errorf("HashesAfterLocators: %w", err)
					return
				}
				if !slices.Equal(got, wantAlpha) && !slices.Equal(got, wantBeta) {
					markChecked()
					errCh <- fmt.Errorf("mixed branch page: %x", got)
					return
				}
				markChecked()
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatal(err)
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
		branchAlpha := []string{
			hex.EncodeToString(genesisHash[:]),
			hex.EncodeToString(alphaOne[:]),
			hex.EncodeToString(alphaTwo[:]),
		}
		branchBeta := []string{
			hex.EncodeToString(genesisHash[:]),
			hex.EncodeToString(betaOne[:]),
			hex.EncodeToString(betaTwo[:]),
		}
		if err := store.RestoreCanonicalIndex(branchAlpha); err != nil {
			t.Fatalf("RestoreCanonicalIndex(alpha): %v", err)
		}

		writerDone := make(chan error, 1)
		err := store.WithCanonicalSnapshot(func(snap *CanonicalSnapshot) error {
			h1, ok, err := snap.HashAt(1)
			if err != nil || !ok || h1 != alphaOne {
				t.Fatalf("HashAt(1)=(%x,%v,%v), want %x", h1, ok, err, alphaOne)
			}
			go func() {
				writerDone <- store.RestoreCanonicalIndex(branchBeta)
			}()
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				if !store.stateMu.TryRLock() {
					break
				}
				store.stateMu.RUnlock()
				runtime.Gosched()
			}
			if store.stateMu.TryRLock() {
				store.stateMu.RUnlock()
				t.Fatal("writer did not block on stateMu.Lock during active snapshot")
			}
			select {
			case wErr := <-writerDone:
				t.Fatalf("writer completed before snapshot released: %v", wErr)
			default:
			}
			h2, ok, err := snap.HashAt(2)
			if err != nil || !ok || h2 != alphaTwo {
				t.Fatalf("HashAt(2)=(%x,%v,%v), want %x", h2, ok, err, alphaTwo)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("WithCanonicalSnapshot: %v", err)
		}
		if wErr := <-writerDone; wErr != nil {
			t.Fatalf("RestoreCanonicalIndex(beta): %v", wErr)
		}
		after, err := store.HashesAfterLocators([][32]byte{genesisHash}, [32]byte{}, 10)
		if err != nil {
			t.Fatalf("HashesAfterLocators(after reorg): %v", err)
		}
		if !slices.Equal(after, [][32]byte{betaOne, betaTwo}) {
			t.Fatalf("post-reorg hashes=%x, want beta branch", after)
		}
	})

	t.Run("stale cache resolves without lock upgrade", func(t *testing.T) {
		store := mustCreateBlockStore(t, filepath.Join(t.TempDir(), "blockstore"))
		genesisHash, _ := mustPutBlock(t, store, 0, 0x70, 1, []byte("g0"))
		oneHash, _ := mustPutBlock(t, store, 1, 0x71, 2, []byte("b1"))
		twoHash, _ := mustPutBlock(t, store, 2, 0x72, 3, []byte("b2"))
		unknown := [32]byte{0xee}

		err := store.WithCanonicalSnapshot(func(snap *CanonicalSnapshot) error {
			if _, found, err := snap.LookupLocator(unknown); err != nil || found {
				t.Fatalf("clean miss LookupLocator(unknown)=(%v,%v)", found, err)
			}
			if snap.memo.byHash.Load() != nil {
				t.Fatal("clean miss should not allocate fallback index")
			}
			return nil
		})
		if err != nil {
			t.Fatalf("WithCanonicalSnapshot(clean miss): %v", err)
		}

		store.canonicalHeightByHash[twoHash] = 0
		err = store.WithCanonicalSnapshot(func(snap *CanonicalSnapshot) error {
			h, found, err := snap.LookupLocator(twoHash)
			if err != nil || !found || h != 2 {
				t.Fatalf("equal-len stale LookupLocator(twoHash)=(%d,%v,%v), want (2,true,nil)", h, found, err)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("WithCanonicalSnapshot(equal-len stale): %v", err)
		}

		store.canonicalHeightByHash[unknown] = 99
		err = store.WithCanonicalSnapshot(func(snap *CanonicalSnapshot) error {
			if _, found, err := snap.LookupLocator(unknown); err != nil || found {
				t.Fatalf("LookupLocator(unknown)=(%v,%v), want (false,nil)", found, err)
			}
			h, found, err := snap.LookupLocator(oneHash)
			if err != nil || !found || h != 1 {
				t.Fatalf("LookupLocator(oneHash)=(%d,%v,%v), want (1,true,nil)", h, found, err)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("WithCanonicalSnapshot: %v", err)
		}
		if store.canonicalHeightByHash[twoHash] != 0 {
			t.Fatalf("canonicalHeightByHash mutated under RLock: got %d, want 0", store.canonicalHeightByHash[twoHash])
		}
		got, err := store.HashesAfterLocators([][32]byte{oneHash, genesisHash}, [32]byte{}, math.MaxUint64)
		if err != nil || !slices.Equal(got, [][32]byte{twoHash}) {
			t.Fatalf("HashesAfterLocators=(%x,%v), want [%x]", got, err, twoHash)
		}

		delete(store.canonicalHeightByHash, unknown)
		delete(store.canonicalHeightByHash, twoHash)
		if got, err := store.HashesAfterLocators([][32]byte{twoHash}, [32]byte{}, 10); err != nil || len(got) != 0 {
			t.Fatalf("incomplete cache LookupLocator(twoHash)=(%x,%v), want empty", got, err)
		}
	})

	t.Run("unwind and return expire snapshot and shallow copies", func(t *testing.T) {
		store := mustCreateBlockStore(t, filepath.Join(t.TempDir(), "blockstore"))
		genesisHash, _ := mustPutBlock(t, store, 0, 0x74, 1, []byte("g0"))

		var returnedSnap *CanonicalSnapshot
		var returnedCopy CanonicalSnapshot
		if err := store.WithCanonicalSnapshot(func(snap *CanonicalSnapshot) error {
			returnedCopy = *snap
			returnedSnap = snap
			if !snap.HasTip() {
				t.Fatal("expected HasTip true inside normal callback")
			}
			return nil
		}); err != nil {
			t.Fatalf("WithCanonicalSnapshot(normal): %v", err)
		}
		assertSnapshotClosed(t, returnedSnap, genesisHash)
		assertSnapshotClosed(t, &returnedCopy, genesisHash)

		sentinel := errors.New("snapshot callback error")
		var erroredSnap *CanonicalSnapshot
		var erroredCopy CanonicalSnapshot
		if err := store.WithCanonicalSnapshot(func(snap *CanonicalSnapshot) error {
			erroredCopy = *snap
			erroredSnap = snap
			if !snap.HasTip() {
				t.Fatal("expected HasTip true inside error callback")
			}
			return sentinel
		}); !errors.Is(err, sentinel) {
			t.Fatalf("WithCanonicalSnapshot(err)=%v, want %v", err, sentinel)
		}
		assertSnapshotClosed(t, erroredSnap, genesisHash)
		assertSnapshotClosed(t, &erroredCopy, genesisHash)

		var leaked *CanonicalSnapshot
		var leakedCopy CanonicalSnapshot
		var recovered any
		func() {
			defer func() { recovered = recover() }()
			_ = store.WithCanonicalSnapshot(func(snap *CanonicalSnapshot) error {
				leakedCopy = *snap
				leaked = snap
				if !snap.HasTip() {
					t.Fatal("expected HasTip true inside callback")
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
		assertSnapshotClosed(t, leaked, genesisHash)
		assertSnapshotClosed(t, &leakedCopy, genesisHash)

		var overwriteSnap *CanonicalSnapshot
		var overwriteCopy CanonicalSnapshot
		if err := store.WithCanonicalSnapshot(func(snap *CanonicalSnapshot) error {
			overwriteCopy = *snap
			overwriteSnap = snap
			*snap = CanonicalSnapshot{}
			return nil
		}); err != nil {
			t.Fatalf("WithCanonicalSnapshot(overwrite): %v", err)
		}
		if err := store.RestoreCanonicalIndex([]string{hex.EncodeToString(genesisHash[:])}); err != nil {
			t.Fatalf("RestoreCanonicalIndex after overwrite: %v", err)
		}
		assertSnapshotClosed(t, overwriteSnap, genesisHash)
		assertSnapshotClosed(t, &overwriteCopy, genesisHash)
	})

	t.Run("concurrent lookup memoization with nil cache", func(t *testing.T) {
		store := mustCreateBlockStore(t, filepath.Join(t.TempDir(), "blockstore"))
		genesisHash, _ := mustPutBlock(t, store, 0, 0x75, 1, []byte("g0"))
		oneHash, _ := mustPutBlock(t, store, 1, 0x76, 2, []byte("b1"))
		twoHash, _ := mustPutBlock(t, store, 2, 0x77, 3, []byte("b2"))
		unknown := [32]byte{0xdd}
		store.canonicalHeightByHash = nil

		type probe struct {
			hash  [32]byte
			wantH uint64
			found bool
		}
		probes := []probe{
			{hash: genesisHash, wantH: 0, found: true},
			{hash: oneHash, wantH: 1, found: true},
			{hash: twoHash, wantH: 2, found: true},
			{hash: unknown, wantH: 0, found: false},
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
		if hashes, err := store.HashesAfterLocators(nil, [32]byte{}, 10); err != nil || len(hashes) != 0 {
			t.Fatalf("empty store HashesAfterLocators=(%x,%v), want empty", hashes, err)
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
		if got, err := store.HashesAfterLocators([][32]byte{oneHash, genesisHash}, [32]byte{}, 10); err != nil || len(got) != 0 {
			t.Fatalf("tip-first locator fell through: got=%x err=%v", got, err)
		}
		store.index.Canonical[0] = "zz"
		if _, err := store.HashesAfterLocators([][32]byte{{0x99}}, [32]byte{}, 10); err == nil {
			t.Fatal("expected malformed canonical hex error")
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
