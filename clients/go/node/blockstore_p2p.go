package node

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
)

func (bs *BlockStore) FindCanonicalHeight(blockHash [32]byte) (uint64, bool, error) {
	if bs == nil {
		return 0, false, errors.New("nil blockstore")
	}
	return findCanonicalHeightWithRetry(bs, blockHash)
}

// findCanonicalHeightWithRetry runs the scan-validate-cache loop.
func findCanonicalHeightWithRetry(bs *BlockStore, blockHash [32]byte) (uint64, bool, error) {
	for {
		height, found, staleCache, err := bs.scanCanonicalHeight(blockHash)
		if err != nil {
			return 0, false, err
		}
		if !found {
			if staleCache {
				bs.dropCanonicalHeightCache(blockHash)
			}
			return 0, false, nil
		}
		current, err := bs.cacheCanonicalHeightIfCurrent(blockHash, height, staleCache)
		if err != nil {
			return 0, false, err
		}
		if current {
			return height, true, nil
		}
	}
}

func (bs *BlockStore) scanCanonicalHeight(blockHash [32]byte) (uint64, bool, bool, error) {
	bs.stateMu.RLock()
	defer bs.stateMu.RUnlock()

	if cachedHeight, ok := bs.canonicalHeightByHash[blockHash]; ok {
		if cachedHeight < uint64(len(bs.index.Canonical)) {
			hash, err := bs.canonicalHashAtLocked(cachedHeight)
			if err != nil {
				return 0, false, false, err
			}
			if hash == blockHash {
				return cachedHeight, true, false, nil
			}
		}
		return bs.scanCanonicalHeightFromIndexLocked(blockHash, true)
	}
	return bs.scanCanonicalHeightFromIndexLocked(blockHash, false)
}

func (bs *BlockStore) scanCanonicalHeightFromIndexLocked(blockHash [32]byte, staleCache bool) (uint64, bool, bool, error) {
	for idx := len(bs.index.Canonical); idx > 0; idx-- {
		height := uint64(idx - 1) // #nosec G115 -- idx > 0 in this loop, so idx-1 is non-negative.
		hash, err := bs.canonicalHashAtLocked(height)
		if err != nil {
			return 0, false, false, err
		}
		if hash == blockHash {
			return height, true, staleCache, nil
		}
	}
	return 0, false, staleCache, nil
}

func (bs *BlockStore) canonicalHashAtLocked(height uint64) ([32]byte, error) {
	return parseHex32(fmt.Sprintf("canonical[%d]", height), bs.index.Canonical[height])
}

func (bs *BlockStore) cacheCanonicalHeightIfCurrent(blockHash [32]byte, height uint64, staleCache bool) (bool, error) {
	bs.stateMu.Lock()
	defer bs.stateMu.Unlock()

	if height < uint64(len(bs.index.Canonical)) {
		hash, err := bs.canonicalHashAtLocked(height)
		if err != nil {
			return false, err
		}
		if hash == blockHash {
			bs.canonicalHeightByHash[blockHash] = height
			return true, nil
		}
	}
	if staleCache {
		delete(bs.canonicalHeightByHash, blockHash)
	}
	return false, nil
}

func (bs *BlockStore) dropCanonicalHeightCache(blockHash [32]byte) {
	bs.stateMu.Lock()
	defer bs.stateMu.Unlock()
	delete(bs.canonicalHeightByHash, blockHash)
}

func (bs *BlockStore) LocatorHashes(limit int) ([][32]byte, error) {
	limit, tipHeight, ok, err := bs.locatorStart(limit)
	if err != nil || !ok {
		return nil, err
	}
	return buildLocatorHashes(bs, limit, tipHeight)
}

func buildLocatorHashes(bs *BlockStore, limit int, tipHeight uint64) ([][32]byte, error) {
	out := make([][32]byte, 0, limit)
	step := uint64(1)
	for {
		var exists bool
		var err error
		out, exists, err = bs.appendCanonicalHashAt(out, tipHeight)
		if err != nil {
			return nil, err
		}
		if !exists || locatorHashComplete(len(out), limit, tipHeight) {
			break
		}
		tipHeight, step = previousLocatorHeight(tipHeight, step, len(out))
	}
	return out, nil
}

func (bs *BlockStore) locatorStart(limit int) (int, uint64, bool, error) {
	if bs == nil {
		return 0, 0, false, errors.New("nil blockstore")
	}
	if limit <= 0 {
		limit = 32
	}
	tipHeight, _, ok, err := bs.Tip()
	return limit, tipHeight, ok, err
}

func (bs *BlockStore) appendCanonicalHashAt(out [][32]byte, height uint64) ([][32]byte, bool, error) {
	hash, exists, err := bs.CanonicalHash(height)
	if err != nil || !exists {
		return out, exists, err
	}
	return append(out, hash), true, nil
}

func locatorHashComplete(appended int, limit int, height uint64) bool {
	return appended >= limit || height == 0
}

func previousLocatorHeight(height uint64, step uint64, appended int) (uint64, uint64) {
	if appended >= 10 {
		step *= 2
	}
	if height <= step {
		return 0, step
	}
	return height - step, step
}

const defaultHashesAfterLocatorsLimit uint64 = 128

var errExpiredCanonicalSnapshot = errors.New("canonical snapshot expired")

type canonicalSnapshotMemo struct {
	mu     sync.Mutex
	byHash atomic.Pointer[map[[32]byte]uint64]
}

// CanonicalSnapshot exposes a single read-locked canonical view during
// WithCanonicalSnapshot and fails closed once the callback returns.
type CanonicalSnapshot struct {
	bs     *BlockStore
	memo   *canonicalSnapshotMemo
	closed *atomic.Bool
}

// WithCanonicalSnapshot invokes fn under one BlockStore read lock, expires the
// snapshot handle, and releases the read lock before returning. The callback
// must read canonical state only through CanonicalSnapshot methods and must not
// call locking BlockStore methods such as Tip, which can deadlock behind a
// waiting writer under non-recursive read locking.
func (bs *BlockStore) WithCanonicalSnapshot(fn func(*CanonicalSnapshot) error) error {
	if bs == nil {
		return errors.New("nil blockstore")
	}
	if fn == nil {
		return errors.New("nil canonical snapshot callback")
	}
	bs.stateMu.RLock()
	closed := &atomic.Bool{}
	memo := &canonicalSnapshotMemo{}
	snap := &CanonicalSnapshot{bs: bs, memo: memo, closed: closed}
	defer func() {
		closed.Store(true)
		bs.stateMu.RUnlock()
	}()
	return fn(snap)
}

func (s *CanonicalSnapshot) openStore() (*BlockStore, error) {
	if s == nil || s.bs == nil || s.memo == nil || s.closed == nil || s.closed.Load() {
		return nil, errExpiredCanonicalSnapshot
	}
	return s.bs, nil
}

// HasTip reports whether the active snapshot contains at least one canonical block.
func (s *CanonicalSnapshot) HasTip() bool {
	bs, err := s.openStore()
	if err != nil {
		return false
	}
	return len(bs.index.Canonical) > 0
}

// TipHeight returns the canonical tip height for the active snapshot, or 0.
func (s *CanonicalSnapshot) TipHeight() uint64 {
	bs, err := s.openStore()
	if err != nil {
		return 0
	}
	height, ok := canonicalTipHeight(bs.index.Canonical)
	if !ok {
		return 0
	}
	return height
}

// LookupLocator resolves blockHash against the active snapshot without
// upgrading the read lock.
func (s *CanonicalSnapshot) LookupLocator(blockHash [32]byte) (uint64, bool, error) {
	bs, err := s.openStore()
	if err != nil {
		return 0, false, err
	}
	if len(bs.index.Canonical) == 0 {
		return 0, false, nil
	}
	if m := s.memo.byHash.Load(); m != nil {
		height, ok := (*m)[blockHash]
		return height, ok, nil
	}
	return s.lookupFromCacheOrIndex(bs, blockHash)
}

func (s *CanonicalSnapshot) lookupFromCacheOrIndex(bs *BlockStore, blockHash [32]byte) (uint64, bool, error) {
	if cachedHeight, ok := bs.canonicalHeightByHash[blockHash]; ok {
		if height, hit, err := verifyCachedLocator(bs, blockHash, cachedHeight); err != nil || hit {
			return height, hit, err
		}
		return s.lookupLocatorByIndex(bs, blockHash)
	}
	if bs.canonicalHeightByHash != nil && len(bs.canonicalHeightByHash) == len(bs.index.Canonical) {
		return 0, false, nil
	}
	return s.lookupLocatorByIndex(bs, blockHash)
}

func verifyCachedLocator(bs *BlockStore, blockHash [32]byte, cachedHeight uint64) (uint64, bool, error) {
	if cachedHeight >= uint64(len(bs.index.Canonical)) {
		return 0, false, nil
	}
	hash, err := bs.canonicalHashAtLocked(cachedHeight)
	if err != nil {
		return 0, false, err
	}
	if hash != blockHash {
		return 0, false, nil
	}
	return cachedHeight, true, nil
}

func (s *CanonicalSnapshot) lookupLocatorByIndex(bs *BlockStore, blockHash [32]byte) (uint64, bool, error) {
	s.memo.mu.Lock()
	defer s.memo.mu.Unlock()
	if m := s.memo.byHash.Load(); m != nil {
		height, ok := (*m)[blockHash]
		return height, ok, nil
	}
	byHash, err := buildCanonicalHeightIndex(bs.index.Canonical)
	if err != nil {
		return 0, false, err
	}
	s.memo.byHash.Store(&byHash)
	height, ok := byHash[blockHash]
	return height, ok, nil
}

// HashAt returns the canonical block hash at height in the active snapshot.
func (s *CanonicalSnapshot) HashAt(height uint64) ([32]byte, bool, error) {
	var zero [32]byte
	bs, err := s.openStore()
	if err != nil {
		return zero, false, err
	}
	if height >= uint64(len(bs.index.Canonical)) {
		return zero, false, nil
	}
	hash, err := bs.canonicalHashAtLocked(height)
	if err != nil {
		return zero, false, err
	}
	return hash, true, nil
}

// HashesAfterLocators resolves locatorHashes in received order and returns up to
// limit ascending canonical hashes from one coherent read-locked snapshot.
func (bs *BlockStore) HashesAfterLocators(locatorHashes [][32]byte, stopHash [32]byte, limit uint64) ([][32]byte, error) {
	if bs == nil {
		return nil, errors.New("nil blockstore")
	}
	if limit == 0 {
		limit = defaultHashesAfterLocatorsLimit
	}
	var hashes [][32]byte
	err := bs.WithCanonicalSnapshot(func(snap *CanonicalSnapshot) error {
		var snapErr error
		hashes, snapErr = bs.hashesAfterLocatorsLocked(snap, locatorHashes, stopHash, limit)
		return snapErr
	})
	if err != nil {
		return nil, err
	}
	return hashes, nil
}

func (bs *BlockStore) hashesAfterLocatorsLocked(snap *CanonicalSnapshot, locatorHashes [][32]byte, stopHash [32]byte, limit uint64) ([][32]byte, error) {
	if !snap.HasTip() {
		return nil, nil
	}
	tipHeight := snap.TipHeight()
	startHeight, ok, err := snap.startHeightAfterLocators(locatorHashes, tipHeight)
	if err != nil || !ok {
		return nil, err
	}
	return bs.copyCanonicalPrefixLocked(startHeight, tipHeight, stopHash, limit)
}

func (s *CanonicalSnapshot) startHeightAfterLocators(locatorHashes [][32]byte, tipHeight uint64) (uint64, bool, error) {
	for _, locator := range locatorHashes {
		matchHeight, found, err := s.LookupLocator(locator)
		if err != nil {
			return 0, false, err
		}
		if found {
			if matchHeight >= tipHeight {
				return 0, false, nil
			}
			return matchHeight + 1, true, nil
		}
	}
	return 0, true, nil
}

func (bs *BlockStore) copyCanonicalPrefixLocked(startHeight, tipHeight uint64, stopHash [32]byte, limit uint64) ([][32]byte, error) {
	remainingMinusOne := tipHeight - startHeight
	allocCap := limit
	if remainingMinusOne < limit {
		allocCap = remainingMinusOne + 1
	}
	var zero [32]byte
	out := make([][32]byte, 0, allocCap)
	for height := startHeight; ; height++ {
		hash, err := bs.canonicalHashAtLocked(height)
		if err != nil {
			return nil, err
		}
		out = append(out, hash)
		if stopHash != zero && hash == stopHash {
			break
		}
		if uint64(len(out)) >= limit || height == tipHeight {
			break
		}
	}
	return out, nil
}
