package p2p

import (
	"context"
	"errors"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/node"
)

// HistoricalViewSnapshot exposes one coherent committed canonical chain view
// valid only synchronously inside the HistoricalCanonicalViewProvider.WithHistoricalView
// callback (RUBIN_L1_P2P_AUX.md Sections 6.3 and 7.8). Implementations must not
// read or verify block bodies during historical page enumeration and must not
// reserve storage for any future getdata request.
type HistoricalViewSnapshot interface {
	// HasTip reports whether this view observes a committed canonical tip.
	HasTip() bool
	// TipHeight returns the canonical tip height of this view when HasTip is true, or 0 otherwise.
	TipHeight() uint64
	// CommittedB returns the committed prune boundary B from this same coherent view.
	CommittedB() uint64
	// HeldImageBase returns (b, true) only when an actual healthy complete
	// held-b image-serving view exists in this same coherent view
	// (RUBIN_L1_P2P_AUX.md Section 7.8); otherwise it returns (0, false).
	HeldImageBase() (uint64, bool)
	// LookupCanonicalLocator resolves blockHash in this view's canonical chain,
	// returning (height, true, nil) on match, (0, false, nil) on absence, or a
	// non-nil error if index lookup fails.
	LookupCanonicalLocator(blockHash [32]byte) (uint64, bool, error)
	// CanonicalHashAt returns the canonical block hash at height in this view,
	// returning (hash, true, nil) when present, (zero, false, nil) when absent,
	// or a non-nil error if index lookup fails.
	CanonicalHashAt(height uint64) ([32]byte, bool, error)
}

// HistoricalCanonicalViewProvider grants synchronous read access to one
// coherent committed canonical authority, index, and prune-boundary view
// (RUBIN_L1_P2P_AUX.md Sections 5.1, 6.3, and 6.6). Implementations must not
// read or verify block bodies or reserve storage for future getdata requests
// during historical page enumeration.
type HistoricalCanonicalViewProvider interface {
	// WithHistoricalView runs fn once inside a coherent canonical view and
	// releases any storage borrow synchronously before returning. When serving
	// authority is absent or not stable, it returns (false, nil) without
	// invoking fn; on acquisition or callback failure, it returns a non-nil
	// error (without invoking fn on acquisition failure).
	WithHistoricalView(ctx context.Context, fn func(HistoricalViewSnapshot) error) (available bool, err error)
}

type blockStoreHistoricalViewProvider struct {
	store *node.BlockStore
}

type blockStoreHistoricalView struct {
	snap *node.CanonicalSnapshot
}

func ctxErr(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	return ctx.Err()
}

func (p blockStoreHistoricalViewProvider) WithHistoricalView(ctx context.Context, fn func(HistoricalViewSnapshot) error) (bool, error) {
	if p.store == nil {
		return false, errors.New("nil blockstore")
	}
	if fn == nil {
		return false, errors.New("nil historical view callback")
	}
	if err := ctxErr(ctx); err != nil {
		return false, err
	}
	if err := p.store.WithCanonicalSnapshot(func(snap *node.CanonicalSnapshot) error {
		if err := ctxErr(ctx); err != nil {
			return err
		}
		return fn(blockStoreHistoricalView{snap: snap})
	}); err != nil {
		return false, err
	}
	return true, nil
}

func (v blockStoreHistoricalView) HasTip() bool {
	return v.snap.HasTip()
}

func (v blockStoreHistoricalView) TipHeight() uint64 {
	return v.snap.TipHeight()
}

func (v blockStoreHistoricalView) CommittedB() uint64 {
	return 0
}

func (v blockStoreHistoricalView) HeldImageBase() (uint64, bool) {
	return 0, false
}

func (v blockStoreHistoricalView) LookupCanonicalLocator(blockHash [32]byte) (uint64, bool, error) {
	return v.snap.LookupLocator(blockHash)
}

func (v blockStoreHistoricalView) CanonicalHashAt(height uint64) ([32]byte, bool, error) {
	return v.snap.HashAt(height)
}

func (s *Service) historicalViewContext() context.Context {
	s.lifecycleMu.Lock()
	ctx := s.ctx
	s.lifecycleMu.Unlock()
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

func (s *Service) historicalViewProvider() HistoricalCanonicalViewProvider {
	if s.cfg.HistoricalView != nil {
		return s.cfg.HistoricalView
	}
	if s.cfg.BlockStore == nil {
		return nil
	}
	return blockStoreHistoricalViewProvider{store: s.cfg.BlockStore}
}

func enumerateHistoricalInventory(
	ctx context.Context,
	provider HistoricalCanonicalViewProvider,
	req GetBlocksPayload,
	pageLimit uint64,
) ([]InventoryVector, error) {
	var items []InventoryVector
	available, err := provider.WithHistoricalView(ctx, func(snap HistoricalViewSnapshot) error {
		var enumErr error
		items, enumErr = enumerateHistoricalPage(snap, req, pageLimit)
		return enumErr
	})
	if err != nil || !available {
		return nil, err
	}
	return items, nil
}

// enumerateHistoricalPage resolves one ascending contiguous block-only
// inventory page from snap without scanning block bodies
// (RUBIN_L1_P2P_AUX.md Sections 6.3 and 7.8).
func enumerateHistoricalPage(
	snap HistoricalViewSnapshot,
	req GetBlocksPayload,
	pageLimit uint64,
) ([]InventoryVector, error) {
	if snap == nil || pageLimit == 0 || !snap.HasTip() {
		return nil, nil
	}
	tipHeight := snap.TipHeight()
	startHeight, ok, err := resolveHistoricalStartHeight(snap, req.LocatorHashes, tipHeight)
	if err != nil || !ok {
		return nil, err
	}
	if !allowsHistoricalStartHeight(snap, startHeight) {
		return nil, nil
	}
	effectiveLimit := min(pageLimit, uint64(maxInventoryVectors))
	return collectHistoricalPage(snap, startHeight, tipHeight, req.StopHash, effectiveLimit)
}

func resolveHistoricalStartHeight(
	snap HistoricalViewSnapshot,
	locators [][32]byte,
	tipHeight uint64,
) (uint64, bool, error) {
	for _, locator := range locators {
		matchHeight, found, err := snap.LookupCanonicalLocator(locator)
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

func allowsHistoricalStartHeight(snap HistoricalViewSnapshot, startHeight uint64) bool {
	if startHeight >= snap.CommittedB() {
		return true
	}
	heldB, heldOK := snap.HeldImageBase()
	return heldOK && startHeight > heldB
}

func clampedHistoricalPageCap(startHeight, tipHeight, effectiveLimit uint64) uint64 {
	remainingMinusOne := tipHeight - startHeight
	if remainingMinusOne < effectiveLimit {
		return remainingMinusOne + 1
	}
	return effectiveLimit
}

func historicalStopReached(hash, stopHash [32]byte, collected, effectiveLimit, height, tipHeight uint64) bool {
	var zeroHash [32]byte
	if stopHash != zeroHash && hash == stopHash {
		return true
	}
	return collected >= effectiveLimit || height == tipHeight
}

func collectHistoricalPage(
	snap HistoricalViewSnapshot,
	startHeight uint64,
	tipHeight uint64,
	stopHash [32]byte,
	effectiveLimit uint64,
) ([]InventoryVector, error) {
	allocCap := clampedHistoricalPageCap(startHeight, tipHeight, effectiveLimit)
	items := make([]InventoryVector, 0, allocCap)
	var collected uint64
	for height := startHeight; ; height++ {
		hash, ok, err := snap.CanonicalHashAt(height)
		if err != nil {
			return nil, err
		}
		if !ok {
			if len(items) == 0 {
				return nil, nil
			}
			return items, nil
		}
		items = append(items, InventoryVector{Type: MSG_BLOCK, Hash: hash})
		collected++
		if historicalStopReached(hash, stopHash, collected, effectiveLimit, height, tipHeight) {
			return items, nil
		}
	}
}
