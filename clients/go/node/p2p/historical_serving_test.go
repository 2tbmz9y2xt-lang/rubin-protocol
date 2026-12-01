package p2p

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/consensus"
	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/node"
)

func syntheticHash(height uint64) [32]byte {
	var h [32]byte
	binary.BigEndian.PutUint64(h[:8], height+1)
	h[31] = 0xa5
	return h
}

type stubHistoricalView struct {
	hasTip     bool
	tipHeight  uint64
	committedB uint64
	heldB      uint64
	heldOK     bool
	hashes     map[uint64][32]byte
	byHash     map[[32]byte]uint64
	missingAt  map[uint64]bool
	lookupErr  error
	hashAtErr  map[uint64]error
}

func newLinearStubView(count int) *stubHistoricalView {
	v := &stubHistoricalView{
		hasTip: count > 0,
		hashes: make(map[uint64][32]byte, count),
		byHash: make(map[[32]byte]uint64, count),
	}
	if count > 0 {
		v.tipHeight = uint64(count - 1)
	}
	for i := 0; i < count; i++ {
		h := uint64(i)
		hash := syntheticHash(h)
		v.hashes[h] = hash
		v.byHash[hash] = h
	}
	return v
}

func (v *stubHistoricalView) HasTip() bool { return v.hasTip }

func (v *stubHistoricalView) TipHeight() uint64 { return v.tipHeight }

func (v *stubHistoricalView) CommittedB() uint64 { return v.committedB }

func (v *stubHistoricalView) HeldImageBase() (uint64, bool) { return v.heldB, v.heldOK }

func (v *stubHistoricalView) LookupCanonicalLocator(blockHash [32]byte) (uint64, bool, error) {
	if v.lookupErr != nil {
		return 0, false, v.lookupErr
	}
	h, ok := v.byHash[blockHash]
	return h, ok, nil
}

func (v *stubHistoricalView) CanonicalHashAt(height uint64) ([32]byte, bool, error) {
	if err := v.hashAtErr[height]; err != nil {
		return [32]byte{}, false, err
	}
	if v.missingAt[height] {
		return [32]byte{}, false, nil
	}
	h, ok := v.hashes[height]
	return h, ok, nil
}

type stubHistoricalProvider struct {
	mu        sync.Mutex
	available bool
	err       error
	view      HistoricalViewSnapshot
	active    atomic.Bool
	calls     atomic.Int32
	releases  atomic.Int32
}

func (p *stubHistoricalProvider) WithHistoricalView(_ context.Context, fn func(HistoricalViewSnapshot) error) (bool, error) {
	if p.err != nil {
		return false, p.err
	}
	if !p.available {
		return false, nil
	}
	p.calls.Add(1)
	p.active.Store(true)
	defer func() {
		p.active.Store(false)
		p.releases.Add(1)
	}()
	p.mu.Lock()
	snap := p.view
	p.mu.Unlock()
	if err := fn(snap); err != nil {
		return true, err
	}
	return true, nil
}

func newHistoricalTestPeer(provider HistoricalCanonicalViewProvider, batchSize uint64, conn *scriptedConn) *peer {
	runtimeCfg := node.DefaultPeerRuntimeConfig("devnet", 8)
	svc := &Service{
		cfg: ServiceConfig{
			GetBlocksBatchSize: batchSize,
			PeerRuntimeConfig:  runtimeCfg,
			HistoricalView:     provider,
		},
	}
	return &peer{
		conn:    conn,
		service: svc,
		state:   node.PeerState{Addr: "hist-test", HandshakeComplete: true},
	}
}

func mustBuildGetBlocksRaw(count uint16, locatorBytesLen int, stopHash [32]byte) []byte {
	raw := make([]byte, 2+locatorBytesLen+32)
	binary.BigEndian.PutUint16(raw[:2], count)
	copy(raw[2+locatorBytesLen:], stopHash[:])
	return raw
}

func mustBuildFrameBytes(t *testing.T, command string, payload []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := writeFrame(&buf, networkMagic("devnet"), message{Command: command, Payload: payload}, consensus.MAX_RELAY_MSG_BYTES); err != nil {
		t.Fatalf("writeFrame(%s): %v", command, err)
	}
	return buf.Bytes()
}

func readWrittenFrames(t *testing.T, buf *bytes.Buffer) []message {
	t.Helper()
	var out []message
	data := buf.Bytes()
	r := bytes.NewReader(data)
	for r.Len() > 0 {
		msg, err := readFrame(r, networkMagic("devnet"), consensus.MAX_RELAY_MSG_BYTES)
		if err != nil {
			t.Fatalf("readFrame written output: %v", err)
		}
		out = append(out, msg)
	}
	return out
}

func mustDecodeInvHashes(t *testing.T, msg message) [][32]byte {
	t.Helper()
	if msg.Command != messageInv {
		t.Fatalf("frame command=%q, want %q", msg.Command, messageInv)
	}
	vecs, err := decodeInventoryVectors(msg.Payload)
	if err != nil {
		t.Fatalf("decodeInventoryVectors: %v", err)
	}
	hashes := make([][32]byte, 0, len(vecs))
	for _, vec := range vecs {
		if vec.Type != MSG_BLOCK {
			t.Fatalf("inventory type=%d, want %d", vec.Type, MSG_BLOCK)
		}
		hashes = append(hashes, vec.Hash)
	}
	return hashes
}

func TestHistoricalServingWire(t *testing.T) {
	t.Run("conforming getblocks framing and decode", func(t *testing.T) {
		view := newLinearStubView(3)
		provider := &stubHistoricalProvider{available: true, view: view}
		cases := []struct {
			name       string
			count      int
			matchIndex int
			matchHash  [32]byte
			stopHash   [32]byte
			wantHashes [][32]byte
		}{
			{
				name:       "zero locators",
				count:      0,
				wantHashes: [][32]byte{syntheticHash(0), syntheticHash(1), syntheticHash(2)},
			},
			{
				name:       "one locator with stop",
				count:      1,
				matchIndex: 0,
				matchHash:  syntheticHash(0),
				stopHash:   syntheticHash(1),
				wantHashes: [][32]byte{syntheticHash(1)},
			},
			{
				name:       "thirty three locators",
				count:      33,
				matchIndex: 32,
				matchHash:  syntheticHash(1),
				wantHashes: [][32]byte{syntheticHash(2)},
			},
			{
				name:       "max 65535 locators",
				count:      65_535,
				matchIndex: 65_534,
				matchHash:  syntheticHash(1),
				stopHash:   syntheticHash(2),
				wantHashes: [][32]byte{syntheticHash(2)},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				locators := make([][32]byte, tc.count)
				if tc.count > 0 {
					locators[tc.matchIndex] = tc.matchHash
				}
				payload, err := encodeGetBlocksPayload(GetBlocksPayload{LocatorHashes: locators, StopHash: tc.stopHash})
				if err != nil {
					t.Fatalf("encodeGetBlocksPayload: %v", err)
				}
				wantLen := 34 + 32*tc.count
				if len(payload) != wantLen {
					t.Fatalf("payload len=%d, want %d", len(payload), wantLen)
				}
				conn := &scriptedConn{reads: []scriptedRead{{data: mustBuildFrameBytes(t, messageGetBlk, payload)}}}
				p := newHistoricalTestPeer(provider, 128, conn)
				frame, _, err := p.readPostHandshakeFrame(context.Background(), nil)
				if err != nil {
					t.Fatalf("readPostHandshakeFrame: %v", err)
				}
				if err := p.handleGetBlocks(frame.Payload); err != nil {
					t.Fatalf("handleGetBlocks: %v", err)
				}
				frames := readWrittenFrames(t, &conn.Buffer)
				if len(frames) != 1 {
					t.Fatalf("written frame count=%d, want 1", len(frames))
				}
				hashes := mustDecodeInvHashes(t, frames[0])
				if !slices.Equal(hashes, tc.wantHashes) {
					t.Fatalf("inv hashes=%x, want %x", hashes, tc.wantHashes)
				}
			})
		}
	})

	t.Run("outbound locator limit stays independent", func(t *testing.T) {
		h := newTestHarness(t, 1, "127.0.0.1:0", nil)
		if h.service.cfg.LocatorLimit != defaultLocatorLimit {
			t.Fatalf("default LocatorLimit=%d, want %d", h.service.cfg.LocatorLimit, defaultLocatorLimit)
		}
		for i := 1; i < 15; i++ {
			header := make([]byte, consensus.BLOCK_HEADER_BYTES)
			binary.LittleEndian.PutUint64(header[consensus.BLOCK_HEADER_BYTES-8:], uint64(i))
			hash, err := consensus.BlockHash(header)
			if err != nil {
				t.Fatalf("BlockHash(%d): %v", i, err)
			}
			if err := h.blockStore.PutBlock(uint64(i), hash, header, []byte("blk")); err != nil {
				t.Fatalf("PutBlock(%d): %v", i, err)
			}
		}
		h.service.cfg.LocatorLimit = 5
		raw, err := h.service.getBlocksRequestPayload()
		if err != nil {
			t.Fatalf("getBlocksRequestPayload: %v", err)
		}
		req, err := decodeGetBlocksPayload(raw)
		if err != nil {
			t.Fatalf("decodeGetBlocksPayload: %v", err)
		}
		if len(req.LocatorHashes) != 5 {
			t.Fatalf("outbound locators=%d, want 5", len(req.LocatorHashes))
		}
		maxWire, err := encodeGetBlocksPayload(GetBlocksPayload{LocatorHashes: make([][32]byte, 65_535)})
		if err != nil {
			t.Fatalf("encodeGetBlocksPayload(65535): %v", err)
		}
		conn := &scriptedConn{reads: []scriptedRead{{data: mustBuildFrameBytes(t, messageGetBlk, maxWire)}}}
		p := &peer{conn: conn, service: h.service, state: node.PeerState{Addr: "inbound-65535", HandshakeComplete: true}}
		if _, _, err := p.readPostHandshakeFrame(context.Background(), nil); err != nil {
			t.Fatalf("readPostHandshakeFrame(65535 with LocatorLimit=5): %v", err)
		}
	})

	t.Run("oversized getblocks rejected before reading payload", func(t *testing.T) {
		for _, declaredSize := range []uint32{2_097_155, uint32(consensus.MAX_RELAY_MSG_BYTES)} {
			header, err := buildEnvelopeHeader(networkMagic("devnet"), messageGetBlk, make([]byte, declaredSize))
			if err != nil {
				t.Fatalf("buildEnvelopeHeader: %v", err)
			}
			payloadSentinel := errors.New("payload read attempted")
			conn := &scriptedConn{
				reads: []scriptedRead{
					{data: header[:]},
					{err: payloadSentinel},
				},
			}
			p := newHistoricalTestPeer(&stubHistoricalProvider{available: true, view: newLinearStubView(1)}, 128, conn)
			_, _, err = p.readPostHandshakeFrame(context.Background(), nil)
			var capErr commandPayloadCapError
			if !errors.As(err, &capErr) || capErr.command != messageGetBlk {
				t.Fatalf("size=%d err=%v, want commandPayloadCapError for getblocks", declaredSize, err)
			}
			if len(conn.reads) != 1 || !errors.Is(conn.reads[0].err, payloadSentinel) {
				t.Fatalf("size=%d consumed payload reader beyond 24-byte header", declaredSize)
			}
		}
	})

	t.Run("malformed getblocks decode prealloc and getdata smoke", func(t *testing.T) {
		badPayloads := []struct {
			name    string
			payload []byte
		}{
			{name: "empty 0B", payload: nil},
			{name: "short 1B", payload: []byte{0x00}},
			{name: "short 33B", payload: make([]byte, 33)},
			{name: "count=1 with 34B", payload: mustBuildGetBlocksRaw(1, 0, [32]byte{})},
			{name: "count=65535 with 34B", payload: mustBuildGetBlocksRaw(math.MaxUint16, 0, [32]byte{})},
			{name: "count=65535 short by 1B", payload: mustBuildGetBlocksRaw(math.MaxUint16, 65_535*32-1, [32]byte{})},
			{name: "trailing count=0 35B", payload: mustBuildGetBlocksRaw(0, 1, [32]byte{})},
			{name: "trailing count=1 67B", payload: mustBuildGetBlocksRaw(1, 33, [32]byte{})},
		}
		for _, tc := range badPayloads {
			conn := &scriptedConn{}
			p := newHistoricalTestPeer(&stubHistoricalProvider{available: true, view: newLinearStubView(3)}, 128, conn)
			if err := p.handleGetBlocks(tc.payload); err == nil {
				t.Fatalf("%s: expected decode error", tc.name)
			}
			if conn.Len() != 0 {
				t.Fatalf("%s: emitted %d bytes on malformed getblocks", tc.name, conn.Len())
			}
		}

		maxCountShort := mustBuildGetBlocksRaw(math.MaxUint16, 0, [32]byte{})
		allocs := testing.AllocsPerRun(20, func() {
			if _, err := decodeGetBlocksPayload(maxCountShort); err == nil {
				t.Fatal("expected width mismatch error")
			}
		})
		if allocs > 1 {
			t.Fatalf("pre-alloc check allocated %v objects, want <= 1", allocs)
		}

		getdataOverCap, err := buildEnvelopeHeader(networkMagic("devnet"), messageGetData, make([]byte, 135_201))
		if err != nil {
			t.Fatalf("buildEnvelopeHeader(getdata): %v", err)
		}
		gdConn := &scriptedConn{reads: []scriptedRead{{data: getdataOverCap[:]}, {err: errors.New("payload read attempted")}}}
		gdPeer := newHistoricalTestPeer(&stubHistoricalProvider{}, 128, gdConn)
		_, _, err = gdPeer.readPostHandshakeFrame(context.Background(), nil)
		var gdCapErr commandPayloadCapError
		if !errors.As(err, &gdCapErr) || gdCapErr.command != messageGetData {
			t.Fatalf("getdata 4097 cap err=%v, want commandPayloadCapError", err)
		}
		if err := gdPeer.handleGetData(make([]byte, 34)); err == nil {
			t.Fatal("expected getdata non-multiple-of-33 error")
		}
	})
}

func TestHistoricalServingEnumeration(t *testing.T) {
	view4105 := newLinearStubView(4105)
	enumCases := []struct {
		name       string
		batchSize  uint64
		locators   [][32]byte
		stopHash   [32]byte
		wantStart  uint64
		wantCount  int
		wantFrames int
	}{
		{name: "unknown locator starts at genesis", batchSize: 4, locators: [][32]byte{{0xfe}}, wantStart: 0, wantCount: 4, wantFrames: 1},
		{name: "empty locators starts at genesis", batchSize: 4, wantStart: 0, wantCount: 4, wantFrames: 1},
		{name: "received order first match wins", batchSize: 4, locators: [][32]byte{{0xfe}, syntheticHash(5), syntheticHash(2)}, wantStart: 6, wantCount: 4, wantFrames: 1},
		{name: "nonzero stop hash inclusive", batchSize: 20, locators: [][32]byte{syntheticHash(5)}, stopHash: syntheticHash(8), wantStart: 6, wantCount: 3, wantFrames: 1},
		{name: "zero stop hash continues to tip", batchSize: 10, locators: [][32]byte{syntheticHash(4100)}, wantStart: 4101, wantCount: 4, wantFrames: 1},
		{name: "single record inv frame 33B", batchSize: 1, wantStart: 0, wantCount: 1, wantFrames: 1},
		{name: "two records single 66B frame", batchSize: 2, wantStart: 0, wantCount: 2, wantFrames: 1},
		{name: "batch size five", batchSize: 5, wantStart: 0, wantCount: 5, wantFrames: 1},
		{name: "wire cap 4096 clamps batch 5000", batchSize: 5000, wantStart: 0, wantCount: 4096, wantFrames: 1},
		{name: "zero configured batch normalizes to 128", batchSize: 0, wantStart: 0, wantCount: 128, wantFrames: 1},
	}
	for _, tc := range enumCases {
		t.Run(tc.name, func(t *testing.T) {
			conn := &scriptedConn{}
			p := newHistoricalTestPeer(&stubHistoricalProvider{available: true, view: view4105}, tc.batchSize, conn)
			raw, err := encodeGetBlocksPayload(GetBlocksPayload{LocatorHashes: tc.locators, StopHash: tc.stopHash})
			if err != nil {
				t.Fatalf("encodeGetBlocksPayload: %v", err)
			}
			if err := p.handleGetBlocks(raw); err != nil {
				t.Fatalf("handleGetBlocks: %v", err)
			}
			frames := readWrittenFrames(t, &conn.Buffer)
			if len(frames) != tc.wantFrames {
				t.Fatalf("frame count=%d, want %d", len(frames), tc.wantFrames)
			}
			if wantBytes := tc.wantCount * inventoryVectorSize; len(frames[0].Payload) != wantBytes {
				t.Fatalf("inv payload bytes=%d, want %d", len(frames[0].Payload), wantBytes)
			}
			got := mustDecodeInvHashes(t, frames[0])
			for i, h := range got {
				if h != syntheticHash(tc.wantStart+uint64(i)) {
					t.Fatalf("item[%d]=%x, want height %d", i, h, tc.wantStart+uint64(i))
				}
			}
		})
	}

	t.Run("contiguous gap stops or returns silence", func(t *testing.T) {
		gapStart := newLinearStubView(10)
		gapStart.missingAt = map[uint64]bool{0: true}
		connStart := &scriptedConn{}
		pStart := newHistoricalTestPeer(&stubHistoricalProvider{available: true, view: gapStart}, 10, connStart)
		if err := pStart.handleGetBlocks(mustBuildGetBlocksRaw(0, 0, [32]byte{})); err != nil {
			t.Fatalf("handleGetBlocks(start gap): %v", err)
		}
		if connStart.Len() != 0 {
			t.Fatalf("expected silence on missing start height, got %d bytes", connStart.Len())
		}

		gapMid := newLinearStubView(10)
		gapMid.missingAt = map[uint64]bool{7: true}
		connMid := &scriptedConn{}
		pMid := newHistoricalTestPeer(&stubHistoricalProvider{available: true, view: gapMid}, 10, connMid)
		raw, err := encodeGetBlocksPayload(GetBlocksPayload{LocatorHashes: [][32]byte{syntheticHash(4)}})
		if err != nil {
			t.Fatalf("encodeGetBlocksPayload: %v", err)
		}
		if err := pMid.handleGetBlocks(raw); err != nil {
			t.Fatalf("handleGetBlocks(mid gap): %v", err)
		}
		got := mustDecodeInvHashes(t, readWrittenFrames(t, &connMid.Buffer)[0])
		if !slices.Equal(got, [][32]byte{syntheticHash(5), syntheticHash(6)}) {
			t.Fatalf("mid-gap hashes=%x, want heights 5..6 only", got)
		}
	})

	t.Run("provider and snapshot errors release view with zero frames", func(t *testing.T) {
		sentinel := errors.New("provider failure")
		vLookupErr := newLinearStubView(4)
		vLookupErr.lookupErr = sentinel
		vHashErr := newLinearStubView(4)
		vHashErr.hashAtErr = map[uint64]error{1: sentinel}

		for _, tc := range []struct {
			name     string
			provider *stubHistoricalProvider
			wantRel  int32
		}{
			{name: "provider error", provider: &stubHistoricalProvider{err: sentinel}, wantRel: 0},
			{name: "lookup error", provider: &stubHistoricalProvider{available: true, view: vLookupErr}, wantRel: 1},
			{name: "hashAt error", provider: &stubHistoricalProvider{available: true, view: vHashErr}, wantRel: 1},
		} {
			conn := &scriptedConn{}
			p := newHistoricalTestPeer(tc.provider, 10, conn)
			raw, err := encodeGetBlocksPayload(GetBlocksPayload{LocatorHashes: [][32]byte{syntheticHash(0)}})
			if err != nil {
				t.Fatalf("encodeGetBlocksPayload: %v", err)
			}
			if err := p.handleGetBlocks(raw); !errors.Is(err, sentinel) {
				t.Fatalf("%s: err=%v, want %v", tc.name, err, sentinel)
			}
			if tc.provider.active.Load() || tc.provider.releases.Load() != tc.wantRel || conn.Len() != 0 {
				t.Fatalf("%s: active=%v releases=%d bytes=%d", tc.name, tc.provider.active.Load(), tc.provider.releases.Load(), conn.Len())
			}
		}

		if items, err := enumerateHistoricalPage(nil, GetBlocksPayload{}, 10); err != nil || items != nil {
			t.Fatalf("nil snapshot got=(%v,%v)", items, err)
		}
		if items, err := enumerateHistoricalPage(newLinearStubView(2), GetBlocksPayload{}, 0); err != nil || items != nil {
			t.Fatalf("zero limit got=(%v,%v)", items, err)
		}
		if items, err := (*peer)(nil).blockInventoryAfterLocators(GetBlocksPayload{}); err == nil || items != nil {
			t.Fatalf("nil peer got=(%v,%v)", items, err)
		}
		noStorePeer := &peer{service: &Service{}}
		if _, err := noStorePeer.blockInventoryAfterLocators(GetBlocksPayload{}); err == nil {
			t.Fatal("expected error for nil provider and nil blockstore")
		}
		if avail, err := (blockStoreHistoricalViewProvider{}).WithHistoricalView(context.Background(), func(HistoricalViewSnapshot) error { return nil }); err == nil || avail {
			t.Fatalf("nil store provider got=(%v,%v)", avail, err)
		}
		canceledCtx, cancel := context.WithCancel(context.Background())
		cancel()
		h := newTestHarness(t, 1, "127.0.0.1:0", nil)
		if avail, err := (blockStoreHistoricalViewProvider{store: h.blockStore}).WithHistoricalView(canceledCtx, func(HistoricalViewSnapshot) error { return nil }); !errors.Is(err, context.Canceled) || avail {
			t.Fatalf("canceled ctx provider got=(%v,%v)", avail, err)
		}
		if avail, err := (blockStoreHistoricalViewProvider{store: h.blockStore}).WithHistoricalView(context.Background(), nil); err == nil || avail {
			t.Fatalf("nil callback provider got=(%v,%v)", avail, err)
		}
		if _, ok := (blockStoreHistoricalView{}).HeldImageBase(); ok {
			t.Fatal("default blockstore view should not report held-b")
		}
	})
}

func TestHistoricalServingBounds(t *testing.T) {
	makeBoundView := func(tip uint64, b uint64, heldB uint64, heldOK bool) *stubHistoricalView {
		v := newLinearStubView(111)
		v.tipHeight = tip
		v.committedB = b
		v.heldB = heldB
		v.heldOK = heldOK
		return v
	}

	maxU64View := &stubHistoricalView{
		hasTip:    true,
		tipHeight: math.MaxUint64,
		hashes: map[uint64][32]byte{
			0:                  syntheticHash(3),
			math.MaxUint64 - 1: syntheticHash(1),
			math.MaxUint64:     syntheticHash(2),
		},
		byHash: map[[32]byte]uint64{
			syntheticHash(3): 0,
			syntheticHash(1): math.MaxUint64 - 1,
			syntheticHash(2): math.MaxUint64,
		},
	}

	beyondTipView := &stubHistoricalView{
		hasTip:    true,
		tipHeight: 2,
		hashes: map[uint64][32]byte{
			0: syntheticHash(0),
			1: syntheticHash(1),
			2: syntheticHash(2),
			3: syntheticHash(3),
		},
		byHash: map[[32]byte]uint64{
			syntheticHash(0): 0,
			syntheticHash(1): 1,
			syntheticHash(2): 2,
			syntheticHash(3): 3,
		},
	}

	cases := []struct {
		name      string
		available bool
		view      *stubHistoricalView
		locators  [][32]byte
		wantCount int
		wantFirst uint64
	}{
		{name: "start equals B=100", available: true, view: makeBoundView(110, 100, 0, false), locators: [][32]byte{syntheticHash(99)}, wantCount: 11, wantFirst: 100},
		{name: "start equals B+1", available: true, view: makeBoundView(110, 100, 0, false), locators: [][32]byte{syntheticHash(100)}, wantCount: 10, wantFirst: 101},
		{name: "B=0 starts at genesis", available: true, view: makeBoundView(110, 0, 0, false), locators: nil, wantCount: 111, wantFirst: 0},
		{name: "healthy held-b admits b+1", available: true, view: makeBoundView(110, 100, 60, true), locators: [][32]byte{syntheticHash(60)}, wantCount: 50, wantFirst: 61},
		{name: "healthy held-b admits B-1", available: true, view: makeBoundView(110, 100, 60, true), locators: [][32]byte{syntheticHash(98)}, wantCount: 12, wantFirst: 99},
		{name: "unavailable authority silence", available: false, view: makeBoundView(110, 0, 0, false), locators: nil, wantCount: 0},
		{name: "empty chain silence", available: true, view: &stubHistoricalView{hasTip: false}, locators: nil, wantCount: 0},
		{name: "locator at tip silence", available: true, view: makeBoundView(110, 0, 0, false), locators: [][32]byte{syntheticHash(110)}, wantCount: 0},
		{name: "tip first then earlier no fallthrough", available: true, view: makeBoundView(110, 0, 0, false), locators: [][32]byte{syntheticHash(110), syntheticHash(5)}, wantCount: 0},
		{name: "tip zero genesis locator silence", available: true, view: newLinearStubView(1), locators: [][32]byte{syntheticHash(0)}, wantCount: 0},
		{name: "tip zero empty locators serves genesis", available: true, view: newLinearStubView(1), locators: nil, wantCount: 1, wantFirst: 0},
		{name: "max uint64 tip locator silence", available: true, view: maxU64View, locators: [][32]byte{syntheticHash(2)}, wantCount: 0},
		{name: "max uint64 predecessor serves tip", available: true, view: maxU64View, locators: [][32]byte{syntheticHash(1)}, wantCount: 1, wantFirst: math.MaxUint64},
		{name: "locator at tip stops before height tip+1", available: true, view: beyondTipView, locators: [][32]byte{syntheticHash(2)}, wantCount: 0},
		{name: "predecessor stops at tip before height tip+1", available: true, view: beyondTipView, locators: [][32]byte{syntheticHash(1)}, wantCount: 1, wantFirst: 2},
		{name: "below B without held-b no skip", available: true, view: makeBoundView(110, 100, 0, false), locators: [][32]byte{syntheticHash(98)}, wantCount: 0},
		{name: "genesis below B=1 without held-b no skip", available: true, view: makeBoundView(110, 1, 0, false), locators: nil, wantCount: 0},
		{name: "healthy held-b refuses start==b", available: true, view: makeBoundView(110, 100, 60, true), locators: [][32]byte{syntheticHash(59)}, wantCount: 0},
		{name: "healthy held-b refuses start below b", available: true, view: makeBoundView(110, 100, 60, true), locators: [][32]byte{syntheticHash(58)}, wantCount: 0},
		{name: "max uint64 held-b overflow guard", available: true, view: makeBoundView(110, math.MaxUint64, math.MaxUint64, true), locators: [][32]byte{syntheticHash(9)}, wantCount: 0},
		{name: "unhealthy held-b refuses below B", available: true, view: makeBoundView(110, 100, 60, false), locators: [][32]byte{syntheticHash(60)}, wantCount: 0},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conn := &scriptedConn{}
			p := newHistoricalTestPeer(&stubHistoricalProvider{available: tc.available, view: tc.view}, 500, conn)
			raw, err := encodeGetBlocksPayload(GetBlocksPayload{LocatorHashes: tc.locators})
			if err != nil {
				t.Fatalf("encodeGetBlocksPayload: %v", err)
			}
			if err := p.handleGetBlocks(raw); err != nil {
				t.Fatalf("handleGetBlocks: %v", err)
			}
			if gotBan := p.snapshotState().BanScore; gotBan != 0 {
				t.Fatalf("BanScore=%d, want 0", gotBan)
			}
			if tc.wantCount == 0 {
				if conn.Len() != 0 {
					t.Fatalf("expected silence, wrote %d bytes", conn.Len())
				}
				return
			}
			frames := readWrittenFrames(t, &conn.Buffer)
			if len(frames) != 1 {
				t.Fatalf("frame count=%d, want 1", len(frames))
			}
			got := mustDecodeInvHashes(t, frames[0])
			if len(got) != tc.wantCount {
				t.Fatalf("item count=%d, want %d", len(got), tc.wantCount)
			}
			if tc.wantFirst == math.MaxUint64 {
				if got[0] != syntheticHash(2) {
					t.Fatalf("first hash=%x, want tip hash", got[0])
				}
				return
			}
			if got[0] != syntheticHash(tc.wantFirst) {
				t.Fatalf("first hash=%x, want height %d", got[0], tc.wantFirst)
			}
		})
	}
}

func TestHistoricalServingCoherence(t *testing.T) {
	t.Run("view released before socket write and survives post-view mutation or write failure", func(t *testing.T) {
		provider := &stubHistoricalProvider{available: true, view: newLinearStubView(4)}
		writeEntered := make(chan struct{})
		releaseWrite := make(chan struct{})
		var observedActive, observedReleased bool
		var once sync.Once
		conn := &scriptedConn{
			writeHook: func(n int) {
				if n != 1 {
					return
				}
				observedActive = provider.active.Load()
				observedReleased = provider.releases.Load() == 1
				once.Do(func() { close(writeEntered) })
				<-releaseWrite
			},
		}
		p := newHistoricalTestPeer(provider, 10, conn)
		done := make(chan error, 1)
		go func() {
			done <- p.handleGetBlocks(mustBuildGetBlocksRaw(0, 0, [32]byte{}))
		}()
		select {
		case <-writeEntered:
		case <-time.After(2 * time.Second):
			t.Fatal("conn.Write was not entered")
		}
		provider.mu.Lock()
		provider.view = newLinearStubView(1)
		provider.mu.Unlock()
		close(releaseWrite)
		if err := <-done; err != nil {
			t.Fatalf("handleGetBlocks: %v", err)
		}
		if observedActive || !observedReleased {
			t.Fatalf("view active during Write: active=%v released=%v", observedActive, observedReleased)
		}
		got := mustDecodeInvHashes(t, readWrittenFrames(t, &conn.Buffer)[0])
		if len(got) != 4 {
			t.Fatalf("copied inv page count=%d, want 4 pre-mutation hashes", len(got))
		}

		failConn := &scriptedConn{writeErr: errWriterFailed, writeErrAt: 1}
		provider2 := &stubHistoricalProvider{available: true, view: newLinearStubView(2)}
		pFail := newHistoricalTestPeer(provider2, 10, failConn)
		if err := pFail.handleGetBlocks(mustBuildGetBlocksRaw(0, 0, [32]byte{})); !errors.Is(err, errWriterFailed) {
			t.Fatalf("write error=%v, want %v", err, errWriterFailed)
		}
		if provider2.active.Load() || provider2.releases.Load() != 1 {
			t.Fatalf("provider leaked on failed write: active=%v releases=%d", provider2.active.Load(), provider2.releases.Load())
		}
	})

	t.Run("zero body scan and existing getdata storage rules", func(t *testing.T) {
		h := newTestHarness(t, 4, "127.0.0.1:0", nil)
		blocksDir := filepath.Join(node.BlockStorePath(h.dataDir), "blocks")
		entries, err := os.ReadDir(blocksDir)
		if err != nil {
			t.Fatalf("ReadDir(blocks): %v", err)
		}
		for _, entry := range entries {
			if err := os.Remove(filepath.Join(blocksDir, entry.Name())); err != nil {
				t.Fatalf("Remove(%s): %v", entry.Name(), err)
			}
		}

		conn := &scriptedConn{}
		p := &peer{conn: conn, service: h.service, state: node.PeerState{Addr: "zero-body", HandshakeComplete: true}}
		if err := p.handleGetBlocks(mustBuildGetBlocksRaw(0, 0, [32]byte{})); err != nil {
			t.Fatalf("handleGetBlocks(no bodies): %v", err)
		}
		got := mustDecodeInvHashes(t, readWrittenFrames(t, &conn.Buffer)[0])
		if len(got) != 4 {
			t.Fatalf("inv count=%d, want 4", len(got))
		}
		gdBytes, err := encodeInventoryVectors([]InventoryVector{{Type: MSG_BLOCK, Hash: got[1]}})
		if err != nil {
			t.Fatalf("encodeInventoryVectors(getdata): %v", err)
		}
		gdConn := &scriptedConn{}
		p.conn = gdConn
		if err := p.handleGetData(gdBytes); err != nil {
			t.Fatalf("handleGetData(removed body): %v", err)
		}
		if gdConn.Len() != 0 {
			t.Fatalf("getdata emitted %d bytes for removed body", gdConn.Len())
		}
	})

	t.Run("two open services sharing sync engine keep branch coherence under reorg", func(t *testing.T) {
		dir := t.TempDir()
		cs := node.NewChainState()
		bs, err := node.CreateBlockStore(node.BlockStorePath(dir))
		if err != nil {
			t.Fatalf("CreateBlockStore: %v", err)
		}
		target := consensus.POW_LIMIT
		syncCfg := node.DefaultSyncConfig(&target, node.DevnetGenesisChainID(), node.ChainStatePath(dir))
		se, err := node.NewSyncEngine(cs, bs, syncCfg)
		if err != nil {
			t.Fatalf("NewSyncEngine: %v", err)
		}
		mempool, err := node.NewMempool(cs, bs, node.DevnetGenesisChainID())
		if err != nil {
			t.Fatalf("NewMempool: %v", err)
		}
		se.SetMempool(mempool)
		if _, err := se.ApplyBlock(node.DevnetGenesisBlockBytes(), nil); err != nil {
			t.Fatalf("ApplyBlock(genesis): %v", err)
		}
		ts := uint64(1_777_000_000)
		mineBranch := func(state *node.ChainState, store *node.BlockStore, eng *node.SyncEngine, count int, step uint64) ([][]byte, [][32]byte) {
			raws := make([][]byte, 0, count)
			hashes := make([][32]byte, 0, count)
			for i := 0; i < count; i++ {
				minerCfg := node.DefaultMinerConfig()
				ts += step
				curTS := ts
				minerCfg.TimestampSource = func() uint64 { return curTS }
				miner, err := node.NewMiner(state, store, eng, minerCfg)
				if err != nil {
					t.Fatalf("NewMiner: %v", err)
				}
				mined, err := miner.MineOne(context.Background(), nil)
				if err != nil {
					t.Fatalf("MineOne: %v", err)
				}
				b, err := store.GetBlockByHash(mined.Hash)
				if err != nil {
					t.Fatalf("GetBlockByHash: %v", err)
				}
				raws = append(raws, b)
				hashes = append(hashes, mined.Hash)
			}
			return raws, hashes
		}
		_, wantAlpha := mineBranch(cs, bs, se, 3, 1)

		forkDir := t.TempDir()
		forkCS := node.NewChainState()
		forkBS, err := node.CreateBlockStore(node.BlockStorePath(forkDir))
		if err != nil {
			t.Fatalf("CreateBlockStore(fork): %v", err)
		}
		forkSE, err := node.NewSyncEngine(forkCS, forkBS, node.DefaultSyncConfig(&target, node.DevnetGenesisChainID(), node.ChainStatePath(forkDir)))
		if err != nil {
			t.Fatalf("NewSyncEngine(fork): %v", err)
		}
		if _, err := forkSE.ApplyBlock(node.DevnetGenesisBlockBytes(), nil); err != nil {
			t.Fatalf("ApplyBlock(fork genesis): %v", err)
		}
		ts = 1_777_050_000
		betaBlocks, wantBeta := mineBranch(forkCS, forkBS, forkSE, 4, 2)

		runtimeCfg := node.DefaultPeerRuntimeConfig("devnet", 8)
		mkSvc := func() *Service {
			svc, err := NewService(ServiceConfig{
				BindAddr:          "127.0.0.1:0",
				GenesisHash:       node.DevnetGenesisBlockHash(),
				PeerRuntimeConfig: runtimeCfg,
				PeerManager:       node.NewPeerManager(runtimeCfg),
				SyncConfig:        syncCfg,
				SyncEngine:        se,
				BlockStore:        bs,
				TxMetadataFunc:    testHarnessDefaultTxMetadata,
			})
			if err != nil {
				t.Fatalf("NewService: %v", err)
			}
			if err := svc.Start(context.Background()); err != nil {
				t.Fatalf("Start: %v", err)
			}
			t.Cleanup(func() { _ = svc.Close() })
			return svc
		}
		svcA := mkSvc()
		svcB := mkSvc()

		genesisHash := node.DevnetGenesisBlockHash()
		reqRaw, err := encodeGetBlocksPayload(GetBlocksPayload{LocatorHashes: [][32]byte{genesisHash}})
		if err != nil {
			t.Fatalf("encodeGetBlocksPayload: %v", err)
		}

		stop := make(chan struct{})
		errCh := make(chan error, 8)
		var readersReady sync.WaitGroup
		readersReady.Add(4)
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer close(stop)
			readersReady.Wait()
			for _, blockBytes := range betaBlocks {
				if _, err := se.ApplyBlockWithReorg(blockBytes, nil); err != nil {
					errCh <- errors.Join(errors.New("reorg apply"), err)
					return
				}
			}
		}()

		for _, svc := range []*Service{svcA, svcB} {
			for worker := 0; worker < 2; worker++ {
				curSvc := svc
				wg.Add(1)
				go func() {
					defer wg.Done()
					readySignaled := false
					defer func() {
						if !readySignaled {
							readersReady.Done()
						}
					}()
					for {
						conn := &scriptedConn{}
						p := &peer{conn: conn, service: curSvc, state: node.PeerState{Addr: "coherence-peer", HandshakeComplete: true}}
						if err := p.handleGetBlocks(reqRaw); err != nil {
							errCh <- err
							return
						}
						if conn.Len() > 0 {
							r := bytes.NewReader(conn.Bytes())
							msg, err := readFrame(r, networkMagic("devnet"), consensus.MAX_RELAY_MSG_BYTES)
							if err != nil {
								errCh <- err
								return
							}
							vecs, err := decodeInventoryVectors(msg.Payload)
							if err != nil {
								errCh <- err
								return
							}
							got := make([][32]byte, len(vecs))
							for idx, vec := range vecs {
								got[idx] = vec.Hash
							}
							isAlphaPrefix := len(got) <= len(wantAlpha) && slices.Equal(got, wantAlpha[:len(got)])
							isBetaPrefix := len(got) <= len(wantBeta) && slices.Equal(got, wantBeta[:len(got)])
							if !isAlphaPrefix && !isBetaPrefix {
								errCh <- errors.New("mixed pre-reorg and post-reorg branch hashes")
								return
							}
						}
						if !readySignaled {
							readySignaled = true
							readersReady.Done()
						}
						select {
						case <-stop:
							return
						default:
						}
					}
				}()
			}
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			if err != nil {
				t.Fatal(err)
			}
		}
	})

	t.Run("summary inv preserved and single or empty inv incurs zero ban", func(t *testing.T) {
		h := newTestHarness(t, 1, "127.0.0.1:0", nil)
		src := newTestHarness(t, 1, "127.0.0.1:0", nil)
		nextBlock := src.mineNextBlockBytes(t)
		parsed, err := consensus.ParseBlockBytes(nextBlock)
		if err != nil {
			t.Fatalf("ParseBlockBytes: %v", err)
		}
		nextHash, err := consensus.BlockHash(parsed.HeaderBytes)
		if err != nil {
			t.Fatalf("BlockHash: %v", err)
		}
		h.service.cfg.Now = func() time.Time { return time.Unix(int64(parsed.Header.Timestamp+10), 0) }

		relayConn := &scriptedConn{}
		relayPeer := &peer{conn: relayConn, service: h.service, state: node.PeerState{Addr: "summary-probe", HandshakeComplete: true}}
		h.service.peersMu.Lock()
		h.service.peers["summary-probe"] = relayPeer
		h.service.peersMu.Unlock()

		if err := relayPeer.handleGetBlocks(mustBuildGetBlocksRaw(0, 0, [32]byte{})); err != nil {
			t.Fatalf("relayPeer handleGetBlocks: %v", err)
		}
		reqPeer := &peer{conn: &scriptedConn{}, service: h.service, state: node.PeerState{Addr: "hist-client", HandshakeComplete: true}}
		if err := reqPeer.handleBlock(nextBlock); err != nil {
			t.Fatalf("handleBlock: %v", err)
		}
		relayFrames := readWrittenFrames(t, &relayConn.Buffer)
		if len(relayFrames) != 2 {
			t.Fatalf("relayPeer inv frame count=%d, want 2", len(relayFrames))
		}
		if got := mustDecodeInvHashes(t, relayFrames[0]); !slices.Equal(got, [][32]byte{node.DevnetGenesisBlockHash()}) {
			t.Fatalf("historical inv=%x, want [%x]", got, node.DevnetGenesisBlockHash())
		}
		if got := mustDecodeInvHashes(t, relayFrames[1]); !slices.Equal(got, [][32]byte{nextHash}) {
			t.Fatalf("summary inv=%x, want [%x]", got, nextHash)
		}

		for _, items := range [][]InventoryVector{nil, {{Type: MSG_BLOCK, Hash: nextHash}}, {{Type: MSG_BLOCK, Hash: [32]byte{0x9c}}}} {
			body, err := encodeInventoryVectors(items)
			if err != nil {
				t.Fatalf("encodeInventoryVectors: %v", err)
			}
			hintConn := &scriptedConn{}
			hintPeer := &peer{conn: hintConn, service: h.service, state: node.PeerState{Addr: "hint-peer", HandshakeComplete: true}}
			if err := hintPeer.handleInv(body); err != nil {
				t.Fatalf("handleInv(len=%d): %v", len(items), err)
			}
			if hintPeer.snapshotState().BanScore != 0 {
				t.Fatalf("BanScore=%d, want 0 for inv len=%d", hintPeer.snapshotState().BanScore, len(items))
			}
		}
	})
}
