package p2p

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"
	"os"
	"path/filepath"
	"runtime"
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

func (v *stubHistoricalView) HasTip() bool                  { return v.hasTip }
func (v *stubHistoricalView) TipHeight() uint64             { return v.tipHeight }
func (v *stubHistoricalView) CommittedB() uint64            { return v.committedB }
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
	attempts  atomic.Int32
	calls     atomic.Int32
	releases  atomic.Int32
}

func (p *stubHistoricalProvider) WithHistoricalView(_ context.Context, fn func(HistoricalViewSnapshot) error) (bool, error) {
	p.attempts.Add(1)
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
	svc := &Service{cfg: ServiceConfig{
		GetBlocksBatchSize: batchSize,
		PeerRuntimeConfig:  node.DefaultPeerRuntimeConfig("devnet", 8),
		HistoricalView:     provider,
	}}
	return &peer{conn: conn, service: svc, state: node.PeerState{Addr: "hist-test", HandshakeComplete: true}}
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

func mustBuildHeaderWithDeclaredSize(t *testing.T, command string, declaredSize uint32) []byte {
	t.Helper()
	header, err := buildEnvelopeHeader(networkMagic("devnet"), command, nil)
	if err != nil {
		t.Fatalf("buildEnvelopeHeader(%s): %v", command, err)
	}
	binary.LittleEndian.PutUint32(header[16:20], declaredSize)
	return header[:]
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
		cases := []struct {
			name       string
			count      int
			matchIndex int
			matchHash  [32]byte
			stopHash   [32]byte
			wantHashes [][32]byte
		}{
			{name: "zero locators", count: 0, wantHashes: [][32]byte{syntheticHash(0), syntheticHash(1), syntheticHash(2)}},
			{name: "one locator with stop", count: 1, matchIndex: 0, matchHash: syntheticHash(0), stopHash: syntheticHash(1), wantHashes: [][32]byte{syntheticHash(1)}},
			{name: "thirty three locators", count: 33, matchIndex: 32, matchHash: syntheticHash(1), wantHashes: [][32]byte{syntheticHash(2)}},
			{name: "max 65535 locators", count: 65_535, matchIndex: 65_534, matchHash: syntheticHash(1), stopHash: syntheticHash(2), wantHashes: [][32]byte{syntheticHash(2)}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				provider := &stubHistoricalProvider{available: true, view: view}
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
				if provider.attempts.Load() != 1 || provider.calls.Load() != 1 || provider.releases.Load() != 1 || provider.active.Load() {
					t.Fatalf("provider state=(attempts=%d calls=%d releases=%d active=%v)", provider.attempts.Load(), provider.calls.Load(), provider.releases.Load(), provider.active.Load())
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
			header := mustBuildHeaderWithDeclaredSize(t, messageGetBlk, declaredSize)
			payloadSentinel := errors.New("payload read attempted")
			conn := &scriptedConn{reads: []scriptedRead{{data: header}, {err: payloadSentinel}}}
			provider := &stubHistoricalProvider{available: true, view: newLinearStubView(1)}
			p := newHistoricalTestPeer(provider, 128, conn)
			_, _, err := p.readPostHandshakeFrame(context.Background(), nil)
			var capErr commandPayloadCapError
			if !errors.As(err, &capErr) || capErr.command != messageGetBlk {
				t.Fatalf("size=%d err=%v, want commandPayloadCapError for getblocks", declaredSize, err)
			}
			if len(conn.reads) != 1 || !errors.Is(conn.reads[0].err, payloadSentinel) {
				t.Fatalf("size=%d consumed payload reader beyond 24-byte header", declaredSize)
			}
			if provider.attempts.Load() != 0 || provider.calls.Load() != 0 {
				t.Fatalf("size=%d invoked historical provider: attempts=%d calls=%d", declaredSize, provider.attempts.Load(), provider.calls.Load())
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
		badProvider := &stubHistoricalProvider{available: true, view: newLinearStubView(3)}
		for _, tc := range badPayloads {
			conn := &scriptedConn{}
			p := newHistoricalTestPeer(badProvider, 128, conn)
			if err := p.handleGetBlocks(tc.payload); err == nil {
				t.Fatalf("%s: expected decode error", tc.name)
			}
			if conn.Len() != 0 {
				t.Fatalf("%s: emitted %d bytes on malformed getblocks", tc.name, conn.Len())
			}
		}
		if badProvider.attempts.Load() != 0 || badProvider.calls.Load() != 0 {
			t.Fatalf("malformed payloads invoked historical provider: attempts=%d calls=%d", badProvider.attempts.Load(), badProvider.calls.Load())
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

		getdataOverCap := mustBuildHeaderWithDeclaredSize(t, messageGetData, 135_201)
		gdSentinel := errors.New("payload read attempted")
		gdConn := &scriptedConn{reads: []scriptedRead{{data: getdataOverCap}, {err: gdSentinel}}}
		gdProvider := &stubHistoricalProvider{}
		gdPeer := newHistoricalTestPeer(gdProvider, 128, gdConn)
		_, _, err := gdPeer.readPostHandshakeFrame(context.Background(), nil)
		var gdCapErr commandPayloadCapError
		if !errors.As(err, &gdCapErr) || gdCapErr.command != messageGetData {
			t.Fatalf("getdata 4097 cap err=%v, want commandPayloadCapError", err)
		}
		if len(gdConn.reads) != 1 || !errors.Is(gdConn.reads[0].err, gdSentinel) {
			t.Fatal("getdata 4097 consumed payload reader beyond 24-byte header")
		}
		if gdProvider.attempts.Load() != 0 || gdProvider.calls.Load() != 0 {
			t.Fatalf("getdata smoke invoked historical provider: attempts=%d calls=%d", gdProvider.attempts.Load(), gdProvider.calls.Load())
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
		{name: "ascending multi locator prefers first match", batchSize: 4, locators: [][32]byte{{0xfe}, syntheticHash(2), syntheticHash(5)}, wantStart: 3, wantCount: 4, wantFrames: 1},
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
			provider := &stubHistoricalProvider{available: true, view: view4105}
			p := newHistoricalTestPeer(provider, tc.batchSize, conn)
			raw, err := encodeGetBlocksPayload(GetBlocksPayload{LocatorHashes: tc.locators, StopHash: tc.stopHash})
			if err != nil {
				t.Fatalf("encodeGetBlocksPayload: %v", err)
			}
			if err := p.handleGetBlocks(raw); err != nil {
				t.Fatalf("handleGetBlocks: %v", err)
			}
			if provider.attempts.Load() != 1 || provider.calls.Load() != 1 || provider.releases.Load() != 1 || provider.active.Load() {
				t.Fatalf("provider state=(attempts=%d calls=%d releases=%d active=%v)", provider.attempts.Load(), provider.calls.Load(), provider.releases.Load(), provider.active.Load())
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
		provStart := &stubHistoricalProvider{available: true, view: gapStart}
		pStart := newHistoricalTestPeer(provStart, 10, connStart)
		if err := pStart.handleGetBlocks(mustBuildGetBlocksRaw(0, 0, [32]byte{})); err != nil {
			t.Fatalf("handleGetBlocks(start gap): %v", err)
		}
		if provStart.attempts.Load() != 1 || provStart.calls.Load() != 1 || provStart.releases.Load() != 1 {
			t.Fatalf("start gap provider=(%d,%d,%d)", provStart.attempts.Load(), provStart.calls.Load(), provStart.releases.Load())
		}
		if connStart.Len() != 0 {
			t.Fatalf("expected silence on missing start height, got %d bytes", connStart.Len())
		}

		gapMid := newLinearStubView(10)
		gapMid.missingAt = map[uint64]bool{7: true}
		connMid := &scriptedConn{}
		provMid := &stubHistoricalProvider{available: true, view: gapMid}
		pMid := newHistoricalTestPeer(provMid, 10, connMid)
		raw, err := encodeGetBlocksPayload(GetBlocksPayload{LocatorHashes: [][32]byte{syntheticHash(4)}})
		if err != nil {
			t.Fatalf("encodeGetBlocksPayload: %v", err)
		}
		if err := pMid.handleGetBlocks(raw); err != nil {
			t.Fatalf("handleGetBlocks(mid gap): %v", err)
		}
		if provMid.attempts.Load() != 1 || provMid.calls.Load() != 1 || provMid.releases.Load() != 1 {
			t.Fatalf("mid gap provider=(%d,%d,%d)", provMid.attempts.Load(), provMid.calls.Load(), provMid.releases.Load())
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
			if tc.provider.attempts.Load() != 1 || tc.provider.active.Load() || tc.provider.calls.Load() != tc.wantRel || tc.provider.releases.Load() != tc.wantRel || conn.Len() != 0 {
				t.Fatalf("%s: attempts=%d active=%v calls=%d releases=%d bytes=%d", tc.name, tc.provider.attempts.Load(), tc.provider.active.Load(), tc.provider.calls.Load(), tc.provider.releases.Load(), conn.Len())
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
		runPostLockCancelCase(t, h.blockStore)
	})

	t.Run("zero stop hash skips zero canonical entry", func(t *testing.T) {
		zeroMidView := &stubHistoricalView{
			hasTip:    true,
			tipHeight: 2,
			hashes:    map[uint64][32]byte{0: syntheticHash(0), 1: {}, 2: syntheticHash(2)},
			byHash:    map[[32]byte]uint64{syntheticHash(0): 0, {}: 1, syntheticHash(2): 2},
		}
		conn := &scriptedConn{}
		prov := &stubHistoricalProvider{available: true, view: zeroMidView}
		p := newHistoricalTestPeer(prov, 10, conn)
		if err := p.handleGetBlocks(mustBuildGetBlocksRaw(0, 0, [32]byte{})); err != nil {
			t.Fatalf("handleGetBlocks: %v", err)
		}
		got := mustDecodeInvHashes(t, readWrittenFrames(t, &conn.Buffer)[0])
		if !slices.Equal(got, [][32]byte{syntheticHash(0), {}, syntheticHash(2)}) {
			t.Fatalf("hashes=%x, want full 3-block span across zero hash", got)
		}
	})

	t.Run("canceled context precedence chainMu freedom and header batch fallback", func(t *testing.T) {
		runServiceCanceledCtxCase(t)
		runProviderPrecedenceAndChainMuCase(t, view4105)
		runHeaderBatchFallbackCase(t, view4105)
	})
}

func initGenesisTestChain(t *testing.T) (*node.ChainState, *node.BlockStore, *node.SyncEngine, node.SyncConfig) {
	t.Helper()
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
	return cs, bs, se, syncCfg
}

func storeTaggedTestBlock(t *testing.T, store *node.BlockStore, tag uint64) (string, [32]byte) {
	t.Helper()
	header := make([]byte, consensus.BLOCK_HEADER_BYTES)
	binary.LittleEndian.PutUint64(header[consensus.BLOCK_HEADER_BYTES-8:], tag)
	hash, err := consensus.BlockHash(header)
	if err != nil {
		t.Fatalf("BlockHash(%d): %v", tag, err)
	}
	if err := store.StoreBlock(hash, header, []byte("blk")); err != nil {
		t.Fatalf("StoreBlock(%d): %v", tag, err)
	}
	return hex.EncodeToString(hash[:]), hash
}

func startHistoricalTestService(t *testing.T, ctx context.Context, bs *node.BlockStore, se *node.SyncEngine, syncCfg node.SyncConfig) *Service {
	t.Helper()
	runtimeCfg := node.DefaultPeerRuntimeConfig("devnet", 8)
	svc, err := NewService(ServiceConfig{
		BindAddr: "127.0.0.1:0", GenesisHash: node.DevnetGenesisBlockHash(),
		PeerRuntimeConfig: runtimeCfg, PeerManager: node.NewPeerManager(runtimeCfg),
		SyncConfig: syncCfg, SyncEngine: se, BlockStore: bs, TxMetadataFunc: testHarnessDefaultTxMetadata,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	if err := svc.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = svc.Close() })
	return svc
}

func runServiceCanceledCtxCase(t *testing.T) {
	t.Helper()
	_, bs, se, syncCfg := initGenesisTestChain(t)
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	svc := startHistoricalTestService(t, canceledCtx, bs, se, syncCfg)
	conn := &scriptedConn{}
	p := &peer{conn: conn, service: svc, state: node.PeerState{Addr: "canceled-svc", HandshakeComplete: true}}
	if _, err := p.blockInventoryAfterLocators(GetBlocksPayload{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("blockInventoryAfterLocators err=%v, want context.Canceled", err)
	}
	if err := p.handleGetBlocks(mustBuildGetBlocksRaw(0, 0, [32]byte{})); !errors.Is(err, context.Canceled) || conn.Len() != 0 {
		t.Fatalf("handleGetBlocks err=%v bytes=%d, want context.Canceled with silence", err, conn.Len())
	}
}

func runProviderPrecedenceAndChainMuCase(t *testing.T, view HistoricalViewSnapshot) {
	t.Helper()
	bs, err := node.CreateBlockStore(node.BlockStorePath(t.TempDir()))
	if err != nil {
		t.Fatalf("CreateBlockStore: %v", err)
	}
	genHash := node.DevnetGenesisBlockHash()
	if err := bs.RestoreCanonicalIndex([]string{hex.EncodeToString(genHash[:])}); err != nil {
		t.Fatalf("RestoreCanonicalIndex: %v", err)
	}
	prov := &stubHistoricalProvider{available: true, view: view}
	svc := &Service{cfg: ServiceConfig{
		BlockStore: bs, HistoricalView: prov, GetBlocksBatchSize: 2,
		PeerRuntimeConfig: node.DefaultPeerRuntimeConfig("devnet", 8),
	}}
	svc.chainMu.Lock()
	locked := true
	defer func() {
		if locked {
			svc.chainMu.Unlock()
		}
	}()
	done := make(chan error, 1)
	conn := &scriptedConn{}
	p := &peer{conn: conn, service: svc, state: node.PeerState{Addr: "prec-chainmu", HandshakeComplete: true}}
	go func() {
		if _, err := p.blockInventoryAfterLocators(GetBlocksPayload{}); err != nil {
			done <- err
			return
		}
		done <- p.handleGetBlocks(mustBuildGetBlocksRaw(0, 0, [32]byte{}))
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("handleGetBlocks under held chainMu: %v", err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("handleGetBlocks acquired Service.chainMu")
	}
	svc.chainMu.Unlock()
	locked = false
	if prov.calls.Load() != 2 {
		t.Fatalf("HistoricalView calls=%d, want 2 (precedence over BlockStore)", prov.calls.Load())
	}
	got := mustDecodeInvHashes(t, readWrittenFrames(t, &conn.Buffer)[0])
	if !slices.Equal(got, [][32]byte{syntheticHash(0), syntheticHash(1)}) {
		t.Fatalf("precedence hashes=%x, want synthetic view hashes", got)
	}
}

func runHeaderBatchFallbackCase(t *testing.T, view HistoricalViewSnapshot) {
	t.Helper()
	prov := &stubHistoricalProvider{available: true, view: view}
	conn := &scriptedConn{}
	svc := &Service{cfg: ServiceConfig{
		HistoricalView: prov, GetBlocksBatchSize: 0,
		SyncConfig:        node.SyncConfig{HeaderBatchLimit: 2},
		PeerRuntimeConfig: node.DefaultPeerRuntimeConfig("devnet", 8),
	}}
	p := &peer{conn: conn, service: svc, state: node.PeerState{Addr: "hdr-fallback", HandshakeComplete: true}}
	if err := p.handleGetBlocks(mustBuildGetBlocksRaw(0, 0, [32]byte{})); err != nil {
		t.Fatalf("handleGetBlocks(HeaderBatchLimit): %v", err)
	}
	got := mustDecodeInvHashes(t, readWrittenFrames(t, &conn.Buffer)[0])
	if len(got) != 2 || got[0] != syntheticHash(0) || got[1] != syntheticHash(1) {
		t.Fatalf("HeaderBatchLimit fallback got=%x, want 2 items", got)
	}
}

type precheckCancelContext struct {
	context.Context
	cancel         context.CancelFunc
	store          *node.BlockStore
	branch         []string
	calls          atomic.Int32
	writerDone     chan error
	writerEarly    atomic.Bool
	writerEarlyErr atomic.Pointer[error]
}

func (c *precheckCancelContext) Err() error {
	switch c.calls.Add(1) {
	case 1:
		c.cancel()
		return nil
	case 2:
		if c.store != nil {
			go func() { c.writerDone <- c.store.RestoreCanonicalIndex(c.branch) }()
			timer := time.NewTimer(40 * time.Millisecond)
			defer timer.Stop()
			select {
			case wErr := <-c.writerDone:
				c.writerEarly.Store(true)
				if wErr != nil {
					c.writerEarlyErr.Store(&wErr)
				}
			case <-timer.C:
			}
		}
	}
	return c.Context.Err()
}

func runPostLockCancelCase(t *testing.T, store *node.BlockStore) {
	t.Helper()
	baseCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	genHash := node.DevnetGenesisBlockHash()
	ctx := &precheckCancelContext{Context: baseCtx, cancel: cancel, store: store, branch: []string{hex.EncodeToString(genHash[:])}, writerDone: make(chan error, 1)}
	var fnCalled atomic.Bool
	avail, err := (blockStoreHistoricalViewProvider{store: store}).WithHistoricalView(ctx, func(HistoricalViewSnapshot) error {
		fnCalled.Store(true)
		return nil
	})
	if ctx.writerEarly.Load() {
		if errPtr := ctx.writerEarlyErr.Load(); errPtr != nil {
			t.Fatalf("writer completed with error during second Err(): %v", *errPtr)
		}
		t.Fatal("writer completed during second Err() before snapshot read lock")
	}
	if ctx.calls.Load() >= 2 {
		select {
		case wErr := <-ctx.writerDone:
			if wErr != nil {
				t.Fatalf("RestoreCanonicalIndex after post-lock cancel: %v", wErr)
			}
		case <-time.After(500 * time.Millisecond):
			t.Fatal("writer remained blocked after WithHistoricalView returned")
		}
	}
	if avail || !errors.Is(err, context.Canceled) || fnCalled.Load() {
		t.Fatalf("post-lock cancel=(avail=%v err=%v fnCalled=%v), want (false, Canceled, false)", avail, err, fnCalled.Load())
	}
	if ctx.calls.Load() < 2 {
		t.Fatalf("Err call count=%d, want >= 2", ctx.calls.Load())
	}
}

func TestHistoricalServingBounds(t *testing.T) {
	makeBoundView := func(tip, b, heldB uint64, heldOK bool) *stubHistoricalView {
		v := newLinearStubView(111)
		v.tipHeight, v.committedB, v.heldB, v.heldOK = tip, b, heldB, heldOK
		return v
	}

	maxU64View := &stubHistoricalView{
		hasTip:    true,
		tipHeight: math.MaxUint64,
		hashes:    map[uint64][32]byte{0: syntheticHash(3), math.MaxUint64 - 1: syntheticHash(1), math.MaxUint64: syntheticHash(2)},
		byHash:    map[[32]byte]uint64{syntheticHash(3): 0, syntheticHash(1): math.MaxUint64 - 1, syntheticHash(2): math.MaxUint64},
	}

	beyondTipView := newLinearStubView(5)
	beyondTipView.tipHeight = 2

	noTipWithDataView := newLinearStubView(4)
	noTipWithDataView.hasTip = false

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
		{name: "no tip flag with populated index silence", available: true, view: noTipWithDataView, locators: nil, wantCount: 0},
		{name: "locator at tip silence", available: true, view: makeBoundView(110, 0, 0, false), locators: [][32]byte{syntheticHash(110)}, wantCount: 0},
		{name: "tip first then earlier no fallthrough", available: true, view: makeBoundView(110, 0, 0, false), locators: [][32]byte{syntheticHash(110), syntheticHash(5)}, wantCount: 0},
		{name: "tip zero genesis locator silence", available: true, view: newLinearStubView(1), locators: [][32]byte{syntheticHash(0)}, wantCount: 0},
		{name: "tip zero empty locators serves genesis", available: true, view: newLinearStubView(1), locators: nil, wantCount: 1, wantFirst: 0},
		{name: "max uint64 tip locator silence", available: true, view: maxU64View, locators: [][32]byte{syntheticHash(2)}, wantCount: 0},
		{name: "max uint64 predecessor serves tip", available: true, view: maxU64View, locators: [][32]byte{syntheticHash(1)}, wantCount: 1, wantFirst: math.MaxUint64},
		{name: "locator at tip stops before height tip+1", available: true, view: beyondTipView, locators: [][32]byte{syntheticHash(2)}, wantCount: 0},
		{name: "beyond tip locator silence", available: true, view: beyondTipView, locators: [][32]byte{syntheticHash(3)}, wantCount: 0},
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
			provider := &stubHistoricalProvider{available: tc.available, view: tc.view}
			p := newHistoricalTestPeer(provider, 500, conn)
			raw, err := encodeGetBlocksPayload(GetBlocksPayload{LocatorHashes: tc.locators})
			if err != nil {
				t.Fatalf("encodeGetBlocksPayload: %v", err)
			}
			if err := p.handleGetBlocks(raw); err != nil {
				t.Fatalf("handleGetBlocks: %v", err)
			}
			wantCalls := int32(0)
			if tc.available {
				wantCalls = 1
			}
			if provider.attempts.Load() != 1 || provider.calls.Load() != wantCalls || provider.releases.Load() != wantCalls || provider.active.Load() {
				t.Fatalf("provider state=(attempts=%d calls=%d releases=%d active=%v), wantCalls=%d", provider.attempts.Load(), provider.calls.Load(), provider.releases.Load(), provider.active.Load(), wantCalls)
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

func fetchHistoricalInvPage(svc *Service, reqRaw []byte) ([][32]byte, error) {
	conn := &scriptedConn{}
	p := &peer{conn: conn, service: svc, state: node.PeerState{Addr: "coherence-peer", HandshakeComplete: true}}
	if err := p.handleGetBlocks(reqRaw); err != nil {
		return nil, err
	}
	if conn.Len() == 0 {
		return nil, errors.New("empty inv page with committed tip")
	}
	msg, err := readFrame(bytes.NewReader(conn.Bytes()), networkMagic("devnet"), consensus.MAX_RELAY_MSG_BYTES)
	if err != nil {
		return nil, err
	}
	vecs, err := decodeInventoryVectors(msg.Payload)
	if err != nil {
		return nil, err
	}
	got := make([][32]byte, len(vecs))
	for i, vec := range vecs {
		got[i] = vec.Hash
	}
	return got, nil
}

func stopAndWaitCoherenceWorkers(t *testing.T, closeStop func(), wg *sync.WaitGroup) {
	t.Helper()
	closeStop()
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("coherence readers deadlocked")
	}
}

func startCoherenceReaders(
	svcs []*Service,
	reqRaw []byte,
	wantAlpha, wantBeta [][32]byte,
) (closeStop func(), wait func(*testing.T), sawAlpha, sawBeta []atomic.Bool, errCh chan error) {
	stop := make(chan struct{})
	var stopOnce sync.Once
	closeStop = func() { stopOnce.Do(func() { close(stop) }) }
	sawAlpha = make([]atomic.Bool, len(svcs))
	sawBeta = make([]atomic.Bool, len(svcs))
	errCh = make(chan error, 16)
	var wg sync.WaitGroup
	for idx, svc := range svcs {
		workerIdx, curSvc := idx, svc
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				got, err := fetchHistoricalInvPage(curSvc, reqRaw)
				if err != nil {
					errCh <- err
					return
				}
				switch {
				case slices.Equal(got, wantAlpha):
					sawAlpha[workerIdx].Store(true)
				case slices.Equal(got, wantBeta):
					sawBeta[workerIdx].Store(true)
				default:
					errCh <- errors.New("inconsistent branch page")
					return
				}
			}
		}()
	}
	wait = func(t *testing.T) {
		t.Helper()
		stopAndWaitCoherenceWorkers(t, closeStop, &wg)
		close(errCh)
		for err := range errCh {
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	return closeStop, wait, sawAlpha, sawBeta, errCh
}

func waitCoherenceFlags(
	t *testing.T,
	errCh <-chan error,
	waitWorkers func(*testing.T),
	flags []atomic.Bool,
	timeout time.Duration,
	requireAll bool,
	label string,
) {
	t.Helper()
	want := len(flags)
	if !requireAll {
		want = min(len(flags), 1)
	}
	for deadline := time.Now().Add(timeout); time.Now().Before(deadline); runtime.Gosched() {
		select {
		case err := <-errCh:
			waitWorkers(t)
			t.Fatalf("reader error before %s observation: %v", label, err)
		default:
		}
		hits := 0
		for i := range flags {
			if flags[i].Load() {
				hits++
			}
		}
		if hits >= want {
			return
		}
	}
	waitWorkers(t)
	t.Fatalf("timed out waiting for %s observations", label)
}

func runHistoricalViewDrainProbe(store *node.BlockStore, wantHash [32]byte, next []string) error {
	stop := make(chan struct{})
	var stopOnce sync.Once
	closeStop := func() { stopOnce.Do(func() { close(stop) }) }
	defer closeStop()
	entered := make(chan struct{})
	errCh := make(chan error, 1)
	var wg sync.WaitGroup
	_, err := (blockStoreHistoricalViewProvider{store: store}).WithHistoricalView(context.Background(), func(snap HistoricalViewSnapshot) error {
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
				if err := probeHistoricalViewHeightOne(snap, wantHash); err != nil {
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

func probeHistoricalViewHeightOne(snap HistoricalViewSnapshot, wantHash [32]byte) error {
	_ = snap.HasTip()
	_ = snap.TipHeight()
	h, ok, err := snap.CanonicalHashAt(1)
	if err != nil {
		if err.Error() != "canonical snapshot expired" {
			return err
		}
	} else if !ok || h != wantHash {
		return errors.New("CanonicalHashAt mismatch")
	}
	locH, locFound, err := snap.LookupCanonicalLocator(wantHash)
	if err != nil {
		if err.Error() != "canonical snapshot expired" {
			return err
		}
	} else if !locFound || locH != 1 {
		return errors.New("LookupCanonicalLocator mismatch")
	}
	return nil
}

type lockProbeState struct {
	store         *node.BlockStore
	stopProbe     chan struct{}
	stopAfterIter atomic.Int64
	inCall        atomic.Bool
	iters         atomic.Int64
	lastTip       atomic.Uint64
}

func (p *lockProbeState) run() error {
	for {
		select {
		case <-p.stopProbe:
			return nil
		default:
		}
		p.inCall.Store(true)
		var tip uint64
		err := p.store.WithCanonicalSnapshot(func(s *node.CanonicalSnapshot) error {
			tip = s.TipHeight()
			return nil
		})
		p.inCall.Store(false)
		if err != nil {
			return err
		}
		p.lastTip.Store(tip)
		n := p.iters.Add(1)
		if stopAt := p.stopAfterIter.Load(); stopAt > 0 && n >= stopAt {
			return nil
		}
	}
}

func (p *lockProbeState) waitFrozen(writerDone <-chan error, writerConsumed *atomic.Bool) (int64, error) {
	deadline := time.Now().Add(500 * time.Millisecond)
	var frozenSince time.Time
	var frozenIter int64
	for time.Now().Before(deadline) {
		select {
		case wErr := <-writerDone:
			writerConsumed.Store(true)
			return 0, errors.Join(errors.New("writer completed before historical view released"), wErr)
		default:
		}
		cur := p.iters.Load()
		if !p.inCall.Load() || cur != frozenIter {
			frozenIter, frozenSince = cur, time.Time{}
			runtime.Gosched()
			continue
		}
		if frozenSince.IsZero() {
			frozenSince = time.Now()
		} else if time.Since(frozenSince) >= 5*time.Millisecond {
			return frozenIter, nil
		}
		runtime.Gosched()
	}
	return 0, errors.New("probe did not freeze behind queued writer")
}

func verifyBarrierSnapshot(snap HistoricalViewSnapshot, a1Hash [32]byte) error {
	if !snap.HasTip() || snap.TipHeight() != 1 {
		return errors.New("unexpected tip inside barrier snapshot")
	}
	if h, found, err := snap.LookupCanonicalLocator(a1Hash); err != nil || !found || h != 1 {
		return errors.New("unexpected alpha locator height")
	}
	if got, ok, err := snap.CanonicalHashAt(1); err != nil || !ok || got != a1Hash {
		return errors.New("unexpected alpha hash at height 1")
	}
	return nil
}

func (p *lockProbeState) finish(probeDone <-chan error, closeStop func(), firstErr error) (bool, error) {
	if firstErr != nil {
		closeStop()
	}
	var pErr error
	select {
	case pErr = <-probeDone:
	case <-time.After(500 * time.Millisecond):
		closeStop()
		if firstErr != nil {
			return false, firstErr
		}
		return false, errors.New("probe did not stop after barrier exit")
	}
	if firstErr != nil {
		return false, firstErr
	}
	if pErr != nil {
		return false, pErr
	}
	return p.lastTip.Load() == 3, nil
}

func runAdapterBarrierAttempt(store *node.BlockStore, a1Hash [32]byte, branchBeta []string) (bool, error) {
	probe := &lockProbeState{store: store, stopProbe: make(chan struct{})}
	var stopOnce sync.Once
	closeStop := func() { stopOnce.Do(func() { close(probe.stopProbe) }) }
	defer closeStop()

	probeDone := make(chan error, 1)
	go func() { probeDone <- probe.run() }()
	for deadline := time.Now().Add(500 * time.Millisecond); probe.iters.Load() < 2; runtime.Gosched() {
		if time.Now().After(deadline) {
			return probe.finish(probeDone, closeStop, errors.New("probe did not warm up before barrier"))
		}
	}

	writerDone := make(chan error, 1)
	var writerStarted, writerConsumed atomic.Bool
	_, viewErr := (blockStoreHistoricalViewProvider{store: store}).WithHistoricalView(context.Background(), func(snap HistoricalViewSnapshot) error {
		writerStarted.Store(true)
		go func() { writerDone <- store.RestoreCanonicalIndex(branchBeta) }()
		frozenIter, err := probe.waitFrozen(writerDone, &writerConsumed)
		if err != nil {
			return err
		}
		probe.stopAfterIter.Store(frozenIter + 1)
		if err := verifyBarrierSnapshot(snap, a1Hash); err != nil {
			return err
		}
		if !probe.inCall.Load() || probe.iters.Load() != frozenIter {
			return errors.New("probe advanced before historical view released")
		}
		select {
		case wErr := <-writerDone:
			writerConsumed.Store(true)
			return errors.Join(errors.New("writer completed before historical view released"), wErr)
		default:
			return nil
		}
	})
	if viewErr != nil {
		closeStop()
	}
	if writerStarted.Load() && !writerConsumed.Load() {
		select {
		case wErr := <-writerDone:
			if viewErr == nil {
				viewErr = wErr
			}
		case <-time.After(500 * time.Millisecond):
			if viewErr == nil {
				viewErr = errors.New("writer barrier timed out")
			}
		}
	}
	return probe.finish(probeDone, closeStop, viewErr)
}

func TestHistoricalServingCoherence(t *testing.T) {
	t.Run("view released before socket write and survives post-view mutation or write failure", func(t *testing.T) {
		provider := &stubHistoricalProvider{available: true, view: newLinearStubView(4)}
		writeEntered := make(chan struct{})
		releaseWrite := make(chan struct{})
		release := sync.OnceFunc(func() { close(releaseWrite) })
		t.Cleanup(release)
		var observedActive, observedReleased bool
		var once sync.Once
		writeHook := func(n int) {
			if n != 1 {
				return
			}
			observedActive, observedReleased = provider.active.Load(), provider.releases.Load() == 1
			once.Do(func() { close(writeEntered) })
			<-releaseWrite
		}
		conn := &scriptedConn{writeHook: writeHook}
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
		release()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("handleGetBlocks: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("handleGetBlocks did not finish after release")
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
		mineBranch := func(state *node.ChainState, store *node.BlockStore, eng *node.SyncEngine, tsStart uint64, count int, step uint64) ([][]byte, [][32]byte) {
			raws, hashes := make([][]byte, 0, count), make([][32]byte, 0, count)
			ts := tsStart
			for i := 0; i < count; i++ {
				ts += step
				curTS := ts
				minerCfg := node.DefaultMinerConfig()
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
				raws, hashes = append(raws, b), append(hashes, mined.Hash)
			}
			return raws, hashes
		}

		cs, bs, se, syncCfg := initGenesisTestChain(t)
		_, wantAlpha := mineBranch(cs, bs, se, 1_777_000_000, 3, 1)

		forkCS, forkBS, forkSE, _ := initGenesisTestChain(t)
		betaBlocks, wantBeta := mineBranch(forkCS, forkBS, forkSE, 1_777_050_000, 4, 2)

		svcA := startHistoricalTestService(t, context.Background(), bs, se, syncCfg)
		svcB := startHistoricalTestService(t, context.Background(), bs, se, syncCfg)
		reqRaw, err := encodeGetBlocksPayload(GetBlocksPayload{LocatorHashes: [][32]byte{node.DevnetGenesisBlockHash()}})
		if err != nil {
			t.Fatalf("encodeGetBlocksPayload: %v", err)
		}

		_, waitWorkers, sawAlpha, sawBeta, errCh := startCoherenceReaders([]*Service{svcA, svcA, svcB, svcB}, reqRaw, wantAlpha, wantBeta)
		waitCoherenceFlags(t, errCh, waitWorkers, sawAlpha, 5*time.Second, true, "alpha")
		for _, blockBytes := range betaBlocks {
			if _, err := se.ApplyBlockWithReorg(blockBytes, nil); err != nil {
				waitWorkers(t)
				t.Fatalf("reorg apply: %v", err)
			}
		}
		waitCoherenceFlags(t, errCh, waitWorkers, sawBeta, 5*time.Second, true, "beta")
		waitWorkers(t)
	})

	t.Run("blockstore view adapter keeps snapshot tip coherence across lock barrier and asymmetric reorg", func(t *testing.T) {
		store, err := node.CreateBlockStore(node.BlockStorePath(t.TempDir()))
		if err != nil {
			t.Fatalf("CreateBlockStore: %v", err)
		}
		gHex, gHash := storeTaggedTestBlock(t, store, 1)
		a1Hex, a1Hash := storeTaggedTestBlock(t, store, 2)
		b1Hex, b1Hash := storeTaggedTestBlock(t, store, 3)
		b2Hex, b2Hash := storeTaggedTestBlock(t, store, 4)
		b3Hex, b3Hash := storeTaggedTestBlock(t, store, 5)
		branchAlpha, branchBeta := []string{gHex, a1Hex}, []string{gHex, b1Hex, b2Hex, b3Hex}
		sawBlockedBeta := false
		for attempt := 0; attempt < 5; attempt++ {
			if err := store.RestoreCanonicalIndex(branchAlpha); err != nil {
				t.Fatalf("RestoreCanonicalIndex(alpha attempt %d): %v", attempt, err)
			}
			ok, err := runAdapterBarrierAttempt(store, a1Hash, branchBeta)
			if err != nil {
				t.Fatalf("WithHistoricalView barrier: %v", err)
			}
			if ok {
				sawBlockedBeta = true
				break
			}
		}
		if !sawBlockedBeta {
			t.Fatal("blocked snapshot probe did not observe branchBeta after barrier exit")
		}
		if err := store.RestoreCanonicalIndex(branchAlpha); err != nil {
			t.Fatalf("RestoreCanonicalIndex(reset alpha): %v", err)
		}

		svc := &Service{cfg: ServiceConfig{BlockStore: store, GetBlocksBatchSize: 128, PeerRuntimeConfig: node.DefaultPeerRuntimeConfig("devnet", 8)}}
		reqRaw, err := encodeGetBlocksPayload(GetBlocksPayload{LocatorHashes: [][32]byte{gHash}})
		if err != nil {
			t.Fatalf("encodeGetBlocksPayload: %v", err)
		}
		svcs := []*Service{svc, svc, svc, svc, svc, svc}
		_, waitWorkers, sawAlpha, sawBeta, errCh := startCoherenceReaders(svcs, reqRaw, [][32]byte{a1Hash}, [][32]byte{b1Hash, b2Hash, b3Hash})
		waitCoherenceFlags(t, errCh, waitWorkers, sawAlpha, 500*time.Millisecond, false, "alpha")
		if err := store.RestoreCanonicalIndex(branchBeta); err != nil {
			waitWorkers(t)
			t.Fatal(err)
		}
		waitCoherenceFlags(t, errCh, waitWorkers, sawBeta, 500*time.Millisecond, false, "beta")
		for i := 0; i < 30; i++ {
			select {
			case err := <-errCh:
				waitWorkers(t)
				t.Fatal(err)
			default:
			}
			target := branchAlpha
			if i%2 == 1 {
				target = branchBeta
			}
			if err := store.RestoreCanonicalIndex(target); err != nil {
				waitWorkers(t)
				t.Fatal(err)
			}
		}
		waitWorkers(t)
	})

	t.Run("return boundary drains in-flight view callers before releasing read lock", func(t *testing.T) {
		store, err := node.CreateBlockStore(node.BlockStorePath(t.TempDir()))
		if err != nil {
			t.Fatalf("CreateBlockStore: %v", err)
		}
		gHex, _ := storeTaggedTestBlock(t, store, 11)
		aHex, aHash := storeTaggedTestBlock(t, store, 12)
		bHex, bHash := storeTaggedTestBlock(t, store, 13)
		branchA, branchB := []string{gHex, aHex}, []string{gHex, bHex}
		for round := 0; round < 24; round++ {
			cur, next, want := branchA, branchB, aHash
			if round%2 == 1 {
				cur, next, want = branchB, branchA, bHash
			}
			if err := store.RestoreCanonicalIndex(cur); err != nil {
				t.Fatalf("RestoreCanonicalIndex(%d): %v", round, err)
			}
			if err := runHistoricalViewDrainProbe(store, want, next); err != nil {
				t.Fatalf("round %d: %v", round, err)
			}
		}
	})

	t.Run("summary inv preserved and single or empty inv incurs zero ban", func(t *testing.T) {
		h, src := newTestHarness(t, 1, "127.0.0.1:0", nil), newTestHarness(t, 1, "127.0.0.1:0", nil)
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
			hintPeer := &peer{conn: &scriptedConn{}, service: h.service, state: node.PeerState{Addr: "hint-peer", HandshakeComplete: true}}
			if err := hintPeer.handleInv(body); err != nil {
				t.Fatalf("handleInv(len=%d): %v", len(items), err)
			}
			if hintPeer.snapshotState().BanScore != 0 {
				t.Fatalf("BanScore=%d, want 0 for inv len=%d", hintPeer.snapshotState().BanScore, len(items))
			}
		}
	})
}
