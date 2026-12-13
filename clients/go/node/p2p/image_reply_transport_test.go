package p2p

import (
	"bytes"
	"context"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/consensus"
)

type transportReadStep struct {
	data  []byte
	err   error
	after func()
}

type transportReadRecord struct {
	ptr    uintptr
	live   *byte
	reqLen int
	capLen int
	offset int
}

// transportProbeConn is an allocation-neutral net.Conn fixture that scripts reads,
// records native payload read buffers, and captures deadline/write/read order.
type transportProbeConn struct {
	steps        []transportReadStep
	stepIdx      int
	stepOff      int
	totalRead    int
	payloadStart int
	records      []transportReadRecord
	deadlines    []time.Time
	writeDeadln  []time.Time
	writes       [][]byte
	events       []string
	writeHook    func([]byte) (int, error)
	recordBufs   bool
	recordEvents bool
	closed       atomic.Bool
}

func (c *transportProbeConn) reset() {
	c.stepIdx = 0
	c.stepOff = 0
	c.totalRead = 0
	clear(c.records)
	c.records = c.records[:0]
	c.deadlines = c.deadlines[:0]
	c.writeDeadln = c.writeDeadln[:0]
	c.writes = c.writes[:0]
	c.events = c.events[:0]
	c.closed.Store(false)
}

func (c *transportProbeConn) Read(p []byte) (int, error) {
	if c.recordEvents {
		c.events = append(c.events, "read")
	}
	if c.recordBufs && c.totalRead >= c.payloadStart && len(p) > 0 {
		c.records = append(c.records, transportReadRecord{
			ptr:    uintptr(unsafe.Pointer(unsafe.SliceData(p))),
			live:   unsafe.SliceData(p),
			reqLen: len(p),
			capLen: cap(p),
			offset: c.totalRead - c.payloadStart,
		})
	}
	if c.stepIdx >= len(c.steps) {
		return 0, io.EOF
	}
	step := &c.steps[c.stepIdx]
	n := 0
	if c.stepOff < len(step.data) {
		n = copy(p, step.data[c.stepOff:])
		c.stepOff += n
		c.totalRead += n
		if c.stepOff < len(step.data) {
			return n, nil
		}
	}
	err := step.err
	after := step.after
	c.stepIdx++
	c.stepOff = 0
	if after != nil {
		after()
	}
	return n, err
}

func (c *transportProbeConn) Write(p []byte) (int, error) {
	if c.recordEvents {
		c.events = append(c.events, "write")
	}
	if c.writeHook != nil {
		return c.writeHook(p)
	}
	c.writes = append(c.writes, bytes.Clone(p))
	return len(p), nil
}

func (c *transportProbeConn) Close() error                { c.closed.Store(true); return nil }
func (c *transportProbeConn) LocalAddr() net.Addr         { return stubAddr("local") }
func (c *transportProbeConn) RemoteAddr() net.Addr        { return stubAddr("remote") }
func (c *transportProbeConn) SetDeadline(time.Time) error { return nil }
func (c *transportProbeConn) SetReadDeadline(t time.Time) error {
	if c.recordEvents {
		c.events = append(c.events, "read-deadline")
	}
	c.deadlines = append(c.deadlines, t)
	return nil
}

func (c *transportProbeConn) SetWriteDeadline(t time.Time) error {
	c.writeDeadln = append(c.writeDeadln, t)
	return nil
}

// transportPipeRecorder wraps a pipe peer conn to record native payload slice addresses and capacities.
type transportPipeRecorder struct {
	net.Conn
	mu           sync.Mutex
	totalRead    int64
	payloadStart int64
	payloadLen   int64
	records      []transportReadRecord
	capturing    bool
}

func (r *transportPipeRecorder) start(payloadStart, payloadLen int64) {
	r.mu.Lock()
	r.totalRead = 0
	r.payloadStart = payloadStart
	r.payloadLen = payloadLen
	r.records = nil
	r.capturing = true
	r.mu.Unlock()
}

func (r *transportPipeRecorder) stop() []transportReadRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.capturing = false
	return slices.Clone(r.records)
}

func (r *transportPipeRecorder) bytesRead() int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.totalRead
}

func (r *transportPipeRecorder) Read(p []byte) (int, error) {
	r.mu.Lock()
	capturing := r.capturing
	off := r.totalRead - r.payloadStart
	payloadLen := r.payloadLen
	r.mu.Unlock()
	var rec transportReadRecord
	hasRec := capturing && off >= 0 && off < payloadLen && len(p) > 0
	if hasRec {
		rec = transportReadRecord{
			ptr:    uintptr(unsafe.Pointer(unsafe.SliceData(p))),
			reqLen: len(p),
			capLen: cap(p),
			offset: int(off),
		}
	}
	n, err := r.Conn.Read(p)
	r.mu.Lock()
	r.totalRead += int64(n)
	if hasRec && r.capturing {
		r.records = append(r.records, rec)
	}
	r.mu.Unlock()
	return n, err
}

func transportBuildHeader(network, command string, size uint32, payload []byte, corrupt bool) []byte {
	var hdr [wireHeaderSize]byte
	magic := networkMagic(network)
	copy(hdr[:4], magic[:])
	copy(hdr[4:16], command)
	binary.LittleEndian.PutUint32(hdr[16:20], size)
	sum := sha3.Sum256(payload)
	copy(hdr[20:24], sum[:4])
	if corrupt {
		hdr[20] ^= 0xff
	}
	return hdr[:]
}

func transportNewPeer(t *testing.T, enabled bool, conn net.Conn) *peer {
	t.Helper()
	p := newPeerRuntimeTestPeer(t)
	p.service.cfg.EnableImageRequester = enabled
	p.service.cfg.PeerRuntimeConfig.ReadDeadline = 0
	p.service.cfg.PeerRuntimeConfig.WriteDeadline = 0
	p.conn = conn
	return p
}

func transportSingleEntryFixture(id uint64, covLen int, fill byte) (ImageAnchor, consensus.UTXOImageQuery, consensus.UTXOImageEntry, []byte) {
	data := bytes.Repeat([]byte{fill}, covLen)
	leaf := replyLeaf(0x20, 0, data)
	entry := replyEntry(0x20, 0, data)
	anchor := replyAnchor(leaf)
	q := imageReplyQuery(anchor, id, 1, replyLimit)
	payload := replyChunkBytes(q, []imageReplyLeaf{leaf}, nil, nil, nil)
	return anchor, q, entry, payload
}

func transportMaxPayloadFixture(id uint64) (ImageAnchor, consensus.UTXOImageQuery, []consensus.UTXOImageEntry, []byte) {
	leaves, entries := replyMaxLeaves()
	anchor := replyAnchor(leaves...)
	q := imageReplyQuery(anchor, id, 1, imageChunkPayloadCap)
	payload := replyChunkBytes(q, leaves, nil, nil, nil)
	return anchor, q, entries, payload
}

func transportRegisterQuery(t *testing.T, p *peer, limits ImageLimits, anchor ImageAnchor, id uint64, byteLimit uint32) (*ImageRound, *imageInstance, consensus.UTXOImageQuery) {
	t.Helper()
	roundCfg := ImageRoundConfig{Anchor: anchor, SourceIDs: []string{p.addr()}, Limits: limits}
	p.service.peersMu.Lock()
	p.service.peers[p.addr()] = p
	p.service.peersMu.Unlock()
	round, err := p.service.BeginImageRound(t.Context(), roundCfg)
	must(t, err, "begin round")
	p.imageSession.lastID = id - 1
	inst, _, _, err := round.admit(t.Context(), p.addr(), imageRequest{start: [36]byte{1}, byteLimit: byteLimit})
	must(t, err, "admit assignment")
	return round, inst, inst.query
}

func transportAssertSingleScratch(t *testing.T, records []transportReadRecord, payloadLen int, label string) {
	t.Helper()
	wantWindows := (payloadLen + streamReadChunkBytes - 1) / streamReadChunkBytes
	require(t, len(records) >= wantWindows, "%s: read windows=%d, want >= %d", label, len(records), wantWindows)
	basePtr := records[0].ptr
	require(t, basePtr != 0, "%s: zero scratch backing address", label)
	for i, rec := range records {
		expectedPtr := basePtr + uintptr(rec.offset%streamReadChunkBytes)
		expectedCap := streamReadChunkBytes - (rec.offset % streamReadChunkBytes)
		requireEqual(t, rec.ptr, expectedPtr, fmt.Sprintf("%s window %d backing address", label, i))
		requireEqual(t, rec.capLen, expectedCap, fmt.Sprintf("%s window %d backing capacity", label, i))
	}
}

func transportAttachPipeRecorder(t *testing.T, f *imageReplyFixture, address string) (*transportPipeRecorder, int) {
	t.Helper()
	rec := &transportPipeRecorder{}
	f.startReplyPeer(address, func(t *testing.T, s *Service, local, remote net.Conn) <-chan struct{} {
		rec.Conn = local
		return startImagePipeWorker(t, s, rec, remote)
	})
	return rec, len(f.workers) - 1
}

func transportSyncDeliver(t *testing.T, f *imageReplyFixture, source int, priorBytes int64, payloadLen int) {
	t.Helper()
	want := priorBytes + int64(2*wireHeaderSize+payloadLen)
	imageSpin(t, func() bool { return f.workers[source].wire.readBytes.Load() >= want }, "trailing ping read")
}

func transportDeliverSplit(t *testing.T, f *imageReplyFixture, source int, command string, payload []byte, splitAt int) (<-chan struct{}, func()) {
	t.Helper()
	p := f.workers[source]
	h, release := newReplyHold(t, p.wire.readBytes.Load()+wireHeaderSize+int64(splitAt))
	p.wire.readEntry.Store(h)
	f.sendHeader(source, command, uint32(len(payload)), payload, false)
	n, err := p.remote.Write(payload[:splitAt])
	must(t, err, "write prefix window")
	requireEqual(t, n, splitAt, "prefix window bytes written")
	requireChannelClosed(t, h.entered, "second window read entry")
	return h.entered, release
}

func transportWakeOf(f *imageReplyFixture, r *ImageRound) <-chan struct{} {
	req := f.lockRequester()
	defer req.mu.Unlock()
	return r.wake
}

func transportOutcomeState(f *imageReplyFixture, r *ImageRound, anchor ImageAnchor, startKey [36]byte) (bool, int, bool, error) {
	req := f.lockRequester()
	defer req.mu.Unlock()
	stillCurrent := req.current[imageKey{anchor, startKey}] != nil
	outcomes := r.outcomes[startKey]
	if len(outcomes) == 1 {
		return stillCurrent, 1, outcomes[0].ready, outcomes[0].end
	}
	return stillCurrent, len(outcomes), false, nil
}

func transportArmNextDeadline(p imageReplyPeer) <-chan struct{} {
	ch := make(chan struct{})
	p.wire.nextDeadline.Store(&ch)
	return ch
}

type transportUnwindCtx struct {
	*imageHookCtx
	armed atomic.Bool
}

func (c *transportUnwindCtx) Err() error {
	if imageCalledFrom(".(*imageRequester).observeImageReplyLocked") && c.armed.CompareAndSwap(true, false) {
		imageUnwinder(true)()
	}
	return c.imageHookCtx.Err()
}

func runTransportBench(t *testing.T, label string, step func() string) testing.BenchmarkResult {
	t.Helper()
	var benchErr string
	res := testing.Benchmark(func(b *testing.B) {
		for b.Loop() {
			if msg := step(); msg != "" {
				benchErr = msg
				b.Fatalf("%s: %s", label, msg)
			}
		}
	})
	require(t, benchErr == "" && res.N > 0, "%s benchmark failed: err=%s N=%d", label, benchErr, res.N)
	return res
}

func TestImageReplyTransportStorage(t *testing.T) {
	t.Run("SmallBacking", func(t *testing.T) {
		for _, size := range []int{0, 7, 8, 120, streamReadChunkBytes} {
			payload := bytes.Repeat([]byte{0x5a}, size)
			hdr := transportBuildHeader("devnet", replyChunk, uint32(size), payload, false)
			steps := []transportReadStep{{data: hdr}}
			if size > 0 {
				steps = append(steps, transportReadStep{data: payload})
			}
			conn := &transportProbeConn{steps: steps, payloadStart: wireHeaderSize, recordBufs: true}
			p := transportNewPeer(t, true, conn)
			frame, _, err := p.readPostHandshakeFrame(context.Background(), nil)
			must(t, err, fmt.Sprintf("small size %d", size))
			requireEqual(t, frame.Command, replyChunk, "small frame command")
			requireEqual(t, frame.drainedImageID, uint64(0), "small frame metadata")
			require(t, frame.Payload != nil, "size %d returned nil payload", size)
			requireEqual(t, len(frame.Payload), size, "small frame payload len")
			require(t, bytes.Equal(frame.Payload, payload), "size %d payload bytes mismatch", size)
			if size == 0 {
				requireEqual(t, len(conn.records), 0, "zero-length payload read count")
				continue
			}
			requireEqual(t, len(conn.records), 1, "single-window read count")
			requireEqual(t, cap(frame.Payload), size, "single-window payload cap")
			requireEqual(t, uintptr(unsafe.Pointer(unsafe.SliceData(frame.Payload))), conn.records[0].ptr, "returned slice shares first read buffer")
			requireEqual(t, conn.records[0].capLen, size, "first read buffer capacity")
		}
		// Measure single-window allocation around full readPostHandshakeFrame including header and first buffer.
		maxSmall := bytes.Repeat([]byte{0x5b}, streamReadChunkBytes)
		hdrSmall := transportBuildHeader("devnet", replyChunk, streamReadChunkBytes, maxSmall, false)
		connSmall := &transportProbeConn{
			steps:        []transportReadStep{{data: hdrSmall}, {data: maxSmall}},
			payloadStart: wireHeaderSize,
			records:      make([]transportReadRecord, 0, 8),
			deadlines:    make([]time.Time, 0, 8),
		}
		pSmall := transportNewPeer(t, true, connSmall)
		ctx := context.Background()
		resSmall := runTransportBench(t, "small-32768", func() string {
			connSmall.reset()
			frame, _, err := pSmall.readPostHandshakeFrame(ctx, nil)
			if err != nil || len(frame.Payload) != streamReadChunkBytes || frame.drainedImageID != 0 {
				return fmt.Sprintf("frame=%+v err=%v", frame, err)
			}
			return ""
		})
		require(t, resSmall.AllocedBytesPerOp() <= 131072, "32768 small alloc=%d B/op > 131072", resSmall.AllocedBytesPerOp())
	})

	t.Run("WindowReuse", func(t *testing.T) {
		for _, size := range []int{streamReadChunkBytes + 1, imageChunkPayloadCap} {
			for _, kind := range []string{"nil-session", "zero-id", "unknown-id", "retired-id"} {
				payload := bytes.Repeat([]byte{0x3c}, size)
				if kind == "zero-id" {
					binary.LittleEndian.PutUint64(payload[:8], 0)
				} else {
					binary.LittleEndian.PutUint64(payload[:8], 1)
				}
				hdr := transportBuildHeader("devnet", replyChunk, uint32(size), payload, false)
				conn := &transportProbeConn{
					steps:        []transportReadStep{{data: hdr}, {data: payload}},
					payloadStart: wireHeaderSize,
					recordBufs:   true,
				}
				p := transportNewPeer(t, true, conn)
				if kind != "nil-session" {
					_, inst, _ := transportRegisterQuery(t, p, imageReplyLimits(), replyEmptyAnchor, 1, replyLimit)
					switch kind {
					case "unknown-id":
						binary.LittleEndian.PutUint64(payload[:8], 99)
						hdr = transportBuildHeader("devnet", replyChunk, uint32(size), payload, false)
						conn.steps[0].data = hdr
					case "retired-id":
						req := p.service.imageRequester
						req.mu.Lock()
						req.completeImageEndLocked(inst, context.Canceled)
						req.mu.Unlock()
					}
				}
				frame, _, err := p.readPostHandshakeFrame(context.Background(), nil)
				must(t, err, fmt.Sprintf("drain size=%d kind=%s", size, kind))
				require(t, frame.Payload == nil, "drained frame returned non-nil payload")
				requireEqual(t, frame.drainedImageID, uint64(0), "uncurrent drain metadata")
				requireEqual(t, conn.totalRead, wireHeaderSize+size, "total consumed bytes")
				transportAssertSingleScratch(t, conn.records, size, fmt.Sprintf("%s-%d", kind, size))
			}
		}
	})

	t.Run("MaximumDrain", func(t *testing.T) {
		benchDrain := func(size int) testing.BenchmarkResult {
			payload := bytes.Repeat([]byte{0x44}, size)
			hdr := transportBuildHeader("devnet", replyChunk, uint32(size), payload, false)
			conn := &transportProbeConn{
				steps:        []transportReadStep{{data: hdr}, {data: payload}},
				payloadStart: wireHeaderSize,
				records:      make([]transportReadRecord, 0, 128),
				deadlines:    make([]time.Time, 0, 256),
			}
			p := transportNewPeer(t, true, conn)
			ctx := context.Background()
			return runTransportBench(t, fmt.Sprintf("drain-%d", size), func() string {
				conn.reset()
				frame, _, err := p.readPostHandshakeFrame(ctx, nil)
				if err != nil || frame.Payload != nil || frame.drainedImageID != 0 {
					return fmt.Sprintf("frame=%+v err=%v", frame, err)
				}
				return ""
			})
		}
		resSmall := benchDrain(streamReadChunkBytes + 1)
		resMax := benchDrain(imageChunkPayloadCap)
		require(t, resSmall.AllocedBytesPerOp() <= 131072, "32769 drain alloc=%d B/op > 131072", resSmall.AllocedBytesPerOp())
		require(t, resMax.AllocedBytesPerOp() <= 131072, "2097152 drain alloc=%d B/op > 131072", resMax.AllocedBytesPerOp())
		requireEqual(t, resSmall.AllocsPerOp(), resMax.AllocsPerOp(), "drain allocation count across lengths")

		maxPayload := bytes.Repeat([]byte{0x44}, imageChunkPayloadCap)
		wantSum := wireChecksum(maxPayload)
		baselineReader := bytes.NewReader(maxPayload)
		baseline := runTransportBench(t, "baseline-2097152", func() string {
			baselineReader.Reset(maxPayload)
			got, err := readPayloadWithChecksum(baselineReader, imageChunkPayloadCap, wantSum)
			if err != nil || len(got) != imageChunkPayloadCap {
				return fmt.Sprintf("len=%d err=%v", len(got), err)
			}
			return ""
		})
		require(t, baseline.AllocedBytesPerOp() > 131072, "materializing baseline alloc=%d B/op did not exceed ceiling", baseline.AllocedBytesPerOp())
	})

	t.Run("PermanentMax", func(t *testing.T) {
		benchPerm := func(size uint32) testing.BenchmarkResult {
			payload := bytes.Repeat([]byte{0x22}, int(size))
			binary.LittleEndian.PutUint64(payload[:8], 1)
			hdr := transportBuildHeader("devnet", replyChunk, size, payload, false)
			conn := &transportProbeConn{
				steps:        []transportReadStep{{data: hdr}, {data: payload}},
				payloadStart: wireHeaderSize,
				records:      make([]transportReadRecord, 0, 128),
				deadlines:    make([]time.Time, 0, 256),
				recordBufs:   true,
			}
			p := transportNewPeer(t, true, conn)
			frozen := time.Now()
			p.service.cfg.Now = func() time.Time { return frozen }
			limits := imageReplyLimits()
			limits.Global.CopyHoldingBytes = uint64(size) - 1
			transportRegisterQuery(t, p, limits, replyEmptyAnchor, 1, replyLimit)
			ctx := context.Background()
			res := runTransportBench(t, fmt.Sprintf("perm-%d", size), func() string {
				conn.reset()
				frame, _, err := p.readPostHandshakeFrame(ctx, nil)
				if err != nil || frame.Payload != nil || frame.drainedImageID != 1 {
					return fmt.Sprintf("frame=%+v err=%v", frame, err)
				}
				return ""
			})
			transportAssertSingleScratch(t, conn.records, int(size), fmt.Sprintf("perm-%d", size))
			return res
		}
		resSmall := benchPerm(streamReadChunkBytes + 1)
		resMax := benchPerm(imageChunkPayloadCap)
		require(t, resSmall.AllocedBytesPerOp() <= 131072, "32769 permanent drain alloc=%d B/op > 131072", resSmall.AllocedBytesPerOp())
		require(t, resMax.AllocedBytesPerOp() <= 131072, "2097152 permanent drain alloc=%d B/op > 131072", resMax.AllocedBytesPerOp())
		requireEqual(t, resSmall.AllocsPerOp(), resMax.AllocsPerOp(), "permanent drain allocation count across lengths")
	})

	t.Run("InterruptedAdmitted", func(t *testing.T) {
		benchInterrupted := func(size uint32) testing.BenchmarkResult {
			firstWindow := bytes.Repeat([]byte{0x71}, streamReadChunkBytes)
			binary.LittleEndian.PutUint64(firstWindow[:8], 1)
			hdr := transportBuildHeader("devnet", replyChunk, size, firstWindow, false)
			conn := &transportProbeConn{
				steps:        []transportReadStep{{data: hdr}, {data: firstWindow, err: io.EOF}},
				payloadStart: wireHeaderSize,
				records:      make([]transportReadRecord, 0, 16),
				deadlines:    make([]time.Time, 0, 16),
			}
			p := transportNewPeer(t, true, conn)
			frozen := time.Now()
			p.service.cfg.Now = func() time.Time { return frozen }
			transportRegisterQuery(t, p, imageReplyLimits(), replyEmptyAnchor, 1, imageChunkPayloadCap)
			ctx := context.Background()
			return runTransportBench(t, fmt.Sprintf("interrupted-%d", size), func() string {
				conn.reset()
				frame, _, err := p.readPostHandshakeFrame(ctx, nil)
				if !errors.Is(err, io.ErrUnexpectedEOF) || frame.Payload != nil || frame.drainedImageID != 0 {
					return fmt.Sprintf("frame=%+v err=%v", frame, err)
				}
				return ""
			})
		}
		resSmall := benchInterrupted(streamReadChunkBytes + 1)
		resMax := benchInterrupted(imageChunkPayloadCap)
		require(t, resSmall.AllocedBytesPerOp() <= 131072, "32769 interrupted alloc=%d B/op > 131072", resSmall.AllocedBytesPerOp())
		require(t, resMax.AllocedBytesPerOp() <= 131072, "2097152 interrupted alloc=%d B/op > 131072", resMax.AllocedBytesPerOp())
		requireEqual(t, resSmall.AllocsPerOp(), resMax.AllocsPerOp(), "interrupted admitted allocation count across lengths")
	})
}

func TestImageReplyTransportCorrelation(t *testing.T) {
	t.Run("PrefixGuards", func(t *testing.T) {
		p := transportNewPeer(t, true, nil)
		idOne := binary.LittleEndian.AppendUint64(nil, 1)
		for _, tc := range []struct {
			name   string
			peer   *peer
			prefix []byte
		}{
			{"NilPeer", nil, idOne},
			{"NilService", &peer{}, idOne},
			{"NilRequester", &peer{service: &Service{}}, idOne},
			{"ShortPrefix", p, idOne[:7]},
			{"ZeroID", p, make([]byte, 8)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				admit, drainedID := tc.peer.decideLargeImageReply(tc.prefix, streamReadChunkBytes+1)
				require(t, !admit && drainedID == 0, "got admit=%v id=%d, want false/0", admit, drainedID)
			})
		}
	})

	t.Run("LateLarge", func(t *testing.T) {
		anchor, q, entry, payload := transportSingleEntryFixture(1, 32582, 0x4b)
		requireEqual(t, len(payload), streamReadChunkBytes+1, "32769 single-entry payload bytes")
		f := newImageReplyFixture(t, true, 1)
		p := f.workers[0]
		_, release := transportDeliverSplit(t, f, 0, replyChunk, payload, streamReadChunkBytes)

		bodyHash := [32]byte{0x9a}
		r := f.beginReplyRound(t.Context(), anchor, imageReplyLimits(), true, 0)
		sentQ := f.sendQuery(r, t.Context(), 0, q, bodyHash)
		requireEqual(t, sentQ, q, "registered late-large query")
		f.requireEmpty(r, 1, context.Canceled)

		release()
		_, err := p.remote.Write(payload[streamReadChunkBytes:])
		must(t, err, "write late-large tail")
		f.sendFrame(0, "ping", nil, false)
		require(t, !isClosed(p.done), "peer worker exited after late-large drain")
		f.requireEmpty(r, 1, context.Canceled)

		f.deliver(0, replyChunk, payload)
		got := f.requireReceive(r, q, "", nil)
		requireReplyRange(t, got, consensus.UTXOImageRange{Entries: []consensus.UTXOImageEntry{entry}, Terminal: true}, true)
		require(t, got.Attribution.ValidFor(r, f.ids[0], anchor, bodyHash), "exact attribution valid after late drain")
		otherHash := bodyHash
		otherHash[0] ^= 1
		require(t, !got.Attribution.ValidFor(r, f.ids[0], anchor, otherHash), "wrong body hash attribution")
		f.requireEmpty(r, 1, errImageNoAssignment)

		t.Run("AbsentMetadata", func(t *testing.T) {
			for _, initSession := range []bool{false, true} {
				f2 := newImageReplyFixture(t, true, 1)
				p2 := f2.workers[0]
				id := uint64(1)
				if initSession {
					id = 2
				}
				anchor2, q2, _, payload2 := transportSingleEntryFixture(id, 32582, 0x5c)
				var r2 *ImageRound
				if initSession {
					r2 = f2.beginReplyRound(t.Context(), anchor2, imageReplyLimits(), false, 0)
					preBytes := p2.wire.readBytes.Load()
					preQ := f2.sendQuery(r2, t.Context(), 0, imageReplyQuery(anchor2, 1, 2, replyLimit), [32]byte{})
					f2.takeNegativeReply(r2, 0, preQ)
					transportSyncDeliver(t, f2, 0, preBytes, imageRequestBytes)
				}
				_, release2 := transportDeliverSplit(t, f2, 0, replyChunk, payload2, streamReadChunkBytes)

				ctx2 := newImageHookCtx()
				if r2 == nil {
					r2 = f2.beginReplyRound(t.Context(), anchor2, imageReplyLimits(), false, 0)
				}
				f2.sendQuery(r2, ctx2, 0, q2, [32]byte{})
				hold, releaseWait := newReplyHold(t, 0)
				done := make(chan struct{})
				var waitGot ImageResult
				var waitErr error
				go func() {
					defer close(done)
					waitGot, waitErr = r2.Receive(imageWaitBarrier{Context: context.Background(), entered: hold.entered, release: hold.released}, q2.StartKey)
				}()
				requireChannelClosed(t, hold.entered, "parked original Receive")
				wakeCh := transportWakeOf(f2, r2)
				require(t, wakeCh != nil && !isClosed(wakeCh), "wake channel before tail")

				f2.clock.add(10*time.Second + time.Nanosecond)
				nextRead := transportArmNextDeadline(p2)
				release2()
				_, err := p2.remote.Write(payload2[streamReadChunkBytes:])
				must(t, err, "write absent-metadata tail")
				f2.sendFrame(0, "ping", nil, false)
				requireChannelClosed(t, nextRead, "next-Read entry after drained absent-ID frame")
				require(t, !isClosed(wakeCh), "absent-ID drain woke parked Receive")

				ctx2.endAndRun(context.Canceled)
				releaseWait()
				requireJoined(t, "parked Receive after cancel", done)
				requireEqual(t, waitErr, context.Canceled, "absent-ID waiter outcome")
				requireEqual(t, waitGot.Query, q2, "absent-ID waiter query")
				f2.requireEmpty(r2, 1, errImageNoAssignment)
			}
		})
	})

	t.Run("LateSmall", func(t *testing.T) {
		anchor, q, entry, payload := transportSingleEntryFixture(1, 32581, 0x6a)
		requireEqual(t, len(payload), streamReadChunkBytes, "32768 single-entry payload bytes")
		f := newImageReplyFixture(t, true, 1)
		p := f.workers[0]
		base := p.wire.readBytes.Load()
		entered, release := holdReplyRead(t, p.wire, wireHeaderSize+streamReadChunkBytes)
		f.sendHeader(0, replyChunk, uint32(len(payload)), payload, false)
		_, err := p.remote.Write(payload)
		must(t, err, "write small body")
		requireChannelClosed(t, entered, "last body read boundary")

		bodyHash := [32]byte{0xab}
		r := f.beginReplyRound(t.Context(), anchor, imageReplyLimits(), true, 0)
		f.sendQuery(r, t.Context(), 0, q, bodyHash)
		require(t, !isClosed(p.done), "peer worker exited before small body completed")
		release()
		f.sendFrame(0, "ping", nil, false)

		got := f.requireReceive(r, q, "", nil)
		requireReplyRange(t, got, consensus.UTXOImageRange{Entries: []consensus.UTXOImageEntry{entry}, Terminal: true}, true)
		require(t, got.Attribution.ValidFor(r, f.ids[0], anchor, bodyHash), "late-small attribution")
		f.deliver(0, replyChunk, payload)
		wantDupBytes := base + 2*int64(2*wireHeaderSize+len(payload))
		imageSpin(t, func() bool { return p.wire.readBytes.Load() >= wantDupBytes }, "duplicate small body drained")
		f.requireEmpty(r, 1, errImageNoAssignment)

		// Negative 120-byte reply also binds on late registration at the last read boundary.
		qNeg := imageReplyQuery(anchor, 2, 2, replyLimit)
		negBytes := imageReplyQBytes(qNeg)
		enteredNeg, releaseNeg := holdReplyRead(t, p.wire, wireHeaderSize+imageRequestBytes)
		f.sendHeader(0, replyNegative, imageRequestBytes, negBytes, false)
		_, err = p.remote.Write(negBytes)
		must(t, err, "write negative body")
		requireChannelClosed(t, enteredNeg, "negative body read boundary")
		f.sendQuery(r, t.Context(), 0, qNeg, bodyHash)
		releaseNeg()
		f.sendFrame(0, "ping", nil, false)
		requireReplyNoRange(t, f.requireReceive(r, qNeg, "", nil))
		f.deliver(0, replyNegative, negBytes)
		wantNegBytes := wantDupBytes + 2*int64(2*wireHeaderSize+len(negBytes))
		imageSpin(t, func() bool { return p.wire.readBytes.Load() >= wantNegBytes }, "duplicate negative body drained")
		require(t, !isClosed(p.done), "peer worker exited after duplicate negative reply")
		f.requireEmpty(r, 2, errImageNoAssignment)
	})

	t.Run("Session", func(t *testing.T) {
		f := newImageReplyFixture(t, true, 0)
		recA, idxA := transportAttachPipeRecorder(t, f, "192.0.2.90:18100")
		f.startReplyPeer("192.0.2.91:18100", startImagePipeWorker)
		anchor, _, entryA, payloadA := transportSingleEntryFixture(1, 32582, 0x31)
		qB := imageReplyQuery(anchor, 1, 2, replyLimit)
		r := f.beginReplyRound(t.Context(), anchor, imageReplyLimits(), false, idxA, 1)
		f.sendQuery(r, t.Context(), 1, qB, [32]byte{})

		recA.start(wireHeaderSize, int64(len(payloadA)))
		f.deliver(idxA, replyChunk, payloadA)
		recordsA := recA.stop()
		transportAssertSingleScratch(t, recordsA, len(payloadA), "foreign-session drain")
		f.requireEmpty(r, 2, context.Canceled)
		leafB := replyLeaf(0x20, 0, bytes.Repeat([]byte{0x31}, 32582))
		f.deliver(1, replyChunk, replyChunkBytes(qB, []imageReplyLeaf{leafB}, nil, nil, nil))
		gotB := f.requireReceive(r, qB, "", nil)
		requireReplyRange(t, gotB, consensus.UTXOImageRange{Entries: []consensus.UTXOImageEntry{entryA}, Terminal: true}, false)

		// Equal numeric IDs on both sessions keep independent starts and payloads.
		qA0 := f.sendQuery(r, t.Context(), idxA, imageReplyQuery(anchor, 1, 3, replyLimit), [32]byte{})
		f.takeNegativeReply(r, idxA, qA0)
		qA2 := f.sendQuery(r, t.Context(), idxA, imageReplyQuery(anchor, 2, 1, replyLimit), [32]byte{})
		qB2 := f.sendQuery(r, t.Context(), 1, imageReplyQuery(anchor, 2, 3, replyLimit), [32]byte{})
		requireEqual(t, qA2.RequestID, qB2.RequestID, "simultaneous equal numeric ID across sessions")
		f.deliver(idxA, replyChunk, replyChunkBytes(qA2, []imageReplyLeaf{leafB}, nil, nil, nil))
		gotA := f.requireReceive(r, qA2, "", nil)
		requireReplyRange(t, gotA, consensus.UTXOImageRange{Entries: []consensus.UTXOImageEntry{entryA}, Terminal: true}, false)
		f.requireEmpty(r, 3, context.Canceled)
		f.deliver(1, replyChunk, replyChunkBytes(qB2, []imageReplyLeaf{leafB}, nil, nil, nil))
		gotB2 := f.requireReceive(r, qB2, "", nil)
		requireReplyRange(t, gotB2, consensus.UTXOImageRange{Entries: []consensus.UTXOImageEntry{entryA}, Terminal: true}, false)
	})

	t.Run("Retirement", func(t *testing.T) {
		for _, permanent := range []bool{false, true} {
			name := map[bool]string{false: "AdmittedLarge", true: "PermanentRefused"}[permanent]
			t.Run(name, func(t *testing.T) {
				f := newImageReplyFixture(t, true, 2)
				anchor, qOld, entryOld, payloadOld := transportSingleEntryFixture(1, 32582, 0x77)
				leaf := replyLeaf(0x20, 0, bytes.Repeat([]byte{0x77}, 32582))
				wantRange := consensus.UTXOImageRange{Entries: []consensus.UTXOImageEntry{entryOld}, Terminal: true}
				limits := imageReplyLimits()
				if permanent {
					limits.PerPeer.Passes = 7
				}
				r := f.beginReplyRound(t.Context(), anchor, limits, false, 0, 1)
				if permanent {
					preBytes := f.workers[0].wire.readBytes.Load()
					preQ := f.sendQuery(r, t.Context(), 0, imageReplyQuery(anchor, 1, 3, replyLimit), [32]byte{})
					prePayload := replyChunkBytes(preQ, []imageReplyLeaf{leaf}, nil, nil, nil)
					f.deliver(0, replyChunk, prePayload)
					gotPre := f.requireReceive(r, preQ, "", nil)
					requireReplyRange(t, gotPre, wantRange, false)
					transportSyncDeliver(t, f, 0, preBytes, len(prePayload))
					qOld.RequestID = 2
					payloadOld = replyChunkBytes(qOld, []imageReplyLeaf{leaf}, nil, nil, nil)
				}
				ctx := newImageHookCtx()
				f.sendQuery(r, ctx, 0, qOld, [32]byte{})

				_, release := transportDeliverSplit(t, f, 0, replyChunk, payloadOld, streamReadChunkBytes)
				ctx.endAndRun(context.Canceled)
				imageSpin(t, func() bool {
					req := f.lockRequester()
					defer req.mu.Unlock()
					return req.current[imageKey{anchor, qOld.StartKey}] == nil
				}, "retired original assignment")

				// Register a legal same-start replacement on source 1 while the old frame tail is parked,
				// and a fresh eligible round on the live original source 0.
				qNew := imageReplyQuery(anchor, 1, 1, replyLimit+1)
				f.sendQuery(r, t.Context(), 1, qNew, [32]byte{})
				freshRound := f.beginReplyRound(t.Context(), anchor, imageReplyLimits(), false, 0)
				qFresh := f.sendQuery(freshRound, t.Context(), 0, imageReplyQuery(anchor, qOld.RequestID+1, 2, replyLimit), [32]byte{})

				release()
				_, err := f.workers[0].remote.Write(payloadOld[streamReadChunkBytes:])
				must(t, err, "write retired frame tail")
				f.sendFrame(0, "ping", nil, false)

				requireReplyNoRange(t, f.requireReceive(r, qOld, "", context.Canceled))
				f.requireEmpty(r, 1, context.Canceled)
				f.requireEmpty(freshRound, 2, context.Canceled)

				f.deliver(1, replyChunk, replyChunkBytes(qNew, []imageReplyLeaf{leaf}, nil, nil, nil))
				got := f.requireReceive(r, qNew, "", nil)
				requireReplyRange(t, got, wantRange, false)
				f.requireEmpty(r, 1, errImageNoAssignment)

				f.deliver(0, replyChunk, replyChunkBytes(qFresh, []imageReplyLeaf{leaf}, nil, nil, nil))
				gotFresh := f.requireReceive(freshRound, qFresh, "", nil)
				requireReplyRange(t, gotFresh, wantRange, false)
				f.requireEmpty(freshRound, 2, errImageNoAssignment)
			})
		}
	})

	t.Run("Staged", func(t *testing.T) {
		for _, writeErr := range []error{nil, errImageScriptedWrite} {
			name := map[bool]string{true: "WhileWritingNil", false: "WhileWritingErr"}[writeErr == nil]
			t.Run(name, func(t *testing.T) {
				f := newImageReplyFixture(t, true, 1)
				anchor, q, entry, payload := transportSingleEntryFixture(1, 32582, 0x88)
				r := f.beginReplyRound(t.Context(), anchor, imageReplyLimits(), false, 0)
				send := f.parkReplySend(r, t.Context(), 0, q, [32]byte{}, func() error { return writeErr })
				f.deliver(0, replyChunk, payload)
				f.requireEmpty(r, 1, context.Canceled)
				send.release()
				requireReplySent(t, send.done, q, nil)
				got := f.requireReceive(r, q, "", nil)
				requireReplyRange(t, got, consensus.UTXOImageRange{Entries: []consensus.UTXOImageEntry{entry}, Terminal: true}, false)
				f.requireEmpty(r, 1, errImageNoAssignment)
				if writeErr != nil {
					requireChannelClosed(t, f.workers[0].conn.closed, "raw write error closes socket independently")
				}
			})
		}

		t.Run("BeforeWrite", func(t *testing.T) {
			f := newImageReplyFixture(t, true, 1)
			anchor, q, entry, payload := transportSingleEntryFixture(1, 32582, 0x99)
			r := f.beginReplyRound(t.Context(), anchor, imageReplyLimits(), false, 0)
			p := f.workers[0]
			p.conn.mu.Lock()
			p.conn.writeHook = func(b []byte) (int, error) { return len(b), nil }
			setupWrites := len(p.conn.writes)
			p.conn.mu.Unlock()

			p.current.writeMu.Lock()
			unlock := sync.OnceFunc(p.current.writeMu.Unlock)
			defer unlock()
			done := goReplySend(r, t.Context(), f.ids[0], q, [32]byte{})
			imageSpin(t, func() bool {
				req := f.lockRequester()
				defer req.mu.Unlock()
				return p.current.imageSession != nil && p.current.imageSession.lastID == 1
			}, "before-write ID 1")

			nextRead := transportArmNextDeadline(p)
			f.deliver(0, replyChunk, payload)
			requireChannelClosed(t, nextRead, "handler completion while writeMu held")

			unlock()
			requireReplySent(t, done, q, nil)
			p.conn.mu.Lock()
			writesAfter := len(p.conn.writes) - setupWrites
			p.conn.mu.Unlock()
			requireEqual(t, writesAfter, 0, "native request writes after setup")
			got := f.requireReceive(r, q, "", nil)
			requireReplyRange(t, got, consensus.UTXOImageRange{Entries: []consensus.UTXOImageEntry{entry}, Terminal: true}, false)
			f.requireEmpty(r, 1, errImageNoAssignment)
		})
	})
}

func TestImageReplyTransportAdmission(t *testing.T) {
	t.Run("Permanent", func(t *testing.T) {
		type permCase struct {
			name   string
			size   int
			global bool
			axis   string
		}
		var cases []permCase
		for _, size := range []int{streamReadChunkBytes + 1, imageChunkPayloadCap} {
			for _, global := range []bool{false, true} {
				for _, axis := range []string{"CopyHoldingBytes", "ScalarProofWork", "Passes", "Copies"} {
					scope := map[bool]string{false: "PerPeer", true: "Global"}[global]
					cases = append(cases, permCase{fmt.Sprintf("%d-%s-%s", size, scope, axis), size, global, axis})
				}
			}
		}
		for _, global := range []bool{false, true} {
			scope := map[bool]string{false: "PerPeer", true: "Global"}[global]
			cases = append(cases, permCase{fmt.Sprintf("%d-%s-ScalarProofWorkCeiling", streamReadChunkBytes+1, scope), streamReadChunkBytes + 1, global, "ScalarProofWorkCeiling"})
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				f := newImageReplyFixture(t, true, 0)
				rec, _ := transportAttachPipeRecorder(t, f, "192.0.2.92:18100")
				f.startReplyPeer("192.0.2.93:18100", startImagePipeWorker)
				l := imageReplyLimits()
				target := &l.PerPeer
				if tc.global {
					target = &l.Global
				}
				prelude := tc.axis != "CopyHoldingBytes" && tc.axis != "ScalarProofWorkCeiling"
				switch tc.axis {
				case "CopyHoldingBytes":
					target.CopyHoldingBytes = uint64(tc.size) - 1
				case "ScalarProofWork":
					target.ScalarProofWork = imageRequestBytes + uint64(tc.size) - 1
				case "ScalarProofWorkCeiling":
					target.ScalarProofWork = uint64(tc.size) - 1
				case "Passes":
					target.Passes = 1
				case "Copies":
					target.Copies = 1
				}
				var anchor ImageAnchor
				var payload []byte
				id := uint64(1)
				if prelude && !tc.global {
					id = 2
				}
				var q consensus.UTXOImageQuery
				if tc.size == streamReadChunkBytes+1 {
					anchor, q, _, payload = transportSingleEntryFixture(id, 32582, 0x33)
				} else {
					anchor, q, _, payload = transportMaxPayloadFixture(id)
				}
				r := f.beginReplyRound(t.Context(), anchor, l, false, 0, 1)
				if prelude {
					src := 0
					if tc.global {
						src = 1
					}
					preBytes, recBefore := f.workers[src].wire.readBytes.Load(), rec.bytesRead()
					preQ := f.sendQuery(r, t.Context(), src, imageReplyQuery(anchor, 1, 2, replyLimit), [32]byte{})
					f.takeNegativeReply(r, src, preQ)
					transportSyncDeliver(t, f, src, preBytes, imageRequestBytes)
					if !tc.global {
						wantRec := recBefore + int64(2*wireHeaderSize+imageRequestBytes)
						imageSpin(t, func() bool { return rec.bytesRead() >= wantRec }, "recorder trailing ping")
					}
				}
				q = f.sendQuery(r, t.Context(), 0, q, [32]byte{})
				before := replyLedgers(f, r, 0)
				trace := observeReplyCalls(t, nil)
				rec.start(wireHeaderSize, int64(tc.size))
				f.deliver(0, replyChunk, payload)
				records := rec.stop()
				transportAssertSingleScratch(t, records, tc.size, tc.name)
				f.requireEmpty(r, 1, context.Canceled)
				trace.requireCount(t, "decode", 0)
				requireEqual(t, replyLedgers(f, r, 0), before, "ledgers after permanent refusal")

				// Verify smaller later response or non-renewal of exhausted work.
				if tc.axis == "CopyHoldingBytes" || tc.axis == "ScalarProofWorkCeiling" {
					f.clock.add(10*time.Second + 1)
					requireReplyNoRange(t, f.requireReceive(r, q, "", errImageExpired))
					smallSrc, smallID, smallStart := 1, uint64(1), byte(1)
					if tc.axis == "ScalarProofWorkCeiling" {
						smallSrc, smallID, smallStart = 0, q.RequestID+1, 2
					}
					qSmall := f.sendQuery(r, t.Context(), smallSrc, imageReplyQuery(anchor, smallID, smallStart, replyLimit), [32]byte{})
					f.takeNegativeReply(r, smallSrc, qSmall)
				} else {
					// Wait until expired and confirm work cannot renew after releasing backing.
					f.clock.add(10*time.Second + 1)
					requireReplyNoRange(t, f.requireReceive(r, q, "", errImageExpired))
					if tc.axis != "ScalarProofWork" {
						nextSrc := 0
						if tc.global {
							nextSrc = 1
						}
						qNext := f.sendQuery(r, t.Context(), nextSrc, imageReplyQuery(anchor, q.RequestID+1, 3, replyLimit), [32]byte{})
						f.deliver(nextSrc, replyNegative, imageReplyQBytes(qNext))
						f.requireEmpty(r, 3, context.Canceled)
					}
				}
			})
		}
	})

	t.Run("Fit", func(t *testing.T) {
		for _, size := range []int{streamReadChunkBytes + 1, imageChunkPayloadCap} {
			for _, global := range []bool{false, true} {
				scope := map[bool]string{false: "PerPeer", true: "Global"}[global]
				t.Run(fmt.Sprintf("%d-%s", size, scope), func(t *testing.T) {
					f := newImageReplyFixture(t, true, 1)
					l := imageReplyLimits()
					target := &l.PerPeer
					if global {
						target = &l.Global
					}
					target.CopyHoldingBytes = uint64(size)
					target.ScalarProofWork = uint64(size)
					target.Passes = 1
					target.Copies = 1

					var anchor ImageAnchor
					var q consensus.UTXOImageQuery
					var payload []byte
					if size == streamReadChunkBytes+1 {
						anchor, q, _, payload = transportSingleEntryFixture(1, 32582, 0x41)
					} else {
						anchor, q, _, payload = transportMaxPayloadFixture(1)
					}
					wrongQ := q
					wrongQ.BlockHash[0] ^= 1
					copy(payload[:imageRequestBytes], imageReplyQBytes(wrongQ))
					r := f.beginReplyRound(t.Context(), anchor, l, false, 0)
					f.sendQuery(r, t.Context(), 0, q, [32]byte{})
					f.deliver(0, replyChunk, payload)
					requireReplyNoRange(t, f.requireReceive(r, q, "image_identity", nil))
					f.requireEmpty(r, 1, errImageNoAssignment)
				})
			}
		}
		// Intact large range with ample proof budget.
		f := newImageReplyFixture(t, true, 1)
		anchor, q, entry, payload := transportSingleEntryFixture(1, 32582, 0x42)
		r := f.beginReplyRound(t.Context(), anchor, imageReplyLimits(), false, 0)
		f.sendQuery(r, t.Context(), 0, q, [32]byte{})
		f.deliver(0, replyChunk, payload)
		got := f.requireReceive(r, q, "", nil)
		requireReplyRange(t, got, consensus.UTXOImageRange{Entries: []consensus.UTXOImageEntry{entry}, Terminal: true}, false)
	})

	t.Run("TransientHolding", func(t *testing.T) {
		f := newImageReplyFixture(t, true, 2)
		anchor, qB, entryB, payloadB := transportSingleEntryFixture(1, 32582, 0x55)
		l := imageReplyLimits()
		l.Global.CopyHoldingBytes = 2 * (streamReadChunkBytes + 1)
		r := f.beginReplyRound(t.Context(), anchor, l, true, 0, 1)
		qA := f.sendQuery(r, t.Context(), 0, imageReplyQuery(anchor, 1, 2, replyLimit), [32]byte{0x01})
		bodyHash := [32]byte{0x02}
		qB = f.sendQuery(r, t.Context(), 1, qB, bodyHash)

		workA := &imageReplyWork{peer: f.workers[0].current}
		require(t, workA.admitDecode(qA.RequestID, streamReadChunkBytes+2), "peer A holding setup")
		_, releaseB := transportDeliverSplit(t, f, 1, replyChunk, payloadB, streamReadChunkBytes)

		// Release transient global CopyHoldingBytes before peer B completes its checksum.
		workA.release()
		releaseB()
		_, err := f.workers[1].remote.Write(payloadB[streamReadChunkBytes:])
		must(t, err, "write peer B tail")
		f.sendFrame(1, "ping", nil, false)

		got := f.requireReceive(r, qB, "", nil)
		requireReplyRange(t, got, consensus.UTXOImageRange{Entries: []consensus.UTXOImageEntry{entryB}, Terminal: true}, true)
		require(t, got.Attribution.ValidFor(r, f.ids[1], anchor, bodyHash), "peer B transient holding attribution")
		f.deliver(1, replyChunk, payloadB)
		f.requireEmpty(r, 1, errImageNoAssignment)
	})

	t.Run("GrammarIdentityLimit", func(t *testing.T) {
		cases := []struct {
			name string
			diag string
		}{
			{"MalformedPredFlagWrongQ", "image_encoding"},
			{"WrongQOutOfDomain", "image_identity"},
			{"WrongQOverByteLimit", "image_identity"},
			{"OverByteLimitInvalidRoot", "image_count"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				f := newImageReplyFixture(t, true, 2)
				anchor, q, _, payload := transportSingleEntryFixture(1, 32582, 0x61)
				if tc.name == "OverByteLimitInvalidRoot" {
					leaves, _ := replySizedLeaves([]int{50000, 50000, 50603})
					anchor = replyAnchor(leaves...)
					anchor.Root[0] ^= 1
					q = imageReplyQuery(anchor, 1, 1, replyLimit)
					payload = replyChunkBytes(q, leaves, nil, nil, nil)
					requireEqual(t, len(payload), replyLimit+1, "over-limit large payload bytes")
				}
				r := f.beginReplyRound(t.Context(), anchor, imageReplyLimits(), true, 0, 1)
				q = f.sendQuery(r, t.Context(), 0, q, [32]byte{0x11})
				sibling := f.sendQuery(r, t.Context(), 1, imageReplyQuery(anchor, 1, 2, replyLimit), [32]byte{0x12})

				switch tc.name {
				case "MalformedPredFlagWrongQ":
					badQ := q
					badQ.BlockHash[0] ^= 1
					copy(payload[:imageRequestBytes], imageReplyQBytes(badQ))
					payload[len(payload)-5] = 2
				case "WrongQOutOfDomain":
					badQ := q
					badQ.Height = 0x100000000
					copy(payload[:imageRequestBytes], imageReplyQBytes(badQ))
				case "WrongQOverByteLimit":
					badQ := q
					badQ.ByteLimit = imageChunkPayloadCap + 1
					copy(payload[:imageRequestBytes], imageReplyQBytes(badQ))
				}

				trace := observeReplyCalls(t, nil)
				f.deliver(0, replyChunk, payload)
				requireReplyNoRange(t, f.requireReceive(r, q, tc.diag, nil))
				trace.requireCount(t, "verify", 0)
				f.requireEmpty(r, 1, errImageNoAssignment)
				f.requireEmpty(r, 2, context.Canceled)
				f.takeNegativeReply(r, 1, sibling)
			})
		}
	})
}

func TestImageReplyTransportEndObservation(t *testing.T) {
	t.Run("BoundaryPending", func(t *testing.T) {
		type boundaryCase struct {
			name      string
			roundLife time.Duration
			advance   time.Duration
			cancel    bool
			wantErr   error
		}
		cases := []boundaryCase{
			{"BeforeD", time.Hour, 10*time.Second - 1, false, context.Canceled},
			{"AtD", time.Hour, 10 * time.Second, false, context.Canceled},
			{"AtRD", 10 * time.Second, 10 * time.Second, false, context.Canceled},
			{"PastD", time.Hour, 10*time.Second + 1, false, errImageExpired},
			{"PastRD", 10 * time.Second, 10*time.Second + 1, false, errImageExpired},
			{"CancelBeforeExpiry", time.Hour, 10*time.Second + 1, true, context.Canceled},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				f := newImageReplyFixture(t, true, 1)
				l := imageReplyLimits()
				l.RoundLifetime = tc.roundLife
				l.Global.CopyHoldingBytes = streamReadChunkBytes
				anchor, q, _, payload := transportSingleEntryFixture(1, 32582, 0x22)
				r := f.beginReplyRound(t.Context(), anchor, l, false, 0)
				ctx := newImageHookCtx()
				f.sendQuery(r, ctx, 0, q, [32]byte{})
				before := replyLedgers(f, r, 0)

				f.clock.add(tc.advance)
				if tc.cancel {
					ctx.endAndRun(context.Canceled)
				}
				f.deliver(0, replyChunk, payload)
				requireEqual(t, replyLedgers(f, r, 0)[0][unitScalarProofWork], before[0][unitScalarProofWork], "no decode charge")
				stillCurrent, outcomeCount, outcomeReady, outcomeEnd := transportOutcomeState(f, r, anchor, q.StartKey)
				if errors.Is(tc.wantErr, context.Canceled) && !tc.cancel {
					require(t, stillCurrent, "pending assignment retired early")
					requireEqual(t, outcomeCount, 0, "pending outcome count before Receive")
					f.requireEmpty(r, 1, context.Canceled)
					return
				}
				require(t, !stillCurrent, "terminal assignment remained current")
				require(t, outcomeCount == 1 && outcomeReady && errors.Is(outcomeEnd, tc.wantErr), "pre-Receive outcome count=%d ready=%v end=%v, want %v", outcomeCount, outcomeReady, outcomeEnd, tc.wantErr)
				requireReplyNoRange(t, f.requireReceive(r, q, "", tc.wantErr))
				f.requireEmpty(r, 1, errImageNoAssignment)
			})
		}
	})

	t.Run("CancelBeatsExpiryInHandler", func(t *testing.T) {
		f := newImageReplyFixture(t, true, 1)
		l := imageReplyLimits()
		l.Global.CopyHoldingBytes = streamReadChunkBytes
		anchor, q, _, payload := transportSingleEntryFixture(1, 32582, 0x2a)
		r := f.beginReplyRound(t.Context(), anchor, l, false, 0)
		ctx := newImageHookCtx()
		f.sendQuery(r, ctx, 0, q, [32]byte{})

		f.clock.add(10*time.Second + 1)
		ctx.end(context.Canceled)
		preCurrent, preCount, _, _ := transportOutcomeState(f, r, anchor, q.StartKey)
		require(t, preCurrent && preCount == 0, "delayed cancel retired assignment early: current=%v outcomes=%d", preCurrent, preCount)

		f.deliver(0, replyChunk, payload)
		stillCurrent, outcomeCount, outcomeReady, outcomeEnd := transportOutcomeState(f, r, anchor, q.StartKey)
		require(t, !stillCurrent && outcomeCount == 1 && outcomeReady && errors.Is(outcomeEnd, context.Canceled), "handler outcome current=%v count=%d ready=%v end=%v", stillCurrent, outcomeCount, outcomeReady, outcomeEnd)
		requireReplyNoRange(t, f.requireReceive(r, q, "", context.Canceled))
		f.requireEmpty(r, 1, errImageNoAssignment)
	})

	t.Run("ExpiryBeforeCancel", func(t *testing.T) {
		f := newImageReplyFixture(t, true, 1)
		l := imageReplyLimits()
		l.Global.CopyHoldingBytes = streamReadChunkBytes
		anchor, q, _, payload := transportSingleEntryFixture(1, 32582, 0x24)
		r := f.beginReplyRound(t.Context(), anchor, l, false, 0)
		ctx := newImageHookCtx()
		f.sendQuery(r, ctx, 0, q, [32]byte{})

		hold, releaseWait := newReplyHold(t, 0)
		done := make(chan struct{})
		var got ImageResult
		var gotErr error
		go func() {
			defer close(done)
			got, gotErr = r.Receive(imageWaitBarrier{Context: context.Background(), entered: hold.entered, release: hold.released}, q.StartKey)
		}()
		requireChannelClosed(t, hold.entered, "parked original Receive")

		_, releaseRead := transportDeliverSplit(t, f, 0, replyChunk, payload, streamReadChunkBytes)
		f.clock.add(10*time.Second + 1)
		nextRead := transportArmNextDeadline(f.workers[0])
		releaseRead()
		_, err := f.workers[0].remote.Write(payload[streamReadChunkBytes:])
		must(t, err, "write expired tail")
		f.sendFrame(0, "ping", nil, false)
		requireChannelClosed(t, nextRead, "handler completion after expiry")

		ctx.endAndRun(context.Canceled)
		releaseWait()
		requireJoined(t, "parked waiter after expiry observation", done)
		requireEqual(t, gotErr, errImageExpired, "expiry wins over post-frame cancel")
		requireEqual(t, got.Query, q, "expired waiter query")
		f.requireEmpty(r, 1, errImageNoAssignment)
	})

	t.Run("BeforeChecksum", func(t *testing.T) {
		f := newImageReplyFixture(t, true, 1)
		l := imageReplyLimits()
		l.Global.CopyHoldingBytes = streamReadChunkBytes
		anchor, q, _, payload := transportSingleEntryFixture(1, 32582, 0x25)
		r := f.beginReplyRound(t.Context(), anchor, l, false, 0)
		ctx := newImageHookCtx()
		f.sendQuery(r, ctx, 0, q, [32]byte{})

		hold, releaseWait := newReplyHold(t, 0)
		done := make(chan struct{})
		var got ImageResult
		var gotErr error
		go func() {
			defer close(done)
			got, gotErr = r.Receive(imageWaitBarrier{Context: context.Background(), entered: hold.entered, release: hold.released}, q.StartKey)
		}()
		requireChannelClosed(t, hold.entered, "parked waiter")
		wakeCh := transportWakeOf(f, r)

		p := f.workers[0]
		hFirst, releaseFirst := newReplyHold(t, p.wire.readBytes.Load()+wireHeaderSize+streamReadChunkBytes)
		p.wire.readHold.Store(hFirst)
		hSecond, releaseSecond := newReplyHold(t, p.wire.readBytes.Load()+wireHeaderSize+streamReadChunkBytes)
		p.wire.readEntry.Store(hSecond)

		clockBefore := f.clock.readCount()
		ctxBefore := ctx.readCounts()
		f.sendHeader(0, replyChunk, uint32(len(payload)), payload, false)
		_, err := p.remote.Write(payload[:streamReadChunkBytes])
		must(t, err, "write prefix window")
		requireChannelClosed(t, hFirst.entered, "first window Read completion")
		f.clock.add(10*time.Second + 1)
		releaseFirst()
		requireChannelClosed(t, hSecond.entered, "second window entry latch")
		require(t, !isClosed(wakeCh), "prefix decision woke waiter before checksum")
		requireEqual(t, f.clock.readCount(), clockBefore, "prefix decision clock read count")
		requireEqual(t, ctx.readCounts(), ctxBefore, "prefix decision context check count")

		releaseSecond()
		_, err = p.remote.Write(payload[streamReadChunkBytes:])
		must(t, err, "write tail window")
		f.sendFrame(0, "ping", nil, false)
		releaseWait()
		requireJoined(t, "waiter after checksum completion", done)
		requireEqual(t, gotErr, errImageExpired, "waiter records expiry after checksum")
		requireEqual(t, got.Query, q, "expired waiter query")
	})

	t.Run("ExactInstance", func(t *testing.T) {
		f := newImageReplyFixture(t, true, 2)
		lB := imageReplyLimits()
		lB.AttemptLifetime = 5 * time.Second
		lB.Global.CopyHoldingBytes = streamReadChunkBytes
		lA := imageReplyLimits()
		lA.Global.CopyHoldingBytes = streamReadChunkBytes
		anchor, qB, _, _ := transportSingleEntryFixture(1, 32582, 0x26)
		qB.StartKey[0] = 2
		rB := f.beginReplyRound(t.Context(), anchor, lB, false, 1)
		ctxB := newImageHookCtx()
		f.sendQuery(rB, ctxB, 1, qB, [32]byte{})

		anchorA, qA, _, payloadA := transportSingleEntryFixture(1, 32582, 0x27)
		rA := f.beginReplyRound(t.Context(), anchorA, lA, false, 0)
		f.sendQuery(rA, t.Context(), 0, qA, [32]byte{})

		holdB, releaseWaitB := newReplyHold(t, 0)
		doneB := make(chan struct{})
		var errB error
		go func() {
			defer close(doneB)
			_, errB = rB.Receive(imageWaitBarrier{Context: context.Background(), entered: holdB.entered, release: holdB.released}, qB.StartKey)
		}()
		requireChannelClosed(t, holdB.entered, "parked unrelated peer B Receive")
		wakeB := transportWakeOf(f, rB)

		// Peer B is past D_B (5s), while peer A remains within D_A (10s).
		f.clock.add(5*time.Second + 1)

		nextRead := transportArmNextDeadline(f.workers[0])
		f.sendFrame(0, replyChunk, payloadA, false)
		f.sendFrame(0, "ping", nil, false)
		requireChannelClosed(t, nextRead, "peer A handler finished")

		require(t, !isClosed(wakeB), "peer A frame woke unrelated peer B")
		req := f.lockRequester()
		stillCurrent := req.current[imageKey{anchor, qB.StartKey}] != nil
		_, hasOutcome := rB.outcomes[qB.StartKey]
		req.mu.Unlock()
		require(t, stillCurrent && !hasOutcome, "peer A frame retired unrelated peer B")

		ctxB.endAndRun(context.Canceled)
		releaseWaitB()
		requireJoined(t, "peer B Receive after own event", doneB)
		requireEqual(t, errB, context.Canceled, "peer B own cancel outcome")
	})

	t.Run("ExactInstanceSameSession", func(t *testing.T) {
		f := newImageReplyFixture(t, true, 1)
		lB := imageReplyLimits()
		lB.AttemptLifetime = 5 * time.Second
		lB.Global.CopyHoldingBytes = streamReadChunkBytes
		lA := imageReplyLimits()
		lA.Global.CopyHoldingBytes = streamReadChunkBytes

		anchorB, qB, _, _ := transportSingleEntryFixture(1, 32582, 0x2b)
		qB.StartKey[0] = 2
		rB := f.beginReplyRound(t.Context(), anchorB, lB, false, 0)
		ctxB := newImageHookCtx()
		f.sendQuery(rB, ctxB, 0, qB, [32]byte{})

		anchorA, qA, _, payloadA := transportSingleEntryFixture(2, 32582, 0x2c)
		rA := f.beginReplyRound(t.Context(), anchorA, lA, false, 0)
		f.sendQuery(rA, t.Context(), 0, qA, [32]byte{})

		holdB, releaseWaitB := newReplyHold(t, 0)
		doneB := make(chan struct{})
		var errB error
		go func() {
			defer close(doneB)
			_, errB = rB.Receive(imageWaitBarrier{Context: context.Background(), entered: holdB.entered, release: holdB.released}, qB.StartKey)
		}()
		requireChannelClosed(t, holdB.entered, "parked same-session qB Receive")
		wakeB := transportWakeOf(f, rB)

		f.clock.add(5*time.Second + 1)
		nextRead := transportArmNextDeadline(f.workers[0])
		f.sendFrame(0, replyChunk, payloadA, false)
		f.sendFrame(0, "ping", nil, false)
		requireChannelClosed(t, nextRead, "same-session qA handler finished")

		require(t, !isClosed(wakeB), "qA frame woke parked same-session qB")
		stillCurrent, outcomeCount, _, _ := transportOutcomeState(f, rB, anchorB, qB.StartKey)
		require(t, stillCurrent && outcomeCount == 0, "qA frame retired same-session qB: current=%v outcomes=%d", stillCurrent, outcomeCount)

		ctxB.endAndRun(context.Canceled)
		releaseWaitB()
		requireJoined(t, "same-session qB Receive after own cancel", doneB)
		requireEqual(t, errB, context.Canceled, "same-session qB cancel outcome")
	})

	for _, goexit := range []bool{false, true} {
		name := map[bool]string{false: "ClockUnwind", true: "ContextUnwind"}[goexit]
		t.Run(name, func(t *testing.T) {
			f := newImageReplyFixture(t, true, 0)
			report := make(chan any, 1)
			f.startReplyPeer("192.0.2.80:18100", func(t *testing.T, s *Service, a, b net.Conn) <-chan struct{} {
				return startReplyObservedWorker(t, s, a, b, report)
			})
			f.startReplyPeer("192.0.2.81:18100", startImagePipeWorker)
			l := imageReplyLimits()
			l.PerPeer.Passes = 7
			anchor, q, _, _ := transportSingleEntryFixture(1, 32582, 0x28)
			leaf := replyLeaf(0x20, 0, bytes.Repeat([]byte{0x28}, 32582))
			wantRange := consensus.UTXOImageRange{Entries: []consensus.UTXOImageEntry{replyEntry(0x20, 0, bytes.Repeat([]byte{0x28}, 32582))}, Terminal: true}
			r := f.beginReplyRound(t.Context(), anchor, l, false, 0, 1)
			preQ := f.sendQuery(r, t.Context(), 0, imageReplyQuery(anchor, 1, 3, replyLimit), [32]byte{})
			f.deliver(0, replyChunk, replyChunkBytes(preQ, []imageReplyLeaf{leaf}, nil, nil, nil))
			requireReplyRange(t, f.requireReceive(r, preQ, "", nil), wantRange, false)

			q.RequestID = 2
			payload := replyChunkBytes(q, []imageReplyLeaf{leaf}, nil, nil, nil)
			ctx := &transportUnwindCtx{imageHookCtx: newImageHookCtx()}
			f.sendQuery(r, ctx, 0, q, [32]byte{})
			clockBefore := f.clock.readCount()
			ctxBefore := ctx.readCounts()

			if goexit {
				ctx.armed.Store(true)
			} else {
				f.clock.onReadFrom(".(*imageRequester).observeImageReplyLocked", func(now time.Time) time.Time {
					imageUnwinder(false)()
					return now
				})
			}
			f.sendFrame(0, replyChunk, payload, false)
			requireImageUnwindReport(t, report, goexit)
			require(t, f.clock.readCount() > clockBefore, "post-frame clock hook was not invoked")
			if goexit {
				require(t, ctx.readCounts()[1] > ctxBefore[1], "post-frame ctx hook was not invoked")
			}
			requireReplyNoRange(t, f.requireReceive(r, q, "", errImageDisconnected))
			f.requireEmpty(r, 1, errImageNoAssignment)

			qSib := f.sendQuery(r, t.Context(), 1, imageReplyQuery(anchor, 1, 2, replyLimit), [32]byte{})
			f.deliver(1, replyChunk, replyChunkBytes(qSib, []imageReplyLeaf{leaf}, nil, nil, nil))
			requireReplyRange(t, f.requireReceive(r, qSib, "", nil), wantRange, false)
		})
	}
}

func TestImageReplyTransportWireResults(t *testing.T) {
	t.Run("Caps", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			command string
			size    uint32
			maxMsg  uint32
			enabled bool
			wantErr string
		}{
			{"GlobalBelowCommand", replyNegative, 120, 100, true, "message exceeds cap: utxonotavail"},
			{"ChunkOverCap", replyChunk, imageChunkPayloadCap + 1, 96000000, true, "message exceeds command cap: utxoimg"},
			{"NegativeOverCap", replyNegative, imageNegativeReplyCap + 1, 96000000, true, "message exceeds command cap: utxonotavail"},
			{"DisabledNonempty", replyChunk, 129, 96000000, false, "message exceeds command cap: utxoimg"},
			{"DisabledEmpty", replyChunk, 0, 96000000, false, "unknown command: utxoimg"},
			{"RequestEnabledNonempty", messageGetUTXOImage, 120, 96000000, true, "message exceeds command cap: getutxoimg"},
			{"RequestDisabledEmpty", messageGetUTXOImage, 0, 96000000, false, "unknown command: getutxoimg"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				payload := make([]byte, tc.size)
				hdr := transportBuildHeader("devnet", tc.command, tc.size, payload, tc.size > 0)
				conn := &transportProbeConn{steps: []transportReadStep{{data: hdr}, {data: payload}}}
				p := transportNewPeer(t, tc.enabled, conn)
				p.service.cfg.PeerRuntimeConfig.MaxMessageSize = tc.maxMsg
				err := p.run(context.Background())
				require(t, err != nil, "expected cap/unknown failure")
				p.applyPostHandshakeDisconnectError(err)
				requireEqual(t, conn.totalRead, wireHeaderSize, "bytes consumed before header rejection")
				requireEqual(t, p.snapshotState().LastError, tc.wantErr, "cap/unknown diagnostic")
			})
		}
	})

	t.Run("ReadFull", func(t *testing.T) {
		sentinel := errors.New("scripted wire break")
		for _, admit := range []bool{false, true} {
			mode := map[bool]string{false: "Drained", true: "Retained"}[admit]
			t.Run(mode, func(t *testing.T) {
				makePeer := func(steps []transportReadStep) (*peer, *transportProbeConn) {
					conn := &transportProbeConn{steps: steps}
					p := transportNewPeer(t, true, conn)
					if admit {
						transportRegisterQuery(t, p, imageReplyLimits(), replyEmptyAnchor, 1, imageChunkPayloadCap)
					}
					return p, conn
				}
				large := bytes.Repeat([]byte{0x4f}, streamReadChunkBytes+1)
				binary.LittleEndian.PutUint64(large[:8], 1)
				hdrLarge := transportBuildHeader("devnet", replyChunk, uint32(len(large)), large, false)

				for _, tc := range []struct {
					name    string
					coErr   error
					wantErr error
				}{
					{"EightPlusSentinel", sentinel, sentinel},
					{"EightPlusEOF", io.EOF, io.ErrUnexpectedEOF},
				} {
					t.Run(tc.name, func(t *testing.T) {
						p, conn := makePeer([]transportReadStep{
							{data: hdrLarge},
							{data: large[:8], err: tc.coErr},
							{data: large[8:]},
						})
						_, _, err := p.readPostHandshakeFrame(context.Background(), nil)
						require(t, errors.Is(err, tc.wantErr), "got err=%v, want %v", err, tc.wantErr)
						if errors.Is(tc.wantErr, sentinel) {
							requireEqual(t, err, tc.wantErr, "forwarded sentinel identity")
						}
						requireEqual(t, conn.totalRead, wireHeaderSize+8, "bytes consumed after 8-byte failure")
					})
				}

				for _, coErr := range []error{sentinel, io.EOF, os.ErrDeadlineExceeded} {
					wantErr := io.ErrUnexpectedEOF
					if !errors.Is(coErr, io.EOF) {
						wantErr = coErr
					}
					var partial partialFrameTimeoutError
					timeoutRead := func(err error, read, want int) bool {
						return !errors.Is(coErr, os.ErrDeadlineExceeded) || errors.As(err, &partial) && partial.part == "payload" && partial.read == read && partial.want == want
					}
					p, conn := makePeer([]transportReadStep{
						{data: hdrLarge},
						{data: large[:3]},
						{data: large[3:streamReadChunkBytes], err: coErr},
						{data: large[streamReadChunkBytes:]},
					})
					frame, _, err := p.readPostHandshakeFrame(context.Background(), nil)
					require(t, errors.Is(err, wantErr) && timeoutRead(err, 32792, 32793) && frame.Command == "" && frame.Payload == nil && frame.drainedImageID == 0, "split first window co-return: frame=%+v err=%v", frame, err)
					requireEqual(t, conn.totalRead, wireHeaderSize+streamReadChunkBytes, "bytes consumed at the split first window")

					interior := bytes.Repeat([]byte{0x4f}, 2*streamReadChunkBytes+1)
					binary.LittleEndian.PutUint64(interior[:8], 1)
					pTail, connTail := makePeer([]transportReadStep{
						{data: transportBuildHeader("devnet", replyChunk, uint32(len(interior)), interior, false)},
						{data: interior[:streamReadChunkBytes]},
						{data: interior[streamReadChunkBytes : 2*streamReadChunkBytes], err: coErr},
						{data: interior[2*streamReadChunkBytes:]},
					})
					connTail.payloadStart, connTail.recordBufs = 24, true
					if !admit {
						limits := imageReplyLimits()
						limits.Global.CopyHoldingBytes = 32768
						transportRegisterQuery(t, pTail, limits, replyEmptyAnchor, 1, imageChunkPayloadCap)
					}
					frameTail, _, errTail := pTail.readPostHandshakeFrame(context.Background(), nil)
					require(t, errors.Is(errTail, wantErr) && timeoutRead(errTail, 65560, 65561) && frameTail.Command == "" && frameTail.Payload == nil && frameTail.drainedImageID == 0, "interior window co-return: frame=%+v err=%v", frameTail, errTail)
					requireEqual(t, connTail.totalRead, wireHeaderSize+2*streamReadChunkBytes, "bytes consumed at the interior window")
					if !admit {
						require(t, len(connTail.records) == 2 && connTail.records[0].live != nil && connTail.records[0].live == connTail.records[1].live && connTail.records[1].capLen == 32768, "refused tail scratch: %+v", connTail.records)
					}

					small := large[:streamReadChunkBytes]
					hdrSmall := transportBuildHeader("devnet", replyChunk, uint32(len(small)), small, false)
					pSmall, connSmall := makePeer([]transportReadStep{{data: hdrSmall}, {data: small, err: coErr}})
					frameSmall, _, errSmall := pSmall.readPostHandshakeFrame(context.Background(), nil)
					must(t, errSmall, "whole-window co-return at 32768")
					requireEqual(t, connSmall.totalRead, wireHeaderSize+len(small), "32768 bytes consumed")
					require(t, bytes.Equal(frameSmall.Payload, small), "32768 payload mismatch")
				}

				p, conn := makePeer([]transportReadStep{{data: hdrLarge}, {data: large[:32768]}, {data: large[32768:]}})
				p.conn = &trwSlowConn{transportProbeConn: conn, failAt: 32792, failErr: sentinel}
				reader := &compactFallbackReader{peer: p, ctx: context.Background(), timing: &postHandshakeFrameTiming{peer: p}}
				header, err := readFrameHeader(reader, networkMagic("devnet"), p.service.cfg.PeerRuntimeConfig.MaxMessageSize)
				must(t, err, "IMAGE header")
				must(t, reader.timing.validatePayload(header.Size), "validate IMAGE payload")
				payload, id, err := readImageReplyPayload(reader, header.Size, header.Checksum, func(prefix []byte, size uint32) (bool, uint64) {
					t.Error("selected IMAGE tail before returning the deadline arm error")
					return p.decideLargeImageReply(prefix, size)
				})
				requireEqual(t, err, sentinel, "first window rearm error identity")
				require(t, payload == nil && id == 0 && conn.totalRead == 32792, "first window rearm: err=%v body=%d id=%d bytes=%d", err, len(payload), id, conn.totalRead)
			})
		}
	})

	t.Run("Integrity", func(t *testing.T) {
		for _, admit := range []bool{false, true} {
			firstIdx := 0
			if admit {
				firstIdx = 8
			}
			for _, size := range []int{streamReadChunkBytes + 1, imageChunkPayloadCap} {
				for _, corruptAt := range []int{-1, firstIdx, size - 1} {
					name := fmt.Sprintf("admit=%v-size=%d-valid", admit, size)
					if corruptAt >= 0 {
						name = fmt.Sprintf("admit=%v-size=%d-idx=%d", admit, size, corruptAt)
					}
					t.Run(name, func(t *testing.T) {
						payload := bytes.Repeat([]byte{0x66}, size)
						binary.LittleEndian.PutUint64(payload[:8], 1)
						payload[size-1] = 0x99
						hdr := transportBuildHeader("devnet", replyChunk, uint32(size), payload, false)
						if corruptAt >= 0 {
							payload[corruptAt] ^= 0xff
						}
						conn := &transportProbeConn{steps: []transportReadStep{{data: hdr}, {data: payload}}, payloadStart: wireHeaderSize, recordBufs: true}
						p := transportNewPeer(t, true, conn)
						if admit {
							transportRegisterQuery(t, p, imageReplyLimits(), replyEmptyAnchor, 1, imageChunkPayloadCap)
						}
						frame, _, err := p.readPostHandshakeFrame(context.Background(), nil)
						requireEqual(t, conn.totalRead, wireHeaderSize+size, "checksum bytes consumed")
						requireEqual(t, frame.drainedImageID, uint64(0), "checksum metadata")
						require(t, len(conn.records) >= 2, "window count=%d", len(conn.records))
						if admit {
							require(t, conn.records[0].ptr != conn.records[1].ptr, "retained path reused scratch")
						} else {
							requireEqual(t, conn.records[0].ptr, conn.records[1].ptr, "drained path window backing")
						}
						if corruptAt < 0 {
							must(t, err, "valid large checksum")
							if admit {
								require(t, bytes.Equal(frame.Payload, payload), "valid retained payload mismatch")
							} else {
								require(t, frame.Payload == nil, "valid drained payload non-nil")
							}
							return
						}
						require(t, err != nil && err.Error() == "invalid envelope checksum", "err=%v, want invalid envelope checksum", err)
					})
				}
			}
		}

		t.Run("ZeroLengthBadChecksum", func(t *testing.T) {
			hdr := transportBuildHeader("devnet", replyChunk, 0, nil, true)
			pingFrame := transportBuildHeader("devnet", messagePing, 0, nil, false)
			stopFrame := transportBuildHeader("devnet", messageVersion, 0, nil, false)
			conn := &transportProbeConn{steps: []transportReadStep{{data: hdr}, {data: pingFrame}, {data: stopFrame}}}
			p := transportNewPeer(t, true, conn)
			err := p.run(context.Background())
			require(t, err != nil && err.Error() == "invalid envelope checksum", "zero-length bad checksum err=%v", err)
			p.applyPostHandshakeDisconnectError(err)
			requireEqual(t, p.snapshotState().LastError, "invalid envelope checksum", "zero-length checksum diagnostic")
			requireEqual(t, conn.totalRead, wireHeaderSize, "bytes consumed on zero-length bad checksum")
		})
	})

	t.Run("Deadline", func(t *testing.T) {
		for _, admit := range []bool{false, true} {
			label := map[bool]string{false: "Drained", true: "Retained"}[admit]
			t.Run(label, func(t *testing.T) {
				payload := bytes.Repeat([]byte{0x72}, streamReadChunkBytes+1)
				binary.LittleEndian.PutUint64(payload[:8], 1)
				hdr := transportBuildHeader("devnet", replyChunk, uint32(len(payload)), payload, false)

				// Partial frame timeout after 8 payload bytes.
				pTimeout := transportNewPeer(t, true, &transportProbeConn{steps: []transportReadStep{{data: hdr}, {data: payload[:8], err: timeoutErr{}}}})
				if admit {
					transportRegisterQuery(t, pTimeout, imageReplyLimits(), replyEmptyAnchor, 1, imageChunkPayloadCap)
				}
				frame, _, err := pTimeout.readPostHandshakeFrame(context.Background(), nil)
				require(t, errors.Is(err, timeoutErr{}) && err.Error() == "payload timeout after partial frame read: 32/32793 bytes", "partial timeout=%v", err)
				requireEqual(t, frame.drainedImageID, uint64(0), "partial timeout metadata")

				// EOF before completion.
				pEOF := transportNewPeer(t, true, &transportProbeConn{steps: []transportReadStep{{data: hdr}, {data: payload[:8], err: io.EOF}}})
				if admit {
					transportRegisterQuery(t, pEOF, imageReplyLimits(), replyEmptyAnchor, 1, imageChunkPayloadCap)
				}
				_, _, err = pEOF.readPostHandshakeFrame(context.Background(), nil)
				require(t, errors.Is(err, io.ErrUnexpectedEOF), "eof=%v, want unexpected EOF", err)
			})
		}

		// Second-window read failures on a drained large frame stop the reader and worker before spoofed tail frames.
		t.Run("DrainedTail", func(t *testing.T) {
			pingFrame := transportBuildHeader("devnet", messagePing, 0, nil, false)
			stopFrame := transportBuildHeader("devnet", messageVersion, 0, nil, false)
			tailPayload := append(bytes.Repeat([]byte{0x74}, streamReadChunkBytes), pingFrame...)
			binary.LittleEndian.PutUint64(tailPayload[:8], 99)
			hdrTail := transportBuildHeader("devnet", replyChunk, uint32(len(tailPayload)), tailPayload, false)

			for _, tc := range []struct {
				name     string
				tailStep transportReadStep
				wantCons int
				wantErr  string
			}{
				{"Timeout", transportReadStep{err: timeoutErr{}}, wireHeaderSize + streamReadChunkBytes, "payload timeout after partial frame read: 32792/32816 bytes"},
				{"EOF", transportReadStep{data: pingFrame[:8], err: io.EOF}, wireHeaderSize + streamReadChunkBytes + 8, ""},
			} {
				t.Run(tc.name, func(t *testing.T) {
					steps := []transportReadStep{{data: hdrTail}, {data: tailPayload[:streamReadChunkBytes]}, tc.tailStep, {data: pingFrame[len(tc.tailStep.data):]}, {data: stopFrame}}
					checkErr := func(got error) {
						t.Helper()
						if tc.wantErr != "" {
							var partial partialFrameTimeoutError
							require(t, errors.As(got, &partial) && errors.Is(got, timeoutErr{}) && partial.Error() == tc.wantErr, "tail err=%v, want %q", got, tc.wantErr)
							return
						}
						require(t, errors.Is(got, io.ErrUnexpectedEOF), "tail eof=%v, want unexpected EOF", got)
					}

					connFrame := &transportProbeConn{steps: slices.Clone(steps)}
					frame, _, err := transportNewPeer(t, true, connFrame).readPostHandshakeFrame(context.Background(), nil)
					checkErr(err)
					requireEqual(t, frame.drainedImageID, uint64(0), "tail error metadata")
					requireEqual(t, connFrame.totalRead, tc.wantCons, "direct reader bytes consumed before tail stop")

					connRun := &transportProbeConn{steps: slices.Clone(steps)}
					pw := transportNewPeer(t, true, connRun)
					runErr := pw.run(context.Background())
					checkErr(runErr)
					requireEqual(t, connRun.totalRead, tc.wantCons, "worker bytes consumed before spoofed tail ping")
					if tc.wantErr != "" {
						pw.applyPostHandshakeDisconnectError(runErr)
						requireEqual(t, pw.snapshotState().LastError, tc.wantErr, "worker tail timeout diagnostic")
					}
				})
			}
		})

		// Full-bytes deadline failure beats valid and bad checksum, and fires no requester end observation before teardown.
		for _, badChecksum := range []bool{false, true} {
			name := map[bool]string{false: "FullBytesValidChecksum", true: "FullBytesBadChecksum"}[badChecksum]
			t.Run(name, func(t *testing.T) {
				f := &imageReplyFixture{imageTestFixture: newImageTestFixture(t, 1)}
				blockRetryService(t, f.s)
				f.s.cfg.PeerRuntimeConfig.ReadDeadline = 0
				f.s.cfg.EnableImageRequester = true
				p := f.peers[0]
				l := imageReplyLimits()
				l.Global.CopyHoldingBytes = streamReadChunkBytes
				anchor, q, _, payload := transportSingleEntryFixture(1, 32582, 0x73)
				wirePayload := bytes.Clone(payload)
				if badChecksum {
					wirePayload[8] ^= 0xff
				}
				hdr := transportBuildHeader("devnet", replyChunk, uint32(len(payload)), payload, false)
				timing := &postHandshakeFrameTiming{
					peer:             p,
					frameStart:       time.Now(),
					lastProgress:     time.Now(),
					absoluteDeadline: time.Now().Add(time.Minute),
					payloadSize:      uint32(len(payload)),
					bytesRead:        wireHeaderSize,
					validated:        true,
				}
				p.conn = &transportProbeConn{steps: []transportReadStep{
					{data: wirePayload[:streamReadChunkBytes]},
					{data: wirePayload[streamReadChunkBytes:], after: func() {
						timing.frameStart = time.Now().Add(-20 * time.Second)
						timing.absoluteDeadline = time.Now().Add(-time.Nanosecond)
					}},
				}}

				r := f.beginReplyRound(t.Context(), anchor, l, false, 0)
				ctx := newImageHookCtx()
				sentQ, err := r.Request(ctx, f.ids[0], q.StartKey, q.ByteLimit)
				must(t, err, "request before full-bytes deadline")
				requireEqual(t, sentQ, q, "registered full-bytes deadline query")

				hold, releaseWait := newReplyHold(t, 0)
				done := make(chan struct{})
				go func() {
					defer close(done)
					_, _ = r.Receive(imageWaitBarrier{Context: context.Background(), entered: hold.entered, release: hold.released}, q.StartKey)
				}()
				requireChannelClosed(t, hold.entered, "parked Receive under live D")
				wakeCh := transportWakeOf(f, r)
				f.clock.add(10*time.Second + 1)

				clockBefore := f.clock.readCount()
				ctxBefore := ctx.readCounts()
				header := frameHeader{Command: replyChunk, Size: uint32(len(payload)), Checksum: [4]byte(hdr[20:24])}
				reader := &compactFallbackReader{peer: p, ctx: context.Background(), timing: timing}
				frame, _, err := p.readPostHandshakePayload(header, reader)
				var partial partialFrameTimeoutError
				require(t, errors.As(err, &partial) && errors.Is(err, os.ErrDeadlineExceeded), "full-bytes deadline err=%v", err)
				requireEqual(t, partial.Error(), "payload timeout after partial frame read: 32793/32793 bytes", "full-bytes deadline text")
				require(t, frame.Payload == nil && frame.drainedImageID == 0, "failed frame returned metadata=%+v", frame)
				requireEqual(t, f.clock.readCount(), clockBefore, "requester clock unchanged on frame failure")
				requireEqual(t, ctx.readCounts(), ctxBefore, "requester ctx unchanged on frame failure")
				require(t, !isClosed(wakeCh), "failed frame woke parked Receive")

				ctx.endAndRun(context.Canceled)
				releaseWait()
				requireJoined(t, "parked waiter cleanup", done)
			})
		}

		// Worker-path bad checksum with permanent ID does not fall through to expiry, parse, or next header.
		t.Run("WorkerBadChecksumNoFallthrough", func(t *testing.T) {
			f := newImageReplyFixture(t, true, 1)
			l := imageReplyLimits()
			l.Global.CopyHoldingBytes = streamReadChunkBytes
			anchor, q, _, payload := transportSingleEntryFixture(1, 32582, 0x74)
			r := f.beginReplyRound(t.Context(), anchor, l, false, 0)
			ctx := newImageHookCtx()
			f.sendQuery(r, ctx, 0, q, [32]byte{})

			p := f.workers[0]
			var preTeardownReads int
			var preTeardownCtx [3]int64
			var preTeardownRetired bool
			f.clock.add(10*time.Second + 1)
			ctxBefore := ctx.readCounts()
			var clockSnapshot int
			f.clock.onReadFrom(".(*imageRequester).retireImageOwnerLocked", func(now time.Time) time.Time {
				// Access c.reads directly while imageTestClock.Now already holds f.clock.mu.
				preTeardownReads = f.clock.reads - 1 - clockSnapshot
				preTeardownCtx = ctx.readCounts()
				preTeardownRetired = p.current.imageSession.currentByID[q.RequestID].retired
				return now
			})
			clockSnapshot = f.clock.readCount()

			bad := bytes.Clone(payload)
			bad[8] ^= 0xff
			hdr := transportBuildHeader("devnet", replyChunk, uint32(len(payload)), payload, false)
			trailer := transportBuildHeader("devnet", messageVersion, 0, nil, false)
			bytesBefore := p.wire.readBytes.Load()
			_, err := p.remote.Write(hdr)
			must(t, err, "write bad-checksum header")
			_, err = p.remote.Write(bad)
			must(t, err, "write bad-checksum payload")
			go func() { _, _ = p.remote.Write(trailer) }()

			requireChannelClosed(t, p.done, "worker exit on bad checksum")
			requireEqual(t, p.wire.readBytes.Load(), bytesBefore+wireHeaderSize+int64(len(payload)), "next header read after bad checksum")
			requireEqual(t, p.current.snapshotState().LastError, "invalid envelope checksum", "worker bad checksum diagnostic")
			requireEqual(t, preTeardownReads, 0, "requester clock reads before teardown")
			requireEqual(t, preTeardownCtx, ctxBefore, "requester ctx reads before teardown")
			require(t, !preTeardownRetired, "assignment retired before teardown")
			requireReplyNoRange(t, f.requireReceive(r, q, "", errImageExpired))
			f.requireEmpty(r, 1, errImageNoAssignment)
		})
	})
}

func TestImageReplyTransportFrameTail(t *testing.T) {
	t.Run("Compact", func(t *testing.T) {
		t.Run("PostHandlerFallback", func(t *testing.T) {
			p, ck := setupCompactFallbackPeer(t)
			p.service.cfg.EnableImageRequester = true
			p.service.cfg.PeerRuntimeConfig.ReadDeadline = 0
			p.service.cfg.PeerRuntimeConfig.WriteDeadline = 0
			var postReadSamples atomic.Int32
			var readFinished atomic.Bool
			baseNow := ck.now
			p.service.cfg.Now = func() time.Time {
				if !readFinished.Load() {
					return baseNow
				}
				// First two samples after the final body read (progress arming, tail observation) stay pre-W;
				// the third sample (top-of-loop fallback) is post-W.
				if postReadSamples.Add(1) <= 2 {
					return baseNow
				}
				return baseNow.Add(compactOutstandingRequestTTL + time.Second)
			}
			payload := bytes.Repeat([]byte{0x19}, streamReadChunkBytes+1)
			binary.LittleEndian.PutUint64(payload[:8], 99)
			hdr := transportBuildHeader("devnet", replyChunk, uint32(len(payload)), payload, false)
			conn := &transportProbeConn{
				steps: []transportReadStep{
					{data: hdr},
					{data: payload[:streamReadChunkBytes]},
					{data: payload[streamReadChunkBytes:], after: func() { readFinished.Store(true) }},
				},
				recordEvents: true,
			}
			p.conn = conn
			must(t, p.run(context.Background()), "run over drained large frame with compact fallback")
			requireFirstGetDataBlock(t, p, bytes.Join(conn.writes, nil), [32]byte{0x11})
			writeIdx := slices.Index(conn.events, "write")
			// Find the next connection Read after the final body read (the 4th Read: header, win1, win2, then loop read).
			readCount := 0
			nextReadIdx := -1
			for idx, ev := range conn.events {
				if ev == "read" {
					readCount++
					if readCount == 4 {
						nextReadIdx = idx
						break
					}
				}
			}
			require(t, writeIdx >= 0 && nextReadIdx >= 0 && writeIdx < nextReadIdx, "events=%v: fallback write did not precede next Read", conn.events)
		})

		t.Run("InReadFallbackPreservesToken", func(t *testing.T) {
			p, ck := setupCompactFallbackPeer(t)
			p.service.cfg.EnableImageRequester = true
			p.service.cfg.PeerRuntimeConfig.ReadDeadline = 0
			p.service.cfg.PeerRuntimeConfig.WriteDeadline = 0

			blockHash := [32]byte{0x11}
			payload := bytes.Repeat([]byte{0x1a}, streamReadChunkBytes+1)
			binary.LittleEndian.PutUint64(payload[:8], 99)
			hdr := transportBuildHeader("devnet", replyChunk, uint32(len(payload)), payload, false)
			lateBlockTxn := mustPeerRuntimeFrameBytes(t, p, message{Command: messageBlockTxn, Payload: append(blockHash[:], 0x01)})
			pingFrame := mustPeerRuntimeFrameBytes(t, p, message{Command: messagePing})
			stopFrame := mustPeerRuntimeFrameBytes(t, p, message{Command: messageVersion})

			var conn *transportProbeConn
			conn = &transportProbeConn{
				steps: []transportReadStep{
					{data: hdr},
					{data: payload[:streamReadChunkBytes], after: func() { ck.advance(compactOutstandingRequestTTL - compactWakeLead) }},
					{err: timeoutErr{}, after: func() { reachDeadline(conn.deadlines); ck.advance(2 * compactWakeLead) }},
					{data: payload[streamReadChunkBytes:]},
					{data: lateBlockTxn},
					{data: pingFrame},
					{data: stopFrame},
				},
			}
			p.conn = conn
			err := p.run(context.Background())
			require(t, err != nil && err.Error() == "invalid version message after handshake", "run err=%v, want version frame after ping", err)
			requireEqual(t, len(conn.writes), 2, "single fallback header+payload write count")
			requireFirstGetDataBlock(t, p, bytes.Join(conn.writes, nil), blockHash)
			state := p.snapshotState()
			requireEqual(t, state.BanScore, 0, "late blocktxn ban score")
			requireEqual(t, state.LastError, errLateBlockTxnIgnored.Error(), "late blocktxn diagnostic")
		})
	})

	t.Run("Close", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			admit     bool
			parkStart bool
		}{
			{"ScratchDrainJoin", false, false},
			{"RetainedRetirementJoin", true, false},
			{"ScratchDrainNoNextRead", false, true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				f := newImageReplyFixture(t, true, 1)
				p := f.workers[0]
				anchor, q, _, payload := transportSingleEntryFixture(1, 32582, 0x81)
				limits := imageReplyLimits()
				if !tc.admit {
					limits.Global.CopyHoldingBytes = streamReadChunkBytes
				}
				r := f.beginReplyRound(t.Context(), anchor, limits, false, 0)
				f.sendQuery(r, t.Context(), 0, q, [32]byte{})

				var finishStart func()
				if tc.parkStart {
					finishStart = parkReplyStart(t, f.s)
				}
				entered, release := transportDeliverSplit(t, f, 0, replyChunk, payload, streamReadChunkBytes)
				requireChannelClosed(t, entered, "worker held inside large frame")

				var joined chan error
				f.requireWaitingReply(r, q, ImageResult{}, errServiceClosed, func() {
					joined = lifecycleClose(f.s)
					waitDraining(t, f.s)
				})
				f.requireEmpty(r, 1, errServiceClosed)
				if !tc.parkStart {
					requireChannelClosed(t, p.conn.closed, "Close reached transport teardown")
					requireStillBlocked(t, joined, "Close joins active large-frame worker")
				}

				deadlinesBefore := p.wire.nextReads.Load()
				readsBefore := p.wire.readCalls.Load()
				attempt := transportArmNextDeadline(p)
				release()
				if tc.parkStart {
					_, err := p.remote.Write(payload[streamReadChunkBytes:])
					must(t, err, "write tail under parked Start")
				}
				select {
				case <-attempt:
				case <-p.done:
				case <-time.After(lifecycleWatchdog):
					t.Fatal("worker neither exited nor attempted next read")
				}
				requireChannelClosed(t, p.done, "worker exited after release")
				wantDeadlines := int64(0)
				if tc.parkStart {
					// On parked Start, the in-frame final progress arm sets one deadline before loop exit.
					wantDeadlines = 1
				}
				requireEqual(t, p.wire.nextReads.Load()-deadlinesBefore, wantDeadlines, "next-frame SetReadDeadline after DRAINING")
				requireEqual(t, p.wire.readCalls.Load()-readsBefore, int64(0), "next-frame Read after DRAINING")
				if finishStart != nil {
					finishStart()
				}
				requireReturned(t, joined, "Close after worker join")
			})
		}

		t.Run("RetainedProofLastUseJoin", func(t *testing.T) {
			f := newImageReplyFixture(t, true, 1)
			p := f.workers[0]
			anchor, q, _, payload := transportSingleEntryFixture(1, 32582, 0x82)
			r := f.beginReplyRound(t.Context(), anchor, imageReplyLimits(), false, 0)
			f.sendQuery(r, t.Context(), 0, q, [32]byte{})

			entered, release := holdReplyClock(t, f.clock, ".(*imageReplyWork).finishProof", func() {})
			defer release()
			var joined chan error
			f.requireWaitingReply(r, q, ImageResult{}, errServiceClosed, func() {
				f.sendFrame(0, replyChunk, payload, false)
				requireChannelClosed(t, entered, "retained large reply at finishProof")
				joined = lifecycleClose(f.s)
				waitDraining(t, f.s)
			})
			f.requireEmpty(r, 1, errServiceClosed)
			requireStillBlocked(t, joined, "Close joins retained large reply at finishProof")
			release()
			requireChannelClosed(t, p.done, "worker exited after retained proof release")
			requireReturned(t, joined, "Close after retained proof join")
		})
	})
}
