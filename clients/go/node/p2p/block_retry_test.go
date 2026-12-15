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
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/node"
)

// blockRetryConn records every write, write deadline and Close under mu. writeHook, when set,
// replaces the default write (forward to Conn, or succeed when Conn is nil); deadlineHook, when
// set, receives the 1-based number of the write deadline call and its error fails that call;
// closeHook runs in Close and closed is closed by the first Close. The existing scriptedConn is unsynchronized
// and counts no Close, and the waiter writes from its own goroutine.
type blockRetryConn struct {
	net.Conn
	mu           sync.Mutex
	writes       [][]byte
	deadlines    []time.Time
	closes       int
	other        int // SetDeadline and SetReadDeadline calls
	closed       chan struct{}
	writeHook    func([]byte) (int, error)
	closeHook    func()
	closeErr     error // returned by Close when set
	deadlineHook func(call int) error
}

func newBlockRetryConn(inner net.Conn) *blockRetryConn {
	return &blockRetryConn{Conn: inner, closed: make(chan struct{})}
}

func (c *blockRetryConn) SetDeadline(deadline time.Time) error {
	return c.countOther(func(inner net.Conn) error { return inner.SetDeadline(deadline) })
}

func (c *blockRetryConn) SetReadDeadline(deadline time.Time) error {
	return c.countOther(func(inner net.Conn) error { return inner.SetReadDeadline(deadline) })
}

func (c *blockRetryConn) countOther(forward func(net.Conn) error) error {
	c.mu.Lock()
	c.other++
	c.mu.Unlock()
	if c.Conn == nil {
		return nil
	}
	return forward(c.Conn)
}

func (c *blockRetryConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	c.writes = append(c.writes, bytes.Clone(b))
	hook := c.writeHook
	c.mu.Unlock()
	switch {
	case hook != nil:
		return hook(b)
	case c.Conn != nil:
		return c.Conn.Write(b)
	}
	return len(b), nil
}

func (c *blockRetryConn) SetWriteDeadline(deadline time.Time) error {
	c.mu.Lock()
	c.deadlines = append(c.deadlines, deadline)
	hook, call := c.deadlineHook, len(c.deadlines)
	c.mu.Unlock()
	if hook != nil {
		if err := hook(call); err != nil {
			return err
		}
	}
	if c.Conn != nil {
		return c.Conn.SetWriteDeadline(deadline)
	}
	return nil
}

func (c *blockRetryConn) Close() error {
	c.mu.Lock()
	c.closes++
	first, hook := c.closes == 1, c.closeHook
	c.mu.Unlock()
	if hook != nil {
		hook()
	}
	if first {
		close(c.closed)
	}
	if c.Conn != nil && c.closeErr == nil {
		return c.Conn.Close()
	}
	return c.closeErr
}

// socketCalls returns the counts of SetWriteDeadline, Write and Close calls.
func (c *blockRetryConn) socketCalls() [3]int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return [3]int{len(c.deadlines), len(c.writes), c.closes}
}

// snapshot returns every byte written so far and the Close count.
func (c *blockRetryConn) snapshot() ([]byte, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return bytes.Join(c.writes, nil), c.closes
}

// clearWriteHook removes the write hook under mu.
func (c *blockRetryConn) clearWriteHook() { c.mu.Lock(); c.writeHook = nil; c.mu.Unlock() }

// blockRetryService installs the cancellable context and the cancel function Close invokes, and
// a zero write deadline so the bounded stall budget is 15 s.
func blockRetryService(t *testing.T, s *Service) *Service {
	t.Helper()
	if s == nil {
		s = newTestHarness(t, 0, "127.0.0.1:0", nil).service
	}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	t.Cleanup(s.cancel)
	s.cfg.PeerRuntimeConfig.WriteDeadline = 0
	return s
}

// blockRetryPeer returns a peer on the wrapper a session's connection runs in and the recording connection inside it.
func blockRetryPeer(s *Service, addr string) (*peer, *blockRetryConn) {
	conn := newBlockRetryConn(nil)
	return &peer{conn: &bodyTrackedConn{Conn: conn}, service: s, state: node.PeerState{Addr: addr}}, conn
}

// peerObservation holds a peer's state, quality and peer-manager entry count (-1 when stateMu is held).
type peerObservation struct {
	own, registered node.PeerState
	entries         int
	qualityScore    uint8
	qualityHeight   uint64
}

func observePeer(p *peer) (got peerObservation) {
	if !p.stateMu.TryLock() {
		return peerObservation{entries: -1}
	}
	got.own, got.qualityScore, got.qualityHeight = p.state, p.qualityScore, p.qualityHeight
	p.stateMu.Unlock()
	for _, state := range p.service.cfg.PeerManager.Snapshot() {
		if state.Addr == got.own.Addr {
			got.registered, got.entries = state, got.entries+1
		}
	}
	return got
}

// failedFrameFields are the peer fields a failed frame write changes itself.
var failedFrameFields = []string{"state", "writeTerminal", "directWriteTerminal", "bodyRetired", "bodySession", "conn"}

// peerDump formats p's non-skipped fields, retry liveness, compact lease and conn counters while holding p's locks.
func peerDump(p *peer, skip ...string) string {
	for _, mu := range []sync.Locker{&p.stateMu, &p.compactMu, &p.retryMu, &p.service.imageRequester.mu, &p.service.bodyRequester.mu} {
		mu.Lock()
		defer mu.Unlock()
	}
	if p.writeMu.TryLock() {
		defer p.writeMu.Unlock()
	} else {
		skip = append(slices.Clone(skip), "directWriteTerminal")
	}
	var b strings.Builder
	for v, i := reflect.ValueOf(p).Elem(), 0; i < v.NumField(); i++ {
		if name := v.Type().Field(i).Name; name != "service" && !strings.HasSuffix(name, "Mu") && !slices.Contains(skip, name) {
			fmt.Fprintf(&b, "%s=%+v\n", name, v.Field(i))
		}
	}
	if slot := p.retry; slot != nil && !slices.Contains(skip, "retry") {
		fmt.Fprintf(&b, "retry phase=%d live=%v\n", slot.phase, slot.ctx.Err() == nil && !isClosed(slot.done))
	}
	leaseActive := false
	if l := p.compact.outstandingLease; l != nil {
		l.owner.mu.Lock()
		leaseActive = l.active
		l.owner.mu.Unlock()
	}
	fmt.Fprintf(&b, "compact request=%+v lease=%p active=%v\n", p.compact.outstanding, p.compact.outstandingLease, leaseActive)
	fmt.Fprintf(&b, "imageSession transport same=%v\n", p.imageSession != nil && p.imageSession.transport == p)
	if tracked, ok := p.conn.(*bodyTrackedConn); ok {
		if conn, ok := tracked.Conn.(*blockRetryConn); ok {
			conn.mu.Lock()
			calls, other := [3]int{len(conn.deadlines), len(conn.writes), conn.closes}, conn.other
			conn.mu.Unlock()
			if !slices.Contains(skip, "conn") {
				fmt.Fprintf(&b, "write deadlines, writes and closes=%v\n", calls)
			}
			fmt.Fprintf(&b, "other deadline calls=%d\n", other)
		}
	}
	return b.String()
}

// compactReconstruction tracks an armed compact block reconstruction, its budget lease, notification and response.
type compactReconstruction struct {
	hash     [32]byte
	lease    *inboundBlockLease
	used     uint64
	freed    <-chan struct{}
	response []byte
	cap      uint32 // the response cap reconstruction derives for the one missing transaction
}

// armCompactRequest gives p, whose chain is empty, the outstanding reconstruction of the genesis block.
func armCompactRequest(t *testing.T, p *peer) compactReconstruction {
	t.Helper()
	header, hash, txs := compactPartsFromBlockBytes(t, node.DevnetGenesisBlockBytes())
	have, err := p.service.hasBlock(hash)
	require(t, len(txs) == 1 && !have && err == nil, "genesis block before its reconstruction: %d transactions, stored=%v (%v); want one and not stored", len(txs), have, err)
	response, err := encodeBlockTxnPayload(blockTxnPayload{BlockHash: hash, Transactions: txs})
	must(t, err, "blocktxn response")
	budget := p.service.inboundBudget
	responseCap, err := compactBlockTxnResponsePayloadCap([][]byte{nil}, 1)
	must(t, err, "response cap of the reconstruction")
	c := compactReconstruction{hash: hash, lease: mustReserve(t, budget, compactReconstructionCharge), response: response, cap: responseCap}
	t.Cleanup(c.lease.Release)
	c.used = usedBytes(budget)
	_, refused := budget.TryReserveOrSubscribe(budget.limit - c.used + 1)
	var refusal inboundBlockBudgetError
	require(t, errors.As(refused, &refusal) && refusal.Notification() != nil, "reservation of the remaining budget and one byte: %v", refused)
	c.freed = refusal.Notification()
	p.service.cfg.EnableCompactReceive = true
	p.setRemoteCompactMode(compactModeSnapshot{Mode: 1, Version: compactRelayVersion})
	p.activateCompactOutstandingRequest(compactOutstandingRequest{BlockHash: hash, Header: header, MissingIndexes: []uint64{0}, MissingShortIDs: []compactShortID{compactShortIDForTx(t, txs[0], 201, 202)}, Transactions: [][]byte{nil}, Nonce1: 201, Nonce2: 202, BlockTxnPayloadCap: responseCap})
	p.bindCompactOutstandingLease(c.lease)
	requireEqual(t, c.lost(p), "", "reconstruction as armed")
	return c
}

// lost names the first missing part of p's armed reconstruction, lease or budget charge.
func (c compactReconstruction) lost(p *peer) string {
	snap, ok := p.compactOutstandingRequestSnapshot()
	p.compactMu.Lock()
	lease := p.compact.outstandingLease
	p.compactMu.Unlock()
	switch {
	case !ok || snap.BlockHash != c.hash || len(snap.MissingIndexes) != 1:
		return fmt.Sprintf("outstanding request %v for %x", ok, snap.BlockHash[:4])
	case !p.acceptsCompactBlocks() || snap.BlockTxnPayloadCap != c.cap || p.blockTxnPostHandshakePayloadCap() != c.cap || len(c.response) > int(c.cap):
		return fmt.Sprintf("response cap %d of the request %d, want %d", p.blockTxnPostHandshakePayloadCap(), snap.BlockTxnPayloadCap, c.cap)
	case lease != c.lease:
		return "another bound lease"
	}
	return c.chargeLost(p.service.inboundBudget)
}

// chargeLost names the first missing part of the reconstruction budget charge.
func (c compactReconstruction) chargeLost(budget *inboundBlockBudget) string {
	switch {
	case usedBytes(budget) != c.used:
		return fmt.Sprintf("used budget %d, want %d", usedBytes(budget), c.used)
	case isClosed(c.freed):
		return "a release of budget was notified"
	}
	competing, err := budget.TryReserveOrSubscribe(budget.limit - c.used + 1)
	var refusal inboundBlockBudgetError
	if competing.Release(); !errors.As(err, &refusal) || refusal.Resource() != inboundBudgetCapacityResource {
		return fmt.Sprintf("reservation of the remaining budget and one byte: %v", err)
	}
	return ""
}

// complete dispatches the response on p and releases the reader's lease.
func (c compactReconstruction) complete(t *testing.T, p *peer) {
	t.Helper()
	c.dispatch(t, p)
	c.releaseByReader(t, p)
}

// dispatch dispatches the response on p and requires the block stored and the charge moved to the reader's lease.
func (c compactReconstruction) dispatch(t *testing.T, p *peer) {
	t.Helper()
	requireEqual(t, c.lost(p), "", "reconstruction before its response")
	err := p.handleBlockTxn(c.response)
	have, storeErr := p.service.hasBlock(c.hash)
	require(t, err == nil && have && storeErr == nil, "block of the response: stored=%v (%v), dispatch error %v; want nil error and it stored", have, storeErr, err)
	_, outstanding := p.compactOutstandingRequestSnapshot()
	require(t, !outstanding && p.inboundLease == c.lease && usedBytes(p.service.inboundBudget) == c.used, "after the response: request outstanding=%v, reader holds the lease=%v, used budget %d, want none, held and %d", outstanding, p.inboundLease == c.lease, usedBytes(p.service.inboundBudget), c.used)
}

// releaseByReader releases the reader's lease and requires the charge released and notified.
func (c compactReconstruction) releaseByReader(t *testing.T, p *peer) {
	t.Helper()
	p.releaseInboundLease()
	require(t, usedBytes(p.service.inboundBudget) == c.used-compactReconstructionCharge && isClosed(c.freed), "after the reader released its lease: used budget %d, release notified=%v; want %d and notified", usedBytes(p.service.inboundBudget), isClosed(c.freed), c.used-compactReconstructionCharge)
}

// requireSameDump fails with the first line in which two peer dumps differ.
func requireSameDump(t *testing.T, got, want, label string) {
	t.Helper()
	g, w := strings.Split(got, "\n"), strings.Split(want, "\n")
	for i := range min(len(g), len(w)) {
		require(t, g[i] == w[i], "%s: %q, want %q", label, g[i], w[i])
	}
	requireEqual(t, len(g), len(w), label+": dump lines")
}

// seedPeerScores gives p a ban score, an earlier last error and a quality score and height, and returns its observation.
func seedPeerScores(p *peer) peerObservation {
	p.stateMu.Lock()
	p.qualityScore, p.qualityHeight = 40, 7
	p.stateMu.Unlock()
	_ = p.bumpBan(2, "earlier diagnostic")
	return observePeer(p)
}

func blockRetryReleased() chan struct{} {
	notify := make(chan struct{})
	close(notify)
	return notify
}

// blockRetryFrame is the expected getdata frame built from literals: the harness devnet magic,
// the NUL-padded command, u32le(33), the first four bytes of SHA3-256(payload), then 0x01 || hash.
func blockRetryFrame(hash [32]byte) []byte {
	payload := append([]byte{0x01}, hash[:]...)
	sum := sha3.Sum256(payload)
	frame := append([]byte("RBDV"), "getdata\x00\x00\x00\x00\x00"...)
	frame = binary.LittleEndian.AppendUint32(frame, 33)
	frame = append(frame, sum[:4]...)
	return append(frame, payload...)
}

func blockRetrySlotOf(p *peer) *blockRetrySlot {
	p.retryMu.Lock()
	defer p.retryMu.Unlock()
	return p.retry
}

func armBlockRetrySlot(t *testing.T, p *peer, hash [32]byte, notify <-chan struct{}, receiveStart time.Time) *blockRetrySlot {
	t.Helper()
	requireEqual(t, p.armBlockRetry(hash, notify, receiveStart), blockRetryArmed, "arm result")
	slot := blockRetrySlotOf(p)
	require(t, slot != nil, "no slot right after an armed result")
	return slot
}

func armAndReleaseBlockRetry(t *testing.T, p *peer, hash [32]byte, receiveStart time.Time) *blockRetrySlot {
	t.Helper()
	notify := make(chan struct{})
	slot := armBlockRetrySlot(t, p, hash, notify, receiveStart)
	close(notify)
	return slot
}

func waitBlockRetryDone(t *testing.T, slot *blockRetrySlot, label string) {
	t.Helper()
	select {
	case <-slot.done:
	case <-time.After(lifecycleWatchdog):
		t.Fatalf("%s: the waiter did not exit within %s", label, lifecycleWatchdog)
	}
}

// joinChannel waits for one value or close on ch within the watchdog; it returns immediately when ch is nil.
func joinChannel[T any](ch <-chan T) {
	if ch == nil {
		return
	}
	timer := time.NewTimer(lifecycleWatchdog)
	defer timer.Stop()
	select {
	case <-ch:
	case <-timer.C:
	}
}

// joinBlockRetrySlot cancels slot, closes p.conn and awaits slot.done within the watchdog.
func joinBlockRetrySlot(p *peer, slot *blockRetrySlot) {
	if slot == nil || isClosed(slot.done) {
		return
	}
	slot.cancel()
	if p.conn != nil {
		_ = p.conn.Close()
	}
	joinChannel(slot.done)
}

// waitRetryBarrier returns once the waiter's exit section has released p.retryMu; it reads no peer field.
func waitRetryBarrier(t *testing.T, p *peer) {
	t.Helper()
	waitUntil(t, func() bool { return bodyMutexFree(&p.retryMu) }, "the waiter's exit section to release the retry mutex")
}

// blockRetryDoneCtx sends on dones when Done is called, without blocking the caller.
type blockRetryDoneCtx struct {
	*imageHookCtx
	dones  chan struct{}
	onDone func()
}

func (c blockRetryDoneCtx) Done() <-chan struct{} {
	if c.onDone != nil {
		c.onDone()
	}
	ch := c.imageHookCtx.Done()
	select {
	case c.dones <- struct{}{}:
	default:
	}
	return ch
}

func waitRetryDonePoll(t *testing.T, dones <-chan struct{}, sent <-chan bool, label string) {
	t.Helper()
	timer := time.NewTimer(lifecycleWatchdog)
	defer timer.Stop()
	select {
	case <-dones:
	case got := <-sent:
		t.Fatalf("direct retry returned %v before %s", got, label)
	case <-timer.C:
		t.Fatalf("direct retry did not wait for %s within %s", label, lifecycleWatchdog)
	}
	synctest.Wait()
	select {
	case got := <-sent:
		t.Fatalf("direct retry returned %v while the writer was held", got)
	default:
	}
}

// waitBlockRetryAbsent waits for the waiter's exit to clear p.retry.
func waitBlockRetryAbsent(t *testing.T, p *peer, label string) {
	t.Helper()
	waitUntil(t, func() bool { return blockRetrySlotOf(p) == nil }, label)
}

func waitBlockRetrySent(t *testing.T, p *peer) {
	t.Helper()
	waitUntil(t, func() bool {
		p.retryMu.Lock()
		defer p.retryMu.Unlock()
		return p.retry != nil && p.retry.phase == blockRetrySent
	}, "phase SENT")
}

// requireBlockRetrySlot asserts the peer still holds slot with the values it was armed with.
func requireBlockRetrySlot(t *testing.T, p *peer, slot *blockRetrySlot, hash [32]byte, deadline time.Time, phase blockRetryPhase, label string) {
	t.Helper()
	p.retryMu.Lock()
	current, gotHash, gotDeadline, gotPhase := p.retry, slot.hash, slot.deadline, slot.phase
	p.retryMu.Unlock()
	require(t, current == slot && gotHash == hash && gotDeadline.Equal(deadline) && gotPhase == phase,
		"%s: slot same=%v hash=%x deadline=%v phase=%d, want hash=%x deadline=%v phase=%d", label, current == slot, gotHash, gotDeadline, gotPhase, hash, deadline, phase)
}

// requireNoBlockRetryEffect asserts the slot is gone and left no frame, Close, LastError or ban.
func requireNoBlockRetryEffect(t *testing.T, p *peer, conn *blockRetryConn, label string) {
	t.Helper()
	written, closes := conn.snapshot()
	state := p.snapshotState()
	require(t, len(written) == 0 && closes == 0 && state.LastError == "" && state.BanScore == 0 && blockRetrySlotOf(p) == nil,
		"%s: written=%d closes=%d lastError=%q ban=%d slot=%v", label, len(written), closes, state.LastError, state.BanScore, blockRetrySlotOf(p) != nil)
}

// parkBlockRetryWrite arms hash with a released notification and holds the waiter inside its
// first frame write until release is called; the write then succeeds. It also returns the
// receive start the slot was armed with.
func parkBlockRetryWrite(t *testing.T, p *peer, conn *blockRetryConn, hash [32]byte) (*blockRetrySlot, time.Time, func()) {
	t.Helper()
	entered, gate := make(chan struct{}), make(chan struct{})
	var once sync.Once
	conn.writeHook = func(b []byte) (int, error) {
		once.Do(func() { close(entered) })
		<-gate
		return len(b), nil
	}
	receiveStart := time.Now()
	slot := armBlockRetrySlot(t, p, hash, blockRetryReleased(), receiveStart)
	requireChannelClosed(t, entered, "the waiter's gated write")
	return slot, receiveStart, func() { close(gate) }
}

// dumpIfFree returns peerDump and c.lost(p), or a held-mutex notice when held is non-empty.
func dumpIfFree(p *peer, c compactReconstruction, held string, skip ...string) (dump, lost string) {
	if held != "" {
		return "not taken, held: " + held, "not taken, held: " + held
	}
	return peerDump(p, skip...), c.lost(p)
}

// heldLocks names the listed mutexes of p, its service and both requesters that cannot be taken right now.
func heldLocks(p *peer) (held string) {
	for _, l := range []struct {
		name string
		mu   interface {
			TryLock() bool
			Unlock()
		}
	}{{"writer", &p.writeMu}, {"state", &p.stateMu}, {"compact", &p.compactMu}, {"retry", &p.retryMu}, {"peers", &p.service.peersMu}, {"quota", &p.service.peerQuotaLocksMu}, {"lifecycle", &p.service.lifecycleMu}, {"dial", &p.service.dialMu}, {"reconnect", &p.service.reconnectMu}, {"chain", &p.service.chainMu}, {"image requester", &p.service.imageRequester.mu}, {"body requester", &p.service.bodyRequester.mu}} {
		if l.mu.TryLock() {
			l.mu.Unlock()
		} else {
			held += l.name + " "
		}
	}
	return held
}

// retryPhaseNow reads the slot's phase without waiting for the retry mutex; 0xff stands for a held mutex or no slot.
func retryPhaseNow(p *peer) blockRetryPhase {
	if !p.retryMu.TryLock() {
		return 0xff
	}
	defer p.retryMu.Unlock()
	if p.retry == nil {
		return 0xff
	}
	return p.retry.phase
}

func requireCallReturns(t *testing.T, label string, call func()) {
	t.Helper()
	done := make(chan error, 1)
	go func() { call(); done <- nil }()
	requireReturned(t, done, label)
}

func TestBlockRetryArm(t *testing.T) {
	hash, other := [32]byte{0xa1}, [32]byte{0xb2}
	t.Run("armed_exact_deadline", func(t *testing.T) {
		p, conn := blockRetryPeer(blockRetryService(t, nil), "block-retry-peer")
		notify := make(chan struct{})
		receiveStart := time.Now()
		slot := armBlockRetrySlot(t, p, hash, notify, receiveStart)
		require(t, slot.notify == notify, "slot notify is not the armed channel")
		requireBlockRetrySlot(t, p, slot, hash, receiveStart.Add(30*time.Second), blockRetryWaiting, "armed slot")
		written, closes := conn.snapshot()
		conn.mu.Lock()
		deadlines := len(conn.deadlines)
		conn.mu.Unlock()
		state := p.snapshotState()
		requireEqual(t, len(written), 0, "bytes written by arm")
		requireEqual(t, closes, 0, "connection closes by arm")
		requireEqual(t, deadlines, 0, "write deadlines set by arm")
		requireEqual(t, state.LastError, "", "LastError after arm")
		requireEqual(t, state.BanScore, 0, "BanScore after arm")
		p.disposeBlockRetry(hash)
		waitBlockRetryDone(t, slot, "dispose")
		requireReturned(t, lifecycleClose(p.service), "Close")
	})
	t.Run("nil_notification", func(t *testing.T) {
		p, conn := blockRetryPeer(blockRetryService(t, nil), "block-retry-peer")
		requireEqual(t, p.armBlockRetry(hash, nil, time.Now()), blockRetryNoNotification, "nil notify on an OPEN Service")
		require(t, blockRetrySlotOf(p) == nil, "a nil notify created a slot")
		slot, receiveStart, release := parkBlockRetryWrite(t, p, conn, hash)
		requireEqual(t, p.armBlockRetry(other, nil, time.Now()), blockRetryNoNotification, "nil notify while a slot is armed")
		requireBlockRetrySlot(t, p, slot, hash, receiveStart.Add(30*time.Second), blockRetryWaiting, "slot after the nil notify")
		release()
		waitBlockRetrySent(t, p)
		requireReturned(t, lifecycleClose(p.service), "Close")
		waitBlockRetryDone(t, slot, "Close")
		requireEqual(t, p.armBlockRetry(hash, nil, time.Now()), blockRetryNoNotification, "nil notify on a closed Service")
	})
	rearmRefused := func(t *testing.T, second [32]byte) {
		p, conn := blockRetryPeer(blockRetryService(t, nil), "block-retry-peer")
		notify := make(chan struct{})
		receiveStart := time.Now()
		slot := armBlockRetrySlot(t, p, hash, notify, receiveStart)
		for _, phase := range []blockRetryPhase{blockRetryWaiting, blockRetrySent} {
			if phase == blockRetrySent {
				close(notify)
				waitBlockRetrySent(t, p)
			}
			requireEqual(t, p.armBlockRetry(second, make(chan struct{}), receiveStart.Add(-time.Second)), blockRetryAlreadyArmed, "second arm")
			requireBlockRetrySlot(t, p, slot, hash, receiveStart.Add(30*time.Second), phase, "slot after the second arm")
			require(t, slot.notify == notify, "the second arm replaced notify")
		}
		written, _ := conn.snapshot()
		require(t, bytes.Equal(written, blockRetryFrame(hash)), "written=%x, want exactly one frame %x", written, blockRetryFrame(hash))
		p.disposeBlockRetry(hash)
		waitBlockRetryDone(t, slot, "dispose")
		requireReturned(t, lifecycleClose(p.service), "Close after the refused arms")
	}
	t.Run("already_armed_same_hash", func(t *testing.T) { rearmRefused(t, hash) })
	t.Run("already_armed_other_hash", func(t *testing.T) { rearmRefused(t, other) })
	t.Run("service_closed", func(t *testing.T) {
		s := newTestHarness(t, 0, "127.0.0.1:0", nil).service
		p, conn := blockRetryPeer(s, "block-retry-peer")
		refused := func(label string) {
			t.Helper()
			var got blockRetryArm
			func() {
				defer func() {
					if recovered := recover(); recovered != nil {
						t.Fatalf("%s: arm panicked: %v", label, recovered)
					}
				}()
				got = p.armBlockRetry(hash, make(chan struct{}), time.Now())
			}()
			requireEqual(t, got, blockRetryServiceClosed, label)
			require(t, blockRetrySlotOf(p) == nil, "%s: a refused arm left a slot", label)
		}
		refused("nil Service context")
		s.ctx = context.Background()
		refused("live Service context without its cancel function")
		canceled, cancel := context.WithCancel(context.Background())
		cancel()
		s.ctx, s.cancel = canceled, cancel
		refused("Service context canceled without Close")
		blockRetryService(t, s)
		slot, receiveStart, release := parkBlockRetryWrite(t, p, conn, hash)
		s.cancel()
		requireEqual(t, p.armBlockRetry(other, make(chan struct{}), time.Now()), blockRetryServiceClosed, "arm on a canceled Service context while a slot is armed")
		requireBlockRetrySlot(t, p, slot, hash, receiveStart.Add(30*time.Second), blockRetryWaiting, "slot after the refused arm")
		release()
		waitBlockRetryDone(t, slot, "the released waiter")
		requireReturned(t, lifecycleClose(s), "Close")
		refused("arm after Close returned")
	})
	t.Run("concurrent_arm_single_slot", func(t *testing.T) {
		p, conn := blockRetryPeer(blockRetryService(t, nil), "block-retry-peer")
		notify, start, receiveStart := make(chan struct{}), make(chan struct{}), time.Now()
		var results [16]blockRetryArm
		var arms sync.WaitGroup
		for i := range results {
			arms.Go(func() {
				<-start
				results[i] = p.armBlockRetry([32]byte{byte(i)}, notify, receiveStart)
			})
		}
		close(start)
		arms.Wait()
		counts, armedHash := map[blockRetryArm]int{}, [32]byte{}
		for i, result := range results {
			counts[result]++
			if result == blockRetryArmed {
				armedHash = [32]byte{byte(i)}
			}
		}
		require(t, counts[blockRetryArmed] == 1 && counts[blockRetryAlreadyArmed] == 15, "arm results=%v, want 1 armed and 15 already armed", counts)
		slot := blockRetrySlotOf(p)
		requireBlockRetrySlot(t, p, slot, armedHash, receiveStart.Add(30*time.Second), blockRetryWaiting, "the one armed slot")
		close(notify)
		waitBlockRetrySent(t, p)
		written, _ := conn.snapshot()
		require(t, bytes.Equal(written, blockRetryFrame(armedHash)), "written=%x, want one frame for the armed hash", written)
		requireReturned(t, lifecycleClose(p.service), "Close")
		waitBlockRetryDone(t, slot, "Close")
	})
	t.Run("rearm_after_completion", func(t *testing.T) {
		p, conn := blockRetryPeer(blockRetryService(t, nil), "block-retry-peer")
		rearm := func(label string, id byte, notify <-chan struct{}, receiveStart time.Time) *blockRetrySlot {
			t.Helper()
			slot := armBlockRetrySlot(t, p, [32]byte{id}, notify, receiveStart)
			require(t, slot.hash == [32]byte{id} && slot.deadline.Equal(receiveStart.Add(30*time.Second)), "%s: hash=%x deadline=%v, want %x and %v", label, slot.hash, slot.deadline, [32]byte{id}, receiveStart.Add(30*time.Second))
			return slot
		}
		slot := rearm("first arm", 1, make(chan struct{}), time.Now())
		p.disposeBlockRetry([32]byte{1})
		waitBlockRetryDone(t, slot, "dispose completion")
		before, closes := conn.snapshot()
		lastError := p.snapshotState().LastError
		slot = rearm("arm after dispose", 2, blockRetryReleased(), time.Now().Add(-28*time.Second)) // deadline 2 s away, room for the send before it
		waitBlockRetryDone(t, slot, "deadline completion after the send")
		written, closesAfter := conn.snapshot()
		require(t, bytes.Equal(written[len(before):], blockRetryFrame([32]byte{2})) && closesAfter == closes && p.snapshotState().LastError == lastError,
			"deadline completion after the send: sent=%x closes=%d lastError=%q, want the getdata frame for hash 2 and no Close or LastError change", written[len(before):], closesAfter-closes, p.snapshotState().LastError)
		slot = rearm("arm after the SENT deadline", 3, make(chan struct{}), time.Now().Add(-29*time.Second))
		waitBlockRetryDone(t, slot, "timeout completion before release")
		failing, gate := errors.New("block retry rearm write failure"), make(chan struct{})
		conn.writeHook = func([]byte) (int, error) { <-gate; return 0, failing }
		slot = rearm("arm after the timeout", 4, blockRetryReleased(), time.Now())
		close(gate)
		waitBlockRetryDone(t, slot, "send failure completion")
		requireEqual(t, p.snapshotState().LastError, failing.Error(), "LastError after the send failure")
		slot = rearm("arm after the send failure", 5, make(chan struct{}), time.Now())
		p.disposeBlockRetry([32]byte{5})
		waitBlockRetryDone(t, slot, "final dispose")
		requireReturned(t, lifecycleClose(p.service), "Close")
	})
}

// testBlockRetryLateFrame completes the frame 1ns after its slot deadline or frame budget.
func testBlockRetryLateFrame(t *testing.T, hash [32]byte, age time.Duration) {
	synctest.Test(t, func(t *testing.T) {
		p, conn := blockRetryPeer(blockRetryService(t, nil), "block-retry-peer")
		receiveStart := time.Now().Add(-age)
		end := earlierDeadline(time.Now().Add(15*time.Second), receiveStart.Add(30*time.Second)) // the frame's own budget, unless the slot deadline comes first
		conn.writeHook = func(b []byte) (int, error) {
			time.Sleep(map[bool]time.Duration{false: time.Second, true: time.Until(end) + time.Nanosecond}[len(b) == 33]) // progress on the header does not move the frame's end
			return len(b), nil
		}
		slot := armAndReleaseBlockRetry(t, p, hash, receiveStart)
		defer joinBlockRetrySlot(p, slot)
		<-slot.done // no watchdog: the frame budget row takes 15 s of the bubble's time, and a stuck waiter ends the bubble as a deadlock
		waitRetryBarrier(t, p)
		require(t, !directRetry(t, p, hash), "direct retry after the late complete frame completed a send")
		current, phase, state := blockRetrySlotOf(p), slot.phase, p.snapshotState()
		written, closes := conn.snapshot()
		conn.mu.Lock()
		deadlines := slices.Clone(conn.deadlines)
		conn.mu.Unlock()
		require(t, bytes.Equal(written, blockRetryFrame(hash)) && state.LastError == os.ErrDeadlineExceeded.Error() && state.BanScore == 0 && closes == 1 && current == nil && phase == blockRetryWaiting && conn.socketCalls() == [3]int{2, 2, 1} && len(deadlines) == 2 && deadlines[0].Equal(end) && deadlines[1].Equal(end), "late frame: written=%d lastError=%q ban=%d closes=%d slot=%v phase=%d calls=%v deadlines=%v", len(written), state.LastError, state.BanScore, closes, current != nil, phase, conn.socketCalls(), deadlines)
		requireReturned(t, lifecycleClose(p.service), "Close")
	})
}

func TestBlockRetrySend(t *testing.T) {
	hash := [32]byte{0xc3}
	releaseSends := func(t *testing.T, before bool) {
		p, conn := blockRetryPeer(blockRetryService(t, nil), "block-retry-peer")
		notify := make(chan struct{})
		if before {
			close(notify)
		}
		receiveStart := time.Now()
		slot := armBlockRetrySlot(t, p, hash, notify, receiveStart)
		if !before {
			close(notify)
		}
		waitBlockRetrySent(t, p)
		written, closes := conn.snapshot()
		require(t, bytes.Equal(written, blockRetryFrame(hash)), "written=%x, want %x", written, blockRetryFrame(hash))
		requireBlockRetrySlot(t, p, slot, hash, receiveStart.Add(30*time.Second), blockRetrySent, "SENT slot")
		requireEqual(t, closes, 0, "connection closes after a successful send")
		p.disposeBlockRetry(hash)
		waitBlockRetryDone(t, slot, "dispose")
		requireReturned(t, lifecycleClose(p.service), "Close")
	}
	t.Run("release_sends_one_getdata", func(t *testing.T) { releaseSends(t, false) })
	t.Run("release_before_arm", func(t *testing.T) { releaseSends(t, true) })
	t.Run("write_deadline_is_original", func(t *testing.T) {
		p, conn := blockRetryPeer(blockRetryService(t, nil), "block-retry-peer")
		receiveStart := time.Now().Add(-20 * time.Second) // slot deadline 10 s away, before the 15 s frame and stall budgets
		slot := armBlockRetrySlot(t, p, hash, blockRetryReleased(), receiveStart)
		waitBlockRetrySent(t, p)
		conn.mu.Lock()
		deadlines := append([]time.Time(nil), conn.deadlines...)
		conn.mu.Unlock()
		require(t, len(deadlines) == 2, "write deadlines=%v, want one per header and payload chunk", deadlines)
		for i, deadline := range deadlines {
			require(t, deadline.Equal(receiveStart.Add(30*time.Second)), "write deadline %d=%v, want receive start plus 30 s %v", i, deadline, receiveStart.Add(30*time.Second))
		}
		p.disposeBlockRetry(hash)
		waitBlockRetryDone(t, slot, "dispose")
		requireReturned(t, lifecycleClose(p.service), "Close")
	})
	requireHealthyRetry := func(t *testing.T, p *peer, conn *blockRetryConn, label string) {
		t.Helper()
		require(t, directRetry(t, p, hash), "direct retry on healthy peer after %s did not complete", label)
		written, closes := conn.snapshot()
		require(t, bytes.Equal(written, blockRetryFrame(hash)) && closes == 0 && conn.socketCalls() == [3]int{2, 2, 0}, "follow-up retry after %s: written=%x closes=%d calls=%v", label, written, closes, conn.socketCalls())
	}
	t.Run("contended_writer_past_deadline", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			p, conn := blockRetryPeer(blockRetryService(t, nil), "block-retry-peer")
			leases := (&imageTestFixture{s: p.service}).leases
			before, slot := leases(), (*blockRetrySlot)(nil)
			defer func() { joinBlockRetrySlot(p, slot) }()
			p.writeMu.Lock()
			unlock := sync.OnceFunc(p.writeMu.Unlock)
			defer unlock()
			slot = armAndReleaseBlockRetry(t, p, hash, time.Now().Add(-28*time.Second))
			time.Sleep(time.Second)
			synctest.Wait()
			require(t, !isClosed(slot.done) && blockRetrySlotOf(p) == slot && leases() == before+1, "before deadline: done=%v slot kept=%v leases=%d, want false, true and %d", isClosed(slot.done), blockRetrySlotOf(p) == slot, leases(), before+1)
			time.Sleep(2*time.Second + time.Millisecond)
			waitBlockRetryDone(t, slot, "contended writer past the deadline")
			waitRetryBarrier(t, p)
			require(t, blockRetrySlotOf(p) == nil && slot.phase == blockRetryWaiting && errors.Is(slot.ctx.Err(), context.Canceled) && leases() == before && conn.socketCalls() == [3]int{}, "past deadline while writer held: slot=%v phase=%d ctxErr=%v leases=%d calls=%v", blockRetrySlotOf(p) != nil, slot.phase, slot.ctx.Err(), leases(), conn.socketCalls())
			unlock()
			requireNoBlockRetryEffect(t, p, conn, "contended writer past the deadline")
			requireHealthyRetry(t, p, conn, "deadline refusal")
			requireReturned(t, lifecycleClose(p.service), "Close")
		})
	})
	t.Run("send_failure_closes_peer", func(t *testing.T) {
		f := newImageTestFixture(t, 1)
		p, conn, leases := f.peers[0], f.conns[0], f.leases
		blockRetryService(t, f.s)
		want, reads, base, during := seedPeerScores(p), 0, leases(), [3]uint64{}
		require(t, want.entries == 1 && want.registered == want.own, "seeded peer state and peer manager entry %+v", want)
		phases, held, atClose := [3]blockRetryPhase{0xff, 0xff, 0xff}, [2]string{"not probed", "not probed"}, peerObservation{} // the assertions below fail unless the probes ran
		sentinel := &imageTextHookError{func() { reads++; phases[1], held[0], during[1] = retryPhaseNow(p), heldLocks(p), leases() }}
		conn.writeHook = func([]byte) (int, error) {
			phases[0], during[0] = retryPhaseNow(p), leases()
			return 0, sentinel
		}
		notify, compact, lostAtClose := make(chan struct{}), armCompactRequest(t, p), "not probed"
		slot := armBlockRetrySlot(t, p, compact.hash, notify, time.Now())
		defer joinBlockRetrySlot(p, slot)
		before, dumpAtClose := peerDump(p, failedFrameFields...), "not probed"
		f.onClose(0, func() {
			phases[2], held[1], during[2], atClose = retryPhaseNow(p), heldLocks(p), leases(), observePeer(p)
			dumpAtClose, lostAtClose = dumpIfFree(p, compact, held[1], failedFrameFields...)
		})
		close(notify)
		waitBlockRetryDone(t, slot, "the waiter ending after the send failure")
		waitRetryBarrier(t, p)
		conn.clearWriteHook()
		require(t, !directRetry(t, p, compact.hash), "re-request after the failed one completed a send")
		requireSameDump(t, dumpAtClose, before, "peer fields the failed write does not own, in the connection Close")
		want.own.LastError, want.registered.LastError = "image test write failure", "image test write failure"
		written, _ := conn.snapshot()
		gotLeases, peerObs, calls, headerOK, slotNil, ctxErr := leases(), observePeer(p), conn.socketCalls(), bytes.Equal(written, blockRetryFrame(compact.hash)[:wireHeaderSize]), blockRetrySlotOf(p) == nil, slot.ctx.Err()
		require(t, slot.phase == blockRetryWaiting && ctxErr == context.Canceled && [4]uint64{during[0], during[1], during[2], gotLeases} == [4]uint64{base + 1, base + 1, base + 1, base} && atClose == want && peerObs == want && calls == [3]int{1, 1, 1} && headerOK && slotNil && reads == 1 && phases == [3]blockRetryPhase{blockRetryWaiting, blockRetryWaiting, blockRetryWaiting} && held == [2]string{} && lostAtClose == "", "send failure close: phase=%d ctxErr=%v calls=%v reads=%d phases=%v held=%v lost=%q", slot.phase, ctxErr, calls, reads, phases, held, lostAtClose)
		compact.complete(t, p)
		requireReturned(t, lifecycleClose(p.service), "Close")
	})
	t.Run("armed_slot_released_while_draining_sends", func(t *testing.T) {
		s := blockRetryService(t, lifecycleService(t))
		p, conn := blockRetryPeer(s, "block-retry-peer")
		notify, closeDone := make(chan struct{}), (<-chan error)(nil)
		defer func() { joinChannel(closeDone) }()
		slot := armBlockRetrySlot(t, p, hash, notify, time.Now())
		defer joinBlockRetrySlot(p, slot)
		s.startWG.Add(1) // parks Close after it published the drain and before it cancels the Service context
		unpark := sync.OnceFunc(s.startWG.Done)
		defer unpark()
		closeDone = lifecycleClose(s)
		waitDraining(t, s)
		close(notify)
		waitBlockRetrySent(t, p)
		written, closes := conn.snapshot()
		require(t, bytes.Equal(written, blockRetryFrame(hash)) && closes == 0 && blockRetrySlotOf(p) == slot, "armed slot released while draining: written=%x closes=%d slot kept=%v, want one getdata frame, no Close, the slot", written, closes, blockRetrySlotOf(p) == slot)
		unpark()
		requireReturned(t, closeDone, "Close")
		closeDone = nil
		waitBlockRetryDone(t, slot, "Close")
	})
	t.Run("released_waiter_stays_until_the_writer_is_handed_over", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			p, conn := blockRetryPeer(blockRetryService(t, nil), "block-retry-peer")
			leases := (&imageTestFixture{s: p.service}).leases
			conn.writeHook = func([]byte) (int, error) { return 1, io.ErrShortWrite }
			base, notify := leases(), make(chan struct{})
			slot := armBlockRetrySlot(t, p, hash, notify, time.Now())
			defer joinBlockRetrySlot(p, slot)
			p.writeMu.Lock()
			unlock := sync.OnceFunc(p.writeMu.Unlock)
			defer unlock()
			requireEqual(t, p.writeOutboundFrame(messageGetAddr, nil, time.Time{}, true), io.ErrShortWrite, "optional frame with a partial header")
			conn.clearWriteHook()
			close(notify)
			synctest.Wait()
			parked := blockRetrySlotOf(p) == slot && !isClosed(slot.done) && slot.ctx.Err() == nil && leases() == base+1
			unlock()
			waitBlockRetryDone(t, slot, "refusal after the writer handoff")
			waitRetryBarrier(t, p)
			require(t, !directRetry(t, p, hash), "re-request after the refused waiter completed a send")
			requireEqual(t, slot.ctx.Err(), context.Canceled, "context of the slot whose waiter was refused")
			require(t, parked && blockRetrySlotOf(p) == nil && conn.socketCalls() == [3]int{1, 1, 0} && leases() == base && slot.phase == blockRetryWaiting, "waiter kept its slot and lease while the writer was held=%v; then write deadlines, writes and closes %v, leases=%d, phase=%d; want true, the first frame's calls, %d, WAITING", parked, conn.socketCalls(), leases(), slot.phase, base)
			requireReturned(t, lifecycleClose(p.service), "Close")
		})
	})
	t.Run("refusals_leave_the_other_senders_work", func(t *testing.T) {
		f, round := newImageRound(t, 1, 0)
		blockRetryService(t, f.s)
		p, conn := f.peers[0], f.conns[0]
		want := seedPeerScores(p) // a ban score and a quality score do not stop either sender
		inst, base := f.admitted(t, round, t.Context(), 0, 1, 1), f.leases()
		slot := armAndReleaseBlockRetry(t, p, hash, time.Now())
		defer joinBlockRetrySlot(p, slot)
		waitBlockRetrySent(t, p)
		calls := conn.socketCalls()
		f.wires[0].armStallAfter(0).release <- syscall.EPIPE
		requireEqual[error](t, p.sendOptional(messageGetAddr, nil), syscall.EPIPE, "optional frame failed by the connection")
		requireImageResult(t, f.request(round, t.Context(), 0, 2), 2, 2, net.ErrClosed, "IMAGE request refused after the failed frame")
		f.requireAttemptKept(t, round, 0, 2)
		require(t, blockRetrySlotOf(p) == slot && !isClosed(slot.done) && slot.ctx.Err() == nil && f.leases() == base+1 && conn.socketCalls() == [3]int{calls[0] + 1, calls[1] + 1, 0}, "SENT slot after the refused IMAGE request: kept=%v done=%v ctx=%v leases=%d calls=%v; want it live with its lease and no Close", blockRetrySlotOf(p) == slot, isClosed(slot.done), slot.ctx.Err(), f.leases(), conn.socketCalls())
		p.disposeBlockRetry(hash)
		waitBlockRetryDone(t, slot, "disposed SENT slot")
		waitRetryBarrier(t, p)
		require(t, !directRetry(t, p, [32]byte{0xe5}), "re-request after the failed frame completed a send")
		retired, end := f.ended(inst)
		require(t, !retired && end == nil && f.instance(1) == inst, "IMAGE assignment sent before both refusals: retired=%v end=%v current=%v, want it still current", retired, end, f.instance(1) == inst)
		requireEqual(t, observePeer(p), want, "peer state, quality and peer manager entry after both refusals")
		later := f.round(t, imageTestLimits(), 0)
		requireImageResult(t, f.request(later, t.Context(), 0, 7), 3, 7, net.ErrClosed, "request of a new round over the same source")
		f.requireAttemptKept(t, later, 0, 7)
		f.s.retireRequesterPeer(p) // what the session's exit runs
		requireImageTake(t, round, t.Context(), 1, expectedImageQuery(1, 1), errImageDisconnected, "earlier assignment at the session's exit")
	})
	t.Run("cap_refusal_closes_on_both_re_requests", func(t *testing.T) {
		p, conn := blockRetryPeer(blockRetryService(t, nil), "block-retry-peer")
		p.service.cfg.PeerRuntimeConfig.MaxMessageSize = 32 // one byte below the getdata payload
		leases := (&imageTestFixture{s: p.service}).leases
		base, atCloses, heldAtCloses, closes := leases(), [3]string{"not probed", "not probed", "not probed"}, [3]string{}, 0
		conn.closeHook = func() {
			atCloses[min(closes, 2)], heldAtCloses[min(closes, 2)], closes = observePeer(p).own.LastError, heldLocks(p), closes+1
		}
		directRetryFailed(t, p, hash)
		directRetryFailed(t, p, hash)
		requireEqual(t, leases(), base, "Service leases after both re-requests' slots were removed")
		requireEqual(t, [2][3]string{atCloses, heldAtCloses}, [2][3]string{{"message exceeds cap", "message exceeds cap", "not probed"}, {}}, "last error and held mutexes in the first two connection Closes, and no third Close")
		require(t, conn.socketCalls() == [3]int{0, 0, 2} && p.snapshotState().LastError == "message exceeds cap" && !directWriteRefused(p), "two re-requests refused by the message size cap: write deadlines, writes and closes %v, lastError=%q, direct refusal %v; want two Closes, the cap text, no refusal", conn.socketCalls(), p.snapshotState().LastError, directWriteRefused(p))
		requireReturned(t, lifecycleClose(p.service), "Close")
	})
	for text, cause := range map[string]error{ // the bare error, and the shape a TCP write on a closed connection returns
		"use of closed network connection":                                         net.ErrClosed,
		"write tcp 192.0.2.1:4001->192.0.2.40:9: use of closed network connection": &net.OpError{Op: "write", Net: "tcp", Source: stubAddr("192.0.2.1:4001"), Addr: stubAddr("192.0.2.40:9"), Err: net.ErrClosed},
	} {
		t.Run("own_closed_write_closes_peer, "+text, func(t *testing.T) {
			p, conn := blockRetryPeer(blockRetryService(t, nil), "block-retry-peer")
			lastAtClose, heldAtClose := "not probed", "not probed"
			conn.writeHook = func([]byte) (int, error) { return 0, cause }
			conn.closeHook = func() { lastAtClose, heldAtClose = observePeer(p).own.LastError, heldLocks(p) }
			slot := armAndReleaseBlockRetry(t, p, hash, time.Now())
			defer joinBlockRetrySlot(p, slot)
			waitBlockRetryDone(t, slot, "the waiter ending after its own write found the connection closed")
			waitRetryBarrier(t, p)
			conn.clearWriteHook()
			sent := directRetry(t, p, hash)
			calls, ctxErr, last := conn.socketCalls(), slot.ctx.Err(), p.snapshotState().LastError
			require(t, !sent && slot.phase == blockRetryWaiting && ctxErr == context.Canceled && calls == [3]int{1, 1, 1} && heldAtClose == "" && lastAtClose == text && last == text, "own closed write: sent=%v phase=%d ctxErr=%v calls=%v held=%q lastAtClose=%q last=%q", sent, slot.phase, ctxErr, calls, heldAtClose, lastAtClose, last)
			requireReturned(t, lifecycleClose(p.service), "Close")
		})
	}
	t.Run("late_complete_write_is_failure", func(t *testing.T) {
		p, conn := blockRetryPeer(blockRetryService(t, nil), "block-retry-peer")
		conn.writeHook = func(b []byte) (int, error) {
			if len(b) == 33 {
				return len(b), os.ErrDeadlineExceeded
			}
			return len(b), nil
		}
		slot := armAndReleaseBlockRetry(t, p, hash, time.Now())
		defer joinBlockRetrySlot(p, slot)
		waitBlockRetryDone(t, slot, "the waiter ending after the late complete write")
		waitRetryBarrier(t, p)
		conn.clearWriteHook()
		require(t, !directRetry(t, p, hash), "re-request after the late complete write completed a send")
		written, closes := conn.snapshot()
		state := p.snapshotState()
		require(t, bytes.Equal(written, blockRetryFrame(hash)) && state.LastError == os.ErrDeadlineExceeded.Error() && state.BanScore == 0 && closes == 1 && blockRetrySlotOf(p) == nil && conn.socketCalls() == [3]int{2, 2, 1} && slot.phase == blockRetryWaiting && slot.ctx.Err() == context.Canceled, "late complete write: written=%d lastError=%q ban=%d closes=%d calls=%v phase=%d ctxErr=%v", len(written), state.LastError, state.BanScore, closes, conn.socketCalls(), slot.phase, slot.ctx.Err())
		requireReturned(t, lifecycleClose(p.service), "Close")
	})
	for name, age := range map[string]time.Duration{"complete_write_past_deadline_is_failure": 29 * time.Second, "complete_write_past_frame_budget_is_failure": 0} {
		t.Run(name, func(t *testing.T) { testBlockRetryLateFrame(t, hash, age) })
	}
	t.Run("terminal_write_refuses_before_socket", func(t *testing.T) {
		p, conn := blockRetryPeer(blockRetryService(t, nil), "block-retry-peer")
		conn.writeHook = func([]byte) (int, error) { return 0, syscall.EPIPE }
		p.bumpBan(2, "score before the failed optional frame")
		p.service.sendDAPrefetchPlan(map[string]*peer{p.addr(): p}, node.DARelayPrefetchPlan{DAID: daRelayTestID(1), PeerKey: p.addr(), Indexes: []uint16{0}})
		conn.clearWriteHook()
		leases := (&imageTestFixture{s: p.service}).leases
		before, notify, receiveStart := leases(), make(chan struct{}), time.Now()
		slot := armBlockRetrySlot(t, p, hash, notify, receiveStart)
		defer joinBlockRetrySlot(p, slot)
		requireBlockRetrySlot(t, p, slot, hash, receiveStart.Add(30*time.Second), blockRetryWaiting, "WAITING slot before the release")
		requireEqual(t, leases(), before+1, "Service leases with the slot armed")
		close(notify)
		waitBlockRetryDone(t, slot, "refusal after the terminal write")
		waitRetryBarrier(t, p)
		require(t, !directRetry(t, p, hash), "re-request after the failed optional frame completed a send")
		p.retryMu.Lock()
		current, phase := p.retry, slot.phase
		p.retryMu.Unlock()
		requireEqual(t, slot.ctx.Err(), context.Canceled, "context of the slot whose waiter was refused")
		state, calls, gotLeases := p.snapshotState(), conn.socketCalls(), leases()
		require(t, current == nil && phase == blockRetryWaiting && calls == [3]int{1, 1, 0} && state.LastError == "da prefetch send failed: broken pipe" && state.BanScore == 2 && gotLeases == before, "slot=%v phase=%d socket calls=%v lastError=%q ban=%d leases=%d, want no slot, WAITING, the first frame's one deadline and one write, no Close, the first frame's diagnostic, score 2, %d leases", current != nil, phase, calls, state.LastError, state.BanScore, gotLeases, before)
		requireReturned(t, lifecycleClose(p.service), "Close")
	})
	for _, tc := range []struct {
		name, wantLast string
		wantCalls      [3]int
	}{
		{"refused_waiter_stops_timer", "", [3]int{1, 1, 0}},
		{"failed_write_waiter_stops_timer", syscall.EPIPE.Error(), [3]int{1, 1, 1}},
		{"retirement_exit_waiter_stops_timer", syscall.EPIPE.Error(), [3]int{1, 1, 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, conn, retired := (*peer)(nil), (*blockRetryConn)(nil), (*bool)(nil)
			if tc.name == "retirement_exit_waiter_stops_timer" {
				f, flag := newBodyTestFixture(t, 0), false
				f.round(t, bodyTestLimits(), 0)
				blockRetryService(t, f.s)
				f.wires[0].armStallAfter(0).release <- syscall.EPIPE
				f.clock.onReadFrom(".(*Service).sampleBodyCutoff", func(time.Time) time.Time { flag = true; runtime.Goexit(); return time.Time{} })
				p, conn, retired = f.peers[0], f.conns[0], &flag
			} else {
				p, conn = blockRetryPeer(blockRetryService(t, nil), "block-retry-peer")
				conn.writeHook = func([]byte) (int, error) { return 0, syscall.EPIPE }
				if tc.wantLast == "" {
					requireEqual[error](t, p.sendOptional(messageGetAddr, nil), syscall.EPIPE, "optional frame failed by the connection")
					conn.clearWriteHook()
				}
			}
			require(t, p.service.acquireWork(), "Service work lease for the waiter")
			p.service.lifecycleMu.Lock()
			parent := p.service.ctx
			p.service.lifecycleMu.Unlock()
			ctx, cancel := context.WithCancel(parent)
			slot, timer := &blockRetrySlot{hash: hash, notify: blockRetryReleased(), deadline: time.Now().Add(blockRetryDeadline), ctx: ctx, cancel: cancel, done: make(chan struct{})}, time.NewTimer(time.Hour)
			p.retryMu.Lock()
			p.retry = slot
			p.retryMu.Unlock()
			defer timer.Stop()
			go p.runBlockRetry(slot, timer)
			defer joinBlockRetrySlot(p, slot)
			waitBlockRetryDone(t, slot, tc.name)
			waitRetryBarrier(t, p)
			require(t, !directRetry(t, p, hash), "re-request after %s completed a send", tc.name)
			requireEqual(t, slot.ctx.Err(), context.Canceled, "slot context after "+tc.name)
			slotKept, calls, lastErr := blockRetrySlotOf(p) != nil, conn.socketCalls(), p.snapshotState().LastError
			require(t, !timer.Stop() && slot.phase == blockRetryWaiting && !slotKept && calls == tc.wantCalls && lastErr == tc.wantLast && (retired == nil || *retired), "%s: phase=%d slot=%v calls=%v lastError=%q retired=%v", tc.name, slot.phase, slotKept, calls, lastErr, retired != nil && *retired)
			requireReturned(t, lifecycleClose(p.service), "Close")
		})
	}
	for _, parkedFirst := range []bool{false, true} {
		t.Run(map[bool]string{false: "refusal_waits_for_the_writer", true: "refusal_published_while_waiting"}[parkedFirst], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p, conn := blockRetryPeer(blockRetryService(t, nil), "block-retry-peer")
				conn.writeHook = func([]byte) (int, error) { return 1, io.ErrShortWrite }
				p.writeMu.Lock()
				unlock := sync.OnceFunc(p.writeMu.Unlock)
				defer unlock()
				publish := func() {
					requireEqual(t, p.writeOutboundFrame(messageGetAddr, nil, time.Time{}, true), io.ErrShortWrite, "partial optional header under the held writer")
					conn.clearWriteHook()
				}
				if !parkedFirst {
					publish()
				}
				dones, sent := make(chan struct{}, 8), make(chan bool, 1)
				ctx := blockRetryDoneCtx{imageHookCtx: newImageHookCtx(), dones: dones}
				slot := &blockRetrySlot{hash: hash, ctx: ctx, deadline: time.Now().Add(time.Hour)}
				unchanged := func() bool {
					p.retryMu.Lock()
					defer p.retryMu.Unlock()
					return slot.phase == blockRetryWaiting && conn.socketCalls() == [3]int{1, 1, 0}
				}
				go func() { sent <- p.sendBlockRetry(slot) }()
				waitRetryDonePoll(t, dones, sent, "the held writer")
				polls := int64(1)
				if parkedFirst {
					publish()
					waitRetryDonePoll(t, dones, sent, "a second writer poll after the refusal was published")
					polls = 2
				}
				require(t, unchanged(), "phase or socket calls changed while the writer was held")
				requireEqual(t, ctx.fullReadCounts(), [4]int64{polls, 1, 0, 0}, "slot context Done, Err, Value and Deadline calls while parked")
				unlock()
				got := awaitImageResult(t, sent, "direct retry after the writer was released")
				retrySent := directRetry(t, p, hash)
				require(t, !got && !retrySent && unchanged() && bodyMutexFree(&p.writeMu) && ctx.fullReadCounts() == [4]int64{polls + 1, 1, 0, 0}, "after refusal: got=%v retrySent=%v unchanged=%v writeMuFree=%v reads=%v", got, retrySent, unchanged(), bodyMutexFree(&p.writeMu), ctx.fullReadCounts())
				requireReturned(t, lifecycleClose(p.service), "Close")
			})
		})
	}
	t.Run("cancel_while_contending_for_writer", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			p, conn := blockRetryPeer(blockRetryService(t, nil), "block-retry-peer")
			dones, sent, hookCtx := make(chan struct{}, 8), make(chan bool, 1), newImageHookCtx()
			defer func() { joinChannel(sent) }()
			p.writeMu.Lock()
			unlock := sync.OnceFunc(p.writeMu.Unlock)
			defer unlock()
			ctx := blockRetryDoneCtx{imageHookCtx: hookCtx, dones: dones}
			slot := &blockRetrySlot{hash: hash, ctx: ctx, deadline: time.Now().Add(time.Hour)}
			go func() { sent <- p.sendBlockRetry(slot) }()
			waitRetryDonePoll(t, dones, sent, "the held writer")
			hookCtx.end(context.Canceled)
			got := awaitImageResult(t, sent, "contending retry canceled while writer held")
			sent = nil
			reads := ctx.fullReadCounts()
			require(t, !got && !bodyMutexFree(&p.writeMu) && slot.phase == blockRetryWaiting && conn.socketCalls() == [3]int{} && reads[0] >= 2 && reads[1] == 1 && reads[2] == 0 && reads[3] == 0, "contending cancel: got=%v writeMuFree=%v phase=%d calls=%v reads=%v", got, bodyMutexFree(&p.writeMu), slot.phase, conn.socketCalls(), reads)
			unlock()
			requireNoBlockRetryEffect(t, p, conn, "contending cancel")
			requireHealthyRetry(t, p, conn, "contending cancel")
			requireReturned(t, lifecycleClose(p.service), "Close")
		})
	})
	for _, byDeadline := range []bool{false, true} {
		name := map[bool]string{false: "cancel_after_writer_acquisition_refuses_send", true: "deadline_after_writer_acquisition_refuses_send"}[byDeadline]
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p, conn := blockRetryPeer(blockRetryService(t, nil), "block-retry-peer")
				dones, sent, hookCtx := make(chan struct{}, 8), make(chan bool, 1), newImageHookCtx()
				defer func() { joinChannel(sent) }()
				p.writeMu.Lock()
				unlock := sync.OnceFunc(p.writeMu.Unlock)
				defer unlock()
				var armed, heldAtCheck atomic.Bool
				ctx := blockRetryDoneCtx{imageHookCtx: hookCtx, dones: dones, onDone: func() {
					if armed.Swap(false) {
						heldAtCheck.Store(!bodyMutexFree(&p.writeMu))
						map[bool]func(){false: func() { hookCtx.end(context.Canceled) }, true: func() { time.Sleep(3 * time.Second) }}[byDeadline]()
					}
				}}
				slot := &blockRetrySlot{hash: hash, ctx: ctx, deadline: time.Now().Add(map[bool]time.Duration{false: time.Hour, true: 2 * time.Second}[byDeadline])}
				go func() { sent <- p.sendBlockRetry(slot) }()
				waitRetryDonePoll(t, dones, sent, "the held writer")
				armed.Store(true)
				unlock()
				got := awaitImageResult(t, sent, "direct retry refused at the post-acquisition check")
				sent = nil
				require(t, !got && heldAtCheck.Load() && slot.phase == blockRetryWaiting && conn.socketCalls() == [3]int{} && p.snapshotState().LastError == "" && bodyMutexFree(&p.writeMu) && ctx.fullReadCounts() == [4]int64{2, 1, 0, 0}, "%s: got=%v heldAtCheck=%v phase=%d calls=%v lastError=%q reads=%v", name, got, heldAtCheck.Load(), slot.phase, conn.socketCalls(), p.snapshotState().LastError, ctx.fullReadCounts())
				requireHealthyRetry(t, p, conn, name)
				requireReturned(t, lifecycleClose(p.service), "Close")
			})
		})
	}
	t.Run("entry_canceled_skips_acquisition", func(t *testing.T) {
		p, conn := blockRetryPeer(blockRetryService(t, nil), "block-retry-peer")
		sent, hookCtx := make(chan bool, 1), newImageHookCtx()
		defer func() { joinChannel(sent) }()
		p.writeMu.Lock()
		unlock := sync.OnceFunc(p.writeMu.Unlock)
		defer unlock()
		hookCtx.end(context.Canceled)
		slot := &blockRetrySlot{hash: hash, deadline: time.Now().Add(blockRetryDeadline), ctx: blockRetryDoneCtx{imageHookCtx: hookCtx}}
		go func() { sent <- p.sendBlockRetry(slot) }()
		got := awaitImageResult(t, sent, "entry canceled while writer held")
		sent = nil
		require(t, !got && !bodyMutexFree(&p.writeMu) && slot.phase == blockRetryWaiting && conn.socketCalls() == [3]int{} && hookCtx.fullReadCounts() == [4]int64{0, 1, 0, 0}, "entry cancel: got=%v writeMuFree=%v phase=%d calls=%v reads=%v", got, bodyMutexFree(&p.writeMu), slot.phase, conn.socketCalls(), hookCtx.fullReadCounts())
		unlock()
		requireHealthyRetry(t, p, conn, "entry cancel")
		requireReturned(t, lifecycleClose(p.service), "Close")
	})
	t.Run("terminal_after_entry_check_still_sends", func(t *testing.T) {
		h := newTestHarness(t, 1, "127.0.0.1:0", nil)
		p, conn := blockRetryPeer(blockRetryService(t, h.service), "block-retry-peer")
		waited, sent := make(chan struct{}), make(chan bool, 1)
		defer func() { joinChannel(sent) }()
		p.writeMu.Lock()
		unlock := sync.OnceFunc(p.writeMu.Unlock)
		defer unlock()
		ctx := &imageUnwindHookCtx{imageHookCtx: newImageHookCtx(), onDone: func() { close(waited) }}
		slot := &blockRetrySlot{hash: hash, ctx: ctx, deadline: time.Now().Add(time.Hour)}
		go func(ch chan<- bool) { ch <- p.sendBlockRetry(slot) }(sent)
		requireChannelClosed(t, waited, "direct retry waiting for the held writer")
		latchDAHarness(t, h, newTestHarness(t, 2, "127.0.0.1:0", nil))
		unlock()
		ok := awaitImageResult(t, sent, "direct retry after the engine latch")
		sent = nil
		written, closes := conn.snapshot()
		require(t, ok && bytes.Equal(written, blockRetryFrame(hash)) && closes == 0 && slot.phase == blockRetrySent, "after engine latch: ok=%v written=%x closes=%d phase=%d, want true, one getdata frame, no Close, SENT", ok, written, closes, slot.phase)
		requireReturned(t, lifecycleClose(p.service), "Close")
	})
	for _, tc := range []struct {
		name                   string
		goexit, inErr, payload bool
	}{
		{"write_panic_refuses_the_next", false, false, false},
		{"write_exit_refuses_the_next", true, false, false},
		{"payload_write_panic_refuses_the_next", false, false, true},
		{"payload_write_exit_refuses_the_next", true, false, true},
		{"error_text_panic_still_closes", false, true, false},
		{"error_text_exit_still_closes", true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, conn := blockRetryPeer(blockRetryService(t, nil), "block-retry-peer")
			p.setLastError("earlier diagnostic")
			n := map[bool]int{false: 1, true: 2}[tc.payload]
			wantCalls, textReads, heldInError, writes, accepted := [3]int{n, n, map[bool]int{true: 1}[tc.inErr]}, 0, "not probed", 0, []byte(nil)
			conn.writeHook = func(b []byte) (int, error) {
				writes++
				switch {
				case tc.inErr && writes == 1:
					return 0, &imageTextHookError{func() { textReads++; heldInError = heldLocks(p); imageUnwinder(tc.goexit)() }}
				case !tc.inErr && (writes == 1 && !tc.payload || tc.payload && writes == 2):
					imageUnwinder(tc.goexit)()
				}
				accepted = append(accepted, b...)
				return len(b), nil
			}
			slot := &blockRetrySlot{hash: hash, ctx: t.Context(), deadline: time.Now().Add(time.Hour)}
			unwound := goUnwound(func() error { p.sendBlockRetry(slot); return nil })
			requireImageUnwindValue(t, awaitImageResult(t, unwound, "re-request that unwinds"), tc.goexit)
			require(t, !directRetry(t, p, hash), "re-request after the unwound one completed a send")
			wantPrefix, state, calls := map[bool]int{false: 0, true: wireHeaderSize}[tc.payload], p.snapshotState(), conn.socketCalls()
			require(t, bytes.Equal(accepted, blockRetryFrame(hash)[:wantPrefix]) && calls == wantCalls && state.LastError == "earlier diagnostic" && slot.phase == blockRetryWaiting && (!tc.inErr || textReads == 1 && heldInError == ""), "after unwound retry: accepted=%x calls=%v lastError=%q phase=%d reads=%d held=%q", accepted, calls, state.LastError, slot.phase, textReads, heldInError)
			requireReturned(t, lifecycleClose(p.service), "Close")
		})
	}
	for _, tc := range []blockRetryRetirementCase{
		{name: "exit_in_body_retirement_after_write_error"},
		{name: "exit_in_body_retirement_then_in_the_error_text_read", textExits: true},
		{name: "panic_in_body_retirement_after_write_error", direct: true},
		{name: "panic_in_payload_write_then_in_body_retirement", direct: true, writeUnwinds: true},
		{name: "exit_in_payload_write_then_in_body_retirement", writeUnwinds: true},
	} {
		t.Run(tc.name, func(t *testing.T) { testBlockRetryRetirementUnwind(t, hash, tc) })
	}
	t.Run("terminal_at_wake", func(t *testing.T) {
		h := newTestHarness(t, 1, "127.0.0.1:0", nil)
		latchDAHarness(t, h, newTestHarness(t, 2, "127.0.0.1:0", nil))
		p, conn := blockRetryPeer(blockRetryService(t, h.service), "block-retry-peer")
		notify := make(chan struct{})
		slot := armBlockRetrySlot(t, p, hash, notify, time.Now())
		close(notify)
		waitUntil(t, func() bool { // the waiter's first observable decision: its exit or a frame
			written, _ := conn.snapshot()
			select {
			case <-slot.done:
				return true
			default:
				return len(written) > 0
			}
		}, "the waiter deciding after the release")
		written, _ := conn.snapshot()
		require(t, len(written) == 0, "a frame was written with the terminal latch set: %x", written)
		waitBlockRetryDone(t, slot, "terminal latch at wake")
		requireNoBlockRetryEffect(t, p, conn, "terminal latch at wake")
		requireReturned(t, lifecycleClose(p.service), "Close")
	})
	t.Run("canceled_at_wake", func(t *testing.T) {
		p, conn := blockRetryPeer(blockRetryService(t, nil), "block-retry-peer")
		notify := make(chan struct{})
		slot := armBlockRetrySlot(t, p, hash, notify, time.Now())
		p.service.cancel()
		waitBlockRetryDone(t, slot, "Service context cancellation with the notification open")
		close(notify)
		requireNoBlockRetryEffect(t, p, conn, "canceled at wake")
		requireReturned(t, lifecycleClose(p.service), "Close")
	})
	t.Run("repeated_release_no_second_send", func(t *testing.T) {
		p, conn := blockRetryPeer(blockRetryService(t, nil), "block-retry-peer")
		notify := blockRetryReleased()
		slot := armBlockRetrySlot(t, p, hash, notify, time.Now())
		waitBlockRetrySent(t, p)
		requireEqual(t, p.armBlockRetry(hash, notify, time.Now()), blockRetryAlreadyArmed, "repeated arm while SENT")
		written, _ := conn.snapshot()
		require(t, bytes.Equal(written, blockRetryFrame(hash)), "written=%x, want exactly one frame", written)
		p.disposeBlockRetry(hash)
		waitBlockRetryDone(t, slot, "dispose")
		requireReturned(t, lifecycleClose(p.service), "Close")
	})
}

func TestBlockRetryDispose(t *testing.T) {
	hash, other := [32]byte{0xd4}, [32]byte{0xe5}
	t.Run("dispose_waiting", func(t *testing.T) {
		p, conn := blockRetryPeer(blockRetryService(t, nil), "block-retry-peer")
		notify := make(chan struct{})
		slot := armBlockRetrySlot(t, p, hash, notify, time.Now())
		p.disposeBlockRetry(hash)
		waitBlockRetryDone(t, slot, "dispose with the notification open")
		close(notify)
		requireNoBlockRetryEffect(t, p, conn, "dispose while WAITING")
		p.writeMu.Lock() // released notification, contended writer: the cancellation has to end the waiter without the writer
		slot = armBlockRetrySlot(t, p, hash, blockRetryReleased(), time.Now())
		p.disposeBlockRetry(hash)
		waitBlockRetryDone(t, slot, "dispose with the writer contended")
		p.writeMu.Unlock()
		requireNoBlockRetryEffect(t, p, conn, "dispose with the writer contended")
		requireReturned(t, lifecycleClose(p.service), "Close")
	})
	t.Run("dispose_sent", func(t *testing.T) {
		p, conn := blockRetryPeer(blockRetryService(t, nil), "block-retry-peer")
		slot := armBlockRetrySlot(t, p, hash, blockRetryReleased(), time.Now())
		waitBlockRetrySent(t, p)
		requireCallReturns(t, "dispose", func() { p.disposeBlockRetry(hash) })
		waitBlockRetryDone(t, slot, "dispose while SENT")
		written, closes := conn.snapshot()
		require(t, bytes.Equal(written, blockRetryFrame(hash)) && closes == 0 && blockRetrySlotOf(p) == nil, "written=%x closes=%d slot=%v, want one frame, no Close, no slot", written, closes, blockRetrySlotOf(p) != nil)
		slot = armBlockRetrySlot(t, p, hash, make(chan struct{}), time.Now())
		p.disposeBlockRetry(hash)
		waitBlockRetryDone(t, slot, "dispose of the later arm")
		requireReturned(t, lifecycleClose(p.service), "Close")
	})
	t.Run("dispose_other_hash", func(t *testing.T) {
		p, _ := blockRetryPeer(blockRetryService(t, nil), "block-retry-peer")
		notify, receiveStart := make(chan struct{}), time.Now()
		slot := armBlockRetrySlot(t, p, hash, notify, receiveStart)
		for _, phase := range []blockRetryPhase{blockRetryWaiting, blockRetrySent} {
			if phase == blockRetrySent {
				close(notify)
				waitBlockRetrySent(t, p)
			}
			p.disposeBlockRetry(other)
			select { // negative window: a wrongly canceled waiter removes the slot inside it
			case <-slot.done:
			case <-time.After(lifecycleSettle):
			}
			requireBlockRetrySlot(t, p, slot, hash, receiveStart.Add(30*time.Second), phase, "slot after dispose with another hash")
		}
		p.disposeBlockRetry(hash)
		waitBlockRetryDone(t, slot, "dispose")
		requireReturned(t, lifecycleClose(p.service), "Close")
	})
	t.Run("dispose_absent", func(t *testing.T) {
		p, conn := blockRetryPeer(blockRetryService(t, nil), "block-retry-peer")
		requireCallReturns(t, "dispose with no slot", func() { p.disposeBlockRetry(hash) })
		requireNoBlockRetryEffect(t, p, conn, "dispose with no slot")
		requireReturned(t, lifecycleClose(p.service), "Close")
	})
	t.Run("dispose_races_release", func(t *testing.T) {
		p, conn := blockRetryPeer(blockRetryService(t, nil), "block-retry-peer")
		frame := blockRetryFrame(hash)
		for i := range 64 {
			before, _ := conn.snapshot()
			notify, start := make(chan struct{}), make(chan struct{})
			slot := armBlockRetrySlot(t, p, hash, notify, time.Now())
			released := make(chan struct{})
			go func() { <-start; close(notify); close(released) }()
			close(start)
			p.disposeBlockRetry(hash)
			<-released
			waitBlockRetryDone(t, slot, "dispose racing the release")
			written, _ := conn.snapshot()
			sent := written[len(before):]
			require(t, (len(sent) == 0 || bytes.Equal(sent, frame)) && blockRetrySlotOf(p) == nil, "iteration %d: sent=%x slot=%v, want zero or one frame and no slot", i, sent, blockRetrySlotOf(p) != nil)
		}
		// The one-send history the race above almost never reaches: the dispose lands after the writer recheck,
		// while the waiter is inside its write, so that write completes and the waiter then exits without a second send.
		before, _ := conn.snapshot()
		slot, _, release := parkBlockRetryWrite(t, p, conn, hash)
		p.disposeBlockRetry(hash)
		release()
		waitBlockRetryDone(t, slot, "dispose during the write")
		written, _ := conn.snapshot()
		require(t, bytes.Equal(written[len(before):], frame) && blockRetrySlotOf(p) == nil, "dispose during the write: sent=%x slot=%v, want exactly one frame and no slot", written[len(before):], blockRetrySlotOf(p) != nil)
		requireReturned(t, lifecycleClose(p.service), "Close")
	})
}

func TestBlockRetryDeadline(t *testing.T) {
	hash := [32]byte{0xf6}
	t.Run("deadline_before_release", func(t *testing.T) {
		p, conn := blockRetryPeer(blockRetryService(t, nil), "block-retry-peer")
		requireEqual(t, p.armBlockRetry(hash, make(chan struct{}), time.Now().Add(-31*time.Second)), blockRetryArmed, "arm result")
		waitBlockRetryAbsent(t, p, "the waiter ending at the deadline")
		requireNoBlockRetryEffect(t, p, conn, "deadline before release")
		// Released notification with the deadline already passed and a free writer: either wake case ends
		// without a frame, the notify case through the expiry recheck after acquiring the writer.
		requireEqual(t, p.armBlockRetry(hash, blockRetryReleased(), time.Now().Add(-31*time.Second)), blockRetryArmed, "arm result")
		waitBlockRetryAbsent(t, p, "the waiter ending with the deadline already passed")
		requireNoBlockRetryEffect(t, p, conn, "release with the deadline already passed")
		requireReturned(t, lifecycleClose(p.service), "Close")
	})
	t.Run("deadline_ends_sent", func(t *testing.T) {
		p, conn := blockRetryPeer(blockRetryService(t, nil), "block-retry-peer")
		slot := armBlockRetrySlot(t, p, hash, blockRetryReleased(), time.Now().Add(-28*time.Second)) // deadline 2 s away, room for the send before it
		waitBlockRetryDone(t, slot, "SENT slot at its deadline")
		written, closes := conn.snapshot()
		state := p.snapshotState()
		require(t, bytes.Equal(written, blockRetryFrame(hash)) && closes == 0 && state.LastError == "" && state.BanScore == 0 && blockRetrySlotOf(p) == nil,
			"written=%x closes=%d lastError=%q ban=%d slot=%v, want one frame and no other effect", written, closes, state.LastError, state.BanScore, blockRetrySlotOf(p) != nil)
		requireReturned(t, lifecycleClose(p.service), "Close")
	})
}

func TestBlockRetryPeerExit(t *testing.T) {
	hash := [32]byte{0x17}
	t.Run("finish_joins_parked_writer", func(t *testing.T) {
		p, conn := blockRetryPeer(blockRetryService(t, nil), "block-retry-peer")
		parked, gate := make(chan struct{}), make(chan struct{})
		failure := errors.New("block retry write ended by finish")
		conn.writeHook = func([]byte) (int, error) {
			close(parked)
			<-conn.closed
			<-gate
			return 0, failure
		}
		slot := armBlockRetrySlot(t, p, hash, blockRetryReleased(), time.Now())
		requireChannelClosed(t, parked, "the waiter's write")
		finished := make(chan error, 1)
		go func() { p.finishBlockRetry(); finished <- nil }()
		select {
		case <-conn.closed:
		case <-time.After(lifecycleWatchdog):
			t.Fatalf("finishBlockRetry did not close the connection within %s", lifecycleWatchdog)
		}
		requireStillBlocked(t, finished, "finishBlockRetry")
		close(gate)
		requireReturned(t, finished, "finishBlockRetry")
		select {
		case <-slot.done:
		default:
			t.Fatal("finishBlockRetry returned before done was closed")
		}
		state := p.snapshotState()
		require(t, blockRetrySlotOf(p) == nil && state.LastError == failure.Error() && state.BanScore == 0, "slot=%v lastError=%q ban=%d, want no slot, the write failure, no ban", blockRetrySlotOf(p) != nil, state.LastError, state.BanScore)
		requireReturned(t, lifecycleClose(p.service), "Close")
	})
	t.Run("finish_absent", func(t *testing.T) {
		p, conn := blockRetryPeer(blockRetryService(t, nil), "block-retry-peer")
		requireCallReturns(t, "finishBlockRetry with no slot", p.finishBlockRetry)
		requireNoBlockRetryEffect(t, p, conn, "finish with no slot")
		requireReturned(t, lifecycleClose(p.service), "Close")
	})
	t.Run("finish_idempotent", func(t *testing.T) {
		p, conn := blockRetryPeer(blockRetryService(t, nil), "block-retry-peer")
		slot := armBlockRetrySlot(t, p, hash, make(chan struct{}), time.Now())
		requireCallReturns(t, "first finishBlockRetry", p.finishBlockRetry)
		waitBlockRetryDone(t, slot, "first finishBlockRetry")
		requireCallReturns(t, "second finishBlockRetry", p.finishBlockRetry)
		written, closes := conn.snapshot()
		require(t, closes == 1 && len(written) == 0 && blockRetrySlotOf(p) == nil, "closes=%d written=%d slot=%v, want one Close from the first finish only", closes, len(written), blockRetrySlotOf(p) != nil)
		requireReturned(t, lifecycleClose(p.service), "Close")
	})
}

// blockRetryRetirementCase configures a block re-request whose body retirement unwinds.
type blockRetryRetirementCase struct {
	name                            string
	direct, writeUnwinds, textExits bool
}

func testBlockRetryRetirementUnwind(t *testing.T, hash [32]byte, tc blockRetryRetirementCase) {
	f := newBodyTestFixture(t, 0)
	f.round(t, bodyTestLimits(), 0)
	round, p, wire := f.imageTestFixture.round(t, imageTestLimits(), 0), f.peers[0], f.wires[0]
	blockRetryService(t, f.s)
	p.setLastError("prior diagnostic")
	want, calls, textReads, heldInError := syscall.EPIPE.Error(), [3]int{1, 1, 1}, 0, "not probed"
	switch {
	case tc.writeUnwinds:
		want, calls = "prior diagnostic", [3]int{2, 2, 0}
		wire.mu.Lock()
		wire.panicNext, wire.panicSkip = map[bool]any{false: imageWireGoexit{}, true: "payload write unwind"}[tc.direct], 1
		wire.mu.Unlock()
	case tc.textExits:
		want = "prior diagnostic"
		wire.armStallAfter(0).release <- &imageTextHookError{func() { textReads++; heldInError = heldLocks(p); runtime.Goexit() }}
	default:
		wire.armStallAfter(0).release <- syscall.EPIPE
	}
	retired, obsAtClose, heldAtClose, leases := false, peerObservation{}, "not probed", f.leases()
	f.clock.onReadFrom(".(*Service).sampleBodyCutoff", func(time.Time) time.Time { retired = true; imageUnwinder(!tc.direct)(); return time.Time{} })
	f.onClose(0, func() { obsAtClose, heldAtClose = observePeer(p), heldLocks(p) })
	slot := &blockRetrySlot{hash: hash, ctx: t.Context(), deadline: time.Now().Add(time.Hour)}
	if tc.direct {
		unwound := goUnwound(func() error { p.sendBlockRetry(slot); return nil })
		requireImageUnwindValue(t, awaitImageResult(t, unwound, "re-request whose body retirement panics"), false)
	} else {
		slot = armAndReleaseBlockRetry(t, p, hash, time.Now())
		defer joinBlockRetrySlot(p, slot)
		waitBlockRetryDone(t, slot, "waiter that exits in the body retirement")
		waitRetryBarrier(t, p)
	}
	if tc.writeUnwinds {
		require(t, !directRetry(t, p, hash), "re-request after the double unwind with no frame error completed a send")
	} else {
		requireImageResult(t, requestWithin(lifecycleWatchdog/2, round, t.Context(), f.ids[0], 1, imageTestByteLimit), 1, 1, net.ErrClosed, "IMAGE request after the re-request unwound in the body retirement")
		f.requireAttemptKept(t, round, 0, 1)
	}
	wantPrefix := map[bool]int{false: 0, true: wireHeaderSize}[tc.writeUnwinds]
	require(t, bytes.Equal(wire.bytes(), blockRetryFrame(hash)[:wantPrefix]), "accepted bytes=%x, want %x", wire.bytes(), blockRetryFrame(hash)[:wantPrefix])
	p.retryMu.Lock()
	current, phase := p.retry, slot.phase
	p.retryMu.Unlock()
	if !tc.direct {
		requireEqual(t, slot.ctx.Err(), context.Canceled, "context of the slot whose waiter exited in the body retirement")
	}
	require(t, retired, "the re-request did not reach the body retirement that unwinds")
	if calls[2] == 0 {
		require(t, heldAtClose == "not probed" && obsAtClose == (peerObservation{}), "close probe with no frame error: held=%q obs=%+v, want not probed and empty", heldAtClose, obsAtClose)
	} else {
		require(t, heldAtClose == "" && obsAtClose.entries == 1 && obsAtClose.own == obsAtClose.registered && obsAtClose.own.LastError == want, "in the connection Close: held locks=%q entries=%d own=%+v registered=%+v, want none, one matching entry with lastError=%q", heldAtClose, obsAtClose.entries, obsAtClose.own, obsAtClose.registered, want)
	}
	gotLeases, gotCalls, free := f.leases(), f.conns[0].socketCalls(), bodyMutexFree(&p.writeMu)
	require(t, current == nil && phase == blockRetryWaiting && gotLeases == leases && gotCalls == calls && (!tc.textExits || textReads == 1 && heldInError == "") && free, "retirement unwind: slot=%v phase=%d leases=%d calls=%v reads=%d held=%q free=%v", current != nil, phase, gotLeases, gotCalls, textReads, heldInError, free)
	f.requireFault(t, 0, calls[2], want, "after the next direct sender")
}
