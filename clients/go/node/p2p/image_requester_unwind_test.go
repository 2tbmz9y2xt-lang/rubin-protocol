package p2p

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
	"weak"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/consensus"
)

const (
	imageUnwindSentinel    = "image requester test unwind"
	imageUnwindHeaderBytes = 24
	imageEarlierDiagnostic = "diagnostic recorded before the failed write"
)

func TestImageRequesterUnwind(t *testing.T) {
	t.Run("clock panic with writeMu acquired", func(t *testing.T) { testImageUnwindHeld(t, false, false) })
	t.Run("clock Goexit with writeMu acquired", func(t *testing.T) { testImageUnwindHeld(t, true, false) })
	t.Run("request Err panic with writeMu acquired", func(t *testing.T) { testImageUnwindHeld(t, false, true) })
	t.Run("clock panic while waiting for writeMu", testImageUnwindWaiting)
	t.Run("write panic in header", func(t *testing.T) { testImageUnwindWrite(t, 0, false) })
	t.Run("write panic in payload", func(t *testing.T) { testImageUnwindWrite(t, 1, false) })
	t.Run("write Goexit in header", func(t *testing.T) { testImageUnwindWrite(t, 0, true) })
	t.Run("write Goexit in payload", func(t *testing.T) { testImageUnwindWrite(t, 1, true) })
	t.Run("write Goexit sentinel stays distinct from recovered panics", testImageGoexitSentinelDistinction)
	t.Run("transport refusal releases pending bytes before waking Receive", inImageBubble(testImageRefusalAtomicPendingRelease))
	t.Run("transport refusal keeps sibling pending bytes on the same session", inImageBubble(testImageRefusalKeepsSiblingPending))
	t.Run("write unwind releases global pending bytes once", func(t *testing.T) { testImageUnwindPending(t, false, false) })
	t.Run("write unwind releases session pending bytes once", func(t *testing.T) { testImageUnwindPending(t, true, false) })
	t.Run("write unwind inside Write releases only own pending bytes", func(t *testing.T) { testImageUnwindPending(t, false, true) })
	testImageArmingUnwinds(t)
	testImageRetirementUnwinds(t)
	testImageFailedWriteUnwinds(t)
}

type imageUnwindHookCtx struct {
	*imageHookCtx
	errReads            atomic.Int32
	doneOnce, valueOnce sync.Once
	onErr, onDone       func()
	onValue             func()
}

func (c *imageUnwindHookCtx) Err() error {
	if c.onErr != nil && c.errReads.Add(1) == 3 {
		c.onErr()
	}
	return c.imageHookCtx.Err()
}

func (c *imageUnwindHookCtx) Done() <-chan struct{} {
	if c.onDone != nil {
		c.doneOnce.Do(c.onDone)
	}
	return c.imageHookCtx.Done()
}

func (c *imageUnwindHookCtx) Value(key any) any {
	if c.onValue != nil {
		c.valueOnce.Do(c.onValue)
	}
	return c.imageHookCtx.Value(key)
}

func imageUnwinder(goexit bool) func() {
	return func() {
		if goexit {
			runtime.Goexit()
		}
		panic(imageUnwindSentinel)
	}
}

func requireImageUnwindReport(t *testing.T, done <-chan any, goexit bool) {
	t.Helper()
	requireImageUnwindValue(t, awaitImageResult(t, done, "unwinding request"), goexit)
}

func requireImageUnwindValue(t *testing.T, got any, goexit bool) {
	t.Helper()
	want := any(imageUnwindSentinel)
	if goexit {
		want = imageGoexit
	}
	requireEqual(t, got, want, "unwind report")
}

func (f *imageTestFixture) requireRequesterFree(t *testing.T) {
	t.Helper()
	req := f.s.imageRequester
	require(t, req.mu.TryLock(), "requester mutex still held after the unwinding request ended")
	req.mu.Unlock()
}

func (f *imageTestFixture) requireUnwound(t *testing.T, done <-chan any, goexit bool, leases uint64) {
	t.Helper()
	requireImageUnwindReport(t, done, goexit)
	requireEqual(t, f.leases(), leases, "Service leases after the unwind report")
	f.requireRequesterFree(t)
}

func imageUnwindLimits(lifetimes ...time.Duration) ImageLimits {
	limits := imageTestLimits(lifetimes...)
	limits.PerPeer.PendingNetworkBytes, limits.Global.PendingNetworkBytes = 120, 120
	return limits
}

func (f *imageTestFixture) unwindAtPreWriteRead(unwind func()) {
	f.clock.onReadFrom(".(*ImageRound).endBeforeWrite", func(now time.Time) time.Time { unwind(); return now })
}

func (f *imageTestFixture) requireNextAfterUnwind(t *testing.T, round *ImageRound, session int, start byte, wantID uint64) {
	t.Helper()
	got := awaitImageResult(t, f.goRequest(round, t.Context(), session, start), "request after the unwind")
	requireImageResult(t, got, wantID, start, nil, "request after the unwind")
	f.requireFrames(t, session, "request after the unwind", expectedImageQuery(wantID, start))
}

func (f *imageTestFixture) requireUnwindInstance(t *testing.T, round *ImageRound, inst *imageInstance) {
	t.Helper()
	f.requireCurrentAfterUnwind(t, round, inst, [2]uint64{1, 1})
	want := imageUsage(1, 1, 1, 1, 0)
	f.requireUsage(t, round, 0, want, want, "after the unwind")
}

func testImageUnwindHeld(t *testing.T, goexit, errHook bool) {
	f := newImageTestFixture(t, 2)
	round := f.round(t, imageUnwindLimits(), 0, 1)
	ctx := context.Background()
	if errHook {
		ctx = &imageUnwindHookCtx{imageHookCtx: newImageHookCtx(), onErr: imageUnwinder(false)}
	} else {
		f.unwindAtPreWriteRead(imageUnwinder(goexit))
	}
	leases := f.leases()
	f.requireUnwound(t, f.goRecovered(round, ctx, 0, 1), goexit, leases)
	f.requireFrames(t, 0, "after the unwind")
	f.requireUnwindInstance(t, round, f.instance(1))
	f.requireNextAfterUnwind(t, round, 0, 2, 2)
	f.refused(t, round, context.Background(), 1, 1, errImageAssignmentCurrent)
	f.requireFault(t, 0, 0, "", "after the unwind")
	requireReturned(t, lifecycleClose(f.s), "Close")
}

func testImageUnwindWaiting(t *testing.T) {
	f := newImageTestFixture(t, 2)
	round := f.round(t, imageUnwindLimits(), 0, 1)
	f.peers[0].writeMu.Lock()
	f.unwindAtPreWriteRead(imageUnwinder(false))
	leases := f.leases()
	f.requireUnwound(t, f.goRecovered(round, context.Background(), 0, 1), false, leases)
	f.requireUnwindInstance(t, round, f.instance(1))
	pending := f.goRequest(round, t.Context(), 0, 2)
	f.waitAdmitted(t, 0, 2, "request after the unwind")
	got, returned := receiveWithin(pending, lifecycleSettle)
	f.requireFrames(t, 0, "while the test holds writeMu")
	require(t, !returned, "request returned %+v while the test held writeMu", got)
	for range 3 {
		requireChannelClosed(t, f.clock.readFrom(".(*ImageRound).endBeforeWrite"), "pre-write clock read of the waiting request")
	}
	f.peers[0].writeMu.Unlock()
	requireImageResult(t, awaitImageResult(t, pending, "request after the unwind"), 2, 2, nil, "request after the unwind")
	f.requireFrames(t, 0, "after the test released writeMu", expectedImageQuery(2, 2))
	f.refused(t, round, context.Background(), 1, 1, errImageAssignmentCurrent)
	requireReturned(t, lifecycleClose(f.s), "Close")
}

func requireUnwindWritePrefix(t *testing.T, wire *imageWire, wantBytes int) {
	t.Helper()
	got := wire.bytes()
	requireEqual(t, len(got), wantBytes, "bytes accepted from the unwinding write")
	if wantBytes == imageUnwindHeaderBytes {
		requireEqual(t, [12]byte(got[4:16]), imageRequestCommand, "command bytes of the admitted frame header")
	}
}

func testImageUnwindWrite(t *testing.T, skip int, goexit bool) {
	f := newImageTestFixture(t, 2)
	round := f.round(t, imageUnwindLimits(), 0, 1)
	wire := f.wires[0]
	body := &bodyTestFixture{*f} // a block assignment and a discovery of a body round live on the same session
	bodyRound := body.round(t, bodyTestLimits(), 0)
	must(t, bodyRound.RequestBlock(t.Context(), f.ids[0], bodyTarget(1, false, 0)), "body block request")
	must(t, bodyRound.RequestDiscovery(t.Context(), f.ids[0], GetBlocksPayload{}), "body discovery")
	block, discovery, session, owned := body.currentAttempt(bodyHash(1)), body.activeDiscovery(0), f.peers[0].bodySession, body.owners(bodyRound, 0)
	require(t, block != nil && discovery != nil && owned.current == 1 && owned.discoveries == 1 && session.transport == f.peers[0] && owned.perPeer == bodyUsage(1, 1, 1, 1, 0), "body owners on the session before the write: %+v", owned)
	before, prefix := f.conns[0].socketCalls(), wire.bytes()
	wire.mu.Lock()
	wire.panicNext, wire.panicSkip = map[bool]any{false: imageUnwindSentinel, true: imageWireGoexit{}}[goexit], skip
	wire.mu.Unlock()
	f.peers[0].setLastError(imageEarlierDiagnostic)
	leases := f.leases()
	requireImageUnwindReport(t, f.goRecovered(round, t.Context(), 0, 1), goexit)
	requireImageResult(t, f.request(round, t.Context(), 0, 2), 2, 2, net.ErrClosed, "request after the interrupted write")
	f.requireAttemptKept(t, round, 0, 2)
	require(t, f.conns[0].socketCalls() == [3]int{before[0] + 1 + skip, before[1] + 1 + skip, before[2]} && f.leases() == leases, "after interrupted write: calls=%v leases=%d", f.conns[0].socketCalls(), f.leases())
	f.requireRequesterFree(t)
	owned = body.owners(bodyRound, 0)
	ends := bodyReqVal(f.s, func(*bodyRequester) [2]error { return [2]error{block.end.resolve(), discovery.end.resolve()} })
	detached := bodyReqVal(f.s, func(*bodyRequester) bool { return session.transport == nil && block.retired && discovery.retired })
	require(t, f.peers[0].bodyRetired.Load() && detached && owned.current == 0 && owned.discoveries == 0 && owned.perPeer == bodyUsage(1, 0, 1, 1, 0) && ends == [2]error{errBodyDisconnected, errBodyDisconnected} && block.ref.Load() == nil && discovery.ref.Load() == nil && isClosed(block.stopWatch) && isClosed(discovery.stopWatch), "body owners after interrupted write: retired=%v detached=%v owned=%+v ends=%v", f.peers[0].bodyRetired.Load(), detached, owned, ends)
	f.requireFirstHeaderOnlyAfter(t, 0, prefix, skip == 1)
	f.requireCurrentAfterUnwind(t, round, f.instance(1), [2]uint64{1, 1})
	f.requireUsage(t, round, 0, imageUsage(1, 2, 2, 2, 0), imageUsage(1, 2, 2, 2, 0), "after the request refused behind the interrupted write")
	f.refused(t, round, t.Context(), 1, 1, errImageAssignmentCurrent)
	f.requireFault(t, 0, 0, imageEarlierDiagnostic, "after the unwind")
	requireReturned(t, lifecycleClose(f.s), "Close")
}

func testImageGoexitSentinelDistinction(t *testing.T) {
	checkReport := func(t *testing.T, got, want any, wantGoexit bool) {
		t.Helper()
		require(t, got == want && (got == any(imageGoexit)) == wantGoexit, "reported unwind %v (goexit=%v), want %v (%v)", got, got == any(imageGoexit), want, wantGoexit)
	}
	checkWire := func(t *testing.T, launch func(*imageTestFixture, *ImageRound) <-chan any, trigger, want any, wantGoexit bool) {
		t.Helper()
		f, round := newImageRound(t, 1, 0)
		leases := f.leases()
		f.wires[0].mu.Lock()
		f.wires[0].panicNext = trigger
		f.wires[0].mu.Unlock()
		checkReport(t, awaitImageResult(t, launch(f, round), t.Name()), want, wantGoexit)
		requireImageResult(t, f.request(round, t.Context(), 0, 2), 2, 2, net.ErrClosed, "next request after write unwind")
		f.requireAttemptKept(t, round, 0, 2)
		require(t, f.conns[0].socketCalls() == [3]int{1, 1, 0} && f.leases() == leases, "calls=%v leases=%d, want [1 1 0] and %d", f.conns[0].socketCalls(), f.leases(), leases)
		f.requireRequesterFree(t)
		requireReturned(t, lifecycleClose(f.s), "Close")
	}
	for _, tc := range []struct {
		name, extra   string
		trigger, want any
		wantGoexit    bool
	}{
		{"wire Goexit trigger", "Goexit", imageWireGoexit{}, imageGoexit, true},
		{"string matching Goexit text", "", "goroutine exited", "goroutine exited", false},
		{"panic with Goexit sentinel value", "sentinel panic", imageGoexit, imageRecoveredPanic{imageGoexit}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkWire(t, func(f *imageTestFixture, r *ImageRound) <-chan any { return f.goRecovered(r, t.Context(), 0, 1) }, tc.trigger, tc.want, tc.wantGoexit)
		})
		if tc.extra != "" {
			t.Run("goUnwound/"+tc.extra, func(t *testing.T) {
				checkReport(t, awaitImageResult(t, goUnwound(func() error {
					if tc.wantGoexit {
						runtime.Goexit()
					}
					panic(tc.trigger)
				}), tc.extra), tc.want, tc.wantGoexit)
			})
			t.Run("goReplySend/"+tc.extra, func(t *testing.T) {
				checkWire(t, func(f *imageTestFixture, r *ImageRound) <-chan any {
					return goReplySend(r, t.Context(), f.ids[0], expectedImageQuery(1, 1), [32]byte{})
				}, tc.trigger, tc.want, tc.wantGoexit)
			})
		}
	}
}

// requireSingleCriticalEndBeforeWrite checks endBeforeWrite holds req.mu unbroken across pending release and completion.
func requireSingleCriticalEndBeforeWrite(t *testing.T) {
	t.Helper()
	fn := p2pFunction(t, "image_requester.go", "endBeforeWrite")
	require(t, fn.Recv != nil && len(fn.Recv.List) == 1 && types.ExprString(fn.Recv.List[0].Type) == "*ImageRound" && fn.Body != nil, "(*ImageRound).endBeforeWrite receiver or body missing")
	lockPos, branchPos, relPos, endPos, locks, extraUnlocks, branches, deferUnlock := token.NoPos, token.NoPos, token.NoPos, token.NoPos, 0, 0, 0, (*ast.CallExpr)(nil)
	for i := range len(fn.Body.List) - 1 {
		e, okE := fn.Body.List[i].(*ast.ExprStmt)
		d, okD := fn.Body.List[i+1].(*ast.DeferStmt)
		if okE && okD && types.ExprString(e.X) == "req.mu.Lock()" && types.ExprString(d.Call) == "req.mu.Unlock()" {
			lockPos, deferUnlock = e.Pos(), d.Call
		}
	}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok {
			if name := calleeOf(c); name == "Lock" || name == "RLock" || name == "TryLock" {
				locks++
			} else if (name == "Unlock" || name == "RUnlock") && c != deferUnlock {
				extraUnlocks++
			}
		} else if ifs, ok := n.(*ast.IfStmt); ok && types.ExprString(ifs.Cond) == "held.directWriteTerminal" {
			branches, branchPos = branches+1, ifs.Pos()
			for _, s := range ifs.Body.List {
				if e, ok := s.(*ast.ExprStmt); ok {
					if x := types.ExprString(e.X); x == "inst.releasePendingLocked()" && !relPos.IsValid() {
						relPos = e.Pos()
					} else if strings.HasPrefix(x, "req.completeImageEndLocked(") && !endPos.IsValid() {
						endPos = e.Pos()
					}
				}
			}
		}
		return true
	})
	require(t, lockPos.IsValid() && deferUnlock != nil && locks == 1 && extraUnlocks == 0 && branches == 1 && lockPos < branchPos && relPos.IsValid() && endPos.IsValid() && relPos < endPos, "endBeforeWrite critical section: lock=%d defer=%v locks=%d extraUnlocks=%d branches=%d branch=%d release=%d complete=%d", lockPos, deferUnlock != nil, locks, extraUnlocks, branches, branchPos, relPos, endPos)
}

func requireImmediateImage(t *testing.T, ch *<-chan imageResult, want imageResult, label string) {
	t.Helper()
	select {
	case got := <-*ch:
		*ch = nil
		requireEqual(t, got, want, label)
	default:
		t.Fatalf("%s stayed waiting", label)
	}
}

func testImageRefusalAtomicPendingRelease(t *testing.T) {
	f := newImageTestFixture(t, 2)
	round := f.round(t, imageUnwindLimits(24*time.Hour, 48*time.Hour), 0, 1)
	f.failOptionalWrite(t, 0)
	leases, finished, acquired, end := f.leases(), false, false, error(nil)
	inst, transport, _, err := round.admit(t.Context(), f.ids[0], imageRequest{start: imageStart(1), byteLimit: imageTestByteLimit})
	must(t, err, "admit")
	defer func() {
		if acquired {
			transport.writeMu.Unlock()
		}
		if !finished {
			round.finishSend(inst, true, net.ErrClosed)
		}
	}()
	waitCtx, cancelWait := context.WithCancel(t.Context())
	defer cancelWait()
	waiter := goTakeImage(round, waitCtx, 1)
	synctest.Wait()
	requireImageWaiting(t, waiter, "Receive before transport refusal")
	acquired, end = round.lockImageWrite(inst, transport)
	requireEqual(t, [2]any{acquired, end}, [2]any{false, net.ErrClosed}, "lockImageWrite on failed session")
	synctest.Wait()
	requireImmediateImage(t, &waiter, imageResult{err: errImageNoAssignment}, "Receive parked on refused assignment")
	repCtx, repCancel := context.WithCancel(t.Context())
	defer repCancel()
	requireImageResult(t, f.request(round, repCtx, 1, 1), 1, 1, nil, "replacement request on healthy peer after observable refusal")
	f.requireFrames(t, 1, "replacement request on healthy peer", expectedImageQuery(1, 1))
	pending := func() [3]uint64 {
		per0, global := f.usage(round, 0)
		per1, _ := f.usage(round, 1)
		return [3]uint64{per0[unitPendingNetworkBytes], per1[unitPendingNetworkBytes], global[unitPendingNetworkBytes]}
	}
	require(t, pending() == [3]uint64{} && f.lastID(0) == 1 && f.conns[0].socketCalls() == [3]int{1, 1, 0} && bodyMutexFree(&f.peers[0].writeMu), "before finishSend: pending=%v lastID=%d calls=%v writeMuFree=%v, want [0 0 0], 1, [1 1 0], true", pending(), f.lastID(0), f.conns[0].socketCalls(), bodyMutexFree(&f.peers[0].writeMu))
	requireImageResult(t, f.request(round, t.Context(), 0, 2), 2, 2, net.ErrClosed, "follow-up request on failed peer before finishSend")
	f.requireAttemptKept(t, round, 0, 2)
	require(t, f.lastID(0) == 2 && f.conns[0].socketCalls() == [3]int{1, 1, 0}, "after follow-up before finishSend: lastID=%d calls=%v, want 2 and [1 1 0]", f.lastID(0), f.conns[0].socketCalls())
	repInst := f.instance(1)
	round.finishSend(inst, true, end)
	finished = true
	require(t, pending() == [3]uint64{} && f.leases() == leases, "after finishSend: pending=%v leases=%d, want [0 0 0] and %d", pending(), f.leases(), leases)
	requireQueryResult(t, f.request(round, t.Context(), 0, 1), consensus.UTXOImageQuery{}, errImageAssignmentCurrent, "live replacement stays current across delayed finishSend")
	repCancel()
	f.waitRetired(t, repInst, context.Canceled, "healthy replacement end")
	f.requireAttemptKept(t, round, 0, 1)
	requireSingleCriticalEndBeforeWrite(t)
	requireReturned(t, lifecycleClose(f.s), "Close")
}

func testImageRefusalKeepsSiblingPending(t *testing.T) {
	f, limits := newImageTestFixture(t, 2), imageUnwindLimits(24*time.Hour, 48*time.Hour)
	limits.PerPeer.PendingNetworkBytes, limits.Global.PendingNetworkBytes = 240, 360
	round := f.round(t, limits, 0, 1)
	f.failOptionalWrite(t, 0)
	leases, done, admitted := f.leases(), 0, []*imageInstance(nil)
	defer func() {
		for _, inst := range admitted[done:] {
			round.finishSend(inst, true, net.ErrClosed)
		}
	}()
	admit := func(start byte) (*imageInstance, *peer) {
		t.Helper()
		inst, tr, _, err := round.admit(t.Context(), f.ids[0], imageRequest{start: imageStart(start), byteLimit: imageTestByteLimit})
		must(t, err, "admit")
		admitted = append(admitted, inst)
		return inst, tr
	}
	pending := func() [2]uint64 {
		per0, global := f.usage(round, 0)
		return [2]uint64{per0[unitPendingNetworkBytes], global[unitPendingNetworkBytes]}
	}
	refuse := func(inst *imageInstance, tr *peer, label string) {
		t.Helper()
		acquired, end := round.lockImageWrite(inst, tr)
		if acquired {
			tr.writeMu.Unlock()
		}
		requireEqual(t, [2]any{acquired, end}, [2]any{false, net.ErrClosed}, label)
	}
	instA, tr := admit(1)
	instB, _ := admit(2)
	requireEqual(t, pending(), [2]uint64{240, 240}, "pending bytes with two admitted assignments")
	f.refused(t, round, t.Context(), 0, 3, errImageLimit)
	refuse(instA, tr, "first assignment on failed session")
	requireEqual(t, pending(), [2]uint64{120, 120}, "pending bytes after refusing first assignment")
	instC, _ := admit(3)
	requireEqual(t, pending(), [2]uint64{240, 240}, "pending bytes after admitting third assignment")
	round.finishSend(instA, true, net.ErrClosed)
	done++
	f.refused(t, round, t.Context(), 0, 4, errImageLimit)
	requireEqual(t, pending(), [2]uint64{240, 240}, "pending bytes after first finishSend")
	refuse(instB, tr, "sibling assignment on failed session")
	refuse(instC, tr, "third assignment on failed session")
	requireEqual(t, pending(), [2]uint64{}, "pending bytes before remaining finishSend")
	for _, inst := range admitted[done:] {
		round.finishSend(inst, true, net.ErrClosed)
		done++
	}
	requireImageResult(t, f.request(round, t.Context(), 0, 4), 4, 4, net.ErrClosed, "public request on failed session after finishSend")
	f.requireAttemptKept(t, round, 0, 4)
	require(t, pending() == [2]uint64{} && f.conns[0].socketCalls() == [3]int{1, 1, 0} && f.leases() == leases, "after finishSend: pending=%v calls=%v leases=%d, want [0 0], [1 1 0], %d", pending(), f.conns[0].socketCalls(), f.leases(), leases)
	requireReturned(t, lifecycleClose(f.s), "Close")
}

func testImageUnwindPending(t *testing.T, perPeer, inWrite bool) {
	f, limits := newImageTestFixture(t, 2), imageTestLimits()
	session, idB := 1, uint64(1)
	limits.Global.PendingNetworkBytes = 240
	if perPeer {
		session, idB = 0, 2
		limits.PerPeer.PendingNetworkBytes, limits.Global.PendingNetworkBytes = 240, 1<<20
	}
	round := f.round(t, limits, 0, 1)
	f.peers[0].setLastError(imageEarlierDiagnostic)
	leases, atUnwind := f.leases(), [3]int{}
	entered, unblock := (<-chan struct{})(nil), (func())(nil)
	if inWrite {
		stallA := f.wires[0].armStallAfter(0)
		f.wires[0].mu.Lock()
		f.wires[0].panicNext, f.wires[0].panicSkip = imageUnwindSentinel, 1
		f.wires[0].mu.Unlock()
		entered, unblock = stallA.entered, sync.OnceFunc(func() { stallA.release <- nil })
	} else {
		ch, rel := make(chan struct{}), make(chan struct{})
		f.conns[0].deadlineHook = onDeadlineCall(1, func() error { close(ch); <-rel; atUnwind = f.conns[0].socketCalls(); panic(imageUnwindSentinel) })
		entered, unblock = ch, sync.OnceFunc(func() { close(rel) })
	}
	defer unblock()
	doneA := f.goRecovered(round, t.Context(), 0, 1)
	requireChannelClosed(t, entered, "first write call of holder A")
	stallB := f.wires[session].armStallAfter(0)
	releaseB := sync.OnceFunc(func() { stallB.release <- nil })
	defer releaseB()
	heldB := f.goRequest(round, t.Context(), session, 2)
	f.waitAdmitted(t, session, idB, "holder B")
	unblock()
	requireImageUnwindReport(t, doneA, false)
	requireChannelClosed(t, stallB.entered, "write of holder B")
	if inWrite {
		per0, _ := f.usage(round, 0)
		per1, g := f.usage(round, 1)
		require(t, f.conns[0].socketCalls() == [3]int{2, 2, 0} && [3]uint64{per0[unitPendingNetworkBytes], per1[unitPendingNetworkBytes], g[unitPendingNetworkBytes]} == [3]uint64{0, 120, 120}, "after Write unwind: calls=%v pending=[%d %d %d], want [2 2 0] and [0 120 120]", f.conns[0].socketCalls(), per0[unitPendingNetworkBytes], per1[unitPendingNetworkBytes], g[unitPendingNetworkBytes])
	} else {
		requireEqual(t, atUnwind, [3]int{1, 0, 0}, "write deadlines, writes and closes when holder A unwound")
	}
	requireEqual(t, f.leases(), leases+1, "Service leases after the unwind report with holder B writing")
	f.requireRequesterFree(t)
	nextC := f.goRequest(round, t.Context(), session, 3)
	f.waitAdmitted(t, session, idB+1, "request C")
	per, global := f.usage(round, session)
	requireEqual(t, [2]uint64{per[unitPendingNetworkBytes], global[unitPendingNetworkBytes]}, [2]uint64{240, 240}, "pending bytes on holder B's session and globally")
	f.refused(t, round, t.Context(), session, 4, errImageLimit)
	releaseB()
	requireImageResult(t, awaitImageResult(t, heldB, "holder B"), idB, 2, nil, "holder B")
	requireImageResult(t, awaitImageResult(t, nextC, "request C"), idB+1, 3, nil, "request C")
	f.requireFrames(t, session, "B and C after holder A unwound", expectedImageQuery(idB, 2), expectedImageQuery(idB+1, 3))
	if inWrite {
		requireImageResult(t, f.request(round, t.Context(), 0, 5), 2, 5, net.ErrClosed, "follow-up request on session 0 after Write unwind")
		f.requireAttemptKept(t, round, 0, 5)
		require(t, f.conns[0].socketCalls() == [3]int{2, 2, 0} && len(f.wires[0].bytes()) == wireHeaderSize, "after follow-up on session 0: calls=%v bytes=%d, want [2 2 0] and %d", f.conns[0].socketCalls(), len(f.wires[0].bytes()), wireHeaderSize)
	} else if !perPeer {
		requireImageResult(t, f.request(round, t.Context(), 0, 5), 2, 5, nil, "next request on session 0 after first deadline unwind")
		requireEqual(t, f.conns[0].socketCalls(), [3]int{3, 2, 0}, "socket calls on session 0 after first deadline unwind")
		f.requireFrames(t, 0, "next request on session 0 after first deadline unwind", expectedImageQuery(2, 5))
	}
	f.requireFault(t, 0, 0, imageEarlierDiagnostic, "on holder A's session")
	requireReturned(t, lifecycleClose(f.s), "Close")
}

type imageArmingUnwindCase struct {
	name                     string
	goexit, roundCtx, parked bool
	hook                     func(*imageUnwindHookCtx)
}

func testImageArmingUnwinds(t *testing.T) {
	for _, tc := range []imageArmingUnwindCase{
		{name: "request AfterFunc panic before publication"},
		{name: "request AfterFunc Goexit before publication", goexit: true},
		{name: "request Done panic before publication", hook: func(c *imageUnwindHookCtx) { c.onDone = imageUnwinder(false) }},
		{name: "request Value panic before publication", hook: func(c *imageUnwindHookCtx) { c.onValue = imageUnwinder(false) }},
		{name: "round AfterFunc panic before publication", roundCtx: true},
		{name: "round AfterFunc Goexit before publication", goexit: true, roundCtx: true},
		{name: "round AfterFunc panic with request callback parked", roundCtx: true, parked: true},
		{name: "round AfterFunc Goexit with request callback parked", goexit: true, roundCtx: true, parked: true},
	} {
		t.Run(tc.name, inImageBubble(func(t *testing.T) { testImageUnwindArming(t, tc) }))
	}
}

func testImageUnwindArming(t *testing.T, tc imageArmingUnwindCase) {
	f := newImageTestFixture(t, 2)
	c, cr := newImageHookCtx(), newImageHookCtx()
	roundCtx, requestCtx := imageUnwindCtx(c, cr, tc.roundCtx)
	round := f.roundCtx(t, roundCtx, imageUnwindLimits(), 0, 1)
	leases, reads := f.leases(), f.clock.readCount()
	setup := make(chan error, 1)
	if tc.hook != nil {
		hooked := &imageUnwindHookCtx{imageHookCtx: c}
		tc.hook(hooked)
		requestCtx = hooked
	} else {
		c.onAfterFunc = func() {
			if tc.parked {
				err := f.parkUnarmedImageCallback(cr)
				setup <- err
				if err != nil {
					return
				}
			}
			imageUnwinder(tc.goexit)()
		}
	}
	unwound := f.goRecovered(round, requestCtx, 0, 1)
	var parkedS1 bool
	var parkedUsage [2]imageUnitVector
	if tc.parked {
		must(t, awaitImageResult(t, setup, "parked callback setup"), "park the request context callback")
		requireImageUnwindReport(t, unwound, tc.goexit)
		parkedS1, parkedUsage = f.observeParkedArmingUnwind(t, round, cr, leases, reads)
	} else {
		f.requireUnwound(t, unwound, tc.goexit, leases)
	}
	report := awaitImageResult(t, f.goRecovered(round, t.Context(), 0, 1), "request after the arming unwind")
	requireEqual(t, report, any(imageResult{q: expectedImageQuery(1, 1)}), "request after the arming unwind")
	f.requireFrames(t, 0, "request after the arming unwind", expectedImageQuery(1, 1))
	if tc.parked {
		require(t, !parkedS1, "unpublished start had a registered instance before the retry")
		requireEqual(t, parkedUsage, [2]imageUnitVector{}, "per-peer and global usage before the retry")
	}
	f.admitted(t, round, context.Background(), 0, 2, 2)
	f.requireFrames(t, 0, "after the next requests", expectedImageQuery(1, 1), expectedImageQuery(2, 2))
	want := imageUsage(2, 2, 2, 2, 0)
	f.requireUsage(t, round, 0, want, want, "after the next requests")
	f.requireFault(t, 0, 0, "", "after the arming unwind")
	if tc.roundCtx {
		f.requireUnarmedCallbackIdle(t, cr)
		f.requireUsage(t, round, 0, want, want, "after the unwound request context ends")
		f.refused(t, round, context.Background(), 1, 1, errImageAssignmentCurrent)
		f.requireEnd(t, f.instance(1), nil, "later instance after the unwound request context ends")
	}
	requireReturned(t, lifecycleClose(f.s), "Close")
}

func (f *imageTestFixture) parkUnarmedImageCallback(cr *imageHookCtx) error {
	f.clock.onReadFrom("p2p.applyImageEnd", func(now time.Time) time.Time { runtime.Goexit(); return now })
	err := waitImageMutexWaiter(&f.s.imageRequester.mu, func() error {
		ran := make(chan int, 1)
		go func() { ran <- cr.endAndRun(context.Canceled) }()
		if count := <-ran; count != 1 {
			return fmt.Errorf("request context functions run %d, want 1", count)
		}
		return nil
	})
	if err != nil {
		f.clock.onNextRead(nil)
	}
	return err
}

func (f *imageTestFixture) observeParkedArmingUnwind(t *testing.T, round *ImageRound, cr *imageHookCtx, leases uint64, reads int) (bool, [2]imageUnitVector) {
	t.Helper()
	imageSpin(t, func() bool { return f.leases() == leases }, "Service lease release by the request context callback")
	f.requireRequesterFree(t)
	cr.mu.Lock()
	errReads := cr.applierErrs
	cr.mu.Unlock()
	requireEqual(t, f.clock.readCount(), reads+1, "clock reads after the parked callback")
	requireEqual(t, errReads, 0, "request context Err reads from the parked callback")
	f.clock.onNextRead(nil)
	per, global := f.usage(round, 0)
	return f.instance(1) != nil, [2]imageUnitVector{per, global}
}

func (f *imageTestFixture) requireUnarmedCallbackIdle(t *testing.T, cr *imageHookCtx) {
	t.Helper()
	synctest.Wait()
	func() {
		f.s.lifecycleMu.Lock()
		defer f.s.lifecycleMu.Unlock()
		req := f.lockRequester()
		defer req.mu.Unlock()
		leases := f.leases()
		stacks := make([]byte, 1<<20)
		id := bytes.Fields(stacks[:runtime.Stack(stacks, false)])[1]
		creator := fmt.Appendf(nil, "created by context.(*afterFuncCtx).cancel.func1 in goroutine %s\n", id)
		requireEqual(t, cr.endAndRun(errImageRequestEnd), 1, "request context functions run after the retry")
		probe, canceled := make(chan struct{}), make(chan struct{})
		release := sync.OnceFunc(func() { close(probe) })
		defer release()
		probeCtx, cancelProbe := context.WithCancel(context.Background())
		context.AfterFunc(probeCtx, func() { close(canceled); <-probe })
		cancelProbe()
		requireChannelClosed(t, canceled, "probe AfterFunc started")
		for scan := range 1 << 16 {
			n := runtime.Stack(stacks, true)
			require(t, n < len(stacks), "goroutine stack dump truncated at %d bytes", n)
			count := bytes.Count(stacks[:n], creator)
			require(t, scan != 0 || count > 0, "first stack scan found %d AfterFunc goroutines", count)
			requireEqual(t, f.leases(), leases, "Service leases while the requester mutex is held")
			if count == 0 {
				return
			}
			release()
			runtime.Gosched()
		}
		t.Fatal("AfterFunc goroutines remained after 65536 stack scans")
	}()
	synctest.Wait()
}

type imageStopUnwindCase struct {
	name                 string
	roundCtx, atRD, pass bool
}

func testImageRetirementUnwinds(t *testing.T) {
	for _, tc := range []imageStopUnwindCase{
		{name: "request stop panic before write after expiry"},
		{name: "round stop panic before write after expiry", roundCtx: true},
		{name: "request stop panic before write at the round deadline", atRD: true},
		{name: "request stop panic in the next admission pass", pass: true},
		{name: "round stop panic in the next admission pass", roundCtx: true, pass: true},
	} {
		var serviceReleased func() bool
		if t.Run(tc.name, func(t *testing.T) { serviceReleased = testImageUnwindStop(t, tc) }) && serviceReleased != nil {
			require(t, serviceReleased(), "%s: Service reachable after the fixture closed and retired its instances", tc.name)
		}
	}
	t.Run("round end completes a retirement after a stop panic", testImageUnwindRoundEnd)
	t.Run("timer completes a retirement after a stop panic", inImageBubble(testImageUnwindTimerEnd))
}

func testImageUnwindStop(t *testing.T, tc imageStopUnwindCase) func() bool {
	f := newImageTestFixture(t, 2)
	limits := imageUnwindLimits(24*time.Hour, 48*time.Hour)
	end := f.clock.Now().Add(24*time.Hour + time.Nanosecond)
	if tc.atRD {
		limits.RoundLifetime = 24 * time.Hour
		end = end.Add(-time.Nanosecond)
	}
	c, nextCtx := newImageHookCtx(), newImageHookCtx()
	c.onStop = imageUnwinder(false)
	roundCtx, requestCtx := imageUnwindCtx(c, context.Background(), tc.roundCtx)
	round := f.roundCtx(t, roundCtx, limits, 0, 1)
	inst := f.unwindRetirement(t, round, requestCtx, end, tc.pass)
	f.requireRetirementUnwound(t, round, inst, c, tc.pass)
	next := round
	if tc.atRD {
		next = f.round(t, limits, 0, 1)
		f.refused(t, next, context.Background(), 1, 1, errImageAssignmentCurrent)
		f.clock.add(time.Nanosecond)
	}
	following := f.admitted(t, next, nextCtx, 1, 1, 1)
	f.requireEnd(t, inst, errImageExpired, "unwound instance after the next request")
	held, svc := weak.Make(inst), weak.Make(f.s)
	runtime.GC()
	require(t, held.Value() == nil, "unwound instance reachable through its context after retirement")
	runtime.KeepAlive(c)
	if !tc.atRD {
		f.requireUsage(t, round, 1, imageUsage(1, 1, 1, 1, 0), imageUsage(1, 1, 2, 2, 0), "after the second session admits the same start")
	}
	if !tc.pass {
		f.releaseUnwindWriteMu(t)
	}
	f.requireFault(t, 0, 0, "", "after the stop unwind")
	requireEqual(t, nextCtx.endAndRun(errImageRequestEnd), 1, "following request context functions")
	imageSpin(t, func() bool { ended, _ := f.ended(following); return ended }, "retirement of the following request")
	f.requireEnd(t, following, errImageRequestEnd, "following request after its context ends")
	requireReturned(t, lifecycleClose(f.s), "Close")
	return func() bool {
		runtime.GC()
		released := svc.Value() == nil
		runtime.KeepAlive(c)
		return released
	}
}

func (f *imageTestFixture) unwindRetirement(t *testing.T, round *ImageRound, ctx context.Context, end time.Time, pass bool) *imageInstance {
	t.Helper()
	if pass {
		inst := f.admitted(t, round, ctx, 0, 1, 1)
		f.clock.set(end)
		leases := f.leases()
		f.requireUnwound(t, f.goRecovered(round, context.WithoutCancel(ctx), 1, 2), false, leases)
		return inst
	}
	f.peers[0].writeMu.Lock()
	leases := f.leases()
	unwound := f.goRecovered(round, ctx, 0, 1)
	f.waitAdmitted(t, 0, 1, "request waiting for writeMu")
	inst := f.instance(1)
	f.clock.set(end)
	f.requireUnwound(t, unwound, false, leases)
	return inst
}

func (c *imageHookCtx) unwindFunctionCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.funcs)
}

func (f *imageTestFixture) requireRetirementUnwound(t *testing.T, round *ImageRound, inst *imageInstance, c *imageHookCtx, pass bool) {
	t.Helper()
	f.requireUnwindInstance(t, round, inst)
	requireEqual(t, f.lastID(0), uint64(1), "last request ID on the unwound session")
	if pass {
		requireEqual(t, f.lastID(1), uint64(0), "last request ID of the admission that unwound")
	}
	requireEqual(t, c.unwindFunctionCount(), 1, "registered functions after the stop call unwound")
}

func (f *imageTestFixture) releaseUnwindWriteMu(t *testing.T) {
	t.Helper()
	p := f.peers[0]
	if p.writeMu.TryLock() {
		p.writeMu.Unlock()
		t.Fatal("writeMu was released while the test held it")
	}
	p.writeMu.Unlock()
}

func testImageUnwindRoundEnd(t *testing.T) {
	f := newImageTestFixture(t, 1)
	c, roundCtx := newImageHookCtx(), newImageHookCtx()
	c.onStop = imageUnwinder(false)
	limits := imageUnwindLimits(24*time.Hour, 48*time.Hour)
	round := f.roundCtx(t, roundCtx, limits, 0)
	inst := f.unwindRetirement(t, round, c, f.clock.Now().Add(24*time.Hour+time.Nanosecond), false)
	f.requireRetirementUnwound(t, round, inst, c, false)
	requireEqual(t, roundCtx.endAndRun(errImageRoundEnd), 1, "round context functions")
	imageSpin(t, func() bool { retired, _ := f.ended(inst); return retired }, "retirement by the round context")
	f.requireUnwindApplierRetry(t, round, inst, limits, errImageRoundEnd)
}

func testImageUnwindTimerEnd(t *testing.T) {
	f := newImageTestFixture(t, 1)
	c := newImageHookCtx()
	c.onStop = imageUnwinder(false)
	limits := imageUnwindLimits(2*time.Second, 48*time.Hour)
	round := f.round(t, limits, 0)
	f.peers[0].writeMu.Lock()
	tick := 2*time.Second + time.Nanosecond
	f.clock.onReadFrom(".(*ImageRound).endBeforeWrite", func(now time.Time) time.Time { return now.Add(tick) })
	leases, started := f.leases(), time.Now()
	f.requireUnwound(t, f.goRecovered(round, c, 0, 1), false, leases)
	requireEqual(t, time.Since(started), time.Duration(0), "virtual time elapsed before the unwind report")
	inst := f.instance(1)
	f.requireRetirementUnwound(t, round, inst, c, false)
	time.Sleep(tick)
	synctest.Wait()
	f.requireUnwindApplierRetry(t, round, inst, limits, errImageExpired)
}

func (f *imageTestFixture) requireUnwindApplierRetry(t *testing.T, old *ImageRound, inst *imageInstance, limits ImageLimits, end error) {
	t.Helper()
	f.requireEnd(t, inst, end, "unwound instance after its end applier and before the retry")
	f.releaseUnwindWriteMu(t)
	next := f.round(t, limits, 0)
	f.admitted(t, next, t.Context(), 0, 1, 2)
	per, global := f.usage(old, 0)
	requireEqual(t, [2]uint64{per[unitCurrentAssignments], global[unitCurrentAssignments]}, [2]uint64{}, "old round current assignments on the session and globally after the retry")
	f.requireEnd(t, inst, end, "original instance after the same-start retry")
	f.requireFault(t, 0, 0, "", "after the stop unwind")
	requireReturned(t, lifecycleClose(f.s), "Close")
}

type imageFailedWriteUnwindCase struct {
	name         string
	goexit       bool
	skip, holder int
}

func testImageFailedWriteUnwinds(t *testing.T) {
	for _, tc := range []imageFailedWriteUnwindCase{
		{name: "error text panic after a failed payload write", skip: 1, holder: -1},
		{name: "error text Goexit after a failed payload write", goexit: true, skip: 1, holder: -1},
		{name: "error text panic after a failed header write", holder: -1},
		{name: "error text panic with bytes held on another session", skip: 1, holder: 1},
	} {
		t.Run(tc.name, func(t *testing.T) { testImageUnwindAfterFailedWrite(t, tc) })
	}
	for _, tc := range imageRefusalCases("panics", "exits") {
		t.Run(tc.name(), inImageBubble(func(t *testing.T) { testImageRefusalAfterFailedWrite(t, tc) }))
	}
	for _, tc := range []imageRetirementUnwindCase{
		{"panic in the body retirement after a connection error", false, 0, nil},
		{"Goexit in the body retirement after a connection error", true, 0, nil},
		{"panic in the body retirement after a broken pipe", false, 0, syscall.EPIPE},
		{"Goexit in the body retirement after a broken pipe", true, 0, syscall.EPIPE},
		{"panic in the body retirement after a frame refused before the connection", false, 119, nil},
		{"Goexit in the body retirement after a frame refused before the connection", true, 119, nil},
	} {
		t.Run(tc.name, func(t *testing.T) { testImageRetirementUnwindAfterFrameError(t, tc) })
	}
	t.Run("panic in the body retirement after a retired request's failed write", inImageBubble(func(t *testing.T) { testImageRetiredInstanceUnwindAfterFrameError(t, false) }))
	t.Run("Goexit in the body retirement after a retired probe's failed write", inImageBubble(func(t *testing.T) { testImageRetiredInstanceUnwindAfterFrameError(t, true) }))
	for _, at := range []struct {
		name            string
		deadline, write int // the 1-based connection call that unwinds
	}{{"header write", 0, 1}, {"payload write", 0, 2}, {"write deadline after the header", 2, 0}, {"first write deadline", 1, 0}} {
		for _, goexit := range []bool{false, true} {
			t.Run(map[bool]string{false: "panic in the ", true: "Goexit in the "}[goexit]+at.name+" and in the body retirement", func(t *testing.T) { testImageDoubleUnwindAtWrite(t, at.deadline, at.write, goexit) })
		}
	}
	t.Run("panic in the body retirement, then panic in the error text read", func(t *testing.T) { testImageDoubleUnwind(t, false) })
	t.Run("panic in the body retirement, then Goexit in the error text read", func(t *testing.T) { testImageDoubleUnwind(t, true) })
	t.Run("pending bytes released before the failed write's error is recorded", func(t *testing.T) { testImagePendingBeforeLastError(t, false, false) })
	for _, unwinds := range []bool{false, true} {
		t.Run(map[bool]string{false: "pending bytes of a request ended during its write released before the error is recorded", true: "pending bytes of a request ended during its write released before the error text read panics"}[unwinds], inImageBubble(func(t *testing.T) { testImagePendingBeforeLastError(t, true, unwinds) }))
	}
	t.Run("Receive parked on the start of a request whose write fails", inImageBubble(func(t *testing.T) {
		f, round := newImageRound(t, 1, 0)
		earlier := f.admitted(t, round, t.Context(), 0, 2, 1)
		stall, pending := f.stalledRequest(t, round, t.Context(), 0, 1)
		releaseStall := sync.OnceFunc(func() { stall.release <- syscall.EPIPE })
		defer releaseStall()
		parked := goTakeImage(round, t.Context(), 1)
		synctest.Wait()
		requireImageWaiting(t, parked, "Receive on the start of the request inside its write")
		inClose, held := make(chan struct{}), make(chan struct{})
		releaseClose := sync.OnceFunc(func() { close(held) })
		defer releaseClose() // a failed check must not leave the request inside its close
		f.onClose(0, func() { close(inClose); <-held })
		releaseStall()
		requireChannelClosed(t, inClose, "close by the failed request")
		synctest.Wait()
		requireImmediateImage(t, &parked, imageResult{err: errImageNoAssignment}, "Receive parked on the failed request's start, with the request's close held")
		requireImageWaiting(t, pending, "failed request with its close held")
		req := f.lockRequester()
		indexed := f.peers[0].imageSession.currentByID[1]
		req.mu.Unlock()
		require(t, indexed == earlier && f.instance(2) == earlier, "earlier assignment with the failed request's close held: indexed by ID=%v current=%v, want both", indexed == earlier, f.instance(2) == earlier)
		releaseClose()
		requireImageResult(t, awaitImageResult(t, pending, "request whose write fails"), 2, 1, syscall.EPIPE, "request whose write fails")
		requireImageResult(t, f.request(round, t.Context(), 0, 3), 3, 3, net.ErrClosed, "next request on the session of the failed write")
		f.requireAttemptKept(t, round, 0, 3)
		requireImageAbsent(t, round, t.Context(), 1, errImageNoAssignment)
		requireEqual(t, f.conns[0].socketCalls(), [3]int{3, 3, 1}, "write deadlines, writes and closes of the earlier request, the failed write and the refused next request")
	}))
}

// imageTextHookError runs hook whenever its text is read.
type imageTextHookError struct{ hook func() }

func (e *imageTextHookError) Error() string { e.hook(); return "image test write failure" }

func testImagePendingBeforeLastError(t *testing.T, endDuringWrite, unwinds bool) {
	f, limits := newImageTestFixture(t, 2), imageTestLimits(24*time.Hour, 48*time.Hour)
	limits.Global.PendingNetworkBytes = 120
	round, live := f.round(t, limits, 0, 1), t.Context()
	f.peers[0].setLastError(imageEarlierDiagnostic)
	gone, cancel := context.WithCancel(live)
	cancel()
	inError, taken, heldInError, reads := imageResult{err: errImageNoResult}, imageResult{err: errImageNoResult}, "not probed", 0
	writeErr := &imageTextHookError{func() {
		if reads++; reads > 1 {
			return
		}
		heldInError = heldLocks(f.peers[0])
		if !strings.Contains(heldInError, "image requester") {
			inError = requestWithin(lifecycleWatchdog/2, round, live, f.ids[1], 2, imageTestByteLimit)
			if endDuringWrite {
				taken = takeImage(round, gone, 1)
			}
		}
		if unwinds {
			panic(imageUnwindSentinel)
		}
	}}
	var got any
	if endDuringWrite {
		ctx, stall := newImageHookCtx(), f.wires[0].armStallAfter(0)
		release := sync.OnceFunc(func() { stall.release <- writeErr })
		defer release()
		pending := f.goRecovered(round, ctx, 0, 1)
		requireChannelClosed(t, stall.entered, "write of the request")
		inst := f.instance(1)
		requireEqual(t, ctx.endAndRun(errImageRequestEnd), 1, "request context functions")
		f.waitRetired(t, inst, errImageRequestEnd, "end applied during the write")
		release()
		got = awaitImageResult(t, pending, "request ended during its write")
	} else {
		f.wires[0].armStallAfter(0).release <- writeErr
		got = f.request(round, live, 0, 1)
	}
	requireImageResult(t, f.request(round, live, 0, 3), 2, 3, net.ErrClosed, "next request on the session of the failed write")
	f.requireAttemptKept(t, round, 0, 3)
	calls := f.conns[0].socketCalls()
	require(t, calls == [3]int{1, 1, 1} && heldInError == "" && reads == 1, "calls=%v held=%q reads=%d, want [1 1 1], empty, 1", calls, heldInError, reads)
	requireImageResult(t, inError, 1, 2, nil, "request on the other session while the failed write's error is recorded")
	f.requireFrames(t, 1, "request on the other session while the failed write's error is recorded", expectedImageQuery(1, 2))
	wantFault := "image test write failure"
	switch {
	case !endDuringWrite:
		requireEqual(t, got, any(imageResult{expectedImageQuery(1, 1), writeErr}), "failed write")
	case unwinds:
		requireEqual(t, taken, imageResult{err: context.Canceled}, "Receive while error text is read")
		requireImageUnwindValue(t, got, false)
		requireImageAbsent(t, round, gone, 1, errImageNoAssignment)
		wantFault = imageEarlierDiagnostic
	default:
		requireEqual(t, taken, imageResult{err: context.Canceled}, "Receive while error text is read")
		requireEqual(t, got, any(imageResult{q: expectedImageQuery(1, 1)}), "request ended during its write")
		requireImageTake(t, round, gone, 1, expectedImageQuery(1, 1), errImageRequestEnd, "end of the request after its sender returned")
		requireImageAbsent(t, round, gone, 1, errImageNoAssignment)
	}
	f.requireFault(t, 0, 1, wantFault, "after the failed write")
	requireReturned(t, lifecycleClose(f.s), "Close")
}

type imageRetirementUnwindCase struct {
	name   string
	goexit bool
	cap    uint32
	cause  error
}

// testImageRetirementUnwindAfterFrameError unwinds body retirement after a connection or cap frame error.
func testImageRetirementUnwindAfterFrameError(t *testing.T, tc imageRetirementUnwindCase) {
	f := newBodyTestFixture(t, 0, 0)
	f.round(t, bodyTestLimits(), 0)
	round, wantText, wantCalls, cfg := f.imageTestFixture.round(t, imageTestLimits(), 0, 1), "message exceeds cap", [3]int{0, 0, 1}, &f.s.cfg.PeerRuntimeConfig
	usual, writeErr, atText, reads := cfg.MaxMessageSize, tc.cause, "error text not read", 0
	switch {
	case tc.cap != 0:
		cfg.MaxMessageSize = tc.cap
	case writeErr != nil:
		wantText = writeErr.Error()
	default:
		wantText = "image test write failure"
		writeErr = &imageTextHookError{func() {
			if reads++; reads > 1 {
				return
			}
			if held := heldLocks(f.peers[0]); held != "" {
				atText = "held: " + held
				return
			}
			snapshot, req := f.unwindCloseSnapshot(round, false), f.s.imageRequester
			if snapshot.err != nil || !req.mu.TryLock() {
				atText = "requester or state mutex held"
				return
			}
			atText = fmt.Sprintf("current=%v indexed=%d pending=%v", currentLocked(req, imageTestAnchor, 1) != nil, len(f.peers[0].imageSession.currentByID), snapshot.pending)
			req.mu.Unlock()
		}}
	}
	if writeErr != nil {
		wantCalls = [3]int{1, 1, 1}
		f.wires[0].armStallAfter(0).release <- writeErr
	}
	var inst *imageInstance
	f.clock.onReadFrom(".(*Service).sampleBodyCutoff", func(time.Time) time.Time { // runs on the request's goroutine: it takes no t
		if req := f.s.imageRequester; req.mu.TryLock() { // a held requester mutex leaves inst nil
			inst = currentLocked(req, imageTestAnchor, 1)
			req.mu.Unlock()
		}
		imageUnwinder(tc.goexit)()
		return time.Time{}
	})
	atClose, leases := make(chan imageUnwindClose, 1), f.leases()
	f.onClose(0, func() { atClose <- f.unwindCloseSnapshot(round, true) })
	reqCtx, cancelReq := context.WithCancel(t.Context())
	first, reqDone := (<-chan any)(nil), (<-chan imageResult)(nil)
	defer func() {
		cancelReq()
		f.clock.onNextRead(nil)
		okFirst, okNext := first == nil, reqDone == nil
		if !okFirst {
			_, okFirst = receiveWithin(first, lifecycleWatchdog)
		}
		if !okNext {
			_, okNext = receiveWithin(reqDone, lifecycleWatchdog)
		}
		if okFirst && okNext {
			cfg.MaxMessageSize = usual
		}
	}()
	first = f.goRecovered(round, reqCtx, 0, 1)
	requireImageUnwindReport(t, first, tc.goexit)
	first = nil
	f.requireAttemptKept(t, round, 0, 1)
	reqDone = f.goRequest(round, reqCtx, 0, 2)
	next := awaitImageResult(t, reqDone, "next request")
	reqDone = nil
	cfg.MaxMessageSize = usual
	if writeErr != nil {
		requireImageResult(t, next, 2, 2, net.ErrClosed, "request after the connection error")
		require(t, tc.cause != nil || (reads == 1 && atText == "current=false indexed=0 pending=[0 0]"), "failed write's error text reads %d, registration and pending bytes when its error text is read: %s", reads, atText)
	} else {
		wantCalls[2] = 2
		require(t, next.q == expectedImageQuery(2, 2) && next.err != nil && next.err.Error() == wantText, "request after the frame refused before the connection: %+v, want the second query and %q", next, wantText)
	}
	require(t, f.leases() == leases && f.conns[0].socketCalls() == wantCalls && bodyMutexFree(&f.peers[0].writeMu), "after retirement unwind: leases=%d calls=%v", f.leases(), f.conns[0].socketCalls())
	f.requireRequesterFree(t)
	f.requireFault(t, 0, wantCalls[2], wantText, "after the next request")
	requireEqual(t, awaitImageResult(t, atClose, "close by the failed write"), imageUnwindClose{leases: leases + 1, lastError: wantText}, "close snapshot")
	retired, end := f.ended(inst)
	req := f.lockRequester()
	_, indexed := f.peers[0].imageSession.currentByID[1]
	req.mu.Unlock()
	if writeErr != nil {
		requireEqual(t, end, writeErr, "unwind end error")
	}
	require(t, retired && end != nil && end.Error() == wantText && f.instance(1) == nil && !indexed, "failed write instance: retired=%v end=%v current=%v indexed=%v", retired, end, f.instance(1) != nil, indexed)
	requireImageAbsent(t, round, t.Context(), 1, errImageNoAssignment)
	f.admitted(t, round, t.Context(), 1, 1, 1)
}

// testImageRetiredInstanceUnwindAfterFrameError retires an assignment while its Write stalls, fails it and unwinds body retirement.
func testImageRetiredInstanceUnwindAfterFrameError(t *testing.T, probe bool) {
	f := newBodyTestFixture(t, 0, 0)
	f.s.cfg.EnableImageRequester = true
	f.round(t, bodyTestLimits(), 0)
	rf, ctx, hash, round, wantEnd, q := &imageReplyFixture{imageTestFixture: &f.imageTestFixture}, newImageHookCtx(), [32]byte{0x63}, (*ImageRound)(nil), error(errImageRequestEnd), expectedImageQuery(1, 1)
	if probe {
		limits := imageReplyLimits()
		limits.Global.HolderBytes = 128
		round, wantEnd, q = rf.beginReplyRound(t.Context(), replyEmptyAnchor, limits, true), nil, imageReplyQuery(replyEmptyAnchor, 1, 1, replyLimit)
	} else {
		round = f.imageTestFixture.round(t, imageTestLimits(), 0, 1)
	}
	req, inst, p, leases := f.s.imageRequester, (*imageInstance)(nil), f.peers[0], f.leases()
	reads, bodyRetired, heldInError, inTextRetired, inTextUsage, inTextEnd := 0, false, "not probed", false, [2][2]uint64{{^uint64(0), ^uint64(0)}, {^uint64(0), ^uint64(0)}}, errImageNoResult
	writeErr := &imageTextHookError{func() {
		if reads++; reads > 1 {
			return
		}
		if heldInError = heldLocks(p); strings.Contains(heldInError, "image requester") {
			return
		}
		req.mu.Lock()
		defer req.mu.Unlock()
		per := round.usageFor(p.imageSession)
		inTextUsage = [2][2]uint64{{per[unitPendingNetworkBytes], round.global[unitPendingNetworkBytes]}, {per[unitCurrentAssignments], round.global[unitCurrentAssignments]}}
		if inst != nil {
			inTextRetired, inTextEnd = inst.retired, inst.end
		}
	}}
	stall, done := f.wires[0].armStallAfter(0), (<-chan any)(nil)
	release := sync.OnceFunc(func() { stall.release <- writeErr })
	defer func() { joinChannel(done) }()
	defer release()
	if probe {
		done = goUnwound(func() error {
			_, err := round.Probe(t.Context(), f.ids[0], q.StartKey, q.ByteLimit, hash)
			return err
		})
	} else {
		done = f.goRecovered(round, ctx, 0, 1)
	}
	requireChannelClosed(t, stall.entered, "write of the retired assignment")
	inst = replyCurrentInstance(rf, round, q)
	if probe {
		must(t, p.handleOptionalImageReply(message{Command: replyChunk, Payload: replyChunkBytes(q, nil, nil, nil, nil)}), "verified probe reply")
		f.lockRequester()
		retired, end, stagedHeld := inst.retired, inst.end, [2]uint64{round.usageFor(p.imageSession)[unitHolderBytes], round.global[unitHolderBytes]}
		req.mu.Unlock()
		require(t, retired && end == nil && stagedHeld == [2]uint64{128, 128}, "probe after its verified reply: retired=%v end=%v holder=%v, want retired, nil end, [128 128]", retired, end, stagedHeld)
	} else {
		requireEqual(t, ctx.endAndRun(errImageRequestEnd), 1, "request context functions")
		f.waitRetired(t, inst, errImageRequestEnd, "end applied during the write")
	}
	f.clock.onReadFrom(".(*Service).sampleBodyCutoff", func(time.Time) time.Time { bodyRetired = true; imageUnwinder(probe)(); return time.Time{} })
	release()
	requireImageUnwindReport(t, done, probe)
	done = nil
	requireImageAbsent(t, round, t.Context(), 1, errImageNoAssignment)
	q2, qOther := imageReplyQuery(round.anchor, 2, 2, q.ByteLimit), imageReplyQuery(round.anchor, 1, 1, q.ByteLimit)
	requireEqual(t, imageReplyCallWithin(round, t.Context(), f.ids[0], q2, hash), imageResult{q2, net.ErrClosed}, "next call on the failed session")
	requireEqual(t, imageReplyCallWithin(round, t.Context(), f.ids[0], q2, hash), imageResult{err: errImageAttempted}, "refused start repeated on the failed session")
	requireEqual(t, f.conns[0].socketCalls(), [3]int{1, 1, 1}, "write deadlines, writes and closes of the failed write and the refused next call")
	requireEqual(t, imageReplyCallWithin(round, t.Context(), f.ids[1], qOther, hash), imageResult{qOther, nil}, "next call on the other session")
	replyCurrentInstance(rf, round, qOther)
	f.requireRequesterFree(t)
	f.requireLocksFree(t)
	f.lockRequester()
	retired, end, held, tok := inst.retired, inst.end, [2]uint64{round.usageFor(p.imageSession)[unitHolderBytes], round.global[unitHolderBytes]}, round.qualified[imageQualificationKey{session: p.imageSession, bodyHash: hash}]
	req.mu.Unlock()
	require(t, retired && bodyRetired && reads == 1 && heldInError == "" && inTextRetired && (!probe || held == [2]uint64{} && tok == nil) && inTextUsage == [2][2]uint64{} && [2]error{inTextEnd, end} == [2]error{wantEnd, wantEnd} && f.leases() == leases, "retired=%v body=%v reads=%d heldInError=%q inTextRetired=%v held=%v tok=%v usage=%v ends=[%v %v] leases=%d", retired, bodyRetired, reads, heldInError, inTextRetired, held, tok, inTextUsage, inTextEnd, end, f.leases())
	f.requireFault(t, 0, 1, "image test write failure", "after the unwind")
}

func testImageUnwindAfterFailedWrite(t *testing.T, tc imageFailedWriteUnwindCase) {
	f, limits := newImageTestFixture(t, 2), imageUnwindLimits(24*time.Hour, 48*time.Hour)
	if tc.holder >= 0 {
		limits = imageTestLimits(24*time.Hour, 48*time.Hour)
		limits.Global.PendingNetworkBytes = 240
	}
	round := f.round(t, limits, 0, 1)
	f.peers[0].setLastError(imageEarlierDiagnostic)
	leases := f.leases()
	stall := f.wires[0].armStallAfter(tc.skip)
	unwound := f.goRecovered(round, t.Context(), 0, 1)
	requireChannelClosed(t, stall.entered, "failed write of the unwinding request")
	inst := f.instance(1)
	done := make(chan struct{})
	defer close(done)
	var stallB *imageStall
	var heldB <-chan imageResult
	if tc.holder >= 0 {
		stallB = f.wires[tc.holder].armStallAfter(0)
		heldB = f.goRequest(round, t.Context(), tc.holder, 2)
		f.waitAdmitted(t, tc.holder, uint64(2-tc.holder), "second holder")
		requireChannelClosed(t, stallB.entered, "write of the second holder")
	}
	observedClose, heldInError, read := f.observeUnwindClose(round, done), "not probed", atomic.Bool{}
	writeErr := &imageTextHookError{func() {
		if !read.Swap(true) {
			heldInError = heldLocks(f.peers[0])
			imageUnwinder(tc.goexit)()
		}
	}}
	stall.release <- writeErr
	report := awaitImageResult(t, unwound, "unwinding request")
	var closeObserved bool
	select {
	case snapshot := <-observedClose:
		requireUnwindCloseSnapshot(t, snapshot, tc.holder, leases)
		closeObserved = true
	default:
	}
	requireImageUnwindValue(t, report, tc.goexit)
	requireImageResult(t, f.request(round, t.Context(), 0, 5), 2, 5, net.ErrClosed, "next request on the failed session")
	f.requireAttemptKept(t, round, 0, 5)
	wantLeases, calls, gotLeases := leases+uint64(map[bool]int{true: 1}[tc.holder >= 0]), f.conns[0].socketCalls(), f.leases()
	require(t, calls == [3]int{1 + tc.skip, 1 + tc.skip, 1} && heldInError == "" && gotLeases == wantLeases, "after failed write unwind: calls=%v held=%q leases=%d (want %d)", calls, heldInError, gotLeases, wantLeases)
	f.requireRequesterFree(t)
	requireUnwindWritePrefix(t, f.wires[0], tc.skip*imageUnwindHeaderBytes)
	f.requireFailedUnwindClose(t, closeObserved)
	requireImageAbsent(t, round, t.Context(), 1, errImageNoAssignment)
	f.finishFailedWriteUnwind(t, round, inst, writeErr, tc.holder, stallB, heldB)
	requireReturned(t, lifecycleClose(f.s), "Close")
}

type imageUnwindClose struct {
	pending   [2]uint64
	leases    uint64
	lastError string
	err       error
}

func (f *imageTestFixture) observeUnwindClose(round *ImageRound, done <-chan struct{}) <-chan imageUnwindClose {
	observed := make(chan imageUnwindClose, 1)
	f.onClose(0, func() {
		select {
		case <-done:
			return
		default:
		}
		observed <- f.unwindCloseSnapshot(round, true)
	})
	return observed
}

func (f *imageTestFixture) unwindCloseSnapshot(round *ImageRound, checkWriter bool) imageUnwindClose {
	req, p := f.s.imageRequester, f.peers[0]
	if !req.mu.TryLock() {
		return imageUnwindClose{err: errors.New("requester mutex held in the close hook")}
	}
	got := imageUnwindClose{leases: f.leases()}
	got.pending[1] = round.global[unitPendingNetworkBytes]
	if per := round.perPeer[p.imageSession]; per != nil {
		got.pending[0] = per[unitPendingNetworkBytes]
	}
	req.mu.Unlock()
	if !p.stateMu.TryLock() {
		return imageUnwindClose{err: errors.New("peer state mutex held in the close hook")}
	}
	got.lastError = p.state.LastError
	p.stateMu.Unlock()
	if checkWriter && !bodyMutexFree(&p.writeMu) {
		got.err = errors.New("writer mutex held in the close hook")
	}
	return got
}

func requireUnwindCloseSnapshot(t *testing.T, got imageUnwindClose, holder int, leases uint64) {
	t.Helper()
	must(t, got.err, "snapshot in the close hook")
	want := imageUnwindClose{leases: leases + 1, lastError: imageEarlierDiagnostic}
	if holder >= 0 {
		want.pending[1], want.leases = 120, want.leases+1
	}
	requireEqual(t, got, want, "close hook snapshot")
}

func (f *imageTestFixture) requireFailedUnwindClose(t *testing.T, closeObserved bool) {
	t.Helper()
	f.requireFault(t, 0, 1, imageEarlierDiagnostic, "after the failed write unwind")
	require(t, closeObserved && bodyMutexFree(&f.peers[0].writeMu) && f.lastID(0) == 2, "closeObserved=%v writeMuFree=%v lastID=%d, want true, true, 2", closeObserved, bodyMutexFree(&f.peers[0].writeMu), f.lastID(0))
}

func (f *imageTestFixture) finishFailedWriteUnwind(t *testing.T, round *ImageRound, inst *imageInstance, writeErr error, holder int, stallB *imageStall, heldB <-chan imageResult) {
	t.Helper()
	nextID := uint64(1)
	if holder == 1 {
		nextC := f.goRequest(round, t.Context(), 1, 3)
		f.waitAdmitted(t, 1, 2, "request at the global limit")
		f.refused(t, round, t.Context(), 1, 4, errImageLimit)
		stallB.release <- nil
		requireImageResult(t, awaitImageResult(t, heldB, "second holder"), 1, 2, nil, "second holder")
		requireImageResult(t, awaitImageResult(t, nextC, "request at the global limit"), 2, 3, nil, "request at the global limit")
		f.requireFrames(t, 1, "requests after the failed write unwound", expectedImageQuery(1, 2), expectedImageQuery(2, 3))
		nextID = 3
	}
	f.admitted(t, round, t.Context(), 1, 1, nextID)
	f.requireEnd(t, inst, writeErr, "failed write instance after the next admission")
}

// imageRefusalCase configures a request refused on the session of another request's failed write.
type imageRefusalCase struct {
	skip         int
	text         string
	refusalFirst bool
}

func imageRefusalCases(texts ...string) (cases []imageRefusalCase) {
	for _, text := range texts {
		for skip := range 2 {
			cases = append(cases, imageRefusalCase{skip, text, false}, imageRefusalCase{skip, text, true})
		}
	}
	return cases
}

func (tc imageRefusalCase) name() string {
	return fmt.Sprintf("error text %s after a write failed at %d bytes, refusal first %v", tc.text, tc.skip*imageUnwindHeaderBytes, tc.refusalFirst)
}

type imageRefusalClose struct {
	imageUnwindClose
	held    [2]bool
	calls   [3]int
	receive error
}

func testImageRefusalAfterFailedWrite(t *testing.T, tc imageRefusalCase) {
	f := newImageTestFixture(t, 2)
	round := f.round(t, imageTestLimits(24*time.Hour, 48*time.Hour), 0, 1)
	p, conn, leases := f.peers[0], f.conns[0], f.leases()
	p.setLastError(imageEarlierDiagnostic)
	wantLast, textProbe, read := map[bool]string{false: imageEarlierDiagnostic, true: "image test write failure"}[tc.text == "returns"], make(chan [2]bool, 1), atomic.Bool{}
	var gateMu sync.Mutex
	aborted, probeHeld, stall, closeSnap, closeGate := false, false, f.wires[0].armStallAfter(tc.skip), make(chan imageRefusalClose, 1), make(chan struct{})
	writeErr := &imageTextHookError{func() {
		if read.Swap(true) {
			return
		}
		gateMu.Lock()
		locked := !aborted && p.writeMu.TryLock()
		probeHeld = locked
		refusedBit := locked && p.directWriteTerminal
		gateMu.Unlock()
		textProbe <- [2]bool{locked, refusedBit}
		if tc.text != "returns" {
			imageUnwinder(tc.text == "exits")()
		}
	}}
	releaseStall, releaseClose := sync.OnceFunc(func() { stall.release <- writeErr }), sync.OnceFunc(func() { close(closeGate) })
	releaseProbe := func() {
		gateMu.Lock()
		held := probeHeld
		probeHeld = false
		gateMu.Unlock()
		if held {
			p.writeMu.Unlock()
		}
	}
	reqCtx, cancelReq := context.WithCancel(t.Context())
	waitCtx, cancelWait := context.WithCancel(t.Context())
	failed, refused, waiter := f.goRecovered(round, reqCtx, 0, 1), (<-chan imageResult)(nil), (<-chan imageResult)(nil)
	defer func() {
		gateMu.Lock()
		aborted = true
		gateMu.Unlock()
		cancelWait()
		cancelReq()
		f.clock.onNextRead(nil)
		releaseStall()
		releaseClose()
		releaseProbe()
		joinChannel(failed)
		releaseProbe()
		joinChannel(refused)
		joinChannel(waiter)
	}()
	requireChannelClosed(t, stall.entered, "write of the first request")
	parked := f.clock.readFrom(".(*ImageRound).endBeforeWrite")
	refused = f.goRequest(round, reqCtx, 0, 2)
	requireChannelClosed(t, parked, "pre-write clock read of the second request")
	f.waitAdmitted(t, 0, 2, "second request")
	synctest.Wait()
	instA, instB, accepted := f.instance(1), f.instance(2), tc.skip*imageUnwindHeaderBytes
	observe := func(label string, pending [2]uint64, wantLeases uint64, calls [3]int) {
		t.Helper()
		per, global := f.usage(round, 0)
		got := [2]uint64{per[unitPendingNetworkBytes], global[unitPendingNetworkBytes]}
		require(t, got == pending && f.leases() == wantLeases && conn.socketCalls() == calls && len(f.wires[0].bytes()) == accepted, "%s: pending bytes per peer and global %v, leases %d, write deadlines, writes and closes %v, accepted bytes %d; want %v, %d, %v, %d", label, got, f.leases(), conn.socketCalls(), len(f.wires[0].bytes()), pending, wantLeases, calls, accepted)
	}
	requireParked := func(label string) {
		t.Helper()
		select {
		case got := <-refused:
			refused = nil
			t.Fatalf("%s: second request returned %+v with writeMu held", label, got)
		default:
		}
	}
	reportFailed := func() {
		t.Helper()
		got := awaitImageResult(t, failed, "first request")
		failed = nil
		if tc.text == "returns" {
			requireEqual(t, got, any(imageResult{expectedImageQuery(1, 1), writeErr}), "first request result")
			return
		}
		requireImageUnwindValue(t, got, tc.text == "exits")
	}
	requireParked("inside the first request's write")
	observe("inside the first request's write", [2]uint64{240, 240}, leases+2, [3]int{1 + tc.skip, 1 + tc.skip, 0})
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	var closing atomic.Bool
	conn.mu.Lock()
	conn.closeHook = func() {
		if closing.Swap(true) {
			return
		}
		got := imageRefusalClose{imageUnwindClose: f.unwindCloseSnapshot(round, false), calls: conn.socketCalls()}
		if got.err == nil {
			if req := f.s.imageRequester; req.mu.TryLock() {
				got.held = [2]bool{instA.pendingHeld, instB.pendingHeld}
				req.mu.Unlock()
			}
			_, got.receive = round.Receive(ended, imageStart(1))
		}
		closeSnap <- got
		if tc.refusalFirst {
			<-closeGate
		}
	}
	conn.mu.Unlock()
	releaseStall()
	probe := awaitImageResult(t, textProbe, "first read of the failed write's error text")
	require(t, probe == [2]bool{true, true}, "first read of the failed write's error text: writeMu acquired=%v refusal published=%v, want both", probe[0], probe[1])
	closed, atClose := [3]int{1 + tc.skip, 1 + tc.skip, 1}, awaitImageResult(t, closeSnap, "first Close of the failed write")
	wantClose := imageRefusalClose{imageUnwindClose{pending: [2]uint64{120, 120}, leases: leases + 2, lastError: wantLast}, [2]bool{false, true}, closed, errImageNoAssignment}
	require(t, atClose == wantClose, "first Close of the failed write: %+v, want %+v", atClose, wantClose)
	running := uint64(2)
	if !tc.refusalFirst {
		running = 1
		reportFailed()
	}
	observe("with writeMu held after the first Close", [2]uint64{120, 120}, leases+running, closed)
	waiter = goTakeImage(round, waitCtx, 2)
	synctest.Wait()
	requireImageWaiting(t, waiter, "Receive on the second request")
	again, timer := f.clock.readFrom(".(*ImageRound).endBeforeWrite"), time.NewTimer(lifecycleWatchdog)
	defer timer.Stop()
	select {
	case <-again:
	case got := <-refused:
		refused = nil
		t.Fatalf("second request returned %+v before it read the clock while waiting for writeMu", got)
	case <-timer.C:
		t.Fatalf("second request did not read the clock while waiting for writeMu within %s", lifecycleWatchdog)
	}
	synctest.Wait()
	requireParked("after the refusal was published")
	observe("after the refusal was published", [2]uint64{120, 120}, leases+running, closed)
	releaseProbe()
	gotRefused := awaitImageResult(t, refused, "second request")
	refused = nil
	requireImageResult(t, gotRefused, 2, 2, net.ErrClosed, "second request after writeMu was released")
	synctest.Wait()
	requireImmediateImage(t, &waiter, imageResult{err: errImageNoAssignment}, "Receive that waited on the refused request")
	f.requireAttemptKept(t, round, 0, 2)
	if tc.refusalFirst {
		select {
		case got := <-failed:
			failed = nil
			t.Fatalf("first request reported %v while its Close was blocked", got)
		default:
		}
		observe("after the refusal with the first Close blocked", [2]uint64{}, leases+1, closed)
		releaseClose()
		reportFailed()
	}
	observe("after both requests", [2]uint64{}, leases, closed)
	f.requireFault(t, 0, 1, wantLast, "after both requests")
	requireUnwindWritePrefix(t, f.wires[0], accepted)
	f.requireEnd(t, instB, net.ErrClosed, "refused request")
	requireImageAbsent(t, round, t.Context(), 2, errImageNoAssignment)
	requireImageAbsent(t, round, t.Context(), 1, errImageNoAssignment)
	f.requireEnd(t, instA, writeErr, "failed write")
	req := f.lockRequester()
	phase, byID := instB.sendPhase, len(p.imageSession.currentByID)
	req.mu.Unlock()
	require(t, f.lastID(0) == 2 && phase == imageBeforeWrite && byID == 0, "after both: lastID=%d phase=%d byID=%d, want 2, before write, 0", f.lastID(0), phase, byID)
	f.requireUsage(t, round, 0, imageUsage(0, 2, 2, 2, 0), imageUsage(0, 2, 2, 2, 0), "after both requests")
	f.admitted(t, round, t.Context(), 1, 1, 1)
	f.requireFrames(t, 1, "request for the failed write's start on the other session", expectedImageQuery(1, 1))
	requireReturned(t, lifecycleClose(f.s), "Close")
}

const imageDiagnosticSentinel = "image test diagnostic unwind"

// testImageDoubleUnwind panics in body retirement after a failed write and unwinds again in the error text read.
func testImageDoubleUnwind(t *testing.T, textGoexit bool) {
	f := newBodyTestFixture(t, 0, 0)
	f.round(t, bodyTestLimits(), 0)
	round := f.imageTestFixture.round(t, imageTestLimits(), 0, 1)
	f.peers[0].setLastError("prior diagnostic")
	reads, retired, heldAtText := 0, false, "not probed"
	writeErr := &imageTextHookError{func() {
		reads++
		heldAtText = heldLocks(f.peers[0])
		map[bool]func(){false: func() { panic(imageDiagnosticSentinel) }, true: runtime.Goexit}[textGoexit]()
	}}
	f.wires[0].armStallAfter(0).release <- writeErr
	f.clock.onReadFrom(".(*Service).sampleBodyCutoff", func(time.Time) time.Time { retired = true; panic(imageUnwindSentinel) })
	atClose, leases := make(chan imageUnwindClose, 1), f.leases()
	f.onClose(0, func() { atClose <- f.unwindCloseSnapshot(round, true) })
	report, want := awaitImageResult(t, f.goRecovered(round, t.Context(), 0, 1), "request whose write failed"), map[bool]any{false: imageDiagnosticSentinel, true: imageGoexit}[textGoexit]
	requireEqual(t, report, want, "unwind seen by the request's caller")
	requireImageResult(t, f.request(round, t.Context(), 0, 2), 2, 2, net.ErrClosed, "request after the double unwind")
	f.requireAttemptKept(t, round, 0, 2)
	gotLeases, calls, free := f.leases(), f.conns[0].socketCalls(), bodyMutexFree(&f.peers[0].writeMu)
	require(t, retired && reads == 1 && heldAtText == "" && gotLeases == leases && calls == [3]int{1, 1, 1} && free, "double unwind: retired=%v reads=%d held=%q leases=%d calls=%v free=%v", retired, reads, heldAtText, gotLeases, calls, free)
	requireEqual(t, awaitImageResult(t, atClose, "close by the failed write"), imageUnwindClose{leases: leases + 1, lastError: "prior diagnostic"}, "pending bytes, Service leases and last error in the close by the failed write")
	f.requireFault(t, 0, 1, "prior diagnostic", "after the next request")
	requireImageAbsent(t, round, t.Context(), 1, errImageNoAssignment)
	f.admitted(t, round, t.Context(), 1, 1, 1)
}

// testImageDoubleUnwindAtWrite unwinds a frame write with no frame error and unwinds body retirement the same way.
func testImageDoubleUnwindAtWrite(t *testing.T, deadline, write int, goexit bool) {
	f := newBodyTestFixture(t, 0, 0)
	f.round(t, bodyTestLimits(), 0)
	round := f.imageTestFixture.round(t, imageUnwindLimits(), 0, 1)
	f.peers[0].setLastError("prior diagnostic")
	conn, wire, first := f.conns[0], f.wires[0], map[bool]func(){false: func() { panic("frame write unwind") }, true: runtime.Goexit}[goexit]
	conn.deadlineHook = onDeadlineCall(deadline, func() error { first(); return nil })
	if write != 0 {
		wire.mu.Lock()
		wire.panicNext, wire.panicSkip = map[bool]any{false: "frame write unwind", true: imageWireGoexit{}}[goexit], write-1
		wire.mu.Unlock()
	}
	retired, leases, prior, own := false, f.leases(), conn.socketCalls(), frameCallsUpTo(deadline, write)
	f.clock.onReadFrom(".(*Service).sampleBodyCutoff", func(time.Time) time.Time { retired = true; imageUnwinder(goexit)(); return time.Time{} })
	want := [3]int{prior[0] + own[0], prior[1] + own[1], prior[2]}
	requireImageUnwindReport(t, f.goRecovered(round, t.Context(), 0, 1), goexit)
	refused, next, current := deadline != 1, f.request(round, t.Context(), 0, 2), [2]uint64{2, 2}
	if refused {
		requireImageResult(t, next, 2, 2, net.ErrClosed, "request after the double unwind")
		f.requireAttemptKept(t, round, 0, 2)
		requireEqual(t, conn.socketCalls(), want, "write deadlines, writes and closes of the unwound write and the request after it")
		f.requireFirstHeaderOnlyAfter(t, 0, nil, deadline == 2 || write == 2)
		current = [2]uint64{1, 1}
	} else {
		requireImageResult(t, next, 2, 2, nil, "request after the double unwind in the first write deadline call")
		requireEqual(t, conn.socketCalls(), [3]int{want[0] + 2, want[1] + 2, want[2]}, "write deadlines, writes and closes of the unwound write and the written request after it")
		f.requireFrames(t, 0, "after the double unwind in the first write deadline call", expectedImageQuery(2, 2))
	}
	f.requireRequesterFree(t)
	f.requireCurrentAfterUnwind(t, round, f.instance(1), current)
	perPeer, global := f.usage(round, 0)
	gotLeases, free := f.leases(), bodyMutexFree(&f.peers[0].writeMu)
	require(t, retired && gotLeases == leases && [2]uint64{perPeer[unitPendingNetworkBytes], global[unitPendingNetworkBytes]} == [2]uint64{} && free, "double unwind at write: retired=%v leases=%d pending=[%d %d] free=%v", retired, gotLeases, perPeer[unitPendingNetworkBytes], global[unitPendingNetworkBytes], free)
	f.requireFault(t, 0, 0, "prior diagnostic", "after the double unwind")
}
