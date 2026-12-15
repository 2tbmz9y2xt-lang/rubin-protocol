package p2p

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/consensus"
	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/node"
)

type timeoutErr struct{}

// writeDeadlineErrConn records the SetWriteDeadline calls and returns err from them.
type writeDeadlineErrConn struct {
	scriptedConn
	err error
}

func (c *writeDeadlineErrConn) SetWriteDeadline(deadline time.Time) error {
	_ = c.scriptedConn.SetWriteDeadline(deadline)
	return c.err
}

func onDeadlineCall(at int, fn func() error) func(int) error {
	return func(call int) error {
		if call == at {
			return fn()
		}
		return nil
	}
}

// countingErrno answers errors.As for a syscall.Errno target with errno and counts those answers.
type countingErrno struct {
	errno syscall.Errno
	asked *int
}

func (e countingErrno) Error() string { return e.errno.Error() }
func (e countingErrno) As(target any) bool {
	errno, ok := target.(*syscall.Errno)
	if ok {
		*e.asked, *errno = *e.asked+1, e.errno
	}
	return ok
}

// Hook errors that run hook on As, Unwrap() error, Unwrap() []error, or Is respectively.
type (
	asHookError        struct{ hook func() }
	unwrapHookError    struct{ hook func() }
	unwrapAllHookError struct{ hook func() }
	isHookError        struct{ hook func() }
)

func (e *asHookError) Error() string          { return "error that unwinds when classified" }
func (e *asHookError) As(any) bool            { e.hook(); return false }
func (e *unwrapHookError) Error() string      { return "error that unwinds when unwrapped" }
func (e *unwrapHookError) Unwrap() error      { e.hook(); return nil }
func (e *unwrapAllHookError) Error() string   { return "error that unwinds when unwrapped into a list" }
func (e *unwrapAllHookError) Unwrap() []error { e.hook(); return nil }
func (e *isHookError) Error() string          { return "error that unwinds when matched" }
func (e *isHookError) Is(error) bool          { e.hook(); return false }

// directWriteRefused reads the direct senders' refusal bit with the writer mutex held.
func directWriteRefused(p *peer) bool {
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	return p.directWriteTerminal
}

// ensurePeerServiceCtx installs a cancelable context on s when NewService left it nil, without changing WriteDeadline.
func ensurePeerServiceCtx(t *testing.T, s *Service) {
	t.Helper()
	s.lifecycleMu.Lock()
	if s.ctx == nil {
		s.ctx, s.cancel = context.WithCancel(context.Background())
		t.Cleanup(s.cancel)
	}
	s.lifecycleMu.Unlock()
}

func armReleasedRetry(t *testing.T, p *peer, hash [32]byte) *blockRetrySlot {
	t.Helper()
	p.service.lifecycleMu.Lock()
	ctx, stop := p.service.ctx, p.service.cancel
	p.service.lifecycleMu.Unlock()
	require(t, ctx != nil && stop != nil && ctx.Err() == nil, "service context of the peer whose re-request is released")
	return armAndReleaseBlockRetry(t, p, hash, time.Now())
}

// directRetry arms a released block re-request on p, waits for SENT or exit, disposes it, and reports whether SENT was published.
func directRetry(t *testing.T, p *peer, hash [32]byte) bool {
	t.Helper()
	slot := armReleasedRetry(t, p, hash)
	defer joinBlockRetrySlot(p, slot)
	waitUntil(t, func() bool { return retryPhaseNow(p) == blockRetrySent || isClosed(slot.done) }, "the re-request waiter's send decision")
	if isClosed(slot.done) { // the waiter exited on its own, before the dispose below
		waitRetryBarrier(t, p)
		requireEqual(t, slot.ctx.Err(), context.Canceled, "context of the slot whose waiter exited, with the Service context live")
	}
	p.disposeBlockRetry(hash)
	waitBlockRetryDone(t, slot, "the re-request waiter's exit")
	require(t, blockRetrySlotOf(p) == nil && p.writeMu.TryLock(), "slot kept or writer mutex held after the block re-request ended") // the slot read waits for the waiter's exit section, which releases its lease
	p.writeMu.Unlock()
	return slot.phase == blockRetrySent
}

// directRetryFailed releases a failing block re-request and waits for its waiter's exit without polling retryMu.
func directRetryFailed(t *testing.T, p *peer, hash [32]byte) {
	t.Helper()
	slot := armReleasedRetry(t, p, hash)
	defer joinBlockRetrySlot(p, slot)
	waitBlockRetryDone(t, slot, "the failed re-request waiter's exit")
	waitRetryBarrier(t, p)
	requireEqual(t, slot.ctx.Err(), context.Canceled, "context of the slot whose waiter exited, with the Service context live")
	require(t, slot.phase == blockRetryWaiting && blockRetrySlotOf(p) == nil && p.writeMu.TryLock(), "failed re-request ended with phase=%d, slot kept=%v or writer mutex held", slot.phase, blockRetrySlotOf(p) != nil)
	p.writeMu.Unlock()
}

// directRetrySlot runs the block re-request send path for slot and requires the writer mutex free at its return.
func directRetrySlot(t *testing.T, p *peer, slot *blockRetrySlot) bool {
	t.Helper()
	sent := p.sendBlockRetry(slot)
	require(t, p.writeMu.TryLock(), "writer mutex held after the block re-request returned %v", sent)
	p.writeMu.Unlock()
	return sent
}

func TestPeerWriteAfterClosedPipe(t *testing.T) {
	p := newPeerRuntimeTestPeer(t)
	ensurePeerServiceCtx(t, p.service)
	local, remote := net.Pipe()
	t.Cleanup(func() { _ = local.Close() })
	conn := newBlockRetryConn(local)
	p.conn = conn
	must(t, remote.Close(), "close remote endpoint")
	requireEqual(t, p.sendOptional(messageGetAddr, nil), io.ErrClosedPipe, "optional write to closed pipe")
	require(t, !directRetry(t, p, [32]byte{0xd4}), "direct retry after the optional write to the closed pipe completed a send")
	require(t, conn.socketCalls() == [3]int{1, 0, 0} && p.snapshotState().LastError == "", "after refused direct retry: calls=%v last=%q", conn.socketCalls(), p.snapshotState().LastError)
	requireEqual(t, p.send(messagePing, nil), net.ErrClosed, "next writer after remote close")
	requireEqual(t, p.sendOptional(messageGetAddr, nil), net.ErrClosed, "next optional writer after remote close")
}

func TestPeerWriteWaitingSender(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newPeerRuntimeTestPeer(t)
		conn := newBlockRetryConn(nil)
		p.conn = conn
		entered, resume := make(chan struct{}), make(chan struct{})
		socketCalls := 0
		conn.writeHook = func(b []byte) (int, error) {
			socketCalls++
			if socketCalls == 1 {
				close(entered)
				<-resume
				return 1, io.ErrShortWrite
			}
			return len(b), nil
		}
		first, next := make(chan error, 1), make(chan error, 1)
		go func() { first <- p.sendOptional(messageGetAddr, nil) }()
		<-entered
		started := make(chan struct{})
		go func() { close(started); next <- p.send(messagePing, nil) }()
		<-started
		close(resume)
		requireEqual(t, <-next, net.ErrClosed, "waiting sender")
		requireEqual(t, <-first, io.ErrShortWrite, "original sender")
		requireEqual(t, socketCalls, 1, "writes across handoff")
	})
}

func TestPeerWriteBestEffortCallers(t *testing.T) {
	for _, tc := range []struct {
		name, command string
		cause         error
	}{
		{messageGetAddr, messageGetAddr, io.ErrShortWrite},
		{"getaddr with the closed-connection text", messageGetAddr, errors.New(net.ErrClosed.Error())}, // the closed-connection text without its identity
		{messageGetDAChunk, messageGetDAChunk, io.ErrShortWrite},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, conn := newRetryRuntimePeer(t)
			failed, command, cause := false, tc.command, tc.cause
			conn.writeHook = func(b []byte) (int, error) {
				if len(b) == wireHeaderSize && string(bytes.TrimRight(b[4:16], "\x00")) == command {
					failed = true
					return 0, cause
				}
				return len(b), nil
			}
			if command == messageGetAddr {
				must(t, p.service.sendPostHandshakeAnnouncements(p), "optional announcement")
			} else {
				plan := node.DARelayPrefetchPlan{DAID: daRelayTestID(1), PeerKey: p.addr(), Indexes: []uint16{0}}
				p.service.sendDAPrefetchPlan(map[string]*peer{p.addr(): p}, plan)
			}
			hash, earlier := [32]byte{0xd4}, map[bool]int{false: 1, true: 5}[command == messageGetAddr] // the failed header; getaddr follows a sendcmpct frame and a getblocks frame, two writes apiece
			require(t, failed && directRetry(t, p, hash), "optional frame reached the socket: %v; the re-request released right after it did not publish SENT", failed)
			requireEqual(t, conn.socketCalls(), [3]int{earlier + 2, earlier + 2, 0}, "write deadlines, writes and closes of the optional frames and the re-request")
			conn.mu.Lock()
			retry := bytes.Join(conn.writes[earlier:], nil)
			conn.mu.Unlock()
			last := p.snapshotState().LastError
			require(t, bytes.Equal(retry, blockRetryFrame(hash)) && (command != messageGetAddr || last == cause.Error()), "re-request bytes=%x, last error=%q; want %x and after getaddr %q", retry, last, blockRetryFrame(hash), cause)
			must(t, p.send(messagePing, nil), "send after recoverable failure")
		})
	}
	t.Run("IMAGE request after the recorded closed-connection text", func(t *testing.T) {
		f, round := newImageRound(t, 1, 0)
		p, conn, cause := f.peers[0], f.conns[0], errors.New(net.ErrClosed.Error())
		conn.mu.Lock()
		conn.writeHook = func(b []byte) (int, error) {
			if len(b) == wireHeaderSize && string(bytes.TrimRight(b[4:16], "\x00")) == messageGetAddr {
				return 0, cause
			}
			return f.wires[0].write(b)
		}
		conn.mu.Unlock()
		must(t, f.s.sendPostHandshakeAnnouncements(p), "announcements")
		requireImageResult(t, f.request(round, t.Context(), 0, 1), 1, 1, nil, "IMAGE request after the recorded error")
		f.requireFrames(t, 0, "after the recorded error", expectedImageQuery(1, 1))
		require(t, f.closes(0) == 0 && observePeer(p).own.LastError == cause.Error(), "closes=%d, last error=%q; want no Close and %q", f.closes(0), observePeer(p).own.LastError, cause)
	})
}

// newRetryRuntimePeer returns a peer with an active service context and a fresh recording connection.
func newRetryRuntimePeer(t *testing.T) (*peer, *blockRetryConn) {
	t.Helper()
	p, conn := newPeerRuntimeTestPeer(t), newBlockRetryConn(nil)
	ensurePeerServiceCtx(t, p.service)
	p.conn = conn
	return p, conn
}

func TestPeerWriteInvalidCountAndUnwind(t *testing.T) {
	for _, tc := range []struct {
		n           int
		cause, want error
	}{
		{-1, nil, io.ErrShortWrite},
		{-1, syscall.EPIPE, syscall.EPIPE},
		{-1, io.ErrShortWrite, io.ErrShortWrite},
		{wireHeaderSize + 1, nil, io.ErrShortWrite},
		{wireHeaderSize + 1, syscall.EPIPE, io.ErrShortWrite},
	} {
		for _, optional := range []bool{true, false} {
			t.Run(fmt.Sprintf("write count %d with error %v, optional=%v", tc.n, tc.cause, optional), func(t *testing.T) {
				p, conn := newRetryRuntimePeer(t)
				conn.writeHook = func([]byte) (int, error) { return tc.n, tc.cause }
				send := map[bool]func(string, []byte) error{false: p.send, true: p.sendOptional}[optional]
				requireEqual(t, send(messageGetAddr, nil), tc.want, "invalid count")
				conn.clearWriteHook()
				requireEqual(t, p.send(messagePing, nil), net.ErrClosed, "next send after invalid count")
				sent := directRetry(t, p, [32]byte{0xd4})
				require(t, !sent && conn.socketCalls() == [3]int{1, 1, 0} && directWriteRefused(p), "invalid count %d (optional=%v): sent=%v calls=%v refused=%v", tc.n, optional, sent, conn.socketCalls(), directWriteRefused(p))
			})
		}
	}
	for _, optional := range []bool{false, true} {
		t.Run(fmt.Sprintf("write interrupted by a panic, optional=%v", optional), func(t *testing.T) {
			p, conn := newRetryRuntimePeer(t)
			writes := 0
			conn.writeHook = func(b []byte) (int, error) {
				if writes++; writes == 1 {
					panic("write interrupted")
				}
				return len(b), nil
			}
			func() {
				defer func() { requireEqual(t, recover(), any("write interrupted"), "original panic") }()
				_ = map[bool]func(string, []byte) error{false: p.send, true: p.sendOptional}[optional](map[bool]string{false: messagePing, true: messageGetAddr}[optional], nil)
			}()
			sent := directRetry(t, p, [32]byte{0xd4})
			require(t, !sent && conn.socketCalls() == frameCallsUpTo(0, 1), "after interrupted write: sent=%v calls=%v, want false and %v", sent, conn.socketCalls(), frameCallsUpTo(0, 1))
			requireEqual(t, callWithin(t, "send after unwind", func() error { return p.send(messagePing, nil) }), net.ErrClosed, "next send after unwind")
		})
	}
	for _, tc := range []struct {
		name              string
		deadline, write   int // 1-based connection call that unwinds; 0 is none
		payload           []byte
		refused, classify bool // classify: the write returns an error that unwinds when an optional frame classifies it
	}{
		{"first write deadline", 1, 0, nil, false, false},
		{"header write", 0, 1, nil, true, false},
		{"write deadline after the header", 2, 0, []byte{1}, true, false},
		{"write deadline after first payload chunk", 3, 0, make([]byte, streamReadChunkBytes+1), true, false},
		{"payload write", 0, 2, []byte{1}, true, false},
		{"classification of the header write's error", 0, 1, nil, true, true},
	} {
		for _, mode := range [][2]bool{{false, false}, {false, true}, {true, false}, {true, true}} {
			goexit, optional := mode[0], mode[1]
			if tc.classify && !optional {
				continue
			}
			t.Run(fmt.Sprintf("unwind in the %s, Goexit=%v, optional=%v", tc.name, goexit, optional), func(t *testing.T) {
				p, conn := newRetryRuntimePeer(t)
				writes := 0
				conn.deadlineHook = onDeadlineCall(tc.deadline, func() error { imageUnwinder(goexit)(); return nil })
				conn.writeHook = func(b []byte) (int, error) {
					if writes++; writes == tc.write {
						if tc.classify {
							return 0, &asHookError{imageUnwinder(goexit)}
						}
						imageUnwinder(goexit)()
					}
					return len(b), nil
				}
				var published [2]bool
				unwindFrame := func() {
					t.Helper()
					unwound := goUnwound(func() error {
						p.writeMu.Lock()
						defer p.writeMu.Unlock()
						defer func() { published = [2]bool{p.writeTerminal.Load(), p.directWriteTerminal} }()
						return p.writeOutboundFrame(messageGetAddr, tc.payload, time.Time{}, optional)
					})
					requireImageUnwindValue(t, awaitImageResult(t, unwound, "frame write unwinding in the "+tc.name), goexit)
				}
				unwindFrame()
				requireEqual(t, published, [2]bool{true, tc.refused}, "ordinary and direct refusal under the writer mutex after an unwind in the "+tc.name)
				hash, before := [32]byte{0xd4}, frameCallsUpTo(tc.deadline, tc.write)
				sent := directRetry(t, p, hash)
				if !tc.refused {
					written, _ := conn.snapshot()
					require(t, sent && bytes.Equal(written, blockRetryFrame(hash)) && conn.socketCalls() == [3]int{before[0] + 2, before[1] + 2, before[2]}, "direct retry after %s: sent=%v calls=%v bytes=%x", tc.name, sent, conn.socketCalls(), written)
					return
				}
				require(t, !sent && conn.socketCalls() == before, "refused retry after %s: sent=%v calls=%v, want false and %v", tc.name, sent, conn.socketCalls(), before)
				conn.deadlineHook = onDeadlineCall(before[0]+1, func() error { imageUnwinder(goexit)(); return nil })
				unwindFrame()
				conn.deadlineHook = nil
				sent = directRetry(t, p, hash)
				require(t, published[1] && !sent && conn.socketCalls() == [3]int{before[0] + 1, before[1], 0}, "after second clean unwind: published=%v sent=%v calls=%v", published[1], sent, conn.socketCalls())
			})
		}
	}
}

// frameCallsUpTo returns the deadline, Write and Close counts up to the 1-based failing deadline or Write call.
func frameCallsUpTo(deadline, write int) [3]int {
	if deadline != 0 {
		return [3]int{deadline, deadline - 1, 0}
	}
	return [3]int{write, write, 0}
}

// TestPeerWriteErrorAtListedConnectionCalls exercises recoverable and terminal errors at the six listed calls of a two-chunk frame.
func TestPeerWriteErrorAtListedConnectionCalls(t *testing.T) {
	hash := [32]byte{0xd4}
	payload := append([]byte{MSG_BLOCK}, hash[:]...)
	for _, at := range []struct {
		name            string
		deadline, write int // the 1-based connection call that returns the error
		count, accepted int // bytes the failing write reports, and frame bytes accepted when the error returns
	}{
		{"first write deadline", 1, 0, 0, 0},
		{"header write accepting nothing", 0, 1, 0, 0},
		{"header write accepting the header", 0, 1, wireHeaderSize, wireHeaderSize},
		{"second write deadline", 2, 0, 0, wireHeaderSize},
		{"payload write accepting nothing", 0, 2, 0, wireHeaderSize},
		{"payload write accepting the payload", 0, 2, len(payload), wireHeaderSize + len(payload)},
	} {
		for i, cause := range []error{io.ErrShortWrite, syscall.EPIPE, io.ErrShortWrite, syscall.EPIPE} {
			optional, brokenPipe := i < 2, i%2 == 1
			terminal := !optional || brokenPipe || at.accepted != 0 && at.accepted != wireHeaderSize+len(payload)
			label := fmt.Sprintf("%s returning %v, optional=%v", at.name, cause, optional)
			t.Run(label, func(t *testing.T) {
				p, conn := newRetryRuntimePeer(t)
				writes := 0
				conn.deadlineHook = onDeadlineCall(at.deadline, func() error { return cause })
				conn.writeHook = func(b []byte) (int, error) {
					if writes++; writes == at.write {
						return at.count, cause
					}
					return len(b), nil
				}
				send := map[bool]func(string, []byte) error{false: p.send, true: p.sendOptional}[optional]
				requireEqual(t, send(messageGetData, payload), cause, "frame error: "+label)
				before, other := frameCallsUpTo(at.deadline, at.write), [32]byte{0xe5}
				sent := directRetry(t, p, other)
				conn.mu.Lock()
				retry := bytes.Join(conn.writes[before[1]:], nil)
				conn.mu.Unlock()
				requireEqual(t, [2]bool{p.writeTerminal.Load(), directWriteRefused(p)}, [2]bool{terminal, terminal}, "ordinary and direct refusal: "+label)
				if terminal {
					require(t, !sent && conn.socketCalls() == before, "%s: direct retry sent=%v, write deadlines, writes and closes %v, want no send and %v", label, sent, conn.socketCalls(), before)
					return
				}
				require(t, sent && bytes.Equal(retry, blockRetryFrame(other)), "%s: direct retry sent=%v bytes=%x, want %x", label, sent, retry, blockRetryFrame(other))
			})
		}
	}
}

func TestPeerWriteAtFrameBoundary(t *testing.T) {
	cases := []struct {
		name     string
		command  string
		payload  []byte
		written  int
		cause    error
		optional bool
		terminal bool
	}{
		{"recoverable before header", messageGetDAChunk, []byte{1}, 0, io.ErrShortWrite, true, false},
		{"invalid partial header", messageGetAddr, nil, 1, io.ErrShortWrite, true, true},
		{"complete empty frame", messageGetAddr, nil, wireHeaderSize, io.ErrShortWrite, true, false},
		{"payload outstanding", messageGetDAChunk, []byte{1}, wireHeaderSize, io.ErrShortWrite, true, true},
		{"reset before header", messageGetDAChunk, []byte{1}, 0, fmt.Errorf("write: %w", syscall.ECONNRESET), true, true},
		{"network lost established connection", messageGetDAChunk, []byte{1}, 0, fmt.Errorf("write: %w", syscall.ENETRESET), true, true},
		{"saved connection refusal", messageGetAddr, nil, 0, fmt.Errorf("write: %w", syscall.ECONNREFUSED), true, true},
		{"closed descriptor", messageGetAddr, nil, 0, os.ErrClosed, true, true},
		{"closed network connection", messageGetAddr, nil, 0, net.ErrClosed, true, true},
		{"closed network connection text without its identity", messageGetAddr, nil, 0, errors.New(net.ErrClosed.Error()), true, false},
		{"end of stream", messageGetAddr, nil, 0, io.EOF, true, true},
		{"truncated stream", messageGetAddr, nil, 0, io.ErrUnexpectedEOF, true, true},
		{"native unexpected EOF", messageGetAddr, nil, 0, &net.OpError{Op: "write", Net: "tcp", Err: io.ErrUnexpectedEOF}, true, true},
		{"native transport failure", messageGetAddr, nil, 0, &net.OpError{Op: "write", Net: "tcp", Err: errors.New("transport failure")}, true, true},
		{"native write deadline", messageGetAddr, nil, 0, &net.OpError{Op: "write", Net: "tcp", Err: os.ErrDeadlineExceeded}, true, false},
		{"native short write", messageGetAddr, nil, 0, &net.OpError{Op: "write", Net: "tcp", Err: io.ErrShortWrite}, true, false},
		{"interrupted write", messageGetAddr, nil, 0, syscall.EINTR, true, false},
		{"would block", messageGetAddr, nil, 0, syscall.EWOULDBLOCK, true, false},
		{"socket buffers busy", messageGetAddr, nil, 0, syscall.ENOBUFS, true, false},
		{"TCP socket buffers busy", messageGetAddr, nil, 0, &net.OpError{Op: "write", Net: "tcp", Err: os.NewSyscallError("write", syscall.ENOBUFS)}, true, false},
		{"temporary allocation failure", messageGetAddr, nil, 0, syscall.ENOMEM, true, false},
		{"local deadline", messageGetAddr, nil, 0, os.ErrDeadlineExceeded, true, false},
		{"broken pipe at full frame", messageGetAddr, nil, wireHeaderSize, syscall.EPIPE, true, true},
		{"required send failure", messagePing, nil, 0, io.ErrShortWrite, false, true},
		{"zero count without error", messageGetAddr, nil, 0, nil, true, false},
		{"native reset before header", messageGetAddr, nil, 0, syscall.ECONNRESET, true, true},
		{"wrapped broken pipe at full frame", messageGetAddr, nil, wireHeaderSize, fmt.Errorf("write: %w", syscall.EPIPE), true, true},
		{"local deadline at full frame", messageGetAddr, nil, wireHeaderSize, os.ErrDeadlineExceeded, true, false},
		{"native write deadline at full frame", messageGetAddr, nil, wireHeaderSize, &net.OpError{Op: "write", Net: "tcp", Err: os.ErrDeadlineExceeded}, true, false},
		{"interrupted write at full frame", messageGetAddr, nil, wireHeaderSize, syscall.EINTR, true, false},
		{"would block at full frame", messageGetAddr, nil, wireHeaderSize, syscall.EWOULDBLOCK, true, false},
		{"socket buffers busy at full frame", messageGetAddr, nil, wireHeaderSize, syscall.ENOBUFS, true, false},
		{"temporary allocation failure at full frame", messageGetAddr, nil, wireHeaderSize, syscall.ENOMEM, true, false},
	}
	for i := range 2 * len(cases) {
		tc, directFirst := cases[i/2], i%2 == 1
		t.Run(tc.name+map[bool]string{true: ", direct retry first"}[directFirst], func(t *testing.T) {
			p := newPeerRuntimeTestPeer(t)
			ensurePeerServiceCtx(t, p.service)
			conn := &scriptedConn{writes: []scriptedRead{{data: make([]byte, tc.written), err: tc.cause}}}
			counted := newBlockRetryConn(conn)
			p.conn = counted
			defer func() { requireEqual(t, counted.socketCalls()[2], 0, "connection closes") }()
			send := p.send
			if tc.optional {
				send = p.sendOptional
			}
			requireEqual(t, send(tc.command, tc.payload), cmp.Or(tc.cause, error(io.ErrShortWrite)), "first error")
			hash, first := [32]byte{0xd4}, 0
			if directFirst {
				requireEqual(t, directRetry(t, p, hash), !tc.terminal, "direct retry right after the first error")
				first = conn.Len() - tc.written
				require(t, tc.terminal || bytes.Equal(conn.Bytes()[tc.written:], blockRetryFrame(hash)), "direct retry bytes right after the first error=%x, want %x", conn.Bytes()[tc.written:], blockRetryFrame(hash))
			}
			err := p.send(messagePing, nil)
			if tc.terminal {
				requireEqual(t, err, net.ErrClosed, "next send")
				require(t, !directRetry(t, p, hash), "direct retry on terminal connection completed a send")
				requireEqual(t, len(conn.writeDeadlines), 1, "deadlines on terminal connection")
				requireEqual(t, conn.writeCount, 1, "writes on terminal connection")
				requireEqual(t, conn.Len(), tc.written, "bytes accepted on terminal connection")
				require(t, directWriteRefused(p), "terminal result left direct senders admitted")
				return
			}
			must(t, err, "next send at clean boundary")
			requireEqual(t, conn.Len(), tc.written+first+wireHeaderSize, "socket bytes")
			frame, err := readFrame(bytes.NewReader(conn.Bytes()[tc.written+first:]), networkMagic(p.service.cfg.PeerRuntimeConfig.Network), 0)
			must(t, err, "decode next frame")
			requireEqual(t, frame.Command, messagePing, "next command")
			require(t, directRetry(t, p, hash), "direct retry at clean boundary did not complete")
			retry := conn.Bytes()[tc.written+first+wireHeaderSize:]
			require(t, bytes.Equal(retry, blockRetryFrame(hash)), "direct retry bytes=%x, want %x", retry, blockRetryFrame(hash))
			require(t, !directWriteRefused(p), "clean boundary refused direct senders")
		})
	}
}

func TestPeerWriteOptionalPayload(t *testing.T) {
	p := newPeerRuntimeTestPeer(t)
	ensurePeerServiceCtx(t, p.service)
	conn := &scriptedConn{writeErr: io.ErrShortWrite, writeErrAt: 2}
	p.conn = conn
	payload := []byte{1, 2}
	requireEqual(t, p.sendOptional(messageGetDAChunk, payload), io.ErrShortWrite, "error on final payload byte")
	must(t, p.send(messagePing, nil), "send after fully written payload")
	requireEqual(t, conn.Len(), 2*wireHeaderSize+len(payload), "bytes after both frames")

	messageCap := p.service.cfg.PeerRuntimeConfig.MaxMessageSize
	p.service.cfg.PeerRuntimeConfig.MaxMessageSize = 1
	err := p.sendOptional(messageGetDAChunk, payload)
	require(t, err != nil && err.Error() == "message exceeds cap", "local size rejection: %v", err)
	must(t, p.send(messagePing, nil), "send after local size rejection")
	requireEqual(t, len(conn.writeDeadlines), 4, "socket operations after local rejection")
	requireEqual(t, conn.Len(), 3*wireHeaderSize+len(payload), "bytes after local rejection")
	p.service.cfg.PeerRuntimeConfig.MaxMessageSize = messageCap
	hash := [32]byte{0xd4}
	require(t, directRetry(t, p, hash), "direct retry after the payload boundary error and the local size rejection")
	retry := conn.Bytes()[3*wireHeaderSize+len(payload):]
	require(t, bytes.Equal(retry, blockRetryFrame(hash)) && !directWriteRefused(p), "direct retry bytes=%x refused=%v, want %x and false", retry, directWriteRefused(p), blockRetryFrame(hash))
}

func TestPeerWriteAfterBlockRetryFailure(t *testing.T) {
	p, conn := blockRetryPeer(blockRetryService(t, nil), "retry-peer")
	conn.writeHook = func([]byte) (int, error) { return 0, io.ErrShortWrite }
	var next error
	conn.closeHook = func() { next = p.send(messagePing, nil) }
	slot := &blockRetrySlot{ctx: t.Context(), deadline: time.Now().Add(time.Hour)}
	require(t, !p.sendBlockRetry(slot), "failed retry reported a completed send")
	requireEqual(t, next, net.ErrClosed, "next sender before underlying close")
	requireEqual(t, len(conn.deadlines), 1, "deadline calls across retry failure")
	requireEqual(t, len(conn.writes), 1, "socket writes across retry failure")
}

func TestPeerWritePayloadTimeout(t *testing.T) {
	for _, tc := range []struct {
		payload  []byte
		second   scriptedRead
		terminal bool
	}{
		{[]byte{1}, scriptedRead{err: os.ErrDeadlineExceeded}, true},
		{[]byte{1, 2}, scriptedRead{data: []byte{1}, err: io.ErrShortWrite}, true},
		{[]byte{1}, scriptedRead{data: []byte{1}, err: io.ErrShortWrite}, false},
		{[]byte{1}, scriptedRead{data: []byte{1}, err: os.ErrDeadlineExceeded}, false},
		{[]byte{1}, scriptedRead{data: []byte{1}, err: syscall.EPIPE}, true},
	} {
		t.Run(fmt.Sprintf("payload of %d bytes, payload write accepting %d bytes with %v", len(tc.payload), len(tc.second.data), tc.second.err), func(t *testing.T) {
			p, conn := newPeerRuntimeTestPeer(t), &scriptedConn{writes: []scriptedRead{{data: make([]byte, wireHeaderSize)}, tc.second}}
			ensurePeerServiceCtx(t, p.service)
			counted, hash, accepted := newBlockRetryConn(conn), [32]byte{0xd4}, wireHeaderSize+len(tc.second.data)
			p.conn = counted
			requireEqual(t, p.sendOptional(messageGetDAChunk, tc.payload), tc.second.err, "payload timeout")
			requireEqual(t, directRetry(t, p, hash), !tc.terminal, "direct retry right after the payload error")
			requireEqual(t, counted.socketCalls()[2], 0, "connection closes")
			if !tc.terminal {
				require(t, bytes.Equal(conn.Bytes()[accepted:], blockRetryFrame(hash)), "direct retry bytes=%x, want %x", conn.Bytes()[accepted:], blockRetryFrame(hash))
				must(t, p.sendOptional(messageGetAddr, nil), "optional send after the completed payload")
				return
			}
			requireEqual(t, p.sendOptional(messageGetAddr, nil), net.ErrClosed, "optional send after payload timeout")
			require(t, len(conn.writeDeadlines) == 2 && conn.writeCount == 2 && conn.Len() == accepted && directWriteRefused(p), "after payload timeout: deadlines=%d writes=%d bytes=%d refused=%v", len(conn.writeDeadlines), conn.writeCount, conn.Len(), directWriteRefused(p))
		})
	}
	for _, tc := range []struct {
		name     string
		optional bool
		late     int
		calls    [3]int
		timely   bool
	}{
		{"deadline passes inside the header write", true, wireHeaderSize, [3]int{1, 1, 0}, false},
		{"deadline passes inside the final payload write", false, 1, [3]int{2, 2, 0}, false},
		{"deadline passes inside the final payload write of an optional frame", true, 1, [3]int{2, 2, 0}, false},
		{"final payload write completes exactly at the deadline", false, 1, [3]int{2, 2, 0}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p, conn := newRetryRuntimePeer(t)
				absolute := time.Now().Add(time.Second)
				conn.writeHook = func(b []byte) (int, error) {
					if len(b) == tc.late {
						time.Sleep(time.Until(absolute) + map[bool]time.Duration{false: time.Nanosecond}[tc.timely])
					}
					return len(b), nil
				}
				p.writeMu.Lock()
				err := p.writeOutboundFrame(messageGetDAChunk, []byte{1}, absolute, tc.optional)
				p.writeMu.Unlock()
				requireEqual(t, err, map[bool]error{false: os.ErrDeadlineExceeded}[tc.timely], "frame error")
				hash, terminal := [32]byte{0xd4}, !tc.timely && (!tc.optional || tc.late == wireHeaderSize)
				sent := directRetry(t, p, hash)
				if terminal {
					require(t, !sent && conn.socketCalls() == tc.calls && directWriteRefused(p), "late frame: sent=%v calls=%v refused=%v", sent, conn.socketCalls(), directWriteRefused(p))
					return
				}
				written, _ := conn.snapshot()
				hdr, hdrErr := buildEnvelopeHeader(networkMagic(p.service.cfg.PeerRuntimeConfig.Network), messageGetDAChunk, []byte{1})
				must(t, hdrErr, "first frame header")
				want := append(append(hdr[:], 1), blockRetryFrame(hash)...)
				require(t, sent && !directWriteRefused(p) && !p.writeTerminal.Load() && conn.socketCalls() == [3]int{tc.calls[0] + 2, tc.calls[1] + 2, 0} && len(written) == wireHeaderSize+1+len(blockRetryFrame(hash)) && bytes.Equal(written, want), "follow-up after %s: sent=%v calls=%v bytes=%x", tc.name, sent, conn.socketCalls(), written)
			})
		})
	}
	t.Run("short successful write prefix before recoverable deadline error", func(t *testing.T) {
		p, conn := newPeerRuntimeTestPeer(t), &scriptedConn{writes: []scriptedRead{{data: []byte{1}}}}
		ensurePeerServiceCtx(t, p.service)
		counted := newBlockRetryConn(conn)
		counted.deadlineHook = onDeadlineCall(2, func() error { return io.ErrShortWrite })
		p.conn = counted
		requireEqual(t, p.sendOptional(messageGetAddr, nil), io.ErrShortWrite, "recoverable deadline error after short write prefix")
		sent, nextErr := directRetry(t, p, [32]byte{0xd4}), p.send(messagePing, nil)
		require(t, !sent && errors.Is(nextErr, net.ErrClosed) && p.writeTerminal.Load() && directWriteRefused(p) && counted.socketCalls() == [3]int{2, 1, 0} && conn.Len() == 1, "after short write prefix: sent=%v nextErr=%v terminal=%v refused=%v calls=%v bytes=%d", sent, nextErr, p.writeTerminal.Load(), directWriteRefused(p), counted.socketCalls(), conn.Len())
	})
}

func TestPeerWriteSuccessfulDirectRetry(t *testing.T) {
	p := newPeerRuntimeTestPeer(t)
	conn := &scriptedConn{writes: []scriptedRead{{data: []byte{1}, err: io.ErrShortWrite}}}
	p.conn = conn
	requireEqual(t, p.sendOptional(messageGetAddr, nil), io.ErrShortWrite, "partial header")
	hash := [32]byte{0xd4}
	slot := &blockRetrySlot{hash: hash, ctx: t.Context(), deadline: time.Now().Add(time.Hour)}
	require(t, !directRetrySlot(t, p, slot), "direct retry completed after a partial header")
	requireEqual(t, slot.phase, blockRetryWaiting, "phase after the refused direct retry")
	requireEqual(t, p.send(messagePing, nil), net.ErrClosed, "ordinary send after direct retry")
	requireEqual(t, len(conn.writeDeadlines), 1, "deadline calls")
	requireEqual(t, conn.writeCount, 1, "socket writes")
	requireEqual(t, conn.Len(), 1, "accepted bytes")
	requireEqual(t, p.snapshotState().LastError, "", "last error after the refused direct retry")
	healthy, healthyConn := newPeerRuntimeTestPeer(t), &scriptedConn{}
	healthy.conn, slot = healthyConn, &blockRetrySlot{hash: hash, ctx: t.Context(), deadline: time.Now().Add(time.Hour)}
	require(t, directRetrySlot(t, healthy, slot), "direct retry on a healthy peer did not complete")
	requireEqual(t, slot.phase, blockRetrySent, "phase after the direct retry on a healthy peer")
	frame, err := readFrame(bytes.NewReader(healthyConn.Bytes()), networkMagic(healthy.service.cfg.PeerRuntimeConfig.Network), 33)
	must(t, err, "decode retry")
	requireEqual(t, frame.Command, messageGetData, "retry command")
	require(t, bytes.Equal(frame.Payload, append([]byte{0x01}, hash[:]...)), "retry payload=%x, want 0x01 and the slot hash", frame.Payload)
	requireEqual(t, healthyConn.Len(), wireHeaderSize+33, "bytes on the healthy peer")
}

func TestPeerWriteSameAddressReplacement(t *testing.T) {
	t.Run("returned error", func(t *testing.T) { testPeerWriteSameAddressReplacement(t, false) })
	t.Run("interrupted write", func(t *testing.T) { testPeerWriteSameAddressReplacement(t, true) })
	for _, owner := range []string{"IMAGE request", "block re-request"} {
		t.Run("registered during a failing direct write of the "+owner, func(t *testing.T) {
			f, round := newImageRound(t, 1, 0)
			blockRetryService(t, f.s)
			old, stall, hash := f.peers[0], f.wires[0].armStallAfter(0), [32]byte{0xd4}
			done, slot := (<-chan imageResult)(nil), (*blockRetrySlot)(nil)
			if owner == "IMAGE request" {
				done = f.goRequest(round, t.Context(), 0, 1)
			} else {
				slot = armAndReleaseBlockRetry(t, old, hash, time.Now())
				defer joinBlockRetrySlot(old, slot)
			}
			requireChannelClosed(t, stall.entered, "the original direct write")
			newer := f.addSession(t, f.ids[0], "192.0.2.81:9")
			replacement := f.peers[newer]
			want, atClose, heldAtClose := seedPeerScores(replacement), "original connection not closed", "not probed"
			f.onClose(0, func() { atClose, heldAtClose = observePeer(old).own.LastError, heldLocks(old) })
			stall.release <- syscall.EPIPE
			if slot == nil {
				requireImageResult(t, awaitImageResult(t, done, "original request"), 1, 1, syscall.EPIPE, "original request")
				requireImageResult(t, f.request(round, t.Context(), 0, 2), 2, 2, net.ErrClosed, "request through the original session")
				f.requireAttemptKept(t, round, 0, 2)
				requireImageResult(t, f.request(f.round(t, imageTestLimits(), newer), t.Context(), newer, 3), 1, 3, nil, "request through the replacement")
				f.requireFrames(t, newer, "replacement", expectedImageQuery(1, 3))
			} else {
				waitBlockRetryDone(t, slot, "original re-request")
				waitRetryBarrier(t, old)
				oldSent, newSent := directRetry(t, old, hash), directRetry(t, replacement, hash)
				require(t, !oldSent && newSent && bytes.Equal(f.wires[newer].bytes(), blockRetryFrame(hash)), "re-requests after failed one: oldSent=%v newSent=%v bytes=%x", oldSent, newSent, f.wires[newer].bytes())
			}
			calls0, callsN, oldLast, replObs := f.conns[0].socketCalls(), f.conns[newer].socketCalls(), observePeer(old).own.LastError, observePeer(replacement)
			require(t, calls0 == [3]int{1, 1, 1} && callsN == [3]int{2, 2, 0} && [3]string{heldAtClose, atClose, oldLast} == [3]string{"", syscall.EPIPE.Error(), syscall.EPIPE.Error()} && want.entries == 1 && want.registered == want.own && replObs == want, "replacement: calls=[%v %v] held=%q atClose=%q oldLast=%q repl=%+v", calls0, callsN, heldAtClose, atClose, oldLast, replObs)
		})
	}
}

func testPeerWriteSameAddressReplacement(t *testing.T, interrupted bool) {
	h := newTestHarness(t, 1, "127.0.0.1:0", nil)
	ensurePeerServiceCtx(t, h.service)
	const addr = "configured.example:19111"
	old := registryPeer(h, addr, "198.51.100.1:1")
	mustRegister(t, h, old)
	oldConn, ok := old.conn.(*scriptedConn)
	require(t, ok, "original socket is %T", old.conn)
	want := any(error(syscall.EPIPE))
	if oldConn.writes = []scriptedRead{{err: syscall.EPIPE}}; interrupted {
		oldConn.writes, oldConn.writeHook, want = nil, func(int) { panic("write interrupted") }, "write interrupted"
	}
	requireEqual(t, awaitImageResult(t, goUnwound(func() error { return old.sendOptional(messageGetAddr, nil) }), "original sender"), want, "original sender")
	oldConn.writeHook = nil
	replacement := registryPeer(h, addr, "198.51.100.2:2")
	mustRegister(t, h, replacement)
	hash := [32]byte{0xd4}
	oldSent := directRetry(t, old, hash)
	require(t, !oldSent && len(oldConn.writeDeadlines) == 1 && oldConn.writeCount == 1, "old connection after refused retry: sent=%v deadlines=%d writes=%d", oldSent, len(oldConn.writeDeadlines), oldConn.writeCount)
	require(t, directRetry(t, replacement, hash), "direct retry through replacement did not complete")
	must(t, replacement.send(messagePing, nil), "send through replacement")
	requireEqual(t, old.send(messagePing, nil), net.ErrClosed, "old connection after ping")
	require(t, len(oldConn.writeDeadlines) == 1 && oldConn.writeCount == 1, "old connection after ping: deadlines=%d writes=%d", len(oldConn.writeDeadlines), oldConn.writeCount)
	newConn, ok := replacement.conn.(*scriptedConn)
	require(t, ok, "replacement socket is %T", replacement.conn)
	frames := readWrittenFrames(t, &newConn.Buffer)
	require(t, len(frames) == 2 && frames[0].Command == messageGetData && bytes.Equal(frames[0].Payload, blockRetryFrame(hash)[wireHeaderSize:]) && frames[1].Command == messagePing && bytes.Equal(newConn.Bytes()[:len(blockRetryFrame(hash))], blockRetryFrame(hash)), "replacement frames=%+v", frames)
}

func tcpWriteEPIPE() *net.OpError {
	return &net.OpError{Op: "write", Net: "tcp", Source: stubAddr("192.0.2.1:4001"), Addr: stubAddr("192.0.2.40:9"), Err: os.NewSyscallError("write", syscall.EPIPE)}
}

func TestPeerWritePublicationUnderLock(t *testing.T) {
	for _, tc := range []struct {
		name, command             string
		expired, optional, direct bool
		deadlineErr, want         error
		writes                    []scriptedRead
		calls                     [2]int
	}{
		{"partial optional header", messageGetAddr, false, true, true, nil, io.ErrShortWrite, []scriptedRead{{data: []byte{1}, err: io.ErrShortWrite}}, [2]int{1, 1}},
		{"empty command", "", false, false, false, nil, nil, nil, [2]int{}},
		{"absolute deadline passed before the first connection call", messagePing, true, false, false, nil, os.ErrDeadlineExceeded, nil, [2]int{}},
		{"first write deadline call fails", messagePing, false, false, true, os.ErrDeadlineExceeded, os.ErrDeadlineExceeded, nil, [2]int{1, 0}},
		{"first write deadline call of a required frame fails with a short write", messagePing, false, false, true, io.ErrShortWrite, io.ErrShortWrite, nil, [2]int{1, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, conn := newPeerRuntimeTestPeer(t), &writeDeadlineErrConn{scriptedConn: scriptedConn{writes: tc.writes}, err: tc.deadlineErr}
			ensurePeerServiceCtx(t, p.service)
			p.conn = conn
			absolute := map[bool]time.Time{true: time.Now().Add(-time.Second)}[tc.expired]
			p.writeMu.Lock()
			err := p.writeOutboundFrame(tc.command, nil, absolute, tc.optional)
			publishedBeforeUnlock, directBeforeUnlock := p.writeTerminal.Load(), p.directWriteTerminal
			p.writeMu.Unlock()
			requireEqual(t, p.send(messagePing, nil), net.ErrClosed, "sender after lock handoff")
			if tc.want == nil {
				require(t, err != nil && err.Error() == "invalid command length", "original frame error=%v, want the command length refusal", err)
			} else {
				requireEqual(t, err, tc.want, "original frame error")
			}
			require(t, publishedBeforeUnlock && directBeforeUnlock == tc.direct && [2]int{len(conn.writeDeadlines), conn.writeCount} == tc.calls, "under lock: published=%v direct=%v calls=[%d %d]", publishedBeforeUnlock, directBeforeUnlock, len(conn.writeDeadlines), conn.writeCount)
			hash := [32]byte{0xd4}
			sent := directRetry(t, p, hash)
			if tc.direct {
				require(t, !sent && [2]int{len(conn.writeDeadlines), conn.writeCount} == tc.calls, "refused retry: sent=%v calls=[%d %d]", sent, len(conn.writeDeadlines), conn.writeCount)
				return
			}
			require(t, sent && bytes.Equal(conn.Bytes(), blockRetryFrame(hash)), "direct retry: sent=%v bytes=%x, want %x", sent, conn.Bytes(), blockRetryFrame(hash))
		})
	}
	t.Run("one errno classification", func(t *testing.T) {
		for _, tc := range []struct {
			name              string
			errno             syscall.Errno
			complete, refused bool
		}{
			{"terminal EPIPE at zero boundary", syscall.EPIPE, false, true},
			{"recoverable EINTR at zero boundary", syscall.EINTR, false, false},
			{"recoverable EINTR at complete frame boundary", syscall.EINTR, true, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				p, conn := newRetryRuntimePeer(t)
				asked, hash, accepted, optionalFrame := 0, [32]byte{0xd4}, []byte(nil), []byte(nil)
				var mu sync.Mutex
				record := func(b []byte) { mu.Lock(); accepted = append(accepted, b...); mu.Unlock() }
				conn.writeHook = func(b []byte) (int, error) {
					if tc.complete {
						optionalFrame = append(optionalFrame, b...)
						record(b)
						return len(b), countingErrno{tc.errno, &asked}
					}
					return 0, countingErrno{tc.errno, &asked}
				}
				requireEqual[error](t, p.sendOptional(messageGetAddr, nil), countingErrno{tc.errno, &asked}, "optional write error")
				conn.mu.Lock()
				conn.writeHook = func(b []byte) (int, error) { record(b); return len(b), nil }
				conn.mu.Unlock()
				sent := directRetry(t, p, hash)
				require(t, sent == !tc.refused && asked == 1, "direct retry=%v (want %v) classifications=%d (want 1)", sent, !tc.refused, asked)
				if tc.refused {
					requireEqual(t, conn.socketCalls(), [3]int{1, 1, 0}, "write deadlines, writes and closes after refused direct retry")
					return
				}
				mu.Lock()
				got, want := bytes.Clone(accepted), append(bytes.Clone(optionalFrame), blockRetryFrame(hash)...)
				mu.Unlock()
				require(t, conn.socketCalls() == [3]int{3, 3, 0} && bytes.Equal(got, want) && (!tc.complete || len(optionalFrame) == wireHeaderSize), "calls=%v optLen=%d got=%x want=%x", conn.socketCalls(), len(optionalFrame), got, want)
			})
		}
	})
	t.Run("connection failure after an ordinary frame refused before the connection", func(t *testing.T) {
		f, round := newImageRound(t, 1, 0)
		p, conn := f.peers[0], f.conns[0]
		want := seedPeerScores(p)
		require(t, want.own.BanScore == 2 && want.own.HandshakeComplete && want.registered == want.own && want.entries == 1 && want.qualityScore == 40 && want.qualityHeight == 7, "seeded peer state, quality and peer manager entry %+v", want)
		blockRetryService(t, f.s)
		compact, lostAtClose := armCompactRequest(t, p), "not probed"
		slot := armBlockRetrySlot(t, p, compact.hash, make(chan struct{}), time.Now()) // waits for a release that does not come
		defer joinBlockRetrySlot(p, slot)
		atClose, held, skip := peerObservation{}, "not probed", append(slices.Clone(failedFrameFields), "imageSession")
		before, dumpAtClose := peerDump(p, skip...), "not probed"
		f.onClose(0, func() {
			atClose, held = observePeer(p), heldLocks(p)
			dumpAtClose, lostAtClose = dumpIfFree(p, compact, held, skip...)
		})
		err := p.send("", nil)
		require(t, err != nil && err.Error() == "invalid command length", "ordinary frame error=%v, want the command length refusal", err)
		requireEqual(t, p.send(messagePing, nil), net.ErrClosed, "ordinary sender after the refused frame")
		requireEqual(t, conn.socketCalls(), [3]int{}, "write deadlines, writes and closes of the ordinary frames")
		cause := tcpWriteEPIPE() // the shape a TCP write returns
		f.wires[0].armStallAfter(0).release <- cause
		requireImageResult(t, f.request(round, t.Context(), 0, 1), 1, 1, cause, "IMAGE request failed by the connection")
		requireImageResult(t, f.request(round, t.Context(), 0, 2), 2, 2, net.ErrClosed, "IMAGE request after the failed one")
		f.requireAttemptKept(t, round, 0, 2)
		const text = "write tcp 192.0.2.1:4001->192.0.2.40:9: write: broken pipe"
		want.own.LastError, want.registered.LastError = text, text
		calls, wireLen, peerObs := conn.socketCalls(), len(f.wires[0].bytes()), observePeer(p)
		require(t, calls == [3]int{1, 1, 1} && wireLen == 0 && held == "" && lostAtClose == "" && atClose == want && peerObs == want, "after both IMAGE requests: calls=%v bytes=%d held=%q lost=%q atClose=%+v", calls, wireLen, held, lostAtClose, atClose)
		requireSameDump(t, dumpAtClose, before, "peer fields the failed write does not own, in the close by the failed request")
		p.disposeBlockRetry(compact.hash)
		waitBlockRetryDone(t, slot, "disposed waiting slot")
		compact.complete(t, p)
	})
	closedClose, failedClose := &net.OpError{Op: "close", Net: "tcp", Err: net.ErrClosed}, &net.OpError{Op: "close", Net: "tcp", Source: stubAddr("192.0.2.1:4001"), Addr: stubAddr("192.0.2.40:9"), Err: os.NewSyscallError("close", syscall.EIO)}
	for _, owner := range []string{"IMAGE request", "block re-request"} {
		for _, closeErr := range []*net.OpError{closedClose, failedClose} {
			for _, write := range []bool{false, true} {
				call := map[bool]string{false: "write deadline call", true: "write"}[write]
				t.Run("first "+call+" of the "+owner+" fails, close fails with "+closeErr.Err.Error(), func(t *testing.T) {
					f, round := newImageRound(t, 1, 0)
					blockRetryService(t, f.s)
					p, conn, id := f.peers[0], f.conns[0], uint64(1)
					cause := &net.OpError{Op: "set", Net: "tcp", Addr: stubAddr("192.0.2.1:4001"), Err: net.ErrClosed} // the shape a deadline call on a closed TCP connection returns: the local address alone
					text, calls := "set tcp 192.0.2.1:4001: use of closed network connection", [3]int{1, 0, 1}
					if write {
						cause, text, calls = tcpWriteEPIPE(), "write tcp 192.0.2.1:4001->192.0.2.40:9: write: broken pipe", [3]int{1, 1, 1}
						f.wires[0].armStallAfter(0).release <- cause
					} else {
						conn.deadlineHook = onDeadlineCall(1, func() error { return cause })
					}
					conn.closeErr = closeErr // the close fails too, as closed already or with its own errno, and is not the recorded error
					want, atClose, heldAtClose := seedPeerScores(p), peerObservation{}, "not probed"
					f.onClose(0, func() { atClose, heldAtClose = observePeer(p), heldLocks(p) })
					if owner == "IMAGE request" {
						requireEqual(t, f.request(round, t.Context(), 0, 1), imageResult{expectedImageQuery(1, 1), cause}, "IMAGE request whose first "+call+" failed")
						id = 2
					} else {
						directRetryFailed(t, p, [32]byte{0xd4})
					}
					requireImageResult(t, f.request(round, t.Context(), 0, 9), id, 9, net.ErrClosed, "IMAGE request after the failed direct sender")
					f.requireAttemptKept(t, round, 0, 9)
					want.own.LastError, want.registered.LastError = text, text
					gotCalls, peerObs := conn.socketCalls(), observePeer(p)
					require(t, heldAtClose == "" && atClose == want && peerObs == want && gotCalls == calls, "after failed direct sender: held=%q calls=%v atClose=%+v", heldAtClose, gotCalls, atClose)
				})
			}
		}
	}
	for _, complete := range []bool{false, true} {
		suffix, wantBytes := map[bool]string{true: " after complete frame"}[complete], map[bool]int{true: wireHeaderSize}[complete]
		for _, method := range []string{"As", "Unwrap() error", "Unwrap() []error", "Is"} {
			for _, goexit := range []bool{false, true} {
				t.Run(fmt.Sprintf("classification unwinds in %s%s, Goexit=%v", method, suffix, goexit), func(t *testing.T) {
					f, round := newImageRound(t, 1, 0)
					p, conn := f.peers[0], f.conns[0]
					p.setLastError("earlier diagnostic")
					unwind := imageUnwinder(goexit)
					causes := map[string]error{"As": &asHookError{unwind}, "Unwrap() error": &unwrapHookError{unwind}, "Unwrap() []error": &unwrapAllHookError{unwind}, "Is": &isHookError{unwind}}
					stall := f.wires[0].armStallAfter(0)
					stall.accept = complete
					stall.release <- causes[method]
					requireImageUnwindValue(t, awaitImageResult(t, goUnwound(func() error { return p.sendOptional(messageGetAddr, nil) }), "optional frame whose error classification unwinds"), goexit)
					requireImageResult(t, f.request(round, t.Context(), 0, 1), 1, 1, net.ErrClosed, "IMAGE request after the classification unwound")
					f.requireAttemptKept(t, round, 0, 1)
					require(t, conn.socketCalls() == [3]int{1, 1, 0} && len(f.wires[0].bytes()) == wantBytes, "after classification unwind: calls=%v bytes=%d, want [1 1 0] and %d", conn.socketCalls(), len(f.wires[0].bytes()), wantBytes)
					f.requireFault(t, 0, 0, "earlier diagnostic", "after the IMAGE request")
				})
			}
		}
	}
	t.Run("no classification of a required or partial frame error", func(t *testing.T) {
		f, round := newImageRound(t, 1, 0)
		asked := 0
		cause := &asHookError{func() { asked++ }}
		f.wires[0].armStallAfter(0).release <- cause
		requireEqual(t, f.request(round, t.Context(), 0, 1), imageResult{expectedImageQuery(1, 1), cause}, "IMAGE request whose write failed")
		requireImageResult(t, f.request(round, t.Context(), 0, 2), 2, 2, net.ErrClosed, "next IMAGE request after the failed write")
		f.requireAttemptKept(t, round, 0, 2)
		requireEqual(t, f.conns[0].socketCalls(), [3]int{1, 1, 1}, "write deadlines, writes and closes after the refused IMAGE request")
		p, conn := newRetryRuntimePeer(t)
		conn.writeHook = func([]byte) (int, error) { return 1, cause }
		requireEqual[error](t, p.sendOptional(messageGetAddr, nil), cause, "optional frame with a partial header")
		conn.clearWriteHook()
		sent := directRetry(t, p, [32]byte{0xd4})
		calls := conn.socketCalls()
		require(t, !sent && calls == [3]int{1, 1, 0} && asked == 0, "partial optional: sent=%v calls=%v asked=%d, want false, [1 1 0], 0", sent, calls, asked)
	})
	hash := [32]byte{0xd4}
	for _, tc := range []struct {
		name, command string
		failing       int // the 1-based write deadline call that returns io.ErrShortWrite
		payload       []byte
		calls         [3]int
	}{
		{"recoverable first write deadline of an optional frame", messageGetAddr, 1, nil, [3]int{1, 0, 0}},
		{"second write deadline of an optional frame fails after its header", messageGetData, 2, append([]byte{MSG_BLOCK}, hash[:]...), [3]int{2, 1, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, round := newImageRound(t, 1, 0)
			conn := f.conns[0]
			conn.deadlineHook = onDeadlineCall(tc.failing, func() error { return io.ErrShortWrite })
			requireEqual(t, f.peers[0].sendOptional(tc.command, tc.payload), io.ErrShortWrite, "optional frame refused by a write deadline call")
			if tc.failing == 1 {
				requireImageResult(t, f.request(round, t.Context(), 0, 1), 1, 1, nil, "IMAGE request after the recoverable refusal")
				requireEqual(t, conn.socketCalls(), [3]int{tc.calls[0] + 2, tc.calls[1] + 2, tc.calls[2]}, "write deadlines, writes and closes of the refused optional frame and the written request")
				f.requireFrames(t, 0, "after the recoverable refusal", expectedImageQuery(1, 1))
				return
			}
			requireImageResult(t, f.request(round, t.Context(), 0, 1), 1, 1, net.ErrClosed, "IMAGE request after the unfinished optional frame")
			f.requireAttemptKept(t, round, 0, 1)
			require(t, conn.socketCalls() == tc.calls && bytes.Equal(f.wires[0].bytes(), blockRetryFrame(hash)[:wireHeaderSize]) && directWriteRefused(f.peers[0]), "after the refused IMAGE request: write deadlines, writes and closes %v, accepted bytes %x, direct refusal %v; want %v, the optional frame's header alone and the refusal", conn.socketCalls(), f.wires[0].bytes(), directWriteRefused(f.peers[0]), tc.calls)
		})
	}
	t.Run("body retirement unwinds after the write returned", func(t *testing.T) {
		f := newBodyTestFixture(t, 0)
		f.round(t, bodyTestLimits(), 0)
		round := f.imageTestFixture.round(t, imageTestLimits(), 0)
		f.wires[0].armStallAfter(0).release <- syscall.EPIPE
		var published [2]bool
		f.clock.onReadFrom(".(*Service).sampleBodyCutoff", func(time.Time) time.Time {
			published = [2]bool{f.peers[0].writeTerminal.Load(), f.peers[0].directWriteTerminal}
			panic(imageUnwindSentinel)
		})
		requireEqual(t, awaitImageResult(t, goUnwound(func() error { return f.peers[0].sendOptional(messageGetAddr, nil) }), "optional write"), any(imageUnwindSentinel), "unwind of the body retirement")
		requireImageResult(t, f.request(round, t.Context(), 0, 1), 1, 1, net.ErrClosed, "IMAGE request after the body retirement unwound")
		f.requireAttemptKept(t, round, 0, 1)
		require(t, published == [2]bool{true, true} && f.conns[0].socketCalls() == [3]int{1, 1, 0}, "after retirement unwind: published=%v calls=%v", published, f.conns[0].socketCalls())
	})
	t.Run("terminal refusal precedes message size cap", func(t *testing.T) {
		f, round := newImageRound(t, 1, 0)
		blockRetryService(t, f.s)
		f.s.cfg.PeerRuntimeConfig.MaxMessageSize = 32
		p := f.peers[0]
		p.setLastError("earlier diagnostic")
		f.failOptionalWrite(t, 0)
		sent := directRetry(t, p, [32]byte{0xd4})
		requireImageResult(t, f.request(round, t.Context(), 0, 1), 1, 1, net.ErrClosed, "terminal refusal precedes message size cap")
		f.requireAttemptKept(t, round, 0, 1)
		require(t, !sent && directWriteRefused(p) && f.conns[0].socketCalls() == [3]int{1, 1, 0} && len(f.wires[0].bytes()) == 0 && f.lastID(0) == 1 && p.snapshotState().LastError == "earlier diagnostic", "terminal refusal under cap: sent=%v refused=%v calls=%v bytes=%d lastID=%d last=%q", sent, directWriteRefused(p), f.conns[0].socketCalls(), len(f.wires[0].bytes()), f.lastID(0), p.snapshotState().LastError)
		f.requireFault(t, 0, 0, "earlier diagnostic", "terminal refusal precedes message size cap")
	})
}

func (timeoutErr) Error() string   { return "timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

// Is reports timeoutErr as the expiry of a read deadline.
func (timeoutErr) Is(target error) bool { return target == os.ErrDeadlineExceeded }

type clock struct{ now time.Time }

func (c *clock) Now() time.Time          { return c.now }
func (c *clock) advance(d time.Duration) { c.now = c.now.Add(d) }

type expiryWakeConn struct {
	scriptedConn
	readCount int
	onRead    func(int)
}

func (c *expiryWakeConn) Read(p []byte) (int, error) {
	c.readCount++
	if c.onRead != nil {
		c.onRead(c.readCount)
	}
	return c.scriptedConn.Read(p)
}

// compactWakeLead is how close to W the wake fixtures bring the owner clock before the read the
// compact wait arms.
const compactWakeLead = 10 * time.Millisecond

// expireOnRead passes the compact wait's W during read readCount. It first brings W within
// compactWakeLead, at the previous read or, for the first read, at this call, so the deadline armed
// for read readCount is the compact wait rather than the frame's own deadline; read readCount returns
// once that armed deadline has passed and moves the owner clock past W.
func (c *expiryWakeConn) expireOnRead(ck *clock, readCount int) {
	if readCount == 1 {
		ck.advance(compactOutstandingRequestTTL - compactWakeLead)
	}
	c.onRead = func(n int) {
		switch n {
		case readCount - 1:
			ck.advance(compactOutstandingRequestTTL - compactWakeLead)
		case readCount:
			reachDeadline(c.readDeadlines)
			ck.advance(2 * compactWakeLead)
		}
	}
}

// reachDeadline returns once the last armed read deadline has passed, as a read that times out does.
func reachDeadline(armed []time.Time) {
	if len(armed) > 0 {
		time.Sleep(time.Until(armed[len(armed)-1]))
	}
}

// readPostHandshakeFrame reads one frame whose first read the compact wait did not arm.
func (p *peer) readPostHandshakeFrame(ctx context.Context, lateBlockTxn *compactOutstandingRequest) (message, *compactOutstandingRequest, error) {
	return p.readArmedPostHandshakeFrame(ctx, lateBlockTxn, time.Time{})
}

func setupCompactFallbackPeer(t *testing.T) (*peer, *clock) {
	p := newPeerRuntimeTestPeer(t)
	p.service.cfg.EnableCompactReceive = true
	p.setRemoteCompactMode(compactModeSnapshot{Mode: 1, Version: compactRelayVersion})
	ck := &clock{now: time.Now()}
	p.service.cfg.Now = func() time.Time { return ck.now }
	p.activateCompactOutstandingRequest(compactOutstandingTestRequest([32]byte{0x11}))
	return p, ck
}

func requireFirstGetDataBlock(t *testing.T, p *peer, written []byte, wantHash [32]byte) {
	frame, err := readFrameHeader(bytes.NewReader(written), networkMagic(p.service.cfg.PeerRuntimeConfig.Network), p.service.cfg.PeerRuntimeConfig.MaxMessageSize)
	if err != nil || frame.Command != messageGetData {
		t.Fatalf("first write command=%q err=%v, want %q", frame.Command, err, messageGetData)
	}
	payloadEnd := wireHeaderSize + int(frame.Size)
	if len(written) < payloadEnd {
		t.Fatalf("first write length=%d, want at least %d", len(written), payloadEnd)
	}
	payload := written[wireHeaderSize:payloadEnd]
	items, err := decodeInventoryVectors(payload)
	if err != nil {
		t.Fatalf("decode fallback getdata: %v", err)
	}
	if len(items) != 1 || items[0].Type != MSG_BLOCK || items[0].Hash != wantHash {
		t.Fatalf("fallback inventory=%+v, want MSG_BLOCK %x", items, wantHash)
	}
}

func requireBlockTxnStaleBodyError(t *testing.T, err error) {
	t.Helper()
	var staleErr blockTxnStaleBodyError
	if !errors.As(err, &staleErr) {
		t.Fatalf("err=%T %v, want blockTxnStaleBodyError", err, err)
	}
}

func runExpiredLateBlockTxnFrame(t *testing.T, req compactOutstandingRequest, payload []byte, tail ...message) (*peer, *scriptedConn, error) {
	t.Helper()
	p, ck := setupCompactFallbackPeer(t)
	p.activateCompactOutstandingRequest(req)
	ck.advance(compactOutstandingRequestTTL + time.Second)
	reads := []scriptedRead{{data: mustPeerRuntimeFrameBytes(t, p, message{Command: messageBlockTxn, Payload: payload})}}
	for _, frame := range tail {
		reads = append(reads, scriptedRead{data: mustPeerRuntimeFrameBytes(t, p, frame)})
	}
	conn := &scriptedConn{reads: reads}
	p.conn = conn
	return p, conn, p.run(context.Background())
}

type scriptedRead struct {
	data []byte
	err  error
}

type scriptedConn struct {
	reads  []scriptedRead
	writes []scriptedRead
	bytes.Buffer
	writeCount      int
	writeHook       func(int)
	writeErr        error
	writeErrAt      int
	readDeadlineErr error
	readDeadlines   []time.Time
	writeDeadlines  []time.Time
	// remote is an optional explicit RemoteAddr fixture; nil keeps the non-IP default "remote".
	remote net.Addr
}

func (c *scriptedConn) Read(p []byte) (int, error) {
	if len(c.reads) == 0 {
		return 0, io.EOF
	}
	current := &c.reads[0]
	if len(current.data) > 0 {
		n := copy(p, current.data)
		current.data = current.data[n:]
		if len(current.data) > 0 {
			return n, nil
		}
		err := current.err
		c.reads = c.reads[1:]
		return n, err
	}
	err := current.err
	c.reads = c.reads[1:]
	return 0, err
}

func (c *scriptedConn) Write(p []byte) (int, error) {
	if len(c.writes) > 0 {
		current := c.writes[0]
		c.writes = c.writes[1:]
		n := len(current.data)
		if n > len(p) {
			n = len(p)
		}
		_, _ = c.Buffer.Write(p[:n])
		c.writeCount++
		return n, current.err
	}
	n, err := c.Buffer.Write(p)
	c.writeCount++
	if c.writeHook != nil {
		c.writeHook(c.writeCount)
	}
	if c.writeErr != nil && (c.writeErrAt == 0 || c.writeCount == c.writeErrAt) {
		return n, c.writeErr
	}
	return n, err
}
func (c *scriptedConn) Close() error        { return nil }
func (c *scriptedConn) LocalAddr() net.Addr { return stubAddr("local") }
func (c *scriptedConn) RemoteAddr() net.Addr {
	if c.remote != nil {
		return c.remote
	}
	return stubAddr("remote")
}
func (c *scriptedConn) SetDeadline(time.Time) error { return nil }
func (c *scriptedConn) SetReadDeadline(t time.Time) error {
	c.readDeadlines = append(c.readDeadlines, t)
	return c.readDeadlineErr
}

func (c *scriptedConn) SetWriteDeadline(t time.Time) error {
	c.writeDeadlines = append(c.writeDeadlines, t)
	return nil
}

func TestShouldIgnoreAndNormalizeReadError(t *testing.T) {
	if !shouldIgnoreReadError(os.ErrDeadlineExceeded) {
		t.Fatalf("expected os.ErrDeadlineExceeded to be ignored")
	}
	if !shouldIgnoreReadError(timeoutErr{}) {
		t.Fatalf("expected timeout net.Error to be ignored")
	}
	partialTimeout := partialFrameTimeoutError{part: "header", read: 1, want: wireHeaderSize, err: timeoutErr{}}
	if shouldIgnoreReadError(partialTimeout) {
		t.Fatalf("partial frame timeout must disconnect instead of being ignored")
	}
	if shouldIgnoreReadError(io.EOF) {
		t.Fatalf("expected EOF to not be ignored")
	}

	if err := normalizeReadError(io.EOF); err != nil {
		t.Fatalf("EOF should normalize to nil, got %v", err)
	}
	if err := normalizeReadError(net.ErrClosed); err != nil {
		t.Fatalf("net.ErrClosed should normalize to nil, got %v", err)
	}
	boom := errors.New("boom")
	if err := normalizeReadError(boom); !errors.Is(err, boom) {
		t.Fatalf("normalizeReadError changed error: %v", err)
	}
}

func TestCompactObjectCapsStayClosedUntilReceiveEnabled(t *testing.T) {
	p := newPeerRuntimeTestPeer(t)
	limiter := p.postHandshakePayloadCap()
	for _, command := range []string{messageCmpctBlock, messageGetBlockTxn, messageBlockTxn, messageGetDAChunk} {
		if got := limiter(command); got != 0 {
			t.Fatalf("pre-negotiation %s cap=%d, want 0", command, got)
		}
	}

	p.setRemoteCompactMode(compactModeSnapshot{Mode: 1, Version: compactRelayVersion})
	limiter = p.postHandshakePayloadCap()
	p.setCompactOutstandingRequest(compactOutstandingRequest{BlockTxnPayloadCap: compactRelayPayloadCap(messageBlockTxn) + 1})
	for _, command := range []string{messageCmpctBlock, messageGetBlockTxn, messageBlockTxn, messageGetDAChunk} {
		if got := limiter(command); got != 0 {
			t.Fatalf("negotiated %s cap=%d, want 0 while compact receive is disabled", command, got)
		}
	}
}

func TestCompactObjectCapsOpenOnlyForEnabledNegotiatedReceive(t *testing.T) {
	p := newPeerRuntimeTestPeer(t)
	p.service.cfg.EnableCompactReceive = true
	limiter := p.postHandshakePayloadCap()
	for _, command := range []string{messageCmpctBlock, messageGetBlockTxn, messageBlockTxn, messageGetDAChunk} {
		if got := limiter(command); got != 0 {
			t.Fatalf("pre-negotiation %s cap=%d, want 0", command, got)
		}
	}

	p.setRemoteCompactMode(compactModeSnapshot{Mode: 1, Version: compactRelayVersion})
	if got := limiter(messageCmpctBlock); got != uint32(consensus.MAX_RELAY_MSG_BYTES) {
		t.Fatalf("negotiated cmpctblock cap=%d, want %d", got, consensus.MAX_RELAY_MSG_BYTES)
	}
	if got, want := limiter(messageGetBlockTxn), compactRelayPayloadCap(messageGetBlockTxn); got != want {
		t.Fatalf("inbound getblocktxn cap=%d, want %d", got, want)
	}
	if got, want := limiter(messageGetDAChunk), getDAChunkPayloadCap(); got != want {
		t.Fatalf("inbound getdachunk cap=%d, want %d", got, want)
	}
	if got := limiter(messageBlockTxn); got != blockTxnHashPayloadBytes {
		t.Fatalf("blocktxn cap without outstanding=%d, want hash-only cap %d", got, blockTxnHashPayloadBytes)
	}
	p.setCompactOutstandingRequest(compactOutstandingRequest{BlockTxnPayloadCap: 64})
	if got := limiter(messageBlockTxn); got != 64 {
		t.Fatalf("blocktxn cap with outstanding=%d, want 64", got)
	}
	p.setRemoteCompactMode(compactModeSnapshot{Mode: 0, Version: compactRelayVersion})
	if got := limiter(messageCmpctBlock); got != 0 {
		t.Fatalf("disabled cmpctblock cap=%d, want 0", got)
	}
	if got := limiter(messageGetBlockTxn); got != 0 {
		t.Fatalf("disabled getblocktxn cap=%d, want 0", got)
	}
	if got := limiter(messageGetDAChunk); got != 0 {
		t.Fatalf("disabled getdachunk cap=%d, want 0", got)
	}
	if got := limiter(messageBlockTxn); got != 64 {
		t.Fatalf("disabled-mode blocktxn cap with outstanding=%d, want 64", got)
	}
}

func TestBlockTxnPayloadCapIsOutstandingBounded(t *testing.T) {
	p := newPeerRuntimeTestPeer(t)
	if got := p.blockTxnPayloadCap(); got != 0 {
		t.Fatalf("blocktxn cap without outstanding=%d, want 0", got)
	}

	tx := minimalBlockTxnTestTxBytes(81)
	req := compactOutstandingRequest{MissingIndexes: []uint64{1}, MissingShortIDs: []compactShortID{{0x01}}, Transactions: [][]byte{tx}, BlockTxnPayloadCap: 64}
	p.setCompactOutstandingRequest(req)
	req.MissingIndexes[0], req.MissingShortIDs[0], req.Transactions[0][0] = 9, compactShortID{0x02}, 0xff
	if snap, ok := p.compactOutstandingRequestSnapshot(); !ok || snap.BlockTxnPayloadCap != 64 {
		t.Fatalf("snapshot cap=%+v ok=%v, want 64", snap, ok)
	} else if snap.MissingIndexes[0] != 1 || snap.MissingShortIDs[0] != (compactShortID{0x01}) || snap.Transactions[0][0] == 0xff {
		t.Fatalf("snapshot aliases original request: %+v", snap)
	} else {
		snap.MissingIndexes[0], snap.Transactions[0][0] = 7, 0xee
	}
	if got := p.blockTxnPayloadCap(); got != 64 {
		t.Fatalf("blocktxn bounded cap=%d, want 64", got)
	}
	if snap, ok := p.compactOutstandingRequestSnapshot(); !ok || snap.MissingIndexes[0] != 1 || snap.Transactions[0][0] == 0xee {
		t.Fatalf("snapshot aliases previous snapshot: %+v ok=%v", snap, ok)
	}

	p.setCompactOutstandingRequest(compactOutstandingRequest{BlockTxnPayloadCap: compactRelayPayloadCap(messageBlockTxn) + 1})
	if got := p.blockTxnPayloadCap(); got != compactRelayPayloadCap(messageBlockTxn) {
		t.Fatalf("blocktxn oversized cap=%d, want max %d", got, compactRelayPayloadCap(messageBlockTxn))
	}
	if popped, ok := p.popCompactOutstandingRequest(); !ok || popped.BlockTxnPayloadCap != compactRelayPayloadCap(messageBlockTxn)+1 {
		t.Fatalf("popped cap=%+v ok=%v, want oversized request", popped, ok)
	}
	if got := p.blockTxnPayloadCap(); got != 0 {
		t.Fatalf("blocktxn cap after pop=%d, want 0", got)
	}
}

func TestCompactOutstandingRequestUsesDedicatedTTL(t *testing.T) {
	p := newPeerRuntimeTestPeer(t)
	now := time.Unix(1000, 0)
	p.service.cfg.Now = func() time.Time { return now }
	p.service.cfg.PeerRuntimeConfig.ReadDeadline = 0
	p.activateCompactOutstandingRequest(compactOutstandingTestRequest([32]byte{0x11}))
	if got := p.blockTxnPayloadCap(); got != 64 {
		t.Fatalf("disabled-deadline blocktxn cap=%d, want 64", got)
	}
	now = now.Add(compactOutstandingRequestTTL - time.Nanosecond)
	if got := p.blockTxnPayloadCap(); got != 64 {
		t.Fatalf("pre-expiry blocktxn cap=%d, want 64", got)
	}
	now = now.Add(time.Nanosecond)
	if got := p.blockTxnPayloadCap(); got != 64 {
		t.Fatalf("blocktxn cap at the expiry instant=%d, want 64", got)
	}
	if gotHash, gotCap, ok := p.popExpiredCompactOutstandingBlockHashAndPayloadCap(); ok {
		t.Fatalf("pop at the expiry instant hash=%x cap=%d, want no pop", gotHash, gotCap)
	}
	now = now.Add(time.Nanosecond)
	if got := p.blockTxnPayloadCap(); got != 0 {
		t.Fatalf("expired blocktxn cap=%d, want 0", got)
	}
	if gotHash, gotCap, ok := p.popExpiredCompactOutstandingBlockHashAndPayloadCap(); !ok || gotHash != ([32]byte{0x11}) || gotCap != 64 {
		t.Fatalf("expired pop hash=%x cap=%d ok=%v, want hash 0x11 cap 64", gotHash, gotCap, ok)
	}
}

func TestCompactOutstandingRequestActivatesAfterSuccessfulSend(t *testing.T) {
	p := newPeerRuntimeTestPeer(t)
	p.conn = &scriptedConn{}
	p.service.cfg.PeerRuntimeConfig.MaxMessageSize = 1
	req := compactOutstandingTestRequest([32]byte{0x22})
	if err := p.sendCompactOutstandingRequest(req); err == nil {
		t.Fatal("oversized getblocktxn send should fail")
	}
	if _, ok := p.compactOutstandingRequestSnapshot(); ok {
		t.Fatal("failed getblocktxn send left active outstanding request")
	}

	p = newPeerRuntimeTestPeer(t)
	p.conn = &scriptedConn{}
	if err := p.sendCompactOutstandingRequest(req); err != nil {
		t.Fatalf("sendCompactOutstandingRequest: %v", err)
	}
	if snap, ok := p.compactOutstandingRequestSnapshot(); !ok || snap.BlockHash != req.BlockHash {
		t.Fatalf("outstanding=%+v ok=%v, want sent request", snap, ok)
	}
	frame, err := readFrame(bytes.NewReader(p.conn.(*scriptedConn).Buffer.Bytes()), networkMagic(p.service.cfg.PeerRuntimeConfig.Network), p.service.cfg.PeerRuntimeConfig.MaxMessageSize)
	if err != nil {
		t.Fatalf("read sent frame: %v", err)
	}
	if frame.Command != messageGetBlockTxn {
		t.Fatalf("sent command=%q, want %q", frame.Command, messageGetBlockTxn)
	}
}

func TestCompactOutstandingRequestDoesNotActivateOnEncodeError(t *testing.T) {
	p := newPeerRuntimeTestPeer(t)
	p.conn = &scriptedConn{}
	req := compactOutstandingTestRequest([32]byte{0x44})
	req.MissingIndexes = []uint64{maxCompactRelayIndexValue + 1}
	if err := p.sendCompactOutstandingRequest(req); err == nil || !strings.Contains(err.Error(), "compact relay index out of range") {
		t.Fatalf("sendCompactOutstandingRequest err=%v, want compact relay index out of range", err)
	}
	if _, ok := p.compactOutstandingRequestSnapshot(); ok {
		t.Fatal("encode failure left active outstanding request")
	}
	if got := p.conn.(*scriptedConn).Len(); got != 0 {
		t.Fatalf("encode failure wrote %d bytes, want 0", got)
	}
}

func TestExpiredCompactOutstandingAccessorsPreserveStateForFallbackPop(t *testing.T) {
	p := newPeerRuntimeTestPeer(t)
	now := time.Unix(1000, 0)
	p.service.cfg.Now = func() time.Time { return now }
	req := compactOutstandingTestRequest([32]byte{0x55})

	p.activateCompactOutstandingRequest(req)
	now = now.Add(compactOutstandingRequestTTL)
	if snap, ok := p.compactOutstandingRequestSnapshot(); !ok || snap.BlockHash != req.BlockHash {
		t.Fatalf("snapshot=%+v ok=%v, want the request visible at the expiry instant", snap, ok)
	}
	if gotHash, gotCap, ok := p.popExpiredCompactOutstandingBlockHashAndPayloadCap(); ok {
		t.Fatalf("pop at the expiry instant hash=%x cap=%d, want no pop", gotHash, gotCap)
	}
	now = now.Add(time.Nanosecond)
	if snap, ok := p.compactOutstandingRequestSnapshot(); ok {
		t.Fatalf("snapshot=%+v ok=%v, want expired request hidden", snap, ok)
	}
	if snap, ok := p.popCompactOutstandingRequest(); ok {
		t.Fatalf("pop=%+v ok=%v, want expired request hidden", snap, ok)
	}
	gotHash, gotCap, ok := p.popExpiredCompactOutstandingBlockHashAndPayloadCap()
	if !ok || gotHash != req.BlockHash || gotCap != req.BlockTxnPayloadCap {
		t.Fatalf("fallback pop hash=%x cap=%d ok=%v, want hash %x cap %d", gotHash, gotCap, ok, req.BlockHash, req.BlockTxnPayloadCap)
	}
}

func TestPopCompactOutstandingRequestKeepsSnapshotAcrossExpiryRace(t *testing.T) {
	p := newPeerRuntimeTestPeer(t)
	start := time.Unix(1000, 0)
	current := start
	p.service.cfg.Now = func() time.Time { return current }
	blockHash := [32]byte{0x33}
	p.activateCompactOutstandingRequest(compactOutstandingTestRequest(blockHash))

	current = start.Add(compactOutstandingRequestTTL - time.Nanosecond)
	calls := 0
	p.service.cfg.Now = func() time.Time {
		calls++
		if calls == 1 {
			return current
		}
		return current.Add(time.Second)
	}
	snap, ok := p.popCompactOutstandingRequest()
	if !ok || snap.BlockHash != blockHash {
		t.Fatalf("pop snapshot=%+v ok=%v, want matching request", snap, ok)
	}
	if _, still := p.compactOutstandingRequestSnapshot(); still {
		t.Fatal("popped outstanding request still active")
	}
}

func TestFullBlockClearsMatchingCompactOutstanding(t *testing.T) {
	p := newPeerRuntimeTestPeer(t)
	_, blockHash, err := parseRelayedBlock(node.DevnetGenesisBlockBytes())
	if err != nil {
		t.Fatalf("parse genesis block: %v", err)
	}
	p.activateCompactOutstandingRequest(compactOutstandingTestRequest(blockHash))
	if err := p.handleBlock(node.DevnetGenesisBlockBytes()); err != nil {
		t.Fatalf("handleBlock(genesis): %v", err)
	}
	if _, ok := p.compactOutstandingRequestSnapshot(); ok {
		t.Fatal("full-block accept did not clear matching compact outstanding request")
	}
}

func TestAlreadyHaveFullBlockClearsMatchingCompactOutstanding(t *testing.T) {
	h := newTestHarness(t, 1, "127.0.0.1:0", nil)
	p := testPeerForService(h.service, "remote", 0)
	_, blockHash, err := parseRelayedBlock(node.DevnetGenesisBlockBytes())
	if err != nil {
		t.Fatalf("parse genesis block: %v", err)
	}
	ck := &clock{now: time.Now()}
	p.service.cfg.Now = ck.Now
	p.activateCompactOutstandingRequest(compactOutstandingTestRequest(blockHash))
	conn := &expiryWakeConn{scriptedConn: scriptedConn{reads: []scriptedRead{
		{data: mustPeerRuntimeFrameBytes(t, p, message{Command: messageBlock, Payload: node.DevnetGenesisBlockBytes()})},
		{err: io.EOF},
	}}}
	conn.expireOnRead(ck, 1)
	p.conn = conn

	requireNoCompactErr(t, p.run(context.Background()), "run existing full block")
	if _, ok := p.compactOutstandingRequestSnapshot(); ok {
		t.Fatal("already-have full block did not clear matching compact outstanding request")
	}
	if written := conn.Bytes(); len(written) != 0 {
		t.Fatalf("existing full block wrote duplicate fallback bytes: %d", len(written))
	}
}

func TestHasBlockErrorFullBlockClearsMatchingCompactOutstanding(t *testing.T) {
	h := newTestHarness(t, 1, "127.0.0.1:0", nil)
	p := testPeerForService(h.service, "remote", 0)
	_, blockHash, err := parseRelayedBlock(node.DevnetGenesisBlockBytes())
	if err != nil {
		t.Fatalf("parse genesis block: %v", err)
	}
	p.activateCompactOutstandingRequest(compactOutstandingTestRequest(blockHash))
	p.service.cfg.BlockStore = nil
	if _, err := p.processRelayedBlock(node.DevnetGenesisBlockBytes()); err == nil {
		t.Fatal("processRelayedBlock with nil blockstore unexpectedly succeeded")
	}
	if _, ok := p.compactOutstandingRequestSnapshot(); ok {
		t.Fatal("has-block error full block did not clear matching compact outstanding request")
	}
}

func TestOrphanFullBlockClearsMatchingCompactOutstanding(t *testing.T) {
	source := newTestHarness(t, 3, "127.0.0.1:0", nil)
	sink := newTestHarness(t, 0, "127.0.0.1:0", nil)
	blockHash, blockBytes := testHarnessBlockAtHeight(t, source, 2)
	p := testPeerForService(sink.service, "remote", 2)
	p.activateCompactOutstandingRequest(compactOutstandingTestRequest(blockHash))
	summary, err := p.processRelayedBlock(blockBytes)
	if err != nil {
		t.Fatalf("processRelayedBlock(orphan): %v", err)
	}
	if summary != nil {
		t.Fatalf("summary=%v, want nil for retained orphan", summary)
	}
	if _, ok := p.compactOutstandingRequestSnapshot(); ok {
		t.Fatal("retained full-block orphan did not clear matching compact outstanding request")
	}
}

func TestApplyErrorFullBlockClearsMatchingCompactOutstanding(t *testing.T) {
	source := newTestHarness(t, 2, "127.0.0.1:0", nil)
	sink := newTestHarness(t, 1, "127.0.0.1:0", nil)
	_, blockBytes := testHarnessBlockAtHeight(t, source, 1)
	corrupted := append([]byte(nil), blockBytes...)
	for i := 36; i < 68; i++ {
		corrupted[i] = 0xff
	}
	_, blockHash, err := parseRelayedBlock(corrupted)
	if err != nil {
		t.Fatalf("parse corrupted block: %v", err)
	}
	p := testPeerForService(sink.service, "remote", 1)
	p.activateCompactOutstandingRequest(compactOutstandingTestRequest(blockHash))
	if _, err := p.processRelayedBlock(corrupted); err == nil {
		t.Fatal("processRelayedBlock(corrupted) unexpectedly succeeded")
	}
	if _, ok := p.compactOutstandingRequestSnapshot(); ok {
		t.Fatal("apply-error full block did not clear matching compact outstanding request")
	}
}

func compactOutstandingTestRequest(blockHash [32]byte) compactOutstandingRequest {
	return compactOutstandingRequest{
		BlockHash:          blockHash,
		MissingIndexes:     []uint64{0},
		MissingShortIDs:    []compactShortID{{0x01}},
		Transactions:       [][]byte{nil},
		BlockTxnPayloadCap: 64,
	}
}

func TestRunDoesNotBanUnexpectedBlockTxnCommandCap(t *testing.T) {
	p := newPeerRuntimeTestPeer(t)
	p.conn = &scriptedConn{reads: []scriptedRead{{
		data: mustPeerRuntimeFrameBytes(t, p, message{Command: messageBlockTxn, Payload: make([]byte, 33)}),
	}}}
	err := p.run(context.Background())
	if err == nil || err.Error() != "message exceeds command cap" {
		t.Fatalf("run err=%v, want command cap error", err)
	}
	p.applyPostHandshakeDisconnectError(err)
	state := p.snapshotState()
	if state.BanScore != 0 || !strings.Contains(state.LastError, "unexpected blocktxn") {
		t.Fatalf("state=%+v, want unexpected blocktxn diagnostic without ban", state)
	}
}

func TestRunIgnoresUnexpectedBlockTxnAfterCompactNegotiation(t *testing.T) {
	p := newPeerRuntimeTestPeer(t)
	p.service.cfg.EnableCompactReceive = true
	p.setRemoteCompactMode(compactModeSnapshot{Mode: 1, Version: compactRelayVersion})
	p.conn = &scriptedConn{reads: []scriptedRead{{
		data: mustPeerRuntimeFrameBytes(t, p, message{Command: messageBlockTxn, Payload: make([]byte, blockTxnHashPayloadBytes)}),
	}}}
	if err := p.run(context.Background()); err != nil {
		t.Fatalf("run unexpected blocktxn: %v", err)
	}
	state := p.snapshotState()
	if state.BanScore != 0 || !strings.Contains(state.LastError, "ignored unexpected blocktxn") {
		t.Fatalf("state=%+v, want ignored unexpected blocktxn without ban", state)
	}
}

func TestRunCapsUnexpectedBlockTxnBodyAfterCompactNegotiation(t *testing.T) {
	p := newPeerRuntimeTestPeer(t)
	p.service.cfg.EnableCompactReceive = true
	p.setRemoteCompactMode(compactModeSnapshot{Mode: 1, Version: compactRelayVersion})
	p.conn = &scriptedConn{reads: []scriptedRead{{
		data: mustPeerRuntimeFrameBytes(t, p, message{Command: messageBlockTxn, Payload: make([]byte, blockTxnHashPayloadBytes+1)}),
	}}}
	err := p.run(context.Background())
	if err == nil || err.Error() != "message exceeds command cap" {
		t.Fatalf("run err=%v, want command cap error", err)
	}
	p.applyPostHandshakeDisconnectError(err)
	state := p.snapshotState()
	if state.BanScore != 0 || !strings.Contains(state.LastError, "unexpected blocktxn") {
		t.Fatalf("state=%+v, want unexpected blocktxn diagnostic without ban", state)
	}
}

func TestRunPropagatesUnexpectedBlockTxnChecksumFailure(t *testing.T) {
	p := newPeerRuntimeTestPeer(t)
	p.service.cfg.EnableCompactReceive = true
	p.setRemoteCompactMode(compactModeSnapshot{Mode: 1, Version: compactRelayVersion})
	payload := make([]byte, blockTxnHashPayloadBytes)
	header, err := buildEnvelopeHeader(networkMagic(p.service.cfg.PeerRuntimeConfig.Network), messageBlockTxn, payload)
	if err != nil {
		t.Fatalf("buildEnvelopeHeader: %v", err)
	}
	header[20] ^= 0xff
	p.conn = &scriptedConn{reads: []scriptedRead{{
		data: append(header[:], payload...),
	}}}
	err = p.run(context.Background())
	if err == nil || err.Error() != "invalid envelope checksum" {
		t.Fatalf("run err=%v, want invalid envelope checksum", err)
	}
}

func TestRunDoesNotBanUnexpectedBlockTxnMessageCap(t *testing.T) {
	p := newPeerRuntimeTestPeer(t)
	p.service.cfg.PeerRuntimeConfig.MaxMessageSize = 1
	header, err := buildEnvelopeHeader(
		networkMagic(p.service.cfg.PeerRuntimeConfig.Network),
		messageBlockTxn,
		[]byte{0x01, 0x02},
	)
	if err != nil {
		t.Fatalf("buildEnvelopeHeader: %v", err)
	}
	p.conn = &scriptedConn{reads: []scriptedRead{{data: header[:]}}}

	err = p.run(context.Background())
	if err == nil || err.Error() != "message exceeds cap" {
		t.Fatalf("run err=%v, want message cap error", err)
	}
	p.applyPostHandshakeDisconnectError(err)
	state := p.snapshotState()
	if state.BanScore != 0 || !strings.Contains(state.LastError, "unexpected blocktxn") {
		t.Fatalf("state=%+v, want unexpected blocktxn diagnostic without ban", state)
	}
}

func TestRunDoesNotClearActiveBlockTxnOnGlobalMessageCap(t *testing.T) {
	p := newPeerRuntimeTestPeer(t)
	p.service.cfg.EnableCompactReceive = true
	p.service.cfg.PeerRuntimeConfig.MaxMessageSize = 1
	blockHash := [32]byte{0x62}
	p.setRemoteCompactMode(compactModeSnapshot{Mode: 1, Version: compactRelayVersion})
	p.setCompactOutstandingRequest(compactOutstandingTestRequest(blockHash))
	header, err := buildEnvelopeHeader(
		networkMagic(p.service.cfg.PeerRuntimeConfig.Network),
		messageBlockTxn,
		append(blockHash[:], 0x01),
	)
	if err != nil {
		t.Fatalf("buildEnvelopeHeader: %v", err)
	}
	p.conn = &scriptedConn{reads: []scriptedRead{{data: header[:]}}}

	err = p.run(context.Background())
	if err == nil || err.Error() != "message exceeds cap" {
		t.Fatalf("run err=%v, want message cap error", err)
	}
	p.applyPostHandshakeDisconnectError(err)
	state := p.snapshotState()
	if state.BanScore != 0 || !strings.Contains(state.LastError, "message exceeds cap: blocktxn") {
		t.Fatalf("state=%+v, want global cap disconnect without ban", state)
	}
	if p.blockTxnPayloadCap() == 0 {
		t.Fatal("global cap disconnect cleared unclassified active outstanding request")
	}
}

func TestRunBansShortOverCapBlockTxn(t *testing.T) {
	p := newPeerRuntimeTestPeer(t)
	p.service.cfg.EnableCompactReceive = true
	blockHash := [32]byte{0x65}
	p.setRemoteCompactMode(compactModeSnapshot{Mode: 1, Version: compactRelayVersion})
	p.setCompactOutstandingRequest(compactOutstandingRequest{BlockHash: blockHash, BlockTxnPayloadCap: 16})
	payload := blockHash[:17]
	p.conn = &scriptedConn{reads: []scriptedRead{{
		data: mustPeerRuntimeFrameBytes(t, p, message{Command: messageBlockTxn, Payload: payload}),
	}}}
	err := p.run(context.Background())
	if err == nil || err.Error() != "message exceeds command cap" {
		t.Fatalf("run err=%v, want command cap error", err)
	}
	p.applyPostHandshakeDisconnectError(err)
	state := p.snapshotState()
	if state.BanScore == 0 || !strings.Contains(state.LastError, "blocktxn payload exceeds outstanding cap") {
		t.Fatalf("state=%+v, want outstanding cap ban", state)
	}
	if p.blockTxnPayloadCap() != 0 {
		t.Fatal("short over-cap blocktxn left outstanding request")
	}
}

func TestRunRejectsOversizedBlockTxnBeforeChecksum(t *testing.T) {
	p := newPeerRuntimeTestPeer(t)
	p.service.cfg.EnableCompactReceive = true
	blockHash := [32]byte{0x64}
	p.setRemoteCompactMode(compactModeSnapshot{Mode: 1, Version: compactRelayVersion})
	p.setCompactOutstandingRequest(compactOutstandingTestRequest(blockHash))
	payload := append(blockHash[:], make([]byte, 33)...)
	header, err := buildEnvelopeHeader(networkMagic(p.service.cfg.PeerRuntimeConfig.Network), messageBlockTxn, payload)
	if err != nil {
		t.Fatalf("buildEnvelopeHeader: %v", err)
	}
	header[20] ^= 0xff
	p.conn = &scriptedConn{reads: []scriptedRead{{
		data: append(header[:], payload...),
	}}}
	err = p.run(context.Background())
	if err == nil || err.Error() != "message exceeds command cap" {
		t.Fatalf("run err=%v, want command cap error", err)
	}
}

func TestRunDisconnectsOversizedStaleBlockTxnWithoutBan(t *testing.T) {
	p := newPeerRuntimeTestPeer(t)
	p.service.cfg.EnableCompactReceive = true
	activeHash := [32]byte{0x66}
	staleHash := [32]byte{0x77}
	p.setRemoteCompactMode(compactModeSnapshot{Mode: 1, Version: compactRelayVersion})
	p.setCompactOutstandingRequest(compactOutstandingTestRequest(activeHash))
	payload := append(staleHash[:], make([]byte, 33)...)
	p.conn = &scriptedConn{reads: []scriptedRead{{
		data: mustPeerRuntimeFrameBytes(t, p, message{Command: messageBlockTxn, Payload: payload}),
	}}}
	err := p.run(context.Background())
	requireBlockTxnStaleBodyError(t, err)
	p.applyPostHandshakeDisconnectError(err)
	state := p.snapshotState()
	if state.BanScore != 0 || !strings.Contains(state.LastError, "stale blocktxn response has body") {
		t.Fatalf("state=%+v, want stale body disconnect without ban", state)
	}
	if p.blockTxnPayloadCap() == 0 {
		t.Fatal("oversized stale blocktxn cleared active outstanding request")
	}
}

func TestRunDisconnectsStaleBlockTxnBodyWithoutBan(t *testing.T) {
	p := newPeerRuntimeTestPeer(t)
	p.service.cfg.EnableCompactReceive = true
	activeHash := [32]byte{0x68}
	staleHash := [32]byte{0x78}
	p.setRemoteCompactMode(compactModeSnapshot{Mode: 1, Version: compactRelayVersion})
	p.setCompactOutstandingRequest(compactOutstandingTestRequest(activeHash))
	payload := append(staleHash[:], 0x01)
	p.conn = &scriptedConn{reads: []scriptedRead{{
		data: mustPeerRuntimeFrameBytes(t, p, message{Command: messageBlockTxn, Payload: payload}),
	}}}
	err := p.run(context.Background())
	requireBlockTxnStaleBodyError(t, err)
	p.applyPostHandshakeDisconnectError(err)
	state := p.snapshotState()
	if state.BanScore != 0 || !strings.Contains(state.LastError, "stale blocktxn response has body") {
		t.Fatalf("state=%+v, want stale body disconnect without ban", state)
	}
	if p.blockTxnPayloadCap() == 0 {
		t.Fatal("stale body disconnect cleared active outstanding request")
	}
}

func TestRunRejectsStaleBlockTxnBodyBeforeChecksum(t *testing.T) {
	p := newPeerRuntimeTestPeer(t)
	p.service.cfg.EnableCompactReceive = true
	activeHash := [32]byte{0x66}
	staleHash := [32]byte{0x77}
	p.setRemoteCompactMode(compactModeSnapshot{Mode: 1, Version: compactRelayVersion})
	p.setCompactOutstandingRequest(compactOutstandingRequest{BlockHash: activeHash, BlockTxnPayloadCap: 128})
	payload := append(staleHash[:], make([]byte, 33)...)
	header, err := buildEnvelopeHeader(networkMagic(p.service.cfg.PeerRuntimeConfig.Network), messageBlockTxn, payload)
	if err != nil {
		t.Fatalf("buildEnvelopeHeader: %v", err)
	}
	header[20] ^= 0xff
	p.conn = &scriptedConn{reads: []scriptedRead{{data: append(header[:], payload...)}}}
	err = p.run(context.Background())
	requireBlockTxnStaleBodyError(t, err)
	p.applyPostHandshakeDisconnectError(err)
	state := p.snapshotState()
	if state.BanScore != 0 || !strings.Contains(state.LastError, "stale blocktxn response has body") {
		t.Fatalf("state=%+v, want stale body disconnect without ban", state)
	}
	if p.blockTxnPayloadCap() == 0 {
		t.Fatal("stale body before checksum cleared active outstanding request")
	}
}

func TestRunPropagatesBlockTxnPrefixReadFailure(t *testing.T) {
	p, ck := setupCompactFallbackPeer(t)
	p.service.cfg.PeerRuntimeConfig.ReadDeadline = time.Hour
	blockHash := [32]byte{0x11}
	payload := append(blockHash[:], make([]byte, 33)...)
	header, err := buildEnvelopeHeader(networkMagic(p.service.cfg.PeerRuntimeConfig.Network), messageBlockTxn, payload)
	if err != nil {
		t.Fatalf("buildEnvelopeHeader: %v", err)
	}
	conn := &expiryWakeConn{scriptedConn: scriptedConn{reads: []scriptedRead{{data: header[:]}}}}
	var initialDeadline time.Time
	conn.onRead = func(n int) {
		if n == 1 {
			initialDeadline = conn.readDeadlines[len(conn.readDeadlines)-1]
			ck.advance(5 * time.Second)
		}
		if n == 2 && (initialDeadline.IsZero() || !conn.readDeadlines[len(conn.readDeadlines)-1].Before(initialDeadline)) {
			t.Fatalf("blocktxn prefix deadlines=%v, want promoted inherited deadline before %v", conn.readDeadlines, initialDeadline)
		}
	}
	p.conn = conn
	err = p.run(context.Background())
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("run err=%v, want prefix short-read error", err)
	}
}

func TestBlockTxnPrefixWithoutOutstandingDoesNotMatch(t *testing.T) {
	p := newPeerRuntimeTestPeer(t)
	blockHash := [32]byte{0x6a}
	prefix := append([]byte(nil), blockHash[:]...)
	if p.blockTxnPrefixMatchesOutstanding(prefix) {
		t.Fatal("blocktxn prefix matched without outstanding request")
	}
	if p.blockTxnPrefixMatchesOutstanding(prefix[:blockTxnHashPayloadBytes-1]) {
		t.Fatal("short blocktxn prefix matched outstanding request")
	}
}

func TestRunPropagatesMatchedBlockTxnChecksumFailure(t *testing.T) {
	p := newPeerRuntimeTestPeer(t)
	p.service.cfg.EnableCompactReceive = true
	blockHash := [32]byte{0x67}
	p.setRemoteCompactMode(compactModeSnapshot{Mode: 1, Version: compactRelayVersion})
	p.setCompactOutstandingRequest(compactOutstandingRequest{BlockHash: blockHash, BlockTxnPayloadCap: 128})
	payload := append(blockHash[:], make([]byte, 33)...)
	header, err := buildEnvelopeHeader(networkMagic(p.service.cfg.PeerRuntimeConfig.Network), messageBlockTxn, payload)
	if err != nil {
		t.Fatalf("buildEnvelopeHeader: %v", err)
	}
	header[20] ^= 0xff
	p.conn = &scriptedConn{reads: []scriptedRead{{data: append(header[:], payload...)}}}
	err = p.run(context.Background())
	if err == nil || err.Error() != "invalid envelope checksum" {
		t.Fatalf("run err=%v, want invalid envelope checksum", err)
	}
}

func TestApplyBlockTxnCapDisconnectBansActiveCommandCap(t *testing.T) {
	p := newPeerRuntimeTestPeer(t)
	p.setCompactOutstandingRequest(compactOutstandingTestRequest([32]byte{0x63}))
	p.applyPostHandshakeDisconnectError(commandPayloadCapError{command: messageBlockTxn})
	state := p.snapshotState()
	if state.BanScore == 0 || !strings.Contains(state.LastError, "blocktxn payload exceeds outstanding cap") {
		t.Fatalf("state=%+v, want active command cap ban", state)
	}
	if p.blockTxnPayloadCap() != 0 {
		t.Fatal("active command cap error left outstanding request")
	}
}

func TestRunBansActiveBlockTxnCapOverflow(t *testing.T) {
	p := newPeerRuntimeTestPeer(t)
	p.service.cfg.EnableCompactReceive = true
	blockHash := [32]byte{0x66}
	p.setRemoteCompactMode(compactModeSnapshot{Mode: 1, Version: compactRelayVersion})
	p.setCompactOutstandingRequest(compactOutstandingTestRequest(blockHash))
	payload := append(blockHash[:], make([]byte, 33)...)
	p.conn = &scriptedConn{reads: []scriptedRead{{
		data: mustPeerRuntimeFrameBytes(t, p, message{Command: messageBlockTxn, Payload: payload}),
	}}}
	err := p.run(context.Background())
	if err == nil || err.Error() != "message exceeds command cap" {
		t.Fatalf("run err=%v, want command cap error", err)
	}
	p.applyPostHandshakeDisconnectError(err)
	state := p.snapshotState()
	if state.BanScore == 0 || !strings.Contains(state.LastError, "blocktxn payload exceeds outstanding cap") {
		t.Fatalf("state=%+v, want active blocktxn cap overflow ban", state)
	}
	if p.blockTxnPayloadCap() != 0 {
		t.Fatal("active blocktxn cap overflow left dynamic blocktxn cap open")
	}
}

func TestRunFallsBackAndClearsExpiredCompactOutstandingOnIdleTimeout(t *testing.T) {
	p, ck := setupCompactFallbackPeer(t)
	conn := &expiryWakeConn{scriptedConn: scriptedConn{reads: []scriptedRead{{err: timeoutErr{}}, {err: io.EOF}}}}
	conn.expireOnRead(ck, 1)
	p.conn = conn

	requireNoCompactErr(t, p.run(context.Background()), "run idle compact fallback")
	requireFirstGetDataBlock(t, p, conn.Bytes(), [32]byte{0x11})
	p, ck = setupCompactFallbackPeer(t)
	ctx, cancel := context.WithCancel(context.Background())
	p.service.cfg.Now = func() time.Time { cancel(); return ck.now.Add(compactOutstandingRequestTTL + time.Second) }
	p.conn = &scriptedConn{}
	p.writeMu.Lock()
	_, committed, err := p.sendExpiredCompactOutstandingFallback(ctx, time.Now().Add(time.Minute), nil)
	p.writeMu.Unlock()
	if committed || err != nil || p.conn.(*scriptedConn).Len() != 0 || p.compact.outstanding == nil {
		t.Fatalf("cancel-after-snapshot committed=%v err=%v bytes=%d", committed, err, p.conn.(*scriptedConn).Len())
	}
	p, ck = setupCompactFallbackPeer(t)
	ck.advance(compactOutstandingRequestTTL + time.Second)
	ctx, cancel = context.WithCancel(context.Background())
	conn = &expiryWakeConn{scriptedConn: scriptedConn{writeHook: func(int) { cancel() }}}
	p.conn = conn
	_, committed, err = p.sendExpiredCompactOutstandingFallback(ctx, time.Now().Add(time.Minute), nil)
	if committed || err != nil || p.compact.outstanding == nil {
		t.Fatalf("cancel-during-write committed=%v err=%v outstanding=%+v", committed, err, p.compact.outstanding)
	}
	requireFirstGetDataBlock(t, p, conn.Bytes(), [32]byte{0x11})
}

func TestRunDrainsLateBlockTxnBodyAfterExpiryFallback(t *testing.T) {
	blockHash := [32]byte{0x11}
	req := compactOutstandingTestRequest(blockHash)
	payload := append(blockHash[:], 0x01)
	p, conn, err := runExpiredLateBlockTxnFrame(t, req, payload, message{Command: messageVersion})
	state := p.snapshotState()
	if err == nil || !strings.Contains(err.Error(), "invalid version message after handshake") || state.BanScore != 0 || !strings.Contains(state.LastError, "ignored late blocktxn response") {
		t.Fatalf("run err=%v state=%+v, want next frame after drained late blocktxn with diagnostic", err, state)
	}
	requireFirstGetDataBlock(t, p, conn.Bytes(), blockHash)
	p, ck := setupCompactFallbackPeer(t)
	frameBytes := mustPeerRuntimeFrameBytes(t, p, message{Command: messageHeaders, Payload: []byte{0x01}})
	lateFrame := mustPeerRuntimeFrameBytes(t, p, message{Command: messageBlockTxn, Payload: payload})
	wakeConn := &expiryWakeConn{scriptedConn: scriptedConn{reads: []scriptedRead{
		{data: frameBytes[:wireHeaderSize]}, {err: timeoutErr{}}, {data: frameBytes[wireHeaderSize:]}, {data: lateFrame}, {data: mustPeerRuntimeFrameBytes(t, p, message{Command: messageVersion})},
	}}}
	wakeConn.expireOnRead(ck, 2)
	p.conn = wakeConn
	if err := p.run(context.Background()); err == nil || !strings.Contains(err.Error(), "invalid version message after handshake") {
		t.Fatalf("payload-expiry run err=%v, want next frame after drained late blocktxn", err)
	}
	for _, split := range []int{1, blockTxnHashPayloadBytes} {
		p, ck := setupCompactFallbackPeer(t)
		payload := append(append([]byte{0x11}, make([]byte, blockTxnHashPayloadBytes-1)...), 0x01)
		raw := mustPeerRuntimeFrameBytes(t, p, message{Command: messageBlockTxn, Payload: payload})
		conn := &expiryWakeConn{scriptedConn: scriptedConn{reads: []scriptedRead{{data: raw[:wireHeaderSize]}, {data: payload[:split]}, {err: timeoutErr{}}, {data: payload[split:]}, {data: mustPeerRuntimeFrameBytes(t, p, message{Command: messageVersion})}}}}
		conn.expireOnRead(ck, 3)
		p.conn = conn
		err := p.run(context.Background())
		if err == nil || !strings.Contains(err.Error(), "invalid version message after handshake") || p.compact.outstanding != nil || p.snapshotState().LastError != errLateBlockTxnIgnored.Error() || conn.writeCount != 2 {
			t.Fatalf("split=%d err=%v state=%+v outstanding=%+v writes=%d", split, err, p.snapshotState(), p.compact.outstanding, conn.writeCount)
		}
		requireFirstGetDataBlock(t, p, conn.Bytes(), [32]byte{0x11})
	}
	oldHash, activeHash := [32]byte{0x31}, [32]byte{0x41}
	p, ck = setupCompactFallbackPeer(t)
	p.activateCompactOutstandingRequest(compactOutstandingTestRequest(oldHash))
	ck.advance(compactOutstandingRequestTTL + time.Second)
	payload = append(oldHash[:], 0x01)
	raw := mustPeerRuntimeFrameBytes(t, p, message{Command: messageBlockTxn, Payload: payload})
	staleConn := &expiryWakeConn{scriptedConn: scriptedConn{reads: []scriptedRead{{data: raw[:wireHeaderSize]}, {data: payload[:blockTxnHashPayloadBytes]}, {err: timeoutErr{}}, {data: payload[blockTxnHashPayloadBytes:]}}}}
	staleConn.expireOnRead(ck, 3)
	staleWake := staleConn.onRead
	staleConn.onRead = func(n int) {
		if n == 1 {
			p.activateCompactOutstandingRequest(compactOutstandingTestRequest(activeHash))
		}
		staleWake(n)
	}
	p.conn = staleConn
	err = p.run(context.Background())
	requireBlockTxnStaleBodyError(t, err)
	if p.compact.outstanding != nil || p.snapshotState().LastError != "" || staleConn.writeCount != 4 {
		t.Fatalf("old/active err=%v state=%+v outstanding=%+v writes=%d", err, p.snapshotState(), p.compact.outstanding, staleConn.writeCount)
	}
	written := staleConn.Bytes()
	first, err := readFrameHeader(bytes.NewReader(written), networkMagic(p.service.cfg.PeerRuntimeConfig.Network), p.service.cfg.PeerRuntimeConfig.MaxMessageSize)
	if err != nil {
		t.Fatalf("first fallback header: %v", err)
	}
	requireFirstGetDataBlock(t, p, written[wireHeaderSize+int(first.Size):], activeHash)
	p, ck = setupCompactFallbackPeer(t)
	payload = append(append([]byte{0x11}, make([]byte, blockTxnHashPayloadBytes-1)...), 0x01)
	raw = mustPeerRuntimeFrameBytes(t, p, message{Command: messageBlockTxn, Payload: payload})
	terminalConn := &expiryWakeConn{scriptedConn: scriptedConn{reads: []scriptedRead{{data: raw[:wireHeaderSize]}, {data: payload[:blockTxnHashPayloadBytes]}, {err: timeoutErr{}}}}}
	terminalConn.writeHook = func(int) { p.service.cfg.PeerRuntimeConfig.ReadDeadline = time.Nanosecond }
	terminalConn.expireOnRead(ck, 3)
	p.conn = terminalConn
	_, late, err := p.readPostHandshakeFrame(context.Background(), &compactOutstandingRequest{BlockHash: [32]byte{0x99}})
	if !isPartialFrameTimeout(err) || late == nil || late.BlockHash != [32]byte{0x11} || p.compact.outstanding != nil || p.snapshotState().LastError != "" {
		t.Fatalf("err=%v late=%+v outstanding=%+v state=%+v", err, late, p.compact.outstanding, p.snapshotState())
	}
	activeHash, oldHash = [32]byte{0x31}, [32]byte{0x41}
	for outcome, want := range []string{io.ErrUnexpectedEOF.Error(), "invalid envelope checksum"} {
		p, ck = setupCompactFallbackPeer(t)
		p.activateCompactOutstandingRequest(compactOutstandingTestRequest(activeHash))
		payload = append(activeHash[:], 0x01)
		raw = mustPeerRuntimeFrameBytes(t, p, message{Command: messageBlockTxn, Payload: payload})
		tail := scriptedRead{err: io.EOF}
		if outcome != 0 {
			raw[20] ^= 0xff
			tail = scriptedRead{data: payload[blockTxnHashPayloadBytes:]}
		}
		conn := &expiryWakeConn{scriptedConn: scriptedConn{reads: []scriptedRead{{data: raw[:wireHeaderSize]}, {data: payload[:blockTxnHashPayloadBytes]}, {err: timeoutErr{}}, tail}}}
		conn.expireOnRead(ck, 3)
		p.conn = conn
		_, late, err = p.readPostHandshakeFrame(context.Background(), &compactOutstandingRequest{BlockHash: oldHash})
		if late == nil || late.BlockHash != activeHash || err == nil || err.Error() != want || p.snapshotState().LastError != "" {
			t.Fatalf("outcome=%d err=%v late=%+v state=%+v", outcome, err, late, p.snapshotState())
		}
	}
}

func TestRunCapsLateBlockTxnBodyAfterExpiryFallbackByOutstandingRequest(t *testing.T) {
	blockHash := [32]byte{0x12}
	req := compactOutstandingTestRequest(blockHash)
	req.BlockTxnPayloadCap = blockTxnHashPayloadBytes
	p, conn, err := runExpiredLateBlockTxnFrame(t, req, append(blockHash[:], 0x01))
	if err == nil || err.Error() != "message exceeds command cap" {
		t.Fatalf("run err=%v, want expired outstanding cap error", err)
	}
	requireFirstGetDataBlock(t, p, conn.Bytes(), blockHash)
}

func TestRunResetsReadDeadlineBeforeLateBlockTxnDrainAfterExpiryFallback(t *testing.T) {
	blockHash := [32]byte{0x13}
	req := compactOutstandingTestRequest(blockHash)
	beforeRun := time.Now()
	p, conn, err := runExpiredLateBlockTxnFrame(t, req, append(blockHash[:], 0x01), message{Command: messageVersion})
	if err == nil || !strings.Contains(err.Error(), "invalid version message after handshake") {
		t.Fatalf("run err=%v, want next frame after late blocktxn drain", err)
	}
	requireFirstGetDataBlock(t, p, conn.Bytes(), blockHash)
	if len(conn.readDeadlines) == 0 || !conn.readDeadlines[0].After(beforeRun.Add(p.service.cfg.PeerRuntimeConfig.ReadDeadline/2)) {
		t.Fatalf("read deadlines=%v, want reset normal deadline after expired compact wake", conn.readDeadlines)
	}
}

func TestRunKeepsActiveCompactDeadlineWithStaleLateBlockTxnContext(t *testing.T) {
	p, ck := setupCompactFallbackPeer(t)
	ck.advance(compactOutstandingRequestTTL + time.Second)
	p.service.cfg.PeerRuntimeConfig.ReadDeadline = time.Hour
	conn := &scriptedConn{
		reads:     []scriptedRead{{data: mustPeerRuntimeFrameBytes(t, p, message{Command: messageVersion})}},
		writeHook: func(int) { p.activateCompactOutstandingRequest(compactOutstandingTestRequest([32]byte{0x23})) },
	}
	p.conn = conn

	if err := p.run(context.Background()); err == nil {
		t.Fatal("run succeeded, want post-handshake version stop")
	}
	if len(conn.readDeadlines) == 0 || conn.readDeadlines[0].After(time.Now().Add(time.Minute)) {
		t.Fatalf("read deadlines=%v, want active compact expiry before normal read deadline", conn.readDeadlines)
	}
}

func TestRunRejectsShortLateBlockTxnAfterExpiryFallback(t *testing.T) {
	blockHash := [32]byte{0x14}
	req := compactOutstandingTestRequest(blockHash)
	p, conn, err := runExpiredLateBlockTxnFrame(t, req, blockHash[:blockTxnHashPayloadBytes-1])
	if err == nil || !strings.Contains(err.Error(), "blocktxn payload missing block hash") {
		t.Fatalf("run err=%v, want short late blocktxn rejection", err)
	}
	requireFirstGetDataBlock(t, p, conn.Bytes(), blockHash)
}

func TestRunRejectsWrongHashLateBlockTxnBodyAfterExpiryFallback(t *testing.T) {
	blockHash := [32]byte{0x15}
	staleHash := [32]byte{0x25}
	req := compactOutstandingTestRequest(blockHash)
	p, conn, err := runExpiredLateBlockTxnFrame(t, req, append(staleHash[:], 0x01))
	requireBlockTxnStaleBodyError(t, err)
	requireFirstGetDataBlock(t, p, conn.Bytes(), blockHash)
}

func TestReadLateBlockTxnKeepsActiveResponseAndThenIgnoresLateContext(t *testing.T) {
	oldHash, activeHash := [32]byte{0x15}, [32]byte{0x35}
	activePayload := append(activeHash[:], bytes.Repeat([]byte{0x01}, 33)...)
	oldPayload := append(oldHash[:], 0x01)
	p := setupLateBlockTxnReadPeer(t, compactOutstandingRequest{BlockHash: activeHash, BlockTxnPayloadCap: 128}, activePayload, oldPayload)
	lateCtx := &compactOutstandingRequest{BlockHash: oldHash, BlockTxnPayloadCap: 64}

	frame, lateCtx, err := p.readPostHandshakeFrame(context.Background(), lateCtx)
	if err != nil {
		t.Fatalf("read late blocktxn with active response: %v", err)
	}
	if lateCtx == nil {
		t.Fatal("active response cleared stale late blocktxn context")
	}
	if frame.Command != messageBlockTxn || !bytes.Equal(frame.Payload, activePayload) {
		t.Fatalf("frame=%+v, want active blocktxn payload", frame)
	}
	_, lateCtx, err = p.readPostHandshakeFrame(context.Background(), lateCtx)
	if !errors.Is(err, errLateBlockTxnIgnored) || lateCtx != nil {
		t.Fatalf("stale late read err=%v lateCtx=%+v, want ignored late blocktxn and cleared context", err, lateCtx)
	}
}

func TestReadLateBlockTxnActiveCapErrorPreservesLateContext(t *testing.T) {
	oldHash, activeHash := [32]byte{0x15}, [32]byte{0x35}
	activePayload := append(activeHash[:], bytes.Repeat([]byte{0x01}, 33)...)
	p := setupLateBlockTxnReadPeer(t, compactOutstandingRequest{BlockHash: activeHash, BlockTxnPayloadCap: 64}, activePayload)

	_, lateCtx, err := p.readPostHandshakeFrame(context.Background(), &compactOutstandingRequest{BlockHash: oldHash, BlockTxnPayloadCap: 128})
	if err == nil || err.Error() != "message exceeds command cap" || lateCtx == nil {
		t.Fatalf("active cap err=%v lateCtx=%+v, want cap error preserving late context", err, lateCtx)
	}
	for i, responseHash := range [][32]byte{oldHash, activeHash} {
		p, ck := setupCompactFallbackPeer(t)
		p.activateCompactOutstandingRequest(compactOutstandingRequest{BlockHash: activeHash, BlockTxnPayloadCap: blockTxnHashPayloadBytes})
		payload := append(responseHash[:], 0x01)
		raw := mustPeerRuntimeFrameBytes(t, p, message{Command: messageBlockTxn, Payload: payload})
		conn := &expiryWakeConn{scriptedConn: scriptedConn{reads: []scriptedRead{{data: raw[:wireHeaderSize]}, {data: payload[:1]}, {err: timeoutErr{}}, {data: payload[1:blockTxnHashPayloadBytes]}}}}
		conn.expireOnRead(ck, 3)
		wake := conn.onRead
		conn.onRead = func(n int) {
			wake(n)
			if i == 1 && n == 4 {
				p.service.cfg.PeerRuntimeConfig.ReadDeadline = time.Nanosecond
			}
		}
		p.conn = conn
		_, next, err := p.readPostHandshakeFrame(context.Background(), &compactOutstandingRequest{BlockHash: oldHash})
		var stale blockTxnStaleBodyError
		valid := i == 0 && errors.As(err, &stale) && next == nil || i == 1 && isPartialFrameTimeout(err) && next != nil && next.BlockHash == activeHash
		if !valid || p.compact.outstanding != nil || p.snapshotState().LastError != "" {
			t.Fatalf("case=%d err=%v next=%+v outstanding=%+v state=%+v", i, err, next, p.compact.outstanding, p.snapshotState())
		}
	}
}

func TestReadLateBlockTxnStaleBodyDoesNotBanActiveOutstanding(t *testing.T) {
	oldHash, activeHash := [32]byte{0x15}, [32]byte{0x35}
	stalePayload := append(oldHash[:], bytes.Repeat([]byte{0x02}, 33)...)
	p := setupLateBlockTxnReadPeer(t, compactOutstandingTestRequest(activeHash), stalePayload)

	_, _, err := p.readPostHandshakeFrame(context.Background(), &compactOutstandingRequest{BlockHash: oldHash, BlockTxnPayloadCap: blockTxnHashPayloadBytes})
	requireBlockTxnStaleBodyError(t, err)
	p.applyPostHandshakeDisconnectError(err)
	if state := p.snapshotState(); state.BanScore != 0 || p.blockTxnPayloadCap() == 0 {
		t.Fatalf("state=%+v activeCap=%d, want stale late cap not active ban/clear", state, p.blockTxnPayloadCap())
	}
}

func setupLateBlockTxnReadPeer(t *testing.T, active compactOutstandingRequest, payloads ...[]byte) *peer {
	t.Helper()
	p := newPeerRuntimeTestPeer(t)
	p.setCompactOutstandingRequest(active)
	reads := make([]scriptedRead, 0, len(payloads))
	for _, payload := range payloads {
		frame := message{Command: messageBlockTxn, Payload: payload}
		reads = append(reads, scriptedRead{data: mustPeerRuntimeFrameBytes(t, p, frame)})
	}
	p.conn = &scriptedConn{reads: reads}
	return p
}

func TestRunIgnoresHashOnlyStaleLateBlockTxnAfterExpiryFallback(t *testing.T) {
	blockHash := [32]byte{0x16}
	staleHash := [32]byte{0x26}
	req := compactOutstandingTestRequest(blockHash)
	p, conn, err := runExpiredLateBlockTxnFrame(t, req, staleHash[:])
	if err != nil {
		t.Fatalf("run hash-only stale late blocktxn: %v", err)
	}
	requireFirstGetDataBlock(t, p, conn.Bytes(), blockHash)
	if state := p.snapshotState(); state.BanScore != 0 || !strings.Contains(state.LastError, "ignored stale blocktxn response") {
		t.Fatalf("state=%+v, want ignored stale late blocktxn without ban", state)
	}
}

func TestRunRejectsBadChecksumLateBlockTxnAfterExpiryFallback(t *testing.T) {
	blockHash := [32]byte{0x17}
	staleHash := [32]byte{0x27}
	requireBadChecksumLateBlockTxn(t, blockHash, append(staleHash[:], 0x01))
}

func TestRunRejectsBadChecksumShortLateBlockTxnAfterExpiryFallback(t *testing.T) {
	blockHash := [32]byte{0x18}
	requireBadChecksumLateBlockTxn(t, blockHash, blockHash[:blockTxnHashPayloadBytes-1])
}

func TestRunRejectsBadChecksumHashOnlyStaleLateBlockTxnAfterExpiryFallback(t *testing.T) {
	blockHash := [32]byte{0x19}
	staleHash := [32]byte{0x29}
	requireBadChecksumLateBlockTxn(t, blockHash, staleHash[:])
}

func requireBadChecksumLateBlockTxn(t *testing.T, blockHash [32]byte, payload []byte) {
	t.Helper()
	p, ck := setupCompactFallbackPeer(t)
	p.activateCompactOutstandingRequest(compactOutstandingTestRequest(blockHash))
	ck.advance(compactOutstandingRequestTTL + time.Second)
	raw := mustPeerRuntimeFrameBytes(t, p, message{Command: messageBlockTxn, Payload: payload})
	raw[20] ^= 0xff
	p.conn = &scriptedConn{reads: []scriptedRead{{data: raw}}}
	err := p.run(context.Background())
	if err == nil || err.Error() != "invalid envelope checksum" {
		t.Fatalf("payload len=%d err=%v, want checksum failure before semantic classification", len(payload), err)
	}
}

func TestRunDoesNotSendExpiredCompactFallbackAfterContextCancelDuringBlockTxn(t *testing.T) {
	p, ck := setupCompactFallbackPeer(t)
	ck.advance(compactOutstandingRequestTTL + time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p.conn = &scriptedConn{reads: []scriptedRead{{
		data: mustPeerRuntimeFrameBytes(t, p, message{Command: messageBlockTxn, Payload: make([]byte, blockTxnHashPayloadBytes)}),
	}}}

	if err := p.run(ctx); err != nil {
		t.Fatalf("canceled run err=%v", err)
	}
	if p.conn.(*scriptedConn).Len() != 0 {
		t.Fatal("canceled blocktxn run wrote compact fallback")
	}
}

func TestRunZeroByteTimeoutInAStartedFrameWakesOnlyAtItsArmedW(t *testing.T) {
	const headerBudget = 15 * time.Second // RUBIN_L1_P2P_AUX.md Section 2.1
	for _, tc := range []struct {
		name       string
		remaining  time.Duration // the owner's time left to W when the frame starts
		started    bool
		atDeadline bool // the timeout returns at its armed deadline rather than at once
		send       bool
	}{
		{"started frame, early return", time.Second, true, false, false},
		{"started frame, return at W", time.Second, true, true, true},
		{"started frame, W ties the transport deadline", headerBudget - time.Nanosecond, true, true, false},
		{"started frame, W after the transport deadline", headerBudget, true, true, false},
		{"idle control, early return", time.Second, false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p, ck := setupCompactFallbackPeer(t)
				p.service.cfg.PeerRuntimeConfig.ReadDeadline = 0
				ck.advance(compactOutstandingRequestTTL - tc.remaining)
				start := time.Now()
				ping := mustPeerRuntimeFrameBytes(t, p, message{Command: messagePing})
				stop := transportReadStep{data: mustPeerRuntimeFrameBytes(t, p, message{Command: messageVersion})}
				conn := &transportProbeConn{}
				var armed, returned time.Time
				timeout := transportReadStep{err: timeoutErr{}, after: func() {
					if tc.atDeadline {
						reachDeadline(conn.deadlines)
					}
					armed, returned = conn.deadlines[len(conn.deadlines)-1], time.Now()
					ck.advance(tc.remaining + time.Second)
				}}
				conn.steps = []transportReadStep{timeout, {data: ping}, stop}
				if tc.started {
					conn.steps = []transportReadStep{{data: ping[:1]}, timeout, {data: ping[1:]}, stop}
				}
				p.conn = conn
				err := p.run(context.Background())
				wantReturned := start
				if tc.atDeadline {
					wantReturned = armed
				}
				require(t, armed.Equal(start.Add(min(tc.remaining+time.Nanosecond, headerBudget))) && returned.Equal(wantReturned),
					"armed=%v returned=%v, want the earlier of W+1ns and the header budget, returned at %v", armed.Sub(start), returned.Sub(start), wantReturned.Sub(start))
				if tc.send {
					require(t, err != nil && err.Error() == "invalid version message after handshake", "run err=%v, want the stop frame after the fallback", err)
					requireFirstGetDataBlock(t, p, bytes.Join(conn.writes, nil), [32]byte{0x11})
					return
				}
				var partial partialFrameTimeoutError
				require(t, errors.As(err, &partial) && partial.part == "header" && partial.read == 1, "run err=%v, want a header timeout after one byte", err)
				require(t, len(conn.writes) == 0 && conn.stepIdx == 2 && p.compact.outstanding != nil && p.compact.outstanding.BlockHash == [32]byte{0x11},
					"writes=%d step=%d outstanding=%+v, want no fallback, no further read and the request kept", len(conn.writes), conn.stepIdx, p.compact.outstanding)
			})
		})
	}
}

func TestRunStartedFrameAfterTheOwnerDeclinesItsWake(t *testing.T) {
	atW := func(_ *peer, ck *clock, _ context.CancelFunc) { ck.advance(time.Second) }
	for _, tc := range []struct {
		name   string
		atWake []func(p *peer, ck *clock, cancel context.CancelFunc) // one per zero-byte wake returned at its armed deadline
		keep   bool
		sends  bool
		// afterFrame: the fallback is written only after a read past the last wake, not at a wake
		afterFrame bool
	}{
		{"owner a second before W", []func(*peer, *clock, context.CancelFunc){func(*peer, *clock, context.CancelFunc) {}}, true, false, false},
		{"owner exactly at W", []func(*peer, *clock, context.CancelFunc){atW}, true, false, false},
		{"owner at W, then strictly after W", []func(*peer, *clock, context.CancelFunc){atW, func(_ *peer, ck *clock, _ context.CancelFunc) { ck.advance(time.Nanosecond) }}, true, true, false},
		{"owner clock passes W within the declining read", []func(*peer, *clock, context.CancelFunc){func(p *peer, ck *clock, _ context.CancelFunc) {
			ck.advance(time.Second)
			p.service.cfg.Now = func() time.Time {
				now := ck.now
				ck.advance(time.Nanosecond)
				return now
			}
		}}, true, true, true},
		{"request replaced", []func(*peer, *clock, context.CancelFunc){func(p *peer, _ *clock, _ context.CancelFunc) {
			p.activateCompactOutstandingRequest(compactOutstandingTestRequest([32]byte{0x22}))
		}}, false, false, false},
		{"request replaced and already due", []func(*peer, *clock, context.CancelFunc){func(p *peer, ck *clock, _ context.CancelFunc) {
			p.activateCompactOutstandingRequest(compactOutstandingTestRequest([32]byte{0x22}))
			ck.advance(compactOutstandingRequestTTL + time.Nanosecond)
		}}, false, false, false},
		{"request cleared", []func(*peer, *clock, context.CancelFunc){func(p *peer, _ *clock, _ context.CancelFunc) { p.clearCompactOutstandingRequest() }}, false, false, false},
		{"run canceled at W", []func(*peer, *clock, context.CancelFunc){func(_ *peer, ck *clock, cancel context.CancelFunc) {
			ck.advance(time.Second)
			cancel()
		}}, false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p, ck := setupCompactFallbackPeer(t)
				p.service.cfg.PeerRuntimeConfig.ReadDeadline = 0
				ck.advance(compactOutstandingRequestTTL - time.Second)
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				ping := mustPeerRuntimeFrameBytes(t, p, message{Command: messagePing})
				stop := transportReadStep{data: mustPeerRuntimeFrameBytes(t, p, message{Command: messageVersion})}
				conn := &transportProbeConn{recordEvents: true}
				conn.steps = []transportReadStep{{data: ping[:1]}}
				for _, at := range tc.atWake {
					conn.steps = append(conn.steps, transportReadStep{err: timeoutErr{}, after: func() {
						reachDeadline(conn.deadlines)
						at(p, ck, cancel)
					}})
				}
				conn.steps = append(conn.steps, transportReadStep{data: ping[1:]}, stop)
				p.conn = conn
				err := p.run(ctx)
				written := bytes.Join(conn.writes, nil)
				if !tc.keep {
					var partial partialFrameTimeoutError
					require(t, errors.As(err, &partial) && partial.part == "header" && partial.read == 1 && partial.want == 24 && errors.Is(err, os.ErrDeadlineExceeded), "run err=%v, want a header timeout after one byte", err)
					require(t, len(written) == 0 && conn.stepIdx == 2, "writes=%d step=%d, want no fallback and no further read", len(written), conn.stepIdx)
					return
				}
				require(t, err != nil && err.Error() == "invalid version message after handshake" && conn.stepIdx == len(conn.steps),
					"run err=%v step=%d, want the started frame and the stop frame read", err, conn.stepIdx)
				if !tc.sends {
					require(t, len(written) == 0 && p.compact.outstanding != nil && p.compact.outstanding.BlockHash == [32]byte{0x11},
						"writes=%d outstanding=%+v, want no fallback and the request kept", len(written), p.compact.outstanding)
					return
				}
				fallback := mustPeerRuntimeFrameBytes(t, p, message{Command: messageGetData, Payload: append([]byte{MSG_BLOCK}, make([]byte, 32)...)})
				requireFirstGetDataBlock(t, p, written, [32]byte{0x11})
				reads, wakeReads := 0, len(tc.atWake)+1
				for _, ev := range conn.events[:max(slices.Index(conn.events, "write"), 0)] {
					if ev == "read" {
						reads++
					}
				}
				require(t, reads >= wakeReads && (reads > wakeReads) == tc.afterFrame, "%d reads before the fallback write, %d through the last wake; want it after the frame: %v", reads, wakeReads, tc.afterFrame)
				require(t, len(written) == len(fallback) && p.compact.outstanding == nil, "wrote %d bytes outstanding=%+v, want one fallback frame of %d bytes", len(written), p.compact.outstanding, len(fallback))
			})
		})
	}

	t.Run("repeated declines keep the frame's own deadline", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			p, ck := setupCompactFallbackPeer(t)
			p.service.cfg.PeerRuntimeConfig.ReadDeadline = 5 * time.Second
			ck.advance(compactOutstandingRequestTTL - time.Second)
			start := time.Now()
			ping := mustPeerRuntimeFrameBytes(t, p, message{Command: messagePing})
			conn := &transportProbeConn{}
			conn.steps = []transportReadStep{{data: ping[:1]}}
			for range 10 {
				conn.steps = append(conn.steps, transportReadStep{err: timeoutErr{}, after: func() { reachDeadline(conn.deadlines) }})
			}
			p.conn = conn
			err := p.run(context.Background())
			var partial partialFrameTimeoutError
			require(t, errors.As(err, &partial) && partial.part == "header" && partial.read == 1, "run err=%v, want a header timeout after one byte", err)
			last := conn.deadlines[len(conn.deadlines)-1]
			require(t, last.Equal(start.Add(5*time.Second)) && conn.stepIdx == 6 && len(conn.writes) == 0,
				"last deadline %v step=%d writes=%d, want the frame's stall deadline after four declined wakes", last.Sub(start), conn.stepIdx, len(conn.writes))
		})
	})
}

func TestRunKeepsStartedHeaderAliveAcrossCompactExpiry(t *testing.T) {
	p, ck := setupCompactFallbackPeer(t)
	p.service.cfg.PeerRuntimeConfig.ReadDeadline = 0
	frameBytes := mustPeerRuntimeFrameBytes(t, p, message{Command: messagePing})
	stopFrame := mustPeerRuntimeFrameBytes(t, p, message{Command: messageVersion})
	conn := &expiryWakeConn{scriptedConn: scriptedConn{reads: []scriptedRead{
		{data: frameBytes[:1]}, {err: timeoutErr{}}, {data: frameBytes[1:]}, {data: stopFrame},
	}}}
	conn.expireOnRead(ck, 2)
	p.conn = conn
	if err := p.run(context.Background()); err == nil || err.Error() != "invalid version message after handshake" {
		t.Fatalf("run err=%v, want post-handshake version stop", err)
	}
	requireFirstGetDataBlock(t, p, conn.Bytes(), [32]byte{0x11})
}

func TestBlockTxnHashPrefixStopsAtAWindowError(t *testing.T) {
	sentinel := errors.New("hash prefix failure")
	for _, tc := range []struct {
		size        int
		fault, want error
		corrupt     bool
	}{
		{40, sentinel, sentinel, false},
		{100, sentinel, sentinel, false},
		{40, io.EOF, io.ErrUnexpectedEOF, false},
		{100, io.EOF, io.ErrUnexpectedEOF, false},
		{40, os.ErrDeadlineExceeded, os.ErrDeadlineExceeded, false},
		{100, os.ErrDeadlineExceeded, os.ErrDeadlineExceeded, false},
		{32, io.EOF, nil, false},
		{32, io.EOF, nil, true},
	} {
		p, _ := setupCompactFallbackPeer(t)
		payload := append(append([]byte{0x11}, make([]byte, 31)...), bytes.Repeat([]byte{7}, tc.size-32)...)
		conn := &transportProbeConn{steps: []transportReadStep{{data: transportBuildHeader("devnet", "blocktxn", uint32(tc.size), payload, tc.corrupt)}, {data: payload[:32], err: tc.fault}, {data: payload[32:]}}}
		p.conn = conn
		frame, token, err := p.readPostHandshakeFrame(context.Background(), nil)
		require(t, conn.stepIdx == 2 && token == nil, "size %d co-error %v: step=%d token=%v", tc.size, tc.fault, conn.stepIdx, token)
		if tc.size == 32 && !tc.corrupt {
			require(t, err == nil && frame.Command == "blocktxn" && bytes.Equal(frame.Payload, payload), "final frame=%+v err=%v", frame, err)
			continue
		}
		ok := errors.Is(err, tc.want)
		if tc.corrupt {
			ok = err != nil && err.Error() == "invalid envelope checksum"
		}
		var timeout partialFrameTimeoutError
		if errors.Is(tc.fault, os.ErrDeadlineExceeded) {
			ok = ok && errors.As(err, &timeout) && timeout.part == "payload" && timeout.read == 56 && timeout.want == 24+tc.size
		}
		require(t, ok && frame.Command == "" && frame.Payload == nil, "size %d co-error %v: frame=%+v err=%v", tc.size, tc.fault, frame, err)
	}
}

func TestBlockPrefixLatchedFrameErrorStopsBeforeReserving(t *testing.T) {
	payload := bytes.Repeat([]byte{0x5a}, 116)
	for _, held := range []uint64{1000, 1 << 30} {
		for _, clock := range []bool{false, true} {
			synctest.Test(t, func(t *testing.T) {
				pr := newTrwProbe(t, true, true)
				budget := newTestBudget(t, 1<<30)
				pr.p.service.inboundBudget = budget
				mustReserve(t, budget, held)
				_, refused := budget.TryReserveOrSubscribe(1<<30 - held + 1)
				var waiter inboundBlockBudgetError
				require(t, errors.As(refused, &waiter) && waiter.Notification() != nil, "held %d: no waiting notification: %v", held, refused)
				slow := &trwSlowConn{transportProbeConn: pr.conn, failAt: 24 + len(payload)}
				if clock {
					pr.p.service.cfg.PeerRuntimeConfig.ReadDeadline = time.Second
					slow = &trwSlowConn{transportProbeConn: pr.conn, sleepAt: 24 + len(payload), armSleep: time.Second + time.Millisecond}
				}
				pr.p.conn = slow
				pr.conn.steps = []transportReadStep{{data: transportBuildHeader("devnet", "block", uint32(len(payload)), payload, false)}, {data: payload}}
				frame, _, err := pr.p.readPostHandshakeFrame(context.Background(), nil)
				select {
				case <-waiter.Notification():
					t.Fatalf("held %d clock %v: the waiting budget notification closed", held, clock)
				default:
				}
				var partial partialFrameTimeoutError
				cause := errors.Is(err, syscall.EINVAL)
				if clock {
					cause = errors.As(err, &partial) && partial.part == "payload" && partial.read == 140
				}
				require(t, cause && frame.Payload == nil && pr.p.inboundLease == nil, "held %d clock %v: frame=%d err=%v lease=%v", held, clock, len(frame.Payload), err, pr.p.inboundLease)
				requireUsed(t, budget, held)
			})
		}
	}
	synctest.Test(t, func(t *testing.T) {
		pr := newTrwProbe(t, true, true)
		budget := newTestBudget(t, 1<<30)
		pr.p.service.cfg.PeerRuntimeConfig.ReadDeadline = time.Second
		pr.p.conn = &trwSlowConn{transportProbeConn: pr.conn, sleepAt: len(payload), armSleep: time.Second + time.Millisecond}
		pr.conn.steps = []transportReadStep{{data: payload}}
		timing := &postHandshakeFrameTiming{peer: pr.p}
		timing.recordRead(wireHeaderSize, time.Now(), true)
		must(t, timing.validatePayload(uint32(len(payload))), "validate")
		reader := &compactFallbackReader{peer: pr.p, ctx: context.Background(), timing: timing, unrelated: true}
		got, lease, err := readInboundBlockPayload(reader, frameHeader{Command: messageBlock, Size: uint32(len(payload)), Checksum: wireChecksum(payload)}, budget)
		var partial partialFrameTimeoutError
		require(t, got == nil && lease == nil && errors.As(err, &partial) && partial.part == "payload" && partial.read == 140, "expired prefix boundary = (%d, %v, %v)", len(got), lease, err)
		requireUsed(t, budget, 0)
	})
}

func TestBlockReservationChecksTheFrameDeadlineUnderTheBudgetMutex(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		budget := newTestBudget(t, 1<<30)
		mustReserve(t, budget, 1000)
		_, refused := budget.TryReserveOrSubscribe(1<<30 - 999)
		var waiter inboundBlockBudgetError
		require(t, errors.As(refused, &waiter) && waiter.Notification() != nil, "no waiting notification: %v", refused)
		now := time.Now()
		lease, err := budget.tryReserveOrSubscribeBefore(696, now.Add(-time.Nanosecond))
		require(t, lease == nil && errors.Is(err, errInboundBlockFrameExpired), "reservation after the deadline: lease=%v err=%v", lease, err)
		select {
		case <-waiter.Notification():
			t.Fatal("a refused expired reservation closed the waiting notification")
		default:
		}
		requireUsed(t, budget, 1000)
		lease, err = budget.tryReserveOrSubscribeBefore(696, now)
		require(t, err == nil && lease != nil, "reservation at the deadline: %v", err)
		lease.Release()

		full := newTestBudget(t, 1<<30)
		mustReserve(t, full, 1<<30)
		_, refused = full.TryReserveOrSubscribe(1)
		require(t, errors.As(refused, &waiter) && waiter.Notification() != nil, "full budget: no waiting notification: %v", refused)
		lease, err = full.tryReserveOrSubscribeBefore(696, now.Add(-time.Nanosecond))
		var capacity inboundBlockBudgetError
		require(t, lease == nil && errors.Is(err, errInboundBlockFrameExpired) && !errors.As(err, &capacity),
			"full budget after the deadline: lease=%v err=%v, want the frame expiry before the capacity refusal", lease, err)
		select {
		case <-waiter.Notification():
			t.Fatal("a refused expired reservation on a full budget closed the waiting notification")
		default:
		}
		requireUsed(t, full, 1<<30)
	})
	payload := bytes.Repeat([]byte{0x5b}, 117)
	header := frameHeader{Command: messageBlock, Size: uint32(len(payload)), Checksum: wireChecksum(payload)}
	for _, held := range []uint64{1000, 1 << 30} {
		pr := newTrwProbe(t, true, true)
		budget := newTestBudget(t, 1<<30)
		pr.p.service.cfg.PeerRuntimeConfig.ReadDeadline = 3 * time.Second
		mustReserve(t, budget, held)
		_, refused := budget.TryReserveOrSubscribe(1<<30 - held + 1)
		var waiter inboundBlockBudgetError
		require(t, errors.As(refused, &waiter) && waiter.Notification() != nil, "held %d: no waiting notification: %v", held, refused)
		pr.conn.steps = []transportReadStep{{data: payload[:116]}, {data: payload[116:]}}
		timing := &postHandshakeFrameTiming{peer: pr.p}
		reader := &trwReservationProbe{compactFallbackReader: &compactFallbackReader{peer: pr.p, ctx: context.Background(), timing: timing, unrelated: true}, reached: make(chan struct{})}
		type result struct {
			payload []byte
			lease   *inboundBlockLease
			err     error
		}
		done := make(chan result, 1)
		budget.mu.Lock()
		locked := true
		unlock := func() {
			if locked {
				locked = false
				budget.mu.Unlock()
			}
		}
		go func() {
			timing.recordRead(wireHeaderSize, time.Now(), true)
			if err := timing.validatePayload(header.Size); err != nil {
				done <- result{err: err}
				return
			}
			got, lease, err := readInboundBlockPayload(reader, header, budget)
			done <- result{got, lease, err}
		}()
		select {
		case <-reader.reached:
		case got := <-done:
			unlock()
			t.Fatalf("held %d: the reader returned before the reservation: %v", held, got.err)
		case <-time.After(10 * time.Second):
			unlock()
			t.Fatalf("held %d: the reader did not reach the reservation", held)
		}
		parked := waitParkedOnBudgetMutex(10 * time.Second)
		if inTime := !time.Now().After(reader.deadline); !parked || !inTime {
			unlock()
			t.Fatalf("held %d: parked on the budget mutex=%v, observed by the frame deadline=%v", held, parked, inTime)
		}
		time.Sleep(time.Until(reader.deadline) + time.Millisecond)
		unlock()
		var got result
		select {
		case got = <-done:
		case <-time.After(10 * time.Second):
			t.Fatalf("held %d: the reservation did not return", held)
		}
		select {
		case <-waiter.Notification():
			t.Fatalf("held %d: the waiting budget notification closed", held)
		default:
		}
		var partial partialFrameTimeoutError
		require(t, errors.As(got.err, &partial) && partial.part == "payload" && partial.read == 140 && partial.want == 141, "held %d: err=%v", held, got.err)
		require(t, got.payload == nil && got.lease == nil && pr.conn.stepIdx == 1, "held %d: payload=%d lease=%v step=%d", held, len(got.payload), got.lease, pr.conn.stepIdx)
		requireUsed(t, budget, held)
	}
}

// trwReservationProbe is a frame reader that records the frame deadline the block reservation asks
// for and then closes reached.
type trwReservationProbe struct {
	*compactFallbackReader
	reached  chan struct{}
	deadline time.Time
}

func (r *trwReservationProbe) frameDeadline() time.Time {
	r.deadline = r.compactFallbackReader.frameDeadline()
	close(r.reached)
	return r.deadline
}

// waitParkedOnBudgetMutex reports whether, within limit, the reader goroutine of
// TestBlockReservationChecksTheFrameDeadlineUnderTheBudgetMutex is parked in sync.Mutex.Lock called
// directly from the budget reservation.
func waitParkedOnBudgetMutex(limit time.Duration) bool {
	buf := make([]byte, 1<<20)
	for end := time.Now().Add(limit); time.Now().Before(end); time.Sleep(time.Millisecond) {
		n := runtime.Stack(buf, true)
		for n == len(buf) {
			buf = make([]byte, 2*len(buf))
			n = runtime.Stack(buf, true)
		}
		for _, g := range strings.Split(string(buf[:n]), "\n\n") {
			lines := strings.Split(g, "\n")
			if !strings.Contains(lines[0], "[sync.Mutex.Lock") || !strings.Contains(g, "TestBlockReservationChecksTheFrameDeadlineUnderTheBudgetMutex") {
				continue
			}
			for _, line := range lines[1:] {
				if strings.Contains(line, "/node/p2p.") {
					if strings.Contains(line, ".(*inboundBlockBudget).tryReserveOrSubscribeBefore(") {
						return true
					}
					break
				}
			}
		}
	}
	return false
}

// trwSlowIsErr is an error whose classification takes wait.
type trwSlowIsErr struct{ wait time.Duration }

func (e trwSlowIsErr) Error() string { return "slowly classified error" }

func (e trwSlowIsErr) Is(error) bool {
	time.Sleep(e.wait)
	return false
}

func TestRefusedFallbackChargeReleasedAtPeerExit(t *testing.T) {
	s := blockRetryService(t, newTestHarness(t, 1, "127.0.0.1:0", nil).service)
	s.cfg.EnableCompactReceive = true
	s.cfg.PeerRuntimeConfig.ReadDeadline = 0
	s.cfg.PeerRuntimeConfig.WriteDeadline = 100 * time.Millisecond
	var ahead atomic.Int64
	s.cfg.Now = func() time.Time { return time.Now().Add(time.Duration(ahead.Load())) }
	cfg := s.cfg.PeerRuntimeConfig
	local, remote := net.Pipe()
	defer func() { _ = remote.Close() }()
	const addr = "127.0.0.1:19114"
	bound := make(chan struct{})
	var boundOnce sync.Once
	reading := &readEntryConn{Conn: local, onRead: func() {
		s.peersMu.RLock()
		p := s.peers[addr]
		s.peersMu.RUnlock()
		if p == nil {
			return
		}
		p.compactMu.Lock()
		published := p.compact.outstanding != nil && p.compact.outstandingLease != nil
		p.compactMu.Unlock()
		if published {
			boundOnce.Do(func() { close(bound) })
		}
	}}
	handled := make(chan error, 1)
	go func() { handled <- s.handleConn(reading, addr) }()
	must(t, remote.SetDeadline(time.Now().Add(lifecycleWatchdog)), "SetDeadline")
	must(t, completeRemoteHandshake(remote, cfg, testVersionPayload(node.DevnetGenesisChainID(), node.DevnetGenesisBlockHash(), "remote", 0)), "remote handshake")
	readUntil := func(want string) {
		for command := ""; command != want; {
			frame, err := readFrame(remote, networkMagic(cfg.Network), cfg.MaxMessageSize)
			must(t, err, "read until "+want)
			command = frame.Command
		}
	}
	readUntil(messageGetAddr)
	before := usedBytes(s.inboundBudget)
	header, _, _ := compactPartsFromBlockBytes(t, node.DevnetGenesisBlockBytes())
	unknownHeader := compactHeaderWithPrev(header, [32]byte{0xab})
	unknownPartial := message{Command: messageCmpctBlock, Payload: mustEncodeCmpctBlockPayload(t, cmpctBlockPayload{Header: unknownHeader, ShortIDs: []compactShortID{{0xaa}}})}
	for _, frame := range []message{{Command: messageSendCmpct, Payload: consensus.AppendU64le([]byte{1}, compactRelayVersion)}, unknownPartial} {
		must(t, writeFrame(remote, networkMagic(cfg.Network), frame, cfg.MaxMessageSize), "write "+frame.Command)
	}
	readUntil(messageGetBlockTxn)
	select {
	case <-bound:
	case <-time.After(lifecycleWatchdog):
		t.Fatalf("the worker did not enter a read with the request published and its lease bound within %s", lifecycleWatchdog)
	}
	charge := usedBytes(s.inboundBudget) - before
	require(t, charge > 1, "the outstanding request holds %d bytes", charge)
	_, refused := s.inboundBudget.TryReserveOrSubscribe(s.inboundBudget.limit - before - charge + 1)
	var waiter inboundBlockBudgetError
	require(t, errors.As(refused, &waiter) && waiter.Notification() != nil, "no waiting notification: %v", refused)
	s.peersMu.RLock()
	p := s.peers[addr]
	s.peersMu.RUnlock()
	require(t, p != nil, "peer %q is not registered", addr)
	require(t, p.send(messagePing, nil) != nil && p.writeTerminal.Load(), "an unread ping did not fail the stream")
	ahead.Store(int64(compactOutstandingRequestTTL + time.Second))
	_, committed, err := p.sendExpiredCompactOutstandingFallback(context.Background(), time.Now().Add(time.Hour), nil)
	fullBeforeExit, stillRefused := s.inboundBudget.TryReserveOrSubscribe(s.inboundBudget.limit - before)
	var stillWaiting inboundBlockBudgetError
	require(t, fullBeforeExit == nil && errors.As(stillRefused, &stillWaiting) && stillWaiting.Resource() == inboundBudgetCapacityResource && stillWaiting.Notification() == waiter.Notification(), "full budget before exit: %v", stillRefused)
	require(t, !committed && errors.Is(err, errFallbackAfterFailedWrite) && errors.Is(err, net.ErrClosed), "fallback on the failed stream: committed=%v err=%v", committed, err)
	requireEqual(t, usedBytes(s.inboundBudget), before+charge, "used bytes after the refusal")
	select {
	case <-waiter.Notification():
		t.Fatal("the refusal published freed capacity before the peer exited")
	default:
	}
	must(t, writeFrame(remote, networkMagic(cfg.Network), message{Command: messagePong}, cfg.MaxMessageSize), "write pong")
	select {
	case err := <-handled:
		require(t, errors.Is(err, errFallbackAfterFailedWrite), "handleConn returned %v", err)
	case <-time.After(lifecycleWatchdog):
		t.Fatalf("handleConn did not return within %s", lifecycleWatchdog)
	}
	requireEqual(t, p.snapshotState().LastError, errFallbackAfterFailedWrite.Error(), "refused worker diagnostic")
	select {
	case <-waiter.Notification():
	default:
		t.Fatal("the peer exit did not notify the waiting reservation")
	}
	full, err := s.inboundBudget.TryReserveOrSubscribe(s.inboundBudget.limit - before)
	require(t, err == nil, "the full budget after handleConn returned: %v", err)
	full.Release()
	requireReturned(t, lifecycleClose(s), "Close")
}

// readEntryConn is a net.Conn whose Read calls onRead and then reads from Conn.
type readEntryConn struct {
	net.Conn
	onRead func()
}

func (c *readEntryConn) Read(p []byte) (int, error) {
	c.onRead()
	return c.Conn.Read(p)
}

func TestWaitingCompactOutstandingRequestSamplesTheOwnerClockOutsideCompactMu(t *testing.T) {
	p, ck := setupCompactFallbackPeer(t)
	ck.advance(compactOutstandingRequestTTL)
	heldDuringNow := false
	p.service.cfg.Now = func() time.Time {
		if p.compactMu.TryLock() {
			p.compactMu.Unlock()
		} else {
			heldDuringNow = true
		}
		return ck.now
	}
	req := p.compact.outstanding
	require(t, p.waitingCompactOutstandingRequest() == req && !heldDuringNow, "at W: want the request still waiting with the owner clock read outside compactMu (held=%v)", heldDuringNow)
	ck.advance(time.Nanosecond)
	require(t, p.waitingCompactOutstandingRequest() == nil && !heldDuringNow && p.compact.outstanding == req, "after W: want no waiting request, the clock read outside compactMu (held=%v) and the request left in place", heldDuringNow)
}

func TestRunReturnsCompactFallbackWakeErrors(t *testing.T) {
	deadlineErr := errors.New("deadline failed")
	p := newPeerRuntimeTestPeer(t)
	p.conn = &scriptedConn{readDeadlineErr: deadlineErr}
	if err := p.run(context.Background()); !errors.Is(err, deadlineErr) {
		t.Fatalf("run deadline err=%v", err)
	}

	for _, frame := range []message{{Command: messagePing}, {Command: messageAddr}} {
		p, ck := setupCompactFallbackPeer(t)
		writeErr := errors.New("fallback write failed")
		conn := &expiryWakeConn{scriptedConn: scriptedConn{reads: []scriptedRead{{data: mustPeerRuntimeFrameBytes(t, p, frame)}}, writeErr: writeErr}}
		conn.expireOnRead(ck, 1)
		p.conn = conn
		if err := p.run(context.Background()); !errors.Is(err, writeErr) {
			t.Fatalf("%s run err=%v", frame.Command, err)
		}
	}

	p, ck := setupCompactFallbackPeer(t)
	frameBytes := mustPeerRuntimeFrameBytes(t, p, message{Command: messagePing})
	fallbackConn := &expiryWakeConn{scriptedConn: scriptedConn{
		reads:  []scriptedRead{{data: frameBytes[:1]}, {err: timeoutErr{}}},
		writes: []scriptedRead{{data: make([]byte, wireHeaderSize)}, {data: []byte{MSG_BLOCK}, err: timeoutErr{}}},
	}}
	fallbackConn.expireOnRead(ck, 2)
	p.conn = fallbackConn
	err := p.run(context.Background())
	var partial partialFrameTimeoutError
	if !errors.As(err, &partial) || partial.part != "fallback write" || partial.read != 1 || partial.want != 24 || !errors.Is(err, timeoutErr{}) || p.compact.outstanding == nil || fallbackConn.Len() != wireHeaderSize+1 {
		t.Fatalf("fallback err=%v outstanding=%+v bytes=%x", err, p.compact.outstanding, fallbackConn.Bytes())
	}
	p.writeMu.Lock()
	beforeWrites := p.conn.(*expiryWakeConn).writeCount
	_, _, err = p.sendExpiredCompactOutstandingFallback(context.Background(), time.Now().Add(-time.Nanosecond), nil)
	p.writeMu.Unlock()
	if !errors.Is(err, os.ErrDeadlineExceeded) || p.compact.outstanding == nil || p.conn.(*expiryWakeConn).writeCount != beforeWrites {
		t.Fatalf("expired fallback err=%v outstanding=%+v", err, p.compact.outstanding)
	}
	_, _, err = p.sendExpiredCompactOutstandingFallback(context.Background(), time.Now().Add(-time.Nanosecond), nil)
	if !errors.Is(err, os.ErrDeadlineExceeded) || p.compact.outstanding == nil || p.conn.(*expiryWakeConn).writeCount != beforeWrites {
		t.Fatalf("free-lock expired fallback err=%v outstanding=%+v", err, p.compact.outstanding)
	}
	_, committed, err := p.sendExpiredCompactOutstandingFallback(context.Background(), time.Now().Add(time.Hour), nil)
	if committed || !errors.Is(err, errFallbackAfterFailedWrite) || p.compact.outstanding == nil || fallbackConn.writeCount != beforeWrites {
		t.Fatalf("fallback on the failed stream committed=%v err=%v outstanding=%+v", committed, err, p.compact.outstanding)
	}
	p, ck = setupCompactFallbackPeer(t)
	ck.advance(compactOutstandingRequestTTL + time.Second)
	conn := &scriptedConn{reads: []scriptedRead{{err: timeoutErr{}}, {data: []byte{0xaa}, err: io.EOF}}}
	p.conn = conn
	p.service.cfg.PeerRuntimeConfig.WriteDeadline = time.Hour
	start := time.Now().Add(-time.Second)
	absolute := start.Add(2 * time.Minute)
	timing := &postHandshakeFrameTiming{peer: p, frameStart: start, lastProgress: start, absoluteDeadline: absolute, validated: true}
	reader := &compactFallbackReader{peer: p, ctx: context.Background(), timing: timing}
	n, err := reader.Read(make([]byte, 1))
	if n != 1 || !errors.Is(err, io.EOF) || timing.bytesRead != 1 || !timing.lastProgress.After(start) || len(conn.readDeadlines) != 2 || !conn.readDeadlines[1].Equal(start.Add(frameMinimumBudget)) || len(conn.writeDeadlines) != 2 || !conn.writeDeadlines[0].Equal(start.Add(frameMinimumBudget)) || !conn.writeDeadlines[1].Equal(start.Add(frameMinimumBudget)) || !timing.absoluteDeadline.Equal(absolute) || reader.lateBlockTxn == nil || p.compact.outstanding != nil {
		t.Fatalf("n=%d err=%v timing=%+v deadlines=%v late=%+v outstanding=%+v", n, err, timing, conn.readDeadlines, reader.lateBlockTxn, p.compact.outstanding)
	}
}

func TestRunDisconnectsOnPartialHeaderTimeoutBeforeFakeFrame(t *testing.T) {
	p := newPeerRuntimeTestPeer(t)

	staleHeaderPrefix := mustPeerRuntimeFrameBytes(t, p, message{Command: messagePing})[:8]
	fakeValidFrame := mustPeerRuntimeFrameBytes(t, p, message{Command: messagePing})
	conn := &scriptedConn{reads: []scriptedRead{
		{data: staleHeaderPrefix},
		{err: timeoutErr{}},
		{data: fakeValidFrame},
	}}
	p.conn = conn

	err := p.run(context.Background())
	var partial partialFrameTimeoutError
	if !errors.As(err, &partial) {
		t.Fatalf("err=%v, want partialFrameTimeoutError", err)
	}
	if partial.part != "header" || partial.read != len(staleHeaderPrefix) || partial.want != wireHeaderSize {
		t.Fatalf("partial timeout=%+v, want header %d/%d", partial, len(staleHeaderPrefix), wireHeaderSize)
	}
	if !errors.Is(err, timeoutErr{}) {
		t.Fatalf("timeout cause = %v, want timeout from connection read", partial.err)
	}
	if len(conn.reads) != 1 || !bytes.Equal(conn.reads[0].data, fakeValidFrame) {
		t.Fatal("following frame was read after partial header timeout")
	}
}

func TestRunDisconnectsOnPayloadTimeoutBeforeFakeFrame(t *testing.T) {
	for _, tc := range []struct {
		name        string
		prefixBytes int
	}{
		{name: "timeout before first payload byte", prefixBytes: 0},
		{name: "timeout after one payload byte", prefixBytes: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newPeerRuntimeTestPeer(t)

			payload := []byte{0xaa, 0xbb}
			firstFrame := mustPeerRuntimeFrameBytes(t, p, message{Command: messageTx, Payload: payload})
			fakeValidFrame := mustPeerRuntimeFrameBytes(t, p, message{Command: messagePing})
			reads := []scriptedRead{{data: firstFrame[:wireHeaderSize]}}
			if tc.prefixBytes > 0 {
				reads = append(reads, scriptedRead{data: payload[:tc.prefixBytes]})
			}
			reads = append(
				reads,
				scriptedRead{err: timeoutErr{}},
				scriptedRead{data: fakeValidFrame},
			)
			conn := &scriptedConn{reads: reads}
			p.conn = conn

			err := p.run(context.Background())
			var partial partialFrameTimeoutError
			if !errors.As(err, &partial) {
				t.Fatalf("err=%v, want partialFrameTimeoutError", err)
			}
			wantRead := wireHeaderSize + tc.prefixBytes
			if partial.part != "payload" || partial.read != wantRead || partial.want != wireHeaderSize+len(payload) {
				t.Fatalf("partial timeout=%+v, want payload %d/%d", partial, wantRead, wireHeaderSize+len(payload))
			}
			if !errors.Is(err, timeoutErr{}) {
				t.Fatalf("timeout cause = %v, want timeout from connection read", partial.err)
			}
			if len(conn.reads) != 1 || !bytes.Equal(conn.reads[0].data, fakeValidFrame) {
				t.Fatal("following frame was read after partial payload timeout")
			}
		})
	}
}

func TestRunKeepsIdleTimeoutAndCompleteFrameValid(t *testing.T) {
	p := newPeerRuntimeTestPeer(t)
	conn := &scriptedConn{reads: []scriptedRead{
		{err: timeoutErr{}},
		{data: mustPeerRuntimeFrameBytes(t, p, message{Command: messageGetAddr})},
		{err: io.EOF},
	}}
	p.conn = conn

	if err := p.run(context.Background()); err != nil {
		t.Fatalf("idle timeout followed by a complete valid frame should remain valid, got %v", err)
	}
	reply, err := readFrame(&conn.Buffer, networkMagic(p.service.cfg.PeerRuntimeConfig.Network), p.service.cfg.PeerRuntimeConfig.MaxMessageSize)
	if err != nil {
		t.Fatalf("read addr response after idle timeout: %v", err)
	}
	if reply.Command != messageAddr || conn.Len() != 0 {
		t.Fatalf("response command = %q with %d trailing bytes, want one addr frame", reply.Command, conn.Len())
	}
}

func TestPostHandshakeFrameTimingUsesOneStartAndAbsoluteBudget(t *testing.T) {
	p := newPeerRuntimeTestPeer(t)
	for _, tc := range []struct{ configured, want time.Duration }{{time.Hour, 15 * time.Second}, {time.Second, time.Second}} {
		if got := boundedFrameStallBudget(tc.configured); got != tc.want {
			t.Fail()
		}
	}
	p.service.cfg.PeerRuntimeConfig.ReadDeadline = time.Hour
	conn := &scriptedConn{}
	p.conn = conn
	start := time.Now()
	timing := &postHandshakeFrameTiming{peer: p, frameStart: start, lastProgress: start, bytesRead: wireHeaderSize}
	requireNoCompactErr(t, timing.validatePayload(32_000_000), "validate payload")
	if want := start.Add(53_334 * time.Millisecond); !timing.absoluteDeadline.Equal(want) || !conn.readDeadlines[len(conn.readDeadlines)-1].Equal(start.Add(15*time.Second)) {
		t.Fatal(timing.absoluteDeadline, conn.readDeadlines)
	}
	p.conn = &scriptedConn{}
	now := time.Now()
	timing = &postHandshakeFrameTiming{peer: p, frameStart: now.Add(-frameMinimumBudget - time.Second), bytesRead: wireHeaderSize}
	timing.deadlineErr = io.EOF
	if frameDeadlineExpired(now.Add(-time.Nanosecond), now) || frameDeadlineExpired(now, now) || !frameDeadlineExpired(now.Add(time.Nanosecond), now) || !errors.Is(timing.beforeRead(), io.EOF) || !errors.Is(timing.validatePayload(0), io.EOF) || !errors.Is(timing.finishHeader(nil), io.EOF) || !errors.Is(timing.complete(), io.EOF) || !errors.Is(timing.finishSpecializedPayload(io.ErrUnexpectedEOF), io.EOF) {
		t.Fatal(io.EOF)
	}
	timing.deadlineErr = nil
	timing.recordRead(0, time.Now(), true)
	timing.validated = true
	requireNoCompactErr(t, timing.validatePayload(0), "repeat validation")
	var partial partialFrameTimeoutError
	if err := timing.finishHeader(commandPayloadCapError{command: messageTx}); !errors.As(err, &partial) || partial.part != "header" {
		t.Fatalf("late header err=%v, want header timeout before cap error", err)
	}
	timing.frameStart = now.Add(-frameMinimumBudget - time.Nanosecond)
	timing.lastProgress = timing.frameStart
	timing.absoluteDeadline = now.Add(time.Minute)
	timing.payloadSize = 1
	for _, result := range []error{commandPayloadCapError{command: messageBlockTxn}, io.ErrUnexpectedEOF} {
		if err := timing.finishSpecializedPayload(result); !errors.As(err, &partial) || partial.part != "payload" {
			t.Fatalf("late blocktxn result=%v err=%v, want payload timeout", result, err)
		}
	}
	timing.validated = true
	for _, size := range []uint32{72_000_000, 96_000_000} {
		budget := frameBudgetDuration(uint64(size))
		timing.payloadSize = size
		timing.bytesRead = wireHeaderSize + int(size)
		timing.frameStart, timing.lastProgress = now.Add(-20*time.Second), now
		timing.absoluteDeadline = timing.frameStart.Add(budget)
		requireNoCompactErr(t, timing.complete(), "progressing frame after 15s")
		timing.frameStart, timing.lastProgress = now.Add(-budget-time.Nanosecond), now
		timing.absoluteDeadline = timing.frameStart.Add(budget)
		for _, result := range []error{nil, errors.New("invalid envelope checksum")} {
			if err := timing.finishPayload(result); !errors.As(err, &partial) || partial.part != "payload" {
				t.Fatalf("L=%d result=%v err=%v", size, result, err)
			}
		}
	}
	p = newPeerRuntimeTestPeer(t)
	p.service.cfg.PeerRuntimeConfig.MaxMessageSize = streamReadChunkBytes + 1
	conn = &scriptedConn{}
	p.conn = conn
	requireNoCompactErr(t, p.send(messageTx, bytes.Repeat([]byte{0xa5}, streamReadChunkBytes+1)), "send")
	if conn.writeCount != 3 || len(conn.writeDeadlines) != 3 {
		t.Fail()
	}
	now = time.Now()
	progress, absolute := frameWriteProgress{last: now.Add(-2 * time.Second)}, now.Add(2*time.Second)
	p.service.cfg.PeerRuntimeConfig.WriteDeadline = 3 * time.Second
	conn = &scriptedConn{writes: []scriptedRead{{data: []byte{0}}}}
	p.conn = conn
	requireNoCompactErr(t, p.writePostHandshakeChunk([]byte{1, 2}, &progress, absolute), "short write")
	if len(conn.writeDeadlines) != 2 || !conn.writeDeadlines[1].After(conn.writeDeadlines[0]) || !conn.writeDeadlines[1].Equal(absolute) {
		t.Fatal(conn.writeDeadlines)
	}
	for _, write := range []scriptedRead{{}, {data: make([]byte, 3), err: io.EOF}} {
		p := newPeerRuntimeTestPeer(t)
		ensurePeerServiceCtx(t, p.service)
		conn := &scriptedConn{writes: []scriptedRead{write}}
		p.conn = conn
		err, want := p.send(messagePing, nil), io.ErrShortWrite
		if write.err != nil {
			want = write.err
		}
		if !errors.Is(err, want) || errors.Is(want, io.EOF) && conn.Len() != 3 {
			t.Fail()
		}
		require(t, !directRetry(t, p, [32]byte{0xd4}), "direct retry after the required write failure completed a send")
		requireEqual(t, [2]int{len(conn.writeDeadlines), conn.writeCount}, [2]int{1, 1}, "write deadlines and writes after the required write failure and the refused direct retry")
	}
}

func TestHandleMessageRejectsInvalidKinds(t *testing.T) {
	p := newPeerRuntimeTestPeer(t)
	if err := p.handleMessage(message{Command: messageVersion}); err == nil || !strings.Contains(err.Error(), "invalid version message") {
		t.Fatalf("expected version rejection, got %v", err)
	}
	if err := p.handleMessage(message{Command: "unknown"}); err == nil || !strings.Contains(err.Error(), "unknown message type") {
		t.Fatalf("expected unknown-kind rejection, got %v", err)
	}
}

func TestHandleGetDAChunkRequiresCompactReceiveAndDecodesPayload(t *testing.T) {
	var daID [32]byte
	daID[0] = 0x37
	payload, err := encodeGetDAChunkPayload(getDAChunkPayload{
		Version: daChunkRequestVersion,
		DAID:    daID,
		Indexes: []uint16{0, 2},
	})
	if err != nil {
		t.Fatalf("encodeGetDAChunkPayload: %v", err)
	}

	p := newPeerRuntimeTestPeer(t)
	err = p.handleMessage(message{Command: messageGetDAChunk, Payload: payload})
	var unknown postHandshakeUnknownCommandError
	if !errors.As(err, &unknown) || unknown.command != messageGetDAChunk {
		t.Fatalf("closed getdachunk err=%v, want unknown command", err)
	}

	p.service.cfg.EnableCompactReceive = true
	p.setRemoteCompactMode(compactModeSnapshot{Mode: 1, Version: compactRelayVersion})
	if err := p.handleMessage(message{Command: messageGetDAChunk, Payload: payload}); err != nil {
		t.Fatalf("valid getdachunk: %v", err)
	}
	if err := p.handleMessage(message{Command: messageGetDAChunk, Payload: payload[:1]}); err == nil || !strings.Contains(err.Error(), "getdachunk payload missing") {
		t.Fatalf("malformed getdachunk err=%v, want decode rejection", err)
	}
}

func TestHandleObjectRelayMessageKeepsCompactObjectsClosed(t *testing.T) {
	p := newPeerRuntimeTestPeer(t)
	for _, command := range []string{messageCmpctBlock, messageGetBlockTxn, messageBlockTxn} {
		err := p.handleObjectRelayMessage(message{Command: command})
		var unknown postHandshakeUnknownCommandError
		if !errors.As(err, &unknown) || unknown.command != command {
			t.Fatalf("%s err=%v, want unknown command while compact receive is closed", command, err)
		}
	}
}

func TestMissingInventoryAndNeedsInventory(t *testing.T) {
	p := newPeerRuntimeTestPeer(t)
	var seenBlock [32]byte
	seenBlock[0] = 0x01
	p.service.blockSeen.Add(seenBlock)

	var unknownBlock [32]byte
	unknownBlock[0] = 0x02
	var unseenTx [32]byte
	unseenTx[0] = 0x03
	var pooledTx [32]byte
	pooledTx[0] = 0x04
	p.service.cfg.TxPool.Put(pooledTx, []byte{0x01}, consensus.Uint128FromU64(1), 1)

	items := []InventoryVector{
		{Type: MSG_BLOCK, Hash: seenBlock},
		{Type: MSG_BLOCK, Hash: unknownBlock},
		{Type: MSG_TX, Hash: unseenTx},
		{Type: MSG_TX, Hash: pooledTx},
		{Type: 99, Hash: [32]byte{0x05}},
	}
	requests, err := p.missingInventory(items)
	if err != nil {
		t.Fatalf("missingInventory: %v", err)
	}
	if len(requests) != 2 {
		t.Fatalf("requests=%v, want 2 items", requests)
	}
	if requests[0].Hash != unknownBlock || requests[1].Hash != unseenTx {
		t.Fatalf("unexpected requests order/content: %v", requests)
	}
}

func TestCanonicalTxIDAcceptsCanonicalAndRejectsTrailingBytes(t *testing.T) {
	txBytes := mustMarshalPeerRuntimeTx(t, &consensus.Tx{
		Version:   1,
		TxKind:    0x00,
		TxNonce:   7,
		Inputs:    nil,
		Outputs:   nil,
		Locktime:  0,
		Witness:   nil,
		DaPayload: nil,
	})

	txid, err := canonicalTxID(txBytes)
	if err != nil {
		t.Fatalf("canonicalTxID: %v", err)
	}
	_, parsedTxID, _, consumed, err := consensus.ParseTx(txBytes)
	if err != nil {
		t.Fatalf("ParseTx: %v", err)
	}
	if consumed != len(txBytes) {
		t.Fatalf("consumed=%d len=%d", consumed, len(txBytes))
	}
	if txid != parsedTxID {
		t.Fatalf("txid mismatch")
	}

	_, err = canonicalTxID(append(append([]byte(nil), txBytes...), 0x00))
	if err == nil || !strings.Contains(err.Error(), "non-canonical tx bytes") {
		t.Fatalf("expected non-canonical error, got %v", err)
	}
}

func TestSetLastErrorAndBumpBanPersistState(t *testing.T) {
	p := newPeerRuntimeTestPeer(t)
	p.service.peersMu.Lock()
	p.service.peers[p.addr()] = p // the fixture is its logical address's owner, whose state the PeerManager publishes
	p.service.peersMu.Unlock()
	p.setLastError("read failed")
	snap := p.snapshotState()
	if snap.LastError != "read failed" {
		t.Fatalf("last_error=%q, want read failed", snap.LastError)
	}

	if p.bumpBan(50, "warn") {
		t.Fatalf("unexpected ban threshold reached")
	}
	if !p.bumpBan(60, "fatal") {
		t.Fatalf("expected ban threshold reached")
	}
	snap = p.snapshotState()
	if snap.BanScore != 110 {
		t.Fatalf("ban_score=%d, want 110", snap.BanScore)
	}
	if snap.LastError != "fatal" {
		t.Fatalf("last_error=%q, want fatal", snap.LastError)
	}
	pmState := p.service.cfg.PeerManager.Snapshot()
	if len(pmState) != 1 || pmState[0].BanScore != 110 {
		t.Fatalf("peer manager snapshot=%v, want single updated peer", pmState)
	}
}

func TestApplyPostHandshakeDisconnectErrorUnknownCommandNoBan(t *testing.T) {
	p := newPeerRuntimeTestPeer(t)
	err := postHandshakeUnknownCommandError{command: "weird"}
	reason, ok := unknownCommandPolicyReason(err)
	if !ok {
		t.Fatalf("unknown command policy reason not detected")
	}
	if reason != "unknown command: weird" {
		t.Fatalf("reason=%q, want unknown command: weird", reason)
	}
	p.applyPostHandshakeDisconnectError(err)
	snap := p.snapshotState()
	if snap.BanScore != 0 {
		t.Fatalf("ban_score=%d, want 0 for unknown post-handshake command", snap.BanScore)
	}
	if snap.LastError != "unknown command: weird" {
		t.Fatalf("last_error=%q, want unknown command: weird", snap.LastError)
	}

	unknownReason, unknownOK := unknownCommandPolicyReason(errors.New("plain runtime error"))
	if unknownOK || unknownReason != "" {
		t.Fatalf("plain error reason=%q ok=%v, want empty/false", unknownReason, unknownOK)
	}
}

func TestApplyPostHandshakeDisconnectErrorNilAndGenericFallback(t *testing.T) {
	p := newPeerRuntimeTestPeer(t)
	p.setLastError("keep")
	before := p.snapshotState()
	p.applyPostHandshakeDisconnectError(nil)
	after := p.snapshotState()
	if after.LastError != before.LastError || after.BanScore != before.BanScore {
		t.Fatalf("nil disconnect error mutated state: before=%+v after=%+v", before, after)
	}

	p.applyPostHandshakeDisconnectError(errors.New("plain runtime error"))
	snap := p.snapshotState()
	if snap.LastError != "plain runtime error" {
		t.Fatalf("last_error=%q, want plain runtime error", snap.LastError)
	}
	if snap.BanScore != 0 {
		t.Fatalf("ban_score=%d, want 0 for generic runtime error mapping", snap.BanScore)
	}
}

func TestApplyPostHandshakeDisconnectErrorCommandCapRecordsCommand(t *testing.T) {
	p := newPeerRuntimeTestPeer(t)
	err := commandPayloadCapError{command: messagePing}
	if err.Error() != "message exceeds command cap" {
		t.Fatalf("error=%q, want public command cap error unchanged", err.Error())
	}

	p.applyPostHandshakeDisconnectError(err)
	snap := p.snapshotState()
	if snap.LastError != "message exceeds command cap: ping" {
		t.Fatalf("last_error=%q, want command diagnostic", snap.LastError)
	}
	if snap.BanScore != 0 {
		t.Fatalf("ban_score=%d, want 0 for non-blocktxn command cap", snap.BanScore)
	}
}

func TestRunUnknownCommandDisconnectWithoutBan(t *testing.T) {
	p := newPeerRuntimeTestPeer(t)
	local, remote := net.Pipe()
	defer local.Close()
	defer remote.Close()
	p.conn = local
	p.service.cfg.PeerRuntimeConfig.ReadDeadline = 0
	p.service.cfg.PeerRuntimeConfig.WriteDeadline = 0

	writeErrCh := make(chan error, 1)
	go func() {
		writeErrCh <- writeFrame(
			remote,
			networkMagic(p.service.cfg.PeerRuntimeConfig.Network),
			message{Command: "weird"},
			p.service.cfg.PeerRuntimeConfig.MaxMessageSize,
		)
	}()

	err := p.run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "unknown message type: weird") {
		t.Fatalf("expected unknown-command disconnect error, got %v", err)
	}
	if writeErr := <-writeErrCh; writeErr != nil {
		t.Fatalf("writeFrame(unknown): %v", writeErr)
	}

	reason, ok := unknownCommandPolicyReason(err)
	if !ok || reason != "unknown command: weird" {
		t.Fatalf("reason=%q ok=%v, want unknown command policy reason", reason, ok)
	}

	p.applyPostHandshakeDisconnectError(err)
	snap := p.snapshotState()
	if snap.BanScore != 0 {
		t.Fatalf("ban_score=%d, want 0 for unknown command disconnect", snap.BanScore)
	}
	if snap.LastError != "unknown command: weird" {
		t.Fatalf("last_error=%q, want unknown command: weird", snap.LastError)
	}
}

func TestSendAndRunContextCancellation(t *testing.T) {
	p := newPeerRuntimeTestPeer(t)
	local, remote := net.Pipe()
	defer local.Close()
	defer remote.Close()
	p.conn = local
	p.service.cfg.PeerRuntimeConfig.ReadDeadline = 0
	p.service.cfg.PeerRuntimeConfig.WriteDeadline = 0

	errCh := make(chan error, 1)
	go func() {
		msg, err := readFrame(remote, networkMagic(p.service.cfg.PeerRuntimeConfig.Network), p.service.cfg.PeerRuntimeConfig.MaxMessageSize)
		if err != nil {
			errCh <- err
			return
		}
		if msg.Command != messageTx || !bytes.Equal(msg.Payload, []byte{0xaa, 0xbb}) {
			errCh <- errors.New("unexpected frame")
			return
		}
		errCh <- nil
	}()

	if err := p.send(messageTx, []byte{0xaa, 0xbb}); err != nil {
		t.Fatalf("send: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("remote read: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := p.run(ctx); err != nil {
		t.Fatalf("run(ctx canceled): %v", err)
	}
}

func newPeerRuntimeTestPeer(t *testing.T) *peer {
	t.Helper()
	dir := t.TempDir()
	chainState := node.NewChainState()
	blockStore, err := node.CreateBlockStore(node.BlockStorePath(dir))
	if err != nil {
		t.Fatalf("CreateBlockStore: %v", err)
	}
	syncEngine, err := node.NewSyncEngine(
		chainState,
		blockStore,
		node.DefaultSyncConfig(nil, node.DevnetGenesisChainID(), node.ChainStatePath(dir)),
	)
	if err != nil {
		t.Fatalf("NewSyncEngine: %v", err)
	}
	mempool, err := node.NewMempool(chainState, blockStore, node.DevnetGenesisChainID())
	if err != nil {
		t.Fatalf("NewMempool: %v", err)
	}
	syncEngine.SetMempool(mempool)
	if syncEngine.DARelayState() == nil {
		t.Fatal("SetMempool did not initialize DA relay state")
	}
	cfg := ServiceConfig{
		BindAddr:          "127.0.0.1:0",
		GenesisHash:       node.DevnetGenesisBlockHash(),
		PeerManager:       node.NewPeerManager(node.DefaultPeerRuntimeConfig("devnet", 8)),
		SyncConfig:        node.DefaultSyncConfig(nil, node.DevnetGenesisChainID(), node.ChainStatePath(dir)),
		SyncEngine:        syncEngine,
		BlockStore:        blockStore,
		TxPool:            NewMemoryTxPool(),
		TxMetadataFunc:    testHarnessDefaultTxMetadata,
		PeerRuntimeConfig: node.DefaultPeerRuntimeConfig("devnet", 8),
		Now:               time.Now,
	}
	svc, err := NewService(cfg)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	pr := &peer{
		service: svc,
		state: node.PeerState{
			Addr: "peer-test",
			RemoteVersion: node.VersionPayloadV1{
				BestHeight: 0,
			},
		},
	}
	if err := svc.cfg.PeerManager.AddPeer(&pr.state); err != nil {
		t.Fatalf("AddPeer: %v", err)
	}
	return pr
}

func mustMarshalPeerRuntimeTx(t *testing.T, tx *consensus.Tx) []byte {
	t.Helper()
	b, err := consensus.MarshalTx(tx)
	if err != nil {
		t.Fatalf("MarshalTx: %v", err)
	}
	return b
}

func mustPeerRuntimeFrameBytes(t *testing.T, p *peer, frame message) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := writeFrame(
		&buf,
		networkMagic(p.service.cfg.PeerRuntimeConfig.Network),
		frame,
		p.service.cfg.PeerRuntimeConfig.MaxMessageSize,
	); err != nil {
		t.Fatalf("writeFrame(%q): %v", frame.Command, err)
	}
	return buf.Bytes()
}

// TestPeerLifecycleExitsCounter_SingleRemovalIncrementsOnce registers
// one peer manually, calls unregisterPeer once.
// Proof assertion: PeerLifecycleExits() == 1 after the call AND
// the peer key is gone from s.peers.
func TestPeerLifecycleExitsCounter_SingleRemovalIncrementsOnce(t *testing.T) {
	h := newTestHarness(t, 0, "127.0.0.1:0", nil)
	p := &peer{service: h.service, state: node.PeerState{Addr: "peer-A"}}
	h.service.peers[p.addr()] = p
	if got := h.service.PeerLifecycleExits(); got != 0 {
		t.Fatalf("baseline counter=%d want 0", got)
	}
	h.service.unregisterPeer(p)
	if got := h.service.PeerLifecycleExits(); got != 1 {
		t.Fatalf("counter=%d want 1 after one unregister", got)
	}
	if _, still := h.service.peers[p.addr()]; still {
		t.Fatalf("peer still registered after unregister")
	}
}

// TestPeerLifecycleExitsCounter_RepeatedUnregisterDoesNotDoubleCount
// pins the dedupe contract: cleanup retries on an already-removed
// peer must not bump the counter again.
// Proof assertion: PeerLifecycleExits() == 1 after the second
// unregisterPeer call (the first bumped to 1, the second is a no-op).
func TestPeerLifecycleExitsCounter_RepeatedUnregisterDoesNotDoubleCount(t *testing.T) {
	h := newTestHarness(t, 0, "127.0.0.1:0", nil)
	p := &peer{service: h.service, state: node.PeerState{Addr: "peer-B"}}
	h.service.peers[p.addr()] = p
	h.service.unregisterPeer(p)
	first := h.service.PeerLifecycleExits()
	h.service.unregisterPeer(p)
	if got := h.service.PeerLifecycleExits(); got != first {
		t.Fatalf("counter=%d want %d after repeat unregister (no second bump)", got, first)
	}
	if first != 1 {
		t.Fatalf("first unregister bumped counter to %d, want 1", first)
	}
}

// TestPeerLifecycleExitsCounter_AliasEntriesCountAsOneExit registers
// a peer twice into s.peers under two distinct keys, mirroring
// registerPeer's canonical-addr-plus-remoteAddr-alias path.
// Proof assertion: PeerLifecycleExits() == 1 after one
// unregisterPeer call AND len(s.peers) == 0; the alias entries
// collapse into a single exit increment.
func TestPeerLifecycleExitsCounter_AliasEntriesCountAsOneExit(t *testing.T) {
	h := newTestHarness(t, 0, "127.0.0.1:0", nil)
	p := &peer{service: h.service, state: node.PeerState{Addr: "peer-C"}}
	h.service.peers[p.addr()] = p
	h.service.peers["peer-C-alias"] = p
	if len(h.service.peers) != 2 {
		t.Fatalf("setup peers=%d want 2", len(h.service.peers))
	}
	h.service.unregisterPeer(p)
	if got := h.service.PeerLifecycleExits(); got != 1 {
		t.Fatalf("counter=%d want 1 (alias entries collapse into one exit)", got)
	}
	if len(h.service.peers) != 0 {
		t.Fatalf("peers map=%d after alias unregister, want 0", len(h.service.peers))
	}
}

// TestPeerLifecycleExitsCounter_UnknownPeerNoBump constructs a peer
// that was never registered and calls unregisterPeer on it.
// Proof assertion: PeerLifecycleExits() == 0 because
// unregisterPeer's `remove` flag stays false when the peer has no
// entry in s.peers, so the increment branch is skipped.
func TestPeerLifecycleExitsCounter_UnknownPeerNoBump(t *testing.T) {
	h := newTestHarness(t, 0, "127.0.0.1:0", nil)
	stranger := &peer{service: h.service, state: node.PeerState{Addr: "peer-stranger"}}
	h.service.unregisterPeer(stranger)
	if got := h.service.PeerLifecycleExits(); got != 0 {
		t.Fatalf("counter=%d want 0 for unregister on never-registered peer", got)
	}
}

// TestPeerLifecycleExitsCounter_NilReceiverReturnsZero pins the
// nil-receiver contract on the public accessor.
// Proof assertion: ((*Service)(nil)).PeerLifecycleExits() == 0
// without panic.
func TestPeerLifecycleExitsCounter_NilReceiverReturnsZero(t *testing.T) {
	var s *Service
	if got := s.PeerLifecycleExits(); got != 0 {
		t.Fatalf("nil receiver counter=%d want 0", got)
	}
}

// TestPeerLifecycleExitsCounter_TwoPeersExitsTotalsTwo registers two
// distinct peers and unregisters both.
// Proof assertion: PeerLifecycleExits() == 2; the increment is
// per-peer, not per-call or per-map-entry.
func TestPeerLifecycleExitsCounter_TwoPeersExitsTotalsTwo(t *testing.T) {
	h := newTestHarness(t, 0, "127.0.0.1:0", nil)
	p1 := &peer{service: h.service, state: node.PeerState{Addr: "peer-1"}}
	p2 := &peer{service: h.service, state: node.PeerState{Addr: "peer-2"}}
	h.service.peers[p1.addr()] = p1
	h.service.peers[p2.addr()] = p2
	h.service.unregisterPeer(p1)
	h.service.unregisterPeer(p2)
	if got := h.service.PeerLifecycleExits(); got != 2 {
		t.Fatalf("counter=%d want 2 after two distinct peer exits", got)
	}
}

type trwProbe struct {
	p        *peer
	conn     *transportProbeConn
	quality  uint8
	records  []invTxRecord
	requests []getTxRequest
	seen     []uint64
	outcomes []txRelayDisposition
}

// newTrwProbe builds a peer whose session comes from a completed local-3/remote-3 handshake with
// the given accepted tx_relay values, recording callbacks and final dispositions.
func newTrwProbe(t *testing.T, localRelay, remoteRelay bool) *trwProbe {
	t.Helper()
	pr := &trwProbe{conn: &transportProbeConn{}}
	pr.p = transportNewPeer(t, false, pr.conn)
	pr.p.service.cfg.PeerRuntimeConfig.MaxMessageSize = 96_000_000
	pr.p.txRelay = newTxRelaySession(node.VersionPayloadV1{ProtocolVersion: 3, TxRelay: localRelay},
		node.PeerState{HandshakeComplete: true, RemoteVersion: node.VersionPayloadV1{ProtocolVersion: 3, TxRelay: remoteRelay}})
	pr.p.qualityScore = 50
	pr.quality = pr.p.qualityScore
	pr.p.txRelay.onInvTxRecord = func(r invTxRecord) { pr.records = append(pr.records, r) }
	pr.p.txRelay.onGetTx = func(r getTxRequest) {
		pr.requests = append(pr.requests, r)
		pr.seen = append(pr.seen, pr.p.txRelay.lastGetTxID)
	}
	pr.p.txRelay.onDisposition = func(d txRelayDisposition) { pr.outcomes = append(pr.outcomes, d) }
	return pr
}

func (pr *trwProbe) run(frames ...[]transportReadStep) error {
	pr.conn.reset()
	pr.conn.steps = slices.Concat(frames...)
	return pr.p.run(context.Background())
}

func trwFrame(command string, payload []byte) []transportReadStep {
	steps := []transportReadStep{{data: transportBuildHeader("devnet", command, uint32(len(payload)), payload, false)}}
	if len(payload) > 0 {
		steps = append(steps, transportReadStep{data: payload})
	}
	return steps
}

func trwPing() []transportReadStep { return trwFrame("ping", nil) }

func (pr *trwProbe) requireNeutral(t *testing.T, label string) {
	t.Helper()
	st := pr.p.snapshotState()
	require(t, st.BanScore == 0 && st.LastError == "" && pr.p.qualityScore == pr.quality, "%s: ban=%d last_error=%q quality=%d", label, st.BanScore, st.LastError, pr.p.qualityScore)
	require(t, len(pr.conn.writes) == 0 && !pr.conn.closed.Load(), "%s: %d writes, closed=%v", label, len(pr.conn.writes), pr.conn.closed.Load())
}

func (pr *trwProbe) requireOutcomes(t *testing.T, label string, want ...txRelayDisposition) {
	t.Helper()
	require(t, slices.Equal(pr.outcomes, want), "%s dispositions=%v, want %v", label, pr.outcomes, want)
	pr.outcomes = nil
}

// requireOneBacking checks that the recorded reads of the first payload of length size used one
// buffer of capacity min(size, 32768) and that the first read asked for exactly first bytes.
func (pr *trwProbe) requireOneBacking(t *testing.T, size, first int, label string) {
	t.Helper()
	var payload []transportReadRecord
	for _, r := range pr.conn.records {
		if r.offset < size {
			payload = append(payload, r)
		}
	}
	require(t, len(payload) >= (size+32767)/32768, "%s: %d payload reads", label, len(payload))
	require(t, payload[0].reqLen == first, "%s: first payload read asked %d bytes, want %d", label, payload[0].reqLen, first)
	for i, r := range payload {
		require(t, r.live != nil && r.live == payload[0].live && r.capLen == min(size, 32768), "%s: read %d ptr=%p cap=%d", label, i, r.live, r.capLen)
	}
}

const (
	trwConsumed  = txRelayConsumed
	trwMalformed = txRelayMalformed
	trwAccepted  = txRelayAccepted
	trwStale     = txRelayStale
)

func TestTxRequestWireDispatch(t *testing.T) {
	t.Run("invtx records reach the callback whole and in source order", func(t *testing.T) {
		pr := newTrwProbe(t, true, true)
		frames := [][]transportReadStep{trwFrame("invtx", nil), trwFrame("invtx", trwCat(trwInv(3, 0), trwInvRecord(2, 1)))}
		want := []txRelayDisposition{trwAccepted, trwAccepted}
		for _, payload := range trwBadInvPayloads() {
			if len(payload) <= trwInvCapBytes {
				frames = append(frames, trwFrame("invtx", payload))
				want = append(want, trwMalformed)
			}
		}
		frames = append(frames, trwFrame("gettx", trwGetTx1(1, 1)))
		must(t, pr.run(frames...), "run")
		pr.requireOutcomes(t, "invtx", append(want, trwAccepted)...)
		requireEqual(t, len(pr.records), 4, "records from the valid frame only")
		requireEqual(t, pr.records[3], pr.records[2], "repeated record dispatched again")
		for i, r := range pr.records[:3] {
			requireEqual(t, r, invTxRecord{txid: trwDigest(byte(i)), wtxid: trwDigest(byte(i) ^ 0x80), rawLen: uint32(1 + i%2*(trwR-1))}, "record")
		}
		requireEqual(t, len(pr.requests), 1, "gettx after malformed invtx frames")
		pr.requireNeutral(t, "invtx")
	})

	t.Run("gettx ids advance only for fresh valid requests", func(t *testing.T) {
		pr := newTrwProbe(t, true, true)
		pool := &spyTxPool{inner: pr.p.service.cfg.TxPool}
		pr.p.service.cfg.TxPool = pool
		expected := trwDigest(0x55)
		must(t, pr.run(trwFrame("gettx", trwGetTx1(5, 1)), trwFrame("gettx", trwGetTx1(3, 1)), trwFrame("gettx", trwGetTx1(5, 1)),
			trwFrame("gettx", trwGetTx1(7, 0)), trwFrame("gettx", trwGetTx1(9, trwR)), trwFrame("gettx", trwGetTx2(3, 1, 61, 0, nil)),
			trwFrame("gettx", trwGetTx2(10, 7, 60, 1, expected[:])), trwFrame("gettx", trwGetTx1(11, 0)), trwFrame("gettx", trwGetTx1(10, 1)), trwFrame("gettx", trwGetTx1(11, 1))), "run")
		requireEqual(t, fmt.Sprint(pr.seen), "[5 9 10 11]", "scalar inside the callbacks")
		pr.requireOutcomes(t, "ids", trwAccepted, trwStale, trwStale, trwMalformed, trwAccepted, trwMalformed, trwAccepted, trwMalformed, trwStale, trwAccepted)
		requireEqual(t, len(pr.requests), 4, "request callbacks")
		requireEqual(t, pr.requests[0].txid, trwDigest(0x11), "selector 1 txid")
		requireEqual(t, pr.requests[2], getTxRequest{requestID: 10, selector: 2, maxRaw: 7, daID: trwDigest(0x33), chunkIndex: 60, hasExpected: true, expectedWtxid: expected}, "selector 2 request")
		pr.requireNeutral(t, "ids before the follow-up run")
		must(t, pr.run(trwFrame("gettx", trwGetTx1(0xffffffff, 1)), trwFrame("gettx", trwGetTx1(0x100000000, 1)),
			trwFrame("gettx", trwGetTx1(^uint64(0), 1)), trwFrame("gettx", trwGetTx1(11, 1))), "run at the top of the id range")
		pr.requireOutcomes(t, "no wrap", trwAccepted, trwAccepted, trwAccepted, trwStale)
		requireEqual(t, pr.p.txRelay.lastGetTxID, ^uint64(0), "scalar at max")
		requireEqual(t, pool.ops.Load(), int32(0), "pool lookups for gettx")
		pr.requireNeutral(t, "ids")

		for _, session := range []string{"opposite direction", "reconnect"} {
			other := newTrwProbe(t, true, true)
			other.p.state.Addr = "opposite-endpoint"
			if session == "reconnect" {
				other.p.service, other.p.state.Addr = pr.p.service, pr.p.state.Addr
				other.p.txRelay.onGetTx = nil
			}
			requireEqual(t, other.p.txRelay.lastGetTxID, uint64(0), session+" initial scalar")
			must(t, other.run(trwFrame("gettx", trwGetTx1(1, 1))), session)
			other.requireOutcomes(t, session, trwAccepted)
			requireEqual(t, other.p.txRelay.lastGetTxID, uint64(1), session+" scalar after request")
			requireEqual(t, pr.p.txRelay.lastGetTxID, ^uint64(0), "first session unchanged")
		}
	})

	t.Run("registered peer with nil hooks drops malformed frames and serves fresh ids", func(t *testing.T) {
		pr := newTrwProbe(t, true, true)
		pr.p.txRelay.onInvTxRecord, pr.p.txRelay.onGetTx, pr.p.txRelay.onDisposition = nil, nil, nil
		pr.p.state.Addr = "registered-relay-peer"
		must(t, pr.p.service.registerPeer(pr.p), "register")
		require(t, pr.p.txRelay.qualified && pr.p.txRelay.enabled, "registration changed the session: %+v", pr.p.txRelay)
		must(t, pr.run(trwFrame("invtx", []byte{1}), trwFrame("gettx", trwGetTx1(0, 1)), trwFrame("gettx", trwGetTx1(3, 1))), "run")
		requireEqual(t, pr.p.txRelay.lastGetTxID, uint64(3), "scalar after malformed frames")
		pr.requireNeutral(t, "registered peer")
	})

	t.Run("block inventory on a qualified session keeps its getdata request", func(t *testing.T) {
		pr := newTrwProbe(t, true, true)
		var hash [32]byte
		hash[0] = 0xb7
		must(t, pr.run(trwFrame("inv", append([]byte{0x01}, hash[:]...))), "inv")
		require(t, len(pr.conn.writes) > 0 && bytes.Equal(pr.conn.writes[0][4:16], []byte("getdata\x00\x00\x00\x00\x00")), "writes=%x", pr.conn.writes)
	})

	t.Run("fresh selector-2 request without expected_wtxid", func(t *testing.T) {
		pr := newTrwProbe(t, true, true)
		must(t, pr.run(trwFrame("gettx", trwGetTx2(4, 9, 7, 0, nil))), "run")
		pr.requireOutcomes(t, "selector 2 without suffix", trwAccepted)
		require(t, len(pr.requests) == 1 && pr.requests[0].selector == 2 && !pr.requests[0].hasExpected && pr.requests[0].chunkIndex == 7 && fmt.Sprint(pr.seen) == "[4]",
			"requests=%+v seen=%v", pr.requests, pr.seen)
	})

	t.Run("malformed gettx leaves the scalar and callbacks untouched", func(t *testing.T) {
		pr := newTrwProbe(t, true, true)
		var frames [][]transportReadStep
		var want []txRelayDisposition
		for _, payload := range trwBadGetTxPayloads() {
			frames = append(frames, trwFrame("gettx", payload))
			want = append(want, trwMalformed)
		}
		must(t, pr.run(frames...), "run")
		pr.requireOutcomes(t, "malformed gettx", want...)
		requireEqual(t, pr.p.txRelay.lastGetTxID, uint64(0), "scalar")
		requireEqual(t, len(pr.requests), 0, "request callbacks")
		pr.requireNeutral(t, "malformed gettx")
		must(t, pr.run(trwFrame("gettx", trwGetTx1(1, 1))), "valid request after the malformed ones")
		pr.requireOutcomes(t, "valid request after the malformed ones", trwAccepted)
		requireEqual(t, len(pr.requests), 1, "request callback after the malformed ones")
		pr.requireNeutral(t, "malformed gettx")
	})
}

func TestTxRequestWireDrain(t *testing.T) {
	t.Run("disabled relay drains invtx gettx and txreply without inspection", func(t *testing.T) {
		for _, flags := range [][2]bool{{false, false}, {false, true}, {true, false}} {
			pr := newTrwProbe(t, flags[0], flags[1])
			budget := pr.p.service.inboundBudget
			for i, frame := range [][]transportReadStep{
				trwFrame("invtx", nil),
				trwFrame("invtx", []byte{1}),
				trwFrame("invtx", trwInv(2, 0)),
				trwFrame("gettx", nil),
				trwFrame("gettx", trwGetTx1(1, 1)),
				trwFrame("gettx", trwGetTx1(0, 1)),
				trwFrame("txreply", nil),
				trwFrame("txreply", []byte{1, 2, 3}),
				trwFrame("txreply", trwReply(1, 0, nil)),
			} {
				label := fmt.Sprintf("%v frame %d", flags, i)
				used, gen := usedBytes(budget), generationOf(budget)
				must(t, pr.run(frame, trwFrame("tx", nil)), label)
				lease, err := budget.TryReserveOrSubscribe(budget.limit + 1)
				require(t, lease == nil && requireCapacityRefusal(t, err).Notification() == gen && !isClosed(gen), "%s: lease=%v capacity refusal=%v expected generation=%p", label, lease, err, gen)
				requireUsed(t, budget, used)
				pr.requireOutcomes(t, label, trwConsumed, trwConsumed)
				require(t, len(pr.records) == 0 && len(pr.requests) == 0 && pr.p.txRelay.lastGetTxID == 0, "%s: owner effects", label)
				pr.requireNeutral(t, label)
			}
		}
	})

	t.Run("blind drain reuses one bounded backing", func(t *testing.T) {
		for _, tc := range []struct {
			command string
			size    int
		}{{"invtx", trwInvCapBytes}, {"txreply", 100_000}, {"gettx", 77}} {
			pr := newTrwProbe(t, false, true)
			pr.conn.recordBufs, pr.conn.payloadStart = true, 24
			steps := trwFrame(tc.command, bytes.Repeat([]byte{0xa5}, tc.size))
			must(t, pr.run(steps, trwPing()), tc.command)
			pr.requireOutcomes(t, tc.command, trwConsumed)
			pr.requireOneBacking(t, tc.size, min(tc.size, 32768), tc.command)
			pr.conn.reset()
			pr.conn.steps = steps
			frame, _, err := pr.p.readPostHandshakeFrame(context.Background(), nil)
			require(t, err == nil && frame.Payload == nil && frame.txRelay == trwConsumed, "%s: frame=%+v err=%v", tc.command, frame, err)
		}
	})

	t.Run("tx and getdachunk drain across relay flags and compact modes", func(t *testing.T) {
		offers := []compactModeSnapshot{{}, {Mode: 0, Version: 1}, {Mode: 1, Version: 1}, {Mode: 2, Version: 1}, {Mode: 1, Version: 2}}
		for _, flags := range [][2]bool{{false, false}, {false, true}, {true, false}, {true, true}} {
			for _, offer := range offers {
				pr := newTrwProbe(t, flags[0], flags[1])
				label := fmt.Sprint(flags, offer)
				pr.p.service.cfg.EnableCompactReceive = offer.Version != 0
				if offer.Version != 0 {
					must(t, pr.run(trwFrame("sendcmpct", trwCat([]byte{offer.Mode}, trwLE(8, offer.Version)))), label)
				}
				want := compactModeSnapshot{}
				if offer.Version == 1 {
					want = offer
				}
				requireEqual(t, pr.p.remoteCompactMode(), want, label+" compact mode")
				requireEqual(t, pr.p.acceptsCompactBlocks(), offer.Version == 1 && offer.Mode != 0, label+" compact acceptance")
				must(t, pr.run(trwFrame("tx", bytes.Repeat([]byte{0xff}, 50)), trwFrame("tx", nil), trwFrame("getdachunk", bytes.Repeat([]byte{0xff}, trwGetDAChunkCap)),
					trwFrame("getdachunk", nil), trwPing()), "run")
				pr.requireOutcomes(t, label, trwConsumed, trwConsumed, trwConsumed, trwConsumed)
				pr.requireNeutral(t, label)
			}
		}
		daRequest, err := encodeGetDAChunkPayload(getDAChunkPayload{Version: daChunkRequestVersion, DAID: trwDigest(0x5e), Indexes: []uint16{0, 1}})
		must(t, err, "legacy getdachunk")
		open := newTrwProbe(t, true, true)
		open.p.service.cfg.EnableCompactReceive = true
		open.p.setRemoteCompactMode(compactModeSnapshot{Mode: 1, Version: 1})
		must(t, open.run(trwFrame("getdachunk", daRequest), trwFrame("gettx", trwGetTx1(1, 1))), "valid getdachunk")
		open.requireOutcomes(t, "valid getdachunk", trwConsumed, trwAccepted)
		open.requireNeutral(t, "valid getdachunk")
		txBytes := minimalValidTxBytes(t)
		txid, err := canonicalTxID(txBytes)
		must(t, err, "txid")
		for _, qualified := range []bool{true, false} {
			pr := newTrwProbe(t, true, true)
			if !qualified {
				pr.p.txRelay = txRelaySession{}
			}
			must(t, pr.run(trwFrame("tx", txBytes), trwPing()), "valid tx")
			seen, pooled := pr.p.service.txSeen.Has(txid), pr.p.service.cfg.TxPool.Has(txid)
			require(t, seen == !qualified && pooled == !qualified, "qualified=%v: seen=%v pooled=%v", qualified, seen, pooled)
		}
		pr := newTrwProbe(t, true, true)
		pr.conn.recordBufs, pr.conn.payloadStart = true, 24
		must(t, pr.run(trwFrame("tx", bytes.Repeat([]byte{0x5a}, trwTxCap)), trwPing()), "exact tx cap")
		pr.requireOutcomes(t, "exact tx cap", trwConsumed)
		pr.requireOneBacking(t, trwTxCap, 32768, "exact tx cap")
		pr.requireNeutral(t, "exact tx cap")
	})

	t.Run("enabled unassociated replies are neutral", func(t *testing.T) {
		for _, payload := range [][]byte{
			trwReply(1, 0, nil), trwReply(1, 2, trwTooLargeTail(1)), trwReply(1, 2, trwTooLargeTail(trwR)),
			trwReply(1, 1, []byte{0xab}), trwReply(2, 1, bytes.Repeat([]byte{0xcd}, 70_000)),
		} {
			pr := newTrwProbe(t, true, true)
			pr.conn.recordBufs, pr.conn.payloadStart = true, 24
			must(t, pr.run(trwFrame("txreply", payload), trwFrame("gettx", trwGetTx1(1, 1))), "run")
			pr.requireOutcomes(t, "reply", trwConsumed, trwAccepted)
			pr.requireOneBacking(t, len(payload), 9, "reply")
			for i, r := range pr.conn.records {
				if r.offset < len(payload) && i >= 2 {
					requireEqual(t, r.offset%32768, 0, "reply window start")
				}
			}
			requireEqual(t, len(pr.requests), 1, "next frame dispatched")
			pr.requireNeutral(t, "reply")
			txBytes := minimalValidTxBytes(t)
			txid, err := canonicalTxID(txBytes)
			must(t, err, "txid")
			must(t, pr.run(trwFrame("gettx", trwGetTx1(5, 1)), trwFrame("txreply", trwReply(5, 1, txBytes)), trwFrame("gettx", trwGetTx2(5, 1, 0, 0, nil)), trwFrame("txreply", trwReply(5, 2, trwTooLargeTail(1)))), "reply echoing an inbound request id")
			require(t, !pr.p.service.txSeen.Has(txid) && !pr.p.service.cfg.TxPool.Has(txid), "unassociated reply body reached an owner")
			require(t, pr.p.txRelay.lastGetTxID == 5 && len(pr.requests) == 2, "scalar=%d requests=%d after an echoed reply", pr.p.txRelay.lastGetTxID, len(pr.requests))
			pr.requireOutcomes(t, "reply after inbound request", trwAccepted, trwConsumed, trwStale, trwConsumed)
		}
	})

	t.Run("enabled malformed replies are dropped after transport success", func(t *testing.T) {
		pr := newTrwProbe(t, true, true)
		var frames [][]transportReadStep
		var want []txRelayDisposition
		for _, payload := range trwBadReplyPayloads() {
			frames = append(frames, trwFrame("txreply", payload))
			want = append(want, trwMalformed)
		}
		must(t, pr.run(append(frames, trwFrame("gettx", trwGetTx1(1, 1)))...), "run")
		pr.requireOutcomes(t, "malformed replies", append(want, trwAccepted)...)
		requireEqual(t, pr.p.txRelay.lastGetTxID, uint64(1), "only the trailing request advanced")
		pr.requireNeutral(t, "malformed replies")
	})

	t.Run("drain returns the supplied late blocktxn state", func(t *testing.T) {
		pr := newTrwProbe(t, true, true)
		late := &compactOutstandingRequest{}
		pr.conn.steps = trwFrame("txreply", trwReply(1, 0, nil))
		frame, gotLate, err := pr.p.readPostHandshakeFrame(context.Background(), late)
		must(t, err, "read")
		require(t, gotLate == late && frame.Payload == nil && frame.txRelay == trwConsumed, "late=%p frame=%+v", gotLate, frame)

		pr = newTrwProbe(t, true, true)
		ck := &clock{now: time.Now()}
		pr.p.service.cfg.Now = ck.Now
		pr.p.activateCompactOutstandingRequest(compactOutstandingTestRequest([32]byte{0x77}))
		ck.advance(16 * time.Second)
		payload := trwReply(1, 1, bytes.Repeat([]byte{9}, 100))
		pr.conn.steps = []transportReadStep{
			{data: transportBuildHeader("devnet", "txreply", uint32(len(payload)), payload, false)},
			{data: payload[:5]},
			{err: os.ErrDeadlineExceeded},
			{data: payload[5:]},
		}
		frame, gotLate, err = pr.p.readPostHandshakeFrame(context.Background(), nil)
		must(t, err, "read across a fallback")
		require(t, gotLate != nil && gotLate.BlockHash == [32]byte{0x77} && frame.txRelay == trwConsumed, "late=%+v frame=%+v", gotLate, frame)
		requireEqual(t, len(pr.conn.writes), 2, "fallback getdata header and body writes")
	})

	t.Run("decode path keeps the fallback token and dispatches with nil hooks", func(t *testing.T) {
		pr := newTrwProbe(t, true, true)
		pr.p.txRelay = newTxRelaySession(node.VersionPayloadV1{ProtocolVersion: 3, TxRelay: true},
			node.PeerState{HandshakeComplete: true, RemoteVersion: node.VersionPayloadV1{ProtocolVersion: 4, TxRelay: true}})
		ck := &clock{now: time.Now()}
		pr.p.service.cfg.Now = ck.Now
		pr.p.activateCompactOutstandingRequest(compactOutstandingTestRequest([32]byte{0x78}))
		ck.advance(16 * time.Second)
		payload := trwGetTx1(6, 1)
		pr.conn.steps = []transportReadStep{
			{data: transportBuildHeader("devnet", "gettx", uint32(len(payload)), payload, false)},
			{data: payload[:5]},
			{err: os.ErrDeadlineExceeded},
			{data: payload[5:]},
		}
		frame, gotLate, err := pr.p.readPostHandshakeFrame(context.Background(), nil)
		must(t, err, "read across a fallback")
		require(t, gotLate != nil && gotLate.BlockHash == [32]byte{0x78}, "late=%+v", gotLate)
		must(t, pr.p.handleMessage(frame), "dispatch")
		requireEqual(t, pr.p.txRelay.lastGetTxID, uint64(6), "scalar with nil hooks")
		must(t, pr.p.handleMessage(message{Command: "invtx", Payload: trwInv(2, 0), txRelay: txRelayDecode}), "invtx with nil hooks")
	})

	t.Run("drain keeps the original frame deadline", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			pr := newTrwProbe(t, true, true)
			payload := trwReply(1, 1, bytes.Repeat([]byte{6}, 70_000))
			pr.conn.steps = []transportReadStep{{data: transportBuildHeader("devnet", "txreply", uint32(len(payload)), payload, false)}, {data: payload}}
			slow := &trwSlowConn{transportProbeConn: pr.conn, delay: 60 * time.Millisecond}
			pr.p.conn = slow
			_, _, err := pr.p.readPostHandshakeFrame(context.Background(), nil)
			must(t, err, "read")
			// A 70,009-byte frame has the 15 s minimum budget from its first header byte.
			want := slow.reads[0].Add(15 * time.Second)
			require(t, len(pr.conn.deadlines) > 5, "deadline arms=%d", len(pr.conn.deadlines))
			for _, d := range pr.conn.deadlines {
				require(t, d.Equal(want), "deadline %v, want the frame's original %v", d, want)
			}
		})
	})

	t.Run("large drain deadlines follow progress up to the absolute budget", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			pr := newTrwProbe(t, false, true)
			payload := bytes.Repeat([]byte{7}, trwTxReplyCap)
			pr.conn.steps = []transportReadStep{{data: transportBuildHeader("devnet", "txreply", uint32(len(payload)), payload, false)}, {data: payload}}
			slow := &trwSlowConn{transportProbeConn: pr.conn, delay: 60 * time.Millisecond}
			pr.p.conn = slow
			_, _, err := pr.p.readPostHandshakeFrame(context.Background(), nil)
			var partial partialFrameTimeoutError
			require(t, errors.As(err, &partial) && partial.part == "payload", "err=%v", err)
			// 29,114 ms = ceil(120,000 ms * 17,468,228 / 72,000,000) after the first header byte.
			absolute := slow.reads[0].Add(29_114 * time.Millisecond)
			armed := map[time.Time]bool{}
			for _, d := range pr.conn.deadlines {
				require(t, !d.After(absolute), "deadline %v after the absolute budget %v", d, absolute)
				armed[d] = true
			}
			moving := 0
			for _, r := range slow.reads[1:] {
				if stall := r.Add(15 * time.Second); stall.Before(absolute) {
					require(t, armed[stall], "no deadline armed at %v after the read at %v", stall, r)
					moving++
				}
			}
			require(t, moving > 100 && armed[absolute], "moving=%d absolute armed=%v", moving, armed[absolute])
		})
	})

	t.Run("prefix and fallback transport errors", func(t *testing.T) {
		pr := newTrwProbe(t, true, true)
		pr.conn.steps = []transportReadStep{{data: transportBuildHeader("devnet", "txreply", 9, trwReply(1, 0, nil), false)}, {data: trwReply(1, 0, nil), err: io.EOF}}
		frame, _, err := pr.p.readPostHandshakeFrame(context.Background(), nil)
		require(t, err == nil && frame.txRelay == trwConsumed, "complete 9-byte reply with EOF: frame=%+v err=%v", frame, err)
		for _, command := range []string{"txreply", "gettx", "tx"} {
			pr := newTrwProbe(t, true, true)
			ck := &clock{now: time.Now()}
			pr.p.service.cfg.Now = ck.Now
			pr.p.activateCompactOutstandingRequest(compactOutstandingTestRequest([32]byte{0x79}))
			pr.conn.writeHook = func([]byte) (int, error) { return 0, os.ErrDeadlineExceeded }
			payload := trwGetTx1(1, 1)
			err := pr.run([]transportReadStep{
				{data: transportBuildHeader("devnet", command, uint32(len(payload)), payload, false)},
				{data: payload[:5], after: func() { ck.advance(16 * time.Second) }},
				{err: os.ErrDeadlineExceeded},
			})
			var partial partialFrameTimeoutError
			require(t, errors.As(err, &partial) && partial.part == "fallback write", "%s: err=%v", command, err)
		}
	})

	t.Run("drain allocation is independent of the payload length", func(t *testing.T) {
		for _, tc := range []struct {
			enabled bool
			status  byte
			want    txRelayDisposition
		}{{false, 1, trwConsumed}, {true, 1, trwConsumed}, {true, 3, trwMalformed}} {
			enabled := tc.enabled
			bench := func(size int) testing.BenchmarkResult {
				payload := trwReply(1, tc.status, bytes.Repeat([]byte{0x44}, size-9))
				pr := newTrwProbe(t, enabled, true)
				pr.conn.steps = []transportReadStep{{data: transportBuildHeader("devnet", "txreply", uint32(size), payload, false)}, {data: payload}}
				return runTransportBench(t, fmt.Sprint("drain ", enabled, size), func() string {
					pr.conn.reset()
					frame, _, err := pr.p.readPostHandshakeFrame(context.Background(), nil)
					if err != nil || frame.Payload != nil || frame.txRelay != tc.want {
						return fmt.Sprintf("frame=%+v err=%v", frame, err)
					}
					return ""
				})
			}
			small, large := bench(32769), bench(trwInvCapBytes)
			require(t, small.AllocedBytesPerOp() <= 65536 && large.AllocedBytesPerOp() <= 65536, "enabled=%v alloc small=%d large=%d B/op", enabled, small.AllocedBytesPerOp(), large.AllocedBytesPerOp())
			require(t, large.AllocsPerOp() <= small.AllocsPerOp(), "allocations small=%d large=%d", small.AllocsPerOp(), large.AllocsPerOp())
		}
	})
}

func TestTxRequestWireCaps(t *testing.T) {
	caps := map[string]uint32{"invtx": trwInvCapBytes, "gettx": trwGetTxCap, "txreply": trwTxReplyCap, "tx": trwTxCap, "getdachunk": trwGetDAChunkCap}
	t.Run("qualified per-peer caps ignore relay flags and compact mode", func(t *testing.T) {
		for _, flags := range [][2]bool{{false, false}, {false, true}, {true, false}, {true, true}} {
			for _, receive := range []bool{false, true} {
				pr := newTrwProbe(t, flags[0], flags[1])
				pr.p.service.cfg.EnableCompactReceive = receive
				pr.p.setRemoteCompactMode(compactModeSnapshot{Mode: 1, Version: 1})
				limit := pr.p.postHandshakePayloadCap()
				for command, want := range caps {
					requireEqual(t, limit(command), want, fmt.Sprint(command, flags, receive))
				}
				requireEqual(t, limit("inv"), uint32(135_168), "inv on a qualified peer")
			}
		}
		unqualified := newPeerRuntimeTestPeer(t).postHandshakePayloadCap()
		for _, command := range []string{"invtx", "gettx", "txreply", "getdachunk"} {
			requireEqual(t, unqualified(command), uint32(0), "unqualified "+command)
		}
	})

	t.Run("excess fails before the payload read", func(t *testing.T) {
		for _, enabled := range []bool{false, true} {
			for command, limit := range caps {
				pr := newTrwProbe(t, enabled, true)
				pr.conn.recordBufs, pr.conn.payloadStart = true, 24
				header := transportBuildHeader("devnet", command, limit+1, nil, false)
				err := pr.run([]transportReadStep{{data: header}, {data: make([]byte, 64)}})
				var capErr commandPayloadCapError
				require(t, errors.As(err, &capErr) && capErr.command == command, "%s: err=%v", command, err)
				require(t, pr.conn.totalRead == 24 && len(pr.conn.records) == 0, "%s: read %d bytes", command, pr.conn.totalRead)
				pr.requireOutcomes(t, command)
			}
		}
		reject := func(pr *trwProbe, command string, header []byte) func() string {
			return func() string {
				pr.conn.reset()
				pr.conn.steps = []transportReadStep{{data: header}}
				if _, _, err := pr.p.readPostHandshakeFrame(context.Background(), nil); !errors.As(err, new(commandPayloadCapError)) {
					return fmt.Sprintf("%s: err=%v", command, err)
				}
				return ""
			}
		}
		rejectAllocs := func(enabled bool, command string, size uint32) float64 {
			pr := newTrwProbe(t, enabled, true)
			step := reject(pr, command, transportBuildHeader("devnet", command, size, nil, false))
			failure := ""
			run := func() {
				if msg := step(); msg != "" {
					failure = msg
				}
			}
			least := testing.AllocsPerRun(50, run)
			for range 2 {
				least = min(least, testing.AllocsPerRun(50, run))
			}
			require(t, failure == "", "%s", failure)
			return least
		}
		for _, enabled := range []bool{false, true} {
			baseline := rejectAllocs(enabled, "verack", 1)
			for command, limit := range caps {
				got := rejectAllocs(enabled, command, limit+1)
				require(t, got <= baseline, "%s enabled=%v rejection allocs=%v, verack baseline=%v", command, enabled, got, baseline)
			}
		}
		bench := newTrwProbe(t, false, true)
		step := reject(bench, "tx", transportBuildHeader("devnet", "tx", trwTxCap+1, nil, false))
		res := runTransportBench(t, "reject tx", step)
		require(t, res.AllocedBytesPerOp() <= 8192, "tx rejection alloc=%d B/op", res.AllocedBytesPerOp())
		pr := newTrwProbe(t, true, true)
		pr.p.service.cfg.PeerRuntimeConfig.MaxMessageSize = 1000
		var globalErr inboundMessagePayloadCapError
		require(t, errors.As(pr.run([]transportReadStep{{data: transportBuildHeader("devnet", "invtx", trwInvCapBytes+1, nil, false)}}), &globalErr), "global cap first")
		badMagic := transportBuildHeader("devnet", "invtx", 0, nil, false)
		badMagic[0] ^= 0xff
		err := pr.run([]transportReadStep{{data: badMagic}})
		require(t, err != nil && strings.Contains(err.Error(), "invalid envelope magic"), "magic: %v", err)
	})

	t.Run("exact caps complete a neutral drain", func(t *testing.T) {
		pr := newTrwProbe(t, false, false)
		var frames [][]transportReadStep
		for _, command := range []string{"invtx", "gettx", "txreply", "tx", "getdachunk"} {
			frames = append(frames, trwFrame(command, bytes.Repeat([]byte{0x3c}, int(caps[command]))))
		}
		must(t, pr.run(append(frames, trwPing())...), "run")
		pr.requireOutcomes(t, "exact caps", trwConsumed, trwConsumed, trwConsumed, trwConsumed, trwConsumed)
		pr.requireNeutral(t, "exact caps")
	})

	t.Run("pipe end to end", func(t *testing.T) {
		pr := newTrwProbe(t, true, true)
		local, remote := net.Pipe()
		defer local.Close()
		defer remote.Close()
		pr.p.conn = local
		go func() {
			for _, f := range [][]transportReadStep{trwFrame("invtx", trwInv(2, 0)), trwFrame("txreply", trwReply(1, 1, bytes.Repeat([]byte{1}, 40_000))), trwPing()} {
				for _, s := range f {
					if _, err := remote.Write(s.data); err != nil {
						return
					}
				}
			}
			_, _ = remote.Write(transportBuildHeader("devnet", "gettx", trwGetTxCap+1, nil, false))
		}()
		done := make(chan error, 1)
		go func() { done <- pr.p.run(context.Background()) }()
		var err error
		select {
		case err = <-done:
		case <-time.After(30 * time.Second):
			_ = local.Close()
			t.Fatal("run did not return after the over-cap header")
		}
		var capErr commandPayloadCapError
		require(t, errors.As(err, &capErr) && capErr.command == "gettx", "err=%v outcomes=%v records=%d", err, pr.outcomes, len(pr.records))
		pr.requireOutcomes(t, "pipe", trwAccepted, trwConsumed)
		requireEqual(t, len(pr.records), 2, "records")
	})
}

// trwSlowConn sleeps delay before a read, appends the time the read returned to reads and, once
// failAt or sleepAt (when positive) bytes were read, fails SetReadDeadline with failErr (EINVAL when
// nil) or sleeps armSleep inside it.
type trwSlowConn struct {
	*transportProbeConn
	delay    time.Duration
	failAt   int
	failErr  error
	sleepAt  int
	armSleep time.Duration
	reads    []time.Time
}

func (c *trwSlowConn) Read(p []byte) (int, error) {
	time.Sleep(c.delay)
	n, err := c.transportProbeConn.Read(p)
	c.reads = append(c.reads, time.Now())
	return n, err
}

func (c *trwSlowConn) SetReadDeadline(deadline time.Time) error {
	if c.failAt > 0 && c.totalRead >= c.failAt {
		return cmp.Or(c.failErr, error(syscall.EINVAL))
	}
	if c.sleepAt > 0 && c.totalRead >= c.sleepAt {
		time.Sleep(c.armSleep)
	}
	return c.transportProbeConn.SetReadDeadline(deadline)
}

func TestTxRequestWireTransport(t *testing.T) {
	type mode struct {
		name    string
		enabled bool
		command string
		payload []byte
	}
	modes := []mode{
		{"disabled invtx", false, "invtx", trwInv(2, 0)},
		{"disabled gettx", false, "gettx", trwGetTx1(1, 1)},
		{"disabled txreply", false, "txreply", trwReply(1, 1, bytes.Repeat([]byte{1}, 100))},
		{"tx", true, "tx", bytes.Repeat([]byte{2}, 100)},
		{"getdachunk", true, "getdachunk", bytes.Repeat([]byte{3}, 100)},
		{"enabled invtx shape fault", true, "invtx", trwInv(2, trwR+1)},
		{"enabled gettx shape fault", true, "gettx", trwGetTx1(0, 1)},
		{"enabled txreply", true, "txreply", trwReply(1, 1, bytes.Repeat([]byte{4}, 70_000))},
		{"enabled invalid prefix", true, "txreply", trwReply(1, 3, bytes.Repeat([]byte{5}, 100))},
		{"enabled short declaration", true, "txreply", []byte{1, 2, 3, 4, 5}},
		{"enabled valid invtx", true, "invtx", trwInv(2, 0)},
		{"enabled valid gettx", true, "gettx", trwGetTx1(1, 1)},
		{"enabled too large out of range", true, "txreply", trwReply(1, 2, trwTooLargeTail(0))},
	}
	next := trwFrame("gettx", trwGetTx1(1, 1))
	requireFailed := func(t *testing.T, pr *trwProbe, err error, label string, ok bool, stepsBefore int) {
		t.Helper()
		require(t, ok, "%s: err=%v", label, err)
		require(t, pr.conn.stepIdx == stepsBefore && pr.conn.stepOff == 0, "%s: stream at step %d offset %d, want step %d offset 0", label, pr.conn.stepIdx, pr.conn.stepOff, stepsBefore)
		require(t, len(pr.outcomes) == 0 && len(pr.requests) == 0 && len(pr.records) == 0 && pr.p.txRelay.lastGetTxID == 0, "%s: effects after transport failure", label)
	}
	for _, m := range modes {
		header := func(corrupt bool) []byte {
			return transportBuildHeader("devnet", m.command, uint32(len(m.payload)), m.payload, corrupt)
		}
		t.Run(m.name, func(t *testing.T) {
			pr := newTrwProbe(t, m.enabled, true)
			err := pr.run([]transportReadStep{{data: header(true)}, {data: m.payload}}, next)
			requireFailed(t, pr, err, "checksum", err != nil && err.Error() == "invalid envelope checksum", 2)

			late := slices.Clone(m.payload)
			late[len(late)-1] ^= 0x01
			err = pr.run([]transportReadStep{{data: header(false)}, {data: late}}, next)
			requireFailed(t, pr, err, "late byte", err != nil && err.Error() == "invalid envelope checksum", 2)

			for _, cut := range []int{3, min(9, len(m.payload)-1), min(20, len(m.payload)-1), len(m.payload) - 1} {
				err = pr.run([]transportReadStep{{data: header(false)}, {data: m.payload[:cut], err: io.EOF}}, next)
				requireFailed(t, pr, err, fmt.Sprint("eof at ", cut), errors.Is(err, io.ErrUnexpectedEOF), 2)
				err = pr.run([]transportReadStep{{data: header(false)}, {data: m.payload[:cut]}, {err: os.ErrDeadlineExceeded}}, next)
				var partial partialFrameTimeoutError
				ok := errors.As(err, &partial) && partial.read == 24+cut && partial.want == 24+len(m.payload)
				requireFailed(t, pr, err, fmt.Sprint("timeout at ", cut), ok, 3)
			}

			deadline := &trwSlowConn{transportProbeConn: pr.conn, failAt: 24 + len(m.payload)}
			pr.p.conn = deadline
			err = pr.run([]transportReadStep{{data: header(false)}, {data: m.payload}}, next)
			requireFailed(t, pr, err, "deadline arm failure", errors.Is(err, syscall.EINVAL), 2)
			err = pr.run([]transportReadStep{{data: header(true)}, {data: m.payload}}, next)
			requireFailed(t, pr, err, "deadline arm failure with bad checksum", errors.Is(err, syscall.EINVAL), 2)
			pr.requireNeutral(t, m.name)
		})
	}
	t.Run("errors at a full read window", func(t *testing.T) {
		payload := trwReply(1, 1, bytes.Repeat([]byte{8}, 70_000))
		header := transportBuildHeader("devnet", "txreply", uint32(len(payload)), payload, false)
		pr := newTrwProbe(t, true, true)
		err := pr.run([]transportReadStep{{data: header}, {data: payload[:32767], err: io.EOF}}, next)
		requireFailed(t, pr, err, "eof before the window boundary", errors.Is(err, io.ErrUnexpectedEOF), 2)
		err = pr.run([]transportReadStep{{data: header}, {data: payload[:32768], err: io.EOF}}, next)
		requireFailed(t, pr, err, "eof at the window boundary", errors.Is(err, io.ErrUnexpectedEOF), 2)
		err = pr.run([]transportReadStep{{data: header}, {data: payload[:100], err: syscall.ECONNRESET}}, next)
		requireFailed(t, pr, err, "connection reset returned with bytes", errors.Is(err, syscall.ECONNRESET), 2)
		err = pr.run([]transportReadStep{{data: header}, {data: payload[:32768], err: os.ErrDeadlineExceeded}}, next)
		var partial partialFrameTimeoutError
		requireFailed(t, pr, err, "timeout at the window boundary", errors.As(err, &partial) && partial.read == 24+32768, 2)
		err = pr.run([]transportReadStep{{data: header}, {data: payload[:3]}, {data: payload[3:5], err: os.ErrDeadlineExceeded}}, []transportReadStep{{data: payload[5:]}}, next)
		requireFailed(t, pr, err, "timeout returned with prefix bytes", errors.As(err, &partial) && partial.read == 29, 3)
	})

	t.Run("timeout returned with drain bytes ends the frame with an expired compact request", func(t *testing.T) {
		payload := bytes.Repeat([]byte{0x11}, 70_000)
		header := transportBuildHeader("devnet", "tx", uint32(len(payload)), payload, false)
		for _, cut := range []int{100, 32768} {
			pr := newTrwProbe(t, true, true)
			ck := &clock{now: time.Now()}
			pr.p.service.cfg.Now = ck.Now
			pr.p.activateCompactOutstandingRequest(compactOutstandingTestRequest([32]byte{0x7a}))
			err := pr.run([]transportReadStep{
				{data: header},
				{data: payload[:cut], err: os.ErrDeadlineExceeded, after: func() { ck.advance(16 * time.Second) }},
			}, []transportReadStep{{data: payload[cut:]}}, next)
			var partial partialFrameTimeoutError
			requireFailed(t, pr, err, fmt.Sprint("compact expiry at ", cut), errors.As(err, &partial) && partial.read == 24+cut, 2)
		}
	})

	t.Run("ordinary reader windows", func(t *testing.T) {
		payload := trwInv(1024, 0)
		header := transportBuildHeader("devnet", "invtx", uint32(len(payload)), payload, false)
		for _, coErr := range []error{nil, io.EOF} {
			pr := newTrwProbe(t, true, true)
			must(t, pr.run([]transportReadStep{{data: header}, {data: payload[:30000]}, {data: payload[30000:40000]}, {data: payload[40000:], err: coErr}}), "split reads")
			pr.requireOutcomes(t, "invtx split reads", trwAccepted)
			trwRequireInvRecords(t, payload, pr.records)
		}
		pr := newTrwProbe(t, true, true)
		gettx := trwFrame("gettx", trwGetTx1(1, 1))
		gettx[1].err = io.EOF
		must(t, pr.run(gettx), "enabled gettx with final EOF")
		pr.requireOutcomes(t, "enabled gettx with final EOF", trwAccepted)
		requireEqual(t, fmt.Sprint(pr.seen), "[1]", "fresh request with final EOF")
		for _, cut := range []int{32768, 65536} {
			for _, fault := range []error{io.EOF, os.ErrDeadlineExceeded, syscall.ECONNRESET} {
				pr := newTrwProbe(t, true, true)
				err := pr.run([]transportReadStep{{data: header}, {data: payload[:30000]}, {data: payload[30000:cut], err: fault}}, []transportReadStep{{data: payload[cut:]}}, next)
				var partial partialFrameTimeoutError
				ok := map[error]bool{
					io.EOF: errors.Is(err, io.ErrUnexpectedEOF), syscall.ECONNRESET: errors.Is(err, syscall.ECONNRESET),
					os.ErrDeadlineExceeded: errors.Is(err, fault) && errors.As(err, &partial) && partial.part == "payload" && partial.read == 24+cut && partial.want == 69656,
				}[fault]
				requireFailed(t, pr, err, fmt.Sprint(fault, " at ", cut), ok, 3)
			}
		}
		inv := bytes.Repeat(append([]byte{0x01}, bytes.Repeat([]byte{0xc3}, 32)...), 1000)
		legacy := newTrwProbe(t, true, true)
		legacy.p.txRelay = txRelaySession{}
		err := legacy.run([]transportReadStep{{data: transportBuildHeader("devnet", "inv", uint32(len(inv)), inv, false)}, {data: inv[:32768], err: io.EOF}}, []transportReadStep{{data: inv[32768:]}})
		require(t, errors.Is(err, io.ErrUnexpectedEOF) && legacy.conn.stepIdx == 2 && legacy.conn.stepOff == 0, "legacy inv: err=%v step=%d", err, legacy.conn.stepIdx)
		legacy.conn.reset()
		legacy.conn.steps = slices.Concat([]transportReadStep{{data: transportBuildHeader("devnet", "inv", 32768, inv[:32768], false)}, {data: inv[:32768], err: io.EOF}}, next)
		frame, _, err := legacy.p.readPostHandshakeFrame(context.Background(), nil)
		require(t, err == nil && frame.Command == "inv" && bytes.Equal(frame.Payload, inv[:32768]) && legacy.conn.stepIdx == 2, "final full window: %q, err=%v, step=%d", frame.Command, err, legacy.conn.stepIdx)
		bad := newTrwProbe(t, true, true)
		err = bad.run([]transportReadStep{{data: transportBuildHeader("devnet", "invtx", uint32(len(payload)), payload, true)}, {data: payload, err: io.EOF}})
		require(t, err != nil && err.Error() == "invalid envelope checksum", "complete corrupt payload: %v", err)
	})

	t.Run("completion uses the effective transport deadline", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			for _, tc := range []struct {
				name           string
				stall, before  time.Duration
				wait           time.Duration
				checksum, late bool
			}{
				{"at the stall deadline", 2 * time.Second, 0, 2 * time.Second, false, false},
				{"after the stall deadline", 2 * time.Second, 0, 2*time.Second + time.Nanosecond, false, true},
				{"bad checksum after the stall deadline", 2 * time.Second, 0, 2*time.Second + time.Nanosecond, true, true},
				{"bad checksum at the stall deadline", 2 * time.Second, 0, 2 * time.Second, true, false},
				{"at the absolute deadline", 0, 5 * time.Second, 10 * time.Second, false, false},
				{"after the absolute deadline", 0, 5 * time.Second, 10*time.Second + time.Nanosecond, false, true},
			} {
				pr := newTrwProbe(t, true, true)
				pr.p.service.cfg.PeerRuntimeConfig.ReadDeadline = tc.stall
				timing := &postHandshakeFrameTiming{peer: pr.p}
				timing.recordRead(wireHeaderSize, time.Now(), true)
				time.Sleep(tc.before)
				must(t, timing.validatePayload(100), "validate")
				timing.recordRead(100, time.Now(), true)
				time.Sleep(tc.wait)
				var in error
				if tc.checksum {
					in = errors.New("invalid envelope checksum")
				}
				err := timing.finishPayload(in)
				var partial partialFrameTimeoutError
				if tc.late {
					require(t, errors.As(err, &partial) && partial.part == "payload" && partial.read == 124 && partial.want == 124, "%s: %v", tc.name, err)
				} else {
					require(t, errors.Is(err, in) && (in != nil || err == nil), "%s: %v", tc.name, err)
				}
			}
		})
	})

	t.Run("compact wake returned with payload bytes", func(t *testing.T) {
		valid := trwGetTx1(1, 1)
		inv := trwInv(1024, 0)
		legacyInv := bytes.Repeat(append([]byte{0x01}, bytes.Repeat([]byte{0xc4}, 32)...), 1000)
		fallback := append([]byte{0x01, 0x7b}, make([]byte, 31)...)
		getdata := []byte("getdata\x00\x00\x00\x00\x00")
		for _, tc := range []struct {
			name, command string
			payload       []byte
			cut           int
			legacy        bool
			want          []txRelayDisposition
		}{
			{"reply prefix", "txreply", trwReply(1, 1, bytes.Repeat([]byte{2}, 50)), 5, false, []txRelayDisposition{trwConsumed, trwAccepted}},
			{"tx window", "tx", bytes.Repeat([]byte{3}, 70_000), 32768, false, []txRelayDisposition{trwConsumed, trwAccepted}},
			{"invtx window", "invtx", inv, 32768, false, []txRelayDisposition{trwAccepted, trwAccepted}},
			{"legacy inv window", "inv", legacyInv, 32768, true, nil},
		} {
			synctest.Test(t, func(t *testing.T) {
				pr := newTrwProbe(t, true, true)
				if tc.legacy {
					pr.p.txRelay = txRelaySession{onDisposition: pr.p.txRelay.onDisposition}
				}
				writesAtDispatch := -1
				record := pr.p.txRelay.onDisposition
				pr.p.txRelay.onDisposition = func(d txRelayDisposition) {
					if writesAtDispatch < 0 {
						writesAtDispatch = len(pr.conn.writes)
					}
					record(d)
				}
				pr.p.activateCompactOutstandingRequest(compactOutstandingTestRequest([32]byte{0x7b}))
				time.Sleep(14900 * time.Millisecond)
				pr.p.conn = &trwSlowConn{transportProbeConn: pr.conn, delay: 60 * time.Millisecond}
				frames := [][]transportReadStep{{
					{data: transportBuildHeader("devnet", tc.command, uint32(len(tc.payload)), tc.payload, false)},
					{data: tc.payload[:tc.cut], err: os.ErrDeadlineExceeded},
					{data: tc.payload[tc.cut:]},
				}}
				if !tc.legacy {
					frames = append(frames, trwFrame("gettx", valid))
				}
				pr.conn.reset()
				pr.conn.steps = slices.Concat(frames...)
				err := pr.p.run(context.Background())
				require(t, err == nil && slices.Equal(pr.outcomes, tc.want), "%s: err=%v outcomes=%v", tc.name, err, pr.outcomes)
				at, fallbacks := -1, 0
				for i, w := range pr.conn.writes {
					if bytes.Equal(w, fallback) {
						at, fallbacks = i, fallbacks+1
					}
				}
				require(t, fallbacks == 1 && at > 0 && bytes.Equal(pr.conn.writes[at-1][4:16], getdata), "%s: writes=%d fallbacks=%d at=%d", tc.name, len(pr.conn.writes), fallbacks, at)
				if tc.legacy {
					require(t, at == len(pr.conn.writes)-1 && at > 2 && bytes.Equal(pr.conn.writes[0][4:16], getdata), "%s: inventory getdata before the fallback, fallback at %d of %d", tc.name, at, len(pr.conn.writes))
				} else {
					require(t, writesAtDispatch == 0 && len(pr.conn.writes) == 2, "%s: writes at dispatch=%d total=%d", tc.name, writesAtDispatch, len(pr.conn.writes))
				}
			})
		}
	})

	t.Run("timeout with payload bytes that is not a compact wake", func(t *testing.T) {
		payload := bytes.Repeat([]byte{4}, 70_000)
		header := transportBuildHeader("devnet", "tx", uint32(len(payload)), payload, false)
		stalled := func(pr *trwProbe) { pr.p.service.cfg.PeerRuntimeConfig.ReadDeadline = time.Second }
		for _, tc := range []struct {
			name  string
			setup func(pr *trwProbe)
			wait  time.Duration
			delay time.Duration
			fault error
		}{
			{"stall before the compact wait", stalled, 0, 1500 * time.Millisecond, os.ErrDeadlineExceeded},
			{"transport expiry after the compact wait was armed", stalled, 14950 * time.Millisecond, 1500 * time.Millisecond, os.ErrDeadlineExceeded},
			{"reset at a compact wake", func(*trwProbe) {}, 14950 * time.Millisecond, 60 * time.Millisecond, syscall.ECONNRESET},
			{"socket timeout that is not a read deadline at a compact wake", func(*trwProbe) {}, 14950 * time.Millisecond, 60 * time.Millisecond, &net.OpError{Op: "read", Net: "tcp", Err: syscall.ETIMEDOUT}},
			{"timeout before the armed compact wake", func(*trwProbe) {}, 14000 * time.Millisecond, 60 * time.Millisecond, os.ErrDeadlineExceeded},
		} {
			synctest.Test(t, func(t *testing.T) {
				pr := newTrwProbe(t, true, true)
				tc.setup(pr)
				pr.p.activateCompactOutstandingRequest(compactOutstandingTestRequest([32]byte{0x7c}))
				time.Sleep(tc.wait)
				pr.p.conn = &trwSlowConn{transportProbeConn: pr.conn, delay: tc.delay}
				pr.conn.reset()
				pr.conn.steps = []transportReadStep{{data: header}, {data: payload[:100], err: tc.fault}, {data: payload[100:]}}
				err := pr.p.run(context.Background())
				var partial partialFrameTimeoutError
				if errors.Is(tc.fault, syscall.ECONNRESET) {
					require(t, errors.Is(err, syscall.ECONNRESET), "%s: %v", tc.name, err)
				} else {
					require(t, errors.As(err, &partial) && partial.part == "payload" && partial.read == 124, "%s: %v", tc.name, err)
				}
				require(t, len(pr.outcomes) == 0 && pr.conn.stepIdx == 2 && len(pr.conn.writes) == 0, "%s: outcomes=%v step=%d writes=%d", tc.name, pr.outcomes, pr.conn.stepIdx, len(pr.conn.writes))
			})
		}
	})

	t.Run("terminal transport errors around a compact wake", func(t *testing.T) {
		payload := trwGetTx1(1, 1)
		var partial partialFrameTimeoutError
		timeout := func(part string, read int) func(error) bool {
			return func(err error) bool {
				return errors.Is(err, os.ErrDeadlineExceeded) && errors.As(err, &partial) && partial.part == part && partial.read == read && partial.want == 101
			}
		}
		final := []transportReadStep{{data: payload, err: os.ErrDeadlineExceeded}}
		progress := transportReadStep{data: payload[:10], err: os.ErrDeadlineExceeded}
		zeroWake := []transportReadStep{{data: payload[:10]}, {err: os.ErrDeadlineExceeded}, {data: payload[10:]}}
		checksum := func(err error) bool { return err != nil && err.Error() == "invalid envelope checksum" }
		failArm := func(_ *trwProbe, slow *trwSlowConn, _ *int) { slow.failAt = 101 }
		failWrite := func(pr *trwProbe, _ *trwSlowConn, attempts *int) {
			pr.conn.writeHook = func([]byte) (int, error) { *attempts++; return 5, os.ErrDeadlineExceeded }
		}
		stall := func(pr *trwProbe, slow *trwSlowConn, _ *int) {
			pr.p.service.cfg.PeerRuntimeConfig.ReadDeadline = time.Second
			slow.delay = 1500 * time.Millisecond
		}
		for _, tc := range []struct {
			name       string
			setup      func(pr *trwProbe, slow *trwSlowConn, attempts *int)
			steps      []transportReadStep
			want       func(error) bool
			read       int
			attempts   int
			dispatched int
			corrupt    bool
		}{
			{"loop write failure after a recovered wake with the final bytes", failWrite, final, func(err error) bool { return errors.Is(err, os.ErrDeadlineExceeded) }, 2, 1, 1, false},
			{"partial fallback write at a zero-byte wake", failWrite, zeroWake, timeout("fallback write", 34), 3, 1, 0, false},
			{"writer held past the frame deadline at a zero-byte wake", func(pr *trwProbe, _ *trwSlowConn, _ *int) {
				pr.p.writeMu.Lock()
				t.Cleanup(pr.p.writeMu.Unlock)
			}, zeroWake, timeout("fallback write", 34), 3, 0, 0, false},
			{"stall expiry returned with a timeout", stall, final, timeout("payload", 101), 2, 0, 0, false},
			{"stall expiry returned without an error", stall, []transportReadStep{{data: payload}}, timeout("payload", 101), 2, 0, 0, false},
			{"deadline arm failure at a compact wake", failArm, final, func(err error) bool { return errors.Is(err, syscall.EINVAL) }, 2, 0, 0, false},
			{"deadline arm failure before a bad checksum", failArm, final, func(err error) bool { return errors.Is(err, syscall.EINVAL) }, 2, 0, 0, true},
			{"timeout-shaped deadline arm failure at a compact wake", func(_ *trwProbe, slow *trwSlowConn, _ *int) {
				slow.failAt, slow.failErr = 24+len(payload), os.ErrDeadlineExceeded
			}, final, timeout("read deadline", 101), 2, 0, 0, false},
			{"bad checksum after positive wake", func(*trwProbe, *trwSlowConn, *int) {}, []transportReadStep{progress, {data: payload[10:]}}, checksum, 3, 0, 0, true},
			{"bad checksum after zero-byte wake commits", func(*trwProbe, *trwSlowConn, *int) {}, []transportReadStep{progress, zeroWake[1], zeroWake[2]}, checksum, 4, 2, 0, true},
		} {
			synctest.Test(t, func(t *testing.T) {
				pr := newTrwProbe(t, true, true)
				pr.p.activateCompactOutstandingRequest(compactOutstandingTestRequest([32]byte{0x80}))
				time.Sleep(14900 * time.Millisecond)
				slow := &trwSlowConn{transportProbeConn: pr.conn, delay: 60 * time.Millisecond}
				pr.p.conn = slow
				attempts := 0
				tc.setup(pr, slow, &attempts)
				pr.conn.reset()
				header := transportBuildHeader("devnet", "gettx", 77, payload, tc.corrupt)
				pr.conn.steps = slices.Concat([]transportReadStep{{data: header}}, tc.steps, trwFrame("gettx", trwGetTx1(2, 1)))
				err := pr.p.run(context.Background())
				require(t, tc.want(err), "%s: %v", tc.name, err)
				attempts += len(pr.conn.writes)
				require(t, len(pr.outcomes) == tc.dispatched && pr.conn.stepIdx == tc.read && attempts == tc.attempts, "%s: outcomes=%v step=%d write attempts=%d", tc.name, pr.outcomes, pr.conn.stepIdx, attempts)
				requireEqual(t, pr.p.txRelay.lastGetTxID, uint64(tc.dispatched), "scalar after wake")
				if tc.attempts == 2 {
					requireFirstGetDataBlock(t, pr.p, bytes.Join(pr.conn.writes, nil), [32]byte{0x80})
				}
			})
		}
	})

	t.Run("failed fallback write in a short blocktxn keeps its cause", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			pr := newTrwProbe(t, true, true)
			pr.p.service.cfg.EnableCompactReceive = true
			pr.p.setRemoteCompactMode(compactModeSnapshot{Mode: 1, Version: compactRelayVersion})
			pr.p.activateCompactOutstandingRequest(compactOutstandingTestRequest([32]byte{0x83}))
			time.Sleep(14880 * time.Millisecond)
			pr.p.conn = &trwSlowConn{transportProbeConn: pr.conn, delay: 60 * time.Millisecond}
			pr.p.writeMu.Lock()
			defer pr.p.writeMu.Unlock()
			payload := bytes.Repeat([]byte{9}, 10)
			pr.conn.reset()
			pr.conn.steps = []transportReadStep{{data: transportBuildHeader("devnet", "blocktxn", uint32(len(payload)), payload, false)}, {data: payload[:3]}, {err: os.ErrDeadlineExceeded}, {data: payload[3:]}}
			frame, token, err := pr.p.readPostHandshakeFrame(context.Background(), nil)
			var partial partialFrameTimeoutError
			require(t, errors.As(err, &partial) && partial.part == "fallback write" && partial.read == 27 && partial.want == 34 && errors.Is(err, os.ErrDeadlineExceeded), "err=%v", err)
			require(t, pr.conn.stepIdx == 3 && len(pr.conn.writes) == 0 && frame.Command == "" && frame.Payload == nil && token == nil, "step=%d writes=%d frame=%+v token=%v", pr.conn.stepIdx, len(pr.conn.writes), frame, token)
		})
	})

	t.Run("compact wake armed before the wait ends", func(t *testing.T) {
		for _, failAt := range []int{0, 24 + 32768} {
			synctest.Test(t, func(t *testing.T) {
				pr := newTrwProbe(t, true, true)
				start := time.Now()
				pr.p.activateCompactOutstandingRequest(compactOutstandingTestRequest([32]byte{0x81}))
				time.Sleep(14700 * time.Millisecond)
				pr.p.conn = &trwSlowConn{transportProbeConn: pr.conn, delay: 200 * time.Millisecond, failAt: failAt}
				payload := bytes.Repeat([]byte{6}, 70_000)
				pr.conn.reset()
				pr.conn.steps = []transportReadStep{
					{data: transportBuildHeader("devnet", "tx", uint32(len(payload)), payload, false)},
					{data: payload[:32768], err: os.ErrDeadlineExceeded},
					{err: os.ErrDeadlineExceeded},
					{data: payload[32768:]},
				}
				timing := &postHandshakeFrameTiming{peer: pr.p}
				reader := &compactFallbackReader{peer: pr.p, ctx: context.Background(), timing: timing, unrelated: true}
				header, err := readFrameHeader(reader, networkMagic(pr.p.service.cfg.PeerRuntimeConfig.Network), pr.p.service.cfg.PeerRuntimeConfig.MaxMessageSize)
				must(t, err, "header")
				must(t, timing.validatePayload(header.Size), "validate")
				w := start.Add(compactOutstandingRequestTTL + time.Nanosecond)
				armed := pr.conn.deadlines[len(pr.conn.deadlines)-1]
				require(t, timing.wake.Equal(w) && armed.Equal(w), "wake %v armed %v, want %v", timing.wake, armed, w)
				buf := make([]byte, len(payload))
				n, err := reader.Read(buf)
				require(t, len(pr.conn.writes) == 0 && reader.lateBlockTxn == nil, "wake wrote %d frames, late=%v", len(pr.conn.writes), reader.lateBlockTxn)
				if failAt > 0 {
					require(t, n == 32768 && errors.Is(err, syscall.EINVAL) && timing.bytesRead == 24+32768, "arm failure at the wake: n=%d err=%v bytesRead=%d", n, err, timing.bytesRead)
					return
				}
				require(t, n == 32768 && err == nil && timing.bytesRead == 24+32768, "n=%d err=%v bytesRead=%d", n, err, timing.bytesRead)
				n, err = reader.Read(buf[32768:])
				fallback := append([]byte{0x01, 0x81}, make([]byte, 31)...)
				require(t, n == len(payload)-32768 && err == nil && timing.bytesRead == 24+len(payload), "n=%d err=%v bytesRead=%d", n, err, timing.bytesRead)
				require(t, len(pr.conn.writes) == 2 && bytes.Equal(pr.conn.writes[1], fallback) && reader.lateBlockTxn != nil, "writes=%d late=%v", len(pr.conn.writes), reader.lateBlockTxn)
			})
		}
	})

	t.Run("zero-byte timeout after the frame deadline", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			pr := newTrwProbe(t, true, true)
			pr.p.service.cfg.PeerRuntimeConfig.ReadDeadline = time.Second
			pr.p.activateCompactOutstandingRequest(compactOutstandingTestRequest([32]byte{0x87}))
			time.Sleep(15500 * time.Millisecond)
			pr.p.conn = &trwSlowConn{transportProbeConn: pr.conn, delay: 600 * time.Millisecond}
			pr.conn.reset()
			pr.conn.steps = []transportReadStep{{err: os.ErrDeadlineExceeded}, {data: make([]byte, 80)}}
			start := time.Now().Add(-500 * time.Millisecond)
			timing := &postHandshakeFrameTiming{peer: pr.p, frameStart: start, lastProgress: start, absoluteDeadline: start.Add(15 * time.Second), payloadSize: 80, bytesRead: 24, validated: true}
			reader := &compactFallbackReader{peer: pr.p, ctx: context.Background(), timing: timing, unrelated: true}
			n, err := reader.Read(make([]byte, 80))
			var partial partialFrameTimeoutError
			require(t, n == 0 && errors.As(err, &partial) && partial.part == "payload" && partial.read == 24 && partial.want == 104, "n=%d err=%v", n, err)
			require(t, len(pr.conn.writes) == 0 && pr.conn.stepIdx == 1, "writes=%d step=%d", len(pr.conn.writes), pr.conn.stepIdx)
		})
	})

	t.Run("late header bytes", func(t *testing.T) {
		header := transportBuildHeader("devnet", "gettx", 80, trwGetTx1(1, 1), false)
		for _, tc := range []struct {
			name  string
			steps []transportReadStep
			read  int
		}{
			{"complete header with EOF", []transportReadStep{{data: header[:16]}, {data: header[16:], err: io.EOF}}, 24},
			{"partial header with EOF", []transportReadStep{{data: header[:8]}, {data: header[8:16], err: io.EOF}}, 16},
		} {
			synctest.Test(t, func(t *testing.T) {
				pr := newTrwProbe(t, true, true)
				pr.p.service.cfg.PeerRuntimeConfig.ReadDeadline = time.Second
				pr.p.conn = &trwSlowConn{transportProbeConn: pr.conn, delay: 1500 * time.Millisecond}
				pr.conn.steps = slices.Concat(tc.steps, []transportReadStep{{data: trwGetTx1(1, 1)}})
				_, _, err := pr.p.readPostHandshakeFrame(context.Background(), nil)
				var partial partialFrameTimeoutError
				require(t, errors.As(err, &partial) && partial.part == "header" && partial.read == tc.read && partial.want == 24, "%s: %v", tc.name, err)
				require(t, pr.conn.stepIdx == 2 && len(pr.outcomes) == 0, "%s: step=%d outcomes=%v", tc.name, pr.conn.stepIdx, pr.outcomes)
			})
		}
	})

	t.Run("compact wake takes the owner clock before the socket clock", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			pr := newTrwProbe(t, true, true)
			pr.p.service.cfg.Now = func() time.Time {
				time.Sleep(50 * time.Millisecond)
				return time.Now()
			}
			pr.p.service.cfg.PeerRuntimeConfig.ReadDeadline = time.Hour
			pr.p.activateCompactOutstandingRequest(compactOutstandingTestRequest([32]byte{0x86}))
			expiry, _ := pr.p.compactOutstandingExpiry()
			wake := expiry.Add(time.Nanosecond)
			pr.p.service.cfg.PeerRuntimeConfig.ReadDeadline = time.Second
			early := &postHandshakeFrameTiming{peer: pr.p}
			early.recordRead(wireHeaderSize, time.Now(), true)
			armed := pr.conn.deadlines[len(pr.conn.deadlines)-1]
			require(t, early.wake.IsZero() && armed.Equal(early.lastProgress.Add(time.Second)) && armed.Before(expiry), "earlier transport deadline: wake %v armed %v", early.wake, armed)
			pr.p.service.cfg.PeerRuntimeConfig.ReadDeadline = time.Hour
			for _, wait := range []time.Duration{0, compactOutstandingRequestTTL - 400*time.Millisecond} {
				time.Sleep(wait)
				idle, _ := pr.p.readDeadlineAt(time.Now(), true)
				timing := &postHandshakeFrameTiming{peer: pr.p}
				timing.recordRead(wireHeaderSize, time.Now(), true)
				armed := pr.conn.deadlines[len(pr.conn.deadlines)-1]
				require(t, idle.Equal(wake) && timing.wake.Equal(wake) && armed.Equal(wake), "idle %v frame %v armed %v, want W + 1ns = %v", idle, timing.wake, armed, wake)
			}
		})
	})

	t.Run("compact wake at W and at a tie with the idle deadline", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			pr := newTrwProbe(t, true, true)
			ck := &clock{now: time.Now()}
			pr.p.service.cfg.Now = func() time.Time { return ck.now }
			pr.p.service.cfg.PeerRuntimeConfig.ReadDeadline = time.Second
			pr.p.activateCompactOutstandingRequest(compactOutstandingTestRequest([32]byte{0x87}))
			ck.advance(compactOutstandingRequestTTL - time.Second + time.Nanosecond)
			now := time.Now()
			deadline, wake := pr.p.readDeadlineAt(now, true)
			require(t, deadline.Equal(now.Add(time.Second)) && wake.IsZero(), "tie: deadline %v wake %v, want the idle deadline without a wake", deadline.Sub(now), wake)
			ck.advance(time.Second - time.Nanosecond)
			at, _, ok := pr.p.compactWakeAt()
			require(t, ok && at.Equal(now.Add(time.Nanosecond)), "owner at W: wake %v, want W + 1ns", at.Sub(now))
		})
	})

	t.Run("post-handshake header boundaries", func(t *testing.T) {
		payload := trwGetTx1(1, 1)
		header := transportBuildHeader("devnet", "gettx", uint32(len(payload)), payload, false)
		empty := transportBuildHeader("devnet", "tx", 0, nil, false)
		socketTimeout := &net.OpError{Op: "read", Net: "tcp", Err: syscall.ETIMEDOUT}
		next := trwFrame("gettx", trwGetTx1(2, 1))
		overGetTx := transportBuildHeader("devnet", "gettx", trwGetTxCap+1, make([]byte, trwGetTxCap+1), false)
		overBlockTxn := transportBuildHeader("devnet", "blocktxn", 33, make([]byte, 33), false)
		for _, tc := range []struct {
			name     string
			compact  bool
			steps    []transportReadStep
			want     error
			read     int
			outcomes []txRelayDisposition
			writes   int
		}{
			{"socket timeout before the first byte", true, slices.Concat([]transportReadStep{{err: socketTimeout}}, trwFrame("gettx", payload)), syscall.ETIMEDOUT, 1, nil, 0},
			{"idle read deadline before the first byte", true, slices.Concat([]transportReadStep{{err: os.ErrDeadlineExceeded}}, trwFrame("gettx", payload)), nil, 3, []txRelayDisposition{trwAccepted}, 2},
			{"reset with the bytes completing the header", false, slices.Concat([]transportReadStep{{data: header[:20]}, {data: header[20:], err: syscall.ECONNRESET}, {data: payload}}, next), syscall.ECONNRESET, 2, nil, 0},
			{"EOF with the bytes completing the header", false, slices.Concat([]transportReadStep{{data: header[:20]}, {data: header[20:], err: io.EOF}, {data: payload}}, next), io.ErrUnexpectedEOF, 2, nil, 0},
			{"frame deadline with the bytes completing the header", false, slices.Concat([]transportReadStep{{data: header[:20]}, {data: header[20:], err: os.ErrDeadlineExceeded}, {data: payload}}, next), os.ErrDeadlineExceeded, 2, nil, 0},
			{"compact wake with the bytes completing the header", true, []transportReadStep{{data: header[:20]}, {data: header[20:], err: os.ErrDeadlineExceeded}, {data: payload}}, nil, 3, []txRelayDisposition{trwAccepted}, 2},
			{"compact wake with the first read completing the header", true, []transportReadStep{{data: header, err: os.ErrDeadlineExceeded}, {data: payload}}, nil, 2, []txRelayDisposition{trwAccepted}, 2},
			{"EOF with the header of an over-cap gettx", false, slices.Concat([]transportReadStep{{data: overGetTx[:20]}, {data: overGetTx[20:], err: io.EOF}, {data: make([]byte, trwGetTxCap+1)}}, next), commandPayloadCapError{command: messageGetTx}, 2, nil, 0},
			{"EOF with the header of an over-cap blocktxn without a compact request", false, slices.Concat([]transportReadStep{{data: overBlockTxn[:20]}, {data: overBlockTxn[20:], err: io.EOF}, {data: make([]byte, 33)}}, next), commandPayloadCapError{command: messageBlockTxn}, 2, nil, 0},
			{"EOF with the bytes completing an empty frame", false, []transportReadStep{{data: empty[:20]}, {data: empty[20:], err: io.EOF}}, nil, 2, []txRelayDisposition{trwConsumed}, 0},
		} {
			synctest.Test(t, func(t *testing.T) {
				pr := newTrwProbe(t, true, true)
				if tc.compact {
					pr.p.activateCompactOutstandingRequest(compactOutstandingTestRequest([32]byte{0x8b}))
					time.Sleep(14950 * time.Millisecond)
					pr.p.conn = &trwSlowConn{transportProbeConn: pr.conn, delay: 100 * time.Millisecond}
				}
				pr.conn.steps = tc.steps
				err := pr.p.run(context.Background())
				require(t, errors.Is(err, tc.want) && (tc.want == nil) == (err == nil), "%s: %v", tc.name, err)
				require(t, pr.conn.stepIdx == tc.read && slices.Equal(pr.outcomes, tc.outcomes) && len(pr.conn.writes) == tc.writes, "%s: step=%d outcomes=%v writes=%d", tc.name, pr.conn.stepIdx, pr.outcomes, len(pr.conn.writes))
				if tc.want != nil {
					requireEqual(t, pr.p.txRelay.lastGetTxID, uint64(0), tc.name+": request id")
				}
			})
		}
	})

	t.Run("late blocktxn header error before the hash", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			pr := newTrwProbe(t, true, true)
			pr.p.service.cfg.EnableCompactReceive = true
			pr.p.activateCompactOutstandingRequest(compactOutstandingTestRequest([32]byte{0x8c}))
			time.Sleep(15100 * time.Millisecond)
			body := append(append([]byte{0x8c}, make([]byte, 31)...), 0x01)
			header := transportBuildHeader("devnet", "blocktxn", uint32(len(body)), body, false)
			pr.conn.steps = []transportReadStep{{data: header[:20]}, {data: header[20:], err: syscall.ECONNRESET}, {data: body}}
			err := pr.p.run(context.Background())
			require(t, errors.Is(err, syscall.ECONNRESET) && pr.conn.stepIdx == 2 && len(pr.conn.writes) == 2, "err=%v step=%d writes=%d", err, pr.conn.stepIdx, len(pr.conn.writes))
		})
	})

	t.Run("header timeout before the command cap", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			pr := newTrwProbe(t, true, true)
			pr.p.service.cfg.PeerRuntimeConfig.ReadDeadline = time.Second
			pr.p.conn = &trwSlowConn{transportProbeConn: pr.conn, sleepAt: wireHeaderSize, armSleep: time.Second + time.Millisecond}
			over := make([]byte, trwGetTxCap+1)
			pr.conn.steps = []transportReadStep{{data: transportBuildHeader("devnet", "gettx", uint32(len(over)), over, false)}, {data: over}}
			_, _, err := pr.p.readPostHandshakeFrame(context.Background(), nil)
			var partial partialFrameTimeoutError
			require(t, errors.As(err, &partial) && partial.part == "header" && partial.read == 24 && partial.want == 24 && pr.conn.stepIdx == 1, "err=%v step=%d", err, pr.conn.stepIdx)
		})
	})

	t.Run("late fallback token survives a decoded frame", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			pr := newTrwProbe(t, true, true)
			pr.p.service.cfg.EnableCompactReceive = true
			pr.p.setRemoteCompactMode(compactModeSnapshot{Mode: 1, Version: compactRelayVersion})
			pr.p.activateCompactOutstandingRequest(compactOutstandingTestRequest([32]byte{0x8d}))
			time.Sleep(15100 * time.Millisecond)
			late := append(append([]byte{0x8d}, make([]byte, 31)...), 0x01)
			pr.conn.steps = slices.Concat(trwFrame("gettx", trwGetTx1(1, 1)), trwFrame("blocktxn", late), trwFrame("gettx", trwGetTx1(2, 1)))
			err := pr.p.run(context.Background())
			require(t, err == nil && pr.p.txRelay.lastGetTxID == 2 && slices.Equal(pr.outcomes, []txRelayDisposition{trwAccepted, trwAccepted}), "err=%v id=%d outcomes=%v", err, pr.p.txRelay.lastGetTxID, pr.outcomes)
		})
	})

	t.Run("unassociated TX reply tail is not parsed", func(t *testing.T) {
		raw := daCommitRelayTxBytes(t, [32]byte{0x8e}, 1, []byte("unassociated"))
		allocs := func(tail []byte) float64 {
			pr := newTrwProbe(t, true, true)
			reply := trwReply(9, 1, tail)
			steps := trwFrame("txreply", reply)
			return testing.AllocsPerRun(20, func() {
				pr.conn.reset()
				pr.conn.steps = steps
				frame, _, err := pr.p.readPostHandshakeFrame(context.Background(), nil)
				if err != nil || frame.Payload != nil {
					panic(fmt.Sprintf("payload=%d err=%v", len(frame.Payload), err))
				}
			})
		}
		valid, garbage := allocs(raw), allocs(bytes.Repeat([]byte{0xff}, len(raw)))
		require(t, valid == garbage, "a valid TX tail allocated %v, a garbage tail of the same length %v", valid, garbage)
	})

	t.Run("a full invtx frame dispatches its decoded records in order", func(t *testing.T) {
		pr := newTrwProbe(t, true, true)
		payload := trwInv(4096, 0)
		must(t, pr.run(trwFrame("invtx", payload)), "run")
		trwRequireInvRecords(t, payload, pr.records)
	})

	t.Run("fallback waiting for the writer when that write fails", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			pr := newTrwProbe(t, true, true)
			pr.p.activateCompactOutstandingRequest(compactOutstandingTestRequest([32]byte{0x89}))
			time.Sleep(16 * time.Second)
			release, attempts := make(chan struct{}), 0
			pr.conn.writeHook = func([]byte) (int, error) {
				attempts++
				<-release
				return 5, syscall.EPIPE
			}
			sendErr := make(chan error, 1)
			go func() { sendErr <- pr.p.send(messagePing, make([]byte, 8)) }()
			synctest.Wait()
			type result struct {
				committed bool
				err       error
			}
			fallback := make(chan result, 1)
			go func() {
				_, committed, err := pr.p.sendExpiredCompactOutstandingFallback(context.Background(), time.Now().Add(time.Hour), nil)
				fallback <- result{committed, err}
			}()
			synctest.Wait()
			close(release)
			require(t, <-sendErr != nil, "the first write succeeded")
			got := <-fallback
			require(t, !got.committed && errors.Is(got.err, errFallbackAfterFailedWrite) && errors.Is(got.err, net.ErrClosed) && attempts == 1, "committed=%v err=%v write attempts=%d", got.committed, got.err, attempts)
		})
	})

	t.Run("refused fallback keeps the request charge until cleanup", func(t *testing.T) {
		pr := newTrwProbe(t, true, true)
		now := time.Now()
		pr.p.service.cfg.Now = func() time.Time { return now }
		budget := newTestBudget(t, 1<<30)
		pr.p.service.inboundBudget = budget
		lease, err := budget.TryReserveOrSubscribe(4096)
		must(t, err, "reserve")
		pr.p.inboundLease = lease
		must(t, pr.p.sendCompactOutstandingRequest(compactOutstandingTestRequest([32]byte{0x8a})), "request")
		_, refused := budget.TryReserveOrSubscribe(1<<30 - 4096 + 1)
		var waiter inboundBlockBudgetError
		require(t, errors.As(refused, &waiter) && waiter.Notification() != nil, "no waiting notification: %v", refused)
		pr.conn.writeHook = func([]byte) (int, error) { return 5, syscall.EPIPE }
		require(t, pr.p.send(messagePing, make([]byte, 8)) != nil && pr.p.writeTerminal.Load(), "failed write left the stream usable")
		now = now.Add(16 * time.Second)
		_, committed, err := pr.p.sendExpiredCompactOutstandingFallback(context.Background(), time.Now().Add(time.Hour), nil)
		fullBeforeCleanup, stillRefused := budget.TryReserveOrSubscribe(1 << 30)
		var stillWaiting inboundBlockBudgetError
		require(t, fullBeforeCleanup == nil && errors.As(stillRefused, &stillWaiting) && stillWaiting.Resource() == inboundBudgetCapacityResource && stillWaiting.Notification() == waiter.Notification(), "full budget before cleanup: %v", stillRefused)
		require(t, !committed && errors.Is(err, errFallbackAfterFailedWrite), "committed=%v err=%v", committed, err)
		requireUsed(t, budget, 4096)
		select {
		case <-waiter.Notification():
			t.Fatal("the refusal published freed capacity before cleanup")
		default:
		}
		pr.p.releaseCompactOutstandingLease()
		full, err := budget.TryReserveOrSubscribe(1 << 30)
		require(t, err == nil, "the full budget after cleanup: %v", err)
		full.Release()
	})

	t.Run("completion decided after the stall deadline", func(t *testing.T) {
		gettx := trwGetTx1(1, 1)
		inv := bytes.Repeat(append([]byte{0x01}, bytes.Repeat([]byte{0xc5}, 32)...), 3)
		for _, tc := range []struct {
			name, command    string
			payload          []byte
			legacy, disabled bool
			corrupt          bool
		}{
			{"qualified drain", "gettx", gettx, false, true, false},
			{"qualified drain with a bad checksum", "gettx", gettx, false, true, true},
			{"enabled decode", "gettx", gettx, false, false, false},
			{"legacy ordinary read", "inv", inv, true, false, false},
		} {
			synctest.Test(t, func(t *testing.T) {
				pr := newTrwProbe(t, true, !tc.disabled)
				if tc.legacy {
					pr.p.txRelay = txRelaySession{onDisposition: pr.p.txRelay.onDisposition}
				}
				pr.p.service.cfg.PeerRuntimeConfig.ReadDeadline = time.Second
				want := 24 + len(tc.payload)
				pr.p.conn = &trwSlowConn{transportProbeConn: pr.conn, sleepAt: want, armSleep: time.Second + time.Millisecond}
				pr.conn.steps = slices.Concat([]transportReadStep{{data: transportBuildHeader("devnet", tc.command, uint32(len(tc.payload)), tc.payload, tc.corrupt)}, {data: tc.payload}}, trwFrame("gettx", trwGetTx1(2, 1)))
				err := pr.p.run(context.Background())
				var partial partialFrameTimeoutError
				require(t, errors.As(err, &partial) && partial.part == "payload" && partial.read == want && partial.want == want, "%s: %v", tc.name, err)
				require(t, len(pr.outcomes) == 0 && pr.conn.stepIdx == 2 && len(pr.conn.writes) == 0, "%s: outcomes=%v step=%d writes=%d", tc.name, pr.outcomes, pr.conn.stepIdx, len(pr.conn.writes))
			})
		}
	})

	t.Run("disabled gettx drains without materializing its payload", func(t *testing.T) {
		payload := trwGetTx1(1, 1)
		steps := []transportReadStep{{data: transportBuildHeader("devnet", "gettx", uint32(len(payload)), payload, false)}, {data: payload}}
		allocs := func(enabled bool) float64 {
			pr := newTrwProbe(t, true, enabled)
			return testing.AllocsPerRun(20, func() {
				pr.conn.reset()
				pr.conn.steps = steps
				frame, _, err := pr.p.readPostHandshakeFrame(context.Background(), nil)
				if err != nil || enabled == (frame.Payload == nil) {
					panic(fmt.Sprintf("enabled=%v payload=%d err=%v", enabled, len(frame.Payload), err))
				}
			})
		}
		drained, decoded := allocs(false), allocs(true)
		require(t, drained < decoded, "disabled gettx allocations %v, want fewer than the materializing decode path's %v", drained, decoded)
	})

	t.Run("fallback refused after a failed write ends the worker with its cause", func(t *testing.T) {
		payload := trwGetTx1(1, 1)
		for _, tc := range []struct {
			name      string
			failWrite func(pr *trwProbe)
			want      error
		}{
			{"earlier required write failed", func(pr *trwProbe) {
				pr.conn.writeHook = func([]byte) (int, error) { return 5, syscall.EPIPE }
				require(t, pr.p.send(messagePing, make([]byte, 8)) != nil && pr.p.writeTerminal.Load(), "failed write left the stream usable")
			}, errFallbackAfterFailedWrite},
			{"local close at the fallback write", func(pr *trwProbe) {
				pr.conn.writeHook = func([]byte) (int, error) { return 0, net.ErrClosed }
			}, nil},
			{"fallback write failure with EOF", func(pr *trwProbe) {
				pr.conn.writeHook = func([]byte) (int, error) { return 5, io.EOF }
			}, io.EOF},
		} {
			synctest.Test(t, func(t *testing.T) {
				pr := newTrwProbe(t, true, true)
				pr.p.activateCompactOutstandingRequest(compactOutstandingTestRequest([32]byte{0x88}))
				time.Sleep(14950 * time.Millisecond)
				pr.p.conn = &trwSlowConn{transportProbeConn: pr.conn, delay: 60 * time.Millisecond}
				tc.failWrite(pr)
				pr.conn.reset()
				pr.conn.steps = []transportReadStep{{data: transportBuildHeader("devnet", "gettx", uint32(len(payload)), payload, false)}, {data: payload[:10]}, {err: os.ErrDeadlineExceeded}, {data: payload[10:]}}
				before := pr.p.snapshotState().LastError
				err := pr.p.run(context.Background())
				require(t, errors.Is(err, tc.want) && (tc.want == nil) == (err == nil) && pr.conn.stepIdx == 3 && len(pr.outcomes) == 0, "%s: err=%v step=%d outcomes=%v", tc.name, err, pr.conn.stepIdx, pr.outcomes)
				require(t, !errors.Is(tc.want, errFallbackAfterFailedWrite) || errors.Is(err, net.ErrClosed), "%s: %v does not match net.ErrClosed", tc.name, err)
				pr.p.applyPostHandshakeDisconnectError(err)
				wantLast := before
				if tc.want != nil {
					wantLast = err.Error()
				}
				require(t, pr.p.snapshotState().LastError == wantLast, "%s: LastError=%q, want %q", tc.name, pr.p.snapshotState().LastError, wantLast)
			})
		}
	})

	t.Run("first header read classified by the deadline that limited it", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			pr := newTrwProbe(t, true, true)
			pr.p.activateCompactOutstandingRequest(compactOutstandingTestRequest([32]byte{0x90}))
			time.Sleep(13900 * time.Millisecond)
			pr.p.service.cfg.PeerRuntimeConfig.ReadDeadline = time.Second
			pr.p.conn = &trwSlowConn{transportProbeConn: pr.conn, delay: 1001 * time.Millisecond, sleepAt: wireHeaderSize, armSleep: 200 * time.Millisecond}
			payload := trwGetTx1(1, 1)
			pr.conn.steps = slices.Concat([]transportReadStep{{data: transportBuildHeader("devnet", "gettx", uint32(len(payload)), payload, false), err: os.ErrDeadlineExceeded}, {data: payload}}, trwFrame("gettx", trwGetTx1(2, 1)))
			err := pr.p.run(context.Background())
			require(t, errors.Is(err, os.ErrDeadlineExceeded) && pr.conn.stepIdx == 1 && len(pr.outcomes) == 0 && len(pr.conn.writes) == 0, "err=%v step=%d outcomes=%v writes=%d", err, pr.conn.stepIdx, pr.outcomes, len(pr.conn.writes))
		})
	})

	t.Run("zero-byte EOF after the frame deadline", func(t *testing.T) {
		payload := trwGetTx1(1, 1)
		header := transportBuildHeader("devnet", "gettx", uint32(len(payload)), payload, false)
		for _, late := range []bool{true, false} {
			synctest.Test(t, func(t *testing.T) {
				pr := newTrwProbe(t, true, true)
				pr.p.service.cfg.PeerRuntimeConfig.ReadDeadline = time.Second
				slow := &trwSlowConn{transportProbeConn: pr.conn, delay: 100 * time.Millisecond}
				if late {
					slow.delay, slow.sleepAt, slow.armSleep = 600*time.Millisecond, 29, 900*time.Millisecond
				}
				pr.p.conn = slow
				pr.conn.steps = []transportReadStep{{data: header}, {data: payload[:5]}, {err: io.EOF}, {data: payload[5:]}}
				_, _, err := pr.p.readPostHandshakeFrame(context.Background(), nil)
				var partial partialFrameTimeoutError
				ok := errors.Is(err, io.ErrUnexpectedEOF)
				if late {
					ok = errors.As(err, &partial) && partial.part == "payload" && partial.read == 29 && partial.want == 24+len(payload)
				}
				require(t, ok && pr.conn.stepIdx == 3, "late %v: err=%v step=%d", late, err, pr.conn.stepIdx)
			})
		}
	})

	t.Run("frame clock starts when the read returns", func(t *testing.T) {
		empty := transportBuildHeader("devnet", "tx", 0, nil, false)
		for _, wait := range []time.Duration{15*time.Second + time.Millisecond, 15 * time.Second} {
			synctest.Test(t, func(t *testing.T) {
				pr := newTrwProbe(t, true, true)
				pr.conn.steps = []transportReadStep{{data: empty, err: trwSlowIsErr{wait: wait}}}
				frame, _, err := pr.p.readPostHandshakeFrame(context.Background(), nil)
				if wait > 15*time.Second {
					var partial partialFrameTimeoutError
					require(t, errors.As(err, &partial) && partial.part == "header" && partial.read == 24 && frame.txRelay == txRelayNone, "classified after %v: frame=%v err=%v", wait, frame.txRelay, err)
					return
				}
				require(t, err == nil && frame.txRelay == trwConsumed, "classified after %v: frame=%v err=%v", wait, frame.txRelay, err)
			})
		}
	})

	t.Run("reset with payload bytes and a failing rearm", func(t *testing.T) {
		payload := trwReply(1, 1, bytes.Repeat([]byte{2}, 50))
		pr := newTrwProbe(t, true, true)
		pr.p.conn = &trwSlowConn{transportProbeConn: pr.conn, failAt: 24 + 5, failErr: net.ErrClosed}
		pr.conn.steps = []transportReadStep{{data: transportBuildHeader("devnet", "txreply", uint32(len(payload)), payload, false)}, {data: payload[:5], err: syscall.ECONNRESET}, {data: payload[5:]}}
		err := pr.p.run(context.Background())
		require(t, errors.Is(err, syscall.ECONNRESET) && pr.conn.stepIdx == 2 && len(pr.outcomes) == 0, "err=%v step=%d outcomes=%v", err, pr.conn.stepIdx, pr.outcomes)
	})

	t.Run("blocktxn header cap of the selected path", func(t *testing.T) {
		inactive := make([]byte, 33)
		inactiveHeader := transportBuildHeader("devnet", "blocktxn", uint32(len(inactive)), inactive, false)
		for _, coErr := range []error{nil, io.EOF} {
			pr := newTrwProbe(t, true, true)
			pr.p.service.cfg.EnableCompactReceive = true
			pr.p.setRemoteCompactMode(compactModeSnapshot{Mode: 1, Version: compactRelayVersion})
			pr.conn.steps = []transportReadStep{{data: inactiveHeader[:20]}, {data: inactiveHeader[20:], err: coErr}, {data: inactive}}
			err := pr.p.run(context.Background())
			pr.p.applyPostHandshakeDisconnectError(err)
			require(t, errors.Is(err, commandPayloadCapError{command: messageBlockTxn}) && pr.conn.stepIdx == 2 && pr.p.snapshotState().LastError == "unexpected blocktxn", "inactive, header co-error %v: err=%v step=%d last=%q", coErr, err, pr.conn.stepIdx, pr.p.snapshotState().LastError)
		}
		pr := newTrwProbe(t, true, true)
		pr.p.service.cfg.EnableCompactReceive = true
		pr.p.setRemoteCompactMode(compactModeSnapshot{Mode: 1, Version: compactRelayVersion})
		pr.p.activateCompactOutstandingRequest(compactOutstandingTestRequest([32]byte{0x92}))
		active := append(append([]byte{0x92}, make([]byte, 31)...), make([]byte, 8)...)
		activeHeader := transportBuildHeader("devnet", "blocktxn", uint32(len(active)), active, false)
		pr.conn.steps = []transportReadStep{{data: activeHeader[:20]}, {data: activeHeader[20:], err: syscall.ECONNRESET}, {data: active}}
		err := pr.p.run(context.Background())
		require(t, errors.Is(err, syscall.ECONNRESET) && pr.conn.stepIdx == 2, "active request, header reset: err=%v step=%d", err, pr.conn.stepIdx)
	})

	t.Run("positive compact wake on an unrelated payload and on an unresolved blocktxn prefix", func(t *testing.T) {
		gettx := trwGetTx1(1, 1)
		hashed := append(append([]byte{0x91}, make([]byte, 31)...), bytes.Repeat([]byte{1}, 8)...)
		for _, tc := range []struct {
			name, command string
			payload       []byte
			recovered     bool
		}{
			{"unrelated gettx", "gettx", gettx, true},
			{"blocktxn shorter than a hash", "blocktxn", hashed[:17], true},
			{"hash-only blocktxn with unresolved prefix", "blocktxn", hashed[:32], false},
			{"blocktxn before its hash resolves", "blocktxn", hashed, false},
		} {
			synctest.Test(t, func(t *testing.T) {
				pr := newTrwProbe(t, true, true)
				pr.p.service.cfg.EnableCompactReceive = true
				pr.p.setRemoteCompactMode(compactModeSnapshot{Mode: 1, Version: compactRelayVersion})
				wake := time.Now().Add(compactOutstandingRequestTTL + time.Nanosecond)
				pr.p.activateCompactOutstandingRequest(compactOutstandingTestRequest([32]byte{0x91}))
				req := pr.p.compact.outstanding
				time.Sleep(14850 * time.Millisecond)
				slow := &trwSlowConn{transportProbeConn: pr.conn, delay: 100 * time.Millisecond}
				pr.p.conn = slow
				var armed time.Time
				pr.conn.steps = []transportReadStep{{data: transportBuildHeader("devnet", tc.command, uint32(len(tc.payload)), tc.payload, false)}, {data: tc.payload[:16], err: os.ErrDeadlineExceeded, after: func() { armed = pr.conn.deadlines[len(pr.conn.deadlines)-1] }}, {data: tc.payload[16:]}}
				frame, late, err := pr.p.readPostHandshakeFrame(context.Background(), nil)
				require(t, armed.Equal(wake) && len(slow.reads) >= 2 && slow.reads[0].Before(armed) && !slow.reads[1].Before(armed), "%s: arm=%v W=%v reads=%v", tc.name, armed, wake, slow.reads)
				require(t, len(pr.conn.writes) == 0 && late == nil && pr.p.compact.outstanding == req, "%s: writes=%d late=%v", tc.name, len(pr.conn.writes), late)
				if tc.recovered {
					require(t, err == nil && frame.Command == tc.command && bytes.Equal(frame.Payload, tc.payload) && pr.conn.stepIdx == 3, "%s: frame=%q err=%v step=%d", tc.name, frame.Command, err, pr.conn.stepIdx)
					return
				}
				var partial partialFrameTimeoutError
				require(t, errors.Is(err, os.ErrDeadlineExceeded) && errors.As(err, &partial) && partial.part == "payload" && partial.read == 40 && partial.want == 24+len(tc.payload) && frame.Command == "" && frame.Payload == nil && pr.conn.stepIdx == 2, "%s: err=%v step=%d", tc.name, err, pr.conn.stepIdx)
			})
		}
	})

	t.Run("loop checkpoint at the expiry instant", func(t *testing.T) {
		pr := newTrwProbe(t, true, true)
		now := time.Now()
		pr.p.service.cfg.Now = func() time.Time { return now }
		pr.p.activateCompactOutstandingRequest(compactOutstandingTestRequest([32]byte{0x84}))
		now = now.Add(compactOutstandingRequestTTL)
		var writesAtDispatch []int
		record := pr.p.txRelay.onDisposition
		pr.p.txRelay.onDisposition = func(d txRelayDisposition) {
			writesAtDispatch = append(writesAtDispatch, len(pr.conn.writes))
			if len(writesAtDispatch) == 2 {
				now = now.Add(time.Nanosecond)
			}
			record(d)
		}
		pr.conn.reset()
		pr.conn.steps = slices.Concat(trwFrame("gettx", trwGetTx1(1, 1)), trwFrame("gettx", trwGetTx1(2, 1)))
		err := pr.p.run(context.Background())
		fallback := append([]byte{0x01, 0x84}, make([]byte, 31)...)
		require(t, err == nil && slices.Equal(writesAtDispatch, []int{0, 0}), "err=%v writes at dispatch=%v", err, writesAtDispatch)
		require(t, len(pr.conn.writes) == 2 && bytes.Equal(pr.conn.writes[1], fallback), "writes=%d", len(pr.conn.writes))
	})

	t.Run("expired compact fallback after a terminal write", func(t *testing.T) {
		pr := newTrwProbe(t, true, true)
		now := time.Now()
		pr.p.service.cfg.Now = func() time.Time { return now }
		pr.p.activateCompactOutstandingRequest(compactOutstandingTestRequest([32]byte{0x82}))
		now = now.Add(16 * time.Second)
		attempts := 0
		pr.conn.writeHook = func([]byte) (int, error) { attempts++; return 5, syscall.EPIPE }
		require(t, pr.p.send(messagePing, make([]byte, 8)) != nil && pr.p.writeTerminal.Load(), "failed write left the stream usable")
		for range 2 {
			_, committed, err := pr.p.sendExpiredCompactOutstandingFallback(context.Background(), time.Now().Add(time.Hour), nil)
			require(t, !committed && errors.Is(err, errFallbackAfterFailedWrite) && errors.Is(err, net.ErrClosed) && attempts == 1, "committed=%v err=%v attempts=%d", committed, err, attempts)
		}
		_, outstanding := pr.p.compactOutstandingExpiry()
		require(t, outstanding, "refused fallback dropped the request")
	})

	t.Run("failed decode read carries no disposition", func(t *testing.T) {
		pr := newTrwProbe(t, true, true)
		payload := trwGetTx1(1, 1)
		pr.conn.steps = []transportReadStep{{data: transportBuildHeader("devnet", "gettx", uint32(len(payload)), payload, true)}, {data: payload}}
		frame, _, err := pr.p.readPostHandshakeFrame(context.Background(), nil)
		require(t, err != nil && frame.txRelay == txRelayNone, "frame=%+v err=%v", frame, err)
	})

	t.Run("empty payload with bad checksum", func(t *testing.T) {
		for _, enabled := range []bool{false, true} {
			for _, command := range []string{"invtx", "gettx", "txreply", "tx", "getdachunk"} {
				pr := newTrwProbe(t, enabled, true)
				err := pr.run([]transportReadStep{{data: transportBuildHeader("devnet", command, 0, nil, true)}}, next)
				requireFailed(t, pr, err, command, err != nil && err.Error() == "invalid envelope checksum", 1)
			}
		}
	})
}

func TestTxRequestWireLegacy(t *testing.T) {
	newLegacy := func(t *testing.T) *trwProbe {
		pr := newTrwProbe(t, true, true)
		hooks := pr.p.txRelay
		pr.p.txRelay = newTxRelaySession(node.VersionPayloadV1{ProtocolVersion: 1, TxRelay: true},
			node.PeerState{HandshakeComplete: true, RemoteVersion: node.VersionPayloadV1{ProtocolVersion: 1, TxRelay: true}})
		pr.p.txRelay.onInvTxRecord, pr.p.txRelay.onGetTx, pr.p.txRelay.onDisposition = hooks.onInvTxRecord, hooks.onGetTx, hooks.onDisposition
		require(t, !pr.p.txRelay.qualified, "local protocol_version 1 qualified")
		return pr
	}
	for _, command := range []string{"invtx", "gettx", "txreply", "getdachunk"} {
		pr := newLegacy(t)
		pr.conn.recordBufs, pr.conn.payloadStart = true, 24
		err := pr.run(trwFrame(command, []byte{1, 2, 3}))
		var capErr commandPayloadCapError
		require(t, errors.As(err, &capErr) && capErr.command == command && pr.conn.totalRead == 24, "%s nonempty: err=%v read=%d", command, err, pr.conn.totalRead)

		err = pr.run(trwFrame(command, nil))
		var unknown postHandshakeUnknownCommandError
		require(t, errors.As(err, &unknown) && unknown.command == command, "%s empty: err=%v", command, err)

		err = pr.run([]transportReadStep{{data: transportBuildHeader("devnet", command, 0, nil, true)}})
		require(t, err != nil && err.Error() == "invalid envelope checksum", "%s bad checksum: err=%v", command, err)
		require(t, len(pr.outcomes) == 0, "%s: legacy session reported a relay disposition", command)
	}
	pr := newLegacy(t)
	must(t, pr.run(trwFrame("tx", bytes.Repeat([]byte{0xff}, 50)), trwPing()), "legacy tx")
	requireEqual(t, pr.p.snapshotState().BanScore, 10, "legacy tx ban score")

	pr = newLegacy(t)
	pr.p.service.cfg.EnableCompactReceive = true
	pr.p.setRemoteCompactMode(compactModeSnapshot{Mode: 1, Version: 1})
	illShaped := bytes.Repeat([]byte{0xff}, 20)
	_, decodeErr := decodeGetDAChunkPayload(illShaped)
	err := pr.run(trwFrame("getdachunk", illShaped))
	require(t, decodeErr != nil && err != nil && err.Error() == decodeErr.Error(), "open compact getdachunk: err=%v, want decoder error %v", err, decodeErr)
	require(t, len(pr.outcomes) == 0, "legacy getdachunk reported a relay disposition")
}
