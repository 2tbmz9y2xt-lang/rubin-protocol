package p2p

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"slices"
	"syscall"
	"time"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/node"
)

type postHandshakeUnknownCommandError struct {
	command string
}

func (e postHandshakeUnknownCommandError) Error() string {
	return fmt.Sprintf("unknown message type: %s", e.command)
}

func (e postHandshakeUnknownCommandError) peerReason() string {
	return fmt.Sprintf("unknown command: %s", e.command)
}

type blockTxnStaleBodyError struct{}

func (e blockTxnStaleBodyError) Error() string {
	return "stale blocktxn response has body"
}

var (
	errLateBlockTxnIgnored      = errors.New("ignored late blocktxn response")
	errStaleLateBlockTxnIgnored = errors.New("ignored stale blocktxn response")
	errInboundBlockDrained      = errors.New("inbound block frame drained for capacity")
	// errFallbackAfterFailedWrite refuses a fallback on a stream whose required write already
	// failed; it matches net.ErrClosed yet ends the worker with this cause, unlike a local close.
	errFallbackAfterFailedWrite = fmt.Errorf("compact fallback refused after a failed write on this stream: %w", net.ErrClosed)
)

type postHandshakeFrameTiming struct {
	peer             *peer
	frameStart       time.Time
	lastProgress     time.Time
	absoluteDeadline time.Time
	payloadSize      uint32
	bytesRead        int
	validated        bool
	// deadlineErr is the terminal transport error latched for the frame.
	deadlineErr error
	// wake is the compact wait deadline armed for the next read when it is earlier than the
	// transport deadline, else zero.
	wake time.Time
	// wakeReq is the outstanding compact request whose expiry armed wake in armReadDeadline.
	wakeReq *compactOutstandingRequest
}

func (t *postHandshakeFrameTiming) beforeRead() error {
	if t.deadlineErr != nil {
		return t.deadlineErr
	}
	if t.frameStart.IsZero() {
		return nil
	}
	return t.armReadDeadline(true)
}

// recordRead counts n bytes a read returned at at, latches the frame timeout when at is past the
// frame deadline that governed the read and, when rearm is set, arms the next read.
func (t *postHandshakeFrameTiming) recordRead(n int, at time.Time, rearm bool) {
	if n <= 0 {
		return
	}
	late := t.expired(at)
	if t.frameStart.IsZero() {
		t.frameStart = at
	}
	t.lastProgress = at
	t.bytesRead += n
	if late && t.deadlineErr == nil {
		t.deadlineErr = t.expiredError()
	}
	if t.deadlineErr != nil || !rearm {
		return
	}
	if err := t.armReadDeadline(true); err != nil {
		t.deadlineErr = err
	}
}

func (t *postHandshakeFrameTiming) validatePayload(size uint32) error {
	if t.deadlineErr != nil {
		return t.deadlineErr
	}
	if t.validated {
		return nil
	}
	now := time.Now()
	if frameDeadlineExpired(now, t.frameStart.Add(frameMinimumBudget)) {
		return t.timeoutError("header", wireHeaderSize)
	}
	t.payloadSize = size
	t.absoluteDeadline = t.frameStart.Add(frameBudgetDuration(uint64(size)))
	t.validated = true
	if frameDeadlineExpired(now, t.absoluteDeadline) {
		return t.timeoutError("payload", wireHeaderSize+int(size))
	}
	return t.armReadDeadline(true)
}

func (t *postHandshakeFrameTiming) finishHeader(err error) error {
	if err != nil && t.bytesRead < wireHeaderSize {
		return err
	}
	if t.deadlineErr != nil {
		return t.deadlineErr
	}
	if t.expired(time.Now()) {
		return t.timeoutError("header", wireHeaderSize)
	}
	return err
}

func (t *postHandshakeFrameTiming) complete() error {
	if t.deadlineErr != nil {
		return t.deadlineErr
	}
	if t.validated && frameDeadlineExpired(time.Now(), t.transportDeadline()) {
		return t.timeoutError("payload", wireHeaderSize+int(t.payloadSize))
	}
	return nil
}

func (t *postHandshakeFrameTiming) finishPayload(err error) error {
	if t.deadlineErr != nil || err == nil || t.validated && t.bytesRead >= wireHeaderSize+int(t.payloadSize) {
		if deadlineErr := t.complete(); deadlineErr != nil {
			return deadlineErr
		}
	}
	return err
}

func (t *postHandshakeFrameTiming) finishSpecializedPayload(err error) error {
	if deadlineErr := t.complete(); deadlineErr != nil {
		return deadlineErr
	}
	return err
}

func (t *postHandshakeFrameTiming) armReadDeadline(includeCompact bool) error {
	deadline := t.transportDeadline()
	if frameDeadlineExpired(time.Now(), deadline) {
		return t.expiredError()
	}
	t.wake, t.wakeReq = time.Time{}, nil
	if includeCompact {
		if compactDeadline, req, ok := t.peer.compactWakeAt(); ok {
			if compactDeadline.Before(deadline) {
				t.wake, t.wakeReq = compactDeadline, req
			}
			deadline = earlierDeadline(deadline, compactDeadline)
		}
	}
	if err := t.peer.conn.SetReadDeadline(deadline); err != nil {
		if isReadTimeout(err) {
			return partialFrameTimeoutError{part: "read deadline", read: t.bytesRead, want: t.wantBytes(), err: err}
		}
		return err
	}
	return nil
}

// expired reports whether the started frame's transport deadline has passed at now.
func (t *postHandshakeFrameTiming) expired(now time.Time) bool {
	return !t.frameStart.IsZero() && frameDeadlineExpired(now, t.transportDeadline())
}

// compactWakeAt returns the outstanding compact request and the wall time of the first instant after its
// W: the owner clock's remaining time, taken first, added to a wall instant taken after it, or that
// instant once W has passed (RUBIN_L1_P2P_AUX.md Section 2.1.2).
func (p *peer) compactWakeAt() (time.Time, *compactOutstandingRequest, bool) {
	p.compactMu.Lock()
	req := p.compact.outstanding
	if req == nil || req.ExpiresAt.IsZero() {
		p.compactMu.Unlock()
		return time.Time{}, nil, false
	}
	expiry := req.ExpiresAt
	p.compactMu.Unlock()
	remaining := expiry.Sub(p.service.cfg.Now())
	wallNow := time.Now()
	if remaining < 0 {
		return wallNow, req, true
	}
	return wallNow.Add(remaining + time.Nanosecond), req, true
}

func (t *postHandshakeFrameTiming) transportDeadline() time.Time {
	if t.frameStart.IsZero() {
		return time.Time{}
	}
	stallDeadline := t.lastProgress.Add(boundedFrameStallBudget(t.peer.service.cfg.PeerRuntimeConfig.ReadDeadline))
	if !t.validated {
		return earlierDeadline(t.frameStart.Add(frameMinimumBudget), stallDeadline)
	}
	return earlierDeadline(t.absoluteDeadline, stallDeadline)
}

func (t *postHandshakeFrameTiming) expiredError() error {
	if t.validated {
		return t.timeoutError("payload", t.wantBytes())
	}
	return t.timeoutError("header", t.wantBytes())
}

func (t *postHandshakeFrameTiming) wantBytes() int {
	if t.validated {
		return wireHeaderSize + int(t.payloadSize)
	}
	return wireHeaderSize
}

func (t *postHandshakeFrameTiming) timeoutError(part string, want int) error {
	return partialFrameTimeoutError{part: part, read: t.bytesRead, want: want, err: os.ErrDeadlineExceeded}
}

const frameMinimumBudget = time.Duration(frameMinimumBudgetMS) * time.Millisecond

func frameDeadlineExpired(now, deadline time.Time) bool { return now.After(deadline) }

func frameBudgetDuration(size uint64) time.Duration {
	budgetMS := absoluteBudgetMS(size)
	if budgetMS > uint64(math.MaxInt64)/uint64(time.Millisecond) {
		return time.Duration(math.MaxInt64)
	}
	return time.Duration(budgetMS) * time.Millisecond
}

func earlierDeadline(a, b time.Time) time.Time {
	if b.IsZero() || (!a.IsZero() && !b.Before(a)) {
		return a
	}
	return b
}

func boundedFrameStallBudget(configured time.Duration) time.Duration {
	if configured > 0 && configured < frameMinimumBudget {
		return configured
	}
	return frameMinimumBudget
}

func (p *peer) run(ctx context.Context) error {
	defer p.releaseInboundLease()
	var lateBlockTxn *compactOutstandingRequest
	recordExpiredFallback := func() error {
		expired, committed, err := p.sendExpiredCompactOutstandingFallback(ctx, time.Time{}, nil)
		if err != nil {
			return err
		}
		if committed {
			lateBlockTxn = &expired
		}
		return nil
	}
	// #lizard forgive
	for {
		if peerRunContextDone(ctx) {
			return nil
		}
		if err := recordExpiredFallback(); err != nil {
			return err
		}
		// Read authorization: an OPEN observation here authorizes exactly
		// one further frame attempt. It sits after the compact fallback an
		// already-authorized message is permitted to finish and before the
		// read deadline is armed, so once Close has published the non-OPEN
		// state this worker sets no deadline and starts no further read.
		if !p.service.workAuthorized() {
			return nil
		}
		frameStart := time.Now()
		_, activeCompact := p.compactOutstandingExpiry()
		specializedDeadline, wake := p.readDeadlineAt(frameStart, lateBlockTxn == nil || activeCompact)
		if err := p.conn.SetReadDeadline(specializedDeadline); err != nil {
			return err
		}
		frame, nextLateBlockTxn, err := p.readArmedPostHandshakeFrame(ctx, lateBlockTxn, wake)
		lateBlockTxn = nextLateBlockTxn
		if err != nil {
			if errors.Is(err, errLateBlockTxnIgnored) || errors.Is(err, errStaleLateBlockTxnIgnored) || errors.Is(err, errInboundBlockDrained) || shouldIgnoreReadError(err) {
				continue
			}
			return normalizeReadError(err)
		}
		fallbackBeforeMessage := frame.Command == messagePing || frame.Command == messagePong || frame.Command == messageHeaders || frame.Command == messageCmpctBlock
		if fallbackBeforeMessage {
			if err := recordExpiredFallback(); err != nil {
				return err
			}
		}
		err = p.handleMessage(frame)
		p.releaseInboundLease()
		if err != nil {
			return err
		}
		if !fallbackBeforeMessage {
			if err := recordExpiredFallback(); err != nil {
				return err
			}
		}
	}
}

const blockTxnHashPayloadBytes = 32

// readArmedPostHandshakeFrame reads one frame whose first read was armed with the compact wake
// wake, zero when the compact wait did not limit that read.
func (p *peer) readArmedPostHandshakeFrame(ctx context.Context, lateBlockTxn *compactOutstandingRequest, wake time.Time) (message, *compactOutstandingRequest, error) {
	var frame message
	timing := &postHandshakeFrameTiming{peer: p, wake: wake}
	reader := &compactFallbackReader{peer: p, ctx: ctx, timing: timing, lateBlockTxn: lateBlockTxn}
	header, err := readFrameHeader(reader, networkMagic(p.service.cfg.PeerRuntimeConfig.Network), p.service.cfg.PeerRuntimeConfig.MaxMessageSize)
	lateBlockTxn = reader.lateBlockTxn
	err = normalizeNestedPartialFrameTimeout(err)
	if err := timing.finishHeader(err); err != nil {
		return frame, lateBlockTxn, err
	}
	if err := p.headerFillError(header, reader, lateBlockTxn); err != nil {
		return frame, lateBlockTxn, err
	}
	if header.Command == messageBlockTxn {
		if frame, nextLate, handled, err := p.readSpecializedBlockTxnFrame(header, reader, lateBlockTxn); handled {
			return frame, nextLate, err
		}
	}
	limit := p.postHandshakePayloadCap()
	if header.Size > limit(header.Command) {
		if header.Command == messageBlockTxn {
			return frame, lateBlockTxn, timing.finishSpecializedPayload(commandPayloadCapError{command: header.Command})
		}
		return frame, lateBlockTxn, timing.finishPayload(commandPayloadCapError{command: header.Command})
	}
	if err := timing.validatePayload(header.Size); err != nil {
		return frame, lateBlockTxn, err
	}
	reader.unrelated = header.Command != messageBlockTxn
	return p.readValidatedPostHandshakePayload(header, reader)
}

// readValidatedPostHandshakePayload reads the payload of a frame whose header passed the cap and
// timing checks through the block, transaction-relay drain or ordinary reader.
func (p *peer) readValidatedPostHandshakePayload(header frameHeader, reader *compactFallbackReader) (message, *compactOutstandingRequest, error) {
	switch header.Command {
	case messageBlock, messageCmpctBlock:
		return p.readBudgetedBlockFrame(header, reader)
	}
	mode := p.txRelay.readMode(header.Command)
	if mode == txRelayReadDrain || mode == txRelayReadReply {
		return p.readTxRelayDrainFrame(header, reader, mode == txRelayReadReply)
	}
	frame, lateBlockTxn, err := p.readPostHandshakePayload(header, reader)
	if err == nil && mode == txRelayReadDecode {
		frame.txRelay = txRelayDecode
	}
	return frame, lateBlockTxn, err
}

// readTxRelayDrainFrame drains a Profile 3 transaction-relay frame through bounded scratch under
// the frame's original reader and timing, returning a payload-free message that carries the
// disposition only after checksum and timing success (RUBIN_L1_P2P_AUX.md Sections 4.9 and 4.10).
func (p *peer) readTxRelayDrainFrame(header frameHeader, reader *compactFallbackReader, inspectReply bool) (message, *compactOutstandingRequest, error) {
	disposition, err := drainTxRelayPayload(reader, header.Size, header.Checksum, inspectReply)
	err = normalizeNestedPartialFrameTimeout(err)
	if err := reader.timing.finishPayload(err); err != nil {
		return message{}, reader.lateBlockTxn, err
	}
	return message{Command: header.Command, txRelay: disposition}, reader.lateBlockTxn, nil
}

func (p *peer) readPostHandshakePayload(header frameHeader, reader *compactFallbackReader) (message, *compactOutstandingRequest, error) {
	var payload []byte
	var drainedID uint64
	var err error
	if p.isEnabledImageReplyCommand(header.Command) {
		payload, drainedID, err = readImageReplyPayload(reader, header.Size, header.Checksum, p.decideLargeImageReply)
	} else {
		payload, err = readPayloadWithChecksum(reader, header.Size, header.Checksum)
	}
	lateBlockTxn := reader.lateBlockTxn
	err = normalizeNestedPartialFrameTimeout(err)
	if header.Command == messageBlockTxn {
		err = reader.timing.finishSpecializedPayload(err)
	}
	if err := reader.timing.finishPayload(err); err != nil {
		return message{}, lateBlockTxn, err
	}
	return message{Command: header.Command, Payload: payload, drainedImageID: drainedID}, lateBlockTxn, nil
}

// isEnabledImageReplyCommand reports whether command uses bounded IMAGE reply reading on p.
func (p *peer) isEnabledImageReplyCommand(command string) bool {
	return p != nil && p.service != nil && p.service.cfg.EnableImageRequester && imageReplyPayloadCap(command) != 0
}

// readBudgetedBlockFrame reads a validated block frame's payload under one lease of the
// Service inbound budget and passes the read result through finishPayload. On success
// p.inboundLease holds that lease; every error return has released it. When finishPayload
// reports a capacity refusal, it returns errInboundBlockDrained with the stream at the next
// frame, after calling armBlockRetry with the refusal's header hash when it carries one and
// ignoring the arm result; any other error is returned as finishPayload reports it.
func (p *peer) readBudgetedBlockFrame(header frameHeader, reader *compactFallbackReader) (message, *compactOutstandingRequest, error) {
	payload, lease, err := readInboundBlockPayload(reader, header, p.service.inboundBudget)
	err = normalizeNestedPartialFrameTimeout(err)
	if err = reader.timing.finishPayload(err); err == nil {
		p.inboundLease = lease
		return message{Command: header.Command, Payload: payload}, reader.lateBlockTxn, nil
	}
	lease.Release()
	var refusal inboundBlockBudgetError
	if !errors.As(err, &refusal) || refusal.Resource() != inboundBudgetCapacityResource {
		return message{}, reader.lateBlockTxn, err
	}
	if hash, ok := refusal.BlockHash(); ok {
		p.armBlockRetry(hash, refusal.Notification(), reader.timing.frameStart)
	}
	return message{}, reader.lateBlockTxn, errInboundBlockDrained
}

// releaseInboundLease releases the lease p.inboundLease holds, if any, and clears it.
func (p *peer) releaseInboundLease() {
	p.inboundLease.Release()
	p.inboundLease = nil
}

func (p *peer) readSpecializedBlockTxnFrame(header frameHeader, reader *compactFallbackReader, lateBlockTxn *compactOutstandingRequest) (message, *compactOutstandingRequest, bool, error) {
	if err := reader.timing.validatePayload(header.Size); err != nil {
		return message{}, lateBlockTxn, true, err
	}
	reader.unrelated = header.Size < blockTxnHashPayloadBytes
	frame, nextLate, handled, err := p.readRecognizedBlockTxnFrame(header, reader, lateBlockTxn)
	if !handled {
		return frame, nextLate, false, err
	}
	err = reader.timing.finishSpecializedPayload(normalizeNestedPartialFrameTimeout(err))
	if isPartialFrameTimeout(err) {
		return frame, reader.lateBlockTxn, true, err
	}
	if errors.Is(err, errLateBlockTxnIgnored) || errors.Is(err, errStaleLateBlockTxnIgnored) {
		p.setLastError(err.Error())
	}
	return frame, nextLate, true, err
}

// headerFillError returns the read error that came back with the bytes completing the header of a
// nonempty frame, before any payload read, unless the header alone already exceeds the command cap
// of the path that reads it (RUBIN_L1_P2P_AUX.md Section 2.1).
func (p *peer) headerFillError(header frameHeader, reader *compactFallbackReader, lateBlockTxn *compactOutstandingRequest) error {
	if reader.headerErr == nil || header.Size == 0 || p.headerExceedsCap(header, lateBlockTxn) {
		return nil
	}
	return payloadReadError(header.Size, 0, 0, reader.headerErr)
}

// headerExceedsCap reports whether the path that reads this frame rejects its declared size from the
// header alone: the command cap, or for a blocktxn with neither an active request nor a late token
// the 32-byte hash-only limit.
func (p *peer) headerExceedsCap(header frameHeader, lateBlockTxn *compactOutstandingRequest) bool {
	if header.Command == messageBlockTxn && (lateBlockTxn != nil || p.acceptsBlockTxnResponses()) {
		return lateBlockTxn == nil && p.blockTxnPayloadCap() == 0 && header.Size > blockTxnHashPayloadBytes
	}
	return header.Size > p.postHandshakePayloadCap()(header.Command)
}

func normalizeNestedPartialFrameTimeout(err error) error {
	if nested := errors.Unwrap(err); isPartialFrameTimeout(nested) {
		return nested
	}
	return err
}

func (p *peer) readRecognizedBlockTxnFrame(header frameHeader, reader *compactFallbackReader, lateBlockTxn *compactOutstandingRequest) (message, *compactOutstandingRequest, bool, error) {
	acceptsBlockTxn := p.acceptsBlockTxnResponses()
	if lateBlockTxn == nil && !acceptsBlockTxn {
		return message{}, nil, false, nil
	}
	if lateBlockTxn != nil {
		frame, nextLate, err := p.readMatchedBlockTxnFrame(header, reader)
		return frame, nextLate, true, err
	}
	frame, nextLate, err := p.readBlockTxnFrame(header, reader)
	return frame, nextLate, true, err
}

type compactFallbackReader struct {
	peer         *peer
	ctx          context.Context
	timing       *postHandshakeFrameTiming
	sent         bool
	lateBlockTxn *compactOutstandingRequest
	// unrelated marks a validated payload that cannot claim a compact request.
	unrelated bool
	// headerErr is a read error, other than a compact wake, returned with header bytes.
	headerErr error
	// declined is the request the fallback owner found still waiting at the last compact wake.
	declined *compactOutstandingRequest
}

// frameDeadline returns the frame's effective transport deadline.
func (r *compactFallbackReader) frameDeadline() time.Time { return r.timing.transportDeadline() }

// terminalErr returns the frame's terminal transport error, first latching the frame timeout once
// the frame deadline has passed.
func (r *compactFallbackReader) terminalErr() error {
	if r.timing.deadlineErr == nil && r.timing.expired(time.Now()) {
		r.timing.deadlineErr = r.timing.expiredError()
	}
	return r.timing.deadlineErr
}

// fallbackWriteError is a failed compact fallback write other than a local close; the worker ends
// with it, unlike a read EOF.
type fallbackWriteError struct{ err error }

func (e fallbackWriteError) Error() string { return "compact fallback write: " + e.err.Error() }
func (e fallbackWriteError) Unwrap() error { return e.err }

func (r *compactFallbackReader) Read(p []byte) (int, error) {
	for {
		if err := r.timing.beforeRead(); err != nil {
			return 0, err
		}
		n, err := r.peer.conn.Read(p)
		returned := time.Now()
		if n > 0 {
			return n, r.afterPositiveRead(n, err, returned)
		}
		if r.timing.expired(returned) {
			r.timing.deadlineErr = r.timing.expiredError()
			return 0, r.timing.deadlineErr
		}
		if !r.fallbackWake(err, returned) {
			return n, err
		}
		committed, sendErr := r.sendCompactFallback()
		if sendErr != nil {
			return 0, sendErr
		}
		if !r.continuesFrame(committed) {
			return n, err
		}
	}
}

// continuesFrame reports whether reading goes on after a zero-byte compact wake: the fallback
// committed, or, in a started frame of a run that is not canceled, the fallback owner declined it
// because the request that armed the wake had not passed W on the owner's clock when that wake was
// decided; that frame keeps its original limits without credit for the zero bytes
// (RUBIN_L1_P2P_AUX.md Section 2.1.2).
func (r *compactFallbackReader) continuesFrame(committed bool) bool {
	return committed || !r.timing.frameStart.IsZero() && !peerRunContextDone(r.ctx) && r.declined != nil && r.declined == r.timing.wakeReq
}

// afterPositiveRead records n bytes a read returned at returned once and returns the frame's terminal
// error latched by that read, else nil for a compact wake, else err; the wake itself writes nothing,
// and a read that ends with another error arms no further read.
func (r *compactFallbackReader) afterPositiveRead(n int, err error, returned time.Time) error {
	wake := r.compactWake(err, returned)
	headerWake := !r.timing.validated && r.armedWake(err, returned)
	r.timing.recordRead(n, returned, err == nil || wake)
	if r.timing.deadlineErr != nil {
		return r.timing.deadlineErr
	}
	if wake {
		return nil
	}
	if err != nil && !r.timing.validated && !headerWake {
		r.headerErr = err
	}
	return err
}

// fallbackWake reports whether a read that returned at returned ended at the compact wait armed for
// it, before the fallback was sent; whether that wait has passed W is the fallback owner's strict
// check (RUBIN_L1_P2P_AUX.md Section 2.1.2).
func (r *compactFallbackReader) fallbackWake(err error, returned time.Time) bool {
	return !r.sent && r.armedWake(err, returned)
}

// armedWake reports whether a deadline error that a read returned at returned came from the compact
// wait armed for that read strictly before the frame's own deadline, reached by that return; a tie
// with the frame's deadline is the frame's.
func (r *compactFallbackReader) armedWake(err error, returned time.Time) bool {
	return errors.Is(err, os.ErrDeadlineExceeded) && !r.timing.wake.IsZero() && !returned.Before(r.timing.wake)
}

// compactWake reports whether a timeout returned with payload bytes of an unrelated frame came from
// the compact wait deadline armed for that read (RUBIN_L1_P2P_AUX.md Section 2.1).
func (r *compactFallbackReader) compactWake(err error, returned time.Time) bool {
	return r.unrelated && r.timing.validated && r.fallbackWake(err, returned)
}

// sendCompactFallback decides a refusal from one sample of the owner's clock: a request that has not
// passed W at that sample is recorded as declined and nothing is sent. Otherwise it sends the due
// compact fallback, whose owner checks the request again under the writer, under the frame's transport
// deadline and, on commit, records the late blocktxn request; a write timeout is a fallback-write
// frame timeout.
func (r *compactFallbackReader) sendCompactFallback() (bool, error) {
	if r.declined = r.peer.waitingCompactOutstandingRequest(); r.declined != nil {
		return false, nil
	}
	lateBlockTxn, committed, err := r.peer.sendExpiredCompactOutstandingFallback(r.ctx, r.timing.transportDeadline(), r.timing.wakeReq)
	if err != nil {
		switch {
		case isReadTimeout(err):
			err = partialFrameTimeoutError{part: "fallback write", read: r.timing.bytesRead, want: r.timing.wantBytes(), err: err}
		case !errors.Is(err, net.ErrClosed):
			err = fallbackWriteError{err: err}
		}
		r.timing.deadlineErr = err
		return false, err
	}
	if committed {
		r.sent = true
		r.lateBlockTxn = &lateBlockTxn
	}
	return committed, nil
}

func (p *peer) sendExpiredCompactOutstandingFallback(ctx context.Context, deadline time.Time, expected *compactOutstandingRequest) (compactOutstandingRequest, bool, error) {
	if peerRunContextDone(ctx) {
		return compactOutstandingRequest{}, false, nil
	}
	req := p.expiredCompactOutstandingRequest(expected, false)
	if req == nil {
		return compactOutstandingRequest{}, false, nil
	}
	acquired, err := p.lockCompactFallbackWrite(ctx, deadline)
	if err != nil || !acquired {
		return compactOutstandingRequest{}, false, err
	}
	defer p.writeMu.Unlock()
	return p.commitCompactFallbackWrite(ctx, deadline, req)
}

func (p *peer) lockCompactFallbackWrite(ctx context.Context, deadline time.Time) (bool, error) {
	if deadline.IsZero() {
		p.writeMu.Lock()
		return true, nil
	}
	return p.lockWriteUnless(func() (bool, error) { return compactFallbackWriteStopped(ctx, deadline) })
}

func compactFallbackWriteStopped(ctx context.Context, deadline time.Time) (bool, error) {
	if peerRunContextDone(ctx) {
		return true, nil
	}
	if frameDeadlineExpired(time.Now(), deadline) {
		return true, os.ErrDeadlineExceeded
	}
	return false, nil
}

// lockWriteUnless polls TryLock every millisecond, calling stop after a failed attempt and once
// more with writeMu acquired, and returns true with a nil error holding writeMu when that last
// call does not stop; when stop reports true, it returns false with stop's error without
// holding writeMu. When that last call unwinds, writeMu is released once before the unwind
// leaves lockWriteUnless; a stop call that unwinds before the acquisition releases nothing.
func (p *peer) lockWriteUnless(stop func() (bool, error)) (acquired bool, err error) {
	for !p.writeMu.TryLock() {
		if stopped, stopErr := stop(); stopped {
			return false, stopErr
		}
		time.Sleep(time.Millisecond)
	}
	defer func() {
		if !acquired {
			p.writeMu.Unlock()
		}
	}()
	if stopped, stopErr := stop(); stopped {
		return false, stopErr
	}
	return true, nil
}

func (p *peer) commitCompactFallbackWrite(ctx context.Context, deadline time.Time, req *compactOutstandingRequest) (compactOutstandingRequest, bool, error) {
	if peerRunContextDone(ctx) || p.expiredCompactOutstandingRequest(req, false) == nil {
		return compactOutstandingRequest{}, false, nil
	}
	if p.writeTerminal.Load() {
		return compactOutstandingRequest{}, false, errFallbackAfterFailedWrite
	}
	p.releaseCompactOutstandingLease()
	body := append([]byte{MSG_BLOCK}, req.BlockHash[:]...)
	if err := p.writePostHandshakeFrame(messageGetData, body, deadline); err != nil {
		return compactOutstandingRequest{}, false, err
	}
	if peerRunContextDone(ctx) {
		return compactOutstandingRequest{}, false, nil
	}
	if p.expiredCompactOutstandingRequest(req, true) == nil {
		return compactOutstandingRequest{}, false, nil
	}
	return compactOutstandingRequest{BlockHash: req.BlockHash, BlockTxnPayloadCap: req.BlockTxnPayloadCap}, true, nil
}

func (p *peer) expiredCompactOutstandingRequest(req *compactOutstandingRequest, clear bool) *compactOutstandingRequest {
	var lease *inboundBlockLease
	p.compactMu.Lock()
	current := p.compact.outstanding
	if current == nil || req != nil && current != req || !p.compactOutstandingRequestExpiredLocked() {
		p.compactMu.Unlock()
		return nil
	}
	if clear {
		lease = p.compact.outstandingLease
		p.compact.outstanding, p.compact.outstandingLease = nil, nil
	}
	p.compactMu.Unlock()
	lease.Release()
	return current
}

func (p *peer) readBlockTxnFrame(header frameHeader, reader *compactFallbackReader) (message, *compactOutstandingRequest, error) {
	cap := p.blockTxnPayloadCap()
	if cap == 0 {
		return p.readInactiveBlockTxnFrame(header, reader)
	}
	if header.Size > cap {
		if stale, err := p.readOversizedBlockTxnStaleHash(header, reader); err != nil {
			return message{}, reader.lateBlockTxn, err
		} else if stale {
			return message{}, nil, blockTxnStaleBodyError{}
		}
		return message{}, nil, commandPayloadCapError{command: header.Command}
	}
	if header.Size > blockTxnHashPayloadBytes {
		return p.readMatchedBlockTxnFrame(header, reader)
	}
	frame, err := p.readFullCommandFramePayload(header, reader)
	if err == nil && reader.lateBlockTxn != nil {
		return p.classifyLateBlockTxnPayload(frame.Payload, reader.lateBlockTxn, header.Command)
	}
	return frame, reader.lateBlockTxn, err
}

func (p *peer) readInactiveBlockTxnFrame(header frameHeader, reader *compactFallbackReader) (message, *compactOutstandingRequest, error) {
	if header.Size > blockTxnHashPayloadBytes {
		return message{}, reader.lateBlockTxn, commandPayloadCapError{command: header.Command}
	}
	frame, err := p.readFullCommandFramePayload(header, reader)
	if err == nil && reader.lateBlockTxn != nil {
		return p.classifyLateBlockTxnPayload(frame.Payload, reader.lateBlockTxn, header.Command)
	}
	return frame, reader.lateBlockTxn, err
}

func (p *peer) readBlockTxnAfterPrefix(header frameHeader, reader *compactFallbackReader, prefix []byte, lateBlockTxn *compactOutstandingRequest) (message, *compactOutstandingRequest, error) {
	payloadReader := io.MultiReader(bytes.NewReader(prefix), reader)
	if p.blockTxnPrefixMatchesOutstanding(prefix) {
		return p.readActiveBlockTxnFrame(header, payloadReader, reader, lateBlockTxn)
	}
	if lateBlockTxn == nil {
		return message{}, nil, blockTxnStaleBodyError{}
	}
	if header.Size > lateBlockTxn.BlockTxnPayloadCap || header.Size > compactRelayPayloadCap(messageBlockTxn) {
		if p.blockTxnPayloadCap() == 0 && bytes.Equal(prefix, lateBlockTxn.BlockHash[:]) {
			return message{}, nil, commandPayloadCapError{command: header.Command}
		}
		return message{}, nil, blockTxnStaleBodyError{}
	}
	payload, err := readPayloadWithChecksum(payloadReader, header.Size, header.Checksum)
	if err != nil {
		return message{}, reader.lateBlockTxn, err
	}
	return p.classifyLateBlockTxnPayload(payload, reader.lateBlockTxn, header.Command)
}

func (p *peer) readActiveBlockTxnFrame(header frameHeader, payloadReader io.Reader, reader *compactFallbackReader, lateBlockTxn *compactOutstandingRequest) (message, *compactOutstandingRequest, error) {
	if activeCap := p.blockTxnPayloadCap(); activeCap == 0 || header.Size > activeCap {
		return message{}, reader.lateBlockTxn, commandPayloadCapError{command: header.Command}
	}
	fallbackSent := reader.sent
	payload, err := readPayloadWithChecksum(payloadReader, header.Size, header.Checksum)
	if err != nil {
		return message{}, reader.lateBlockTxn, err
	}
	if reader.sent != fallbackSent {
		return p.classifyLateBlockTxnPayload(payload, reader.lateBlockTxn, header.Command)
	}
	return message{Command: header.Command, Payload: payload}, lateBlockTxn, nil
}

func (p *peer) classifyLateBlockTxnPayload(payload []byte, lateBlockTxn *compactOutstandingRequest, command string) (message, *compactOutstandingRequest, error) {
	if len(payload) < blockTxnHashPayloadBytes {
		if p.blockTxnPayloadCap() != 0 {
			return message{Command: command, Payload: payload}, lateBlockTxn, nil
		}
		return message{}, nil, errors.New("blocktxn payload missing block hash")
	}
	if bytes.Equal(payload[:blockTxnHashPayloadBytes], lateBlockTxn.BlockHash[:]) {
		return message{}, nil, errLateBlockTxnIgnored
	}
	if len(payload) > blockTxnHashPayloadBytes {
		return message{}, nil, blockTxnStaleBodyError{}
	}
	return message{}, nil, errStaleLateBlockTxnIgnored
}

func (p *peer) readOversizedBlockTxnStaleHash(header frameHeader, reader *compactFallbackReader) (bool, error) {
	if header.Size <= blockTxnHashPayloadBytes {
		return false, nil
	}
	var responseHash [32]byte
	if err := readPayloadWindow(reader, responseHash[:], header.Size, 0); err != nil {
		return false, normalizeNestedPartialFrameTimeout(err)
	}
	blockHash, ok := p.compactOutstandingBlockHash()
	if !ok && reader.lateBlockTxn != nil {
		blockHash, ok = reader.lateBlockTxn.BlockHash, true
	}
	if !ok || responseHash != blockHash {
		return true, blockTxnStaleBodyError{}
	}
	return false, nil
}

func (p *peer) readFullCommandFramePayload(header frameHeader, reader io.Reader) (message, error) {
	payload, err := readPayloadWithChecksum(reader, header.Size, header.Checksum)
	if err != nil {
		return message{}, err
	}
	return message{Command: header.Command, Payload: payload}, nil
}

func (p *peer) readMatchedBlockTxnFrame(header frameHeader, reader *compactFallbackReader) (message, *compactOutstandingRequest, error) {
	prefix, err := readPayloadPrefix(reader, header.Size, blockTxnHashPayloadBytes)
	if err != nil {
		return message{}, reader.lateBlockTxn, normalizeNestedPartialFrameTimeout(err)
	}
	return p.readBlockTxnAfterPrefix(header, reader, prefix, reader.lateBlockTxn)
}

func (p *peer) blockTxnPrefixMatchesOutstanding(prefix []byte) bool {
	if len(prefix) < blockTxnHashPayloadBytes {
		return false
	}
	var responseHash [32]byte
	copy(responseHash[:], prefix[:blockTxnHashPayloadBytes])
	blockHash, ok := p.compactOutstandingBlockHash()
	return ok && responseHash == blockHash
}

func (p *peer) postHandshakePayloadCap() payloadLimitFn {
	base := postHandshakePayloadCap(p.service.cfg.LocatorLimit, p.service.cfg.SyncConfig.HeaderBatchLimit)
	return func(command string) uint32 {
		if cap, ok := profile3PayloadCap(command); ok && p.txRelay.qualified {
			return cap
		}
		switch command {
		case messageCmpctBlock, messageGetBlockTxn, messageGetDAChunk:
			if p.acceptsCompactBlocks() {
				return compactRelayPayloadCap(command)
			}
			return 0
		case messageBlockTxn:
			return p.blockTxnPostHandshakePayloadCap()
		case messageUTXOImage, messageUTXONotAvail:
			if p.service.cfg.EnableImageRequester {
				return imageReplyPayloadCap(command)
			}
			return 0
		default:
			return base(command)
		}
	}
}

func (p *peer) blockTxnPostHandshakePayloadCap() uint32 {
	if !p.compactReceiveEnabled() {
		return 0
	}
	if cap := p.blockTxnPayloadCap(); cap != 0 {
		return cap
	}
	if p.acceptsCompactBlocks() {
		return blockTxnHashPayloadBytes
	}
	return 0
}

func (p *peer) compactReceiveEnabled() bool {
	return p != nil && p.service != nil && p.service.cfg.EnableCompactReceive
}

func (p *peer) acceptsCompactBlocks() bool {
	if !p.compactReceiveEnabled() {
		return false
	}
	mode := p.remoteCompactMode()
	return mode.Version == compactRelayVersion && mode.Mode != 0
}

func (p *peer) acceptsBlockTxnResponses() bool {
	if !p.compactReceiveEnabled() {
		return false
	}
	return p.acceptsCompactBlocks() || p.blockTxnPayloadCap() != 0
}

func peerRunContextDone(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	select {
	case <-ctx.Done():
		return true
	default:
		return false
	}
}

// readDeadlineAt returns the read deadline armed before a frame's first byte and, when the compact
// wait sets it strictly before the idle deadline, that wait as the wake.
func (p *peer) readDeadlineAt(wallNow time.Time, includeCompact bool) (deadline, wake time.Time) {
	if idle := p.service.cfg.PeerRuntimeConfig.ReadDeadline; idle > 0 {
		deadline = wallNow.Add(idle)
	}
	if includeCompact {
		if compactDeadline, _, ok := p.compactWakeAt(); ok && (deadline.IsZero() || compactDeadline.Before(deadline)) {
			return compactDeadline, compactDeadline
		}
	}
	return deadline, time.Time{}
}

func (p *peer) writePostHandshakeFrame(command string, payload []byte, absoluteDeadline time.Time) error {
	return p.writeOutboundFrame(command, payload, absoluteDeadline, false)
}

type frameWriteProgress struct {
	last  time.Time
	bytes uint64
	// socketAttempted is set just before the frame's first connection call.
	socketAttempted bool
	// writing is set while a connection Write has not returned; the bytes that Write accepted are then unknown.
	writing bool
}

func (p *peer) writeOutboundFrame(command string, payload []byte, absoluteDeadline time.Time, optional bool) error {
	var err error
	p.writeFrame(command, payload, absoluteDeadline, optional, &err)
	return err
}

// writeFrame writes one frame with writeMu held and stores the error of the frame write in *frameErr before the
// body retirement runs. Before that retirement, and before the call returns or unwinds, it sets directWriteTerminal
// when the frame leaves the stream unusable for another frame: a frame error after the frame reached the connection
// that retires the stream or whose classification unwinds, or an unwind with the frame incomplete or with a
// connection Write not returned. A frame refused before its first connection call, and an unwind with no frame
// error, no byte accepted and no Write in progress, leave directWriteTerminal unchanged.
func (p *peer) writeFrame(command string, payload []byte, absoluteDeadline time.Time, optional bool, frameErr *error) {
	retire := true
	progress := frameWriteProgress{}
	partial := func() bool {
		return progress.bytes != 0 && progress.bytes != uint64(wireHeaderSize)+uint64(len(payload))
	}
	defer func() {
		if !retire {
			return
		}
		if (*frameErr != nil && progress.socketAttempted) || progress.writing || partial() {
			p.directWriteTerminal = true
		}
		p.writeTerminal.Store(true)
		p.service.retireBodyPeer(p)
	}()
	*frameErr = p.writeFrameBytes(command, payload, absoluteDeadline, &progress)
	retire = *frameErr != nil && (!optional || partial() || terminalSocketError(*frameErr))
}

// writeDirectFrame writes one required frame for a sender that holds writeMu and releases writeMu when the write
// returns or unwinds. *frameErr receives the error of the frame write, also when the body retirement that follows
// it unwinds; the sender that owned a failed write then calls closeFailedDirectWrite.
func (p *peer) writeDirectFrame(command string, payload []byte, absoluteDeadline time.Time, frameErr *error) {
	defer p.writeMu.Unlock()
	p.writeFrame(command, payload, absoluteDeadline, false, frameErr)
}

// closeFailedDirectWrite records frameErr as the last error and closes the connection once with no mutex held; the
// close also runs when recording unwinds.
func (p *peer) closeFailedDirectWrite(frameErr error) {
	defer func() { _ = p.conn.Close() }()
	p.setLastError(frameErr.Error())
}

func terminalSocketError(err error) bool {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		// A connected TCP socket may report a saved network error when it closes.
		// Only interrupted writes and temporary resource pressure allow reuse.
		return !slices.Contains([]syscall.Errno{
			syscall.EINTR, syscall.EAGAIN, syscall.EWOULDBLOCK, syscall.ENOBUFS, syscall.ENOMEM,
		}, errno)
	}
	var op *net.OpError
	if errors.As(err, &op) {
		return !errors.Is(err, os.ErrDeadlineExceeded) && !errors.Is(err, io.ErrShortWrite)
	}
	return errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrClosed) ||
		errors.Is(err, io.ErrClosedPipe) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}

func (p *peer) writeFrameBytes(command string, payload []byte, absoluteDeadline time.Time, progress *frameWriteProgress) error {
	if uint64(len(payload)) > uint64(p.service.cfg.PeerRuntimeConfig.MaxMessageSize) {
		return errors.New("message exceeds cap")
	}
	header, err := buildEnvelopeHeader(networkMagic(p.service.cfg.PeerRuntimeConfig.Network), command, payload)
	if err != nil {
		return err
	}
	frameStart := time.Now()
	if absoluteDeadline.IsZero() {
		absoluteDeadline = frameStart.Add(frameBudgetDuration(uint64(len(payload))))
	}
	progress.last = frameStart
	if err := p.writePostHandshakeChunk(header[:], progress, absoluteDeadline); err != nil {
		return err
	}
	for offset := 0; offset < len(payload); {
		end := min(offset+streamReadChunkBytes, len(payload))
		if err := p.writePostHandshakeChunk(payload[offset:end], progress, absoluteDeadline); err != nil {
			return err
		}
		offset = end
	}
	if frameDeadlineExpired(time.Now(), absoluteDeadline) {
		return os.ErrDeadlineExceeded
	}
	return nil
}

func (p *peer) writePostHandshakeChunk(chunk []byte, progress *frameWriteProgress, absoluteDeadline time.Time) error {
	for len(chunk) > 0 {
		deadline := earlierDeadline(absoluteDeadline, progress.last.Add(boundedFrameStallBudget(p.service.cfg.PeerRuntimeConfig.WriteDeadline)))
		if frameDeadlineExpired(time.Now(), deadline) {
			return os.ErrDeadlineExceeded
		}
		progress.socketAttempted = true
		if err := p.conn.SetWriteDeadline(deadline); err != nil {
			return err
		}
		progress.writing = true
		n, err := p.conn.Write(chunk)
		progress.writing = false
		if err := progress.recordWrite(n, len(chunk), err); err != nil {
			return err
		}
		chunk = chunk[n:]
	}
	return nil
}

func (progress *frameWriteProgress) recordWrite(n, size int, err error) error {
	if n < 0 || n > size {
		progress.bytes = math.MaxUint64
		if n < 0 && err != nil {
			return err
		}
		return io.ErrShortWrite
	}
	if n > 0 {
		progress.bytes += uint64(n)
		progress.last = time.Now()
	} else if err == nil {
		return io.ErrShortWrite
	}
	return err
}

// shouldIgnoreReadError reports whether err is the expiry of the read deadline armed before a frame's
// first byte, after which the worker reads again.
func shouldIgnoreReadError(err error) bool {
	return !isPartialFrameTimeout(err) && errors.Is(err, os.ErrDeadlineExceeded)
}

func normalizeReadError(err error) error {
	var writeErr fallbackWriteError
	switch {
	case errors.Is(err, errFallbackAfterFailedWrite), errors.As(err, &writeErr):
		return err
	case errors.Is(err, io.EOF), errors.Is(err, net.ErrClosed):
		return nil
	default:
		return err
	}
}

func (p *peer) handleMessage(frame message) error {
	if frame.txRelay != txRelayNone {
		p.handleTxRelayMessage(frame)
		return nil
	}
	switch frame.Command {
	case messageInv, messageGetData, messageBlock, messageTx, messageGetBlk, messageCmpctBlock, messageGetBlockTxn, messageBlockTxn, messageGetDAChunk:
		return p.handleRelayMessage(frame)
	case messageSendCmpct:
		return p.handleSendCmpct(frame.Payload)
	case messageGetAddr, messageAddr:
		return p.handleAddressMessage(frame)
	case messagePing, messagePong, messageHeaders:
		return nil
	case messageVersion:
		return errors.New("invalid version message after handshake")
	case messageVerAck:
		return errors.New("invalid verack after handshake")
	default:
		return p.handleOptionalImageReply(frame)
	}
}

// handleTxRelayMessage applies the ordered disposition of a Profile 3 transaction-relay frame. A
// malformed frame is dropped with no peer penalty or disconnect, as the explicit local policy of
// RUBIN_L1_P2P_AUX.md Section 4.7.
func (p *peer) handleTxRelayMessage(frame message) {
	disposition := frame.txRelay
	if disposition == txRelayDecode {
		disposition = p.txRelay.dispatch(frame.Command, frame.Payload)
	}
	if p.txRelay.onDisposition != nil {
		p.txRelay.onDisposition(disposition)
	}
}

func (p *peer) handleRelayMessage(frame message) error {
	switch frame.Command {
	case messageInv, messageGetData:
		return p.handleInventoryRelayMessage(frame)
	case messageGetDAChunk:
		if !p.acceptsCompactBlocks() {
			return postHandshakeUnknownCommandError{command: frame.Command}
		}
		return p.handleGetDAChunk(frame.Payload)
	case messageBlock, messageTx, messageGetBlk, messageCmpctBlock, messageGetBlockTxn, messageBlockTxn:
		return p.handleObjectRelayMessage(frame)
	default:
		return postHandshakeUnknownCommandError{command: frame.Command}
	}
}

func (p *peer) handleInventoryRelayMessage(frame message) error {
	switch frame.Command {
	case messageInv:
		return p.handleInv(frame.Payload)
	case messageGetData:
		return p.handleGetData(frame.Payload)
	default:
		return postHandshakeUnknownCommandError{command: frame.Command}
	}
}

func (p *peer) handleObjectRelayMessage(frame message) error {
	switch frame.Command {
	case messageBlock:
		return p.handleBlock(frame.Payload)
	case messageTx:
		return p.handleTx(frame.Payload)
	case messageGetBlk:
		return p.handleGetBlocks(frame.Payload)
	case messageCmpctBlock:
		if !p.acceptsCompactBlocks() {
			return postHandshakeUnknownCommandError{command: frame.Command}
		}
		return p.handleCmpctBlock(frame.Payload)
	case messageGetBlockTxn:
		if !p.acceptsCompactBlocks() {
			return postHandshakeUnknownCommandError{command: frame.Command}
		}
		return p.handleGetBlockTxn(frame.Payload)
	case messageBlockTxn:
		if !p.acceptsBlockTxnResponses() {
			return postHandshakeUnknownCommandError{command: frame.Command}
		}
		return p.handleBlockTxn(frame.Payload)
	default:
		return postHandshakeUnknownCommandError{command: frame.Command}
	}
}

func isCompactRelayObjectCommand(command string) bool {
	switch command {
	case messageCmpctBlock, messageGetBlockTxn, messageBlockTxn:
		return true
	default:
		return false
	}
}

func (p *peer) handleAddressMessage(frame message) error {
	switch frame.Command {
	case messageGetAddr:
		return p.handleGetAddr(frame.Payload)
	case messageAddr:
		return p.handleAddr(frame.Payload)
	default:
		return postHandshakeUnknownCommandError{command: frame.Command}
	}
}

func unknownCommandPolicyReason(err error) (string, bool) {
	var unknownErr postHandshakeUnknownCommandError
	if errors.As(err, &unknownErr) {
		return unknownErr.peerReason(), true
	}
	return "", false
}

func (p *peer) send(command string, payload []byte) error {
	announcementHash, hasAnnouncement := compactAnnouncementHashForSentMessage(command, payload)
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	if p.writeTerminal.Load() {
		return net.ErrClosed
	}
	if !hasAnnouncement {
		return p.writePostHandshakeFrame(command, payload, time.Time{})
	}
	p.beginCompactBlockAnnouncementSend(announcementHash)
	err := net.ErrClosed
	defer func() { p.finishCompactBlockAnnouncementSend(announcementHash, err) }()
	err = p.writePostHandshakeFrame(command, payload, time.Time{})
	return err
}

// sendOptional preserves a usable stream when a best-effort frame fails at a frame boundary.
func (p *peer) sendOptional(command string, payload []byte) error {
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	if p.writeTerminal.Load() {
		return net.ErrClosed
	}
	return p.writeOutboundFrame(command, payload, time.Time{}, true)
}

func (p *peer) compactSendBarrier() {
	p.writeMu.Lock()
	p.writeMu.Unlock()
}

func (p *peer) addr() string {
	p.stateMu.Lock()
	defer p.stateMu.Unlock()
	return p.state.Addr
}

func (p *peer) snapshotState() node.PeerState {
	p.stateMu.Lock()
	defer p.stateMu.Unlock()
	return p.state
}

func (p *peer) setLastError(reason string) {
	p.stateMu.Lock()
	p.state.LastError = reason
	p.stateMu.Unlock()
	p.service.publishPeerStateIfOwner(p)
}

func (p *peer) applyPostHandshakeDisconnectError(err error) {
	if err == nil {
		return
	}
	if p.applyBlockTxnStaleBodyDisconnect(err) {
		return
	}
	if p.applyBlockTxnCapDisconnect(err) {
		return
	}
	if reason, ok := unknownCommandPolicyReason(err); ok {
		p.setLastError(reason)
		return
	}
	if reason, ok := payloadCapDiagnosticReason(err); ok {
		p.setLastError(reason)
		return
	}
	p.setLastError(err.Error())
}

func (p *peer) applyBlockTxnStaleBodyDisconnect(err error) bool {
	var staleErr blockTxnStaleBodyError
	if !errors.As(err, &staleErr) {
		return false
	}
	p.setLastError(staleErr.Error())
	return true
}

func (p *peer) applyBlockTxnCapDisconnect(err error) bool {
	var commandCapErr commandPayloadCapError
	if errors.As(err, &commandCapErr) && commandCapErr.command == messageBlockTxn {
		if p.blockTxnPayloadCap() == 0 {
			p.setLastError("unexpected blocktxn")
			return true
		}
		p.clearCompactOutstandingRequest()
		p.bumpBan(10, "blocktxn payload exceeds outstanding cap")
		return true
	}
	var messageCapErr inboundMessagePayloadCapError
	if errors.As(err, &messageCapErr) && messageCapErr.command == messageBlockTxn {
		if p.blockTxnPayloadCap() == 0 {
			p.setLastError("unexpected blocktxn")
			return true
		}
		p.setLastError("message exceeds cap: blocktxn")
		return true
	}
	return false
}

func payloadCapDiagnosticReason(err error) (string, bool) {
	command, ok := capErrorCommand(err)
	if !ok || command == "" {
		return "", false
	}
	return fmt.Sprintf("%s: %s", err.Error(), command), true
}

func capErrorCommand(err error) (string, bool) {
	var commandCapErr commandPayloadCapError
	if errors.As(err, &commandCapErr) {
		return commandCapErr.command, true
	}
	var messageCapErr inboundMessagePayloadCapError
	if errors.As(err, &messageCapErr) {
		return messageCapErr.command, true
	}
	return "", false
}

func (p *peer) bumpBan(delta int, reason string) bool {
	p.stateMu.Lock()
	p.state.BanScore += delta
	p.state.LastError = reason
	state := p.state
	p.stateMu.Unlock()
	p.service.publishPeerStateIfOwner(p)
	return state.BanScore >= p.service.cfg.PeerRuntimeConfig.BanThreshold
}
