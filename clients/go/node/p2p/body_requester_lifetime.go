package p2p

import (
	"errors"
	"sync/atomic"
	"time"
)

var errBodyWriteUnwound = errors.New("p2p body write unwound")

// registerAttemptCallbacks installs caller cancellation callbacks unlocked, rolling back on unwind or retirement.
func (r *BodyRound) registerAttemptCallbacks(inst *bodyAttempt, undo bodyCommitUndo, retiredHead *bodyAttempt) error {
	var stopCtx, stopRound, sig0, sig1 func() bool
	committed := false
	defer func() {
		if !committed {
			req := r.service.bodyRequester
			req.mu.Lock()
			terminal := req.rollbackAdmissionLocked(inst, undo)
			req.mu.Unlock()
			if terminal {
				stopCtx, stopRound = sig0, sig1
			}
			stopBodyHooks([]func() bool{stopCtx, stopRound})
		}
	}()
	stopRetiredBodyAttempts(retiredHead)
	ref := inst.ref
	onCtx := func() { applyBodyEnd(ref, false) }
	stopCtx, sig0 = afterImageCancel(inst.ctx, onCtx)
	stopRound, sig1 = afterImageCancel(r.ctx, onCtx)
	postStops, reason := r.finalizeAttemptCallbacks(inst, [2]func() bool{stopCtx, stopRound}, [2]func() bool{sig0, sig1})
	committed = true
	return resolveBodyReason(reason, postStops)
}

// finalizeAttemptCallbacks installs cancel stops under lock or finishes early if already retired or ended.
func (r *BodyRound) finalizeAttemptCallbacks(inst *bodyAttempt, stops, sigs [2]func() bool) ([]func() bool, bodyEndReason) {
	req := r.service.bodyRequester
	req.mu.Lock()
	defer req.mu.Unlock()
	reason := req.attemptEndLocked(inst, r.service.cfg.Now, true)
	if inst.retired {
		req.releasePendingLocked(inst)
		if inst.terminalRetire {
			return sigs[:], inst.end
		}
		return stops[:], inst.end
	}
	if reason.active() {
		req.retireAttemptLocked(inst, reason, false)
		req.releasePendingLocked(inst)
		return stops[:], reason
	}
	inst.stopCtx, inst.stopRound, inst.signalStops = stops[0], stops[1], sigs
	return nil, bodyEndReason{}
}

// rollbackAdmissionLocked revokes timers/refs, reverts unretired registration/charges, and reports terminal retirement.
func (req *bodyRequester) rollbackAdmissionLocked(inst *bodyAttempt, undo bodyCommitUndo) bool {
	if inst.retired {
		req.releasePendingLocked(inst)
		return inst.terminalRetire
	}
	inst.revokeEndNotifications()
	inst.stopCtx, inst.stopRound = nil, nil
	inst.retired = true
	if inst.discovery {
		delete(req.activeDiscovery, inst.session)
	} else {
		delete(req.current, inst.hash)
		delete(inst.round.attempted, bodyAttemptKey{inst.hash, inst.session})
		if !undo.hadHash {
			delete(inst.round.hashes, inst.hash)
		}
	}
	usage := inst.round.perPeer[inst.session]
	for i := range undo.perPeer {
		usage[i] -= undo.perPeer[i]
		inst.round.global[i] -= undo.global[i]
	}
	if *usage == (bodyUnitVector{}) {
		delete(inst.round.perPeer, inst.session)
	}
	inst.pendingHeld = false
	return false
}

// applyBodyEnd handles timer and context cancellation callbacks under a Service lease.
func applyBodyEnd(ref *atomic.Pointer[bodyAttempt], byTimer bool) {
	inst := ref.Load()
	if inst == nil || !inst.round.service.acquireWork() {
		return
	}
	s := inst.round.service
	defer s.releaseWork()
	s.retireCallbackAttempt(inst, byTimer)
}

// retireCallbackAttempt retires a published unretired attempt when its deadline or context ended.
func (s *Service) retireCallbackAttempt(inst *bodyAttempt, byTimer bool) {
	req, stops := s.bodyRequester, [2]func() bool{}
	defer func() { stopBodyHooks(stops[:]) }()
	req.mu.Lock()
	defer req.mu.Unlock()
	if inst.retired || req.retireClosedTransportLocked(inst.session, s.cfg.Now) {
		return
	}
	if !byTimer {
		if reason := inst.closedEndLocked(); reason.active() {
			stops = req.retireAttemptLocked(inst, reason, true)
			return
		}
	}
	now := s.cfg.Now()
	if req.retireClosedTransportLocked(inst.session, func() time.Time { return now }) {
		return
	}
	if inst.expiredAt(now) {
		stops = req.retireAttemptLocked(inst, inst.endedAtLocked(now), true)
	}
}

func (inst *bodyAttempt) expiredAt(now time.Time) bool {
	return hasMonotonicReading(now) == hasMonotonicReading(inst.deadline) && now.After(inst.deadline)
}

func (inst *bodyAttempt) closedEndLocked() bodyEndReason {
	if bodyChanClosed(inst.ctxDone) {
		return bodyEndReason{ctx: inst.ctx}
	}
	if bodyChanClosed(inst.roundDone) {
		return bodyEndReason{ctx: inst.round.ctx}
	}
	return bodyEndReason{}
}

func (inst *bodyAttempt) endedAtLocked(now time.Time) bodyEndReason {
	if reason := inst.closedEndLocked(); reason.active() {
		return reason
	}
	if inst.expiredAt(now) {
		return bodyEndReason{err: errBodyExpired}
	}
	if !inst.writeStarted && hasMonotonicReading(now) == hasMonotonicReading(inst.round.roundDeadline) && !now.Before(inst.round.roundDeadline) {
		return bodyEndReason{err: errBodyRoundDeadline}
	}
	return bodyEndReason{}
}

// attemptEndLocked evaluates retirement priority and handles a locally closed connection.
func (req *bodyRequester) attemptEndLocked(inst *bodyAttempt, sample func() time.Time, checkClockDomain bool) bodyEndReason {
	if inst.retired || req.retireClosedTransportLocked(inst.session, sample) {
		return inst.end
	}
	if reason := inst.closedEndLocked(); reason.active() {
		return reason
	}
	now := sample()
	if req.retireClosedTransportLocked(inst.session, func() time.Time { return now }) {
		return inst.end
	}
	if reason := inst.closedEndLocked(); reason.active() {
		return reason
	}
	if checkClockDomain && hasMonotonicReading(now) != hasMonotonicReading(inst.deadline) {
		return bodyEndReason{err: errBodyPolicy}
	}
	return inst.endedAtLocked(now)
}

// sendSpec encodes the payload outside requester locks, rechecks the owner under writeMu, and sends.
func (r *BodyRound) sendSpec(inst *bodyAttempt, transport *peer, spec bodyRequestSpec, getBlocks *GetBlocksPayload) error {
	returned, sendErr, writeErr := false, error(nil), error(nil)
	var writeStops [2]func() bool
	defer func() {
		if !returned {
			sendErr = errBodyWriteUnwound
		}
		if writeErr != nil {
			defer func() { transport.setLastError(writeErr.Error()) }()
		}
		defer func() { stopBodyHooks(writeStops[:]) }()
		r.finishSend(inst, sendErr)
	}()
	command, payload := encodeBodySpec(spec, getBlocks)
	if acquired, end := r.lockWrite(inst, transport); !acquired {
		returned = true
		return end
	}
	r.writeAttemptFrame(inst, transport, command, payload, &writeErr, &writeStops)
	sendErr, returned = writeErr, true
	return writeErr
}

// encodeBodySpec encodes one block getdata or locator getblocks frame outside locks.
func encodeBodySpec(spec bodyRequestSpec, getBlocks *GetBlocksPayload) (string, []byte) {
	if spec.discovery {
		payload, _ := encodeGetBlocksPayload(*getBlocks)
		return messageGetBlk, payload
	}
	payload := make([]byte, inventoryVectorSize)
	payload[0] = MSG_BLOCK
	copy(payload[1:], spec.hash[:])
	return messageGetData, payload
}

// writeAttemptFrame retires the body session before closing a failed connection under writeMu.
func (r *BodyRound) writeAttemptFrame(inst *bodyAttempt, transport *peer, command string, payload []byte, outErr *error, stops *[2]func() bool) {
	returned := false
	defer transport.writeMu.Unlock()
	defer func() {
		if !returned || *outErr != nil {
			defer func() { _ = transport.conn.Close() }()
			reason := *outErr
			if !returned {
				reason = errBodyWriteUnwound
			}
			r.retireFailedBodyWrite(inst, transport, reason, stops)
		}
	}()
	*outErr = transport.writePostHandshakeFrame(command, payload, time.Time{})
	returned = true
}

// retireFailedBodyWrite preserves the writer's stop callbacks and retires the rest of its session.
func (r *BodyRound) retireFailedBodyWrite(inst *bodyAttempt, p *peer, reason error, stops *[2]func() bool) {
	req := r.service.bodyRequester
	req.mu.Lock()
	defer req.mu.Unlock()
	if !inst.retired {
		*stops = req.retireAttemptLocked(inst, bodyEndReason{err: reason}, true)
	}
	req.retireBodyPeerLocked(p, r.service.cfg.Now)
}

// lockWrite acquires peer.writeMu while checking for retirement and unlocks before hooks or resolving a refusal.
func (r *BodyRound) lockWrite(inst *bodyAttempt, transport *peer) (bool, error) {
	for {
		locked, reason, stops := r.tryLockWriteOnce(inst, transport)
		if reason.active() {
			return false, resolveBodyReason(reason, stops[:])
		}
		if locked {
			return true, nil
		}
		time.Sleep(time.Millisecond)
	}
}

func resolveBodyReason(reason bodyEndReason, stops []func() bool) error {
	defer stopBodyHooks(stops)
	return reason.resolve()
}

func (r *BodyRound) tryLockWriteOnce(inst *bodyAttempt, transport *peer) (bool, bodyEndReason, [2]func() bool) {
	locked := transport.writeMu.TryLock()
	writeLocked := locked
	defer func() {
		if writeLocked {
			transport.writeMu.Unlock()
		}
	}()
	if reason, stops := r.checkPreWriteLocked(inst, locked); reason.active() {
		return false, reason, stops
	}
	writeLocked = false
	return locked, bodyEndReason{}, [2]func() bool{}
}

// checkPreWriteLocked detaches ended owners or marks the admitted write started.
func (r *BodyRound) checkPreWriteLocked(inst *bodyAttempt, locked bool) (bodyEndReason, [2]func() bool) {
	req := r.service.bodyRequester
	req.mu.Lock()
	defer req.mu.Unlock()
	reason := req.attemptEndLocked(inst, r.service.cfg.Now, true)
	if reason.active() && !inst.retired {
		return reason, req.retireAttemptLocked(inst, reason, true)
	}
	inst.writeStarted = locked && !reason.active()
	return reason, [2]func() bool{}
}

// finishSend retires on writeErr if still current, releases PendingNetworkBytes, and stops hooks unlocked.
func (r *BodyRound) finishSend(inst *bodyAttempt, writeErr error) {
	req, stops := r.service.bodyRequester, [2]func() bool{}
	defer func() { stopBodyHooks(stops[:]) }()
	req.mu.Lock()
	defer req.mu.Unlock()
	if writeErr != nil && !inst.retired {
		stops = req.retireAttemptLocked(inst, bodyEndReason{err: writeErr}, true)
	}
	req.releasePendingLocked(inst)
}

func (req *bodyRequester) releasePendingLocked(inst *bodyAttempt) {
	if inst.pendingHeld {
		inst.pendingHeld = false
		inst.round.perPeer[inst.session][unitBodyPendingNetworkBytes] -= inst.wireBytes
		inst.round.global[unitBodyPendingNetworkBytes] -= inst.wireBytes
	}
}

func stopBodyHooks(stops []func() bool) {
	idx := 0
	defer func() {
		if idx < len(stops) {
			stopBodyHooks(stops[idx+1:])
		}
	}()
	for ; idx < len(stops); idx++ {
		if stop := stops[idx]; stop != nil {
			stop()
		}
	}
}

// retireAttemptLocked removes ownership once, stops internal timers, and returns caller stops when requested.
func (req *bodyRequester) retireAttemptLocked(inst *bodyAttempt, end bodyEndReason, keepCallerStops bool) [2]func() bool {
	var stops [2]func() bool
	if keepCallerStops {
		stops = [2]func() bool{inst.stopCtx, inst.stopRound}
		inst.signalStops = [2]func() bool{}
	}
	inst.retired, inst.end, inst.stopCtx, inst.stopRound = true, end, nil, nil
	if inst.discovery {
		delete(req.activeDiscovery, inst.session)
	} else {
		delete(req.current, inst.hash)
		inst.round.perPeer[inst.session][unitBodyCurrentAssignments]--
		inst.round.global[unitBodyCurrentAssignments]--
	}
	inst.revokeEndNotifications()
	return stops
}

// revokeEndNotifications clears callback references, stops the armed timer, and stops Go signals.
func (inst *bodyAttempt) revokeEndNotifications() {
	inst.ref.Store(nil)
	inst.timer.Stop()
	stopBodyHooks(inst.signalStops[:])
	inst.signalStops = [2]func() bool{}
}

// RetireDiscovery retires the round's live locator discovery on sourceID once, returning true when
// retired and false otherwise, without releasing PendingNetworkBytes before parked send completion
// (RUBIN_L1_P2P_AUX.md Sections 6.1 and 6.5).
func (r *BodyRound) RetireDiscovery(sourceID string) bool {
	if r == nil || r.service == nil || r.bodyRoundUsage == nil || !r.service.acquireWork() {
		return false
	}
	round, s := *r, r.service
	defer s.releaseWork()
	return round.retireDiscovery(s, sourceID)
}

// retireDiscovery verifies round ownership on sourceID, detaches active discovery, and runs stops unlocked.
func (r *BodyRound) retireDiscovery(s *Service, sourceID string) bool {
	req, stops := s.bodyRequester, [2]func() bool{}
	defer func() { stopBodyHooks(stops[:]) }()
	req.mu.Lock()
	defer req.mu.Unlock()
	session := r.sources[sourceID]
	if r.end.roundID != 0 || session == nil {
		return false
	}
	disc := req.activeDiscovery[session]
	if disc == nil || disc.round.bodyRoundUsage != r.bodyRoundUsage {
		return false
	}
	end := req.attemptEndLocked(disc, s.cfg.Now, false)
	if disc.retired {
		return false
	}
	retired := !end.active()
	if retired {
		end = bodyEndReason{err: errBodyDiscoveryRetired}
	}
	stops = req.retireAttemptLocked(disc, end, true)
	return retired
}

// End transitions the round once under an OPEN Service lease, recording an immutable BodyRoundEnd
// with the peer registration watermark and retiring remaining round owners while keeping in-flight writes
// and leases intact. Repeat End returns the same BodyRoundEnd even post-Close; first End while
// draining/closed returns zero without sampling clock (RUBIN_L1_P2P_AUX.md Sections 6.5 and 6.6).
func (r *BodyRound) End() BodyRoundEnd {
	if r == nil || r.service == nil || r.bodyRoundUsage == nil || r.service.bodyRequester == nil {
		return BodyRoundEnd{}
	}
	round, s, req := *r, r.service, r.service.bodyRequester
	if !s.acquireWork() {
		req.mu.Lock()
		end := round.end
		req.mu.Unlock()
		return end
	}
	defer s.releaseWork()
	return round.endLocked(s, req)
}

// endLocked records the single immutable BodyRoundEnd and detaches active owners of the round.
func (r *BodyRound) endLocked(s *Service, req *bodyRequester) BodyRoundEnd {
	req.mu.Lock()
	defer req.mu.Unlock()
	if r.end.roundID != 0 || !s.workAuthorized() {
		return r.end
	}
	now := s.cfg.Now()
	if !s.workAuthorized() {
		return BodyRoundEnd{}
	}
	req.nextRoundID++
	end := BodyRoundEnd{endTime: now, retryBackoff: r.limits.RetryBackoff, roundID: req.nextRoundID, peerSeq: req.peerSeq.Load()}
	r.end = end
	req.retireOwnerLocked(func() time.Time { return now }, errBodyRoundClosed, func(inst *bodyAttempt) bool { return inst.round.bodyRoundUsage == r.bodyRoundUsage })
	return end
}

// retireBodyPeer marks p retired and detaches active body assignments and discoveries for its session.
func (s *Service) retireBodyPeer(p *peer) {
	if s == nil || p == nil || s.bodyRequester == nil {
		return
	}
	req := s.bodyRequester
	req.mu.Lock()
	defer req.mu.Unlock()
	req.retireBodyPeerLocked(p, s.cfg.Now)
}

// retireBodyPeerLocked marks the session disconnected and retires its owners without invoking caller stops.
func (req *bodyRequester) retireBodyPeerLocked(p *peer, sample func() time.Time) {
	if p.bodyRetired.Load() {
		return
	}
	session := p.bodySession
	if session == nil {
		p.bodyRetired.Store(true)
		return
	}
	req.detachBodySessionLocked(session)
	req.retireOwnerLocked(sample, errBodyDisconnected, func(inst *bodyAttempt) bool { return inst.session == session })
}

// retireClosedTransportLocked applies disconnect retirement to a locally closed session.
func (req *bodyRequester) retireClosedTransportLocked(session *bodySession, sample func() time.Time) bool {
	p := session.transport
	if p == nil || !p.bodyConnClosed() {
		return false
	}
	req.retireBodyPeerLocked(p, sample)
	return true
}

// detachBodySessionLocked clears transport references so ended rounds retain zero peer pointers.
func (req *bodyRequester) detachBodySessionLocked(session *bodySession) {
	if session.transport != nil {
		session.transport.bodyRetired.Store(true)
		session.transport = nil
	}
	delete(req.sessions, session)
}

// detachAttemptLocked removes attempt ownership and stops internal timers without returning caller hooks.
func (req *bodyRequester) detachAttemptLocked(inst *bodyAttempt, end bodyEndReason) {
	inst.terminalRetire = true
	req.retireAttemptLocked(inst, end, false)
}

// retireOwnerLocked detaches matching active assignments or discoveries using one sampled time without invoking caller stop hooks.
func (req *bodyRequester) retireOwnerLocked(sample func() time.Time, reason error, matches func(*bodyAttempt) bool) {
	finished, sampled, now := false, false, time.Time{}
	selectEnd := func(inst *bodyAttempt) (bodyEndReason, bool) {
		if !matches(inst) {
			return bodyEndReason{}, false
		}
		if end := inst.closedEndLocked(); end.active() {
			return end, true
		}
		if !finished {
			if !sampled {
				now, sampled = sample(), true
			}
			if end := inst.endedAtLocked(now); end.active() {
				return end, true
			}
		}
		return bodyEndReason{err: reason}, true
	}
	defer func() {
		if !finished {
			finished = true
			req.retireMatchingLocked(selectEnd, req.detachAttemptLocked)
		}
	}()
	req.retireMatchingLocked(selectEnd, req.detachAttemptLocked)
	finished = true
}

// retireMatchingLocked scans active block assignments and discoveries and applies an action to selected items.
func (req *bodyRequester) retireMatchingLocked(selectFn func(*bodyAttempt) (bodyEndReason, bool), apply func(*bodyAttempt, bodyEndReason)) {
	for _, inst := range req.current {
		if end, ok := selectFn(inst); ok {
			apply(inst, end)
		}
	}
	for _, disc := range req.activeDiscovery {
		if end, ok := selectFn(disc); ok {
			apply(disc, end)
		}
	}
}

// finishBodyRequester detaches remaining body assignments, discoveries, and sessions during Service.Close.
func (s *Service) finishBodyRequester() {
	if s == nil || s.bodyRequester == nil {
		return
	}
	req := s.bodyRequester
	req.mu.Lock()
	defer req.mu.Unlock()
	req.retireMatchingLocked(func(*bodyAttempt) (bodyEndReason, bool) { return bodyEndReason{err: errServiceClosed}, true }, req.detachAttemptLocked)
	for session := range req.sessions {
		req.detachBodySessionLocked(session)
	}
}
