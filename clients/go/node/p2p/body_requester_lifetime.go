package p2p

import (
	"errors"
	"sync"
	"sync/atomic"
	"time"
)

var errBodyWriteUnwound = errors.New("p2p body write unwound")

// watchAttempt observes the deadline and captured cancellation channels until retirement.
func (req *bodyRequester) watchAttempt(ref *atomic.Pointer[bodyAttempt], timer <-chan time.Time, requestDone, roundDone, stop <-chan struct{}) {
	held := &req.watchers
	defer func() { held.Done() }()
	for {
		byTimer := bodyTimerFired(timer, requestDone, roundDone, stop)
		inst := ref.Load()
		if inst == nil {
			return
		}
		s := inst.round.service
		if !s.transferBodyWatcher(held, &s.loopWG) {
			return
		}
		held = &s.loopWG
		s.retireCallbackAttempt(inst, byTimer)
		if !byTimer || ref.Load() == nil || !s.transferBodyWatcher(held, &req.watchers) {
			return
		}
		held = &req.watchers
	}
}

func bodyTimerFired(timer <-chan time.Time, requestDone, roundDone, stop <-chan struct{}) bool {
	select {
	case <-timer:
		return true
	case <-requestDone:
	case <-roundDone:
	case <-stop:
	}
	return false
}

// transferBodyWatcher moves one completion between idle observation and active Service work.
func (s *Service) transferBodyWatcher(from, to *sync.WaitGroup) bool {
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()
	if s.closed.Load() {
		return false
	}
	to.Add(1)
	from.Done()
	return true
}

func (s *Service) retireCallbackAttempt(inst *bodyAttempt, byTimer bool) {
	req := s.bodyRequester
	req.mu.Lock()
	defer req.mu.Unlock()
	if req.retiredOrDisconnectedLocked(inst) {
		return
	}
	if !byTimer && inst.onlyRequestDone() {
		req.retireAttemptLocked(inst, bodyEndReason{ctx: inst.ctx})
		return
	}
	now, retired := req.observeAttemptCutoffLocked(inst)
	if retired {
		return
	}
	if inst.expiredAt(now) {
		req.retireAttemptLocked(inst, inst.endedAtLocked(now))
	} else if byTimer {
		// A coarser Service clock can still show D after the Go timer fires.
		delay := time.Millisecond
		if bodyClockUsable(now, inst.deadline) {
			delay = max(delay, imageTimerDuration(inst.deadline.Sub(now)))
		}
		inst.timer.Reset(delay)
	}
}

func (inst *bodyAttempt) expiredAt(now time.Time) bool {
	return bodyClockUsable(now, inst.deadline) && now.After(inst.deadline)
}

func (req *bodyRequester) observeAttemptCutoffLocked(inst *bodyAttempt) (time.Time, bool) {
	cutoff := inst.round.sampleCutoff()
	inst.round.observeEndLocked(cutoff, inst.roundDone)
	return cutoff.at, inst.retired || req.retireClosedTransportLocked(inst.session, &cutoff)
}

func bodyClockUsable(at, reference time.Time) bool {
	return !at.IsZero() && hasMonotonicReading(at) == hasMonotonicReading(reference)
}

func (inst *bodyAttempt) onlyRequestDone() bool {
	return bodyChanClosed(inst.ctxDone) && !bodyChanClosed(inst.roundDone)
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
	if inst.round.closed && inst.round.end.roundID == 0 {
		return bodyEndReason{err: errBodyRoundClosed}
	}
	if inst.expiredAt(now) {
		return bodyEndReason{err: errBodyExpired}
	}
	if !inst.writeStarted && bodyClockUsable(now, inst.round.roundDeadline) && !now.Before(inst.round.roundDeadline) {
		return bodyEndReason{err: errBodyRoundDeadline}
	}
	return bodyEndReason{}
}

func (req *bodyRequester) attemptEndLocked(inst *bodyAttempt, checkClockDomain bool) bodyEndReason {
	if req.retiredOrDisconnectedLocked(inst) {
		return inst.end
	}
	if inst.onlyRequestDone() {
		return bodyEndReason{ctx: inst.ctx}
	}
	now, retired := req.observeAttemptCutoffLocked(inst)
	if retired {
		return inst.end
	}
	if reason := inst.closedEndLocked(); reason.active() {
		return reason
	}
	if checkClockDomain && !bodyClockUsable(now, inst.deadline) {
		return bodyEndReason{err: errBodyPolicy}
	}
	return inst.endedAtLocked(now)
}

// sendSpec encodes the payload outside requester locks, rechecks the owner under writeMu, and sends.
func (r *BodyRound) sendSpec(inst *bodyAttempt, transport *peer, spec bodyRequestSpec, getBlocks *GetBlocksPayload) error {
	returned, sendErr, writeErr := false, error(nil), error(nil)
	defer func() {
		if !returned {
			sendErr = errBodyWriteUnwound
		}
		if writeErr != nil {
			defer func() { transport.setLastError(writeErr.Error()) }()
		}
		r.finishSend(inst, sendErr)
	}()
	command, payload := encodeBodySpec(spec, getBlocks)
	if acquired, end := r.lockWrite(inst, transport); !acquired {
		returned = true
		return end
	}
	r.writeAttemptFrame(inst, transport, command, payload, &writeErr)
	sendErr, returned = writeErr, true
	return writeErr
}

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
func (r *BodyRound) writeAttemptFrame(inst *bodyAttempt, transport *peer, command string, payload []byte, outErr *error) {
	returned := false
	defer transport.writeMu.Unlock()
	defer func() {
		if !returned || *outErr != nil {
			defer func() { _ = transport.conn.Close() }()
			reason := *outErr
			if !returned {
				reason = errBodyWriteUnwound
			}
			r.retireFailedBodyWrite(inst, transport, reason)
		}
	}()
	*outErr = transport.writePostHandshakeFrame(command, payload, time.Time{})
	returned = true
}

// retireFailedBodyWrite keeps the writer's error and retires the other owners on its session.
func (r *BodyRound) retireFailedBodyWrite(inst *bodyAttempt, p *peer, reason error) {
	req := r.service.bodyRequester
	req.mu.Lock()
	defer req.mu.Unlock()
	if !inst.retired {
		req.retireAttemptLocked(inst, bodyEndReason{err: reason})
	}
	req.retireBodyPeerLocked(p, nil)
}

// lockWrite acquires peer.writeMu while checking for retirement and unlocks before hooks or resolving a refusal.
func (r *BodyRound) lockWrite(inst *bodyAttempt, transport *peer) (bool, error) {
	for {
		locked, reason := r.tryLockWriteOnce(inst, transport)
		if reason.active() {
			return false, reason.resolve()
		}
		if locked {
			return true, nil
		}
		time.Sleep(time.Millisecond)
	}
}

func (r *BodyRound) tryLockWriteOnce(inst *bodyAttempt, transport *peer) (bool, bodyEndReason) {
	locked := transport.writeMu.TryLock()
	writeLocked := locked
	defer func() {
		if writeLocked {
			transport.writeMu.Unlock()
		}
	}()
	if reason := r.checkPreWriteLocked(inst, locked); reason.active() {
		return false, reason
	}
	writeLocked = false
	return locked, bodyEndReason{}
}

func (r *BodyRound) checkPreWriteLocked(inst *bodyAttempt, locked bool) bodyEndReason {
	req := r.service.bodyRequester
	req.mu.Lock()
	defer req.mu.Unlock()
	reason := req.attemptEndLocked(inst, true)
	if reason.active() && !inst.retired {
		req.retireAttemptLocked(inst, reason)
	}
	inst.writeStarted = locked && !reason.active()
	return reason
}

// finishSend releases the actual send's byte reservation and retires its failed owner.
func (r *BodyRound) finishSend(inst *bodyAttempt, writeErr error) {
	req := r.service.bodyRequester
	req.mu.Lock()
	defer req.mu.Unlock()
	if writeErr != nil && !inst.retired {
		req.retireAttemptLocked(inst, bodyEndReason{err: writeErr})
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

// retireAttemptLocked releases logical ownership and stops the requester's own notifications.
func (req *bodyRequester) retireAttemptLocked(inst *bodyAttempt, end bodyEndReason) {
	inst.retired, inst.end = true, end
	if inst.discovery {
		delete(req.activeDiscovery, inst.session)
	} else {
		delete(req.current, inst.hash)
		inst.round.perPeer[inst.session][unitBodyCurrentAssignments]--
		inst.round.global[unitBodyCurrentAssignments]--
	}
	inst.revokeEndNotifications()
}

func (inst *bodyAttempt) revokeEndNotifications() {
	inst.ref.Store(nil)
	inst.timer.Stop()
	close(inst.stopWatch)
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

func (r *BodyRound) retireDiscovery(s *Service, sourceID string) bool {
	req := s.bodyRequester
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
	end := req.attemptEndLocked(disc, false)
	if disc.retired {
		return false
	}
	retired := !end.active()
	if retired {
		end = bodyEndReason{err: errBodyDiscoveryRetired}
	}
	req.retireAttemptLocked(disc, end)
	return retired
}

// End transitions the round once under an OPEN Service lease, recording an immutable BodyRoundEnd
// with the peer registration watermark and retiring remaining round owners while keeping in-flight writes
// and leases intact. Repeat End returns the same BodyRoundEnd even post-Close; first End while
// draining/closed returns zero without sampling clock. An unusable clock sample closes admission
// and returns zero until End can record a valid cutoff (RUBIN_L1_P2P_AUX.md Sections 6.5 and 6.6).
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
	return round.endLocked(s, req, true)
}

func (r *BodyRound) endLocked(s *Service, req *bodyRequester, explicit bool) BodyRoundEnd {
	req.mu.Lock()
	defer req.mu.Unlock()
	if !s.workAuthorized() || (r.closed && !explicit) {
		return r.end
	}
	if r.end.roundID != 0 {
		r.closed = true
		return r.end
	}
	cutoff := r.sampleCutoff()
	if !s.workAuthorized() {
		return BodyRoundEnd{}
	}
	r.recordEndLocked(cutoff)
	if r.end.roundID != 0 {
		r.closed = true
	}
	return r.end
}

type bodyCutoff struct {
	at        time.Time
	peerSeq   uint64
	overlap   bool
	resampled *bool
}

// sampleCutoff reads the registration generation before sampling the Service clock.
func (r *BodyRound) sampleCutoff() bodyCutoff {
	seq := bodyPeerSequence.Load()
	at := r.service.cfg.Now()
	return bodyCutoff{at: at, peerSeq: seq, overlap: seq != bodyPeerSequence.Load()}
}

func (r *BodyRound) observeEndLocked(cutoff bodyCutoff, roundDone <-chan struct{}) {
	if bodyChanClosed(roundDone) || r.expiredAt(cutoff) {
		r.recordEndLocked(cutoff)
	}
}

// An in-flight attempt can still complete on the exact round deadline.
func (r *BodyRound) expiredAt(cutoff bodyCutoff) bool {
	return bodyClockUsable(cutoff.at, r.roundDeadline) && cutoff.at.After(r.roundDeadline)
}

// captureEndLocked preserves the first terminal clock and the registration generation spanning that sample.
func (r *BodyRound) captureEndLocked(cutoff bodyCutoff) bool {
	if r.end.roundID != 0 {
		return false
	}
	req := r.service.bodyRequester
	for {
		if !bodyClockUsable(cutoff.at, r.admissionTime) {
			r.closed = true
			return true
		}
		if !cutoff.overlap {
			break
		}
		if !r.service.workAuthorized() {
			return false
		}
		if cutoff.resampled != nil {
			*cutoff.resampled = true
		}
		cutoff = r.sampleCutoff()
		if !r.service.workAuthorized() {
			return false
		}
	}
	req.nextRoundID++
	r.end = BodyRoundEnd{endTime: cutoff.at, retryBackoff: r.limits.RetryBackoff, roundID: req.nextRoundID, peerSeq: cutoff.peerSeq}
	return true
}

// recordEndLocked detaches logical owners at the round's common cutoff.
func (r *BodyRound) recordEndLocked(cutoff bodyCutoff) {
	if !r.captureEndLocked(cutoff) {
		return
	}
	req := r.service.bodyRequester
	req.retireMatchingLocked(func(inst *bodyAttempt) (bodyEndReason, bool) {
		if inst.round.bodyRoundUsage != r.bodyRoundUsage {
			return bodyEndReason{}, false
		}
		return inst.endAtOr(r.end.endTime, errBodyRoundClosed), true
	}, req.retireAttemptLocked)
}

func (s *Service) retireBodyPeer(p *peer) {
	if s == nil || p == nil || s.bodyRequester == nil {
		return
	}
	req := s.bodyRequester
	req.mu.Lock()
	defer req.mu.Unlock()
	req.retireBodyPeerLocked(p, nil)
}

func (req *bodyRequester) retireBodyPeerLocked(p *peer, cutoff *bodyCutoff) {
	p.bodyRetired.Store(true)
	session := p.bodySession
	if session == nil || session.transport == nil {
		return
	}
	req.detachBodySessionLocked(session)
	req.retireSessionOwnersLocked(session, cutoff)
}

func (req *bodyRequester) retiredOrDisconnectedLocked(inst *bodyAttempt) bool {
	return inst.retired || req.retireClosedTransportLocked(inst.session, nil)
}

func (req *bodyRequester) retireClosedTransportLocked(session *bodySession, cutoff *bodyCutoff) bool {
	p := session.transport
	if p == nil || p.bodySourceLive() {
		return false
	}
	req.retireBodyPeerLocked(p, cutoff)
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

func (inst *bodyAttempt) endAtOr(now time.Time, fallback error) bodyEndReason {
	if reason := inst.endedAtLocked(now); reason.active() {
		return reason
	}
	return bodyEndReason{err: fallback}
}

// retireSessionOwnersLocked observes round termination before removing each disconnected owner.
func (req *bodyRequester) retireSessionOwnersLocked(session *bodySession, cutoff *bodyCutoff) {
	complete := false
	defer func() {
		if !complete {
			req.retireMatchingLocked(func(inst *bodyAttempt) (bodyEndReason, bool) {
				end := inst.closedEndLocked()
				if !end.active() {
					end = bodyEndReason{err: errBodyDisconnected}
				}
				return end, inst.session == session
			}, req.retireAttemptLocked)
		}
	}()
	req.retireMatchingLocked(func(inst *bodyAttempt) (bodyEndReason, bool) {
		if inst.session != session {
			return bodyEndReason{}, false
		}
		if inst.onlyRequestDone() {
			return bodyEndReason{ctx: inst.ctx}, true
		}
		if cutoff == nil {
			first := inst.round.sampleCutoff()
			cutoff = &first
		}
		inst.round.observeEndLocked(*cutoff, inst.roundDone)
		if inst.retired {
			return bodyEndReason{}, false
		}
		return inst.endAtOr(cutoff.at, errBodyDisconnected), true
	}, req.retireAttemptLocked)
	complete = true
}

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

func (s *Service) finishBodyRequester() {
	if s == nil || s.bodyRequester == nil {
		return
	}
	req := s.bodyRequester
	defer req.watchers.Wait()
	req.mu.Lock()
	defer req.mu.Unlock()
	req.retireMatchingLocked(func(*bodyAttempt) (bodyEndReason, bool) { return bodyEndReason{err: errServiceClosed}, true }, req.retireAttemptLocked)
	for session := range req.sessions {
		req.detachBodySessionLocked(session)
	}
}
