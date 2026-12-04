package p2p

import (
	"errors"
	"sync"
	"sync/atomic"
	"time"
)

var errBodyWriteUnwound = errors.New("p2p body write unwound")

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
	cutoff := inst.round.service.sampleBodyCutoff()
	inst.round.observeEndLocked(cutoff, inst.roundDone)
	return cutoff.at, inst.retired || inst.round.service.retireClosedTransportLocked(inst.session, &cutoff)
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
	writeAttemptFrame(transport, command, payload, &writeErr)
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

// writeAttemptFrame closes a failed connection under writeMu after outbound write retirement.
func writeAttemptFrame(transport *peer, command string, payload []byte, outErr *error) {
	returned := false
	defer transport.writeMu.Unlock()
	defer func() {
		if !returned || *outErr != nil {
			_ = transport.conn.Close()
		}
	}()
	*outErr = transport.writePostHandshakeFrame(command, payload, time.Time{})
	returned = true
}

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

func (r *BodyRound) finishSend(inst *bodyAttempt, writeErr error) {
	req := r.service.bodyRequester
	req.mu.Lock()
	defer req.mu.Unlock()
	if writeErr != nil && !inst.retired {
		req.retireAttemptLocked(inst, bodyEndReason{err: writeErr})
	}
	if inst.pendingHeld {
		inst.pendingHeld = false
		inst.round.perPeer[inst.session][unitBodyPendingNetworkBytes] -= inst.wireBytes
		inst.round.global[unitBodyPendingNetworkBytes] -= inst.wireBytes
	}
}

func (req *bodyRequester) retireAttemptLocked(inst *bodyAttempt, end bodyEndReason) {
	inst.retired, inst.end = true, end
	if inst.discovery {
		delete(req.activeDiscovery, inst.session)
	} else {
		delete(req.current, inst.hash)
		inst.round.perPeer[inst.session][unitBodyCurrentAssignments]--
		inst.round.global[unitBodyCurrentAssignments]--
	}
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
