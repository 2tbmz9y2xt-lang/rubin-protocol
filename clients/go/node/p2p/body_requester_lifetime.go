package p2p

import (
	"errors"
	"sync/atomic"
	"time"
)

// isBodyTerminalRetire reports whether err comes from terminal round or peer shutdown.
func isBodyTerminalRetire(err error) bool {
	return errors.Is(err, errBodyRoundClosed) || errors.Is(err, errBodyDisconnected)
}

// registerAttemptCallbacks installs caller cancellation callbacks unlocked, rolling back on unwind or retirement.
func (r *BodyRound) registerAttemptCallbacks(inst *bodyAttempt, undo bodyCommitUndo, expiredStops []func() bool) error {
	var stopCtx, stopRound, sig0, sig1 func() bool
	committed := false
	defer func() {
		if !committed {
			req := r.service.bodyRequester
			req.mu.Lock()
			terminal := req.rollbackAdmissionLocked(inst, undo)
			req.mu.Unlock()
			hooks := [2]func() bool{stopCtx, stopRound}
			if terminal {
				hooks = [2]func() bool{sig0, sig1}
			}
			stopBodyHooks(hooks[:])
		}
	}()
	stopBodyHooks(expiredStops)
	ref := inst.ref
	onCtx := func() { applyBodyEnd(ref, false) }
	stopCtx, sig0 = afterImageCancel(inst.ctx, onCtx)
	stopRound, sig1 = afterImageCancel(r.ctx, onCtx)
	postStops, end := r.finalizeAttemptCallbacks(inst, [2]func() bool{stopCtx, stopRound}, [2]func() bool{sig0, sig1})
	committed = true
	stopBodyHooks(postStops)
	return end
}

// finalizeAttemptCallbacks installs cancel stops under lock or finishes early if already retired or ended.
func (r *BodyRound) finalizeAttemptCallbacks(inst *bodyAttempt, stops, sigs [2]func() bool) ([]func() bool, error) {
	req := r.service.bodyRequester
	req.mu.Lock()
	defer req.mu.Unlock()
	if inst.retired {
		req.releasePendingLocked(inst)
		if isBodyTerminalRetire(inst.end) {
			stopBodyHooks(sigs[:])
			return nil, inst.end
		}
		return stops[:], inst.end
	}
	if end := inst.preWriteEnd(r.service.cfg.Now); end != nil {
		req.retireAttemptLocked(inst, end, false)
		req.releasePendingLocked(inst)
		return stops[:], end
	}
	inst.stopCtx, inst.stopRound = stops[0], stops[1]
	inst.signalStops = sigs
	return nil, nil
}

// rollbackAdmissionLocked revokes timers/refs, reverts unretired registration/charges, and reports terminal retirement.
func (req *bodyRequester) rollbackAdmissionLocked(inst *bodyAttempt, undo bodyCommitUndo) bool {
	inst.revokeEndNotifications()
	inst.stopCtx, inst.stopRound = nil, nil
	if inst.retired {
		req.releasePendingLocked(inst)
		return isBodyTerminalRetire(inst.end)
	}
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
	req.rollbackUsageLocked(inst, undo)
	inst.pendingHeld = false
	return false
}

// rollbackUsageLocked subtracts admission deltas and removes freshly allocated zero session entries.
func (req *bodyRequester) rollbackUsageLocked(inst *bodyAttempt, undo bodyCommitUndo) {
	r := &inst.round
	usage := r.perPeer[inst.session]
	for i := range undo.perPeer {
		usage[i] -= undo.perPeer[i]
		r.global[i] -= undo.global[i]
	}
	if !undo.hadPeer && *usage == (bodyUnitVector{}) {
		delete(r.perPeer, inst.session)
	}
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
	req := s.bodyRequester
	var stops [2]func() bool
	defer func() { stopBodyHooks(stops[:]) }()
	req.mu.Lock()
	defer req.mu.Unlock()
	if inst.retired {
		return
	}
	now := s.cfg.Now()
	if byTimer && !now.After(inst.deadline) {
		return
	}
	if end := inst.endAt(now); end != nil {
		stops = req.retireAttemptLocked(inst, end, true)
	}
}

// endAt checks cancellation before attempt deadline expiry at now.
func (inst *bodyAttempt) endAt(now time.Time) error {
	if err := inst.round.doneErr(inst.ctx); err != nil {
		return err
	}
	if now.After(inst.deadline) {
		return errBodyExpired
	}
	return nil
}

// preWriteEnd evaluates pre-write retirement priority before sampling or writing to the socket.
func (inst *bodyAttempt) preWriteEnd(sample func() time.Time) error {
	if inst.retired {
		return inst.end
	}
	now := sample()
	if err := inst.endAt(now); err != nil {
		return err
	}
	if !now.Before(inst.round.roundDeadline) {
		return errBodyRoundDeadline
	}
	return nil
}

// sendSpec encodes the payload outside requester locks, acquires writeMu with preWriteEnd, and sends.
func (r *BodyRound) sendSpec(inst *bodyAttempt, transport *peer, spec bodyRequestSpec, getBlocks *GetBlocksPayload) error {
	defer r.finishSend(inst, nil)
	command, payload := encodeBodySpec(spec, getBlocks)
	if acquired, end := r.lockWrite(inst, transport); !acquired {
		return end
	}
	writeErr := writeAttemptFrame(transport, command, payload)
	if writeErr != nil {
		defer transport.setLastError(writeErr.Error())
		r.finishSend(inst, writeErr)
	}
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

// writeAttemptFrame writes a post-handshake frame and closes failed or unwinding connections under writeMu.
func writeAttemptFrame(transport *peer, command string, payload []byte) error {
	returned, writeErr := false, error(nil)
	defer transport.writeMu.Unlock()
	defer func() {
		if !returned || writeErr != nil {
			_ = transport.conn.Close()
		}
	}()
	writeErr = transport.writePostHandshakeFrame(command, payload, time.Time{})
	returned = true
	return writeErr
}

// lockWrite serializes on peer.writeMu while checking preWriteEnd before and after acquiring it.
func (r *BodyRound) lockWrite(inst *bodyAttempt, transport *peer) (acquired bool, err error) {
	for !transport.writeMu.TryLock() {
		if terminal, end := r.endBeforeWrite(inst); terminal {
			return false, end
		}
		time.Sleep(time.Millisecond)
	}
	defer func() {
		if !acquired {
			transport.writeMu.Unlock()
		}
	}()
	if terminal, end := r.endBeforeWrite(inst); terminal {
		return false, end
	}
	return true, nil
}

// endBeforeWrite rechecks preWriteEnd under requester lock and stops caller hooks after unlocking.
func (r *BodyRound) endBeforeWrite(inst *bodyAttempt) (bool, error) {
	req := r.service.bodyRequester
	var stops [2]func() bool
	defer func() { stopBodyHooks(stops[:]) }()
	req.mu.Lock()
	defer req.mu.Unlock()
	end := inst.preWriteEnd(r.service.cfg.Now)
	if end != nil && !inst.retired {
		stops = req.retireAttemptLocked(inst, end, true)
	}
	return inst.retired || end != nil, end
}

// finishSend retires on writeErr if still current, releases PendingNetworkBytes, and stops hooks unlocked.
func (r *BodyRound) finishSend(inst *bodyAttempt, writeErr error) {
	req := r.service.bodyRequester
	var stops [2]func() bool
	defer func() { stopBodyHooks(stops[:]) }()
	req.mu.Lock()
	defer req.mu.Unlock()
	if writeErr != nil && !inst.retired {
		stops = req.retireAttemptLocked(inst, writeErr, true)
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

// retireEndedLocked sweeps expired or canceled attempts under lock and appends caller stop hooks.
func (req *bodyRequester) retireEndedLocked(now time.Time, stops *[]func() bool) {
	req.retireMatchingLocked(func(inst *bodyAttempt) (error, bool) {
		end := inst.endAt(now)
		return end, end != nil
	}, func(inst *bodyAttempt, end error) {
		pair := req.retireAttemptLocked(inst, end, true)
		*stops = append(*stops, pair[0], pair[1])
	})
}

// retireAttemptLocked removes ownership once, stops internal timers, and returns caller stops when requested.
func (req *bodyRequester) retireAttemptLocked(inst *bodyAttempt, end error, keepCallerStops bool) [2]func() bool {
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
	for _, stop := range inst.signalStops {
		if stop != nil {
			stop()
		}
	}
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
	req := s.bodyRequester
	var stops [2]func() bool
	defer func() { stopBodyHooks(stops[:]) }()
	req.mu.Lock()
	defer req.mu.Unlock()
	session := r.sources[sourceID]
	if r.closed || session == nil {
		return false
	}
	disc := req.activeDiscovery[session]
	if disc == nil || disc.round.bodyRoundUsage != r.bodyRoundUsage {
		return false
	}
	stops = req.retireAttemptLocked(disc, errBodyDiscoveryRetired, true)
	return true
}

// End transitions the round once under an OPEN Service lease, recording an immutable BodyRoundEnd
// with a live-peer snapshot and retiring remaining round owners while keeping in-flight writes and
// leases intact. Repeat End returns the same BodyRoundEnd even post-Close; first End while
// draining/closed returns zero without sampling clock (RUBIN_L1_P2P_AUX.md Sections 6.5 and 6.6).
func (r *BodyRound) End() BodyRoundEnd {
	if r == nil || r.service == nil || r.bodyRoundUsage == nil || r.service.bodyRequester == nil {
		return BodyRoundEnd{}
	}
	round := *r
	s, req := round.service, round.service.bodyRequester
	if !s.acquireWork() {
		req.mu.Lock()
		end := round.end
		req.mu.Unlock()
		return end
	}
	defer s.releaseWork()
	return round.endLocked(s, req)
}

// endFast returns cached or zero BodyRoundEnd without snapshotting peers when already closed or draining.
func (r *BodyRound) endFast(s *Service, req *bodyRequester) (BodyRoundEnd, bool) {
	req.mu.Lock()
	defer req.mu.Unlock()
	if r.closed || !s.workAuthorized() {
		return r.end, false
	}
	return BodyRoundEnd{}, true
}

// snapshotBodyPeerIDs captures requester identifiers of live non-retired peers under peersMu.
func (s *Service) snapshotBodyPeerIDs(req *bodyRequester) map[uint64]struct{} {
	s.peersMu.RLock()
	live := s.livePeersLocked()
	s.peersMu.RUnlock()
	ids := make(map[uint64]struct{}, len(live))
	for p := range live {
		if !p.bodyRetired.Load() {
			ids[req.peerID(p)] = struct{}{}
		}
	}
	return ids
}

// endLocked records the single immutable BodyRoundEnd and detaches active owners of the round.
func (r *BodyRound) endLocked(s *Service, req *bodyRequester) BodyRoundEnd {
	if end, open := r.endFast(s, req); !open {
		return end
	}
	liveIDs := s.snapshotBodyPeerIDs(req)
	req.mu.Lock()
	defer req.mu.Unlock()
	if r.closed || !s.workAuthorized() {
		return r.end
	}
	now := s.cfg.Now()
	if !s.workAuthorized() {
		return BodyRoundEnd{}
	}
	for _, session := range r.sources {
		if session.transport != nil {
			liveIDs[req.peerID(session.transport)] = struct{}{}
		}
	}
	end := BodyRoundEnd{endTime: now, retryBackoff: r.limits.RetryBackoff, sessions: &bodySessionSet{ids: liveIDs}}
	r.closed, r.end = true, end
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
	if p.bodyRetired.Load() {
		return
	}
	session := p.bodySession
	if session == nil {
		p.bodyRetired.Store(true)
		return
	}
	req.detachBodySessionLocked(session)
	req.retireOwnerLocked(s.cfg.Now, errBodyDisconnected, func(inst *bodyAttempt) bool { return inst.session == session })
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
func (req *bodyRequester) detachAttemptLocked(inst *bodyAttempt, end error) {
	req.retireAttemptLocked(inst, end, false)
}

// retireOwnerLocked detaches matching active assignments or discoveries using one sampled time without invoking caller stop hooks.
func (req *bodyRequester) retireOwnerLocked(sample func() time.Time, reason error, matches func(*bodyAttempt) bool) {
	finished := false
	defer func() {
		if !finished {
			req.retireMatchingLocked(func(inst *bodyAttempt) (error, bool) { return reason, matches(inst) }, req.detachAttemptLocked)
		}
	}()
	var now time.Time
	sampled := false
	req.retireMatchingLocked(func(inst *bodyAttempt) (error, bool) {
		if !matches(inst) {
			return nil, false
		}
		if !sampled {
			now, sampled = sample(), true
		}
		if end := inst.endAt(now); end != nil {
			return end, true
		}
		return reason, true
	}, req.detachAttemptLocked)
	finished = true
}

// retireMatchingLocked scans active block assignments and discoveries and applies an action to selected items.
func (req *bodyRequester) retireMatchingLocked(resolve func(*bodyAttempt) (error, bool), apply func(*bodyAttempt, error)) {
	for _, inst := range req.current {
		if end, ok := resolve(inst); ok {
			apply(inst, end)
		}
	}
	for _, disc := range req.activeDiscovery {
		if end, ok := resolve(disc); ok {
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
	req.retireMatchingLocked(func(*bodyAttempt) (error, bool) { return errServiceClosed, true }, req.detachAttemptLocked)
	for session := range req.sessions {
		req.detachBodySessionLocked(session)
	}
}
