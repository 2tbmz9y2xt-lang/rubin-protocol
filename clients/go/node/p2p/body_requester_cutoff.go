package p2p

import (
	"context"
	"slices"
	"strings"
	"time"
)

func bodyResolvedSourcesLive(sources []bodyResolvedSource) bool {
	for _, src := range sources {
		if !src.peer.bodySourceLive() {
			return false
		}
	}
	return true
}

func (p *peer) bodySourceLive() bool {
	return !p.bodyRetired.Load() && !p.writeTerminal.Load() && !p.bodyConnClosed()
}

func checkBodyRoundConfig(ctx context.Context, config BodyRoundConfig) error {
	if ctx == nil {
		return errBodyNilContext
	}
	if err := checkBodyLimits(config.Limits); err != nil {
		return err
	}
	if prev := config.PrevEnd; prev != nil && (prev.endTime.IsZero() || prev.retryBackoff <= 0) {
		return errBodyPolicy
	}
	return nil
}

func checkBodyLimits(l BodyLimits) error {
	if l.AttemptLifetime <= 0 || l.RoundLifetime <= 0 || l.RetryBackoff <= 0 {
		return errBodyPolicy
	}
	perPeer, global := l.PerPeer.vector(), l.Global.vector()
	for i := range perPeer {
		if perPeer[i] == 0 || global[i] == 0 {
			return errBodyPolicy
		}
	}
	return nil
}

func bodyRoundAdmission(now time.Time, config BodyRoundConfig, sources []bodyResolvedSource) (time.Time, error) {
	if now.IsZero() {
		return time.Time{}, errBodyPolicy
	}
	roundDeadline, ok := exactDeadline(now, config.Limits.RoundLifetime)
	if _, okAttempt := exactDeadline(now, config.Limits.AttemptLifetime); !ok || !okAttempt {
		return time.Time{}, errBodyPolicy
	}
	if err := checkBodyPrevEnd(now, config, sources); err != nil {
		return time.Time{}, err
	}
	return roundDeadline, nil
}

func checkBodyPrevEnd(now time.Time, config BodyRoundConfig, sources []bodyResolvedSource) error {
	prev := config.PrevEnd
	if prev == nil {
		return nil
	}
	notBefore, ok := exactDeadline(prev.endTime, prev.retryBackoff)
	if hasMonotonicReading(prev.endTime) != hasMonotonicReading(now) || !ok {
		return errBodyPolicy
	}
	if !config.DurableProgress && now.Before(notBefore) &&
		!slices.ContainsFunc(sources, func(src bodyResolvedSource) bool { return src.peer.bodyOrder > prev.peerSeq }) {
		return errBodyBackoff
	}
	return nil
}

func (s *Service) resolveBodySources(ids []string) ([]bodyResolvedSource, error) {
	if len(ids) == 0 {
		return nil, errBodySourceSet
	}
	s.peersMu.RLock()
	if len(ids) > len(s.peers) || !bodySourcesLive(ids, s.peers) {
		s.peersMu.RUnlock()
		return nil, errBodySourceSet
	}
	resolved := make([]bodyResolvedSource, len(ids))
	for i, id := range ids {
		resolved[i] = bodyResolvedSource{id: strings.Clone(id), peer: s.peers[id]}
	}
	s.peersMu.RUnlock()
	for i := range resolved {
		resolved[i].prunedBelowHeight = resolved[i].peer.snapshotState().RemoteVersion.PrunedBelowHeight
	}
	return resolved, nil
}

func bodySourcesLive(ids []string, peers map[string]*peer) bool {
	for i, id := range ids {
		p := peers[id]
		if p == nil || !p.bodySourceLive() {
			return false
		}
		for _, prevID := range ids[:i] {
			if prevID == id || peers[prevID] == p {
				return false
			}
		}
	}
	return true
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
	if r.end.roundID == 0 {
		var cutoff bodyCutoff
		if !r.closed {
			cutoff = r.exhaustedCutoff()
		}
		if !cutoff.open {
			cutoff = s.sampleBodyCutoff()
		}
		r.recordEndLocked(cutoff, explicit)
	}
	if r.end.roundID != 0 {
		r.closed = true
	}
	return r.end
}

type bodyCutoff struct {
	at            time.Time
	peerSeq       uint64
	overlap, open bool
}

// exhaustedCutoff returns the last observed source loss when every captured session has detached.
func (r *BodyRound) exhaustedCutoff() bodyCutoff {
	order, best := uint64(0), bodyCutoff{}
	for _, source := range r.sources {
		if source.lossOrder == 0 {
			return bodyCutoff{}
		}
		if source.lossOrder > order {
			order, best = source.lossOrder, source.loss
		}
	}
	if best.open && bodyClockUsable(best.at, r.admissionTime) && !best.at.Before(r.endFloor) {
		return best
	}
	return bodyCutoff{}
}

func (s *Service) sampleBodyCutoff() bodyCutoff {
	seq := bodyPeerSequence.Load()
	at := s.cfg.Now()
	return bodyCutoff{at: at, peerSeq: seq, overlap: seq != bodyPeerSequence.Load(), open: s.workAuthorized()}
}

func (r *BodyRound) recordCanceledEndLocked(cutoff bodyCutoff) bodyCutoff {
	if !cutoff.open || r.end.roundID != 0 || r.closed {
		return cutoff
	}
	r.service.bodyRequester.cutoffRetries++
	return r.recordEndLocked(r.service.sampleBodyCutoff(), false)
}

func (r *BodyRound) observeEndLocked(cutoff bodyCutoff, roundDone <-chan struct{}) {
	if bodyChanClosed(roundDone) {
		r.recordCanceledEndLocked(cutoff)
		return
	}
	if r.expiredAt(cutoff) {
		r.recordEndLocked(cutoff, false)
	}
}

// An in-flight attempt can still complete on the exact round deadline.
func (r *BodyRound) expiredAt(cutoff bodyCutoff) bool {
	return bodyClockUsable(cutoff.at, r.roundDeadline) && cutoff.at.After(r.roundDeadline)
}

func (r *BodyRound) captureEndLocked(cutoff bodyCutoff, explicit bool) (bodyCutoff, bool) {
	if r.end.roundID != 0 || (r.closed && !explicit) {
		return cutoff, false
	}
	req := r.service.bodyRequester
	for cutoff.open {
		if !bodyClockUsable(cutoff.at, r.admissionTime) || cutoff.at.Before(r.endFloor) {
			r.closed = true
			return cutoff, true
		}
		r.endFloor = cutoff.at
		if !cutoff.overlap {
			req.nextRoundID++
			r.end = BodyRoundEnd{endTime: cutoff.at, retryBackoff: r.limits.RetryBackoff, roundID: req.nextRoundID, peerSeq: cutoff.peerSeq}
			return cutoff, true
		}
		req.cutoffRetries++
		cutoff = r.service.sampleBodyCutoff()
	}
	return cutoff, false
}

func (r *BodyRound) recordEndLocked(cutoff bodyCutoff, explicit bool) bodyCutoff {
	cutoff, first := r.captureEndLocked(cutoff, explicit)
	if !first {
		return cutoff
	}
	req := r.service.bodyRequester
	req.retireMatchingLocked(func(inst *bodyAttempt) (bodyEndReason, bool) {
		if inst.round.bodyRoundUsage != r.bodyRoundUsage {
			return bodyEndReason{}, false
		}
		return inst.endAtOr(r.end.endTime, errBodyRoundClosed), true
	}, req.retireAttemptLocked)
	return cutoff
}

func (s *Service) retireBodyPeer(p *peer) {
	if s == nil || p == nil || s.bodyRequester == nil {
		return
	}
	req := s.bodyRequester
	req.mu.Lock()
	defer req.mu.Unlock()
	s.retireBodyPeerLocked(p)
}

func (s *Service) retireBodyPeerLocked(p *peer) {
	req := s.bodyRequester
	p.bodyRetired.Store(true)
	session := p.bodySession
	if session == nil || session.transport == nil {
		return
	}
	req.detachBodySessionLocked(session)
	s.retireSessionOwnersLocked(session)
}

func (req *bodyRequester) retiredOrDisconnectedLocked(inst *bodyAttempt) bool {
	return inst.retired || inst.round.service.retireClosedTransportLocked(inst.session)
}

func (s *Service) retireClosedTransportLocked(session *bodySession) bool {
	p := session.transport
	if p == nil || p.bodySourceLive() {
		return false
	}
	s.retireBodyPeerLocked(p)
	return true
}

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

func (s *Service) retireSessionOwnersLocked(session *bodySession) {
	req := s.bodyRequester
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
	var cutoff bodyCutoff
	if s.workAuthorized() {
		cutoff = s.sampleBodyCutoff()
	}
	for cutoff.open && cutoff.overlap {
		req.cutoffRetries++
		cutoff = s.sampleBodyCutoff()
	}
	req.lastLoss++
	session.lossOrder, session.loss = req.lastLoss, cutoff
	req.retireMatchingLocked(func(inst *bodyAttempt) (bodyEndReason, bool) {
		if inst.session != session {
			return bodyEndReason{}, false
		}
		if inst.onlyRequestDone() {
			return bodyEndReason{ctx: inst.ctx}, true
		}
		inst.round.observeEndLocked(cutoff, inst.roundDone)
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
