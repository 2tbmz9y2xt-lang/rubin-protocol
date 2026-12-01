package p2p

import (
	"context"
	"errors"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	bodyGetBlocksBaseBytes = 34
	bodyLocatorHashBytes   = 32
)

var (
	errBodyNilContext        = errors.New("body requester: nil context")
	errBodyPolicy            = errors.New("body requester: invalid local policy value")
	errBodySourceSet         = errors.New("body requester: invalid source set")
	errBodyBackoff           = errors.New("body requester: round admission before the retry backoff ends")
	errBodyRoundClosed       = errors.New("body requester: round is closed")
	errBodyUnknownSource     = errors.New("body requester: source is not in the round")
	errBodyDisconnected      = errors.New("body requester: source disconnected")
	errBodySourceExcluded    = errors.New("body requester: source excluded by pruned below height")
	errBodyRequestDomain     = errors.New("body requester: request outside the request domain")
	errBodyRoundDeadline     = errors.New("body requester: no new work at or after the round deadline")
	errBodyAssignmentCurrent = errors.New("body requester: block hash already has a current assignment")
	errBodyDiscoveryCurrent  = errors.New("body requester: peer session already has a current locator discovery")
	errBodyAttempted         = errors.New("body requester: block hash already attempted on this session in this round")
	errBodyLimit             = errors.New("body requester: captured limit refuses the prospective usage")
	errBodyExpired           = errors.New("body requester: attempt expired")
	errBodyDiscoveryRetired  = errors.New("body requester: locator discovery retired")
)

// BodyUnits holds positive per-peer or aggregate round limits (RUBIN_L1_P2P_AUX.md Section 6.5).
type BodyUnits struct {
	PendingDistinctHashes uint64
	CurrentAssignments    uint64
	SourceAttempts        uint64
	LocatorDiscoveries    uint64
	PendingNetworkBytes   uint64
}

// BodyLimits holds positive per-peer and round budgets and lifetimes (RUBIN_L1_P2P_AUX.md Section 6.5).
type BodyLimits struct {
	PerPeer, Global                              BodyUnits
	AttemptLifetime, RoundLifetime, RetryBackoff time.Duration
}

// BodyTarget identifies a candidate block hash and optional known height (RUBIN_L1_P2P_AUX.md Section 6.4).
type BodyTarget struct {
	Hash        [32]byte
	KnownHeight bool
	Height      uint64
}

// BodyRoundEnd records the terminal transition time, retry backoff, and source sessions of an ended round
// (RUBIN_L1_P2P_AUX.md Sections 6.5 and 6.6).
type BodyRoundEnd struct {
	endTime      time.Time
	retryBackoff time.Duration
	sessions     *bodySessionSet
}

// EndTime returns the monotonic round end instant, or zero when none was recorded.
func (e BodyRoundEnd) EndTime() time.Time { return e.endTime }

// RetryBackoff returns the retry backoff duration captured for the ended round.
func (e BodyRoundEnd) RetryBackoff() time.Duration { return e.retryBackoff }

// BodyRoundConfig is captured by value by BeginBodyRound (RUBIN_L1_P2P_AUX.md Sections 6.5 and 6.6).
type BodyRoundConfig struct {
	SourceIDs       []string
	Limits          BodyLimits
	PrevEnd         *BodyRoundEnd
	DurableProgress bool
}

const (
	unitBodyPendingDistinctHashes = iota
	unitBodyCurrentAssignments
	unitBodySourceAttempts
	unitBodyLocatorDiscoveries
	unitBodyPendingNetworkBytes
	bodyUnitCount
)

type bodyUnitVector [bodyUnitCount]uint64

// vector converts BodyUnits into its indexed counter array.
func (u BodyUnits) vector() bodyUnitVector {
	return bodyUnitVector{u.PendingDistinctHashes, u.CurrentAssignments, u.SourceAttempts, u.LocatorDiscoveries, u.PendingNetworkBytes}
}

// fits reports whether used+delta <= limit on every unit without uint64 overflow.
func (used *bodyUnitVector) fits(delta, limit bodyUnitVector) bool {
	for i := range used {
		if delta[i] > limit[i] || used[i] > limit[i]-delta[i] {
			return false
		}
	}
	return true
}

// positiveBodyUnits reports whether every unit in u is strictly positive.
func positiveBodyUnits(u bodyUnitVector) bool {
	for _, v := range u {
		if v == 0 {
			return false
		}
	}
	return true
}

type bodySession struct {
	transport         *peer
	prunedBelowHeight uint64
}

type bodySessionSet struct{ ids map[*bodySession]struct{} }

type bodyAttemptKey struct {
	hash    [32]byte
	session *bodySession
}

type bodyRequester struct {
	mu              sync.Mutex
	sessions        map[*bodySession]struct{}
	current         map[[32]byte]*bodyAttempt
	activeDiscovery map[*bodySession]*bodyAttempt
	drain           chan struct{}
}

// newBodyRequester constructs the dormant Service-level historical body acquisition registry.
func newBodyRequester() *bodyRequester {
	return &bodyRequester{
		sessions: make(map[*bodySession]struct{}), current: make(map[[32]byte]*bodyAttempt),
		activeDiscovery: make(map[*bodySession]*bodyAttempt), drain: make(chan struct{}),
	}
}

type bodyAttempt struct {
	round                BodyRound
	session              *bodySession
	ctx                  context.Context
	hash                 [32]byte
	wireBytes            uint64
	discovery            bool
	deadline             time.Time
	retired, pendingHeld bool
	published            bool
	end                  error
	stopCtx, stopRound   func() bool
	signalStops          [2]func() bool
	timer                *time.Timer
	ref                  *atomic.Pointer[bodyAttempt]
}

// BodyRound tracks bounded historical block assignments and locator discoveries across one round
// (RUBIN_L1_P2P_AUX.md Sections 6.1 and 6.5).
type BodyRound struct {
	service                      *Service
	ctx                          context.Context
	limits                       BodyLimits
	sources                      map[string]*bodySession
	admissionTime, roundDeadline time.Time
	*bodyRoundUsage
}

type bodyRoundUsage struct {
	global     bodyUnitVector
	perPeer    map[*bodySession]*bodyUnitVector
	attempted  map[bodyAttemptKey]struct{}
	hashes     map[[32]byte]struct{}
	sessionSet *bodySessionSet
	closed     bool
	end        BodyRoundEnd
}

type bodyResolvedSource struct {
	id                string
	peer              *peer
	prunedBelowHeight uint64
}

// BeginBodyRound admits a body-acquisition round under one Service lease. It refuses a closed Service,
// nil ctx, nonpositive limits/lifetimes, zero/invalid PrevEnd, and empty, unknown, retired, duplicate, or
// aliased SourceIDs pre-alloc. After one clock read and OPEN lifecycle check, it enforces RD representability,
// PrevEnd domain/sum representability, and RetryBackoff unless DurableProgress or an absent live session
// exists (RUBIN_L1_P2P_AUX.md Sections 6.5 and 6.6).
func (s *Service) BeginBodyRound(ctx context.Context, config BodyRoundConfig) (*BodyRound, error) {
	if !s.acquireWork() {
		return nil, errServiceClosed
	}
	defer s.releaseWork()
	if err := checkBodyRoundConfig(ctx, config); err != nil {
		return nil, err
	}
	sources, err := s.resolveBodySources(config.SourceIDs)
	if err != nil {
		return nil, err
	}
	return s.admitBodyRound(ctx, config, sources)
}

// admitBodyRound linearizes round admission after one clock sample and one OPEN lifecycle check.
func (s *Service) admitBodyRound(ctx context.Context, config BodyRoundConfig, sources []bodyResolvedSource) (*BodyRound, error) {
	req := s.bodyRequester
	if req == nil || s.cfg.Now == nil {
		return nil, errServiceClosed
	}
	req.mu.Lock()
	defer req.mu.Unlock()
	for _, src := range sources {
		if src.peer.bodyRetired.Load() {
			return nil, errBodySourceSet
		}
	}
	now := s.cfg.Now()
	if !s.workAuthorized() {
		return nil, errServiceClosed
	}
	roundDeadline, err := bodyRoundAdmission(now, config, sources)
	if err != nil {
		return nil, err
	}
	return req.captureBodyRoundLocked(s, ctx, config.Limits, now, roundDeadline, sources), nil
}

// checkBodyRoundConfig validates context, limits, lifetimes, and PrevEnd before peer lookup.
func checkBodyRoundConfig(ctx context.Context, config BodyRoundConfig) error {
	if ctx == nil {
		return errBodyNilContext
	}
	if err := checkBodyLimits(config.Limits); err != nil {
		return err
	}
	if prev := config.PrevEnd; prev != nil && (prev.endTime.IsZero() || prev.retryBackoff <= 0 || prev.sessions == nil) {
		return errBodyPolicy
	}
	return nil
}

// checkBodyLimits requires strictly positive lifetimes and per-peer/global unit caps.
func checkBodyLimits(l BodyLimits) error {
	if l.AttemptLifetime <= 0 || l.RoundLifetime <= 0 || l.RetryBackoff <= 0 ||
		!positiveBodyUnits(l.PerPeer.vector()) || !positiveBodyUnits(l.Global.vector()) {
		return errBodyPolicy
	}
	return nil
}

// bodyRoundAdmission checks representable round deadline and retry backoff against now.
func bodyRoundAdmission(now time.Time, config BodyRoundConfig, sources []bodyResolvedSource) (time.Time, error) {
	roundDeadline, ok := exactDeadline(now, config.Limits.RoundLifetime)
	if !ok {
		return time.Time{}, errBodyPolicy
	}
	prev := config.PrevEnd
	if prev == nil {
		return roundDeadline, nil
	}
	if hasMonotonicReading(prev.endTime) != hasMonotonicReading(now) {
		return time.Time{}, errBodyPolicy
	}
	notBefore, ok := exactDeadline(prev.endTime, prev.retryBackoff)
	if !ok {
		return time.Time{}, errBodyPolicy
	}
	if !config.DurableProgress && !hasNewBodySessionLocked(prev, sources) && now.Before(notBefore) {
		return time.Time{}, errBodyBackoff
	}
	return roundDeadline, nil
}

// hasNewBodySessionLocked reports whether any candidate peer has no session or one absent from prev.
func hasNewBodySessionLocked(prev *BodyRoundEnd, sources []bodyResolvedSource) bool {
	for _, src := range sources {
		if _, ok := prev.sessions.ids[src.peer.bodySession]; !ok {
			return true
		}
	}
	return false
}

// resolveBodySources bounds and snapshots live peers under peersMu, then clones IDs outside peersMu.
func (s *Service) resolveBodySources(ids []string) ([]bodyResolvedSource, error) {
	if len(ids) == 0 {
		return nil, errBodySourceSet
	}
	s.peersMu.RLock()
	if len(ids) > len(s.peers) || !bodySourcesLive(ids, s.peers) {
		s.peersMu.RUnlock()
		return nil, errBodySourceSet
	}
	observed := make(map[string]*peer, len(ids))
	for _, id := range ids {
		observed[id] = s.peers[id]
	}
	s.peersMu.RUnlock()
	return bodySources(ids, observed)
}

// bodySourcesLive verifies bounded live peers and ID/pointer uniqueness without allocating.
func bodySourcesLive(ids []string, peers map[string]*peer) bool {
	live := 0
	for _, p := range peers {
		if p != nil && !p.bodyRetired.Load() {
			live++
		}
	}
	if len(ids) > live {
		return false
	}
	for i, id := range ids {
		if !bodySourceEntryLive(ids[:i], peers, id) {
			return false
		}
	}
	return true
}

// bodySourceEntryLive reports whether id resolves to a unique live peer absent from prior.
func bodySourceEntryLive(prior []string, peers map[string]*peer, id string) bool {
	p := peers[id]
	if p == nil || p.bodyRetired.Load() {
		return false
	}
	for _, prevID := range prior {
		if prevID == id || peers[prevID] == p {
			return false
		}
	}
	return true
}

// bodySources rejects duplicate or aliased peers, clones IDs, and snapshots handshake heights.
func bodySources(ids []string, peers map[string]*peer) ([]bodyResolvedSource, error) {
	if len(ids) > len(peers) {
		return nil, errBodySourceSet
	}
	resolved := make([]bodyResolvedSource, 0, len(ids))
	seen := make(map[*peer]struct{}, len(ids))
	for _, id := range ids {
		p := peers[id]
		if _, dup := seen[p]; p == nil || dup {
			return nil, errBodySourceSet
		}
		seen[p] = struct{}{}
		resolved = append(resolved, bodyResolvedSource{id: strings.Clone(id), peer: p, prunedBelowHeight: p.snapshotState().RemoteVersion.PrunedBelowHeight})
	}
	return resolved, nil
}

// captureBodyRoundLocked initializes per-peer body sessions once and constructs the admitted round.
func (req *bodyRequester) captureBodyRoundLocked(s *Service, ctx context.Context, limits BodyLimits, now, roundDeadline time.Time, resolved []bodyResolvedSource) *BodyRound {
	sources := make(map[string]*bodySession, len(resolved))
	sessions := make(map[*bodySession]struct{}, len(resolved))
	for _, src := range resolved {
		p := src.peer
		if p.bodySession == nil {
			p.bodySession = &bodySession{transport: p, prunedBelowHeight: src.prunedBelowHeight}
			req.sessions[p.bodySession] = struct{}{}
		}
		sources[src.id] = p.bodySession
		sessions[p.bodySession] = struct{}{}
	}
	return &BodyRound{
		service: s, ctx: ctx, limits: limits, sources: sources, admissionTime: now, roundDeadline: roundDeadline,
		bodyRoundUsage: &bodyRoundUsage{
			perPeer: make(map[*bodySession]*bodyUnitVector), attempted: make(map[bodyAttemptKey]struct{}),
			hashes: make(map[[32]byte]struct{}), sessionSet: &bodySessionSet{ids: sessions},
		},
	}
}

// RequestBlock admits and sends one 33-byte block-only getdata frame under a Service lease, refusing
// closed Service, nil/done ctx, ended round, unknown/disconnected/excluded source (KnownHeight < nonzero B),
// post-clock drain/done ctx, deadline mismatch or at/after RD, duplicate current Hash, tried (Hash, session),
// or exceeded PerPeer/Global limits. It charges CurrentAssignments=1, PendingDistinctHashes=1 (global once
// per Hash), SourceAttempts=1, and PendingNetworkBytes=33, releasing bytes on send end or unwind
// (RUBIN_L1_P2P_AUX.md Sections 2.1, 3.1, 6.2, 6.4, 6.5, and 6.6).
func (r *BodyRound) RequestBlock(ctx context.Context, sourceID string, target BodyTarget) error {
	return r.request(ctx, sourceID, bodyRequestSpec{hash: target.Hash, target: target, wireBytes: inventoryVectorSize}, nil)
}

// RequestDiscovery admits and sends one block-only getblocks frame under a Service lease, refusing closed
// Service, nil/done ctx, ended round, unknown/disconnected source, >65,535 locators, post-clock drain/done
// ctx, deadline mismatch or at/after RD, live discovery on source, or exceeded limits. It charges
// LocatorDiscoveries=1 and PendingNetworkBytes=34+32*n, encodes outside locks, and releases bytes on send
// end or unwind (RUBIN_L1_P2P_AUX.md Sections 2.1, 6.1, 6.2, 6.5, and 6.6).
func (r *BodyRound) RequestDiscovery(ctx context.Context, sourceID string, req GetBlocksPayload) error {
	return r.request(ctx, sourceID, bodyRequestSpec{
		discovery: true, locatorCount: len(req.LocatorHashes),
		wireBytes: bodyGetBlocksBaseBytes + bodyLocatorHashBytes*uint64(len(req.LocatorHashes)),
	}, &req)
}

type bodyRequestSpec struct {
	hash         [32]byte
	target       BodyTarget
	locatorCount int
	wireBytes    uint64
	discovery    bool
}

// request takes one Service lease, admits the block or discovery attempt, and sends its frame.
func (r *BodyRound) request(ctx context.Context, sourceID string, spec bodyRequestSpec, getBlocks *GetBlocksPayload) error {
	if r == nil || r.service == nil || r.bodyRoundUsage == nil {
		return errBodyRoundClosed
	}
	round, s := *r, r.service
	if !s.acquireWork() {
		return errServiceClosed
	}
	defer s.releaseWork()
	if ctx == nil {
		return errBodyNilContext
	}
	if err := round.doneErr(ctx); err != nil {
		return err
	}
	inst, transport, err := round.admit(ctx, sourceID, spec)
	if err != nil {
		return err
	}
	return round.sendSpec(inst, transport, spec, getBlocks)
}

// doneErr returns the error of ctx if done, otherwise the round context error.
func (r *BodyRound) doneErr(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return r.ctx.Err()
}

// admit runs ordered refusal checks, samples the clock once, checks OPEN state, and commits ownership.
func (r *BodyRound) admit(ctx context.Context, sourceID string, spec bodyRequestSpec) (*bodyAttempt, *peer, error) {
	req := r.service.bodyRequester
	if req == nil || r.service.cfg.Now == nil {
		return nil, nil, errServiceClosed
	}
	req.mu.Lock()
	defer req.mu.Unlock()
	session, err := r.checkRequestLocked(sourceID, spec)
	if err != nil {
		return nil, nil, err
	}
	now := r.service.cfg.Now()
	if !r.service.workAuthorized() {
		return nil, nil, errServiceClosed
	}
	if err := r.doneErr(ctx); err != nil {
		return nil, nil, err
	}
	req.retireMatchingLocked(false, func(inst *bodyAttempt) (error, bool) { end := inst.endAt(now); return end, end != nil })
	inst, err := r.prepareLocked(ctx, now, session, spec)
	if err != nil {
		return nil, nil, err
	}
	r.commitLocked(inst, now)
	return inst, session.transport, nil
}

// checkRequestLocked validates round state, source membership, connection liveness, and domain/eligibility.
func (r *BodyRound) checkRequestLocked(sourceID string, spec bodyRequestSpec) (*bodySession, error) {
	if r.closed {
		return nil, errBodyRoundClosed
	}
	session := r.sources[sourceID]
	if session == nil {
		return nil, errBodyUnknownSource
	}
	if session.transport == nil {
		return nil, errBodyDisconnected
	}
	if err := checkBodySpecLocked(session, spec); err != nil {
		return nil, err
	}
	return session, nil
}

// checkBodySpecLocked enforces getblocks count domain or pruned-height eligibility before sampling Now.
func checkBodySpecLocked(session *bodySession, spec bodyRequestSpec) error {
	if spec.discovery && spec.locatorCount > math.MaxUint16 {
		return errBodyRequestDomain
	}
	if !spec.discovery && spec.target.KnownHeight && session.prunedBelowHeight != 0 && spec.target.Height < session.prunedBelowHeight {
		return errBodySourceExcluded
	}
	return nil
}

// prepareLocked verifies deadlines, ownership uniqueness, and unit limits without mutating state.
func (r *BodyRound) prepareLocked(ctx context.Context, now time.Time, session *bodySession, spec bodyRequestSpec) (*bodyAttempt, error) {
	deadline, err := r.attemptDeadline(now)
	if err != nil {
		return nil, err
	}
	if err := r.checkAssignableLocked(session, spec); err != nil {
		return nil, err
	}
	return &bodyAttempt{
		round: *r, session: session, ctx: ctx, hash: spec.hash,
		wireBytes: spec.wireBytes, discovery: spec.discovery, deadline: deadline,
	}, nil
}

// attemptDeadline enforces clock-domain consistency, RD cutoff, and exact D = min(now+AttemptLifetime, RD).
func (r *BodyRound) attemptDeadline(now time.Time) (time.Time, error) {
	if hasMonotonicReading(now) != hasMonotonicReading(r.admissionTime) {
		return time.Time{}, errBodyPolicy
	}
	if !now.Before(r.roundDeadline) {
		return time.Time{}, errBodyRoundDeadline
	}
	deadline, ok := exactDeadline(now, r.limits.AttemptLifetime)
	if !ok {
		return time.Time{}, errBodyPolicy
	}
	if deadline.After(r.roundDeadline) {
		return r.roundDeadline, nil
	}
	return deadline, nil
}

// checkAssignableLocked checks Service-wide uniqueness, tried pairs, and per-peer/global budgets.
func (r *BodyRound) checkAssignableLocked(session *bodySession, spec bodyRequestSpec) error {
	req := r.service.bodyRequester
	if spec.discovery {
		if req.activeDiscovery[session] != nil {
			return errBodyDiscoveryCurrent
		}
	} else if req.current[spec.hash] != nil {
		return errBodyAssignmentCurrent
	} else if _, tried := r.attempted[bodyAttemptKey{spec.hash, session}]; tried {
		return errBodyAttempted
	}
	perPeer, global := r.admissionDelta(spec)
	if !r.usageFor(session).fits(perPeer, r.limits.PerPeer.vector()) || !r.global.fits(global, r.limits.Global.vector()) {
		return errBodyLimit
	}
	return nil
}

// admissionDelta computes the per-peer and global BodyUnits increments for spec.
func (r *BodyRound) admissionDelta(spec bodyRequestSpec) (bodyUnitVector, bodyUnitVector) {
	if spec.discovery {
		delta := bodyUnitVector{unitBodyLocatorDiscoveries: 1, unitBodyPendingNetworkBytes: spec.wireBytes}
		return delta, delta
	}
	perPeer := bodyUnitVector{
		unitBodyCurrentAssignments: 1, unitBodyPendingDistinctHashes: 1,
		unitBodySourceAttempts: 1, unitBodyPendingNetworkBytes: spec.wireBytes,
	}
	global := perPeer
	if _, seen := r.hashes[spec.hash]; seen {
		global[unitBodyPendingDistinctHashes] = 0
	}
	return perPeer, global
}

// usageFor returns the round usage vector for session without allocating into the map on refusals.
func (r *BodyRound) usageFor(session *bodySession) *bodyUnitVector {
	if usage := r.perPeer[session]; usage != nil {
		return usage
	}
	return &bodyUnitVector{}
}

// commitLocked arms context callbacks and deadline timer before mutating round usage or registries.
func (r *BodyRound) commitLocked(inst *bodyAttempt, now time.Time) {
	ref := new(atomic.Pointer[bodyAttempt])
	ref.Store(inst)
	inst.ref = ref
	defer func() {
		if !inst.published {
			inst.revokeEndNotifications()
		}
	}()
	onCtx := func() { applyBodyEnd(ref, false) }
	inst.stopCtx, inst.signalStops[0] = afterImageCancel(inst.ctx, onCtx)
	inst.stopRound, inst.signalStops[1] = afterImageCancel(r.ctx, onCtx)
	inst.timer = time.AfterFunc(imageTimerDuration(inst.deadline.Sub(now)), func() { applyBodyEnd(ref, true) })
	req := r.service.bodyRequester
	perPeer, global := r.admissionDelta(bodyRequestSpec{hash: inst.hash, wireBytes: inst.wireBytes, discovery: inst.discovery})
	usage := r.usageFor(inst.session)
	r.perPeer[inst.session] = usage
	for i := range perPeer {
		usage[i] += perPeer[i]
		r.global[i] += global[i]
	}
	if inst.discovery {
		req.activeDiscovery[inst.session] = inst
	} else {
		req.current[inst.hash] = inst
		r.attempted[bodyAttemptKey{inst.hash, inst.session}] = struct{}{}
		r.hashes[inst.hash] = struct{}{}
	}
	inst.pendingHeld, inst.published = true, true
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
	if req == nil || s.cfg.Now == nil {
		return
	}
	req.mu.Lock()
	defer req.mu.Unlock()
	if inst.retired || !inst.published {
		return
	}
	now := s.cfg.Now()
	if byTimer && !now.After(inst.deadline) {
		return
	}
	if end := inst.endAt(now); end != nil {
		req.retireLocked(inst, end)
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
	command := messageGetData
	var payload []byte
	var err error
	if spec.discovery {
		command = messageGetBlk
		payload, err = encodeGetBlocksPayload(*getBlocks)
		if err != nil {
			r.finishSend(inst, err)
			return err
		}
	} else {
		payload = make([]byte, inventoryVectorSize)
		payload[0] = MSG_BLOCK
		copy(payload[1:], spec.hash[:])
	}
	if acquired, end := r.lockWrite(inst, transport); !acquired {
		return end
	}
	writeErr := func() error {
		defer transport.writeMu.Unlock()
		return transport.writePostHandshakeFrame(command, payload, time.Time{})
	}()
	if writeErr != nil {
		defer func() {
			transport.setLastError(writeErr.Error())
			_ = transport.conn.Close()
		}()
		r.finishSend(inst, writeErr)
	}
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

// endBeforeWrite rechecks preWriteEnd under requester lock and retires once on terminal failure.
func (r *BodyRound) endBeforeWrite(inst *bodyAttempt) (bool, error) {
	req := r.service.bodyRequester
	req.mu.Lock()
	defer req.mu.Unlock()
	end := inst.preWriteEnd(r.service.cfg.Now)
	if end != nil && !inst.retired {
		req.retireLocked(inst, end)
	}
	return inst.retired || end != nil, end
}

// finishSend retires on writeErr if still current and releases PendingNetworkBytes exactly once.
func (r *BodyRound) finishSend(inst *bodyAttempt, writeErr error) {
	req := r.service.bodyRequester
	req.mu.Lock()
	defer req.mu.Unlock()
	if writeErr != nil && !inst.retired {
		req.retireLocked(inst, writeErr)
	}
	if inst.pendingHeld {
		inst.pendingHeld = false
		inst.round.perPeer[inst.session][unitBodyPendingNetworkBytes] -= inst.wireBytes
		inst.round.global[unitBodyPendingNetworkBytes] -= inst.wireBytes
	}
}

// retireLocked stops context hooks and detaches the attempt once.
func (req *bodyRequester) retireLocked(inst *bodyAttempt, end error) {
	if inst.retired {
		return
	}
	inst.stopCtx()
	inst.stopRound()
	inst.signalStops = [2]func() bool{}
	req.detachAttemptLocked(inst, end)
}

// detachAttemptLocked removes registry ownership, decrements active assignment count, and disarms internal timers.
func (req *bodyRequester) detachAttemptLocked(inst *bodyAttempt, end error) {
	if inst.retired {
		return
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
}

// revokeEndNotifications clears callback references, stops any armed timer, and stops Go signals.
func (inst *bodyAttempt) revokeEndNotifications() {
	inst.ref.Store(nil)
	if inst.timer != nil {
		inst.timer.Stop()
	}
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

// retireDiscovery verifies round ownership on sourceID and retires its active discovery once.
func (r *BodyRound) retireDiscovery(s *Service, sourceID string) bool {
	req := s.bodyRequester
	if req == nil {
		return false
	}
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
	req.retireLocked(disc, errBodyDiscoveryRetired)
	return true
}

// End transitions the round once under an OPEN Service lease, recording an immutable BodyRoundEnd
// and retiring remaining round owners while keeping in-flight writes and leases intact. Repeat End returns
// the same BodyRoundEnd even post-Close; first End while draining/closed returns zero without sampling clock
// (RUBIN_L1_P2P_AUX.md Sections 6.5 and 6.6).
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

// endLocked records the single immutable BodyRoundEnd and retires all live owners of the round.
func (r *BodyRound) endLocked(s *Service, req *bodyRequester) BodyRoundEnd {
	req.mu.Lock()
	defer req.mu.Unlock()
	if r.closed {
		return r.end
	}
	if !s.workAuthorized() || s.cfg.Now == nil {
		return BodyRoundEnd{}
	}
	now := s.cfg.Now()
	if !s.workAuthorized() {
		return BodyRoundEnd{}
	}
	end := BodyRoundEnd{endTime: now, retryBackoff: r.limits.RetryBackoff, sessions: r.sessionSet}
	r.closed, r.end = true, end
	req.retireOwnerLocked(func() time.Time { return now }, errBodyRoundClosed, func(inst *bodyAttempt) bool { return inst.round.bodyRoundUsage == r.bodyRoundUsage })
	return end
}

// retireBodyPeer marks p retired and retires all live body assignments and discoveries for its session.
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

// retireOwnerLocked detaches matching active assignments or discoveries using one sampled time without invoking caller stop hooks.
func (req *bodyRequester) retireOwnerLocked(sample func() time.Time, reason error, matches func(*bodyAttempt) bool) {
	finished := false
	defer func() {
		if !finished {
			req.retireMatchingLocked(true, func(inst *bodyAttempt) (error, bool) { return reason, matches(inst) })
		}
	}()
	var now time.Time
	sampled := false
	req.retireMatchingLocked(true, func(inst *bodyAttempt) (error, bool) {
		if !matches(inst) {
			return nil, false
		}
		if !sampled && sample != nil {
			now, sampled = sample(), true
		}
		if sampled {
			if end := inst.endAt(now); end != nil {
				return end, true
			}
		}
		return reason, true
	})
	finished = true
}

// retireMatchingLocked scans active block assignments and discoveries and retires or detaches selected items.
func (req *bodyRequester) retireMatchingLocked(detachOnly bool, resolve func(*bodyAttempt) (error, bool)) {
	retire := req.retireLocked
	if detachOnly {
		retire = req.detachAttemptLocked
	}
	for _, inst := range req.current {
		if end, ok := resolve(inst); ok {
			retire(inst, end)
		}
	}
	for _, disc := range req.activeDiscovery {
		if end, ok := resolve(disc); ok {
			retire(disc, end)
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
	req.retireMatchingLocked(true, func(*bodyAttempt) (error, bool) { return errServiceClosed, true })
	for session := range req.sessions {
		req.detachBodySessionLocked(session)
	}
}
