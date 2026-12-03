package p2p

import (
	"context"
	"errors"
	"math"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const bodyGetBlocksBaseBytes, bodyLocatorHashBytes = 34, 32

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

// BodyUnits holds positive per-peer or aggregate round limits (RUBIN_L1_P2P_AUX.md Section 6.5). Within a
// round, CurrentAssignments releases on logical retirement and PendingNetworkBytes releases on send end or
// pre-write rollback; PendingDistinctHashes, SourceAttempts, and LocatorDiscoveries are non-replenishable.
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

// BodyRoundEnd records the terminal transition time, retry backoff, round identity, and peer
// registration watermark captured when a round ends (RUBIN_L1_P2P_AUX.md Sections 6.5 and 6.6).
type BodyRoundEnd struct {
	endTime      time.Time
	retryBackoff time.Duration
	roundID      uint64
	peerSeq      uint64
}

// EndTime returns the monotonic round end instant, or zero when none was recorded.
func (e BodyRoundEnd) EndTime() time.Time { return e.endTime }

// RetryBackoff returns the retry backoff duration captured for the ended round.
func (e BodyRoundEnd) RetryBackoff() time.Duration { return e.retryBackoff }

// BodyRoundConfig is captured by value by BeginBodyRound; nothing renews the captured SourceIDs, Limits,
// or RD. SourceIDs name distinct live connections resolved once at admission, while Limits.PerPeer and
// Limits.Global budgets apply within the admitted round. Non-nil PrevEnd enforces PrevEnd.RetryBackoff from
// PrevEnd.EndTime in the clock domain of ServiceConfig.Now unless DurableProgress holds or a SourceIDs
// entry was registered after PrevEnd; nil PrevEnd applies no backoff (RUBIN_L1_P2P_AUX.md Sections 6.5 and 6.6).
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

type bodySession struct {
	transport         *peer
	prunedBelowHeight uint64
}

func (s *bodySession) liveLocked() bool {
	return s.transport != nil && !s.transport.bodyConnClosed()
}

type bodyAttemptKey struct {
	hash    [32]byte
	session *bodySession
}

type bodyRequester struct {
	mu              sync.Mutex
	peerSeq         atomic.Uint64
	nextRoundID     uint64
	sessions        map[*bodySession]struct{}
	current         map[[32]byte]*bodyAttempt
	activeDiscovery map[*bodySession]*bodyAttempt
}

// newBodyRequester constructs the Service-level historical body acquisition registry.
func newBodyRequester() *bodyRequester {
	return &bodyRequester{sessions: make(map[*bodySession]struct{}), current: make(map[[32]byte]*bodyAttempt), activeDiscovery: make(map[*bodySession]*bodyAttempt)}
}

type bodyEndReason struct {
	err error
	ctx context.Context
}

func (e bodyEndReason) active() bool { return e.err != nil || e.ctx != nil }

func (e bodyEndReason) resolve() error {
	if e.ctx != nil {
		if err := e.ctx.Err(); err != nil {
			return err
		}
		return context.Canceled
	}
	return e.err
}

type bodyAttempt struct {
	round                                              BodyRound
	session                                            *bodySession
	ctx                                                context.Context
	ctxDone, roundDone                                 <-chan struct{}
	hash                                               [32]byte
	wireBytes                                          uint64
	discovery                                          bool
	deadline                                           time.Time
	retired, pendingHeld, writeStarted, terminalRetire bool
	end                                                bodyEndReason
	stopCtx, stopRound                                 func() bool
	signalStops                                        [2]func() bool
	timer                                              *time.Timer
	ref                                                *atomic.Pointer[bodyAttempt]
	stopNext                                           *bodyAttempt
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
	global    bodyUnitVector
	perPeer   map[*bodySession]*bodyUnitVector
	attempted map[bodyAttemptKey]struct{}
	hashes    map[[32]byte]struct{}
	end       BodyRoundEnd
}

type bodyResolvedSource struct {
	id                string
	peer              *peer
	prunedBelowHeight uint64
}

type bodyCommitUndo struct {
	perPeer, global bodyUnitVector
	hadHash         bool
}

// BeginBodyRound admits a body-acquisition round under one Service lease, capturing round-scoped
// Limits.PerPeer and Limits.Global budgets. It refuses a closed Service, nil ctx, nonpositive
// limits or lifetimes, zero or nonpositive PrevEnd fields, and empty, unknown, retired, duplicate,
// or aliased SourceIDs pre-alloc. After one clock read and OPEN lifecycle check, it enforces RD and
// attempt lifetime representability; when PrevEnd is nil it applies no retry backoff, and when
// PrevEnd is non-nil it enforces domain compatibility, sum representability, and PrevEnd.RetryBackoff
// unless DurableProgress holds or a SourceIDs entry was registered after PrevEnd (RUBIN_L1_P2P_AUX.md Sections 6.5 and 6.6).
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
	if !bodyResolvedSourcesLive(sources) {
		return nil, errBodySourceSet
	}
	now := s.cfg.Now()
	if !s.workAuthorized() {
		return nil, errServiceClosed
	}
	if !bodyResolvedSourcesLive(sources) {
		return nil, errBodySourceSet
	}
	roundDeadline, err := bodyRoundAdmission(now, config, sources)
	if err != nil {
		return nil, err
	}
	return req.captureBodyRoundLocked(s, ctx, config.Limits, now, roundDeadline, sources), nil
}

// bodyResolvedSourcesLive rechecks resolved peers before round admission.
func bodyResolvedSourcesLive(sources []bodyResolvedSource) bool {
	for _, src := range sources {
		if !src.peer.bodySourceLive() {
			return false
		}
	}
	return true
}

func (p *peer) bodySourceLive() bool {
	return !p.bodyRetired.Load() && !p.bodyConnClosed()
}

// checkBodyRoundConfig validates context, limits, lifetimes, and PrevEnd before peer lookup.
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

// checkBodyLimits requires strictly positive lifetimes and per-peer/global unit caps.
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

// bodyRoundAdmission checks representable lifetimes and retry backoff against now.
func bodyRoundAdmission(now time.Time, config BodyRoundConfig, sources []bodyResolvedSource) (time.Time, error) {
	roundDeadline, ok := exactDeadline(now, config.Limits.RoundLifetime)
	if _, okAttempt := exactDeadline(now, config.Limits.AttemptLifetime); !ok || !okAttempt {
		return time.Time{}, errBodyPolicy
	}
	if err := checkBodyPrevEnd(now, config, sources); err != nil {
		return time.Time{}, err
	}
	return roundDeadline, nil
}

// checkBodyPrevEnd validates PrevEnd clock compatibility, backoff sum, and retry backoff.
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
		!slices.ContainsFunc(sources, func(src bodyResolvedSource) bool { return src.peer.registrationOrder > prev.peerSeq }) {
		return errBodyBackoff
	}
	return nil
}

// resolveBodySources bounds and snapshots live peers under peersMu, then reads pruned heights outside peersMu.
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

// bodySourcesLive verifies non-retired live peers and ID/pointer uniqueness without allocating.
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

// captureBodyRoundLocked initializes per-peer body sessions once and constructs the admitted round.
func (req *bodyRequester) captureBodyRoundLocked(s *Service, ctx context.Context, limits BodyLimits, now, roundDeadline time.Time, resolved []bodyResolvedSource) *BodyRound {
	sources := make(map[string]*bodySession, len(resolved))
	for _, src := range resolved {
		p := src.peer
		if p.bodySession == nil {
			p.bodySession = &bodySession{transport: p, prunedBelowHeight: src.prunedBelowHeight}
			req.sessions[p.bodySession] = struct{}{}
		}
		sources[src.id] = p.bodySession
	}
	return &BodyRound{service: s, ctx: ctx, limits: limits, sources: sources, admissionTime: now, roundDeadline: roundDeadline, bodyRoundUsage: &bodyRoundUsage{perPeer: make(map[*bodySession]*bodyUnitVector), attempted: make(map[bodyAttemptKey]struct{}), hashes: make(map[[32]byte]struct{})}}
}

// RequestBlock admits and sends one 33-byte block-only getdata frame under a Service lease, refusing a closed
// Service, nil/done ctx, ended round, unknown/disconnected/excluded source (KnownHeight < peer pruned height),
// post-clock drain/done ctx, clock mismatch, now >= RD, active Hash, tried pair, or exceeded limits. It sets
// D = min(now+AttemptLifetime, RD), charges CurrentAssignments=1, PendingDistinctHashes=1, SourceAttempts=1, and
// PendingNetworkBytes=33, keeps the assignment active until retirement, skips writes after pre-write end, and on
// write failure closes that connection with LastError and zero ban (RUBIN_L1_P2P_AUX.md Sections 2.1, 3.1, 6.2-6.6).
func (r *BodyRound) RequestBlock(ctx context.Context, sourceID string, target BodyTarget) error {
	return r.request(ctx, sourceID, bodyRequestSpec{hash: target.Hash, target: target, wireBytes: inventoryVectorSize}, nil)
}

// RequestDiscovery admits and sends one block-only getblocks frame under a Service lease, refusing a closed
// Service, nil/done ctx, ended round, unknown/disconnected source, >65,535 locators, post-clock drain/done ctx,
// clock mismatch, now >= RD, active discovery, or exceeded limits. It sets D = min(now+AttemptLifetime, RD),
// charges LocatorDiscoveries=1 and PendingNetworkBytes=34+32*n, encodes unlocked, keeps discovery active after
// write until RetireDiscovery or retirement, and closes that connection on write failure (RUBIN_L1_P2P_AUX.md Sections 2.1, 6.1-6.6).
func (r *BodyRound) RequestDiscovery(ctx context.Context, sourceID string, req GetBlocksPayload) error {
	return r.request(ctx, sourceID, bodyRequestSpec{discovery: true, locatorCount: len(req.LocatorHashes), wireBytes: bodyGetBlocksBaseBytes + bodyLocatorHashBytes*uint64(len(req.LocatorHashes))}, &req)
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

func (r *BodyRound) doneErr(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return r.ctx.Err()
}

func bodyChanClosed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

// admit sweeps ended owners and commits one attempt under a single requester lock, running stops unlocked.
func (r *BodyRound) admit(ctx context.Context, sourceID string, spec bodyRequestSpec) (*bodyAttempt, *peer, error) {
	inst, transport, undo, retiredHead, reason := r.admitLocked(ctx, sourceID, spec)
	if reason.active() {
		defer stopRetiredBodyAttempts(retiredHead)
		return nil, nil, reason.resolve()
	}
	if err := r.registerAttemptCallbacks(inst, undo, retiredHead); err != nil {
		return nil, nil, err
	}
	return inst, transport, nil
}

// checkAdmitLocked validates eligibility, samples Now once, checks OPEN/domain/Done under requester lock.
func (r *BodyRound) checkAdmitLocked(ctx context.Context, ctxDone, roundDone <-chan struct{}, sourceID string, spec bodyRequestSpec) (*bodySession, time.Time, bodyEndReason) {
	session, err := r.checkRequestLocked(sourceID, spec)
	if err != nil {
		return nil, time.Time{}, bodyEndReason{err: err}
	}
	now := r.service.cfg.Now()
	if !r.service.workAuthorized() {
		return nil, time.Time{}, bodyEndReason{err: errServiceClosed}
	}
	if bodyChanClosed(ctxDone) {
		return nil, time.Time{}, bodyEndReason{ctx: ctx}
	}
	if bodyChanClosed(roundDone) {
		return nil, time.Time{}, bodyEndReason{ctx: r.ctx}
	}
	if !session.liveLocked() {
		return nil, time.Time{}, bodyEndReason{err: errBodyDisconnected}
	}
	if hasMonotonicReading(now) != hasMonotonicReading(r.admissionTime) {
		return nil, time.Time{}, bodyEndReason{err: errBodyPolicy}
	}
	return session, now, bodyEndReason{}
}

// admitLocked linearizes validation, in-place sweep, deadline/budget checks, and commit under one lock.
func (r *BodyRound) admitLocked(ctx context.Context, sourceID string, spec bodyRequestSpec) (*bodyAttempt, *peer, bodyCommitUndo, *bodyAttempt, bodyEndReason) {
	ctxDone, roundDone := ctx.Done(), r.ctx.Done()
	req := r.service.bodyRequester
	req.mu.Lock()
	defer req.mu.Unlock()
	session, now, reason := r.checkAdmitLocked(ctx, ctxDone, roundDone, sourceID, spec)
	if reason.active() {
		return nil, nil, bodyCommitUndo{}, nil, reason
	}
	retiredHead := req.retireEndedLocked(now)
	if !session.liveLocked() {
		return nil, nil, bodyCommitUndo{}, retiredHead, bodyEndReason{err: errBodyDisconnected}
	}
	deadline, err := r.attemptDeadline(now)
	if err != nil {
		return nil, nil, bodyCommitUndo{}, retiredHead, bodyEndReason{err: err}
	}
	if err := r.checkAssignableLocked(session, spec); err != nil {
		return nil, nil, bodyCommitUndo{}, retiredHead, bodyEndReason{err: err}
	}
	inst := &bodyAttempt{round: *r, session: session, ctx: ctx, ctxDone: ctxDone, roundDone: roundDone, hash: spec.hash, wireBytes: spec.wireBytes, discovery: spec.discovery, deadline: deadline}
	return inst, session.transport, r.commitLocked(inst, now), retiredHead, bodyEndReason{}
}

// retireEndedLocked detaches disconnected sessions, then collects stops for expired or canceled owners.
func (req *bodyRequester) retireEndedLocked(now time.Time) *bodyAttempt {
	for session := range req.sessions {
		req.retireClosedTransportLocked(session, func() time.Time { return now })
	}
	var head *bodyAttempt
	for _, inst := range req.current {
		if reason := inst.endedAtLocked(now); reason.active() {
			head = req.pushStopLocked(inst, reason, head)
		}
	}
	for _, disc := range req.activeDiscovery {
		if reason := disc.endedAtLocked(now); reason.active() {
			head = req.pushStopLocked(disc, reason, head)
		}
	}
	return head
}

func (req *bodyRequester) pushStopLocked(inst *bodyAttempt, reason bodyEndReason, head *bodyAttempt) *bodyAttempt {
	pair := req.retireAttemptLocked(inst, reason, true)
	if pair[0] == nil && pair[1] == nil {
		return head
	}
	inst.stopCtx, inst.stopRound, inst.stopNext = pair[0], pair[1], head
	return inst
}

// stopRetiredBodyAttempts runs retired attempt stop hooks outside requester locks without allocating.
func stopRetiredBodyAttempts(head *bodyAttempt) {
	if head == nil {
		return
	}
	var next *bodyAttempt
	defer func() { stopRetiredBodyAttempts(next) }()
	for head != nil {
		cur := head
		next, head = cur.stopNext, cur.stopNext
		stops := [2]func() bool{cur.stopCtx, cur.stopRound}
		cur.stopCtx, cur.stopRound, cur.stopNext = nil, nil, nil
		stopBodyHooks(stops[:])
	}
	next = nil
}

// checkRequestLocked validates round state, source membership, connection liveness, and domain/eligibility.
func (r *BodyRound) checkRequestLocked(sourceID string, spec bodyRequestSpec) (*bodySession, error) {
	if r.end.roundID != 0 {
		return nil, errBodyRoundClosed
	}
	session := r.sources[sourceID]
	if session == nil {
		return nil, errBodyUnknownSource
	}
	if !session.liveLocked() {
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

// attemptDeadline enforces RD cutoff and exact D = min(now+AttemptLifetime, RD).
func (r *BodyRound) attemptDeadline(now time.Time) (time.Time, error) {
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
	usage := r.perPeer[session]
	if usage == nil {
		usage = &bodyUnitVector{}
	}
	if !usage.fits(perPeer, r.limits.PerPeer.vector()) || !r.global.fits(global, r.limits.Global.vector()) {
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
	perPeer := bodyUnitVector{unitBodyCurrentAssignments: 1, unitBodyPendingDistinctHashes: 1, unitBodySourceAttempts: 1, unitBodyPendingNetworkBytes: spec.wireBytes}
	global := perPeer
	if _, seen := r.hashes[spec.hash]; seen {
		global[unitBodyPendingDistinctHashes] = 0
	}
	return perPeer, global
}

// commitLocked arms the deadline timer at admission now and commits round usage and registries.
func (r *BodyRound) commitLocked(inst *bodyAttempt, now time.Time) bodyCommitUndo {
	ref := new(atomic.Pointer[bodyAttempt])
	ref.Store(inst)
	inst.ref = ref
	inst.timer = time.AfterFunc(imageTimerDuration(inst.deadline.Sub(now)), func() { applyBodyEnd(ref, true) })
	req := r.service.bodyRequester
	perPeer, global := r.admissionDelta(bodyRequestSpec{hash: inst.hash, wireBytes: inst.wireBytes, discovery: inst.discovery})
	usage := r.perPeer[inst.session]
	if usage == nil {
		usage = &bodyUnitVector{}
		r.perPeer[inst.session] = usage
	}
	_, hadHash := r.hashes[inst.hash]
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
	inst.pendingHeld = true
	return bodyCommitUndo{perPeer: perPeer, global: global, hadHash: hadHash}
}
