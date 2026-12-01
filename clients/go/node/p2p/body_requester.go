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
	return &bodyRequester{sessions: make(map[*bodySession]struct{}), current: make(map[[32]byte]*bodyAttempt), activeDiscovery: make(map[*bodySession]*bodyAttempt), drain: make(chan struct{})}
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

type bodyCommitUndo struct {
	perPeer, global  bodyUnitVector
	hadHash, hadPeer bool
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

// bodySources clones verified peer IDs and snapshots handshake pruned-below heights.
func bodySources(ids []string, peers map[string]*peer) ([]bodyResolvedSource, error) {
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
		bodyRoundUsage: &bodyRoundUsage{perPeer: make(map[*bodySession]*bodyUnitVector), attempted: make(map[bodyAttemptKey]struct{}), hashes: make(map[[32]byte]struct{}), sessionSet: &bodySessionSet{ids: sessions}},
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

func (r *BodyRound) doneErr(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return r.ctx.Err()
}

// admit commits attempt state under lock, arms its deadline timer, and registers cancellation hooks unlocked.
func (r *BodyRound) admit(ctx context.Context, sourceID string, spec bodyRequestSpec) (*bodyAttempt, *peer, error) {
	stops, inst, transport, undo, err := r.admitLocked(ctx, sourceID, spec)
	if err != nil {
		return nil, nil, err
	}
	if err := r.registerAttemptCallbacks(inst, undo, stops); err != nil {
		return nil, nil, err
	}
	return inst, transport, nil
}

// admitLocked runs ordered refusal checks, samples the clock once, checks OPEN state, and commits ownership.
func (r *BodyRound) admitLocked(ctx context.Context, sourceID string, spec bodyRequestSpec) ([]func() bool, *bodyAttempt, *peer, bodyCommitUndo, error) {
	req := r.service.bodyRequester
	if req == nil || r.service.cfg.Now == nil {
		return nil, nil, nil, bodyCommitUndo{}, errServiceClosed
	}
	var stops []func() bool
	handedOff := false
	defer func() {
		if !handedOff {
			stopBodyHooks(stops)
		}
	}()
	req.mu.Lock()
	defer req.mu.Unlock()
	session, err := r.checkRequestLocked(sourceID, spec)
	if err != nil {
		return nil, nil, nil, bodyCommitUndo{}, err
	}
	now := r.service.cfg.Now()
	if !r.service.workAuthorized() {
		return nil, nil, nil, bodyCommitUndo{}, errServiceClosed
	}
	if err := r.doneErr(ctx); err != nil {
		return nil, nil, nil, bodyCommitUndo{}, err
	}
	req.retireEndedLocked(now, &stops)
	inst, err := r.prepareLocked(ctx, now, session, spec)
	if err != nil {
		return nil, nil, nil, bodyCommitUndo{}, err
	}
	handedOff = true
	return stops, inst, session.transport, r.commitLocked(inst, now), nil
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
	return &bodyAttempt{round: *r, session: session, ctx: ctx, hash: spec.hash, wireBytes: spec.wireBytes, discovery: spec.discovery, deadline: deadline}, nil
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
	perPeer := bodyUnitVector{unitBodyCurrentAssignments: 1, unitBodyPendingDistinctHashes: 1, unitBodySourceAttempts: 1, unitBodyPendingNetworkBytes: spec.wireBytes}
	global := perPeer
	if _, seen := r.hashes[spec.hash]; seen {
		global[unitBodyPendingDistinctHashes] = 0
	}
	return perPeer, global
}

func (r *BodyRound) usageFor(session *bodySession) *bodyUnitVector {
	if usage := r.perPeer[session]; usage != nil {
		return usage
	}
	return &bodyUnitVector{}
}

// commitLocked arms the deadline timer at admission now and commits round usage and registries.
func (r *BodyRound) commitLocked(inst *bodyAttempt, now time.Time) bodyCommitUndo {
	ref := new(atomic.Pointer[bodyAttempt])
	ref.Store(inst)
	inst.ref = ref
	inst.timer = time.AfterFunc(imageTimerDuration(inst.deadline.Sub(now)), func() { applyBodyEnd(ref, true) })
	req := r.service.bodyRequester
	perPeer, global := r.admissionDelta(bodyRequestSpec{hash: inst.hash, wireBytes: inst.wireBytes, discovery: inst.discovery})
	usage, hadPeer := r.perPeer[inst.session]
	if !hadPeer {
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
	return bodyCommitUndo{perPeer: perPeer, global: global, hadHash: hadHash, hadPeer: hadPeer}
}
