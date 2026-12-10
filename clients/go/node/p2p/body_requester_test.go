package p2p

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
	"unsafe"
	"weak"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/node"
)

type bodyTestFixture struct{ imageTestFixture }

func newBodyTestFixture(t *testing.T, heights ...uint64) *bodyTestFixture {
	t.Helper()
	h := newTestHarness(t, 0, "127.0.0.1:0", nil)
	f := &bodyTestFixture{imageTestFixture{t: t, h: h, s: h.service, clock: &imageTestClock{t: t, now: time.Unix(1_800_000_000, 0)}}}
	t.Cleanup(func() { requireReturned(t, lifecycleClose(f.s), "Close at cleanup") })
	f.s.cfg.Now, f.s.cfg.PeerRuntimeConfig.WriteDeadline = f.clock.Now, 0
	for i, b := range heights {
		f.addSession(t, fmt.Sprintf("body-peer:1921%d", i), fmt.Sprintf("192.0.2.%d:9", 60+i), b)
	}
	return f
}

func (f *bodyTestFixture) addSession(t *testing.T, addr, endpoint string, prunedBelow uint64) int {
	t.Helper()
	p, conn := daRelayTestPeer(f.h, addr, endpoint), newBlockRetryConn(&scriptedConn{remote: stubAddr(endpoint)})
	wire := &imageWire{closed: conn.closed}
	p.conn, conn.writeHook, p.state.RemoteVersion.PrunedBelowHeight = conn, wire.write, prunedBelow
	must(t, callWithin(t, "register "+addr, func() error { return f.s.registerPeer(p) }), "register "+addr)
	f.peers, f.conns, f.wires, f.ids = append(f.peers, p), append(f.conns, conn), append(f.wires, wire), append(f.ids, addr)
	return len(f.peers) - 1
}
func bodyHash(b byte) (h [32]byte)                       { h[0], h[31] = b, b^0x5a; return h }
func bodyTarget(b byte, known bool, h uint64) BodyTarget { return BodyTarget{bodyHash(b), known, h} }

func bodyUsage(d, c, a, l, p uint64) bodyUnitVector { return BodyUnits{d, c, a, l, p}.vector() }
func wantBlockWire(hash [32]byte) []byte            { return append([]byte{0x01}, hash[:]...) }
func (f *bodyTestFixture) goBlock(r *BodyRound, ctx context.Context, s int, t BodyTarget) <-chan error {
	return goBodyErr(func() error { return r.RequestBlock(ctx, f.ids[s], t) })
}

func (f *bodyTestFixture) goDiscovery(r *BodyRound, ctx context.Context, s int, q GetBlocksPayload) <-chan error {
	return goBodyErr(func() error { return r.RequestDiscovery(ctx, f.ids[s], q) })
}

func (f *bodyTestFixture) tryRound(l BodyLimits, src ...int) error {
	_, err := f.s.BeginBodyRound(context.Background(), f.config(l, src...))
	return err
}

func bodyTestLimits(lifetimes ...time.Duration) BodyLimits {
	d, u := [3]time.Duration{10 * time.Second, time.Hour, time.Second}, BodyUnits{1 << 20, 1 << 20, 1 << 20, 1 << 20, 1 << 20}
	copy(d[:], lifetimes)
	return BodyLimits{PerPeer: u, Global: u, AttemptLifetime: d[0], RoundLifetime: d[1], RetryBackoff: d[2]}
}

func (f *bodyTestFixture) config(limits BodyLimits, sources ...int) BodyRoundConfig {
	cfg := BodyRoundConfig{Limits: limits}
	for _, idx := range sources {
		cfg.SourceIDs = append(cfg.SourceIDs, f.ids[idx])
	}
	return cfg
}

func (f *bodyTestFixture) round(t *testing.T, limits BodyLimits, sources ...int) *BodyRound {
	t.Helper()
	return f.roundCtx(t, context.Background(), f.config(limits, sources...))
}

func (f *bodyTestFixture) reqOp(r *BodyRound, ctx context.Context, s int, disc bool, locs int, tgt BodyTarget) error {
	if disc {
		return r.RequestDiscovery(ctx, f.ids[s], GetBlocksPayload{LocatorHashes: make([][32]byte, locs)})
	}
	return r.RequestBlock(ctx, f.ids[s], tgt)
}

func (f *bodyTestFixture) roundCtx(t *testing.T, ctx context.Context, cfg BodyRoundConfig) *BodyRound {
	t.Helper()
	r, err := f.s.BeginBodyRound(ctx, cfg)
	must(t, err, "BeginBodyRound")
	return r
}

func (f *bodyTestFixture) advanceBubble(add, sleep time.Duration) {
	f.clock.add(add)
	time.Sleep(sleep)
	synctest.Wait()
}

type bodyOwners struct {
	current, discoveries, sessions, perKeys, attempted, hashes int
	perPeer, global                                            bodyUnitVector
}

func (f *bodyTestFixture) owners(round *BodyRound, session int) bodyOwners {
	req := f.s.bodyRequester
	imageSpin(f.t, req.mu.TryLock, "body requester mutex")
	defer req.mu.Unlock()
	out := bodyOwners{current: len(req.current), discoveries: len(req.activeDiscovery), sessions: len(req.sessions)}
	if round != nil {
		out.global, out.perKeys, out.attempted, out.hashes = round.global, len(round.perPeer), len(round.attempted), len(round.hashes)
		if session >= 0 && session < len(f.peers) {
			out.perPeer = *cmp.Or(round.perPeer[f.peers[session].bodySession], &bodyUnitVector{})
		}
	}
	return out
}

func (f *bodyTestFixture) requireUsage(t *testing.T, round *BodyRound, session int, perPeer, global bodyUnitVector, label string) bool {
	t.Helper()
	o := f.owners(round, session)
	require(t, o.perPeer == perPeer && o.global == global, "%s: perPeer=%v global=%v, want %v %v", label, o.perPeer, o.global, perPeer, global)
	return true
}

func bodyReqVal[T any](s *Service, fn func(*bodyRequester) T) T {
	s.bodyRequester.mu.Lock()
	defer s.bodyRequester.mu.Unlock()
	return fn(s.bodyRequester)
}

func (f *bodyTestFixture) currentAttempt(hash [32]byte) *bodyAttempt {
	return bodyReqVal(f.s, func(r *bodyRequester) *bodyAttempt { return r.current[hash] })
}

func (f *bodyTestFixture) activeDiscovery(session int) *bodyAttempt {
	return bodyReqVal(f.s, func(r *bodyRequester) *bodyAttempt { return r.activeDiscovery[f.peers[session].bodySession] })
}

func (f *bodyTestFixture) requireWirePayloads(t *testing.T, session int, cmd string, wantPayloads ...[]byte) bool {
	t.Helper()
	cfg, r := f.s.cfg.PeerRuntimeConfig, bytes.NewReader(f.wires[session].bytes())
	for i, w := range wantPayloads {
		frame, err := readFrame(r, networkMagic(cfg.Network), cfg.MaxMessageSize)
		must(t, err, "readFrame")
		require(t, frame.Command == cmd && bytes.Equal(frame.Payload, w), "session %d frame %d cmd=%s len=%d, want %s len=%d", session, i, frame.Command, len(frame.Payload), cmd, len(w))
	}
	requireEqual(t, r.Len(), 0, fmt.Sprintf("session %d trailing wire bytes", session))
	return true
}

func goBodyErr(call func() error) <-chan error {
	d := make(chan error, 1)
	go func() { d <- call() }()
	return d
}
func bodyLockOnce(mu *sync.Mutex) func() { mu.Lock(); return sync.OnceFunc(mu.Unlock) }
func bodyMutexFree(mu *sync.Mutex) bool {
	if mu.TryLock() {
		mu.Unlock()
		return true
	}
	return false
}

func (f *bodyTestFixture) requireLocksFree(t *testing.T) bool {
	t.Helper()
	require(t, bodyMutexFree(&f.s.bodyRequester.mu), "bodyRequester.mu locked")
	for i, p := range f.peers {
		require(t, bodyMutexFree(&p.writeMu), "peer %d writeMu locked", i)
	}
	return true
}

func newBodyHookRound(t *testing.T) (*bodyTestFixture, *BodyRound, *imageHookCtx) {
	t.Helper()
	f := newBodyTestFixture(t, 0)
	return f, f.round(t, bodyTestLimits(), 0), newImageHookCtx()
}

func goBodyUnwound(call func() error) <-chan any {
	done := make(chan any, 1)
	go func() {
		res := any(imageGoexit)
		defer func() { done <- cmp.Or(recover(), res) }()
		res = call()
	}()
	return done
}

func requireBodyUnwound(t *testing.T, f *bodyTestFixture, want any, leases uint64, call func() error) bool {
	t.Helper()
	require(t, awaitImageResult(t, goBodyUnwound(call), "unwind") == want && f.leases() == leases && f.requireLocksFree(t), "unwind/lease mismatch")
	return true
}

type bodyNoWriteDeadlineConn struct{ net.Conn }

func (bodyNoWriteDeadlineConn) SetWriteDeadline(time.Time) error { return nil }

type bodyWriteFormatError struct{ unwind func() }

func (e bodyWriteFormatError) Error() string {
	e.unwind()
	return "write failed"
}

func (f *bodyTestFixture) requireRefusedBlock(t *testing.T, round *BodyRound, ctx context.Context, session int, target BodyTarget, want error, drops ...int) bool {
	t.Helper()
	before, wireBefore := f.owners(round, session), len(f.wires[session].bytes())
	requireEqual(t, round.RequestBlock(ctx, f.ids[session], target), want, "RequestBlock refusal")
	if len(drops) == 3 {
		before.current, before.discoveries = before.current-drops[1], before.discoveries-drops[2]
		before.perPeer[unitBodyCurrentAssignments] -= uint64(drops[0])
		before.global[unitBodyCurrentAssignments] -= uint64(drops[1])
	}
	require(t, f.owners(round, session) == before && len(f.wires[session].bytes()) == wireBefore, "owners/wire changed on refusal")
	f.requireFault(t, session, 0, "", "after refusal")
	return true
}

func TestBodyRequesterRound(t *testing.T) {
	f := newBodyTestFixture(t, 0, 100)
	t0, reads := f.clock.Now(), f.clock.readCount()
	round := f.round(t, bodyTestLimits(10*time.Second, time.Hour), 0, 1)
	require(t, f.clock.readCount() == reads+1 && round.roundDeadline.Equal(t0.Add(time.Hour)), "BeginBodyRound clock/deadline")
	stallA, doneA := f.wires[0].armStallAfter(0), f.goBlock(round, context.Background(), 0, bodyTarget(1, true, 50))
	requireChannelClosed(t, stallA.entered, "peer 0 stalled write")
	require(t, f.currentAttempt(bodyHash(1)).deadline.Equal(t0.Add(10*time.Second)), "attempt deadline mismatch")
	f.requireUsage(t, round, 0, bodyUsage(1, 1, 1, 0, 33), bodyUsage(1, 1, 1, 0, 33), "while peer 0 write stalled")
	require(t, round.RequestBlock(context.Background(), f.ids[1], bodyTarget(2, true, 100)) == nil && f.requireWirePayloads(t, 1, messageGetData, wantBlockWire(bodyHash(2))) && f.requireUsage(t, round, 1, bodyUsage(1, 1, 1, 0, 0), bodyUsage(2, 2, 2, 0, 33), "after parallel peer 1 send"), "parallel peer 1")
	stallA.release <- nil
	require(t, awaitImageResult(t, doneA, "peer 0 write") == nil && f.requireUsage(t, round, 0, bodyUsage(1, 1, 1, 0, 0), bodyUsage(2, 2, 2, 0, 0), "after peer 0 write release") && round.RequestBlock(context.Background(), f.ids[0], bodyTarget(3, true, 0)) == nil && f.requireWirePayloads(t, 0, messageGetData, wantBlockWire(bodyHash(1)), wantBlockWire(bodyHash(3))), "peer 0 write")
	exactFit := func(name string, set func(*BodyUnits), disc bool, locs int) {
		for _, global := range []bool{false, true} {
			f, limits := newBodyTestFixture(t, 0), bodyTestLimits()
			set(map[bool]*BodyUnits{true: &limits.Global, false: &limits.PerPeer}[global])
			must(t, f.reqOp(f.round(t, limits, 0), context.Background(), 0, disc, locs, bodyTarget(9, true, 1)), "exact fit "+name)
		}
	}
	exactFit("CurrentAssignments=1", func(u *BodyUnits) { u.CurrentAssignments = 1 }, false, 0)
	exactFit("PendingDistinctHashes=1", func(u *BodyUnits) { u.PendingDistinctHashes = 1 }, false, 0)
	exactFit("SourceAttempts=1", func(u *BodyUnits) { u.SourceAttempts = 1 }, false, 0)
	exactFit("LocatorDiscoveries=1", func(u *BodyUnits) { u.LocatorDiscoveries = 1 }, true, 0)
	exactFit("PendingNetworkBytes=33 getdata", func(u *BodyUnits) { u.PendingNetworkBytes = 33 }, false, 0)
	exactFit("PendingNetworkBytes=66 getblocks", func(u *BodyUnits) { u.PendingNetworkBytes = 66 }, true, 1)
}

func TestBodyRequesterEligibility(t *testing.T) {
	checkElig := func(name string, b uint64, target BodyTarget, want error) {
		f := newBodyTestFixture(t, b)
		round := f.round(t, bodyTestLimits(), 0)
		if want != nil {
			f.requireRefusedBlock(t, round, context.Background(), 0, target, want)
			return
		}
		require(t, round.RequestBlock(context.Background(), f.ids[0], target) == nil && f.requireWirePayloads(t, 0, messageGetData, wantBlockWire(target.Hash)), "%s", name)
	}
	checkElig("zero B admits height 0", 0, bodyTarget(1, true, 0), nil)
	checkElig("zero B admits height 500", 0, bodyTarget(2, true, 500), nil)
	checkElig("nonzero B admits height equal to B", 100, bodyTarget(3, true, 100), nil)
	checkElig("nonzero B admits height B plus 1", 100, bodyTarget(4, true, 101), nil)
	checkElig("unknown height admits probe with nonzero B", 100, bodyTarget(5, false, 10), nil)
	checkElig("unknown height admits probe ignoring height 0", 100, bodyTarget(6, false, 0), nil)
	checkElig("nonzero B excludes height B minus 1", 100, bodyTarget(7, true, 99), errBodySourceExcluded)
	checkElig("B=1 excludes height 0", 1, bodyTarget(8, true, 0), errBodySourceExcluded)
	t.Run("stale-low B failure and reconnect vs backoff B immutability", inImageBubble(func(t *testing.T) {
		f := newBodyTestFixture(t, 50, 100)
		round, release := f.round(t, bodyTestLimits(50*time.Millisecond), 0, 1), f.holdWrite(t, 0)
		pending := f.goBlock(round, context.Background(), 0, bodyTarget(11, true, 60))
		imageSpin(t, func() bool { return f.currentAttempt(bodyHash(11)) != nil }, "stale-low B admission")
		f.clock.add(50*time.Millisecond + time.Nanosecond)
		require(t, errors.Is(awaitImageResult(t, pending, "stale-low expiry"), errBodyExpired) && release() == nil && f.requireRefusedBlock(t, round, context.Background(), 1, bodyTarget(12, true, 60), errBodySourceExcluded), "stale-low expiry / excluded")
		f.requireFault(t, 0, 0, "", "stale-low expiry")
		f.peers[1].stateMu.Lock()
		f.peers[1].state.RemoteVersion.PrunedBelowHeight = 0
		f.peers[1].stateMu.Unlock()
		end := round.End()
		f.clock.set(end.EndTime().Add(end.RetryBackoff()))
		afterBackoff := f.roundCtx(t, context.Background(), BodyRoundConfig{SourceIDs: []string{f.ids[1]}, Limits: bodyTestLimits(), PrevEnd: &end})
		f.requireRefusedBlock(t, afterBackoff, context.Background(), 1, bodyTarget(12, true, 60), errBodySourceExcluded)
		end2, old := afterBackoff.End(), f.peers[1].bodySession
		f.clock.set(end2.EndTime().Add(end2.RetryBackoff() - time.Nanosecond))
		idx := f.addSession(t, f.ids[1], "192.0.2.99:9", 50)
		beforeBackoff := f.roundCtx(t, context.Background(), BodyRoundConfig{SourceIDs: []string{f.ids[idx]}, Limits: bodyTestLimits(), PrevEnd: &end2})
		require(t, bodyReqVal(f.s, func(*bodyRequester) bool { return f.peers[idx].bodySession != nil && f.peers[idx].bodySession != old }) && beforeBackoff.RequestBlock(context.Background(), f.ids[idx], bodyTarget(12, true, 60)) == nil, "reconnect distinct lower B")
	}))
}

func TestBodyRequesterDiscovery(t *testing.T) {
	f, limits := newBodyTestFixture(t, 0), bodyTestLimits()
	limits.PerPeer.LocatorDiscoveries, limits.Global.LocatorDiscoveries = 4, 4
	round := f.round(t, limits, 0)
	h1, h2, stop := bodyHash(0x11), bodyHash(0x22), bodyHash(0x33)
	for i, req := range []GetBlocksPayload{{}, {LocatorHashes: [][32]byte{h1}, StopHash: stop}, {LocatorHashes: [][32]byte{h1, h2}, StopHash: stop}} {
		stall, done := f.wires[0].armStallAfter(0), f.goDiscovery(round, context.Background(), 0, req)
		requireChannelClosed(t, stall.entered, fmt.Sprintf("discovery %d stall", i))
		want := bodyUsage(0, 0, 0, uint64(i+1), uint64(34+32*len(req.LocatorHashes)))
		f.requireUsage(t, round, 0, want, want, fmt.Sprintf("discovery %d during write", i))
		stall.release <- nil
		must(t, awaitImageResult(t, done, "discovery write"), "discovery write")
		want[unitBodyPendingNetworkBytes] = 0
		f.requireUsage(t, round, 0, want, want, fmt.Sprintf("discovery %d after write", i))
		require(t, errors.Is(round.RequestDiscovery(context.Background(), f.ids[0], GetBlocksPayload{}), errBodyDiscoveryCurrent) && round.RetireDiscovery(f.ids[0]), "simultaneous/retire discovery")
	}
	f.requireWirePayloads(t, 0, messageGetBlk, make([]byte, 34), slices.Concat([]byte{0, 1}, h1[:], stop[:]), slices.Concat([]byte{0, 2}, h1[:], h2[:], stop[:]))
	t.Run("RetireDiscovery ownership, parked write, and re-admission", inImageBubble(func(t *testing.T) {
		f, limits := newBodyTestFixture(t, 0), bodyTestLimits()
		limits.PerPeer.LocatorDiscoveries, limits.Global.LocatorDiscoveries = 2, 2
		r1, r2, release := f.round(t, limits, 0), f.round(t, limits, 0), f.holdWrite(t, 0)
		parked := f.goDiscovery(r1, context.Background(), 0, GetBlocksPayload{LocatorHashes: [][32]byte{bodyHash(1)}})
		synctest.Wait()
		require(t, f.activeDiscovery(0) != nil && !r2.RetireDiscovery(f.ids[0]) && !r1.RetireDiscovery("absent:1") && r1.RetireDiscovery(f.ids[0]) && !r1.RetireDiscovery(f.ids[0]) && release() == nil && errors.Is(awaitImageResult(t, parked, "parked discovery"), errBodyDiscoveryRetired) && f.requireWirePayloads(t, 0, messagePing, make([]byte, 8)), "discovery retire/parked")
		stall, inflight := f.wires[0].armStallAfter(0), f.goDiscovery(r1, context.Background(), 0, GetBlocksPayload{LocatorHashes: [][32]byte{bodyHash(2)}})
		requireChannelClosed(t, stall.entered, "in-flight discovery write")
		require(t, r1.RetireDiscovery(f.ids[0]) && !r1.RetireDiscovery(f.ids[0]) && f.requireUsage(t, r1, 0, bodyUsage(0, 0, 0, 2, 66), bodyUsage(0, 0, 0, 2, 66), "pending bytes retained during in-flight write"), "retire in-flight")
		stall.release <- nil
		require(t, awaitImageResult(t, inflight, "in-flight discovery") == nil && f.requireUsage(t, r1, 0, bodyUsage(0, 0, 0, 2, 0), bodyUsage(0, 0, 0, 2, 0), "pending bytes released after write finish"), "in-flight finish")
		checkRet := func(lim BodyLimits, end func(*imageHookCtx), want error) {
			rel, r, cx := f.holdWrite(t, 0), f.round(t, lim, 0), newImageHookCtx()
			d := f.goDiscovery(r, cx, 0, GetBlocksPayload{})
			synctest.Wait()
			end(cx)
			require(t, !r.RetireDiscovery(f.ids[0]) && rel() == nil && errors.Is(awaitImageResult(t, d, "RetireDiscovery"), want), "RetireDiscovery ended")
		}
		checkRet(limits, func(cx *imageHookCtx) { cx.end(context.Canceled) }, context.Canceled)
		checkRet(bodyTestLimits(10*time.Millisecond), func(*imageHookCtx) { f.clock.add(10*time.Millisecond + time.Nanosecond) }, errBodyExpired)
		checkRet(bodyTestLimits(2*time.Hour, time.Hour), func(*imageHookCtx) { f.clock.add(time.Hour) }, errBodyRoundDeadline)
		checkRet(bodyTestLimits(2*time.Hour, time.Hour), func(*imageHookCtx) { f.clock.add(time.Hour + time.Nanosecond) }, errBodyExpired)
	}))
}

func TestBodyRequesterBackoff(t *testing.T) {
	t.Run("previous end across services", func(t *testing.T) {
		bg := context.Background()
		origin, existing := newBodyTestFixture(t, 0), newBodyTestFixture(t, 0, 0)
		end := origin.round(t, bodyTestLimits(), 0).End()
		requireReturned(t, lifecycleClose(origin.s), "close original service")
		cfg := BodyRoundConfig{SourceIDs: []string{existing.ids[1]}, Limits: bodyTestLimits(), PrevEnd: new(end)}
		existing.clock.cancelOnRead(func() { *cfg.PrevEnd = BodyRoundEnd{} })
		_, err := existing.s.BeginBodyRound(bg, cfg)
		requireEqual(t, err, errBodyBackoff, "existing peer on another service")
		fresh := newBodyTestFixture(t, 0)
		fresh.roundCtx(t, bg, BodyRoundConfig{SourceIDs: fresh.ids, Limits: cfg.Limits, PrevEnd: &end})
	})
	mono := time.Now()
	checkEndSample := func(name string, start, bad time.Time, expired bool) {
		t.Run(name, inImageBubble(func(t *testing.T) {
			f, bg := newBodyTestFixture(t, 0), context.Background()
			now, reads := start, 0
			f.s.cfg.Now = func() time.Time { reads++; return now }
			cfg := f.config(bodyTestLimits(), 0)
			ctx, cancel := context.WithCancel(bg)
			defer cancel()
			r, target := f.roundCtx(t, ctx, cfg), bodyTarget(1, false, 0)
			require(t, r.RequestBlock(bg, f.ids[0], target) == nil && r.RequestDiscovery(bg, f.ids[0], GetBlocksPayload{}) == nil, "initial block/discovery")
			now = bad
			if expired {
				clock := f.s.cfg.Now
				f.s.cfg.Now = func() time.Time {
					f.s.cfg.Now = clock
					f.addSession(t, "body-new:19111", "192.0.2.89:9", 0)
					return r.roundDeadline.Add(time.Nanosecond)
				}
				require(t, errors.Is(r.RequestBlock(bg, f.ids[0], target), errBodyPolicy) && !r.RetireDiscovery(f.ids[0]), "invalid terminal resample / discovery")
			}
			require(t, r.End() == (BodyRoundEnd{}) && errors.Is(r.RequestBlock(bg, f.ids[0], target), errBodyRoundClosed) && r.End() == (BodyRoundEnd{}) && f.currentAttempt(target.Hash) == nil && f.activeDiscovery(0) == nil, "unusable terminal sample / closed state")
			cancel()
			now = start.Add(time.Second)
			before := reads
			require(t, errors.Is(r.RequestDiscovery(bg, f.ids[0], GetBlocksPayload{}), context.Canceled) && reads == before, "canceled owner during clock recovery")
			now = start.Add(time.Minute)
			if expired {
				requireEqual(t, r.End(), BodyRoundEnd{}, "clock still before the observed expiry")
				now = r.roundDeadline.Add(time.Nanosecond)
			}
			end := r.End()
			requireEqual(t, end.EndTime(), now, "first valid cutoff")
			cfg.PrevEnd, now = &end, now.Add(cfg.Limits.RetryBackoff-time.Nanosecond)
			_, err := f.s.BeginBodyRound(bg, cfg)
			requireEqual(t, err, errBodyBackoff, "before recovered backoff")
			now = now.Add(time.Nanosecond)
			_, err = f.s.BeginBodyRound(bg, cfg)
			must(t, err, "exact recovered backoff")
			requireEqual(t, r.End(), end, "immutable recovered cutoff")
		}))
	}
	checkEndSample("zero wall sample", mono.Round(0), time.Time{}, false)
	checkEndSample("wall clock before admission", mono.Round(0), mono.Round(0).Add(-10*time.Second), false)
	checkEndSample("lost monotonic reading", mono, mono.Round(0), false)
	checkEndSample("clock rollback during expiry resample", mono.Round(0), mono.Round(0).Add(time.Second), true)
	checkEndSample("zero after expired observation", mono.Round(0), time.Time{}, true)
	checkEndSample("lost domain after expired observation", mono, mono.Round(0), true)
	for _, assigned := range []bool{false, true} {
		t.Run(fmt.Sprintf("last captured source lost/assigned=%t", assigned), inImageBubble(func(t *testing.T) {
			f, bg := newBodyTestFixture(t, 0, 0), context.Background()
			cfg := f.config(bodyTestLimits(), 0, 1)
			r := f.roundCtx(t, bg, cfg)
			f.s.unregisterPeer(f.peers[0])
			must(t, r.RequestDiscovery(bg, f.ids[1], GetBlocksPayload{}), "surviving source remains usable")
			require(t, r.RetireDiscovery(f.ids[1]), "retire surviving discovery")
			if assigned {
				must(t, r.RequestBlock(bg, f.ids[1], bodyTarget(1, false, 0)), "assignment on final source")
			}
			loss := f.clock.add(time.Millisecond)
			f.s.unregisterPeer(f.peers[1])
			f.clock.add(time.Millisecond)
			fresh := f.addSession(t, f.ids[1], "192.0.2.89:9", 0)
			cfg.SourceIDs, cfg.PrevEnd = []string{f.ids[fresh]}, new(r.End())
			next := f.roundCtx(t, bg, cfg)
			must(t, next.RequestBlock(bg, f.ids[fresh], bodyTarget(1, false, 0)), "replacement can immediately take the hash")
			requireEqual(t, cfg.PrevEnd.EndTime(), loss, "cutoff at final source loss")
		}))
	}
	t.Run("last captured source lost with invalid clock falls back on End", func(t *testing.T) {
		f := newBodyTestFixture(t, 0)
		r := f.round(t, bodyTestLimits(), 0)
		f.s.cfg.Now = func() time.Time { return time.Time{} }
		f.s.unregisterPeer(f.peers[0])
		f.s.cfg.Now = f.clock.Now
		later := f.clock.add(time.Second)
		requireEqual(t, r.End().EndTime(), later, "fallback End after invalid loss clock")
	})
	for _, lossOffset := range []time.Duration{30 * time.Second, 2 * time.Minute} {
		t.Run(fmt.Sprintf("End after closed unusable clock/%v", lossOffset), func(t *testing.T) {
			f, r, _ := newBodyHookRound(t)
			t0, now, step := f.clock.Now(), f.clock.Now(), 0
			f.s.cfg.Now = func() time.Time {
				if step++; step == 1 {
					bodyPeerSequence.Add(1)
					return t0.Add(time.Minute)
				}
				return map[bool]time.Time{true: {}, false: now}[step == 2]
			}
			requireEqual(t, r.End(), BodyRoundEnd{}, "unusable resample closes without token")
			now = t0.Add(lossOffset)
			f.s.unregisterPeer(f.peers[0])
			fresh := f.addSession(t, f.ids[0], "192.0.2.92:9", 0)
			now = t0.Add(3 * time.Minute)
			end := r.End()
			_, err := f.s.BeginBodyRound(context.Background(), BodyRoundConfig{SourceIDs: []string{f.ids[fresh]}, Limits: r.limits, PrevEnd: &end})
			require(t, end.EndTime().Equal(now) && errors.Is(err, errBodyBackoff), "end=%v err=%v", end.EndTime(), err)
		})
	}
	for _, op := range []string{"disconnect", "reclaim"} {
		for _, byCancel := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s observes end of round cancel=%t", op, byCancel), inImageBubble(func(t *testing.T) {
				f, bg := newBodyTestFixture(t, 0), context.Background()
				ctx, cancel := context.WithCancel(bg)
				defer cancel()
				cfg := f.config(bodyTestLimits(time.Hour, time.Second, time.Second), 0)
				var sibling *BodyRound
				if op == "disconnect" {
					f.addSession(t, "body-peer:19211", "192.0.2.61:9", 0)
					cfg.SourceIDs = f.ids
				}
				r := f.roundCtx(t, ctx, cfg)
				if op == "reclaim" {
					sibling = f.round(t, bodyTestLimits(time.Hour, time.Hour), 0)
				}
				target := bodyTarget(1, false, 0)
				must(t, r.RequestBlock(bg, f.ids[0], target), "initial assignment")
				if byCancel {
					f.clock.cancelOnRead(cancel)
				} else {
					f.clock.add(time.Second + time.Nanosecond)
				}
				if sibling != nil {
					must(t, sibling.RequestBlock(bg, f.ids[0], target), "reuse hash after previous round terminated")
				} else {
					f.s.unregisterPeer(f.peers[0])
					cfg.SourceIDs = f.ids[1:]
				}
				f.clock.add(cfg.Limits.RetryBackoff)
				cfg.PrevEnd = new(r.End())
				next := f.roundCtx(t, bg, cfg)
				if sibling == nil {
					must(t, next.RequestBlock(bg, f.ids[1], target), "reassign after disconnect")
				}
			}))
		}
	}
	for _, cancelRound := range []bool{false, true} {
		t.Run(fmt.Sprintf("later End after terminal observation cancel=%t", cancelRound), func(t *testing.T) {
			f, bg := newBodyTestFixture(t, 0), context.Background()
			ctx, cancel := context.WithCancel(bg)
			defer cancel()
			cfg := f.config(bodyTestLimits(time.Second, time.Second, time.Second), 0)
			r, want := f.roundCtx(t, ctx, cfg), errBodyRoundDeadline
			if cancelRound {
				cancel()
				want = context.Canceled
			} else {
				f.clock.add(time.Second + time.Nanosecond)
			}
			first := f.clock.add(time.Nanosecond)
			requireEqual(t, r.RequestBlock(ctx, f.ids[0], bodyTarget(1, false, 0)), want, "first terminal observation")
			f.s.cfg.Now = func() time.Time { return r.admissionTime }
			requireEqual(t, r.RequestDiscovery(bg, f.ids[0], GetBlocksPayload{}), want, "terminal round after clock rewind")
			f.s.cfg.Now = f.clock.Now
			f.clock.add(time.Second)
			requireEqual(t, r.RequestDiscovery(bg, f.ids[0], GetBlocksPayload{}), want, "repeated terminal observation")
			end := r.End()
			cfg.PrevEnd = &end
			_, err := f.s.BeginBodyRound(bg, cfg)
			must(t, err, "backoff from first terminal observation")
			require(t, end.EndTime().Equal(first) && r.End() == end, "terminal time / immutable token")
		})
	}
	f := newBodyTestFixture(t, 0, 0, 0)
	t0, round, roundB := f.clock.Now(), f.round(t, bodyTestLimits(10*time.Second, time.Hour, 5*time.Second), 0, 1), f.round(t, bodyTestLimits(10*time.Second, time.Hour, 5*time.Second), 2)
	releases := []func() error{f.holdWrite(t, 0), f.holdWrite(t, 1), f.holdWrite(t, 2)}
	parkedBlk, parkedDisc := f.goBlock(round, context.Background(), 0, bodyTarget(1, false, 0)), f.goDiscovery(round, context.Background(), 1, GetBlocksPayload{})
	otherBlk, otherDisc := f.goBlock(roundB, context.Background(), 2, bodyTarget(2, false, 0)), f.goDiscovery(roundB, context.Background(), 2, GetBlocksPayload{})
	imageSpin(t, func() bool {
		return f.currentAttempt(bodyHash(1)) != nil && f.activeDiscovery(1) != nil && f.currentAttempt(bodyHash(2)) != nil && f.activeDiscovery(2) != nil
	}, "parked attempts")
	f.clock.set(t0.Add(2 * time.Second))
	end1, otherEnd := round.End(), f.round(t, bodyTestLimits(10*time.Second, time.Hour, 5*time.Second), 0).End()
	require(t, end1.EndTime().Equal(t0.Add(2*time.Second)) && end1.RetryBackoff() == 5*time.Second && otherEnd != end1 && f.currentAttempt(bodyHash(2)) != nil && f.activeDiscovery(2) != nil, "End result or sibling disturbance")
	for _, rel := range releases {
		must(t, rel(), "release")
	}
	require(t, errors.Is(awaitImageResult(t, parkedBlk, "parked block"), errBodyRoundClosed) && errors.Is(awaitImageResult(t, parkedDisc, "parked discovery"), errBodyRoundClosed) && awaitImageResult(t, otherBlk, "roundB block") == nil && awaitImageResult(t, otherDisc, "roundB disc") == nil, "parked/roundB finish")
	f.clock.set(t0.Add(4 * time.Second))
	reads, end2 := f.clock.readCount(), round.End()
	require(t, end1 == end2 && f.clock.readCount() == reads && f.requireUsage(t, round, 0, bodyUsage(1, 0, 1, 0, 0), bodyUsage(1, 0, 1, 1, 0), "after End"), "repeat End / usage")
	unclosedRound := f.round(t, bodyTestLimits(), 0)
	requireReturned(t, lifecycleClose(f.s), "Close")
	require(t, round.End() == end1, "repeat End post-Close returns cached BodyRoundEnd")
	reads = f.clock.readCount()
	require(t, unclosedRound.End() == (BodyRoundEnd{}) && f.clock.readCount() == reads, "first End post-Close returns zero without clock")
	t.Run("backoff bypass and refusal matrix", func(t *testing.T) {
		f, limits := newBodyTestFixture(t, 0, 0), bodyTestLimits(10*time.Second, time.Hour, 5*time.Second)
		reqPrev := func(at time.Duration, prev *BodyRoundEnd, lim BodyLimits, prog bool, src ...int) (*BodyRound, error) {
			f.clock.set(prev.EndTime().Add(at))
			cfg := f.config(lim, src...)
			cfg.PrevEnd, cfg.DurableProgress = prev, prog
			return f.s.BeginBodyRound(context.Background(), cfg)
		}
		reqPrevOK := func(at time.Duration, prev *BodyRoundEnd, lim BodyLimits, src ...int) *BodyRound {
			r, err := reqPrev(at, prev, lim, false, src...)
			must(t, err, "backoff pass")
			return r
		}
		end := f.round(t, limits, 0).End()
		checkRetry := func(name string, at time.Duration, sources []int, progress bool, want error) {
			got, err := reqPrev(at, &end, limits, progress, sources...)
			require(t, errors.Is(err, want) && (got != nil) == (want == nil) && (!errors.Is(want, errBodyBackoff) || f.peers[1].bodySession == nil), "%s: got=%v err=%v", name, got != nil, err)
		}
		checkRetry("DurableProgress bypasses backoff", time.Second, []int{0}, true, nil)
		checkRetry("live sibling at End still gated", time.Second, []int{1}, false, errBodyBackoff)
		checkRetry("live pair at End still gated", time.Second, []int{0, 1}, false, errBodyBackoff)
		checkRetry("before backoff unchanged source refuses", 5*time.Second-time.Nanosecond, []int{0}, false, errBodyBackoff)
		checkRetry("exact backoff admits", 5*time.Second, []int{0, 1}, false, nil)
		longEnd, shortLim := f.round(t, limits, 0).End(), bodyTestLimits(10*time.Second, time.Hour, time.Second)
		_, errLong := reqPrev(2*time.Second, &longEnd, shortLim, false, 0)
		requireEqual(t, errLong, errBodyBackoff, "config RetryBackoff overrode PrevEnd backoff")
		reqPrevOK(5*time.Second, &longEnd, shortLim, 0)
		curEnd := f.round(t, limits, 0).End()
		for i := range 6 {
			_, err := reqPrev(time.Second, &curEnd, limits, false, i%2)
			requireEqual(t, err, errBodyBackoff, fmt.Sprintf("alternating %d blocked", i))
			curEnd = reqPrevOK(5*time.Second, &curEnd, limits, i%2).End()
		}
		reqPrevOK(time.Second, &curEnd, limits, f.addSession(t, "body-new:19219", "192.0.2.79:9", 0))
		reqPrevOK(time.Second, &curEnd, limits, f.addSession(t, f.ids[1], "192.0.2.80:9", 0))
		hookIdx, rHook := 0, f.round(t, limits, 0)
		beforeRegistration := f.clock.Now()
		f.clock.onNextRead(func(now time.Time) time.Time {
			hookIdx, f.clock.onRead = f.addSession(t, "body-hook:19218", "192.0.2.78:9", 0), func(next time.Time) time.Time { return next.Add(time.Nanosecond) }
			return now
		})
		hookEnd := rHook.End()
		_, cutoffErr := reqPrev(limits.RetryBackoff-time.Nanosecond, &hookEnd, limits, false, hookIdx)
		require(t, errors.Is(cutoffErr, errBodyBackoff) && hookEnd.EndTime().Equal(beforeRegistration.Add(time.Nanosecond)) && hookEnd != curEnd && rHook.End() == hookEnd && reqPrevOK(limits.RetryBackoff-time.Nanosecond, &hookEnd, limits, f.addSession(t, "body-after:19217", "192.0.2.77:9", 0)) != nil, "hookEnd backoff/cutoff mismatch: err=%v", cutoffErr)
		rRetire := f.round(t, limits, 0)
		beforeRetire, ovIdx := f.clock.Now(), 0
		f.clock.onNextRead(func(now time.Time) time.Time {
			ovIdx = f.addSession(t, "body-ov:19220", "192.0.2.81:9", 0)
			return now.Add(time.Nanosecond)
		})
		f.s.retireBodyPeer(f.peers[0])
		ovEnd := rRetire.End()
		_, ovErr := reqPrev(limits.RetryBackoff-time.Nanosecond, &ovEnd, limits, false, ovIdx)
		require(t, ovEnd.EndTime().Equal(beforeRetire.Add(time.Nanosecond)) && errors.Is(ovErr, errBodyBackoff), "overlapping peer absorbed into retirement cutoff: err=%v", ovErr)
		pIdx := f.addSession(t, "body-loss:19221", "192.0.2.82:9", 0)
		f.peers[pIdx].conn = &bodyTrackedConn{Conn: f.conns[pIdx]}
		ctx2, cancel2 := context.WithCancel(context.Background())
		defer cancel2()
		rLoss, r2 := f.round(t, limits, pIdx), f.roundCtx(t, ctx2, f.config(limits, 1))
		must(t, r2.RequestDiscovery(ctx2, f.ids[1], GetBlocksPayload{}), "seed r2")
		stale := f.s.sampleBodyCutoff()
		tLoss, qIdx := f.clock.add(time.Second), f.addSession(t, "body-q:19222", "192.0.2.83:9", 0)
		cancel2()
		must(t, f.peers[pIdx].conn.Close(), "close tracked source")
		require(t, !bodyReqVal(f.s, func(*bodyRequester) bool { return f.s.retireEndedBodyLocked(stale) }), "sweep retired closed transport")
		lossEnd, r2End := rLoss.End(), r2.End()
		_, qErr := reqPrev(limits.RetryBackoff-time.Nanosecond, &lossEnd, limits, false, qIdx)
		_, r2Err := reqPrev(limits.RetryBackoff-time.Nanosecond, &r2End, limits, false, qIdx)
		afterIdx := f.addSession(t, f.ids[pIdx], "192.0.2.84:9", 0)
		require(t, lossEnd.EndTime().Equal(tLoss) && r2End.EndTime().Equal(tLoss) && errors.Is(qErr, errBodyBackoff) && errors.Is(r2Err, errBodyBackoff) && reqPrevOK(limits.RetryBackoff-time.Nanosecond, &lossEnd, limits, afterIdx) != nil, "stale sweep cutoff bypassed backoff: end=%v r2=%v err=%v/%v", lossEnd.EndTime(), r2End.EndTime(), qErr, r2Err)
		cSweep, cancelSweep := context.WithCancel(context.Background())
		cAdm, cancelAdm := context.WithCancel(context.Background())
		defer func() { cancelSweep(); cancelAdm() }()
		rSweep, rAdm := f.roundCtx(t, cSweep, f.config(limits, 1)), f.roundCtx(t, cAdm, f.config(limits, 1))
		must(t, rSweep.RequestDiscovery(cSweep, f.ids[1], GetBlocksPayload{}), "seed canceled sweep")
		staleCanc := f.s.sampleBodyCutoff()
		tCanc, preCancIdx := f.clock.add(time.Second), f.addSession(t, f.ids[pIdx], "192.0.2.85:9", 0)
		cancelAdm()
		admRes := bodyReqVal(f.s, func(*bodyRequester) bodyEndReason {
			cancelSweep()
			require(t, !f.s.retireEndedBodyLocked(staleCanc), "canceled sweep must resample cutoff")
			return rAdm.admissionRefusalLocked(context.Background(), context.Background().Done(), true, f.peers[1].bodySession, staleCanc)
		})
		swEnd, admEnd := rSweep.End(), rAdm.End()
		_, swErr := reqPrev(limits.RetryBackoff-time.Nanosecond, &swEnd, limits, false, preCancIdx)
		_, admErr := reqPrev(limits.RetryBackoff-time.Nanosecond, &admEnd, limits, false, preCancIdx)
		postCancIdx := f.addSession(t, f.ids[pIdx], "192.0.2.86:9", 0)
		require(t, admRes.active() && swEnd.EndTime().Equal(tCanc) && admEnd.EndTime().Equal(tCanc) && errors.Is(swErr, errBodyBackoff) && errors.Is(admErr, errBodyBackoff) && reqPrevOK(limits.RetryBackoff-time.Nanosecond, &swEnd, limits, postCancIdx) != nil && reqPrevOK(limits.RetryBackoff-time.Nanosecond, &admEnd, limits, postCancIdx) != nil, "stale cancel cutoff bypassed backoff: sw=%v adm=%v err=%v/%v", swEnd.EndTime(), admEnd.EndTime(), swErr, admErr)
		f.requireFault(t, 0, 0, "", "retry backoff refusals leave ban score zero")
	})
}

func TestBodyRequesterPolicyAndSources(t *testing.T) {
	maxWall, f := time.Unix(imageMaxWall, 999999999), newBodyTestFixture(t, 0, 0)
	t0 := f.clock.Now()
	checkCfg := func(name string, ctx context.Context, mutate func(*BodyRoundConfig), want error) {
		cfg, reads := f.config(bodyTestLimits(), 0, 1), f.clock.readCount()
		mutate(&cfg)
		r, err := f.s.BeginBodyRound(ctx, cfg)
		require(t, errors.Is(err, want) && r == nil && ((!errors.Is(want, errBodySourceSet) && !errors.Is(want, errBodyNilContext)) || f.clock.readCount() == reads), "%s: got r=%v err=%v", name, r, err)
	}
	checkCfg("nil context", nil, func(*BodyRoundConfig) {}, errBodyNilContext)
	checkCfg("zero AttemptLifetime", context.Background(), func(c *BodyRoundConfig) { c.Limits.AttemptLifetime = 0 }, errBodyPolicy)
	checkCfg("negative AttemptLifetime", context.Background(), func(c *BodyRoundConfig) { c.Limits.AttemptLifetime = -time.Nanosecond }, errBodyPolicy)
	checkCfg("zero RoundLifetime", context.Background(), func(c *BodyRoundConfig) { c.Limits.RoundLifetime = 0 }, errBodyPolicy)
	checkCfg("negative RoundLifetime", context.Background(), func(c *BodyRoundConfig) { c.Limits.RoundLifetime = -time.Second }, errBodyPolicy)
	checkCfg("zero RetryBackoff", context.Background(), func(c *BodyRoundConfig) { c.Limits.RetryBackoff = 0 }, errBodyPolicy)
	checkCfg("negative RetryBackoff", context.Background(), func(c *BodyRoundConfig) { c.Limits.RetryBackoff = -time.Nanosecond }, errBodyPolicy)
	checkCfg("zero-value PrevEnd refuses even with DurableProgress", context.Background(), func(c *BodyRoundConfig) { c.PrevEnd, c.DurableProgress = &BodyRoundEnd{}, true }, errBodyPolicy)
	checkCfg("zero PrevEnd time with positive backoff", context.Background(), func(c *BodyRoundConfig) { c.PrevEnd = &BodyRoundEnd{retryBackoff: time.Second} }, errBodyPolicy)
	checkCfg("zero PrevEnd backoff refuses", context.Background(), func(c *BodyRoundConfig) { c.PrevEnd = &BodyRoundEnd{endTime: t0} }, errBodyPolicy)
	checkCfg("negative PrevEnd backoff refuses", context.Background(), func(c *BodyRoundConfig) { c.PrevEnd = &BodyRoundEnd{endTime: t0, retryBackoff: -time.Nanosecond} }, errBodyPolicy)
	checkCfg("PrevEnd backoff sum overflow", context.Background(), func(c *BodyRoundConfig) { c.PrevEnd = &BodyRoundEnd{endTime: maxWall, retryBackoff: time.Nanosecond} }, errBodyPolicy)
	checkCfg("PrevEnd clock-domain mismatch", context.Background(), func(c *BodyRoundConfig) { c.PrevEnd = &BodyRoundEnd{endTime: time.Now(), retryBackoff: time.Second} }, errBodyPolicy)
	checkCfg("nil SourceIDs", context.Background(), func(c *BodyRoundConfig) { c.SourceIDs = nil }, errBodySourceSet)
	checkCfg("empty SourceIDs", context.Background(), func(c *BodyRoundConfig) { c.SourceIDs = []string{} }, errBodySourceSet)
	checkCfg("unknown SourceID", context.Background(), func(c *BodyRoundConfig) { c.SourceIDs = []string{"absent:1"} }, errBodySourceSet)
	checkCfg("duplicate SourceID", context.Background(), func(c *BodyRoundConfig) { c.SourceIDs = []string{f.ids[0], f.ids[0]} }, errBodySourceSet)
	checkCfg("logical and alias pair", context.Background(), func(c *BodyRoundConfig) { c.SourceIDs = []string{f.ids[0], "192.0.2.60:9"} }, errBodySourceSet)
	checkCfg("more IDs than live peer entries", context.Background(), func(c *BodyRoundConfig) { c.SourceIDs = make([]string, 5) }, errBodySourceSet)
	for i := range reflect.TypeFor[BodyUnits]().NumField() {
		for _, global := range []bool{false, true} {
			checkCfg(fmt.Sprintf("zero unit %d global=%v", i, global), context.Background(), func(c *BodyRoundConfig) {
				reflect.ValueOf(map[bool]*BodyUnits{true: &c.Limits.Global, false: &c.Limits.PerPeer}[global]).Elem().Field(i).SetUint(0)
			}, errBodyPolicy)
		}
	}
	f.s.retireBodyPeer(f.peers[1])
	retired := f.config(bodyTestLimits(), 1)
	var refused error
	allocs := testing.AllocsPerRun(1, func() { _, refused = f.s.BeginBodyRound(context.Background(), retired) })
	require(t, errors.Is(refused, errBodySourceSet) && allocs == 0.0, "retired peer: err=%v allocs=%v", refused, allocs)
	late := newBodyTestFixture(t, 0)
	late.clock.set(maxWall.Add(-2 * time.Hour))
	badD := late.round(t, bodyTestLimits(time.Hour+time.Nanosecond, 2*time.Hour), 0)
	late.clock.set(maxWall.Add(-time.Hour))
	require(t, errors.Is(late.tryRound(bodyTestLimits(time.Hour, time.Hour+time.Nanosecond), 0), errBodyPolicy) && errors.Is(late.tryRound(bodyTestLimits(time.Hour+time.Nanosecond, time.Hour), 0), errBodyPolicy) && errors.Is(badD.RequestBlock(context.Background(), late.ids[0], bodyTarget(1, false, 0)), errBodyPolicy) && errors.Is(badD.RequestDiscovery(context.Background(), late.ids[0], GetBlocksPayload{}), errBodyPolicy), "overflowing lifetimes/D")
	late.s.cfg.Now = time.Now
	late.requireRefusedBlock(t, badD, context.Background(), 0, bodyTarget(1, false, 0), errBodyPolicy)
	buf, kept, shared := func() (weak.Pointer[byte], *BodyRound, bool) {
		big := f.ids[0] + strings.Repeat("z", 16<<20)
		sid := big[:len(f.ids[0])]
		r, same := f.roundCtx(t, context.Background(), BodyRoundConfig{SourceIDs: []string{sid}, Limits: bodyTestLimits()}), false
		for k := range r.sources {
			same = same || unsafe.StringData(k) == unsafe.StringData(sid)
		}
		return weak.Make(unsafe.StringData(big)), r, same
	}()
	runtime.GC()
	require(t, !shared && buf.Value() == nil, "source ID cloned without retaining backing slice")
	runtime.KeepAlive(kept)
}

func TestBodyRequesterAdmissionRefusals(t *testing.T) {
	t.Run("local frame cap preserves the peer and round budget", func(t *testing.T) {
		f, bg, limits := newBodyTestFixture(t, 0), context.Background(), bodyTestLimits()
		f.s.cfg.PeerRuntimeConfig.MaxMessageSize, limits.Global.LocatorDiscoveries = 98, 1
		r := f.round(t, limits, 0)
		requireEqual(t, r.RequestDiscovery(bg, f.ids[0], GetBlocksPayload{LocatorHashes: make([][32]byte, 3)}), errBodyRequestDomain, "over-cap discovery")
		must(t, r.RequestBlock(bg, f.ids[0], bodyTarget(1, false, 0)), "block on same peer")
		must(t, r.RequestDiscovery(bg, f.ids[0], GetBlocksPayload{LocatorHashes: make([][32]byte, 2)}), "exact-fit discovery")
	})
	t.Run("duplicate hash, duplicate discovery, tried pair, and domain refusals", inImageBubble(func(t *testing.T) {
		f, limits := newBodyTestFixture(t, 0, 0), bodyTestLimits(50*time.Millisecond, time.Hour)
		limits.PerPeer.PendingNetworkBytes, limits.Global.PendingNetworkBytes = 4<<20, 4<<20
		r1, r2, stall := f.round(t, limits, 0, 1), f.round(t, limits, 0, 1), f.wires[0].armStallAfter(0)
		done := f.goBlock(r1, context.Background(), 0, bodyTarget(1, false, 0))
		requireChannelClosed(t, stall.entered, "stalled hash 1")
		require(t, f.requireRefusedBlock(t, r1, context.Background(), 1, bodyTarget(1, false, 0), errBodyAssignmentCurrent) && f.requireRefusedBlock(t, r2, context.Background(), 1, bodyTarget(1, false, 0), errBodyAssignmentCurrent), "current hash refused")
		stall.release <- nil
		require(t, awaitImageResult(t, done, "hash 1 write") == nil && r1.RequestDiscovery(context.Background(), f.ids[1], GetBlocksPayload{}) == nil && errors.Is(r1.RequestDiscovery(context.Background(), f.ids[1], GetBlocksPayload{}), errBodyDiscoveryCurrent) && errors.Is(r2.RequestDiscovery(context.Background(), f.ids[1], GetBlocksPayload{}), errBodyDiscoveryCurrent) && r1.RetireDiscovery(f.ids[1]), "hash 1 / discovery")
		f.clock.add(50*time.Millisecond + time.Nanosecond)
		require(t, f.requireRefusedBlock(t, r1, context.Background(), 0, bodyTarget(1, false, 0), errBodyAttempted, 1, 1, 0) && r1.RequestBlock(context.Background(), f.ids[1], bodyTarget(1, false, 0)) == nil, "attempted/reassign hash 1")
		reads := f.clock.readCount()
		require(t, errors.Is(r1.RequestDiscovery(context.Background(), f.ids[0], GetBlocksPayload{LocatorHashes: make([][32]byte, 65536)}), errBodyRequestDomain) && f.clock.readCount() == reads && r1.RequestDiscovery(context.Background(), f.ids[0], GetBlocksPayload{LocatorHashes: make([][32]byte, 65535)}) == nil && len(f.wires[0].bytes()) == 33+wireHeaderSize+wireHeaderSize+2097154, "locators domain/frame")
		for _, global := range []bool{false, true} {
			fMax, lMax := newBodyTestFixture(t, 0), bodyTestLimits()
			map[bool]*BodyUnits{true: &lMax.Global, false: &lMax.PerPeer}[global].PendingNetworkBytes = math.MaxUint64
			rMax := fMax.round(t, lMax, 0)
			used := map[bool]*bodyUnitVector{true: &rMax.global, false: new(bodyUnitVector)}[global]
			if !global {
				rMax.perPeer[fMax.peers[0].bodySession] = used
			}
			used[unitBodyPendingNetworkBytes] = math.MaxUint64 - 32
			fMax.requireRefusedBlock(t, rMax, context.Background(), 0, bodyTarget(1, false, 0), errBodyLimit)
			used[unitBodyPendingNetworkBytes] = math.MaxUint64 - 33
			must(t, rMax.RequestBlock(context.Background(), fMax.ids[0], bodyTarget(2, false, 0)), "max uint64 exact fit")
		}
	}))
	checkLimit := func(name string, set func(*BodyUnits), setup int, disc bool, arg byte) {
		for _, global := range []bool{false, true} {
			f, limits := newBodyTestFixture(t, 0, 0), bodyTestLimits(5*time.Millisecond)
			set(map[bool]*BodyUnits{true: &limits.Global, false: &limits.PerPeer}[global])
			round := f.round(t, limits, 0, 1)
			if setup != 0 {
				must(t, f.reqOp(round, context.Background(), 0, setup == 3, 0, bodyTarget(1, false, 0)), "first")
			}
			switch setup {
			case 3:
				require(t, round.RetireDiscovery(f.ids[0]), "retire discovery")
			case 2:
				f.clock.add(5*time.Millisecond + time.Nanosecond)
			}
			requireEqual(t, f.reqOp(round, context.Background(), map[bool]int{true: 1}[global && setup != 0], disc, int(arg), bodyTarget(arg, false, 0)), errBodyLimit, name)
		}
	}
	checkLimit("CurrentAssignments", func(u *BodyUnits) { u.CurrentAssignments = 1 }, 1, false, 2)
	checkLimit("SourceAttempts non-replenishable", func(u *BodyUnits) { u.SourceAttempts = 1 }, 2, false, 2)
	checkLimit("PendingDistinctHashes non-replenishable", func(u *BodyUnits) { u.PendingDistinctHashes = 1 }, 2, false, 2)
	checkLimit("LocatorDiscoveries non-replenishable", func(u *BodyUnits) { u.LocatorDiscoveries = 1 }, 3, true, 0)
	checkLimit("PendingNetworkBytes 33B getdata", func(u *BodyUnits) { u.PendingNetworkBytes = 32 }, 0, false, 1)
	checkLimit("PendingNetworkBytes 66B getblocks", func(u *BodyUnits) { u.PendingNetworkBytes = 65 }, 0, true, 1)
	f, limits := newBodyTestFixture(t, 0, 0), bodyTestLimits(50*time.Millisecond)
	limits.Global.PendingDistinctHashes = 1
	round := f.round(t, limits, 0, 1)
	must(t, round.RequestBlock(context.Background(), f.ids[0], bodyTarget(1, false, 0)), "hash 1 on peer 0")
	f.clock.add(50*time.Millisecond + time.Nanosecond)
	require(t, round.RequestBlock(context.Background(), f.ids[1], bodyTarget(1, false, 0)) == nil && f.requireUsage(t, round, 1, bodyUsage(1, 1, 1, 0, 0), bodyUsage(1, 1, 2, 0, 0), "global distinct hashes counts once") && f.requireRefusedBlock(t, round, context.Background(), 0, bodyTarget(2, false, 0), errBodyLimit), "global distinct hashes")
	f2, l2 := newBodyTestFixture(t, 0, 0, 0), bodyTestLimits(50*time.Millisecond)
	l2.PerPeer.SourceAttempts, l2.Global.SourceAttempts = 1, 2
	r2 := f2.round(t, l2, 0, 1, 2)
	require(t, r2.RequestBlock(context.Background(), f2.ids[0], bodyTarget(1, false, 0)) == nil && f2.requireRefusedBlock(t, r2, context.Background(), 0, bodyTarget(2, false, 0), errBodyLimit) && r2.RequestBlock(context.Background(), f2.ids[1], bodyTarget(2, false, 0)) == nil && f2.requireRefusedBlock(t, r2, context.Background(), 2, bodyTarget(3, false, 0), errBodyLimit), "PerPeer=1 Global=2")
	t.Run("limit refusal with unrelated owners", func(t *testing.T) {
		for _, n := range []int{0, 1, 50} {
			for _, expired := range []bool{false, true} {
				t.Run(fmt.Sprintf("owners=%d/expired=%t", n, expired), func(t *testing.T) {
					bg, tgt := context.Background(), bodyTarget(3, false, 0)
					var refuse [2]func() error
					var verify [2]func()
					for i := range refuse {
						f, lim := newBodyTestFixture(t, 0, 0), bodyTestLimits(10_000*time.Hour, 10_000*time.Hour)
						lim.PerPeer.CurrentAssignments, lim.Global.CurrentAssignments = 1, 1
						r := f.round(t, lim, 0)
						must(t, r.RequestBlock(bg, f.ids[0], bodyTarget(1, false, 0)), "fill peer")
						seedBodyRefusalOwners(t, f.s, f.config(bodyTestLimits(10*time.Second, lim.RoundLifetime), 1), n)
						before, wireBefore := f.owners(r, 0), len(f.wires[0].bytes())
						requireEqual(t, before.current, n+1, "initial assignments")
						if expired {
							f.clock.add(10*time.Second + time.Nanosecond)
							before.current -= n
						}
						if n == 0 {
							f.clock.onNextRead(func(at time.Time) time.Time { bodyPeerSequence.Add(1); return at })
						}
						refuse[i], verify[i] = func() error { return r.RequestBlock(bg, f.ids[0], tgt) }, func() {
							require(t, f.owners(r, 0) == before && len(f.wires[0].bytes()) == wireBefore, "refusal mutated owners or wire")
						}
					}
					var results [2]error
					var i int
					// The warm-up and measured call each see a fresh set of owners.
					allocs := testing.AllocsPerRun(1, func() {
						results[i] = refuse[i]()
						i++
					})
					for i, err := range results {
						requireEqual(t, err, errBodyLimit, "capacity refusal")
						verify[i]()
					}
					requireEqual(t, allocs, 0.0, "allocations on capacity refusal")
				})
			}
		}
	})
}

func mustTB(t testing.TB, err error, label string) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", label, err)
	}
}

func seedBodyRefusalOwners(t testing.TB, s *Service, cfg BodyRoundConfig, n int) {
	t.Helper()
	ctx := context.Background()
	r, err := s.BeginBodyRound(ctx, cfg)
	mustTB(t, err, "seed round")
	for i := range n {
		target := BodyTarget{Hash: [32]byte{2, byte(i + 1)}}
		mustTB(t, r.RequestBlock(ctx, cfg.SourceIDs[0], target), fmt.Sprintf("seed block %d", i))
		timerStopped := bodyReqVal(s, func(r *bodyRequester) bool {
			inst := r.current[target.Hash]
			return inst != nil && inst.timer.Stop()
		})
		if !timerStopped {
			t.Fatalf("seed block %d did not retain an armed timer", i)
		}
	}
}

func BenchmarkBodyRequesterExpiredRefusal(b *testing.B) {
	for _, n := range []int{1, 50} {
		b.Run(fmt.Sprintf("owners=%d", n), func(b *testing.B) {
			ctx, epoch := context.Background(), time.Unix(1_800_000_000, 0)
			var elapsed atomic.Int64
			wire, s := &scriptedConn{}, &Service{bodyRequester: newBodyRequester()}
			s.cfg.Now, s.cfg.PeerRuntimeConfig.MaxMessageSize = func() time.Time { return epoch.Add(time.Duration(elapsed.Load())) }, 1024
			s.peers = map[string]*peer{"full": {service: s, conn: bodyNoWriteDeadlineConn{wire}}, "seed": {service: s, conn: bodyNoWriteDeadlineConn{wire}}}
			b.Cleanup(s.finishBodyRequester)
			const lifetime, seedLifetime = 100 * 365 * 24 * time.Hour, time.Minute
			limits := bodyTestLimits(lifetime, lifetime)
			limits.PerPeer.CurrentAssignments, limits.Global.CurrentAssignments = 1, 1
			r, err := s.BeginBodyRound(ctx, BodyRoundConfig{SourceIDs: []string{"full"}, Limits: limits})
			mustTB(b, err, "begin round")
			mustTB(b, r.RequestBlock(ctx, "full", bodyTarget(1, false, 0)), "seed full")
			seed, target := BodyRoundConfig{SourceIDs: []string{"seed"}, Limits: bodyTestLimits(seedLifetime, lifetime)}, bodyTarget(3, false, 0)
			b.ReportAllocs()
			for b.Loop() {
				b.StopTimer()
				seedBodyRefusalOwners(b, s, seed, n)
				elapsed.Add(int64(seedLifetime + time.Nanosecond))
				wire.Reset()
				if current := bodyReqVal(s, func(r *bodyRequester) int { return len(r.current) }); current != n+1 {
					b.Fatalf("assignments before expired-owner refusal: got %d, want %d", current, n+1)
				}
				b.StartTimer()
				if err := r.RequestBlock(ctx, "full", target); !errors.Is(err, errBodyLimit) {
					b.Fatalf("expired-owner refusal: got %v", err)
				}
			}
			if current := bodyReqVal(s, func(r *bodyRequester) int { return len(r.current) }); current != 1 {
				b.Fatalf("expired assignments retained: current=%d", current)
			}
		})
	}
}

func TestBodyRequesterDeadlines(t *testing.T) {
	for _, mode := range []string{"expire=false", "expire=true", "owner loses terminal clock"} {
		t.Run("reassignment after terminal sample/"+mode, inImageBubble(func(t *testing.T) {
			bg, f := context.Background(), newBodyTestFixture(t, 0, 0)
			a := f.round(t, bodyTestLimits(time.Hour, time.Second), 0)
			ctx, cancel := context.WithCancel(bg)
			defer cancel()
			owner := bg
			if mode == "owner loses terminal clock" {
				owner = ctx
			}
			b := f.roundCtx(t, owner, f.config(bodyTestLimits(time.Hour, 3*time.Second), 1))
			if mode == "owner loses terminal clock" {
				must(t, b.RequestDiscovery(bg, f.ids[1], GetBlocksPayload{}), "initial discovery")
			}
			target := bodyTarget(1, false, 0)
			must(t, a.RequestBlock(bg, f.ids[0], target), "initial assignment")
			f.clock.add(2 * time.Second)
			f.clock.onNextRead(func(now time.Time) time.Time {
				f.addSession(t, "body-new:19111", "192.0.2.89:9", 0)
				f.clock.onRead = func(next time.Time) time.Time {
					if mode == "expire=true" {
						return b.roundDeadline
					}
					cancel()
					if mode == "owner loses terminal clock" {
						f.s.cfg.Now = func() time.Time { f.s.cfg.Now = f.clock.Now; return time.Time{} }
					}
					return next
				}
				return now
			})
			err := b.RequestBlock(ctx, f.ids[1], target)
			if mode == "expire=true" {
				require(t, errors.Is(err, errBodyRoundDeadline) && errors.Is(b.RequestBlock(bg, f.ids[1], target), errBodyRoundDeadline) && f.owners(b, 1).attempted == 0 && len(f.wires[1].bytes()) == 0, "reassignment/cutoff mismatch: %v", err)
				return
			}
			requireEqual(t, err, context.Canceled, "canceled reassignment")
			if mode == "owner loses terminal clock" {
				later := f.clock.add(time.Second)
				requireEqual(t, b.End().EndTime(), later, "only explicit End recovers a closed round")
				return
			}
			require(t, b.RequestBlock(bg, f.ids[1], target) == nil && len(f.wires[1].bytes()) == wireHeaderSize+33, "same pair after refusal")
		}))
	}
	for _, invalidRead := range []int{1, 2, 3} {
		t.Run(fmt.Sprintf("zero clock read %d", invalidRead), inImageBubble(func(t *testing.T) {
			f, bg := newBodyTestFixture(t, 0), context.Background()
			f.clock.now = time.Time{}.Add(-2 * time.Hour)
			reads := 0
			f.s.cfg.Now = func() time.Time {
				reads++
				if reads == invalidRead {
					return time.Time{}
				}
				return f.clock.Now()
			}
			cfg, target := f.config(bodyTestLimits(), 0), bodyTarget(1, false, 0)
			r, err := f.s.BeginBodyRound(bg, cfg)
			if invalidRead == 1 {
				requireEqual(t, err, errBodyPolicy, "round admission")
				r = f.roundCtx(t, bg, cfg)
			} else {
				must(t, err, "round")
				requireEqual(t, r.RequestBlock(bg, f.ids[0], target), errBodyPolicy, "invalid request sample")
			}
			requireEqual(t, len(f.wires[0].bytes()), 0, "wire after zero sample")
			var want error
			if invalidRead == 3 {
				want = errBodyAttempted
			}
			requireEqual(t, r.RequestBlock(bg, f.ids[0], target), want, "retry on same session")
			must(t, r.RequestDiscovery(bg, f.ids[0], GetBlocksPayload{}), "discovery after clock recovery")
		}))
	}
	t.Run("RD cutoffs and sweep of current and discovery", inImageBubble(func(t *testing.T) {
		f := newBodyTestFixture(t, 0, 0)
		t0, round := f.clock.Now(), f.round(t, bodyTestLimits(10*time.Second, 20*time.Second), 0, 1)
		f.clock.set(t0.Add(15 * time.Second))
		require(t, round.RequestBlock(context.Background(), f.ids[0], bodyTarget(1, false, 0)) == nil && f.currentAttempt(bodyHash(1)).deadline.Equal(t0.Add(20*time.Second)) && round.RequestDiscovery(context.Background(), f.ids[1], GetBlocksPayload{}) == nil && f.activeDiscovery(1).deadline.Equal(t0.Add(20*time.Second)), "admit/discovery D caps at RD")
		f.clock.set(t0.Add(20*time.Second - time.Nanosecond))
		must(t, round.RequestBlock(context.Background(), f.ids[1], bodyTarget(2, false, 0)), "admit at RD-1ns")
		f.clock.set(t0.Add(20 * time.Second))
		require(t, f.requireRefusedBlock(t, round, context.Background(), 0, bodyTarget(3, false, 0), errBodyRoundDeadline) && errors.Is(round.RequestDiscovery(context.Background(), f.ids[0], GetBlocksPayload{}), errBodyRoundDeadline), "at round deadline")
		f.clock.set(t0.Add(20*time.Second + time.Nanosecond))
		require(t, f.requireRefusedBlock(t, round, context.Background(), 0, bodyTarget(3, false, 0), errBodyRoundDeadline, 1, 2, 1) && f.owners(round, 0).current == 0 && f.owners(round, 0).discoveries == 0, "expired owners swept")
	}))
	t.Run("preWriteEnd parked on writeMu and exact D write", func(t *testing.T) {
		for _, tc := range []struct {
			name                string
			lifetime, advance   time.Duration
			cancel, wantBytes   int // 1=req ctx, 2=round ctx
			discovery, postLock bool
			wantErr             error
		}{
			{"now equals D writes normally", 10 * time.Second, 10 * time.Second, 0, 33 + wireHeaderSize, false, false, nil},
			{"D plus 1ns stops block write", 10 * time.Second, 10*time.Second + time.Nanosecond, 0, 0, false, false, errBodyExpired},
			{"D before RD past RD+1ns prefers expired", 10 * time.Second, time.Hour + time.Nanosecond, 0, 0, false, false, errBodyExpired},
			{"post-TryLock D plus 1ns stops block write", 10 * time.Second, 10*time.Second + time.Nanosecond, 0, 0, false, true, errBodyExpired},
			{"D plus 1ns stops discovery write", 10 * time.Second, 10*time.Second + time.Nanosecond, 0, 0, true, false, errBodyExpired},
			{"round deadline with D capped returns round deadline", 2 * time.Hour, time.Hour, 0, 0, false, false, errBodyRoundDeadline},
			{"assignment ctx cancel stops write", 10 * time.Second, 0, 1, 0, false, false, context.Canceled},
			{"post-TryLock ctx cancel stops block write", 10 * time.Second, 0, 1, 0, false, true, context.Canceled},
			{"ctx cancel beats D plus 1ns", 10 * time.Second, 10*time.Second + time.Nanosecond, 1, 0, false, false, context.Canceled},
			{"round ctx cancel stops write", 10 * time.Second, 0, 2, 0, true, false, context.Canceled},
		} {
			t.Run(tc.name, inImageBubble(func(t *testing.T) {
				f := newBodyTestFixture(t, 0)
				t0, roundCtx, ctx, cancel := f.clock.Now(), context.Background(), context.Background(), func() {}
				if p := map[int]*context.Context{1: &ctx, 2: &roundCtx}[tc.cancel]; p != nil {
					*p, cancel = context.WithCancel(*p)
				}
				defer cancel()
				round, release := f.roundCtx(t, roundCtx, f.config(bodyTestLimits(tc.lifetime, time.Hour), 0)), f.holdWrite(t, 0)
				done := goBodyErr(func() error { return f.reqOp(round, ctx, 0, tc.discovery, 0, bodyTarget(1, false, 0)) })
				synctest.Wait()
				rel := func(when bool) {
					if when {
						must(t, release(), "holder write")
					}
				}
				rel(tc.postLock)
				f.clock.set(t0.Add(tc.advance))
				cancel()
				rel(!tc.postLock && tc.wantErr == nil)
				requireEqual(t, awaitImageResult(t, done, tc.name), tc.wantErr, tc.name)
				rel(!tc.postLock && tc.wantErr != nil)
				require(t, f.requireLocksFree(t) && len(f.wires[0].bytes())-(wireHeaderSize+8) == tc.wantBytes, "%s written bytes=%d want=%d", tc.name, len(f.wires[0].bytes())-(wireHeaderSize+8), tc.wantBytes)
			}))
		}
	})
	t.Run("in-flight logical retirement preserves PendingNetworkBytes until finishSend", inImageBubble(func(t *testing.T) {
		f, limits := newBodyTestFixture(t, 0, 0), bodyTestLimits()
		limits.Global.PendingNetworkBytes = 33
		ctx, cancel := context.WithCancel(context.Background())
		round, stall := f.round(t, limits, 0, 1), f.wires[0].armStallAfter(0)
		done := f.goBlock(round, ctx, 0, bodyTarget(1, false, 0))
		requireChannelClosed(t, stall.entered, "stalled write")
		cancel()
		synctest.Wait()
		retry := func() error { return round.RequestBlock(context.Background(), f.ids[1], bodyTarget(2, false, 0)) }
		requireEqual(t, retry(), errBodyLimit, "healthy block while retired writer retains bytes")
		o := f.owners(round, 1)
		require(t, o == (bodyOwners{sessions: 2, perKeys: 1, attempted: 1, hashes: 1, global: bodyUsage(1, 0, 1, 0, 33)}) && len(f.wires[1].bytes()) == 0, "refusal mutated round or wrote to healthy peer: %+v", o)
		f.requireUsage(t, round, 0, bodyUsage(1, 0, 1, 0, 33), bodyUsage(1, 0, 1, 0, 33), "during in-flight write")
		writeErr := errors.New("scripted socket err")
		stall.release <- writeErr
		require(t, errors.Is(awaitImageResult(t, done, "write error"), writeErr) && retry() == nil && f.requireUsage(t, round, 0, bodyUsage(1, 0, 1, 0, 0), bodyUsage(2, 1, 2, 0, 0), "after finishSend and retry") && f.requireWirePayloads(t, 1, messageGetData, wantBlockWire(bodyHash(2))), "post-write error recovery")
		f.requireFault(t, 0, 1, writeErr.Error(), "failing peer")
		f.requireFault(t, 1, 0, "", "healthy peer")
	}))
	t.Run("attempt deadline timer fires at D+1ns without early ctx read", inImageBubble(func(t *testing.T) {
		f, ctx, ctx2 := newBodyTestFixture(t, 0, 0), newImageHookCtx(), newImageHookCtx()
		round := f.round(t, bodyTestLimits(10*time.Millisecond, time.Hour), 0, 1)
		must(t, round.RequestBlock(ctx, f.ids[0], bodyTarget(1, false, 0)), "admit block 1")
		ctxReads := ctx.readCounts()
		f.advanceBubble(10*time.Millisecond, 10*time.Millisecond)
		require(t, ctx.readCounts() == ctxReads && f.currentAttempt(bodyHash(1)) != nil, "timer fired before D+1ns")
		f.advanceBubble(time.Nanosecond, time.Nanosecond)
		require(t, f.owners(round, 0).current == 0 && f.owners(round, 0).perPeer == bodyUsage(1, 0, 1, 0, 0) && round.RequestBlock(ctx2, f.ids[1], bodyTarget(2, false, 0)) == nil, "D+1ns retire / admit 2")
		ctx2Reads := ctx2.readCounts()
		f.advanceBubble(10*time.Millisecond, 10*time.Millisecond+time.Nanosecond)
		require(t, ctx2.readCounts() == ctx2Reads && f.currentAttempt(bodyHash(2)) != nil && f.requireLocksFree(t), "early byTimer sampled ctx or retired at D")
		f.advanceBubble(time.Nanosecond, time.Millisecond)
		require(t, f.currentAttempt(bodyHash(2)) == nil, "expired idle assignment still registered")
		late, cancel := context.WithCancel(context.Background())
		must(t, round.RequestBlock(late, f.ids[0], bodyTarget(2, false, 0)), "reassign after idle expiry")
		unlock := bodyLockOnce(&f.s.bodyRequester.mu)
		defer unlock()
		terminal := f.clock.add(time.Hour)
		time.Sleep(10*time.Millisecond + time.Nanosecond)
		imageSpin(t, func() bool { return f.leases() == 1 }, "timer processing the assignment")
		cancel()
		unlock()
		synctest.Wait()
		f.clock.add(time.Second)
		requireEqual(t, round.End().EndTime(), terminal, "idle timer records the round end exactly once")
	}))
	for _, signals := range []struct{ request, round bool }{{true, false}, {false, true}, {true, true}} {
		t.Run(fmt.Sprintf("idle cancellation request=%t round=%t", signals.request, signals.round), inImageBubble(func(t *testing.T) {
			f, bg := newBodyTestFixture(t, 0, 0), context.Background()
			ctx, cancel := context.WithCancel(bg)
			defer cancel()
			owner, caller := map[bool]context.Context{false: bg, true: ctx}[signals.round], map[bool]context.Context{false: bg, true: ctx}[signals.request]
			cfg := f.config(bodyTestLimits(), 0, 1)
			r, target := f.roundCtx(t, owner, cfg), bodyTarget(1, false, 0)
			must(t, r.RequestBlock(caller, f.ids[0], target), "idle assignment")
			cancel()
			synctest.Wait()
			require(t, f.currentAttempt(target.Hash) == nil && f.round(t, bodyTestLimits(), 1).RequestBlock(bg, f.ids[1], target) == nil, "idle canceled assignment / reassign")
			if signals.round {
				f.clock.add(cfg.Limits.RetryBackoff)
				cfg.PrevEnd = new(r.End())
				_, err := f.s.BeginBodyRound(bg, cfg)
				must(t, err, "backoff from idle round cancellation")
			}
		}))
	}
	t.Run("late cancellation after an expiry sweep preserves the replacement", inImageBubble(func(t *testing.T) {
		f, ctx := newBodyTestFixture(t, 0, 0), newImageHookCtx()
		r, target := f.round(t, bodyTestLimits(10*time.Millisecond), 0, 1), bodyTarget(1, false, 0)
		must(t, r.RequestBlock(ctx, f.ids[0], target), "original assignment")
		f.clock.add(10*time.Millisecond + time.Nanosecond)
		must(t, r.RequestBlock(context.Background(), f.ids[1], target), "replacement assignment")
		ctx.end(context.Canceled)
		synctest.Wait()
		require(t, errors.Is(r.RequestBlock(context.Background(), f.ids[0], target), errBodyAssignmentCurrent) && f.requireUsage(t, r, 1, bodyUsage(1, 1, 1, 0, 0), bodyUsage(1, 1, 2, 0, 0), "replacement ownership"), "replacement still owns hash")
	}))
	t.Run("ended parked write preserves its first reason on later request cancellation", inImageBubble(func(t *testing.T) {
		f := newBodyTestFixture(t, 0)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		r, release := f.round(t, bodyTestLimits(), 0), f.holdWrite(t, 0)
		pending := f.goBlock(r, ctx, 0, bodyTarget(1, false, 0))
		synctest.Wait()
		r.End()
		cancel()
		require(t, release() == nil && errors.Is(<-pending, errBodyRoundClosed), "terminal reason for parked request")
	}))
	monotonicStart := time.Now()
	for _, clock := range []struct {
		name         string
		start, fault time.Time
	}{{"mixed domain", monotonicStart, time.Unix(1, 0)}, {"zero wall time", monotonicStart.Round(0), time.Time{}}, {"zero after deadline", time.Time{}.Add(-2 * time.Hour), time.Time{}}} {
		t.Run("idle assignment expires after a transient invalid timer sample/"+clock.name, inImageBubble(func(t *testing.T) {
			f := newBodyTestFixture(t, 0, 0)
			f.clock = &imageTestClock{t: t, now: clock.start}
			var badSample atomic.Bool
			f.s.cfg.Now = func() time.Time {
				if badSample.Swap(false) {
					return clock.fault
				}
				return f.clock.Now()
			}
			const lifetime = 10 * time.Millisecond
			r, target := f.round(t, bodyTestLimits(lifetime), 0, 1), bodyTarget(1, false, 0)
			must(t, r.RequestBlock(context.Background(), f.ids[0], target), "admit before timer")
			badSample.Store(true)
			f.advanceBubble(lifetime+time.Nanosecond, lifetime+time.Nanosecond)
			require(t, !badSample.Load() && f.currentAttempt(target.Hash) != nil, "invalid sample retired the assignment")
			f.advanceBubble(time.Millisecond, time.Millisecond)
			require(t, f.currentAttempt(target.Hash) == nil && r.RequestBlock(context.Background(), f.ids[1], target) == nil, "idle timer / reassign after clock recovery")
		}))
	}
	t.Run("clock domain mismatch does not retire active owner across rounds", inImageBubble(func(t *testing.T) {
		f, wallClock := newBodyTestFixture(t, 0, 0, 0, 0), &imageTestClock{t: t, now: monotonicStart.Add(2 * time.Hour).Round(0)}
		require(t, monotonicStart != monotonicStart.Round(0), "fixture start carries a monotonic reading")
		requireEqual(t, wallClock.now, wallClock.now.Round(0), "fixture wall clock without a monotonic reading")
		f.clock = &imageTestClock{t: t, now: monotonicStart}
		f.s.cfg.Now = f.clock.Now
		r1 := f.round(t, bodyTestLimits(time.Minute, time.Hour), 0, 1, 3)
		require(t, r1.RequestBlock(context.Background(), f.ids[0], bodyTarget(1, false, 0)) == nil && r1.RequestDiscovery(context.Background(), f.ids[0], GetBlocksPayload{}) == nil, "monotonic admit/discovery")
		release, target := f.holdWrite(t, 3), bodyTarget(4, false, 0)
		parked := f.goBlock(r1, context.Background(), 3, target)
		synctest.Wait()
		f.s.cfg.Now = wallClock.Now
		require(t, r1.RetireDiscovery(f.ids[0]), "explicit discovery retirement with incompatible clock")
		rWall := f.round(t, bodyTestLimits(time.Minute, time.Hour), 2)
		require(t, errors.Is(rWall.RequestBlock(context.Background(), f.ids[2], target), errBodyAssignmentCurrent) && rWall.RequestBlock(context.Background(), f.ids[2], bodyTarget(2, false, 0)) == nil, "parked/wall admit")
		wallClock.add(2 * time.Minute)
		require(t, f.requireRefusedBlock(t, r1, context.Background(), 1, bodyTarget(1, false, 0), errBodyPolicy) && f.currentAttempt(bodyHash(2)) != nil, "domain mismatch retired wall owner")
		f.s.cfg.Now = f.clock.Now
		require(t, release() == nil && <-parked == nil, "release/parked original assignment")
		f.requireRefusedBlock(t, r1, context.Background(), 1, bodyTarget(1, false, 0), errBodyAssignmentCurrent)
		calls, sawTryLock := 0, false
		f.s.cfg.Now = func() time.Time {
			if calls++; calls == 2 {
				sawTryLock = !bodyMutexFree(&f.peers[1].writeMu)
				return f.clock.Now().Round(0).Add(2 * time.Hour)
			}
			return f.clock.Now()
		}
		require(t, errors.Is(r1.RequestBlock(context.Background(), f.ids[1], bodyTarget(3, false, 0)), errBodyPolicy) && sawTryLock, "pre-write domain mismatch: tryLock=%v", sawTryLock)
		oPre := f.owners(r1, 1)
		require(t, oPre.perPeer[unitBodyPendingNetworkBytes] == 0 && oPre.global[unitBodyPendingNetworkBytes] == 0 && f.currentAttempt(bodyHash(3)) == nil && len(f.wires[1].bytes()) == 0, "pre-write domain mismatch leaked bytes/owner: %+v", oPre)
	}))
	t.Run("pre-write cancellation resolves Err outside requester and writer locks", inImageBubble(func(t *testing.T) {
		f, round, c := newBodyHookRound(t)
		rel, done := f.holdWrite(t, 0), f.goBlock(round, c, 0, bodyTarget(1, false, 0))
		synctest.Wait()
		require(t, bodyReqVal(f.s, func(r *bodyRequester) bool { return r.current[bodyHash(1)] != nil && !r.current[bodyHash(1)].retired }), "parked attempt unretired")
		c.end(context.Canceled)
		require(t, errors.Is(awaitImageResult(t, done, "parked cancel"), context.Canceled) && rel() == nil && len(f.wires[0].bytes()) == wireHeaderSize+8, "parked cancel")
		reenter := func(f *bodyTestFixture, r *BodyRound, b byte, tag string) error {
			if !bodyMutexFree(&f.s.bodyRequester.mu) || !bodyMutexFree(&f.peers[0].writeMu) {
				t.Errorf("%s: mutex held", tag)
				return errors.New("mutex held")
			}
			return r.RequestBlock(context.Background(), f.ids[0], bodyTarget(b, false, 0))
		}
		f1, r1, c1 := newBodyHookRound(t)
		sawTryLock := false
		f1.clock.onReadFrom("p2p.(*BodyRound).checkPreWriteLocked", func(now time.Time) time.Time {
			sawTryLock = !bodyMutexFree(&f1.peers[0].writeMu)
			return now.Add(10*time.Second + time.Nanosecond)
		})
		require(t, errors.Is(r1.RequestBlock(c1, f1.ids[0], bodyTarget(1, false, 0)), errBodyExpired) && sawTryLock, "expiry under write lock")
		cPre := newImageHookCtx()
		f1.clock.onReadFrom("p2p.(*BodyRound).checkPreWriteLocked", func(now time.Time) time.Time { cPre.end(context.Canceled); return now })
		requireEqual(t, r1.RequestBlock(cPre, f1.ids[0], bodyTarget(2, false, 0)), context.Canceled, "cancel during pre-write clock before RD")
		f1.clock.onReadFrom("p2p.(*BodyRound).checkPreWriteLocked", func(now time.Time) time.Time {
			c1.end(context.Canceled)
			return now.Add(time.Hour)
		})
		requireEqual(t, r1.RequestBlock(c1, f1.ids[0], bodyTarget(3, false, 0)), context.Canceled, "cancel during pre-write clock")
		requireEqual(t, len(f1.wires[0].bytes()), 0, "expired or canceled frame")
		for _, postLock := range []bool{false, true} {
			f, r, c := newBodyHookRound(t)
			rel, order, errCall := f.holdWrite(t, 0), "", error(nil)
			mark := func(s string, b byte) error { order += s; return reenter(f, r, b, s) }
			c.onSecondErr = func() {
				if !postLock {
					must(t, rel(), "holder")
				}
				errCall = mark("E", 3)
			}
			done := f.goBlock(r, c, 0, bodyTarget(1, false, 0))
			synctest.Wait()
			if postLock {
				must(t, rel(), "holder")
			}
			c.end(context.Canceled)
			require(t, errors.Is(awaitImageResult(t, done, "reentrant cancel"), context.Canceled) && order == "E" && errCall == nil && len(f.wires[0].bytes()) == 2*wireHeaderSize+8+33, "postLock=%v order=%q err=%v", postLock, order, errCall)
		}
	}))
	t.Run("in-flight write at exact RD==D preserves owner, RetireDiscovery, End, and disconnect", inImageBubble(func(t *testing.T) {
		f, limRD := newBodyTestFixture(t, 0, 0, 0, 0, 0), bodyTestLimits(time.Hour, 20*time.Second)
		r1, r2, rEnd, rPeer := f.round(t, limRD, 0, 1, 4), f.round(t, bodyTestLimits(time.Hour, time.Hour), 4), f.round(t, limRD, 2), f.round(t, limRD, 3)
		st, ch := [4]*imageStall{f.wires[0].armStallAfter(0), f.wires[1].armStallAfter(0), f.wires[2].armStallAfter(0), f.wires[3].armStallAfter(0)}, [4]<-chan error{f.goBlock(r1, context.Background(), 0, bodyTarget(1, false, 0)), f.goDiscovery(r1, context.Background(), 1, GetBlocksPayload{}), f.goBlock(rEnd, context.Background(), 2, bodyTarget(2, false, 0)), f.goBlock(rPeer, context.Background(), 3, bodyTarget(3, false, 0))}
		for i := range st {
			requireChannelClosed(t, st[i].entered, "in-flight stall")
		}
		a1, d1, aEnd, aPeer := f.currentAttempt(bodyHash(1)), f.activeDiscovery(1), f.currentAttempt(bodyHash(2)), f.currentAttempt(bodyHash(3))
		f.clock.add(20 * time.Second)
		require(t, f.requireRefusedBlock(t, r2, context.Background(), 4, bodyTarget(1, false, 0), errBodyAssignmentCurrent) && f.requireRefusedBlock(t, r1, context.Background(), 4, bodyTarget(4, false, 0), errBodyRoundDeadline) && bodyReqVal(f.s, func(r *bodyRequester) bool { return r.current[bodyHash(1)] == a1 && !a1.retired }) && r1.RetireDiscovery(f.ids[1]) && errors.Is(d1.end.resolve(), errBodyDiscoveryRetired), "in-flight owner/RetireDiscovery at RD")
		rEnd.End()
		f.s.retireBodyPeer(f.peers[3])
		require(t, errors.Is(aEnd.end.resolve(), errBodyRoundClosed) && errors.Is(aPeer.end.resolve(), errBodyDisconnected), "in-flight End/disconnect at RD: %v %v", aEnd.end, aPeer.end)
		for i := range st {
			st[i].release <- nil
			must(t, awaitImageResult(t, ch[i], "release"), "in-flight finish")
		}
	}))
}

func TestBodyRequesterConcurrency(t *testing.T) {
	checkConcurrent := func(name string, set func(*BodyLimits), disc, twoPeers bool, wantAfter error) {
		t.Run(name, inImageBubble(func(t *testing.T) {
			f, limits, wantPending := newBodyTestFixture(t, 0, 0), bodyTestLimits(), map[bool]uint64{false: 33, true: 34}[disc]
			set(&limits)
			round, stalls, gate, ch := f.round(t, limits, 0, 1), [2]*imageStall{f.wires[0].armStallAfter(0), f.wires[1].armStallAfter(0)}, make(chan struct{}), make([]<-chan error, 2)
			for i := range 2 {
				pIdx := map[bool]int{true: i}[twoPeers]
				ch[i] = goBodyErr(func() error {
					<-gate
					return f.reqOp(round, context.Background(), pIdx, disc, 0, bodyTarget(byte(i+1), false, 0))
				})
			}
			close(gate)
			synctest.Wait()
			winner := map[bool]int{true: 1}[isClosed(stalls[1].entered)]
			requireChannelClosed(t, stalls[winner].entered, "winner parked")
			requireEqual(t, f.owners(round, winner).perPeer[unitBodyPendingNetworkBytes], wantPending, "winner pending bytes held")
			stalls[0].release <- nil
			stalls[1].release <- nil
			errs := []error{awaitImageResult(t, ch[0], "c0"), awaitImageResult(t, ch[1], "c1")}
			require(t, (errs[0] == nil && errors.Is(errs[1], errBodyLimit)) || (errs[1] == nil && errors.Is(errs[0], errBodyLimit)), "concurrent results=%v, want nil and errBodyLimit", errs)
			if twoPeers {
				w, _ := f.conns[1-winner].snapshot()
				require(t, errs[winner] == nil && errors.Is(errs[1-winner], errBodyLimit) && len(f.wires[1-winner].bytes()) == 0 && len(w) == 0, "two-peer loser result=%v wire=%d writes=%d", errs[1-winner], len(f.wires[1-winner].bytes()), len(w))
			}
			probe := f.ids[map[bool]int{true: 1 - winner}[twoPeers]]
			if disc {
				require(t, round.RetireDiscovery(f.ids[winner]) && errors.Is(round.RequestDiscovery(context.Background(), probe, GetBlocksPayload{}), wantAfter), "post-retirement discovery limit check")
				return
			}
			f.clock.add(10*time.Second + time.Nanosecond)
			requireEqual(t, round.RequestBlock(context.Background(), probe, bodyTarget(3, false, 0)), wantAfter, "post-retirement limit check")
		}))
	}
	checkConcurrent("CurrentAssignments=1", func(l *BodyLimits) { l.PerPeer.CurrentAssignments, l.Global.CurrentAssignments = 1, 2 }, false, false, nil)
	checkConcurrent("global CurrentAssignments=1 across two peers", func(l *BodyLimits) { l.PerPeer.CurrentAssignments, l.Global.CurrentAssignments = 2, 1 }, false, true, nil)
	checkConcurrent("PendingDistinctHashes=1", func(l *BodyLimits) { l.PerPeer.PendingDistinctHashes, l.Global.PendingDistinctHashes = 1, 2 }, false, false, errBodyLimit)
	checkConcurrent("global PendingDistinctHashes=1 across two peers", func(l *BodyLimits) { l.PerPeer.PendingDistinctHashes, l.Global.PendingDistinctHashes = 2, 1 }, false, true, errBodyLimit)
	checkConcurrent("LocatorDiscoveries=1", func(l *BodyLimits) { l.PerPeer.LocatorDiscoveries, l.Global.LocatorDiscoveries = 2, 1 }, true, true, errBodyLimit)
	checkConcurrent("PendingNetworkBytes=33", func(l *BodyLimits) { l.PerPeer.PendingNetworkBytes, l.Global.PendingNetworkBytes = 33, 66 }, false, false, nil)
	checkConcurrent("global PendingNetworkBytes=33 across two peers", func(l *BodyLimits) { l.PerPeer.PendingNetworkBytes, l.Global.PendingNetworkBytes = 66, 33 }, false, true, nil)
}

func TestBodyRequesterLifecycle(t *testing.T) {
	t.Run("End waits for requester during drain", inImageBubble(func(t *testing.T) {
		f, r, _ := newBodyHookRound(t)
		reads, unlock := f.clock.readCount(), bodyLockOnce(&f.s.bodyRequester.mu)
		defer unlock()
		ended := make(chan BodyRoundEnd, 1)
		go func() { ended <- r.End() }()
		imageSpin(t, func() bool { return f.leases() == 1 }, "End lease")
		closed := lifecycleClose(f.s)
		imageSpin(t, func() bool { return bodyChanClosed(f.conns[0].closed) }, "Close socket during drain")
		unlock()
		requireEqual(t, awaitImageResult(t, ended, "first End during drain"), BodyRoundEnd{}, "first End during drain")
		requireReturned(t, closed, "Close")
		requireEqual(t, f.clock.readCount(), reads, "draining End sampled the clock")
	}))
	t.Run("Close while resampling the end after registration", inImageBubble(func(t *testing.T) {
		for _, op := range []string{"end", "expired", "canceled", "retire"} {
			f := newBodyTestFixture(t, 0)
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			r := f.roundCtx(t, ctx, f.config(bodyTestLimits(), 0))
			if op == "retire" {
				must(t, r.RequestDiscovery(ctx, f.ids[0], GetBlocksPayload{}), "admit discovery")
			}
			if op == "expired" || op == "retire" {
				f.clock.add(time.Hour + time.Second)
			}
			var closed chan error
			drain := func(at time.Time) time.Time {
				closed = lifecycleClose(f.s)
				waitDraining(t, f.s)
				return at
			}
			f.clock.onNextRead(func(at time.Time) time.Time {
				if op == "retire" {
					return drain(at)
				}
				f.addSession(t, "body-new:19111", "192.0.2.89:9", 0)
				if op == "canceled" {
					cancel()
				}
				f.clock.onRead = drain
				return at
			})
			switch op {
			case "retire":
				require(t, !r.RetireDiscovery(f.ids[0]), "retired discovery past deadline")
			case "end":
				requireEqual(t, r.End(), BodyRoundEnd{}, "end crossing service drain")
			default:
				requireEqual(t, r.RequestDiscovery(context.Background(), f.ids[0], GetBlocksPayload{}), errServiceClosed, "request crossing service drain")
			}
			requireReturned(t, closed, "Close after end resample")
			requireEqual(t, r.End(), BodyRoundEnd{}, "repeat end after drain")
		}
	}))
	t.Run("closed source during registration leaves terminal cutoff untouched", inImageBubble(func(t *testing.T) {
		f, bg := newBodyTestFixture(t, 0, 0), context.Background()
		f.peers[0].conn = &bodyTrackedConn{Conn: f.conns[0]}
		r := f.round(t, bodyTestLimits(), 0, 1)
		must(t, r.RequestBlock(bg, f.ids[1], bodyTarget(1, false, 0)), "admit sibling")
		f.clock.add(time.Hour + time.Second)
		f.clock.onNextRead(func(at time.Time) time.Time {
			f.addSession(t, "body-new:19111", "192.0.2.89:9", 0)
			must(t, f.peers[0].conn.Close(), "close selected source")
			return at
		})
		requireEqual(t, r.RequestDiscovery(bg, f.ids[0], GetBlocksPayload{}), errBodyDisconnected, "source closed during admission")
		later := f.clock.add(time.Second)
		requireEqual(t, r.End().EndTime(), later, "first observed round end")
	}))
	t.Run("DRAINING cutoff after clock sample", inImageBubble(func(t *testing.T) {
		for _, tc := range []struct {
			name            string
			op, sess, bytes int
		}{{"BeginBodyRound", 0, 0, 0}, {"RequestBlock", 1, 0, 0}, {"RequestBlockReassign", 2, 1, wireHeaderSize + 33}, {"RequestDiscovery", 3, 0, 0}} {
			bg, f := context.Background(), newBodyTestFixture(t, 0, 0)
			round, want := (*BodyRound)(nil), bodyOwners{}
			call := func() error { return f.tryRound(bodyTestLimits(), 0) }
			sampleOwner := "p2p.(*Service).admitBodyRound"
			if tc.op != 0 {
				sampleOwner, round = "p2p.(*BodyRound).checkAdmitLocked", f.round(t, bodyTestLimits(50*time.Millisecond), 0, 1)
				if tc.op == 2 {
					must(t, round.RequestBlock(bg, f.ids[0], bodyTarget(1, false, 0)), "initial attempt")
					inst := f.currentAttempt(bodyHash(1))
					require(t, inst != nil && inst.timer.Stop(), "initial assignment retained for reassignment")
					f.clock.add(50*time.Millisecond + time.Nanosecond)
				}
				want = f.owners(round, tc.sess)
				want.current, want.sessions, want.global[unitBodyCurrentAssignments] = 0, 0, 0
				call = func() error { return f.reqOp(round, bg, tc.sess, tc.op == 3, 0, bodyTarget(1, false, 0)) }
			}
			entered, release := holdReplyClock(t, f.clock, sampleOwner, func() {})
			done, closed := goBodyErr(call), f.closeWhileReadHeld(t, entered, release)
			requireEqual(t, awaitImageResult(t, done, tc.name+" during DRAINING"), errServiceClosed, tc.name)
			requireReturned(t, closed, "Close")
			require(t, len(f.wires[0].bytes()) == tc.bytes && len(f.wires[1].bytes()) == 0, "wires after DRAINING: %d %d", len(f.wires[0].bytes()), len(f.wires[1].bytes()))
			if tc.op == 0 {
				require(t, f.owners(nil, 0).sessions == 0 && f.peers[0].bodySession == nil && f.peers[1].bodySession == nil, "DRAINING BeginBodyRound allocates zero sessions")
				continue
			}
			require(t, f.owners(round, tc.sess) == want, "DRAINING %s mutated owners", tc.name)
		}
	}))
	checkAdmitted := func(name string, discovery bool, usage bodyUnitVector) {
		t.Run(name+" admitted before DRAINING", func(t *testing.T) {
			f, ctx := newBodyTestFixture(t, 0), newImageHookCtx()
			f.peers[0].conn = &bodyTrackedConn{Conn: f.conns[0]}
			now, reads := f.clock.Now(), f.clock.readCount()
			round := f.round(t, bodyTestLimits(), 0)
			require(t, round.admissionTime.Equal(now) && f.clock.readCount() == reads+1, "OPEN round did not capture its single clock sample")
			unlock := bodyLockOnce(&f.peers[0].writeMu)
			defer unlock()
			pending := goBodyErr(func() error { return f.reqOp(round, ctx, 0, discovery, 0, bodyTarget(1, false, 0)) })
			requireParked(t, "admitted send waiting for writer", "p2p.(*BodyRound).lockWrite(")
			f.requireUsage(t, round, 0, usage, usage, "admitted before DRAINING")
			closed := lifecycleClose(f.s)
			waitDraining(t, f.s)
			requireChannelClosed(t, f.conns[0].closed, "Close closed the admitted connection")
			requireStillBlocked(t, closed, "Close waiting on leased write")
			unlock()
			requireEqual(t, awaitImageResult(t, pending, "in-flight op"), net.ErrClosed, "admitted request attempts write on closed connection")
			requireReturned(t, closed, "Close")
			attempted, _ := f.conns[0].snapshot()
			requireEqual(t, len(attempted), wireHeaderSize, "admitted write attempted one header")
			reads = f.clock.readCount()
			require(t, errors.Is(f.tryRound(bodyTestLimits(), 0), errServiceClosed) && errors.Is(round.RequestBlock(context.Background(), f.ids[0], bodyTarget(2, false, 0)), errServiceClosed) && errors.Is(round.RequestDiscovery(context.Background(), f.ids[0], GetBlocksPayload{}), errServiceClosed), "CLOSED operations")
			attemptedAfter, _ := f.conns[0].snapshot()
			require(t, !round.RetireDiscovery(f.ids[0]) && f.clock.readCount() == reads && len(attemptedAfter) == len(attempted), "CLOSED operation sampled clock or attempted a write")
		})
	}
	checkAdmitted("RequestBlock", false, bodyUsage(1, 1, 1, 0, 33))
	checkAdmitted("RequestDiscovery", true, bodyUsage(0, 0, 0, 1, 34))
	t.Run("ended round, contexts, End DRAINING race, and bare Service", func(t *testing.T) {
		f := newBodyTestFixture(t, 0, 0)
		round := f.round(t, bodyTestLimits(), 0)
		require(t, errors.Is(round.RequestBlock(imageNilCtx, f.ids[0], bodyTarget(1, false, 0)), errBodyNilContext) && errors.Is(round.RequestDiscovery(imageNilCtx, f.ids[0], GetBlocksPayload{}), errBodyNilContext), "nil ctx")
		canceledCtx, cancelDone := context.WithCancel(context.Background())
		cancelDone()
		reads := f.clock.readCount()
		require(t, errors.Is(round.RequestBlock(canceledCtx, "absent:1", bodyTarget(1, false, 0)), context.Canceled) && errors.Is(round.RequestDiscovery(canceledCtx, "absent:1", GetBlocksPayload{}), context.Canceled) && f.clock.readCount() == reads, "pre-lock doneErr")
		liveCtx, cancelAtRead := context.WithCancel(context.Background())
		f.clock.cancelOnRead(cancelAtRead)
		closedWithoutError := newImageHookCtx()
		closedWithoutError.end(nil)
		require(t, f.requireRefusedBlock(t, round, liveCtx, 0, bodyTarget(9, false, 0), context.Canceled) && f.requireRefusedBlock(t, round, closedWithoutError, 0, bodyTarget(9, false, 0), context.Canceled) && errors.Is(round.RequestBlock(context.Background(), f.ids[1], bodyTarget(1, false, 0)), errBodyUnknownSource), "cancel/unknown")
		f.s.retireBodyPeer(f.peers[0])
		requireEqual(t, round.RequestBlock(context.Background(), f.ids[0], bodyTarget(1, false, 0)), errBodyDisconnected, "disconnected source")
		round.End()
		require(t, errors.Is(round.RequestBlock(context.Background(), f.ids[0], bodyTarget(1, false, 0)), errBodyRoundClosed) && errors.Is(round.RequestDiscovery(context.Background(), f.ids[0], GetBlocksPayload{}), errBodyRoundClosed), "ended round")
		rEnd, closedEnd := f.round(t, bodyTestLimits(), 1), (chan error)(nil)
		f.clock.onNextRead(func(now time.Time) time.Time { closedEnd = lifecycleClose(f.s); waitDraining(t, f.s); return now })
		requireEqual(t, rEnd.End(), BodyRoundEnd{}, "End racing DRAINING returns zero")
		requireEqual(t, rEnd.End(), BodyRoundEnd{}, "repeat End after Close returns zero")
		requireReturned(t, closedEnd, "Close after End race")
		bareOpen := &Service{}
		require(t, !(*BodyRound)(nil).RetireDiscovery("absent") && !(&BodyRound{}).RetireDiscovery("absent"), "empty round retired a discovery")
		_, err := bareOpen.BeginBodyRound(context.Background(), BodyRoundConfig{SourceIDs: []string{"p"}, Limits: bodyTestLimits()})
		requireEqual(t, err, errBodySourceSet, "bare Service empty peers")
		bareOpen.retireBodyPeer(&peer{})
		bareOpen.finishBodyRequester()
		must(t, bareOpen.Close(), "bare Close")
		_, err = (&Service{peers: map[string]*peer{"p": {}}}).BeginBodyRound(context.Background(), BodyRoundConfig{SourceIDs: []string{"p"}, Limits: bodyTestLimits()})
		require(t, errors.Is(err, errServiceClosed) && errors.Is((*BodyRound)(nil).RequestBlock(context.Background(), "p", bodyTarget(1, false, 0)), errBodyRoundClosed) && (*BodyRound)(nil).End() == (BodyRoundEnd{}), "bare/nil Service: %v", err)
	})
	fCF := newBodyTestFixture(t, 0)
	roundCF, stallCF := fCF.round(t, bodyTestLimits(), 0), fCF.wires[0].armStallAfter(0)
	pendingCF := fCF.goBlock(roundCF, context.Background(), 0, bodyTarget(1, false, 0))
	requireChannelClosed(t, stallCF.entered, "active body assignment")
	pCF := fCF.peers[0]
	pCF.compactMu.Lock()
	pCF.compact.outstanding = &compactOutstandingRequest{BlockHash: bodyHash(1), ExpiresAt: fCF.clock.Now().Add(-time.Second)}
	pCF.compactMu.Unlock()
	stallCF.release <- nil
	must(t, awaitImageResult(t, pendingCF, "body write"), "body write")
	sent, err := pCF.handleExpiredCompactOutstanding(context.Background())
	require(t, sent && err == nil, "compact fallback independent: sent=%v err=%v", sent, err)
	fCF.requireWirePayloads(t, 0, messageGetData, wantBlockWire(bodyHash(1)), wantBlockWire(bodyHash(1)))
}

func TestBodyRequesterHostileLifecycle(t *testing.T) {
	t.Run("unregisterPeer retirement, isolation, replacement session, and resolve race", func(t *testing.T) {
		f := newBodyTestFixture(t, 0, 0)
		round, stall, r1 := f.round(t, bodyTestLimits(), 0, 1), f.wires[0].armStallAfter(0), f.holdWrite(t, 1)
		t.Cleanup(func() { _ = f.conns[0].Close(); _ = f.conns[1].Close() })
		done := f.goBlock(round, context.Background(), 0, bodyTarget(1, false, 0))
		requireChannelClosed(t, stall.entered, "stalled write before disconnect")
		d0, b1, d1 := f.goDiscovery(round, context.Background(), 0, GetBlocksPayload{}), f.goBlock(round, context.Background(), 1, bodyTarget(2, false, 0)), f.goDiscovery(round, context.Background(), 1, GetBlocksPayload{})
		imageSpin(t, func() bool {
			return f.activeDiscovery(0) != nil && f.currentAttempt(bodyHash(2)) != nil && f.activeDiscovery(1) != nil
		}, "active owners on both peers")
		f.s.unregisterPeer(f.peers[0])
		require(t, bodyReqVal(f.s, func(r *bodyRequester) bool {
			return f.peers[0].bodyRetired.Load() && r.current[bodyHash(1)] == nil && r.activeDiscovery[f.peers[0].bodySession] == nil && len(r.sessions) == 1 && r.current[bodyHash(2)] != nil && r.activeDiscovery[f.peers[1].bodySession] != nil
		}), "peer 0 retired without disturbing peer 1 owners")
		require(t, errors.Is(awaitImageResult(t, d0, "disc 0 disconnect"), errBodyDisconnected) && f.requireUsage(t, round, 0, bodyUsage(1, 0, 1, 1, 33), bodyUsage(2, 1, 2, 2, 100), "unregisterPeer keeps PendingNetworkBytes while write in flight"), "disc 0 disconnect")
		stall.release <- nil
		require(t, awaitImageResult(t, done, "write finish") == nil && f.requireUsage(t, round, 0, bodyUsage(1, 0, 1, 1, 0), bodyUsage(2, 1, 2, 2, 67), "after write finish") && r1() == nil && awaitImageResult(t, b1, "peer 1 block") == nil && awaitImageResult(t, d1, "peer 1 discovery") == nil, "peer 1 finish")
		f2 := newBodyTestFixture(t, 0)
		stale, newer := f2.peers[0], f2.addSession(t, f2.ids[0], "192.0.2.88:9", 0)
		r2 := f2.round(t, bodyTestLimits(), newer)
		f2.s.unregisterPeer(stale)
		must(t, r2.RequestBlock(context.Background(), f2.ids[newer], bodyTarget(2, false, 0)), "newer session unaffected by stale exit")
		f3 := newBodyTestFixture(t, 0)
		imageSpin(t, f3.s.bodyRequester.mu.TryLock, "body requester mutex")
		unlockRequester := sync.OnceFunc(f3.s.bodyRequester.mu.Unlock)
		defer unlockRequester()
		doneRace := goBodyErr(func() error { return f3.tryRound(bodyTestLimits(), 0) })
		waitUntil(t, func() bool {
			return f3.leases() == 1 && goroutineParked("[sync.Mutex.Lock", "p2p.(*Service).admitBodyRound(")
		}, "admitBodyRound parked")
		f3.peers[0].bodyRetired.Store(true)
		unlockRequester()
		require(t, errors.Is(awaitImageResult(t, doneRace, "race refusal"), errBodySourceSet) && bodyReqVal(f3.s, func(r *bodyRequester) bool { return f3.peers[0].bodySession == nil && len(r.sessions) == 0 }), "retire race")
	})
	t.Run("admission and socket write unwind leave resources usable", func(t *testing.T) {
		for _, goexit := range []bool{false, true} {
			t.Run(fmt.Sprintf("goexit=%v", goexit), func(t *testing.T) {
				want := map[bool]any{false: imageUnwindSentinel, true: imageGoexit}[goexit]
				for _, roundFault := range []bool{false, true} {
					f, limits := newBodyTestFixture(t, 0), bodyTestLimits()
					limits.PerPeer.SourceAttempts, limits.Global.SourceAttempts = 1, 1
					requestCtx, owner := &imageUnwindHookCtx{imageHookCtx: newImageHookCtx()}, &imageUnwindHookCtx{imageHookCtx: newImageHookCtx()}
					r := f.roundCtx(t, owner, f.config(limits, 0))
					map[bool]*imageUnwindHookCtx{false: requestCtx, true: owner}[roundFault].onDone = imageUnwinder(goexit)
					target := bodyTarget(7, false, 0)
					requireEqual(t, awaitImageResult(t, goBodyUnwound(func() error { return r.RequestBlock(requestCtx, f.ids[0], target) }), "capture unwind"), want, "Done unwind")
					must(t, r.RequestBlock(requestCtx, f.ids[0], target), "retry same hash and session after interrupted capture")
					f.requireUsage(t, r, 0, bodyUsage(1, 1, 1, 0, 0), bodyUsage(1, 1, 1, 0, 0), "retry alone consumes the budget")
				}
				f, r2, _ := newBodyHookRound(t)
				f.s.cfg.Now = func() time.Time { imageUnwinder(goexit)(); return time.Time{} }
				requireBodyUnwound(t, f, want, f.leases(), func() error { return f.tryRound(bodyTestLimits(), 0) })
				discover := func() error { return r2.RequestDiscovery(context.Background(), f.ids[0], GetBlocksPayload{}) }
				leases := f.leases()
				requireEqual(t, awaitImageResult(t, goBodyUnwound(discover), "clock unwind"), want, "discovery clock unwind")
				f.s.cfg.Now = f.clock.Now
				must(t, discover(), "retry same discovery after clock unwind")
				require(t, f.leases() == leases && f.requireLocksFree(t) && f.requireUsage(t, r2, 0, bodyUsage(0, 0, 0, 1, 0), bodyUsage(0, 0, 0, 1, 0), "only successful discovery consumes the budget"), "unwind leaked the lease or a lock")
				fCtx, rCtx, cErr := newBodyHookRound(t)
				cErr.onSecondErr = imageUnwinder(goexit)
				fCtx.clock.onNextRead(func(now time.Time) time.Time { cErr.end(context.Canceled); return now })
				require(t, requireBodyUnwound(t, fCtx, want, fCtx.leases(), func() error { return rCtx.RequestBlock(cErr, fCtx.ids[0], bodyTarget(1, false, 0)) }) && fCtx.requireUsage(t, rCtx, 0, bodyUnitVector{}, bodyUnitVector{}, "zero charge after Err unwind"), "Err unwind")
				fPre, rPre, _ := newBodyHookRound(t)
				fPre.clock.onReadFrom("p2p.(*BodyRound).checkPreWriteLocked", func(time.Time) time.Time { imageUnwinder(goexit)(); return time.Time{} })
				require(t, requireBodyUnwound(t, fPre, want, fPre.leases(), func() error { return rPre.RequestBlock(context.Background(), fPre.ids[0], bodyTarget(1, false, 0)) }) && fPre.requireUsage(t, rPre, 0, bodyUsage(1, 0, 1, 0, 0), bodyUsage(1, 0, 1, 0, 0), "pre-write unwind") && fPre.currentAttempt(bodyHash(1)) == nil, "pre-write unwind")
				wantWrite := map[bool]any{false: "write unwind", true: imageGoexit}[goexit]
				armWrite := func(f *bodyTestFixture, i int) {
					if goexit {
						f.conns[i].writeHook = func([]byte) (int, error) { runtime.Goexit(); return 0, nil }
						return
					}
					f.wires[i].panicNext = "write unwind"
				}
				checkHashUnwind := func(f *bodyTestFixture, wantRes any, checkClosed bool) *BodyRound {
					r := f.round(t, bodyTestLimits(), 0, 1)
					require(t, requireBodyUnwound(t, f, wantRes, f.leases(), func() error { return r.RequestBlock(context.Background(), f.ids[0], bodyTarget(1, false, 0)) }) && (!checkClosed || isClosed(f.conns[0].closed)) && f.currentAttempt(bodyHash(1)) == nil && f.requireUsage(t, r, 0, bodyUsage(1, 0, 1, 0, 0), bodyUsage(1, 0, 1, 0, 0), "CurrentAssignments and PendingNetworkBytes released") && r.RequestBlock(context.Background(), f.ids[1], bodyTarget(1, false, 0)) == nil, "hash retired / peer 1")
					return r
				}
				fW := newBodyTestFixture(t, 0, 0)
				armWrite(fW, 0)
				rW := checkHashUnwind(fW, wantWrite, true)
				armWrite(fW, 1)
				require(t, requireBodyUnwound(t, fW, wantWrite, fW.leases(), func() error { return rW.RequestDiscovery(context.Background(), fW.ids[1], GetBlocksPayload{}) }) && isClosed(fW.conns[1].closed) && fW.activeDiscovery(1) == nil, "discovery retired on write unwind")
				requireReturned(t, lifecycleClose(fW.s), "Close returns cleanly")
				fC, writeErr, closeOnce := newBodyTestFixture(t, 0, 0), errors.New("scripted write fail"), sync.Once{}
				fC.conns[0].writeHook, fC.conns[0].closeHook = func([]byte) (int, error) { return 0, writeErr }, func() { closeOnce.Do(imageUnwinder(goexit)) }
				checkHashUnwind(fC, want, false)
				fC.requireFault(t, 0, 1, writeErr.Error(), "write fail LastError preserved on close unwind")
				fFormat, limits := newBodyTestFixture(t, 0, 0), bodyTestLimits()
				limits.Global.PendingNetworkBytes = 33
				rFormat := fFormat.round(t, limits, 0, 1)
				fFormat.conns[0].writeHook = func([]byte) (int, error) { return 0, bodyWriteFormatError{imageUnwinder(goexit)} }
				require(t, awaitImageResult(t, goBodyUnwound(func() error {
					return rFormat.RequestBlock(context.Background(), fFormat.ids[0], bodyTarget(1, false, 0))
				}), "write error formatting") == want, "write error formatting expected unwind")
				must(t, rFormat.RequestBlock(context.Background(), fFormat.ids[1], bodyTarget(2, false, 0)), "next block uses released pending bytes")
				require(t, fFormat.leases() == 0 && fFormat.requireLocksFree(t) && fFormat.currentAttempt(bodyHash(1)) == nil && isClosed(fFormat.conns[0].closed) && fFormat.requireUsage(t, rFormat, 0, bodyUsage(1, 0, 1, 0, 0), bodyUsage(2, 1, 2, 0, 0), "write formatting unwind released charges") && fFormat.requireWirePayloads(t, 1, messageGetData, wantBlockWire(bodyHash(2))), "write formatting unwind state")
			})
		}
	})
	fZero := newBodyTestFixture(t, 0, 0)
	for _, ids := range [][]string{slices.Repeat([]string{fZero.ids[0]}, 10_000), {fZero.ids[0], fZero.ids[0]}, {fZero.ids[0], "192.0.2.60:9"}} {
		requireEqual(t, testing.AllocsPerRun(10, func() {
			if r, err := fZero.s.BeginBodyRound(context.Background(), BodyRoundConfig{SourceIDs: ids, Limits: bodyTestLimits()}); r != nil || !errors.Is(err, errBodySourceSet) {
				t.Fatalf("unexpected result r=%v err=%v", r, err)
			}
		}), 0.0, "zero-alloc SourceIDs refusal")
	}
	end, peerWeak, svcWeak := func() (BodyRoundEnd, weak.Pointer[peer], weak.Pointer[Service]) {
		f2 := newBodyTestFixture(t, 0)
		e, rOpen := f2.round(t, bodyTestLimits(), 0).End(), f2.round(t, bodyTestLimits(), 0)
		require(t, rOpen.RequestBlock(context.Background(), f2.ids[0], bodyTarget(1, false, 0)) == nil && rOpen.RequestDiscovery(context.Background(), f2.ids[0], GetBlocksPayload{}) == nil, "open owners")
		pw, sw := weak.Make(f2.peers[0]), weak.Make(f2.s)
		requireReturned(t, lifecycleClose(f2.s), "Close with open round owners")
		require(t, bodyReqVal(f2.s, func(r *bodyRequester) bool { return len(r.current)+len(r.activeDiscovery)+len(r.sessions) == 0 }), "finishBodyRequester left owners")
		f2.peers, f2.s, f2.h = nil, nil, nil
		return e, pw, sw
	}()
	runtime.GC()
	require(t, peerWeak.Value() == nil && svcWeak.Value() == nil, "BodyRoundEnd retains peer or Service pointer post-Close")
	runtime.KeepAlive(end)
	checkTerminal := func(name string, act func(*bodyTestFixture, *BodyRound)) {
		f, ctx, owner := newBodyTestFixture(t, 0), newImageHookCtx(), newImageHookCtx()
		round, called := f.roundCtx(t, owner, f.config(bodyTestLimits(), 0)), atomic.Bool{}
		ctx.onStop = func() { called.Store(true); panic("caller stop invoked") }
		owner.onStop = ctx.onStop
		require(t, round.RequestBlock(ctx, f.ids[0], bodyTarget(1, false, 0)) == nil && round.RequestDiscovery(ctx, f.ids[0], GetBlocksPayload{}) == nil, "admit owners")
		inst, disc := f.currentAttempt(bodyHash(1)), f.activeDiscovery(0)
		act(f, round)
		require(t, !called.Load() && inst.ref.Load() == nil && disc.ref.Load() == nil && !inst.timer.Stop() && !disc.timer.Stop(), "terminal %s", name)
		clockReads, ctxReads, ownerReads := f.clock.readCount(), ctx.readCounts(), owner.readCounts()
		require(t, ctx.endAndRun(context.Canceled) == 0 && owner.endAndRun(context.Canceled) == 0 && f.clock.readCount() == clockReads && ctx.readCounts() == ctxReads && owner.readCounts() == ownerReads, "retirement left external registrations or accessed an expired owner")
	}
	checkTerminal("end", func(_ *bodyTestFixture, r *BodyRound) { r.End() })
	checkTerminal("disconnect", func(f *bodyTestFixture, _ *BodyRound) { f.s.unregisterPeer(f.peers[0]) })
	checkTerminal("close", func(f *bodyTestFixture, _ *BodyRound) { requireReturned(t, lifecycleClose(f.s), "Close") })
	f2, r2, ctx2 := newBodyHookRound(t)
	stop2 := atomic.Bool{}
	ctx2.onStop = func() { stop2.Store(true); panic("stop2") }
	must(t, r2.RequestBlock(ctx2, f2.ids[0], bodyTarget(2, false, 0)), "admit block")
	inst2 := f2.currentAttempt(bodyHash(2))
	require(t, inst2 != nil && inst2.timer.Stop(), "assignment retained for unregister")
	addr2 := f2.ids[0]
	f2.s.outboundAddrs = []string{addr2}
	f2.clock.onReadFrom("p2p.(*Service).retireBodyPeer", func(time.Time) time.Time { panic("clock panic") })
	require(t, awaitImageResult(t, goBodyUnwound(func() error { f2.s.unregisterPeer(f2.peers[0]); return nil }), "unregister unwind") == any("clock panic") && len(f2.s.cfg.PeerManager.Snapshot()) == 0, "unregister unwind / snapshot")
	reconnectScheduled, replacement := !f2.s.isReconnectDue(addr2, f2.clock.Now()), f2.addSession(t, addr2, "192.0.2.88:9", 7)
	peerStates := f2.s.cfg.PeerManager.Snapshot()
	require(t, len(peerStates) == 1 && peerStates[0].RemoteVersion.PrunedBelowHeight == 7, "peer registry kept the retired session: %+v", peerStates)
	require(t, reconnectScheduled && f2.s.PeerLifecycleExits() == 1, "unregister did not schedule reconnect or record exit")
	require(t, !stop2.Load() && inst2.ref.Load() == nil && f2.owners(r2, 0).current == 0 && errors.Is(inst2.end.resolve(), errBodyDisconnected) && f2.requireLocksFree(t) && f2.leases() == 0, "panic fallback detached without stop")
	must(t, f2.round(t, bodyTestLimits(), replacement).RequestBlock(context.Background(), addr2, bodyTarget(2, false, 0)), "replacement admits the retired hash")
	t.Run("cancellation error can reenter End before Close", inImageBubble(func(t *testing.T) {
		var endInErr BodyRoundEnd
		var stopErr atomic.Bool
		fErr, rErr, cErr := newBodyHookRound(t)
		errHold, releaseErr := newReplyHold(t, 0)
		cErr.onSecondErr, cErr.onStop = func() {
			if !bodyMutexFree(&fErr.s.bodyRequester.mu) {
				t.Errorf("mutex held during reentrant callback")
			} else {
				endInErr = rErr.End()
			}
			errHold.wait()
		}, func() { stopErr.Store(true) }
		fErr.clock.onNextRead(func(now time.Time) time.Time { cErr.end(context.Canceled); return now })
		doneErr := fErr.goBlock(rErr, cErr, 0, bodyTarget(1, false, 0))
		requireChannelClosed(t, errHold.entered, "reentrant Context.Err entered")
		closedErr := lifecycleClose(fErr.s)
		waitDraining(t, fErr.s)
		releaseErr()
		requireEqual(t, awaitImageResult(t, doneErr, "reentrant End in Context.Err"), context.Canceled, "reentrant End in Context.Err")
		requireReturned(t, closedErr, "Close after reentrant End in Context.Err")
		oErr := fErr.owners(rErr, 0)
		require(t, endInErr != (BodyRoundEnd{}) && rErr.End() == endInErr && !stopErr.Load() && len(fErr.wires[0].bytes()) == 0 && fErr.leases() == 0 && oErr.attempted == 0 && oErr.hashes == 0 && oErr.perPeer == (bodyUnitVector{}) && oErr.global == (bodyUnitVector{}) && fErr.requireLocksFree(t), "reentrant End in Context.Err state: %+v", oErr)
	}))
	reqGC, ownGC, sw := newImageHookCtx(), newImageHookCtx(), weak.Pointer[Service]{}
	require(t, t.Run("closed requester releases parents", inImageBubble(func(t *testing.T) {
		f := newBodyTestFixture(t, 0)
		must(t, f.roundCtx(t, ownGC, f.config(bodyTestLimits(), 0)).RequestBlock(reqGC, f.ids[0], bodyTarget(1, false, 0)), "seed closed service")
		sw = weak.Make(f.s)
		requireReturned(t, lifecycleClose(f.s), "Close")
		f.peers, f.conns, f.wires, f.s, f.h = nil, nil, nil, nil, nil
	})), "closed requester releases parents")
	runtime.GC()
	require(t, sw.Value() == nil, "retained callback keeps Service alive")
	runtime.KeepAlive(reqGC)
	runtime.KeepAlive(ownGC)
	t.Run("failed frame retires peer before closing the connection", func(t *testing.T) {
		f, bg := newBodyTestFixture(t, 0, 0), context.Background()
		p, conn, addr, limits := f.peers[0], f.conns[0], f.ids[0], bodyTestLimits()
		local, remote := net.Pipe()
		conn.Conn = local
		t.Cleanup(func() { _ = local.Close(); _ = remote.Close() })
		limits.Global.SourceAttempts, limits.Global.LocatorDiscoveries, limits.Global.PendingNetworkBytes = 5, 2, 99
		roundCtx, reqCtxA := newImageHookCtx(), newImageHookCtx()
		round := f.roundCtx(t, roundCtx, f.config(limits, 0, 1))
		must(t, round.RequestBlock(bg, addr, bodyTarget(3, false, 0)), "seed sibling assignment")
		must(t, round.RequestDiscovery(bg, addr, GetBlocksPayload{}), "seed sibling discovery")
		writeHold, releaseA := newReplyHold(t, 0)
		closeHold, releaseClose := newReplyHold(t, 0)
		writeErr, writes := errors.New("scripted write failure"), atomic.Int32{}
		var secondSawOpen, unlocked, firstClose atomic.Bool
		var closeErr error
		conn.closeHook = func() {
			if firstClose.CompareAndSwap(false, true) {
				unlocked.Store(bodyMutexFree(&p.writeMu))
				closeErr = local.Close()
				closeHold.wait()
			}
		}
		conn.writeHook = func(b []byte) (int, error) {
			if writes.Add(1) == 1 {
				writeHold.wait()
				return 0, writeErr
			}
			secondSawOpen.Store(secondSawOpen.Load() || !isClosed(conn.closed))
			return local.Write(b)
		}
		var stopA, stopRound atomic.Bool
		reqCtxA.onStop, roundCtx.onStop = func() { stopA.Store(bodyMutexFree(&p.writeMu) && bodyMutexFree(&f.s.bodyRequester.mu)) }, func() { stopRound.Store(true) }
		doneA := f.goBlock(round, reqCtxA, 0, bodyTarget(1, false, 0))
		requireChannelClosed(t, writeHold.entered, "request A in write")
		doneB := f.goBlock(round, bg, 0, bodyTarget(2, false, 0))
		requireParked(t, "request B parked on writeMu", "p2p.(*BodyRound).lockWrite(")
		releaseA()
		requireChannelClosed(t, closeHold.entered, "underlying connection closed")
		must(t, closeErr, "close underlying connection")
		probe := newImageHookCtx()
		probe.onAfterFunc = func() { probe.end(context.Canceled) }
		requireEqual(t, round.RequestBlock(probe, addr, bodyTarget(4, false, 0)), errBodyDisconnected, "new request while connection Close is held")
		requireEqual(t, awaitImageResult(t, doneB, "request B"), errBodyDisconnected, "already admitted waiter")
		discovery := GetBlocksPayload{LocatorHashes: [][32]byte{bodyHash(8), bodyHash(9)}}
		requireEqual(t, round.RequestDiscovery(bg, f.ids[1], discovery), errBodyLimit, "closing writer still holds bytes against healthy discovery")
		unwinding := bodyUsage(3, 0, 3, 1, 33)
		f.requireUsage(t, round, 0, unwinding, unwinding, "closing write retains pending bytes")
		releaseClose()
		require(t, errors.Is(awaitImageResult(t, doneA, "request A"), writeErr) && !stopA.Load() && !stopRound.Load() && isClosed(conn.closed) && errors.Is(round.RequestBlock(bg, addr, bodyTarget(4, false, 0)), errBodyDisconnected) && errors.Is(round.RequestDiscovery(bg, addr, GetBlocksPayload{}), errBodyDisconnected) && errors.Is(f.tryRound(limits, 0), errBodySourceSet) && !round.RetireDiscovery(addr) && !secondSawOpen.Load() && !unlocked.Load() && writes.Load() == 1, "post-close write/disconnect state")
		f.requireFault(t, 0, 1, writeErr.Error(), "failed body connection")
		require(t, round.RequestBlock(bg, f.ids[1], bodyTarget(3, false, 0)) == nil && round.RequestBlock(bg, f.ids[1], bodyTarget(1, false, 0)) == nil && f.requireWirePayloads(t, 1, messageGetData, wantBlockWire(bodyHash(3)), wantBlockWire(bodyHash(1))) && round.RequestDiscovery(bg, f.ids[1], discovery) == nil, "reused hashes / healthy discovery")
		replacement := f.addSession(t, addr, "192.0.2.88:9", 0)
		must(t, f.round(t, limits, replacement).RequestBlock(bg, addr, bodyTarget(2, false, 0)), "replacement session admits body work")
	})
	t.Run("handleConn read and announcement exits retire before LastError", func(t *testing.T) {
		for _, mode := range []string{"sendcmpct", "getblocks", "read"} {
			t.Run(mode, func(t *testing.T) { runBodyHandleConnExit(t, mode) })
		}
	})
	t.Run("peer retirement and the deadline timer preserve the end reason", inImageBubble(func(t *testing.T) {
		f, lim, limRD := newBodyTestFixture(t, 0, 0, 0, 0, 0, 0, 0), bodyTestLimits(10*time.Second), bodyTestLimits(time.Hour, 20*time.Second)
		cEnd, cPeer, cT, cSample := newImageHookCtx(), newImageHookCtx(), newImageHookCtx(), newImageHookCtx()
		r := []*BodyRound{f.round(t, lim, 0), f.round(t, lim, 1), f.round(t, lim, 2), f.round(t, bodyTestLimits(time.Hour), 3), f.round(t, limRD, 4), f.round(t, limRD, 5), f.round(t, bodyTestLimits(time.Hour), 6)}
		rel := []func() error{f.holdWrite(t, 0), f.holdWrite(t, 1), f.holdWrite(t, 2), f.holdWrite(t, 3), f.holdWrite(t, 4), f.holdWrite(t, 5), f.holdWrite(t, 6)}
		ch := []<-chan error{f.goBlock(r[0], context.Background(), 0, bodyTarget(1, false, 0)), f.goDiscovery(r[1], context.Background(), 1, GetBlocksPayload{}), f.goBlock(r[2], cEnd, 2, bodyTarget(2, false, 0)), f.goBlock(r[3], cPeer, 3, bodyTarget(3, false, 0)), f.goBlock(r[4], context.Background(), 4, bodyTarget(5, false, 0)), f.goDiscovery(r[5], context.Background(), 5, GetBlocksPayload{}), f.goBlock(r[6], cSample, 6, bodyTarget(6, false, 0))}
		synctest.Wait()
		cEnd.end(context.Canceled)
		cPeer.end(context.Canceled)
		inst0, instDisc := f.currentAttempt(bodyHash(1)), f.activeDiscovery(1)
		f.clock.add(10*time.Second + time.Nanosecond)
		_, _ = r[0].End(), r[2].End()
		f.s.unregisterPeer(f.peers[1])
		f.s.retireBodyPeer(f.peers[3])
		require(t, errors.Is(inst0.end.resolve(), errBodyExpired) && errors.Is(instDisc.end.resolve(), errBodyExpired), "priority end lost: %+v %+v", inst0.end, instDisc.end)
		f.clock.add(10*time.Second - time.Nanosecond)
		r[4].End()
		f.s.retireBodyPeer(f.peers[5])
		f.clock.onNextRead(func(now time.Time) time.Time { cSample.end(context.Canceled); return now })
		f.s.retireBodyPeer(f.peers[6])
		for i, want := range []error{errBodyExpired, errBodyExpired, context.Canceled, context.Canceled, errBodyRoundDeadline, errBodyRoundDeadline, context.Canceled} {
			require(t, rel[i]() == nil && errors.Is(awaitImageResult(t, ch[i], "owner"), want), "priority owner end")
		}
		stall, stopT := f.wires[0].armStallAfter(0), atomic.Bool{}
		cT.onStop = func() { stopT.Store(true) }
		blkT := f.goBlock(f.round(t, bodyTestLimits(10*time.Millisecond), 0), cT, 0, bodyTarget(4, false, 0))
		requireChannelClosed(t, stall.entered, "stalled timer")
		instT := f.currentAttempt(bodyHash(4))
		cT.end(context.Canceled)
		f.advanceBubble(10*time.Millisecond+time.Nanosecond, 10*time.Millisecond+time.Nanosecond)
		require(t, !stopT.Load() && instT.retired && errors.Is(instT.end.resolve(), context.Canceled), "byTimer priority lost: %+v", instT.end)
		stall.release <- nil
		must(t, awaitImageResult(t, blkT, "byTimer write"), "byTimer write")
	}))
	t.Run("cancel before commitLocked leaves zero charges", func(t *testing.T) {
		for _, disc := range []bool{false, true} {
			f, lim := newBodyTestFixture(t, 0), bodyTestLimits()
			lim.PerPeer, lim.Global = BodyUnits{1, 1, 1, 1, 64}, BodyUnits{2, 2, 2, 2, 128}
			round := f.round(t, lim, 0)
			liveCtx, cancel := context.WithCancel(context.Background())
			defer cancel()
			f.clock.onNextRead(func(now time.Time) time.Time { cancel(); return now })
			err, o := f.reqOp(round, liveCtx, 0, disc, 0, bodyTarget(1, false, 0)), f.owners(round, 0)
			require(t, errors.Is(err, context.Canceled) && !round.RetireDiscovery(f.ids[0]) && o.attempted == 0 && o.hashes == 0 && o.perPeer == (bodyUnitVector{}) && o.global == (bodyUnitVector{}) && f.reqOp(round, context.Background(), 0, disc, 0, bodyTarget(2, false, 0)) == nil, "got err=%v o=%+v", err, o)
		}
	})
	t.Run("admitLocked samples Now once after lock wait", func(t *testing.T) {
		f := newBodyTestFixture(t, 0, 0)
		round, rRD := f.round(t, bodyTestLimits(10*time.Millisecond, time.Hour), 0), f.round(t, bodyTestLimits(10*time.Millisecond, time.Hour), 1)
		waitAdmit := func(r *BodyRound, sess int, hash byte, advance time.Duration, want error) {
			imageSpin(t, f.s.bodyRequester.mu.TryLock, "body requester mutex")
			unlockRequester := sync.OnceFunc(f.s.bodyRequester.mu.Unlock)
			defer unlockRequester()
			done := f.goBlock(r, context.Background(), sess, bodyTarget(hash, false, 0))
			waitUntil(t, func() bool { return goroutineParked("[sync.Mutex.Lock", "p2p.(*BodyRound).admitLocked(") }, "admitLocked parked")
			f.clock.add(advance)
			unlockRequester()
			requireEqual(t, awaitImageResult(t, done, "post-lock admit"), want, "post-lock admit")
		}
		waitAdmit(round, 0, 1, time.Second, nil)
		waitAdmit(rRD, 1, 2, time.Hour, errBodyRoundDeadline)
		o1 := f.owners(rRD, 1)
		require(t, f.requireWirePayloads(t, 0, messageGetData, wantBlockWire(bodyHash(1))) && o1.current == 0 && len(f.wires[1].bytes()) == 0 && o1.attempted == 0 && o1.hashes == 0 && o1.perPeer == (bodyUnitVector{}) && o1.global == (bodyUnitVector{}), "RD wait left charges/bytes: %+v", o1)
	})
	t.Run("handleConn clean io.EOF retires body peer before finishBlockRetry", func(t *testing.T) {
		const addr = "198.51.100.43:19110"
		var armRetry atomic.Bool
		rig := startBodyPipe(t, addr, messageGetData, &armRetry, net.ErrClosed)
		rig.sendPair()
		armRetry.Store(true)
		slot := armBlockRetrySlot(t, rig.cur, [32]byte{0xab}, blockRetryReleased(), time.Now())
		requireChannelClosed(t, rig.entered, "retry writer parked")
		must(t, rig.remote.Close(), "clean io.EOF")
		requireChannelClosed(t, rig.rc.closed, "retry cleanup closed conn")
		requireParked(t, "worker waiting in finishBlockRetry", "[chan receive]", "p2p.(*peer).finishBlockRetry(", "p2p.(*Service).handleConn(")
		_, errRound := rig.s.BeginBodyRound(context.Background(), BodyRoundConfig{SourceIDs: []string{addr}, Limits: bodyTestLimits()})
		require(t, rig.cur.bodyRetired.Load() && bodyReqVal(rig.s, func(r *bodyRequester) bool { return len(r.current)+len(r.activeDiscovery)+len(r.sessions) == 0 }) && errors.Is(errRound, errBodySourceSet) && errors.Is(rig.round.RequestBlock(context.Background(), addr, bodyTarget(2, false, 0)), errBodyDisconnected), "finishBlockRetry ops: %v", errRound)
		rig.release()
		requireChannelClosed(t, rig.workerDone, "worker exit")
		requireChannelClosed(t, slot.done, "retry lease released")
	})
	t.Run("body admissions during IMAGE retirement", func(t *testing.T) {
		f := newBodyTestFixture(t, 0, 0)
		r, bg, target := f.round(t, bodyTestLimits(), 0, 1), context.Background(), bodyTarget(1, false, 0)
		last := f.round(t, bodyTestLimits(), 0)
		must(t, r.RequestBlock(bg, f.ids[0], target), "seed old session")
		unlock := bodyLockOnce(&f.s.imageRequester.mu)
		defer unlock()
		done := goBodyErr(func() error { f.s.unregisterPeer(f.peers[0]); return nil })
		requireParked(t, "unregistration waiting on IMAGE", "[sync.Mutex.Lock", "p2p.(*Service).retireImagePeer(")
		require(t, errors.Is(r.RequestDiscovery(bg, f.ids[0], GetBlocksPayload{}), errBodyDisconnected) && r.RequestBlock(bg, f.ids[1], target) == nil, "body refusal / reassign while IMAGE waits")
		cfg := f.config(bodyTestLimits(), f.addSession(t, f.ids[0], "192.0.2.90:9", 0))
		cfg.PrevEnd = new(last.End())
		f.roundCtx(t, bg, cfg)
		unlock()
		must(t, awaitImageResult(t, done, "unregister"), "unregister")
	})
	t.Run("retireImagePeer panic still retires body peer under unregisterPeer", inImageBubble(func(t *testing.T) {
		f, round, _ := newBodyHookRound(t)
		imgRound, err := f.s.BeginImageRound(context.Background(), ImageRoundConfig{SourceIDs: []string{f.ids[0]}, Anchor: imageTestAnchor, Limits: imageTestLimits()})
		must(t, err, "BeginImageRound")
		_, err = imgRound.Request(context.Background(), f.ids[0], imageStart(1), imageTestByteLimit)
		require(t, err == nil && round.RequestBlock(context.Background(), f.ids[0], bodyTarget(1, false, 0)) == nil, "admit image and body")
		inst := f.currentAttempt(bodyHash(1))
		f.clock.onReadFrom("p2p.(*Service).retireImagePeer", func(time.Time) time.Time { panic("image retire panic") })
		require(t, requireBodyUnwound(t, f, any("image retire panic"), f.leases(), func() error { f.s.unregisterPeer(f.peers[0]); return nil }) && f.peers[0].bodyRetired.Load() && bodyReqVal(f.s, func(r *bodyRequester) bool { return len(r.current)+len(r.sessions) == 0 }) && inst.retired && errors.Is(inst.end.resolve(), errBodyDisconnected), "body peer not retired after retireImagePeer panic")
	}))
}

type bodyReadExitGateConn struct {
	net.Conn
	beforeRead    func()
	holdReadError func()
}

func (c bodyReadExitGateConn) Read(p []byte) (int, error) {
	c.beforeRead()
	n, err := c.Conn.Read(p)
	if err != nil {
		c.holdReadError()
	}
	return n, err
}

func TestBodyRequesterOptionalSend(t *testing.T) {
	for _, disconnected := range []bool{false, true} {
		t.Run(fmt.Sprintf("disconnected=%t", disconnected), func(t *testing.T) {
			f := newBodyTestFixture(t, 0)
			p, bg := f.peers[0], context.Background()
			round := f.round(t, bodyTestLimits(), 0)
			if disconnected {
				local, remote := net.Pipe()
				p.conn = local
				must(t, remote.Close(), "close remote endpoint")
			} else {
				transport := f.conns[0].Conn
				f.conns[0].Conn = bodyDeadlineConn{transport, func() error {
					f.conns[0].Conn = transport
					return io.ErrShortWrite
				}}
			}
			plan := node.DARelayPrefetchPlan{DAID: daRelayTestID(1), PeerKey: f.ids[0], Indexes: []uint16{0}}
			f.s.sendDAPrefetchPlan(map[string]*peer{f.ids[0]: p}, plan)
			err := round.RequestBlock(bg, f.ids[0], bodyTarget(1, false, 0))
			if disconnected {
				require(t, errors.Is(err, errBodyDisconnected) && errors.Is(f.tryRound(bodyTestLimits(), 0), errBodySourceSet), "request/round after remote close")
				return
			}
			require(t, err == nil && f.tryRound(bodyTestLimits(), 0) == nil, "body request/round after recoverable deadline error")
		})
	}
}

type bodyDeadlineConn struct {
	net.Conn
	set func() error
}

func (c bodyDeadlineConn) SetWriteDeadline(time.Time) error { return c.set() }
func TestBodyRequesterCloseJoinsCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newBodyTestFixture(t, 0)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		r := f.round(t, bodyTestLimits(), 0)
		must(t, r.RequestBlock(ctx, f.ids[0], bodyTarget(1, false, 0)), "admit cancellable assignment")
		hold, releaseClose := newReplyHold(t, 0)
		f.conns[0].closeHook = sync.OnceFunc(hold.wait)
		done := lifecycleClose(f.s)
		<-hold.entered
		unlock := bodyLockOnce(&f.s.lifecycleMu)
		defer unlock()
		cancel()
		imageSpin(t, func() bool { return goroutineParked("[sync.Mutex.Lock", "transferBodyWatcher(", "watchAttempt(") }, "cancellation waiting on the lifecycle gate")
		releaseClose()
		imageSpin(t, func() bool {
			return isClosed(f.s.closeDone) || goroutineParked("sync.(*WaitGroup).Wait(", "finishBodyRequester(")
		}, "Close joined the watcher or returned")
		require(t, !isClosed(f.s.closeDone), "Close returned while cancellation was still running")
		unlock()
		must(t, <-done, "Close after watcher exit")
	})
}

func TestBodyRequesterInventoryTerminalClose(t *testing.T) {
	for _, written := range []int{0, 1} {
		for _, replace := range []bool{false, true} {
			t.Run(fmt.Sprintf("bytes=%d/replace=%t", written, replace), func(t *testing.T) { checkBodyInventoryTerminalClose(t, written, replace) })
		}
	}
}

func checkBodyInventoryTerminalClose(t *testing.T, written int, replace bool) {
	t.Helper()
	const addr = "198.51.100.45:19110"
	bg, f := context.Background(), newBodyTestFixture(t, 0)
	blockRetryService(t, f.s)
	local, remote := net.Pipe()
	t.Cleanup(func() { _ = local.Close(); _ = remote.Close() })
	readHold, releaseRead := newReplyHold(t, 0)
	var handshakeDone atomic.Bool
	reading := make(chan struct{})
	signalRead := sync.OnceFunc(func() { close(reading) })
	conn := newBlockRetryConn(bodyReadExitGateConn{
		Conn: endpointConn{Conn: local, remote: stubAddr(addr)},
		beforeRead: func() {
			if handshakeDone.Load() {
				signalRead()
			}
		},
		holdReadError: sync.OnceFunc(readHold.wait),
	})
	worker, readCommand := startImagePipeWorker(t, f.s, conn, remote), bodyPipeReader(t, f.s, remote)
	// The remote's final verack has been consumed; the worker cannot start its
	// frame read until we drain getaddr. Closing before Read can fail at SetReadDeadline instead.
	handshakeDone.Store(true)
	for readCommand() != messageGetAddr {
	}
	requireChannelClosed(t, reading, "worker entered post-handshake socket read")
	current := f.serviceEntry(addr)
	require(t, current != nil, "inbound peer missing from registry")
	limits := bodyTestLimits()
	limits.Global.SourceAttempts = 2
	round := f.roundCtx(t, bg, BodyRoundConfig{SourceIDs: []string{addr, f.ids[0]}, Limits: limits})
	ctx, stopped, target := newImageHookCtx(), atomic.Int32{}, bodyTarget(1, false, 0)
	ctx.onStop = func() { stopped.Add(1) }
	sendBodyPipePair(t, f.s, remote, round, ctx, addr, target)
	last := f.roundCtx(t, bg, BodyRoundConfig{SourceIDs: []string{addr}, Limits: limits})
	diagnosticHold, releaseDiagnostic := newReplyHold(t, 0)
	fault := bodyWriteFormatError{unwind: sync.OnceFunc(diagnosticHold.wait)}
	var failed, writeAfter atomic.Bool
	socketHold, releaseClose := newReplyHold(t, 0)
	conn.mu.Lock()
	conn.writeHook = func(b []byte) (int, error) {
		if failed.CompareAndSwap(false, true) {
			return written, fault
		}
		writeAfter.Store(true)
		return len(b), nil
	}
	conn.closeHook = sync.OnceFunc(socketHold.wait)
	conn.mu.Unlock()
	inventory := goBodyErr(func() error {
		return f.s.broadcastInventoryToPeers([]*peer{current}, []InventoryVector{{Type: MSG_BLOCK, Hash: bodyHash(2)}})
	})
	requireChannelClosed(t, diagnosticHold.entered, "terminal write reached diagnostic formatting")
	lastBefore := f.owners(last, -1)
	requireEqual(t, last.RequestBlock(bg, addr, bodyTarget(3, false, 0)), errBodyDisconnected, "single-source round during terminal diagnostic")
	require(t, f.owners(last, -1) == lastBefore && !writeAfter.Load() && bodyReqVal(f.s, func(*bodyRequester) bool { return !last.closed && last.end == (BodyRoundEnd{}) }), "single-source round mutated on terminal refusal")
	requireEqual(t, round.RequestBlock(bg, addr, bodyTarget(3, false, 0)), errBodyDisconnected, "session during terminal diagnostic")
	if replace {
		fresh := f.addSession(t, addr, "192.0.2.91:9", 0)
		rFresh := f.roundCtx(t, bg, BodyRoundConfig{SourceIDs: []string{f.ids[fresh]}, Limits: limits, PrevEnd: new(last.End()), DurableProgress: false})
		must(t, rFresh.RequestBlock(bg, f.ids[fresh], bodyTarget(4, false, 0)), "replacement block while diagnostic parked")
	}
	must(t, round.RequestBlock(bg, f.ids[0], target), "reassign while diagnostic is pending")
	releaseDiagnostic()
	requireChannelClosed(t, socketHold.entered, "inventory close entered underlying socket")
	probe := newImageHookCtx()
	probe.onAfterFunc = func() { probe.end(context.Canceled) }
	requireEqual(t, round.RequestBlock(probe, addr, bodyTarget(3, false, 0)), errBodyDisconnected, "body refusal while underlying Close is held")
	releaseClose()
	must(t, awaitImageResult(t, inventory, "inventory broadcast"), "inventory broadcast")
	requireChannelClosed(t, readHold.entered, "worker blocked before handling socket read failure")
	require(t, errors.Is(round.RequestBlock(bg, addr, bodyTarget(3, false, 0)), errBodyDisconnected) && errors.Is(round.RequestDiscovery(bg, addr, GetBlocksPayload{}), errBodyDisconnected), "next body/discovery after inventory close")
	if !replace {
		_, err := f.s.BeginBodyRound(bg, BodyRoundConfig{SourceIDs: []string{addr}, Limits: limits})
		requireEqual(t, err, errBodySourceSet, "new round after inventory close")
	}
	require(t, !round.RetireDiscovery(addr) && current.snapshotState().LastError == fault.Error() && stopped.Load() == 0, "discovery/diagnostic/stop mismatch")
	releaseRead()
	requireChannelClosed(t, worker, "worker exit")
}

type bodyPipeRig struct {
	s                 *Service
	remote            net.Conn
	cur               *peer
	workerDone        <-chan struct{}
	round             *BodyRound
	rc                *blockRetryConn
	entered           chan struct{}
	release, sendPair func()
	readRemote        func() string
}

func bodyPipeReader(t *testing.T, s *Service, remote net.Conn) func() string {
	return func() string {
		t.Helper()
		must(t, remote.SetReadDeadline(time.Now().Add(5*time.Second)), "set remote read deadline")
		defer func() { _ = remote.SetReadDeadline(time.Time{}) }()
		cfg := s.cfg.PeerRuntimeConfig
		frame, err := readFrame(remote, networkMagic(cfg.Network), cfg.MaxMessageSize)
		must(t, err, "read remote frame")
		return frame.Command
	}
}

func startBodyPipe(t *testing.T, addr, hookCmd string, arm *atomic.Bool, hookErr error) bodyPipeRig {
	t.Helper()
	s := blockRetryService(t, newTestHarness(t, 0, "127.0.0.1:0", nil).service)
	local, remote := net.Pipe()
	t.Cleanup(func() { _ = remote.Close(); requireReturned(t, lifecycleClose(s), "Close") })
	hold, release := newReplyHold(t, 0)
	wait, failed, ec := sync.OnceFunc(hold.wait), atomic.Bool{}, endpointConn{Conn: local, remote: stubAddr(addr)}
	rc, wireConn := (*blockRetryConn)(nil), net.Conn(imageReadFailureConn{ec})
	if hookCmd != "" {
		rc = newBlockRetryConn(map[bool]net.Conn{false: ec, true: bodyNoWriteDeadlineConn{ec}}[arm == nil])
		rc.writeHook = func(b []byte) (int, error) {
			if failed.Load() {
				if arm == nil {
					t.Error("attempted write after terminal announcement")
				}
				return 0, hookErr
			}
			if (arm == nil || arm.Load()) && len(b) == wireHeaderSize && string(bytes.TrimRight(b[4:16], "\x00")) == hookCmd {
				wait()
				failed.Store(true)
				return 0, hookErr
			}
			return local.Write(b)
		}
		wireConn = rc
	}
	workerDone, readRemote := startImagePipeWorker(t, s, wireConn, remote), bodyPipeReader(t, s, remote)
	for (hookCmd == "" || arm != nil) && readRemote() != messageGetAddr {
	}
	var cur *peer
	waitUntil(t, func() bool { s.peersMu.RLock(); cur = s.peers[addr]; s.peersMu.RUnlock(); return cur != nil }, "peer registration")
	round, err := s.BeginBodyRound(context.Background(), BodyRoundConfig{SourceIDs: []string{addr}, Limits: bodyTestLimits()})
	must(t, err, "BeginBodyRound")
	sendPair := func() { sendBodyPipePair(t, s, remote, round, context.Background(), addr, bodyTarget(1, false, 0)) }
	return bodyPipeRig{s, remote, cur, workerDone, round, rc, hold.entered, release, sendPair, readRemote}
}

func sendBodyPipePair(t *testing.T, s *Service, remote net.Conn, r *BodyRound, ctx context.Context, addr string, target BodyTarget) {
	t.Helper()
	cfg := s.cfg.PeerRuntimeConfig
	send := func(cmd string, fn func() error) {
		type readRes struct {
			cmd string
			err error
		}
		must(t, remote.SetReadDeadline(time.Now().Add(5*time.Second)), "set remote read deadline")
		done, got := goBodyErr(fn), make(chan readRes, 1)
		go func() {
			frame, err := readFrame(remote, networkMagic(cfg.Network), cfg.MaxMessageSize)
			got <- readRes{frame.Command, err}
		}()
		defer func() { _ = remote.SetReadDeadline(time.Time{}) }()
		res, reqErr := readRes{}, error(nil)
		select {
		case res = <-got:
			if res.err != nil {
				select {
				case reqErr = <-done:
					must(t, reqErr, cmd)
				default:
				}
				must(t, res.err, "read remote frame")
			}
			reqErr = awaitImageResult(t, done, cmd)
		case reqErr = <-done:
			if reqErr != nil {
				_ = remote.SetReadDeadline(time.Now())
			}
			res = <-got
		}
		require(t, reqErr == nil && res.err == nil && res.cmd == cmd, "%s: req=%v read=%v cmd=%q", cmd, reqErr, res.err, res.cmd)
	}
	send(messageGetData, func() error { return r.RequestBlock(ctx, addr, target) })
	send(messageGetBlk, func() error { return r.RequestDiscovery(ctx, addr, GetBlocksPayload{}) })
}

func runBodyHandleConnExit(t *testing.T, mode string) {
	t.Helper()
	const addr = "198.51.100.41:19110"
	cmd, wantErr := "", io.ErrUnexpectedEOF
	if mode != "read" {
		cmd, wantErr = mode, errors.New("scripted announcement failure")
	}
	rig := startBodyPipe(t, addr, cmd, nil, wantErr)
	if mode == "getblocks" {
		requireEqual(t, rig.readRemote(), messageSendCmpct, "first announcement")
	}
	parked, endPipe := ([]<-chan error)(nil), rig.release
	if mode == "read" {
		rig.sendPair()
		requireParked(t, "worker waiting for frame", "[select", "net.(*pipe).read(", "p2p.(*peer).run(")
		endPipe = func() { must(t, rig.remote.Close(), "close remote pipe") }
	} else {
		requireChannelClosed(t, rig.entered, "target announcement")
		parked = []<-chan error{goBodyErr(func() error { return rig.round.RequestBlock(context.Background(), addr, bodyTarget(1, false, 0)) }), goBodyErr(func() error { return rig.round.RequestDiscovery(context.Background(), addr, GetBlocksPayload{}) })}
		imageSpin(t, func() bool {
			return bodyReqVal(rig.s, func(r *bodyRequester) bool { return len(r.current)+len(r.activeDiscovery) == 2 })
		}, "parked body owners")
	}
	rig.s.peersMu.Lock()
	unlockPeers := sync.OnceFunc(rig.s.peersMu.Unlock)
	defer unlockPeers()
	endPipe()
	requireParked(t, "worker waiting to publish diagnostics", "[sync.RWMutex.RLock", "p2p.(*Service).publishPeerStateIfOwner(", "p2p.(*Service).handleConn(")
	require(t, rig.cur.bodyRetired.Load() && bodyReqVal(rig.s, func(r *bodyRequester) bool { return len(r.current)+len(r.activeDiscovery)+len(r.sessions) == 0 }) && errors.Is(rig.round.RequestBlock(context.Background(), addr, bodyTarget(2, false, 0)), errBodyDisconnected) && errors.Is(rig.round.RequestDiscovery(context.Background(), addr, GetBlocksPayload{}), errBodyDisconnected), "body requester retired before diagnostics")
	unlockPeers()
	requireChannelClosed(t, rig.workerDone, "worker exit")
	for _, ch := range parked {
		requireEqual(t, awaitImageResult(t, ch, "parked owner"), errBodyDisconnected, "parked owner after terminal frame")
	}
	require(t, bodyReqVal(rig.s, func(*bodyRequester) bool { return rig.round.global[unitBodyPendingNetworkBytes] == 0 }) && rig.cur.snapshotState().LastError == wantErr.Error(), "post-exit pending/diag")
}

func TestBodyRequesterErrorPrecedence(t *testing.T) {
	maxWall := time.Unix(imageMaxWall, 999999999)
	fClosed, rClosedSvc, _ := newBodyHookRound(t)
	requireReturned(t, lifecycleClose(fClosed.s), "Close")
	f := newBodyTestFixture(t, 0)
	t0, end := f.clock.Now(), f.round(t, bodyTestLimits(), 0).End()
	_, err := fClosed.s.BeginBodyRound(imageNilCtx, BodyRoundConfig{})
	requireEqual(t, err, errServiceClosed, "closed precedes nil ctx")
	rd, peNow, peWall := time.Hour+time.Nanosecond, &BodyRoundEnd{endTime: time.Now(), retryBackoff: time.Second}, &BodyRoundEnd{endTime: maxWall, retryBackoff: time.Nanosecond}
	checkBegin := func(name string, ctx context.Context, at time.Time, mutate func(*BodyRoundConfig), want error) {
		f.clock.set(at)
		cfg := f.config(bodyTestLimits(), 0)
		mutate(&cfg)
		_, err := f.s.BeginBodyRound(ctx, cfg)
		requireEqual(t, err, want, name)
	}
	checkBegin("nil ctx beats bad limits", imageNilCtx, t0, func(c *BodyRoundConfig) { c.Limits.AttemptLifetime = 0; c.SourceIDs = nil }, errBodyNilContext)
	checkBegin("bad limits beat empty sources", context.Background(), t0, func(c *BodyRoundConfig) { c.Limits.RetryBackoff = 0; c.SourceIDs = nil; c.PrevEnd = &BodyRoundEnd{} }, errBodyPolicy)
	checkBegin("bad PrevEnd beats empty sources", context.Background(), t0, func(c *BodyRoundConfig) { c.PrevEnd, c.SourceIDs = &BodyRoundEnd{}, nil }, errBodyPolicy)
	checkBegin("PrevEnd clock mismatch beats DurableProgress", context.Background(), t0, func(c *BodyRoundConfig) { c.PrevEnd, c.DurableProgress = peNow, true }, errBodyPolicy)
	checkBegin("PrevEnd sum overflow beats DurableProgress", context.Background(), t0, func(c *BodyRoundConfig) { c.PrevEnd, c.DurableProgress = peWall, true }, errBodyPolicy)
	checkBegin("empty sources beat RD overflow", context.Background(), maxWall.Add(-time.Hour), func(c *BodyRoundConfig) { c.SourceIDs, c.Limits.RoundLifetime, c.PrevEnd = nil, rd, peNow }, errBodySourceSet)
	checkBegin("RD overflow beats backoff", context.Background(), maxWall.Add(-time.Hour), func(c *BodyRoundConfig) { c.Limits.RoundLifetime, c.PrevEnd = rd, &end }, errBodyPolicy)
	checkBegin("AttemptLifetime overflow beats DurableProgress", context.Background(), maxWall.Add(-time.Hour), func(c *BodyRoundConfig) { c.Limits.AttemptLifetime, c.PrevEnd, c.DurableProgress = rd, &end, true }, errBodyPolicy)
	t.Run("source closes at round admission sample", func(t *testing.T) {
		for _, want := range []error{errBodyPolicy, errBodyBackoff} {
			f, bg := newBodyTestFixture(t, 0), context.Background()
			f.peers[0].conn = &bodyTrackedConn{Conn: f.conns[0]}
			cfg := f.config(bodyTestLimits(), 0)
			if errors.Is(want, errBodyPolicy) {
				f.clock.set(maxWall.Add(-time.Hour))
				cfg.Limits.RoundLifetime = rd
			} else {
				end := f.round(t, bodyTestLimits(), 0).End()
				cfg.PrevEnd = &end
			}
			round, err := f.s.BeginBodyRound(bg, cfg)
			require(t, round == nil, "live source returned round on refusal: %v", round)
			requireEqual(t, err, want, "live source refusal")
			reads := f.clock.readCount()
			f.clock.cancelOnRead(func() { must(t, f.peers[0].conn.Close(), "close source during round admission") })
			round, err = f.s.BeginBodyRound(bg, cfg)
			requireEqual(t, err, errBodySourceSet, "source closed during round clock sample")
			require(t, round == nil && f.clock.readCount() == reads+1 && len(f.wires[0].bytes()) == 0, "refused round or clock observation: round=%v", round)
		}
	})
	t.Run("source closes at request admission sample", func(t *testing.T) {
		checkSourceClose := func(name string, discovery, seed bool, hash byte, want error) {
			t.Run(name, func(t *testing.T) {
				f, bg := newBodyTestFixture(t, 0), context.Background()
				f.peers[0].conn = &bodyTrackedConn{Conn: f.conns[0]}
				limits := bodyTestLimits(10*time.Second, time.Hour)
				limits.PerPeer.SourceAttempts, limits.PerPeer.LocatorDiscoveries = 1, 1
				now, round := f.clock.Now(), f.round(t, limits, 0)
				if seed {
					must(t, f.reqOp(round, bg, 0, discovery, 0, bodyTarget(1, false, 0)), "seed attempt")
					now = now.Add(10*time.Second + time.Nanosecond)
				}
				switch {
				case errors.Is(want, errBodyRoundDeadline):
					f.clock.set(now.Add(time.Hour))
				case errors.Is(want, errBodyPolicy):
					domainMismatch := time.Now()
					f.s.cfg.Now = func() time.Time { f.clock.Now(); return domainMismatch }
				default:
					f.clock.set(now)
				}
				request := func() error { return f.reqOp(round, bg, 0, discovery, 0, bodyTarget(hash, false, 0)) }
				requireEqual(t, request(), want, "refusal while source remains live")
				before, bytes, reads := f.owners(round, 0), len(f.wires[0].bytes()), f.clock.readCount()
				f.clock.cancelOnRead(func() { must(t, f.peers[0].conn.Close(), "close source during request admission") })
				requireEqual(t, request(), errBodyDisconnected, "source closed during request clock sample")
				require(t, f.clock.readCount() == reads+1 && f.owners(round, 0) == before && len(f.wires[0].bytes()) == bytes, "refusal changed owners, bytes or clock reads")
			})
		}
		fTwin, bgTwin := newBodyTestFixture(t, 0, 0), context.Background()
		fTwin.peers[0].conn = &bodyTrackedConn{Conn: fTwin.conns[0]}
		rTwin := fTwin.round(t, bodyTestLimits(), 0, 1)
		require(t, fTwin.peers[0].conn.Close() == nil && rTwin.RequestBlock(bgTwin, fTwin.ids[1], bodyTarget(2, false, 0)) == nil, "close/sweep tracked transport")
		require(t, fTwin.peers[0].bodyRetired.Load() && errors.Is(rTwin.RequestBlock(bgTwin, fTwin.ids[0], bodyTarget(3, false, 0)), errBodyDisconnected), "closed tracked transport retired")
		t.Run("watcher retires closed tracked transport", inImageBubble(func(t *testing.T) {
			f, r, cx := newBodyHookRound(t)
			f.peers[0].conn = &bodyTrackedConn{Conn: f.conns[0]}
			must(t, r.RequestBlock(cx, f.ids[0], bodyTarget(1, false, 0)), "seed tracked attempt")
			inst := f.currentAttempt(bodyHash(1))
			must(t, f.peers[0].conn.Close(), "close tracked conn")
			cx.end(context.Canceled)
			synctest.Wait()
			require(t, inst.retired && f.peers[0].bodyRetired.Load() && errors.Is(inst.end.resolve(), context.Canceled), "watcher closed transport retirement")
		}))
		fObs := newBodyTestFixture(t, 0)
		fObs.peers[0].conn = &bodyTrackedConn{Conn: fObs.conns[0]}
		rObs, rSib := fObs.round(t, bodyTestLimits(10*time.Second, 10*time.Second), 0), fObs.round(t, bodyTestLimits(), 0)
		require(t, rObs.RequestBlock(bgTwin, fObs.ids[0], bodyTarget(1, false, 0)) == nil && rSib.RequestDiscovery(bgTwin, fObs.ids[0], GetBlocksPayload{}) == nil, "seed obs/sib")
		instObs := fObs.currentAttempt(bodyHash(1))
		fObs.clock.add(10*time.Second + time.Nanosecond)
		fObs.clock.cancelOnRead(func() { must(t, fObs.peers[0].conn.Close(), "close peer on cutoff") })
		require(t, bodyReqVal(fObs.s, func(r *bodyRequester) bool { _, ret := r.observeAttemptCutoffLocked(instObs); return ret }) && fObs.peers[0].bodyRetired.Load() && fObs.activeDiscovery(0) == nil, "observeAttemptCutoffLocked skipped transport retirement")
		checkSourceClose("block limit", false, true, 2, errBodyLimit)
		checkSourceClose("tried block", false, true, 1, errBodyAttempted)
		checkSourceClose("discovery limit", true, true, 1, errBodyLimit)
		checkSourceClose("block at RD", false, false, 1, errBodyRoundDeadline)
		checkSourceClose("discovery at RD", true, false, 1, errBodyRoundDeadline)
		checkSourceClose("block clock mismatch", false, false, 1, errBodyPolicy)
		checkSourceClose("discovery clock mismatch", true, false, 1, errBodyPolicy)
	})
	t.Run("Request", func(t *testing.T) {
		f := newBodyTestFixture(t, 100, 0)
		requireEqual(t, rClosedSvc.RequestBlock(imageNilCtx, "absent", bodyTarget(1, false, 0)), errServiceClosed, "closed Service beats nil ctx")
		dlCtx, dlCancel := context.WithDeadline(context.Background(), time.Unix(1, 0))
		defer dlCancel()
		rDeadCtx := f.roundCtx(t, dlCtx, f.config(bodyTestLimits(), 0))
		rDeadCtx.End()
		requireEqual(t, rDeadCtx.RequestBlock(imageNilCtx, "absent", bodyTarget(1, false, 0)), errBodyNilContext, "nil ctx beats round ctx and closed round")
		cCtx, cCancel := context.WithCancel(context.Background())
		cCancel()
		require(t, errors.Is(rDeadCtx.RequestBlock(cCtx, "absent", bodyTarget(1, false, 0)), context.Canceled) && errors.Is(rDeadCtx.RequestBlock(context.Background(), "absent", bodyTarget(1, false, 0)), context.DeadlineExceeded), "dead ctx precedence")
		rEnded := f.round(t, bodyTestLimits(), 0)
		rEnded.End()
		requireEqual(t, rEnded.RequestDiscovery(context.Background(), "absent", GetBlocksPayload{LocatorHashes: make([][32]byte, 65536)}), errBodyRoundClosed, "ended round beats unknown and domain")
		rLive := f.round(t, bodyTestLimits(), 0, 1)
		requireEqual(t, rLive.RequestDiscovery(context.Background(), "absent", GetBlocksPayload{LocatorHashes: make([][32]byte, 65536)}), errBodyUnknownSource, "unknown beats domain")
		lim := bodyTestLimits(10*time.Millisecond, time.Hour)
		lim.PerPeer.SourceAttempts, lim.PerPeer.LocatorDiscoveries = 1, 1
		r2, tBase := f.round(t, lim, 0, 1), f.clock.Now()
		require(t, errors.Is(r2.RequestBlock(context.Background(), f.ids[0], bodyTarget(1, true, 10)), errBodySourceExcluded) && errors.Is(r2.RequestDiscovery(context.Background(), f.ids[1], GetBlocksPayload{LocatorHashes: make([][32]byte, 65536)}), errBodyRequestDomain) && r2.RequestBlock(context.Background(), f.ids[0], bodyTarget(2, false, 0)) == nil, "pruned/domain/attempt 1")
		f.clock.set(tBase.Add(11 * time.Millisecond))
		require(t, r2.RequestBlock(context.Background(), f.ids[1], bodyTarget(2, false, 0)) == nil && errors.Is(r2.RequestBlock(context.Background(), f.ids[0], bodyTarget(2, false, 0)), errBodyAssignmentCurrent), "current beats attempted/limit")
		f.clock.set(tBase.Add(22 * time.Millisecond))
		require(t, errors.Is(r2.RequestBlock(context.Background(), f.ids[0], bodyTarget(2, false, 0)), errBodyAttempted) && r2.RequestDiscovery(context.Background(), f.ids[0], GetBlocksPayload{}) == nil && errors.Is(r2.RequestDiscovery(context.Background(), f.ids[0], GetBlocksPayload{}), errBodyDiscoveryCurrent), "attempted/discovery current")
		f3 := newBodyTestFixture(t, 0)
		f3.clock.set(maxWall.Add(-2 * time.Hour))
		rLate := f3.round(t, bodyTestLimits(time.Hour, 2*time.Hour), 0)
		f3.clock.set(maxWall.Add(-time.Hour - time.Nanosecond))
		for i, nowVal := range []time.Time{maxWall, time.Now()} {
			cx, cancel := context.WithCancel(context.Background())
			f3.s.cfg.Now = func() time.Time { cancel(); return nowVal }
			requireEqual(t, rLate.RequestBlock(cx, f3.ids[0], bodyTarget(1, false, 0)), context.Canceled, fmt.Sprintf("post-clock ctx Err %d", i))
		}
		f3.s.cfg.Now = time.Now
		requireEqual(t, rLate.RequestBlock(context.Background(), f3.ids[0], bodyTarget(1, false, 0)), errBodyPolicy, "clock mismatch beats RD")
		f3.s.cfg.Now = f3.clock.Now
		f3.clock.set(maxWall.Add(-time.Millisecond))
		requireEqual(t, rLate.RequestBlock(context.Background(), f3.ids[0], bodyTarget(1, false, 0)), errBodyPolicy, "AttemptLifetime overflow before RD")
		f3.clock.set(maxWall)
		requireEqual(t, rLate.RequestBlock(context.Background(), f3.ids[0], bodyTarget(1, false, 0)), errBodyRoundDeadline, "RD beats AttemptLifetime overflow")
		t.Run("limit refusal sweeps expired work without invoking parent hooks", inImageBubble(func(t *testing.T) {
			f, bg := newBodyTestFixture(t, 0, 0), context.Background()
			liveCtx, liveCancel := context.WithCancel(bg)
			defer liveCancel()
			ctxSweep := newImageHookCtx()
			ctxSweep.onStop = liveCancel
			const lifetime = 10 * time.Millisecond
			rHold := f.round(t, bodyTestLimits(lifetime), 1)
			must(t, rHold.RequestBlock(ctxSweep, f.ids[1], bodyTarget(9, false, 0)), "seed sweep")
			limits := bodyTestLimits()
			limits.PerPeer.CurrentAssignments, limits.Global.CurrentAssignments = 1, 1
			rSweepLim := f.round(t, limits, 0)
			must(t, rSweepLim.RequestBlock(bg, f.ids[0], bodyTarget(1, false, 0)), "fill peer 0")
			f.clock.add(lifetime + time.Nanosecond)
			require(t, liveCtx.Err() == nil && f.currentAttempt(bodyHash(9)) != nil, "expired attempt seeded before limit sweep")
			err := rSweepLim.RequestBlock(liveCtx, f.ids[0], bodyTarget(2, false, 0))
			require(t, errors.Is(err, errBodyLimit) && f.currentAttempt(bodyHash(9)) == nil && liveCtx.Err() == nil, "expiry sweep / admission cutoff: err=%v", err)
		}))
		live2, rCustom := newImageHookCtx(), newImageHookCtx()
		roundCustom := f.roundCtx(t, rCustom, f.config(bodyTestLimits(), 0))
		f.clock.onReadFrom("p2p.(*BodyRound).checkAdmitLocked", func(now time.Time) time.Time {
			rCustom.onSecondErr = func() { live2.end(context.Canceled) }
			rCustom.end(context.DeadlineExceeded)
			return now
		})
		require(t, errors.Is(roundCustom.RequestBlock(live2, f.ids[0], bodyTarget(3, false, 0)), context.DeadlineExceeded) && errors.Is(live2.Err(), context.Canceled), "admit roundDone beats Err-time liveCtx cancel")
		f.s.retireBodyPeer(f.peers[0])
		requireEqual(t, rLive.RequestBlock(context.Background(), f.ids[0], bodyTarget(1, true, 10)), errBodyDisconnected, "disconnected beats pruned exclusion")
	})
}
