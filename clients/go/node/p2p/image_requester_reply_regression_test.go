package p2p

import (
	"sync"
	"testing"
	"time"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/consensus"
)

// TestImageRequesterReplyRegression runs the reply owner checks that need no call tracing.
func TestImageRequesterReplyRegression(t *testing.T) {
	t.Run("SharedPendingClaims", func(t *testing.T) { checkRegressionSharedPending(t, false) })
	t.Run("SharedPendingBothUnwind", func(t *testing.T) { checkRegressionSharedPending(t, true) })
	t.Run("TerminalNilAfterLock", checkRegressionTerminalNil)
	t.Run("ReadOnlyValidForNoLifecycleLock", checkRegressionValidFor)
}

// admitReplyInstance admits one assignment on source 0 without writing its request frame.
func (f *imageReplyFixture) admitReplyInstance(r *ImageRound, start byte, h [32]byte) (*imageInstance, *peer, [imageRequestBytes]byte) {
	f.t.Helper()
	attempt := imageRequest{start: [36]byte{start}, byteLimit: replyLimit, probe: r.probe, expectedBodyHash: h}
	inst, transport, payload, err := r.admit(f.t.Context(), f.ids[0], attempt)
	must(f.t, err, "admit assignment")
	return inst, transport, payload
}

// deliverReplyBeforeSend delivers the correlated reply and waits until it retired the assignment.
func (f *imageReplyFixture) deliverReplyBeforeSend(inst *imageInstance, command string, payload []byte) {
	f.t.Helper()
	f.deliver(0, command, payload)
	imageSpin(f.t, func() bool { retired, _ := f.ended(inst); return retired }, "reply retirement")
}

// stageSharedProbes stages one verified reply per start on a single unpublished generation.
func (f *imageReplyFixture) stageSharedProbes(r *ImageRound, h [32]byte) [2]*imageInstance {
	f.t.Helper()
	var insts [2]*imageInstance
	for i := range insts {
		inst, _, _ := f.admitReplyInstance(r, byte(i+1), h)
		f.deliverReplyBeforeSend(inst, replyChunk, replyChunkBytes(inst.query, nil, nil, nil, nil))
		insts[i] = inst
	}
	req := f.lockRequester()
	defer req.mu.Unlock()
	first, second := insts[0].staged.result.Attribution.generation, insts[1].staged.result.Attribution.generation
	require(f.t, first == second, "staged probes use different generations")
	requireEqual(f.t, first.pending, uint64(2), "pending claims on the shared generation")
	require(f.t, !first.published, "shared generation published before a send finished")
	return insts
}

// checkRegressionSharedPending unwinds the first staged probe, then either unwinds or completes the second.
func checkRegressionSharedPending(t *testing.T, unwindBoth bool) {
	f, r := newReplyRound(t, 1, replyEmptyAnchor, imageReplyLimits(), true)
	h := [32]byte{0x77}
	insts := f.stageSharedProbes(r, h)
	r.finishSend(insts[0], false, nil)
	r.finishSend(insts[1], !unwindBoth, nil)
	f.requireEmpty(r, 1, errImageNoAssignment)
	if unwindBoth {
		f.requireEmpty(r, 2, errImageNoAssignment)
		requireRegressionReleased(f, r, imageQualificationKey{session: f.workers[0].current.imageSession, bodyHash: h})
		return
	}
	f.requireToken(f.takeEmptyRange(r, insts[1].query, true), r, 0, h, true)
}

// requireRegressionReleased requires the qualification entry and the holder bytes of the round to be gone.
func requireRegressionReleased(f *imageReplyFixture, r *ImageRound, key imageQualificationKey) {
	f.t.Helper()
	req := f.lockRequester()
	defer req.mu.Unlock()
	require(f.t, r.qualified[key] == nil, "unwound probes left a qualified generation in the round")
	requireEqual(f.t, r.global[unitHolderBytes], uint64(0), "global holder bytes after both unwinds")
	for _, units := range r.perPeer {
		requireEqual(f.t, units[unitHolderBytes], uint64(0), "peer holder bytes after both unwinds")
	}
}

// checkRegressionTerminalNil requires a send after a terminal reply to return nil and write no frame.
func checkRegressionTerminalNil(t *testing.T) {
	cases := []struct {
		name  string
		probe bool
		reply func(consensus.UTXOImageQuery) (string, []byte)
	}{
		{"RequestNegative", false, func(q consensus.UTXOImageQuery) (string, []byte) { return replyNegative, imageReplyQBytes(q) }},
		{"ProbePositive", true, func(q consensus.UTXOImageQuery) (string, []byte) {
			return replyChunk, replyChunkBytes(q, nil, nil, nil, nil)
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) { runRegressionTerminalNil(t, c.probe, c.reply) })
	}
}

// runRegressionTerminalNil delivers the reply before the send and checks the send, the frames and the outcome.
func runRegressionTerminalNil(t *testing.T, probe bool, reply func(consensus.UTXOImageQuery) (string, []byte)) {
	f, r := newReplyRound(t, 1, replyEmptyAnchor, imageReplyLimits(), probe)
	var h [32]byte
	if probe {
		h = [32]byte{0x26}
	}
	p := f.workers[0]
	p.conn.mu.Lock()
	p.conn.writeHook = func(b []byte) (int, error) { return len(b), nil }
	before := len(p.conn.writes)
	p.conn.mu.Unlock()
	inst, transport, payload := f.admitReplyInstance(r, 1, h)
	command, body := reply(inst.query)
	f.deliverReplyBeforeSend(inst, command, body)
	must(t, r.send(inst, transport, payload), "send after terminal reply")
	p.conn.mu.Lock()
	writes := len(p.conn.writes) - before
	p.conn.mu.Unlock()
	requireEqual(t, writes, 0, "frames written after the terminal reply")
	if probe {
		f.requireToken(f.takeEmptyRange(r, inst.query, true), r, 0, h, true)
	} else {
		requireReplyNoRange(t, f.requireReceive(r, inst.query, "", nil))
	}
	f.requireEmpty(r, 1, errImageNoAssignment)
}

// checkRegressionValidFor requires ValidFor to answer while the Service lifecycle lock is held and to take no lease.
func checkRegressionValidFor(t *testing.T) {
	f, r := newReplyRound(t, 1, replyEmptyAnchor, imageReplyLimits(), true)
	h := [32]byte{0x36}
	token := f.positiveEmpty(r, 0, 1, 1, h)
	before := f.leases()
	valid := make(chan bool, 1)
	f.s.lifecycleMu.Lock()
	unlock := sync.OnceFunc(f.s.lifecycleMu.Unlock)
	defer unlock()
	go func() { valid <- token.ValidFor(r, f.ids[0], replyEmptyAnchor, h) }()
	got, answered := receiveWithin(valid, 2*time.Second)
	unlock()
	if !answered {
		got = awaitImageResult(t, valid, "ValidFor after the lifecycle lock was released")
	}
	require(t, answered, "ValidFor blocked on the held lifecycle lock")
	require(t, got, "ValidFor rejected a current attribution")
	requireEqual(t, f.leases(), before, "work leases after ValidFor")
}
