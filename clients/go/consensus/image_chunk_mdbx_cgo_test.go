//go:build cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"math"
	"math/big"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

const (
	chunkOld, chunkCap                = "LOCAL_RESOURCE_UNAVAILABLE(recovery_artifact)", "LOCAL_RESOURCE_UNAVAILABLE(storage_capacity)"
	chunkBad, chunkCorrupt            = "TERMINAL_LOCAL_INVARIANT(evidence)", "TERMINAL_STORE_INTEGRITY(canonical)"
	chunkStale, chunkBusy             = "STALE_LOCAL_PLAN", "LOCAL_RESOURCE_UNAVAILABLE(storage_concurrency)"
	chunkPrefixBytes, chunkPrefixWork = 5242880 + 33 + 4*512, 8192 + 2 + 4
	chunkOneBytes                     = chunkPrefixBytes + 256 + 89 + 161 + 1024*292 + 178 + 1048576
	chunkOneWork                      = chunkPrefixWork + 304 + 89 + 161 + 128*292 + 712 + 262144
)

var chunkCommand = [12]byte{'u', 't', 'x', 'o', 'i', 'm', 'g'}

func chunkKey(e UTXOImageEntry) [36]byte { return [36]byte(btUTXOKey(0, e.Outpoint)[8:]) }
func chunkBytes(e UTXOImageEntry) []byte {
	v, b := e.Entry, binary.LittleEndian.AppendUint32(e.Outpoint.Txid[:], e.Outpoint.Vout)
	return append(b, btValue(btFrame(v.Value, v.CovenantType, v.CovenantData), v.CreationHeight, v.CreatedByCoinbase)...)
}

// The expected tree splits full keys recursively, independently of streaming.
type chunkTree struct {
	child         mdbx.TreeChildV1
	suffix, value []byte
	left, right   *chunkTree
	size          int
}

func chunkOracle(entries []UTXOImageEntry) *chunkTree {
	node, domain := &chunkTree{size: len(entries)}, []byte("RUBIN_UTXO_TREE_V1")
	if len(entries) == 0 {
		node.child.Digest = sha3.Sum256(append(domain, 0))
		return node
	}
	key := chunkKey(entries[0])
	if len(entries) == 1 {
		node.child = mdbx.TreeChildV1{ID: mdbx.TreeNodeIDV1{Kind: 1, Depth: 288, RoutingKey: key}, Digest: sha3.Sum256(append(append(domain, 1), chunkBytes(entries[0])...))}
		node.suffix, node.value = binary.BigEndian.AppendUint16(key[:], 0), node.child.Digest[:]
		return node
	}
	last, d := chunkKey(entries[len(entries)-1]), uint16(0)
	for (key[d/8]^last[d/8])&(128>>(d%8)) == 0 {
		d++
	}
	split := slices.IndexFunc(entries, func(e UTXOImageEntry) bool { return chunkKey(e)[d/8]&(128>>(d%8)) != 0 })
	node.left, node.right = chunkOracle(entries[:split]), chunkOracle(entries[split:])
	prefix, upper := key, key
	for i := d; i < 288; i++ {
		prefix[i/8] &^= 128 >> (i % 8)
		upper[i/8] |= 128 >> (i % 8)
	}
	pre := append(binary.BigEndian.AppendUint16(append(domain, 2), d), prefix[:]...)
	node.child = mdbx.TreeChildV1{ID: mdbx.TreeNodeIDV1{Kind: 2, Depth: d, Prefix: prefix}, Digest: sha3.Sum256(append(append(pre, node.left.child.Digest[:]...), node.right.child.Digest[:]...))}
	node.suffix = binary.BigEndian.AppendUint16(upper[:], 288-d)
	for _, ch := range []*chunkTree{node.left, node.right} {
		node.value = append(append(node.value, ch.suffix...), ch.child.Digest[:]...)
	}
	return node
}

func (n *chunkTree) proof(lo, hi int, left, right *[]UTXOImageEdge) {
	if n.size < 2 {
		return
	}
	split := n.left.size
	switch {
	case hi <= split:
		*right = append(*right, UTXOImageEdge{Depth: n.child.ID.Depth, Hash: n.right.child.Digest})
		n.left.proof(lo, hi, left, right)
	case lo >= split:
		*left = append(*left, UTXOImageEdge{Depth: n.child.ID.Depth, Hash: n.left.child.Digest})
		n.right.proof(lo-split, hi-split, left, right)
	default:
		n.left.proof(lo, split, left, right)
		n.right.proof(0, hi-split, left, right)
	}
}

func (n *chunkTree) rows(open bool, rows *[]mdbx.PrefixRow) {
	if n.size > 1 {
		n.left.rows(false, rows)
		n.right.rows(open, rows)
	}
	if n.size == 1 || n.size > 1 && !open {
		*rows = append(*rows, mdbx.PrefixRow{Key: n.suffix, Value: n.value})
	}
}

type chunkInput struct {
	q        UTXOImageQuery
	interval *UTXOImageRange
	command  [12]byte
	payload  []byte
	typed    bool
	hi       int
}
type chunkWorld struct {
	*imageEntryWorld
	entries      []UTXOImageEntry
	base         mdbx.TreeAuthorityV1
	initial      ImageCheckpointV1
	cfg          ImageChunkConfigV1
	view         chunkVersionView
	claimCleanup func() func()
}

func chunkEntry(v uint32) UTXOImageEntry { return testP2PKEntry(Outpoint{Vout: v}, 1, 11, 100, false) }

func chunkSeed() []UTXOImageEntry {
	return []UTXOImageEntry{chunkEntry(5), chunkEntry(6), chunkEntry(19)}
}

func chunkSimp(v uint32) UTXOImageEntry {
	return UTXOImageEntry{Outpoint{Vout: v}, btEntry(11, 0x106, make([]byte, 33), 100, false)}
}

func chunkCredit() ImageChunkCreditV1 {
	return ImageChunkCreditV1{Attempts: 128, Bytes: 1 << 40, Work: 1 << 40, Retention: 1 << 40, Passes: 640, NativeWork: 1 << 40, NativeBytes: 1 << 55}
}

func seededChunk(t *testing.T, entries []UTXOImageEntry, mode string, lo int, typed bool) *chunkWorld {
	t.Helper()
	w := newChunk(t, entries, mode)
	if lo > 0 {
		w.commit(t, w.input(t, 0, lo, typed))
	}
	return w
}

func newChunkInput(t *testing.T, entries []UTXOImageEntry, mode string, hi int, typed bool) (*chunkWorld, chunkInput) {
	t.Helper()
	w := newChunk(t, entries, mode)
	return w, w.input(t, 0, hi, typed)
}

func newChunk(t *testing.T, entries []UTXOImageEntry, mode string) *chunkWorld {
	t.Helper()
	w := &chunkWorld{entries: entries, view: chunkVersionView{imageReleaseView: imageReleaseView{imageEntryView: &imageEntryView{version: 7}}}}
	w.imageEntryWorld, w.claimCleanup = newImageEntryDetachedWorld(t, 0x71)
	rep, profile := mode == "replacement", map[bool]mdbx.StorageProfileV1{true: mdbx.StorageProfileArchiveV1, false: mdbx.StorageProfilePrunedV1}[mode == "archive" || strings.HasPrefix(mode, "retry")]
	in := imageEntryIntentFor(w.dbID, profile, rep, imageEntryMode(rep))
	in.Target.TipHeight, in.Target.CumulativeChainwork, in.Base.Height, in.Base.UTXORoot = 15840, imageCompleteWork40FromUint64(15841), 720, chunkOracle(entries).child.Digest
	if mode == "genesis" {
		in.Target.TipHeight, in.Target.CumulativeChainwork, in.Base.Height, in.Base.BlockHash = 15120, imageCompleteWork40FromUint64(15121), 0, in.Context.GenesisHash
	}
	cfg, g, shift := imageEntryOwnerConfig(&in, 7, rep), uint64(3), uint64(boolByte(mode == "retry shifted"))
	excl := map[uint64]*mdbx.InvalidBranchV1{1: {FirstInvalidHeight: 9, FirstInvalidBlockHash: testHashByte(0xab), ExactConsensusError: []byte("BLOCK_ERR_POW_INVALID")}}[shift]
	if strings.HasPrefix(mode, "retry") {
		imageEntrySeedPendingState(t, w.imageEntryWorld, mdbx.StorageProfilePrunedV1, profile, 1+2*shift, 2+2*shift, shift, 13681*shift, 7, logicalMDBXMust(in.Encode()), excl)
		cfg.OuterIntent, g = nil, 7
	}
	out := w.run(t, t.Context(), &imageEntryView{version: 7}, cfg, 0)
	logicalMDBXAssert(t, out.Err == nil && out.Truth == mdbx.CommitTruthNew && out.Session.IsValid() && out.Checkpoint != nil, "entry setup %+v", out)
	w.initial = *out.Checkpoint
	w.base, _ = w.readAuthority(t)
	logicalMDBXAssert(t, w.initial.Destination.TargetCurrentID == g && w.initial.Destination.TargetLagID == g+1 && w.initial.OriginalSourceIntent == in, "wrong original destination")
	a, d := w.base.Authority, w.initial.Destination
	logicalMDBXAssert(t, shift == 0 || d.ActiveCurrentID == 3 && d.ActiveLagID == 4 && a.ActiveGenerationID == 3 && w.base.LagGenerationID == 4 && a.B == 1 && a.U == 13681 && a.NextGenerationID == 9 && reflect.DeepEqual(a.ExcludedInvalidBranch, excl), "retry origin %+v", a)
	logicalMDBXAssert(t, shift == 0 || w.base.SourceIntent != nil && bytes.Equal(w.base.SourceIntent.Payload, logicalMDBXMust(in.Encode())), "retry carrier")
	w.cfg = ImageChunkConfigV1{
		Session: out.Session, Choice: NewImageChunkChoiceV1(in.Base, in.Context), Window: NewImageChunkWindowV1(time.Now().Add(time.Hour), chunkCredit()),
		Limits:       ImageChunkLimitsV1{Scratch: 154611183, Payload: 2097152, Entries: 40000, LogicalBytes: 1 << 30, Nodes: 80000, OldRows: 1000, CandidateRows: 10000, Published: 4},
		ReplyContext: in.Context, ExpectedViewVersion: 7, Rotation: DefaultRotationProvider{},
	}
	return w
}

// input proves the entire requested interval, including an optional left boundary.
func (w *chunkWorld) input(t *testing.T, lo, hi int, typed bool) chunkInput {
	t.Helper()
	base := w.initial.OriginalSourceIntent.Base
	q := UTXOImageQuery{RequestID: 9, Height: base.Height, BlockHash: base.BlockHash, Root: base.UTXORoot, ByteLimit: 2097152}
	v := &UTXOImageRange{Entries: slices.Clone(w.entries[lo:hi]), Terminal: hi == len(w.entries)}
	if lo != 0 {
		prior := w.entries[lo-1]
		q.StartKey = chunkKey(prior)
		new(big.Int).Add(new(big.Int).SetBytes(q.StartKey[:]), big.NewInt(1)).FillBytes(q.StartKey[:])
		if hi == lo || chunkKey(w.entries[lo]) != q.StartKey {
			prior.Entry.CovenantData = bytes.Clone(prior.Entry.CovenantData)
			v.Predecessor, lo = &prior, lo-1
		}
	}
	var left []UTXOImageEdge
	chunkOracle(w.entries).proof(lo, hi, &left, &v.RightEdge)
	raw, ok, reason := EncodeUTXOImageChunk(q, v.Entries, v.Predecessor, left, v.RightEdge)
	logicalMDBXAssert(t, ok && reason == "", "input encoding %s", reason)
	w.cfg.Expected = q
	return chunkInput{q, v, chunkCommand, raw, typed, hi}
}

func (w *chunkWorld) invoke(ctx context.Context, a *mdbx.OperationAccount, in chunkInput) ImageChunkOutcomeV1 {
	if in.typed {
		return AppendVerifiedImageChunkMDBX(ctx, w.store, a, w.view, &w.cfg, in.q, in.interval)
	}
	return AppendImageChunkMDBX(ctx, w.store, a, w.view, &w.cfg, in.command, in.payload)
}

func (w *chunkWorld) attempt(ctx context.Context, in chunkInput, lane ...uint64) ImageChunkOutcomeV1 {
	var out ImageChunkOutcomeV1
	err := w.owner.WithOperation(mdbx.LaneOperation, func(a *mdbx.OperationAccount) error {
		run := func() error { out = w.invoke(ctx, a, in); return nil }
		if len(lane) != 0 && lane[0] != 0 {
			return a.WithReservation(lane[0], run)
		}
		return run()
	})
	if err != nil {
		panic(err)
	}
	return out
}

type chunkSnapshot struct {
	meta [][]byte
	rows [4][]mdbx.PrefixRow
}

func (w *chunkWorld) image(t *testing.T) chunkSnapshot {
	t.Helper()
	s, d := chunkSnapshot{meta: w.snapshot(t)}, w.initial.Destination
	err := w.store.View(func(r *mdbx.Reader) error {
		for i, g := range []uint64{d.TargetCurrentID, d.TargetLagID} {
			for j, rank := range []int{1, 8} {
				page, err := r.PrefixPage(mdbx.TreeSchemaV1DBIs()[rank], binary.BigEndian.AppendUint64(nil, g), nil, mdbx.MaxPrefixPageRows, 1<<20)
				logicalMDBXAssert(t, err == nil && page.Stop == mdbx.PrefixPageExhausted, "role %d rank %d incomplete page %v", g, rank, err)
				s.rows[i*2+j] = page.Rows
			}
		}
		return nil
	})
	logicalMDBXAssert(t, err == nil, "private tuple %v", err)
	return s
}

func (w *chunkWorld) expected(n int) (ImageCheckpointV1, []mdbx.PrefixRow, []mdbx.PrefixRow) {
	cp, rows, nodes := w.initial, make([]mdbx.PrefixRow, n), []mdbx.PrefixRow(nil)
	for i, e := range w.entries[:n] {
		raw, k := chunkBytes(e), chunkKey(e)
		rows[i], cp.LastKey = mdbx.PrefixRow{Key: k[:], Value: raw[36:]}, &k
		cp.LogicalBytes += uint64(len(raw))
	}
	cp.EntryCount, cp.Terminal = uint64(n), n == len(w.entries)
	if n > 0 {
		chunkOracle(w.entries).proof(0, n, new([]UTXOImageEdge), &cp.RightEdge)
		root := chunkOracle(w.entries[:n])
		root.rows(!cp.Terminal, &nodes)
		for root.size > 1 {
			cp.Frontier.Levels = append(cp.Frontier.Levels, ImageFrontierLevelV1{Depth: root.child.ID.Depth, Zero: root.left.child})
			root = root.right
		}
		cp.Frontier.LeafDigest = root.child.Digest
	}
	return cp, rows, nodes
}

func (w *chunkWorld) checkNew(t *testing.T, out ImageChunkOutcomeV1, n int) {
	t.Helper()
	cp, rows, nodes := w.expected(n)
	logicalMDBXAssert(t, out.Truth == mdbx.CommitTruthNew && out.Stage == mdbx.UpdateStageCommitMayHaveCrossed && out.Index == -1 && out.Cause == nil && out.CanonicalTruth == "NEW" && out.Diagnostic == "" && out.Decision == "", "publication %+v", out)
	logicalMDBXAssert(t, reflect.DeepEqual(&cp, out.Checkpoint) && cp.Terminal == out.Terminal && (out.Session != nil) == (!cp.Terminal && out.Err == nil && w.store.IsOpenV1()) && !w.cfg.Choice.Excluded(), "checkpoint or continuation %+v want %+v", out, cp)
	want := map[uint64]*big.Int{0: new(big.Int), 720: big.NewInt(3_363_409_724_476)}[cp.OriginalSourceIntent.Base.Height]
	logicalMDBXAssert(t, !cp.Terminal && out.AfterBaseSupply == nil || cp.Terminal && want != nil && reflect.DeepEqual(out.AfterBaseSupply, want) && len(nodes) == max(0, 2*n-1), "terminal supply and nodes %v %d", out.AfterBaseSupply, len(nodes))
	w.checkStored(t, cp, rows, nodes)
}

func (w *chunkWorld) checkStored(t *testing.T, cp ImageCheckpointV1, rows, nodes []mdbx.PrefixRow) {
	t.Helper()
	s, wantRaw := w.image(t), logicalMDBXMust(EncodeImageAuthorityEnvelopeV1(w.base, cp, !cp.OriginalSourceIntent.Replacement))
	logicalMDBXAssert(t, bytes.Equal(s.meta[3], append([]byte{1}, wantRaw...)), "published authority or carrier mismatch")
	counter := binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64([]byte{1}, cp.LogicalBytes), cp.EntryCount)
	for i, g := range []uint64{cp.Destination.TargetCurrentID, cp.Destination.TargetLagID} {
		logicalMDBXAssert(t, bytes.Equal(s.meta[3+2*g], counter) && bytes.Equal(s.meta[4+2*g], []byte{0}), "role %d counters or endpoint", g)
		for j, want := range [][]mdbx.PrefixRow{rows, nodes} {
			got := s.rows[i*2+j]
			logicalMDBXAssert(t, len(got) == len(want), "role %d rank index %d rows %d want %d", g, j, len(got), len(want))
			for k, r := range want {
				key := append(binary.BigEndian.AppendUint64(nil, g), r.Key...)
				logicalMDBXAssert(t, bytes.Equal(got[k].Key, key) && bytes.Equal(got[k].Value, r.Value), "role %d key %x mismatch", g, key)
			}
		}
	}
}

func (w *chunkWorld) commit(t *testing.T, in chunkInput) ImageChunkOutcomeV1 {
	t.Helper()
	hi, old, before, a := in.hi, *w.cfg.Session, w.image(t), 3+2*w.initial.Destination.ActiveCurrentID
	p, r := w.view.counts()
	out := w.attempt(t.Context(), in)
	valid, again := old.IsValid() || w.cfg.Session.IsValid(), w.attempt(t.Context(), in)
	logicalMDBXAssert(t, out.Result == "" && out.Err == nil && out.Truth == mdbx.CommitTruthNew && !valid && again.Result == chunkStale && errors.Is(again.Err, errImageSessionInvalid), "commit %+v spent retry %+v", out, again)
	p2, r2 := w.view.counts()
	logicalMDBXAssert(t, p2 == p+1 && r2 == r+1 && !w.view.held.Load(), "publication guard %d %d", p2, r2)
	if in.typed && hi < len(w.entries) {
		in.interval.RightEdge[0].Hash[0]++
	}
	w.checkNew(t, out, hi)
	logicalMDBXAssert(t, reflect.DeepEqual(before.meta[a:a+4], w.image(t).meta[a:a+4]), "active pair changed")
	if !out.Terminal {
		logicalMDBXAssert(t, out.Session.MatchesLineage(w.store, *out.Checkpoint) == nil, "successor lineage")
		w.cfg.Session = out.Session
	}
	return out
}

type chunkDeployments struct {
	stubDeploymentProvider
	before func()
}

func (d chunkDeployments) PublishedSimplicityDeployments() ([]SimplicityDeploymentDescriptor, [32]byte, bool, error) {
	if d.before != nil {
		d.before()
	}
	return d.stubDeploymentProvider.PublishedSimplicityDeployments()
}

func chunkDeploymentSet(t *testing.T, before func()) chunkDeployments {
	chain := testHashByte(0x11)
	set := []SimplicityDeploymentDescriptor{liveValidDescriptor(chain, 100), liveValidDescriptor(chain, 1), liveValidDescriptor(chain, 2), liveValidDescriptor(chain, 3)}
	set[1].WitnessABIVersion, set[2].ChainID[0], set[3].DAReferenceSchemaHash[0] = 2, set[2].ChainID[0]+1, set[3].DAReferenceSchemaHash[0]+1
	anchor, err := SimplicityDeploymentSetAnchor(chain, set)
	logicalMDBXAssert(t, err == nil, "deployment anchor %v", err)
	return chunkDeployments{stubDeploymentProvider{set: set, setAnchor: anchor, ok: true}, before}
}

func TestImageChunkPrefix(t *testing.T) {
	for _, typed := range []bool{false, true} {
		for _, mode := range []string{"pruned", "archive", "replacement", "retry", "retry shifted"} {
			t.Run(fmt.Sprint(mode, typed), func(t *testing.T) {
				vault := UTXOImageEntry{Outpoint{Vout: 260}, btEntry(11, 0x101, testMaxVaultCovData(), 100, false)}
				logicalMDBXAssert(t, len(vault.Entry.CovenantData) == 33188 && bytes.Equal(chunkBytes(vault)[46:49], []byte{253, 164, 129}), "vault width")
				entries := []UTXOImageEntry{chunkEntry(0), chunkSimp(254), chunkSimp(255), chunkEntry(256), vault, chunkEntry(math.MaxUint32), chunkEntry(0), chunkEntry(math.MaxUint32)}
				entries[0].Entry.CovenantData[0], entries[3].Entry.CreatedByCoinbase, entries[3].Entry.CreationHeight = 2, true, 720
				entries[6].Outpoint.Txid[31], entries[7].Outpoint.Txid = 1, testHashByte(255)
				w, seen, deploy := newChunk(t, entries, mode), []uint64{}, 0
				w.cfg.Rotation = testImageRotation{createFn: func(h uint64) *NativeSuiteSet {
					seen = append(seen, h)
					return map[bool]*NativeSuiteSet{true: NewNativeSuiteSet(1, 2), false: NewNativeSuiteSet(1)}[h == 100]
				}, dep: chunkDeploymentSet(t, func() { deploy++ })}
				if mode == "archive" {
					early := slices.Clone(entries)
					early[1].Entry.CreationHeight--
					prior := newChunk(t, early, mode)
					prior.cfg.Rotation = w.cfg.Rotation
					out := prior.reject(t, t.Context(), prior.input(t, 0, 3, typed), chunkOld, "image_semantics", 1)
					tx, _ := any(out.Cause).(*TxError)
					logicalMDBXAssert(t, tx != nil && tx.Code == TX_ERR_COVENANT_TYPE_INVALID && tx.Cause() == TxErrorCauseSimplicityDeploymentInactiveProvider && deploy == 1 && slices.Equal(seen, []uint64{100}), "earlier creation %v %d %v", out.Cause, deploy, seen)
					seen, deploy = nil, 0
				}
				w.commit(t, w.input(t, 0, 3, typed))
				for lo := 3; lo < len(entries); lo++ {
					w.commit(t, w.input(t, lo, lo+1, typed))
				}
				logicalMDBXAssert(t, deploy == 2 && slices.Equal(seen, []uint64{100, 720, 100, 100, 100}), "historical lookups %v %d", seen, deploy)
			})
		}
		for _, mode := range []string{"empty", "maximum", "singleton", "genesis", "many"} {
			t.Run(fmt.Sprint(mode, typed), func(t *testing.T) {
				e := testP2PKEntry(Outpoint{}, 1, 11, 0, false)
				entries := map[string][]UTXOImageEntry{"singleton": {e}, "genesis": {e}, "many": chunkSeed()}[mode]
				w, in := newChunkInput(t, entries, mode, len(entries), typed)
				if len(entries) == 0 {
					b := chunkCredit()
					b.NativeBytes, b.NativeWork = math.MaxUint64, math.MaxUint64
					w.cfg.Window, w.cfg.Limits.OldRows, w.cfg.Limits.CandidateRows = NewImageChunkWindowV1(time.Now().Add(time.Hour), b), 1, 1
				}
				if mode == "maximum" || mode == "singleton" {
					w.cfg.Limits.CandidateRows = map[string]uint64{"singleton": math.MaxUint64, "maximum": 23431220815240}[mode]
					w.invalidLimits(t, in)
					w.cfg.Limits.CandidateRows = map[string]uint64{"singleton": 10000, "maximum": 23431220815239}[mode]
				}
				w.commit(t, in)
				logicalMDBXAssert(t, mode != "maximum" || w.cfg.Window.state.left.NativeBytes == 427679 && w.cfg.Window.state.left.NativeWork == math.MaxUint64-70293662445796, "counter-only grant %+v", w.cfg.Window.state.left)
			})
		}
	}
}

func checkChunkOld(t *testing.T, o ImageChunkOutcomeV1, res, reason string) {
	t.Helper()
	logicalMDBXAssert(t, o.Truth == mdbx.CommitTruthOld && o.Stage == mdbx.UpdateStagePrewrite && o.Index == -1 && o.Err != nil && o.Result == res && o.Diagnostic == reason && o.CanonicalTruth == "OLD" && o.Checkpoint == nil && o.Session == nil && !o.Terminal && o.AfterBaseSupply == nil, "refusal %+v want %s %s", o, res, reason)
}

func (w *chunkWorld) reject(t *testing.T, ctx context.Context, in chunkInput, res, reason string, guards int, lookups ...*int) ImageChunkOutcomeV1 {
	t.Helper()
	pre, alias, window, choice := w.image(t), *w.cfg.Session, w.cfg.Window.state, w.cfg.Choice
	before, excluded, reads := window.left, choice.Excluded(), w.view.viewReadCalls.Load()
	p, r := w.view.counts()
	o, now, a, b, calls := w.attempt(ctx, in), choice.Excluded(), w.cfg.Session.IsValid(), alias.IsValid(), 0
	err := w.store.View(func(*mdbx.Reader) error { calls++; return nil })
	for _, providerCalls := range lookups {
		logicalMDBXAssert(t, *providerCalls == 0, "unexpected provider calls %d", *providerCalls)
	}
	checkChunkOld(t, o, res, reason)
	left, exclude, live := window.left, reason == "image_semantics", reason != "image_semantics" && reason != "image_root"
	planned := res == chunkOld || res == chunkStale || guards != 0 || reads != w.view.viewReadCalls.Load()
	logicalMDBXAssert(t, !planned || o.Err.Error() == "IMAGE chunk planner decision" && any(o.Err) != any(o.Cause) && o.Cause != nil, "planner cause %+v", o)
	logicalMDBXAssert(t, a == live && b == live && now == (excluded || exclude) && w.cfg.Choice.Excluded() == now && err == nil && calls == 1, "alias eligibility %t %t choice %t next view %v", a, b, now, err)
	p2, r2 := w.view.counts()
	logicalMDBXAssert(t, p2-p == guards && r2-r == guards*int(boolByte(!w.view.nilRel)) && !w.view.held.Load() && o.Decision == "" && reflect.DeepEqual(pre, w.image(t)), "guard count %d/%d or changed prefix", p2-p, r2-r)
	logicalMDBXAssert(t, (reason != "image_identity" || any(o.Cause) == any(errImageChunkInput) && before.Attempts-left.Attempts == 1) && (reason != "image_root" || any(o.Cause) == any(errImageFrontierInvalid)), "refusal cause %+v", o)
	logicalMDBXAssert(t, live && (res != chunkCap || guards != 0) || left.Passes == before.Passes && left.NativeWork == before.NativeWork && left.NativeBytes == before.NativeBytes && left.Retention == before.Retention, "unexpected publication charge %+v", left)
	if !live {
		again := w.attempt(ctx, in)
		checkChunkOld(t, again, chunkStale, "")
		logicalMDBXAssert(t, errors.Is(again.Err, errImageSessionInvalid), "rejected handle reopened")
	}
	return o
}

func (w *chunkWorld) invalidLimits(t *testing.T, in chunkInput) {
	t.Helper()
	win, left, reads := w.cfg.Window, w.cfg.Window.state.left, w.view.viewReadCalls.Load()
	out := w.reject(t, context.Background(), in, chunkCap, "", 0)
	logicalMDBXAssert(t, any(out.Err) == any(errImageEntryInvalidLimits) && any(out.Cause) == any(errImageEntryInvalidLimits) && reads == w.view.viewReadCalls.Load() && win == w.cfg.Window && win.state.left == left, "invalid limits %+v result %+v", w.cfg.Limits, out)
}

func TestImageChunkMembership(t *testing.T) {
	p, s, lookups := chunkEntry(4), chunkSimp(4), 0
	future, prior, bad, def := p, s, chunkDeploymentSet(t, nil), DefaultRotationProvider{}
	future.Entry.CreationHeight, prior.Entry.CreationHeight = 721, 99
	bad.setAnchor[0], bad.before = bad.setAnchor[0]+1, func() { lookups++ }
	member := func(name string, e UTXOImageEntry, rotation RotationProvider, reason string, code ErrorCode, cause TxErrorCause, want error) {
		for _, typed := range []bool{false, true} {
			t.Run(fmt.Sprint(name, typed), func(t *testing.T) {
				w, in := newChunkInput(t, []UTXOImageEntry{e, chunkSimp(7)}, "archive", 2, typed)
				w.cfg.Rotation = rotation
				b, start := chunkCredit(), lookups
				switch {
				case typed && name == "inactive frozen":
					b.Work = chunkPrefixWork + 312 + 178 + 161
					w.cfg.Window = NewImageChunkWindowV1(time.Now().Add(time.Hour), b)
				case name == "future":
					*map[bool]*uint64{true: &b.NativeBytes, false: &b.NativeWork}[typed] = 1
					w.cfg.Window, w.cfg.Limits.CandidateRows = NewImageChunkWindowV1(time.Now().Add(time.Hour), b), math.MaxUint64
					w.invalidLimits(t, in)
					w.cfg.Limits.CandidateRows = 10000
				}
				logicalMDBXAssert(t, name != "full width" || bytes.Equal(in.payload[170:175], []byte{254, 0, 0, 1, 0}), "scalar width")
				o := w.reject(t, t.Context(), in, chunkOld, reason, int(boolByte(reason != "")))
				logicalMDBXAssert(t, lookups-start == int(boolByte(name == "set unavailable" || name == "set invalid")), "failed deployment calls %d", lookups-start)
				tx, _ := any(o.Cause).(*TxError)
				direct, typedCause := want != nil && any(o.Cause) == any(want), want == nil && tx != nil && tx.Code == code && tx.Cause() == cause
				logicalMDBXAssert(t, direct || typedCause, "entry cause %v want %v or %s %v", o.Cause, want, code, cause)
				if reason == "" {
					w.cfg.Rotation = testImageRotation{dep: chunkDeploymentSet(t, nil)}
					w.commit(t, in)
				}
			})
		}
	}
	member("future", future, def, "image_semantics", "", 0, errImageEntrySemantics)
	member("anchor", UTXOImageEntry{p.Outpoint, btEntry(0, 2, []byte{1}, 100, false)}, def, "image_semantics", "", 0, errImageEntrySemantics)
	member("DA", UTXOImageEntry{p.Outpoint, btEntry(0, 0x103, make([]byte, 32), 100, false)}, def, "image_semantics", "", 0, errImageEntrySemantics)
	member("unknown", UTXOImageEntry{p.Outpoint, btEntry(1, 77, nil, 100, false)}, def, "image_semantics", "", 0, errImageEntrySemantics)
	member("zero", UTXOImageEntry{p.Outpoint, btEntry(0, 0, p.Entry.CovenantData, 100, false)}, nil, "image_semantics", "", 0, errImageEntrySemantics)
	member("form", UTXOImageEntry{p.Outpoint, btEntry(1, 0, nil, 100, false)}, nil, "image_semantics", "", 0, errImageEntrySemantics)
	member("simplicity form", UTXOImageEntry{s.Outpoint, btEntry(1, 0x106, nil, 100, false)}, nil, "image_semantics", TX_ERR_COVENANT_TYPE_INVALID, 0, nil)
	member("bad suite", testP2PKEntry(p.Outpoint, 9, 10, 1, false), def, "image_semantics", TX_ERR_SIG_ALG_INVALID, 0, nil)
	member("coinbase vault", UTXOImageEntry{p.Outpoint, btEntry(5, 0x101, testMaxVaultCovData(), 100, true)}, def, "image_semantics", "", 0, errImageEntrySemantics)
	member("full width", UTXOImageEntry{p.Outpoint, btEntry(5, 0, make([]byte, 65536), 100, false)}, nil, "image_semantics", "", 0, errImageEntrySemantics)
	member("inactive frozen", s, def, "image_semantics", TX_ERR_COVENANT_TYPE_INVALID, TxErrorCauseSimplicityDeploymentInactiveFrozen, nil)
	member("preactivation", prior, testImageRotation{dep: chunkDeploymentSet(t, nil)}, "image_semantics", TX_ERR_COVENANT_TYPE_INVALID, TxErrorCauseSimplicityDeploymentInactiveProvider, nil)
	member("suite unavailable", p, testImageRotation{createFn: func(uint64) *NativeSuiteSet { return nil }}, "", TX_ERR_SIG_ALG_INVALID, TxErrorCauseNativeSuiteSetUnavailable, nil)
	member("set unavailable", s, testImageRotation{dep: chunkDeployments{before: bad.before}}, "", TX_ERR_COVENANT_TYPE_INVALID, TxErrorCauseSimplicityDeploymentUnavailable, nil)
	member("set invalid", s, testImageRotation{dep: bad}, "", TX_ERR_COVENANT_TYPE_INVALID, TxErrorCauseSimplicityDeploymentEvidenceInvalid, nil)
	member("nil rotation", p, nil, "", "", 0, errImageEntryUnavailableContext)
	member("typed nil rotation", s, (*DefaultRotationProvider)(nil), "", "", 0, errImageEntryUnavailableContext)
}

func TestImageChunkChoice(t *testing.T) {
	logicalMDBXAssert(t, (ImageChunkChoiceV1{}).Excluded(), "zero choice admitted")
	entries := chunkSeed()
	entries[0].Entry.CreationHeight = 721
	w, in := newChunkInput(t, entries, "archive", 1, false)
	w.reject(t, t.Context(), in, chunkOld, "image_semantics", 1)
	fresh, bad := newChunkInput(t, entries, "retry", 1, false)
	explicit := fresh.cfg.Choice
	fresh.view.version, fresh.cfg.Choice, bad.payload = fresh.view.version+1, w.cfg.Choice, nil
	logicalMDBXAssert(t, any(fresh.reject(t, t.Context(), bad, chunkOld, "", 0).Cause) == any(errImageChunkExcluded) && !explicit.Excluded() && fresh.view.viewReadCalls.Load() == 0, "excluded retry reached the current view")
	fresh.view.version, fresh.cfg.Choice = fresh.view.version-1, explicit
	fresh.reject(t, t.Context(), fresh.input(t, 0, 1, true), chunkOld, "image_semantics", 1)
}

func TestImageChunkRoot(t *testing.T) {
	for _, terminal := range []bool{false, true} {
		for _, typed := range []bool{false, true} {
			w := newChunk(t, chunkSeed(), "pruned")
			if !typed && !terminal {
				empty := w.input(t, 0, 1, false)
				empty.payload = append(empty.payload[:120:120], make([]byte, 9)...)
				w.reject(t, t.Context(), empty, chunkOld, "image_range", 0)
			}
			w.commit(t, w.input(t, 0, 1, typed))
			in := w.input(t, 1, 2+int(boolByte(terminal)), typed)
			in.interval.Entries[0].Entry.Value, in.payload[160] = in.interval.Entries[0].Entry.Value+1, in.payload[160]+1
			if typed && terminal {
				w.reject(t, t.Context(), in, chunkOld, "image_root", 1)
				empty, mismatch := newChunkInput(t, chunkSeed(), "pruned", 1, true)
				mismatch.interval = &UTXOImageRange{Terminal: true}
				empty.reject(t, t.Context(), mismatch, chunkOld, "image_root", 1)
			} else {
				logicalMDBXAssert(t, any(w.reject(t, t.Context(), in, chunkOld, "image_range", 0).Cause) == any(map[bool]error{true: errImageFrontierInvalid, false: errImageChunkInput}[typed]), "unexpected range cause for typed %t", typed)
				w.commit(t, w.input(t, 1, 3, typed))
			}
		}
	}
	t.Run("future", func(t *testing.T) {
		w := seededChunk(t, chunkSeed(), "pruned", 1, true)
		in := w.input(t, 1, 3, true)
		in.interval.Entries[0].Entry.CreationHeight = 721
		logicalMDBXAssert(t, any(w.reject(t, t.Context(), in, chunkOld, "image_semantics", 1).Cause) == any(errImageEntrySemantics), "expected future creation refusal")
	})
}

func TestImageChunkRange(t *testing.T) {
	type cover struct {
		name   string
		lo, hi int
		change func(*chunkInput)
	}
	for _, tc := range slices.Concat(
		[]cover{{"first start", 0, 1, func(i *chunkInput) { i.q.StartKey[35] = 1 }}, {"wire first", 0, 1, func(i *chunkInput) { i.q.StartKey[35] = 1 }}, {"wire gap", 2, 3, func(i *chunkInput) { i.q.StartKey[35] = 8 }}},
		[]cover{{"first predecessor", 0, 1, func(i *chunkInput) { p := chunkEntry(0); i.interval.Predecessor = &p }}, {"off successor", 1, 2, func(i *chunkInput) { i.q.StartKey[35]-- }}, {"overlap", 1, 2, func(i *chunkInput) { i.interval.Entries[0] = chunkEntry(5) }}},
		[]cover{{"overlap with predecessor", 1, 2, func(i *chunkInput) { p := chunkEntry(5); i.interval.Entries[0], i.interval.Predecessor = p, &p }}, {"identical", 0, 2, func(i *chunkInput) { i.interval.Entries[1] = i.interval.Entries[0] }}},
		[]cover{{"conflict", 0, 2, func(i *chunkInput) {
			i.interval.Entries[1] = testP2PKEntry(i.interval.Entries[0].Outpoint, 1, 12, 100, false)
		}}, {"reverse", 0, 2, func(i *chunkInput) { slices.Reverse(i.interval.Entries) }}},
		[]cover{{"extra predecessor", 1, 2, func(i *chunkInput) { p := chunkEntry(5); i.interval.Predecessor = &p }}, {"missing predecessor", 2, 3, func(i *chunkInput) { i.interval.Predecessor = nil }}, {"wrong predecessor", 2, 3, func(i *chunkInput) { i.interval.Predecessor.Outpoint.Vout-- }}},
		[]cover{{"predecessor txid", 2, 3, func(i *chunkInput) { i.interval.Predecessor.Outpoint.Txid[31]++ }}, {"predecessor type", 2, 3, func(i *chunkInput) { i.interval.Predecessor.Entry.CovenantType++ }}, {"changed predecessor", 2, 3, func(i *chunkInput) { i.interval.Predecessor.Entry.Value++ }}},
		[]cover{{"predecessor height", 2, 3, func(i *chunkInput) { i.interval.Predecessor.Entry.CreationHeight++ }}, {"predecessor coinbase", 2, 3, func(i *chunkInput) { i.interval.Predecessor.Entry.CreatedByCoinbase = true }}, {"predecessor data", 2, 3, func(i *chunkInput) { i.interval.Predecessor.Entry.CovenantData[1]++ }}},
		[]cover{{"after last", 2, 3, func(i *chunkInput) { i.interval.Entries = nil }}, {"empty suffix", 2, 3, func(i *chunkInput) { i.interval.Entries, i.interval.Predecessor = nil, nil }}},
		[]cover{{"empty with predecessor", 0, 3, func(i *chunkInput) { p := chunkEntry(5); i.interval.Entries, i.interval.Predecessor = nil, &p }}, {"empty nonterminal", 0, 1, func(i *chunkInput) { i.interval.Entries = nil }}},
		[]cover{{"missing terminal", 0, 3, func(i *chunkInput) { i.interval.Terminal = false }}, {"contradictory terminal", 0, 1, func(i *chunkInput) { i.interval.Terminal = true }}},
		[]cover{{"repeated edge", 0, 1, func(i *chunkInput) { i.interval.RightEdge[1].Depth = i.interval.RightEdge[0].Depth }}, {"wrong side", 0, 1, func(i *chunkInput) { i.interval.RightEdge[1].Depth = 287 }}, {"reverse edge", 0, 1, func(i *chunkInput) { slices.Reverse(i.interval.RightEdge) }}},
	) {
		t.Run(tc.name, func(t *testing.T) {
			typed := !strings.HasPrefix(tc.name, "wire ")
			w := seededChunk(t, chunkSeed(), "pruned", tc.lo, typed)
			in, calls := w.input(t, tc.lo, tc.hi, typed), 0
			tc.change(&in)
			if tc.name == "conflict" {
				a, b := in.interval.Entries[0], in.interval.Entries[1]
				logicalMDBXAssert(t, a.Outpoint == b.Outpoint && a.Entry.Value > 0 && b.Entry.Value == a.Entry.Value+1, "duplicate amount setup")
			}
			w.cfg.Expected = in.q
			if !typed {
				echo := EncodeUTXOImageNotAvailable(in.q)
				copy(in.payload, echo[:])
				imageProofAccept(t, tc.name, in.payload, *in.interval)
			}
			w.cfg.Rotation = testImageRotation{createFn: func(uint64) *NativeSuiteSet { calls++; return NewNativeSuiteSet(1) }}
			logicalMDBXAssert(t, any(w.reject(t, t.Context(), in, chunkOld, "image_range", 0, &calls).Cause) == any(errImageChunkInput), "expected direct cover cause")
			w.commit(t, w.input(t, tc.lo, tc.hi, typed))
			logicalMDBXAssert(t, calls == tc.hi-tc.lo, "valid counterpart calls %d", calls)
		})
	}
	empty, extra := newChunkInput(t, nil, "pruned", 0, false)
	extra.payload = append(extra.payload, make([]byte, 34)...)
	binary.LittleEndian.PutUint16(extra.payload[127:], 1)
	empty.reject(t, t.Context(), extra, chunkOld, "image_range", 0)
	empty.commit(t, empty.input(t, 0, 0, false))
	for _, edge := range [][]UTXOImageEdge{nil, {{Depth: 287}}} {
		e := testP2PKEntry(Outpoint{Txid: testHashByte(255), Vout: math.MaxUint32}, 1, 11, 100, false)
		w, in := newChunkInput(t, []UTXOImageEntry{e}, "pruned", 1, true)
		in.interval.Terminal, in.interval.RightEdge = false, edge
		w.reject(t, t.Context(), in, chunkOld, "image_range", 0)
		w.commit(t, w.input(t, 0, 1, true))
	}
}

func (w *chunkWorld) fundThrough(t *testing.T, priorBytes, priorWork, size, work uint64, short func(*testing.T)) {
	t.Helper()
	b, size, work := chunkCredit(), priorBytes+size, priorWork+work
	for i, field := range []*uint64{&b.Bytes, &b.Work, &w.cfg.Limits.Scratch} {
		saved := *field
		*field = []uint64{size, work, size}[i] - 1
		w.cfg.Window = NewImageChunkWindowV1(time.Now().Add(time.Hour), b)
		t.Run([]string{"bytes", "work", "scratch"}[i], func(t *testing.T) {
			short(t)
			left := w.cfg.Window.state.left
			logicalMDBXAssert(t, left.Bytes == b.Bytes-priorBytes && left.Work == b.Work-priorWork, "prior charges %+v", left)
		})
		*field = saved
	}
	b.Bytes, b.Work, w.cfg.Limits.Scratch = size, work, size
	w.cfg.Window = NewImageChunkWindowV1(time.Now().Add(time.Hour), b)
}

func TestImageChunkScalars(t *testing.T) {
	w, in := newChunkInput(t, chunkSeed(), "pruned", 1, false)
	calls, base := 0, append(in.payload[:120:120], make([]byte, 185-120)...)
	w.cfg.Rotation = testImageRotation{createFn: func(uint64) *NativeSuiteSet { calls++; return NewNativeSuiteSet(1) }}
	for _, field := range []string{"image_encoding", "image_range", "image_identity", "width", "echo"} {
		t.Run(field, func(t *testing.T) {
			typed := field == "width" || field == "echo"
			x, bad := newChunkInput(t, chunkSeed()[:map[bool]int{true: 1, false: 3}[typed]], "pruned", 1, typed)
			cfg, n := x.cfg, uint64(len(bad.payload))
			x.cfg.Rotation, bad.payload[0] = w.cfg.Rotation, bad.payload[0]+boolByte(field == "image_identity")
			prefix, units, size, work, reason, cause := uint64(chunkPrefixBytes), uint64(chunkPrefixWork), 3*n, 2*n+1, field, errImageChunkInput
			switch field {
			case "width":
				bad.interval.Entries[0].Entry.CovenantData, size, work, reason, cause = make([]byte, 65537), 256, 304, "image_encoding", errImageEntryEncoding
			case "echo":
				bad.q.Height, prefix, units, size, work, reason = bad.q.Height+1, prefix+256, units+304, 89, 89, "image_identity"
			case "image_range":
				bad.payload[160], prefix, units, size, work = bad.payload[160]+1, prefix+size, units+work, 8*n+1048576, 128*n
			case "image_encoding":
				bad.payload[212], x.cfg.Limits.Payload = 2, n-1
				out := x.reject(t, t.Context(), bad, chunkCap, "", 0, &calls)
				logicalMDBXAssert(t, any(out.Cause) == any(errImageChunkCapacity) && x.cfg.Window.state.left.Bytes == chunkCredit().Bytes-prefix && x.cfg.Window.state.left.Work == chunkCredit().Work-units, "payload charge %+v cause %v", x.cfg.Window.state.left, out.Cause)
				x.cfg.Limits.Payload = n
			}
			x.fundThrough(t, prefix, units, size, work, func(t *testing.T) {
				logicalMDBXAssert(t, any(x.reject(t, t.Context(), bad, chunkCap, "", 0).Cause) == any(errImageChunkCapacity), "scalar funding lacked capacity refusal")
			})
			out := x.reject(t, t.Context(), bad, chunkOld, reason, 0)
			logicalMDBXAssert(t, calls == 0 && any(out.Cause) == any(cause) && x.cfg.Window.state.left.Bytes == 0 && x.cfg.Window.state.left.Work == 0, "scalar refusal %v remaining %+v", out.Cause, x.cfg.Window.state.left)
			x.cfg = cfg
			x.commit(t, x.input(t, 0, 1, typed))
		})
	}
	scalar := func(t *testing.T, x chunkInput, want string, cause error) {
		logicalMDBXAssert(t, any(w.reject(t, t.Context(), x, chunkOld, want, 0, &calls).Cause) == any(cause), "expected direct scalar cause %v", cause)
	}
	in.payload = append(in.payload, make([]byte, 34)...)
	binary.LittleEndian.PutUint16(in.payload[216:218], 3)
	binary.BigEndian.PutUint16(in.payload[len(in.payload)-34:], 287)
	scalar(t, in, "image_range", errImageChunkInput)
	base[8], base[120] = base[8]+1, 1
	type wire struct {
		name, want   string
		size, offset int
		patch        []byte
	}
	for _, tc := range slices.Concat(
		[]wire{{"short query", "image_encoding", 119, 0, nil}, {"missing count", "image_encoding", 123, 0, nil}, {"short entry span", "image_count", 184, 0, nil}, {"minimal span", "image_identity", 185, 0, nil}},
		[]wire{{"started data", "image_encoding", 185, 170, []byte{15}}, {"nonminimal", "image_encoding", 187, 170, []byte{253}}, {"excess data", "image_encoding", 185, 170, []byte{254, 1, 0, 1}}},
		[]wire{{"complete excess data", "image_encoding", 129 + 60 + 65537, 170, []byte{254, 1, 0, 1}}, {"maximum data", "image_identity", 129 + 60 + 65536, 170, []byte{254, 0, 0, 1}}},
		[]wire{{"coinbase flag", "image_encoding", 185, 179, []byte{2}}, {"predecessor flag", "image_encoding", 185, 180, []byte{2}}, {"truncated predecessor", "image_encoding", 185, 180, []byte{1}}},
		[]wire{{"truncated flag", "image_encoding", 185, 170, []byte{5}}, {"trailing", "image_encoding", 186, 0, nil}, {"edge span", "image_count", 218, 183, []byte{1}}},
		[]wire{{"last depth", "image_identity", 219, 183, []byte{1, 0, 1, 31}}, {"past depth", "image_encoding", 219, 183, []byte{1, 0, 1, 32}}},
		[]wire{{"entries", "image_count", 2097152, 120, []byte{71, 146}}, {"edges", "image_count", 10011, 183, []byte{33, 1}}},
	) {
		t.Run(tc.name, func(t *testing.T) {
			in.payload = make([]byte, tc.size)
			copy(in.payload, base)
			copy(in.payload[tc.offset:], tc.patch)
			scalar(t, in, tc.want, errImageChunkInput)
		})
	}
	commands := map[string][]byte{"alien": base[:120], "utxonotavail": base[:120], "utxoimg": make([]byte, 2097153)}
	for _, cmd := range slices.Sorted(maps.Keys(commands)) {
		in.command, in.payload = [12]byte{}, commands[cmd]
		copy(in.command[:], cmd)
		scalar(t, in, "", errImageChunkInput)
	}
	p, many, deep := UTXOImageEntry{Outpoint{}, btEntry(11, 0, make([]byte, 65537), 100, false)}, make([]UTXOImageEntry, 37447), make([]UTXOImageEdge, 289)
	many[0], deep[0].Depth = p, 288
	check := func(want string, cause error, ranges ...*UTXOImageRange) {
		t.Helper()
		for _, interval := range ranges {
			in := w.input(t, 0, 1, true)
			in.interval, in.q.Height = interval, in.q.Height+1
			scalar(t, in, want, cause)
		}
	}
	check("", errImageChunkInput, nil)
	check("image_count", errImageChunkInput, &UTXOImageRange{Entries: many, RightEdge: deep[:1]}, &UTXOImageRange{RightEdge: deep})
	check("image_encoding", errImageEntryEncoding, &UTXOImageRange{Entries: many[:1], RightEdge: deep}, &UTXOImageRange{Predecessor: &p, RightEdge: deep})
	check("image_count", errImageChunkInput, &UTXOImageRange{Entries: make([]UTXOImageEntry, 37447)}, &UTXOImageRange{RightEdge: make([]UTXOImageEdge, 289)})
	check("image_identity", errImageChunkInput, &UTXOImageRange{Entries: make([]UTXOImageEntry, 37446)}, &UTXOImageRange{RightEdge: make([]UTXOImageEdge, 288)})
	check("image_encoding", errImageEntryEncoding, &UTXOImageRange{Entries: []UTXOImageEntry{p}}, &UTXOImageRange{Predecessor: &p})
	check("image_encoding", errImageChunkInput, &UTXOImageRange{RightEdge: []UTXOImageEdge{{Depth: 288}}})
	check("image_identity", errImageChunkInput, &UTXOImageRange{RightEdge: []UTXOImageEdge{{Depth: 287}}})
	logicalMDBXAssert(t, calls == 0, "early lookups %d", calls)
	w.commit(t, w.input(t, 0, 1, false))
}

func TestImageChunkCorrelation(t *testing.T) {
	for _, typed := range []bool{false, true} {
		w, calls, in := newChunk(t, chunkSeed(), "archive"), 0, chunkInput{}
		w.cfg.Rotation = testImageRotation{createFn: func(uint64) *NativeSuiteSet { calls++; return NewNativeSuiteSet(1) }}
		original, q, e, c := w.cfg.ReplyContext, &in.q, &w.cfg.Expected, &w.cfg.ReplyContext
		fields := map[string]any{
			"high id": &q.RequestID, "high height": &q.Height, "id and range": &q.RequestID, "id": &q.RequestID, "height": &q.Height, "hash": &q.BlockHash[0], "root": &q.Root[0], "start": &q.StartKey[0], "limit": &q.ByteLimit,
			"expected id": &e.RequestID, "expected height": &e.Height, "expected hash": &e.BlockHash[0], "expected root": &e.Root[0], "expected start": &e.StartKey[0], "expected limit": &e.ByteLimit,
			"joint height": &q.Height, "joint hash": &q.BlockHash[0], "joint root": &q.Root[0], "chain": &c.ChainID[0], "genesis": &c.GenesisHash[0], "law": &c.LawPinDigest[0], "release": &c.ReleasePinDigest[0],
			"pin": &c.PinHeight, "block": &c.PinBlockHash[0], "work": &c.MinChainWork[39], "version": &c.CommitmentVersion, "width": &c.HeaderBytes,
		}
		for _, name := range slices.Sorted(maps.Keys(fields)) {
			t.Run(fmt.Sprint(name, typed), func(t *testing.T) {
				in, w.cfg.ReplyContext = w.input(t, 0, 1, typed), original
				badRange, field := name != "id" && !strings.HasPrefix(name, "high "), reflect.ValueOf(fields[name]).Elem()
				in.interval.Terminal, in.payload[160] = badRange, in.payload[160]+boolByte(badRange)
				field.SetUint(cmp.Or(map[string]uint64{"limit": 1, "expected limit": 2097151, "high id": 1<<32 + 9, "high height": 1<<32 + 720}[name], field.Uint()+1))
				w.cfg.Expected = map[bool]UTXOImageQuery{true: in.q, false: w.cfg.Expected}[strings.HasPrefix(name, "joint ")]
				echo := EncodeUTXOImageNotAvailable(in.q)
				copy(in.payload, echo[:])
				logicalMDBXAssert(t, binary.LittleEndian.Uint64(in.payload) == q.RequestID && binary.LittleEndian.Uint64(in.payload[8:]) == q.Height, "echo width %s", name)
				w.reject(t, t.Context(), in, chunkOld, "image_identity", 0, &calls)
			})
		}
		w.cfg.ReplyContext = original
		w.commit(t, w.input(t, 0, 1, typed))
	}
	w, in := newChunkInput(t, append([]UTXOImageEntry{chunkEntry(0)}, chunkSeed()...), "archive", 4, false)
	calls, win, reply := 0, w.cfg.Window, w.cfg.ReplyContext
	w.cfg.Rotation = testImageRotation{createFn: func(uint64) *NativeSuiteSet { calls++; return NewNativeSuiteSet(1) }}
	for i := 1; i < len(in.interval.Entries); i++ {
		in.interval.Entries[i].Entry.CovenantData = make([]byte, 65536)
	}
	payload, ok, _ := EncodeUTXOImageChunk(in.q, in.interval.Entries, nil, nil, nil)
	logicalMDBXAssert(t, ok && len(payload) == 129+89+3*65596 && payload[212] == 0, "large interval length or flag %d", len(payload))
	for d, reason := range []string{"image_range", "image_count", "image_encoding", "image_identity"} {
		in.payload, w.cfg.Expected.ByteLimit = bytes.Clone(payload), uint32(len(payload)-min(d, 1))
		in.payload[212], w.cfg.ReplyContext.ChainID[0] = 2*boolByte(reason == "image_encoding"), reply.ChainID[0]+boolByte(reason == "image_identity")
		binary.LittleEndian.PutUint32(in.payload[116:], w.cfg.Expected.ByteLimit)
		left, proof, n := win.state.left, uint64(boolByte(d == 0)), uint64(len(in.payload))
		left.Attempts, left.Bytes, left.Work = left.Attempts-1, left.Bytes-chunkPrefixBytes-3*n-proof*(8*n+1048576), left.Work-chunkPrefixWork-2*n-1-proof*128*n
		out := w.reject(t, t.Context(), in, chunkOld, reason, 0, &calls)
		logicalMDBXAssert(t, any(out.Cause) == any(errImageChunkInput) && win == w.cfg.Window && win.state.left == left, "wire charges for %s want %+v after %+v cause %v", reason, left, win.state.left, out.Cause)
	}
	w.cfg.ReplyContext = reply
	w.commit(t, w.input(t, 0, 4, false))
	logicalMDBXAssert(t, calls == 4 && win == w.cfg.Window, "corrected provider calls %d", calls)
}

func (w *chunkWorld) withPlan(t *testing.T, in chunkInput, run func(*imageChunkCall) error) error {
	return w.owner.WithOperation(mdbx.LaneOperation, func(a *mdbx.OperationAccount) error {
		c := imageChunkCall{typed: true, echo: in.q, interval: in.interval, sentinel: errors.New("planner")}
		logicalMDBXAssert(t, c.preflight(t.Context(), w.store, a, w.view, &w.cfg) == nil, "planner preflight %+v", c.out)
		return a.WithGrowingReservationV1(func(grow func(uint64) error) error {
			c.grow = grow
			defer c.unlock()
			logicalMDBXAssert(t, c.fund(5<<20, 8192) == nil, "planner funding %+v", c.out)
			return run(&c)
		})
	})
}

func cancelChunkGrant(c *imageChunkCall) {
	done, grow := make(chan struct{}), c.grow
	c.done, c.grow = done, func(size uint64) error { err := grow(size); close(done); return err }
}

func (w *chunkWorld) cancelPlan(t *testing.T, c imageChunkCall, pre chunkSnapshot, cp ImageCheckpointV1) {
	t.Helper()
	c.prev, c.records = w.initial, make([]mdbx.TreeImageRecordV1, 3)
	stopped := func(step string, err error) {
		t.Helper()
		logicalMDBXAssert(t, any(err) == any(c.sentinel) && c.out.Result == wantImageEntryCancellation && c.out.Cause == nil && c.out.Diagnostic == "", "cancellation before %s returned %v %+v", step, err, c.out)
		c.out = ImageChunkOutcomeV1{}
	}
	logicalMDBXAssert(t, c.receive() == nil, "range refused before cancellation")
	mismatch := c
	stop, after := mismatch.advance(90), w.image(t)
	logicalMDBXAssert(t, any(stop) == any(c.sentinel) && mismatch.out.Result == chunkBad && any(mismatch.out.Cause) == any(errImageCheckpointInvalid) && mismatch.out.Diagnostic == "", "logical byte mismatch %v %+v", stop, mismatch.out)
	logicalMDBXAssert(t, reflect.DeepEqual(mismatch.next, cp) && reflect.DeepEqual(after, pre) && w.view.released(0) && mismatch.winner == nil && mismatch.out.Session == nil && mismatch.out.Checkpoint == nil && c.session.IsValid() && w.cfg.Session.IsValid() && !w.cfg.Choice.Excluded(), "logical byte refusal changed progress")
	calls, left, live := 0, c.Window.state.left, c.live
	c.Rotation = testImageRotation{createFn: func(uint64) *NativeSuiteSet { calls++; return NewNativeSuiteSet(1) }}
	cancelChunkGrant(&c)
	err := c.membership()
	logicalMDBXAssert(t, calls == 0, "provider called after cancellation")
	stopped("provider", err)
	left.Bytes, left.Work = left.Bytes-161, left.Work-161
	logicalMDBXAssert(t, c.Window.state.left == left && c.live == live+161, "membership debit %+v", c.Window.state.left)
	stopped("attempt", c.debit(ImageChunkCreditV1{Attempts: 1}, true))
	stopped("planning", c.debit(ImageChunkCreditV1{Bytes: 33, Work: 2}, true))
	logicalMDBXAssert(t, c.Window.state.left == left && c.live == live+161, "cancelled debit %+v", c.Window.state.left)
	c.echo.RequestID++
	stopped("correlation", c.correlate())
	stopped("cover", c.checkCover())
	stopped("authority", w.store.View(c.authority))
	logicalMDBXAssert(t, c.tree.SourceKind == 0 && c.tree.Progress.Payload == nil, "authority read after cancellation")
	f := NewImageFrontierV1()
	stopped("entry", c.push(f, 1, w.entries[0]))
	logicalMDBXAssert(t, f.Count() == 0 && c.records[1].Kind == 0, "entry added after cancellation")
	deltas, err := f.PushStateEntryBytes(chunkBytes(w.entries[0]))
	logicalMDBXAssert(t, err == nil && len(deltas) == 1, "leaf delta %v", err)
	stopped("node", c.nodes(deltas))
	stopped("root", c.root(f))
	logicalMDBXAssert(t, len(c.records) == 3 && c.next.EntryCount == 0 && c.supply == nil, "tree changed after cancellation")
	c.next, c.tree = cp, w.base
	_, err = c.descriptor()
	stopped("descriptor", err)
	stopped("guard", c.guard())
	logicalMDBXAssert(t, c.records[0].Kind == 0 && w.view.viewReadCalls.Load() == 0, "publication started after cancellation")
	raw, g := logicalMDBXMust(EncodeImageAuthorityEnvelopeV1(c.tree, c.next, true)), chunkGrant(3, c.Limits.OldRows, c.Limits.CandidateRows)
	for _, work := range []uint64{g, g - 1} {
		before := ImageChunkCreditV1{1, 1, 1, uint64(len(raw)) + 2*(25+89+8+186), 5, work, 4*65606*g + 32*1048576}
		for _, expired := range []bool{false, true} {
			probe := c
			probe.done = map[bool]<-chan struct{}{false: c.done}[expired]
			probe.Window = NewImageChunkWindowV1(map[bool]time.Time{true: time.Unix(1, 0), false: c.Window.state.deadline}[expired], before)
			err := probe.nativeGrant(3, uint64(len(raw)))
			logicalMDBXAssert(t, any(err) == any(c.sentinel) && probe.out.Result == wantImageEntryCancellation && any(probe.out.Cause) == any(map[bool]error{true: context.DeadlineExceeded}[expired]) && probe.Window.state.left == before && w.view.released(0) && c.session.IsValid() && !c.Choice.Excluded(), "grant after cancellation %v %+v", err, probe.out)
		}
	}
}

func TestImageChunkReplay(t *testing.T) {
	for _, span := range [][2]int{{0, 0}, {0, 1}, {0, 3}, {1, 3}} {
		lo, hi := span[0], span[1]
		w := seededChunk(t, map[int][]UTXOImageEntry{0: nil, 1: chunkSeed(), 3: chunkSeed()}[hi], "archive", lo, true)
		in, pre, decline := w.input(t, lo, hi, true), w.image(t), errors.New("decline")
		cp, rows, nodes := w.expected(hi)
		_, oldRows, oldNodes := w.expected(lo)
		rows, nodes = rows[len(oldRows):], nodes[len(oldNodes):]
		counter, want := binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, cp.LogicalBytes), cp.EntryCount), []mdbx.TreeImageRecordV1(nil)
		for i, s := range [][]mdbx.PrefixRow{{{Value: counter}}, rows, nodes} {
			for _, r := range s {
				rank, rec := []int{0, 1, 8}[i], mdbx.TreeImageRecordV1{Kind: 1}
				for side, g := range []uint64{3, 4} {
					key := btMeta(0x10, g)[boolByte(rank != 0):]
					rec.Rows[side] = mdbx.Mutation{DBI: mdbx.TreeSchemaV1DBIs()[rank], Key: append(key, r.Key...), BeforePresent: rank == 0, AfterKind: mdbx.AfterLiteral, Literal: r.Value}
				}
				want = append(want, rec)
			}
		}
		err := w.withPlan(t, in, func(c *imageChunkCall) error {
			if hi == 1 {
				w.cancelPlan(t, *c, pre, cp)
			}
			return w.store.View(func(r *mdbx.Reader) error {
				pub, e := c.plan(r)
				logicalMDBXAssert(t, e == nil && pub.RecordLimit == uint64(1+len(rows)+len(nodes)), "planner %v pair limit %d for %d rows", e, pub.RecordLimit, len(want))
				logicalMDBXAssert(t, pub.Tag == 2 && bytes.Equal(pub.Authority, logicalMDBXMust(EncodeImageAuthorityEnvelopeV1(w.base, cp, true))), "publication header")
				for _, stop := range []int{1, 0, len(want), 0, 0, 0, 0} {
					n := 0
					e = pub.Replay(r, func(rec mdbx.TreeImageRecordV1) error {
						logicalMDBXAssert(t, n < len(want) && reflect.DeepEqual(rec, want[n]), "unexpected pair %d", n)
						n++
						return map[bool]error{true: decline}[n == stop]
					})
					logicalMDBXAssert(t, stop > 0 && any(e) == any(decline) && n == stop || stop == 0 && e == nil && n == len(want), "replay stop %d count %d error %v", stop, n, e)
				}
				return nil
			})
		})
		logicalMDBXAssert(t, err == nil && !w.cfg.Session.IsValid() && reflect.DeepEqual(pre, w.image(t)), "unpublished descriptor effects %v", err)
	}
}

type chunkOuterContext struct {
	context.Context
	run func()
}

func (c chunkOuterContext) Done() <-chan struct{} { c.run(); return make(chan struct{}) }
func TestImageChunkPreflight(t *testing.T) {
	w, in := newChunkInput(t, chunkSeed(), "pruned", 1, false)
	other, foreign := newChunkInput(t, chunkSeed(), "pruned", 1, false)
	before, accounts := w.image(t), map[string]*mdbx.OperationAccount{"account": nil, "empty account": {}}
	err := w.owner.WithOperation(mdbx.LaneOperation, func(a *mdbx.OperationAccount) error { accounts["closed"] = a; return nil })
	logicalMDBXAssert(t, err == nil, "closed account %v", err)
	for _, field := range []string{"context", "store", "account", "empty account", "view", "choice", "window", "config", "closed", "nonlane", "nil session", "zero", "revoked", "foreign", "cancel", "cancel invalid", "deadline", "expired"} {
		t.Run(field, func(t *testing.T) {
			w, in := newChunkInput(t, chunkSeed(), "pruned", 1, false)
			before, credit := w.image(t), chunkCredit()
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			c, s, v, cfg := t.Context(), w.store, ReplayHeaderCandidateView148V1(w.view), w.cfg
			ptr, res, cause, out := &cfg, chunkBad, errImageEntryInvalidArg, ImageChunkOutcomeV1{}
			kind := map[bool]mdbx.OperationKind{true: mdbx.TreeOperation, false: mdbx.LaneOperation}[field == "nonlane"]
			if target := map[string]any{"context": &c, "store": &s, "view": &v, "choice": &cfg.Choice, "window": &cfg.Window, "config": &ptr}[field]; target != nil {
				reflect.ValueOf(target).Elem().SetZero()
			}
			switch field {
			case "closed":
				cause, credit.Attempts = accounts["closed"].WithReservation(0, func() error { return nil }), credit.Attempts-1
			case "cancel", "cancel invalid":
				credit.Attempts = 1
				cfg.Window = NewImageChunkWindowV1(time.Now().Add(time.Hour), credit)
				c, w.cfg.Window, cfg.Limits.Scratch, res, cause = ctx, cfg.Window, uint64(boolByte(field == "cancel")), wantImageEntryCancellation, context.Canceled
			case "deadline":
				cfg.Window, res, cause = NewImageChunkWindowV1(time.Time{}, chunkCredit()), chunkCap, errImageEntryInvalidLimits
			case "expired":
				c, cfg.Window, res, cause = context.Background(), NewImageChunkWindowV1(time.Unix(1, 0), chunkCredit()), wantImageEntryCancellation, context.DeadlineExceeded
			case "nil session", "zero", "revoked", "foreign":
				c, res, cause, cfg.Session = ctx, chunkStale, errImageSessionInvalid, map[string]*ImagePrefixSessionV1{"zero": {}, "foreign": other.cfg.Session}[field]
				if field == "revoked" {
					owner := newChunk(t, chunkSeed(), "pruned")
					s, cfg.Session = owner.store, owner.cfg.Session
					cfg.Session.Invalidate()
				}
			}
			window, views := cfg.Window, 0
			err := w.owner.WithOperation(kind, func(a *mdbx.OperationAccount) error {
				if replacement, ok := accounts[field]; ok {
					a = replacement
				}
				out = AppendImageChunkMDBX(c, s, a, v, ptr, chunkCommand, nil)
				return nil
			})
			next := cmp.Or(s, w.store).View(func(*mdbx.Reader) error { views++; return nil })
			if field == "foreign" {
				retry := other.attempt(t.Context(), foreign)
				logicalMDBXAssert(t, retry.Err == nil && retry.Result == "" && retry.Truth == mdbx.CommitTruthNew, "issuing store append %+v", retry)
				other.checkNew(t, retry, 1)
			}
			checkChunkOld(t, out, res, "")
			logicalMDBXAssert(t, views == 1, "next view calls %d", views)
			logicalMDBXAssert(t, err == nil && next == nil && cause != nil && any(out.Err) == any(cause) && any(out.Cause) == any(cause) && w.cfg.Session.IsValid() && w.view.viewReadCalls.Load() == 0 && reflect.DeepEqual(before, w.image(t)), "preflight %v %+v", err, out)
			if field == "closed" || res == wantImageEntryCancellation || res == chunkStale {
				logicalMDBXAssert(t, window == cfg.Window && window.state.left == credit && w.view.released(0) && !w.cfg.Choice.Excluded(), "preflight charge or guard %+v", out)
			}
			if strings.HasPrefix(field, "cancel") {
				w.commit(t, in)
				logicalMDBXAssert(t, cfg.Window == w.cfg.Window && cfg.Window.state.left.Attempts == 0, "corrected attempt")
			}
		})
	}
	b, l := chunkCredit(), w.cfg.Limits
	l.Published = (math.MaxInt - 4096) / 2048
	for _, shape := range []any{&b, &l} {
		v := reflect.ValueOf(shape).Elem()
		for i := range v.NumField() {
			val := v.Field(i).Uint()
			for _, bad := range append([]uint64{0}, map[string][]uint64{"Scratch": {154611184}, "Payload": {2097153}, "CandidateRows": {1}, "Published": {l.Published + 1, math.MaxUint64}}[v.Type().Field(i).Name]...) {
				v.Field(i).SetUint(bad)
				w.cfg.Limits, w.cfg.Window = l, NewImageChunkWindowV1(time.Now().Add(time.Hour), b)
				w.invalidLimits(t, in)
			}
			v.Field(i).SetUint(val)
		}
	}
	w.cfg.Limits, w.cfg.Window = l, NewImageChunkWindowV1(time.Now().Add(time.Hour), b)
	err = w.owner.WithOperation(mdbx.LaneOperation, func(a *mdbx.OperationAccount) error {
		return other.owner.WithOperation(mdbx.LaneOperation, func(replacement *mdbx.OperationAccount) error {
			saved, alias := *a, *w.cfg.Session
			defer func() { *a = saved }()
			swap := func() { *a = *replacement }
			for _, ctx := range []context.Context{&imageEntryGuardCtx{Context: t.Context(), onErr: swap}, chunkOuterContext{t.Context(), swap}} {
				out, next := w.invoke(ctx, a, in), w.store.View(func(*mdbx.Reader) error { return nil })
				checkChunkOld(t, out, chunkBad, "")
				logicalMDBXAssert(t, *a == *replacement && *a != saved && any(out.Err) == any(errImageEntryInvalidArg) && any(out.Cause) == any(errImageEntryInvalidArg), "replacement via %T %+v", ctx, out)
				logicalMDBXAssert(t, next == nil && w.cfg.Window.state.left == b && w.view.viewReadCalls.Load() == 0 && w.view.released(0) && alias.IsValid() && w.cfg.Session.IsValid() && !w.cfg.Choice.Excluded() && reflect.DeepEqual(before, w.image(t)), "replaced lane effects via %T", ctx)
				*a = saved
			}
			retry := w.invoke(context.Background(), a, in)
			w.checkNew(t, retry, 1)
			return retry.Err
		})
	})
	logicalMDBXAssert(t, err == nil, "lane restoration %v", err)
}
func chunkGrant(p, old, next uint64) uint64 { return 7*p + 6*(2*p+1) + 21 + 3*(3*old+next+4*p+4) }
func TestImageChunkBounds(t *testing.T) {
	w, in := newChunkInput(t, chunkSeed()[:1], "pruned", 1, true)
	reply := imageProofReply(t, "singleton", in.payload)
	verified, ok, reason := VerifyUTXOImageChunk(reply)
	logicalMDBXAssert(t, ok && reason == "" && reply.Query() == in.q && len(in.payload) == 218, "verified input %s", reason)
	in.q, in.interval = reply.Query(), &verified
	cp, _, _ := w.expected(1)
	size, g := uint64(len(logicalMDBXMust(EncodeImageAuthorityEnvelopeV1(w.base, cp, true)))), chunkGrant(3, 1, 5)
	b := ImageChunkCreditV1{1, chunkOneBytes, chunkOneWork, size + 2*(25+89+8+186), 5, g, g*262424 + 32*1048576}
	w.cfg.Limits = ImageChunkLimitsV1{chunkOneBytes, 2097152, 1, 89, 1, 1, 5, 4}
	credit, limits := b, w.cfg.Limits
	fields := map[string]*uint64{
		"bytes": &credit.Bytes, "work": &credit.Work, "retention": &credit.Retention, "passes": &credit.Passes, "native": &credit.NativeWork, "native bytes": &credit.NativeBytes, "attempt": &credit.Attempts,
		"scratch": &w.cfg.Limits.Scratch, "logical": &w.cfg.Limits.LogicalBytes, "backing": &w.cfg.Limits.CandidateRows, "overflow": &w.cfg.Limits.CandidateRows, "early hold": &credit.Bytes, "exact hold": &credit.Bytes,
	}
	values := map[string]uint64{"overflow": math.MaxUint64, "early hold": 5242879, "exact hold": 5242880, "attempt": 1}
	for _, name := range slices.Sorted(maps.Keys(fields)) {
		t.Run(name, func(t *testing.T) {
			defer func() { credit, w.cfg.Limits = b, limits }()
			credit = map[bool]ImageChunkCreditV1{true: chunkCredit(), false: b}[name == "attempt"]
			*fields[name] = cmp.Or(values[name], *fields[name]-1)
			w.cfg.Window = NewImageChunkWindowV1(time.Now().Add(time.Hour), credit)
			if name == "attempt" {
				reads := w.view.viewReadCalls.Load()
				w.view.version++
				first := w.reject(t, t.Context(), in, chunkStale, "", 0)
				w.view.version--
				left := w.cfg.Window.state.left
				retry := w.reject(t, t.Context(), in, chunkCap, "", 0)
				logicalMDBXAssert(t, errors.Is(first.Cause, errImageEntryStaleView) && errors.Is(retry.Err, errImageChunkCapacity) && w.view.viewReadCalls.Load() == reads+1 && left == w.cfg.Window.state.left && left.Attempts == 0, "exhausted retry %v %v remaining %+v", first.Cause, retry.Err, w.cfg.Window.state.left)
				return
			}
			out := w.reject(t, t.Context(), in, chunkCap, "", 0)
			left, check := map[string]uint64{"early hold": credit.Bytes, "exact hold": 0}[name]
			logicalMDBXAssert(t, !check || errors.Is(out.Cause, errImageChunkCapacity) && (name != "early hold" || errors.Is(out.Err, errImageChunkCapacity)) && w.cfg.Window.state.left.Bytes == left, "initial hold %v", out.Err)
		})
	}
	w.cfg.Window, w.cfg.Rotation, w.cfg.Limits.Payload = NewImageChunkWindowV1(time.Now().Add(time.Hour), b), testImageRotation{dep: chunkDeploymentSet(t, nil)}, w.cfg.Limits.Payload-1
	w.invalidLimits(t, in)
	w.cfg.Limits.Payload++
	w.commit(t, in)
	logicalMDBXAssert(t, w.cfg.Window.state.left == (ImageChunkCreditV1{}), "unspent credit %+v", w.cfg.Window.state.left)
	one, calls := newChunk(t, chunkSeed()[:1], "pruned"), 0
	one.cfg.Rotation, one.cfg.Limits.Payload, one.cfg.Expected, in.q.ByteLimit = testImageRotation{createFn: func(uint64) *NativeSuiteSet { calls++; return NewNativeSuiteSet(1) }}, 2097151, in.q, 2097151
	one.invalidLimits(t, in)
	one.cfg.Expected.ByteLimit, in.q.ByteLimit = in.q.ByteLimit, one.cfg.Expected.ByteLimit
	one.reject(t, t.Context(), in, chunkOld, "image_identity", 0, &calls)
	one.cfg.Limits.Payload, one.cfg.Expected, in.typed, one.cfg.Rotation = 218, in.q, false, DefaultRotationProvider{}
	one.commit(t, in)
	for lo, x := range []*chunkWorld{newChunk(t, chunkSeed(), "archive"), seededChunk(t, chunkSeed(), "pruned", 1, false)} {
		wire, l := x.input(t, lo, 2, false), &x.cfg.Limits
		l.Entries, l.Nodes, l.LogicalBytes, l.Payload = 2, 3, 178, uint64(len(wire.payload))
		for _, field := range []*uint64{&l.Nodes, &l.Entries, &l.Payload, &l.LogicalBytes} {
			*field--
			x.reject(t, t.Context(), wire, chunkCap, "", 0)
			*field++
		}
		x.commit(t, wire)
	}
	x, credit := newChunk(t, chunkSeed(), "pruned"), chunkCredit()
	credit.Passes = 5
	win := NewImageChunkWindowV1(time.Now().Add(time.Hour), credit)
	x.cfg.Window = win
	issued := x.commit(t, x.input(t, 0, 1, true))
	want := ImageChunkCreditV1{credit.Attempts - 1, credit.Bytes - chunkOneBytes - 80, credit.Work - chunkOneWork, credit.Retention - uint64(len(logicalMDBXMust(EncodeImageAuthorityEnvelopeV1(x.base, *issued.Checkpoint, true)))) - 616, 0, credit.NativeWork - 39132, credit.NativeBytes - 262424*39132 - 32*1048576}
	logicalMDBXAssert(t, x.cfg.Window == win && win.state.left == want, "first grant %+v", win.state.left)
	next := x.reject(t, t.Context(), x.input(t, 1, 2, true), chunkCap, "", 0)
	want.Attempts, want.Bytes, want.Work = want.Attempts-1, want.Bytes-chunkOneBytes-40-2*(1024+4*65596), want.Work-chunkOneWork-12
	logicalMDBXAssert(t, any(next.Cause) == any(errImageChunkCapacity) && x.cfg.Window == win && win.state.left == want, "successor grant %v %+v", next.Cause, win.state.left)
	credit.Passes, credit.NativeBytes, credit.NativeWork = chunkCredit().Passes, math.MaxUint64, math.MaxUint64
	x.cfg.Window, x.cfg.Limits.OldRows, x.cfg.Limits.CandidateRows = NewImageChunkWindowV1(time.Now().Add(time.Hour), credit), 4, 23431220815210
	reads := x.view.viewReadCalls.Load()
	out := x.reject(t, t.Context(), x.input(t, 1, 2, true), chunkCap, "", 0)
	logicalMDBXAssert(t, any(out.Cause) == any(errImageChunkCapacity) && x.view.viewReadCalls.Load() == reads+1 && x.cfg.Window.state.left.Attempts == credit.Attempts-1, "actual grant %v", out.Cause)
	x.cfg.Limits.CandidateRows = 10
	x.commit(t, x.input(t, 1, 2, true))
	x.cfg.Window, x.cfg.Limits.OldRows, x.cfg.Limits.CandidateRows = NewImageChunkWindowV1(time.Now().Add(time.Hour), credit), 10, 23431220815171
	x.commit(t, x.input(t, 2, 3, true))
	left := x.cfg.Window.state.left
	logicalMDBXAssert(t, left.NativeBytes == 165255 && left.NativeWork == math.MaxUint64-70293662445797, "maximum native grant %+v", left)
	suffix := newChunk(t, []UTXOImageEntry{chunkEntry(0), chunkEntry(1), chunkEntry(4), chunkEntry(5)}, "pruned")
	prior := suffix.commit(t, suffix.input(t, 0, 2, true)).Checkpoint
	last := suffix.input(t, 2, 4, true)
	final, _, nodes := suffix.expected(4)
	logicalMDBXAssert(t, last.interval.Predecessor != nil && len(prior.Frontier.Levels) == 1 && len(nodes) == 7, "terminal suffix setup")
	credit.Retention = uint64(len(logicalMDBXMust(EncodeImageAuthorityEnvelopeV1(suffix.base, final, true)))) + 2*(25+178+16+186*5) - 1
	suffix.cfg.Window = NewImageChunkWindowV1(time.Now().Add(time.Hour), credit)
	logicalMDBXAssert(t, any(suffix.reject(t, t.Context(), last, chunkCap, "", 0).Cause) == any(errImageChunkCapacity) && suffix.cfg.Window.state.left.Retention == credit.Retention, "short retention")
	credit.Retention++
	suffix.cfg.Window = NewImageChunkWindowV1(time.Now().Add(time.Hour), credit)
	suffix.commit(t, last)
	logicalMDBXAssert(t, suffix.cfg.Window.state.left.Retention == 0, "unspent suffix retention")
	entries := make([]UTXOImageEntry, 1321)
	for i := range uint32(1321) {
		entries[i] = testP2PKEntry(Outpoint{Vout: i}, 1, 11, 0, false)
	}
	genesis := newChunk(t, entries, "genesis")
	start, _, _ := genesis.expected(1320)
	start.LogicalBytes = 86_545_430 - 89 + 1
	logicalMDBXAssert(t, start.Validate() == nil && len(chunkBytes(entries[1320])) == 89 && genesis.cfg.Limits.LogicalBytes > 86_545_430 && start.OriginalSourceIntent.Base.Height == 0 && start.OriginalSourceIntent.Target.TipHeight == 15120, "base checkpoint")
	before, refused, exact := genesis.image(t), [2]bool{}, false
	err := genesis.withPlan(t, genesis.input(t, 1320, 1321, true), func(c *imageChunkCall) error {
		live, remaining := c.live, c.Window.state.left
		c.prev = start
		for i := range refused {
			stop := c.advance(89)
			refused[i] = any(stop) == any(c.sentinel) && c.out.Result == chunkCap && c.out.Diagnostic == "" && any(c.out.Cause) == any(errImageChunkCapacity) && c.live == live && c.Window.state.left == remaining && c.records == nil && c.supply == nil && reflect.DeepEqual(c.next, ImageCheckpointV1{})
			c.prev.LogicalBytes, c.out, c.Limits.Scratch = start.LogicalBytes-1, ImageChunkOutcomeV1{}, live+1024*292+178+1048576-1
		}
		c.Limits.Scratch++
		err := c.advance(89)
		exact = c.next.Terminal && c.next.EntryCount == 1321 && c.next.LogicalBytes == 86_545_430
		return err
	})
	logicalMDBXAssert(t, reflect.DeepEqual(before, genesis.image(t)) && genesis.cfg.Session.IsValid(), "planner changed the stored prefix")
	logicalMDBXAssert(t, refused[0] && refused[1] && err == nil && exact, "base or funding refusal %+v, exact base error %v", refused, err)
	high := newChunk(t, []UTXOImageEntry{chunkEntry(0), chunkEntry(1 << 30), chunkEntry(1 << 31), chunkEntry(1<<31 + 1)}, "pruned")
	prev, _, _ := high.expected(3)
	prev.OriginalSourceIntent.Base.Height, prev.OriginalSourceIntent.Target.TipHeight, prev.EntryCount, prev.LogicalBytes = 19440, 34560, 1<<25, 1_649_267_441_665-89
	prev.OriginalSourceIntent.Target.CumulativeChainwork = imageCompleteWork40FromUint64(34561)
	c := imageChunkCall{ImageChunkConfigV1: high.cfg, prev: prev}
	c.Limits.Entries, c.Limits.Nodes, c.Limits.LogicalBytes = 1<<26, 1<<27, 1<<41
	logicalMDBXAssert(t, prev.Validate() == nil && c.fits(1, 89), "qualified high prefix refused")
}

func TestImageChunkHolds(t *testing.T) {
	for _, test := range []string{"lane", "lane short", "aggregate", "aggregate short", "low owner", "low lane", "low lane bytes", "low lane work", "low lane attempts"} {
		t.Run(test, func(t *testing.T) {
			w, in := newChunkInput(t, chunkSeed()[:1], "pruned", 1, true)
			pre, alias, out, owner, credit := w.image(t), *w.cfg.Session, ImageChunkOutcomeV1{}, w.owner, chunkCredit()
			cp, _, _ := w.expected(1)
			need := uint64(chunkOneBytes + 5280 + 131208 + len(logicalMDBXMust(EncodeImageAuthorityEnvelopeV1(w.base, cp, true))))
			lane, agg := map[string]uint64{"lane": 154611183 - need, "lane short": 154611184 - need}[test], map[string]uint64{"aggregate": 805306368 - need, "aggregate short": 805306369 - need}[test]
			if strings.HasPrefix(test, "low lane") {
				lane, credit.Attempts = 154611183-5242879, 2-uint64(boolByte(test == "low lane attempts"))
				credit.Bytes, credit.Work = 5242880+chunkOneBytes-uint64(boolByte(test == "low lane bytes")), 8192+chunkOneWork-uint64(boolByte(test == "low lane work"))
				w.cfg.Window = NewImageChunkWindowV1(time.Now().Add(time.Hour), credit)
			}
			if test == "low owner" {
				w.owner, _ = mdbx.NewOperationReservationOwner(805306367)
			}
			rtCharges(t, w.owner, agg, func() { out = w.attempt(t.Context(), in, lane) })
			next := w.store.View(func(*mdbx.Reader) error { return nil })
			if test != "low owner" {
				btReservationsReleased(t, w.owner)
			}
			logicalMDBXAssert(t, next == nil, "next view %v", next)
			if test == "aggregate" || test == "lane" {
				w.checkNew(t, out, 1)
			} else {
				checkChunkOld(t, out, chunkCap, "")
				live := strings.HasPrefix(test, "low ")
				logicalMDBXAssert(t, alias.IsValid() == live && w.cfg.Session.IsValid() == live && w.view.released(int(boolByte(!live))) && reflect.DeepEqual(pre, w.image(t)), "capacity claim %t", live)
				if live {
					credit.Attempts, credit.Bytes, credit.Work = credit.Attempts-1, credit.Bytes-5242880, credit.Work-8192
					logicalMDBXAssert(t, mdbx.IsOperationReservationCapacity(out.Err) && any(out.Cause) == any(out.Err) && w.cfg.Window.state.left == credit, "reservation cause %v balance %+v want %+v", out.Err, w.cfg.Window.state.left, credit)
					w.owner = owner
					if strings.HasPrefix(test, "low lane ") {
						logicalMDBXAssert(t, any(w.reject(t, t.Context(), in, chunkCap, "", 0).Cause) == any(errImageChunkCapacity), "restored lane recovered spent credit")
					} else {
						w.commit(t, in)
					}
				} else {
					_ = chunkEngine(t, out.Err, mdbx.EngineCapacity, "update", -30417)
					checkChunkOld(t, w.attempt(t.Context(), in), chunkStale, "")
				}
			}
			btReservationsReleased(t, w.owner)
		})
	}
}

func TestImageChunkDeploymentGrants(t *testing.T) {
	x, in := newChunkInput(t, []UTXOImageEntry{chunkSimp(1)}, "archive", 1, true)
	x.cfg.Rotation = (*testImageRotation)(nil)
	for _, work := range []uint64{8752, 1 << 40} {
		want := chunkCredit()
		want.Work = work
		x.cfg.Window = NewImageChunkWindowV1(time.Now().Add(time.Hour), want)
		o := x.reject(t, t.Context(), in, chunkOld, "", 0)
		want.Attempts, want.Bytes, want.Work = want.Attempts-1, want.Bytes-chunkPrefixBytes-256-89-161, work-8752
		logicalMDBXAssert(t, any(o.Cause) == any(errImageEntryUnavailableContext) && x.cfg.Window.state.left == want, "missing provider %v credit %+v", o.Cause, x.cfg.Window.state.left)
	}
	x.cfg.Rotation = testImageRotation{dep: chunkDeploymentSet(t, nil)}
	x.commit(t, in)
	const baseBytes, baseWork = 5242880 + 33 + 2048 + 384 + 178, 8192 + 2 + 4 + 312 + 178
	for i, work := range []uint64{baseWork + 1409, baseWork + 2*1409 + 128*295 + 8*178 + 262144} {
		w, pair := newChunkInput(t, []UTXOImageEntry{chunkSimp(1), chunkSimp(2)}, "archive", 2, true)
		b, n, ok, grants, account := chunkCredit(), uint64(0), true, i+1, (*mdbx.OperationAccount)(nil)
		b.Work = work
		w.cfg.Window, w.cfg.Rotation = NewImageChunkWindowV1(time.Now().Add(time.Hour), b), testImageRotation{dep: chunkDeploymentSet(t, func() {
			n++
			live, remaining, probe := baseBytes+12449*n, w.cfg.Window.state.left, func() error { return nil }
			ok = ok && !w.view.held.Load() && remaining.Bytes == b.Bytes-live && remaining.Work == b.Work-baseWork-1409*n &&
				account.WithReservation(154611183-live, probe) == nil && mdbx.IsOperationReservationCapacity(account.WithReservation(154611184-live, probe))
		})}
		pre, alias, out := w.image(t), *w.cfg.Session, ImageChunkOutcomeV1{}
		err := w.owner.WithOperation(mdbx.LaneOperation, func(a *mdbx.OperationAccount) error {
			account = a
			out = w.invoke(t.Context(), a, pair)
			return a.WithReservation(154611183, func() error { return nil })
		})
		next := w.store.View(func(*mdbx.Reader) error { return nil })
		logicalMDBXAssert(t, int(n) == grants && ok && err == nil && next == nil, "deployment calls %d want %d prepayment %t %v next view %v", n, grants, ok, err, next)
		if grants == 1 {
			checkChunkOld(t, out, chunkCap, "")
			logicalMDBXAssert(t, w.view.released(0) && alias.IsValid() && w.cfg.Session.IsValid() && !w.cfg.Choice.Excluded() && reflect.DeepEqual(pre, w.image(t)), "unfunded deployment effects")
		} else {
			w.checkNew(t, out, 2)
		}
	}
}

func chunkEngine(t *testing.T, err error, class mdbx.EngineClass, op string, code int) *mdbx.EngineError {
	t.Helper()
	e, ok := any(err).(*mdbx.EngineError)
	logicalMDBXAssert(t, ok && e != nil && e.Class == class && e.Operation == op && (code == 0 || e.Code == code), "engine error %+v want %s/%s/%d", err, class, op, code)
	return e
}

func (w *chunkWorld) guardCredit(n int, checks uint64, advance, publish bool) ImageChunkCreditV1 {
	cp, rows, nodes := w.expected(n)
	b, scan, build, pairs := chunkCredit(), uint64(boolByte(checks != 0)), uint64(boolByte(advance)), uint64(289+3*n)
	b.Attempts--
	b.Bytes -= chunkPrefixBytes + scan*(128*uint64(n+1)+40*uint64(len(cp.RightEdge))+cp.LogicalBytes) + 161*checks + build*(1024*pairs+2*cp.LogicalBytes+1048576)
	b.Work -= chunkPrefixWork + scan*(8*uint64(n+1)+288+cp.LogicalBytes) + 161*checks + build*(128*pairs+8*cp.LogicalBytes+262144)
	if publish {
		g, raw := chunkGrant(uint64(1+len(rows)+len(nodes)), 1000, 10000), logicalMDBXMust(EncodeImageAuthorityEnvelopeV1(w.base, cp, true))
		b.Passes, b.Retention = b.Passes-5, b.Retention-uint64(len(raw))-2*(25+cp.LogicalBytes+8*uint64(n)+186*uint64(len(nodes)))
		b.NativeWork, b.NativeBytes = b.NativeWork-g, b.NativeBytes-4*65606*g-32*1048576
	}
	return b
}

func TestImageChunkGuard(t *testing.T) {
	for _, kind := range []string{"commit", "semantics", "root"} {
		for _, point := range []string{"drift", "provider", "version", "guard", "released", "refuse", "nil", "nil current", "first poll", "first drift", "last poll", "last drift"} {
			t.Run(kind+" "+point, func(t *testing.T) {
				entries, count, held := chunkSeed(), 0, false
				want := map[bool]int{true: 1, false: len(entries)}[point == "provider" || kind == "semantics"]
				entries[1].Entry.CreationHeight = map[bool]uint64{true: 721, false: 100}[kind == "semantics"]
				w, in := newChunkInput(t, entries, "pruned", 3, true)
				in.interval.Entries[1].Entry.Value += uint64(boolByte(kind == "root"))
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				win, during, observed := w.cfg.Window, ImageChunkCreditV1{}, &imageEntryGuardCtx{Context: ctx, held: &w.view.held}
				w.cfg.Rotation = testImageRotation{createFn: func(uint64) *NativeSuiteSet {
					count, held = count+1, held || w.view.held.Load()
					if point == "provider" {
						cancel()
						return nil
					}
					w.view.version += uint64(boolByte(point == "version"))
					return NewNativeSuiteSet(1)
				}}
				w.view.at, w.view.cancel, w.view.drift, w.view.version = map[string]int32{"first poll": 1, "first drift": 1, "last poll": 2, "last drift": 2}[point], cancel, strings.HasSuffix(point, " drift"), w.view.version+uint64(boolByte(point == "drift"))
				w.view.nilRel, w.view.refuse = point == "nil" || point == "nil current", point == "released" || point == "refuse" || point == "nil"
				stop := map[bool]func(){true: func() {}, false: cancel}[point == "released"]
				w.view.onProt = func() { during = win.state.left; stop() }
				if point == "drift" || w.view.at == 1 {
					in.interval, want = nil, 0
				}
				guards := int(boolByte(w.view.at == 0 && point != "drift" && point != "version" && point != "provider"))
				res := cmp.Or(map[string]string{"nil": chunkBad, "nil current": chunkBad, "provider": wantImageEntryCancellation, "guard": wantImageEntryCancellation, "first poll": wantImageEntryCancellation, "last poll": wantImageEntryCancellation}[point], chunkStale)
				cause := map[string]error{chunkStale: errImageEntryStaleView, chunkBad: errImageEntryNilRelease, wantImageEntryCancellation: context.Canceled}[res]
				out, checks := w.reject(t, observed, in, res, "", guards), uint64(want)+uint64(boolByte(kind == "semantics" && want == 1 && point != "provider"))
				logicalMDBXAssert(t, any(out.Cause) == any(cause) && !held && !observed.errUnderHold.Load() && count == want && (w.view.at == 0 || w.view.viewReadCalls.Load() == w.view.at), "guard cause %v reads %d provider calls %d want %d", out.Cause, w.view.viewReadCalls.Load(), count, want)
				credit := w.guardCredit(3, checks, want == 3, want == 3 && kind == "commit")
				logicalMDBXAssert(t, w.cfg.Window == win && win.state.left == credit && (guards == 0 || during == credit), "guard credit %+v after %+v want %+v", during, win.state.left, credit)
				if !w.view.nilRel {
					w.view, w.cfg.Rotation = chunkVersionView{imageReleaseView: imageReleaseView{imageEntryView: &imageEntryView{version: 7}}}, DefaultRotationProvider{}
					w.commit(t, w.input(t, 0, map[bool]int{true: 3, false: 1}[kind == "commit"], true))
				}
			})
		}
	}
	entries, lookups := chunkSeed(), 0
	entries[1].Entry.CreationHeight = 721
	w, in := newChunkInput(t, entries, "pruned", 3, false)
	w.cfg.Rotation, in.payload[160] = testImageRotation{createFn: func(uint64) *NativeSuiteSet { lookups++; return nil }}, in.payload[160]+1
	n, before := uint64(len(in.payload)), w.cfg.Window.state.left
	before.Attempts, before.Bytes, before.Work = before.Attempts-1, before.Bytes-chunkPrefixBytes-11*n-1048576, before.Work-chunkPrefixWork-130*n-1
	logicalMDBXAssert(t, any(w.reject(t, t.Context(), in, chunkOld, "image_range", 0, &lookups).Cause) == any(errImageChunkInput) && w.cfg.Window.state.left == before, "proof charge %+v", w.cfg.Window.state.left)
	before, in.payload[160] = w.cfg.Window.state.left, in.payload[160]-1
	tx, _ := any(w.reject(t, t.Context(), in, chunkOld, "", 0).Cause).(*TxError)
	before.Attempts, before.Bytes, before.Work = before.Attempts-1, before.Bytes-chunkPrefixBytes-11*n-1048576-161, before.Work-chunkPrefixWork-130*n-1-161
	logicalMDBXAssert(t, lookups == 1 && tx != nil && tx.Code == TX_ERR_SIG_ALG_INVALID && tx.Cause() == TxErrorCauseNativeSuiteSetUnavailable && w.cfg.Window.state.left == before, "lookup order %d cause %v credit %+v", lookups, tx, w.cfg.Window.state.left)
	lookups, w.view.version, w.cfg.Rotation = 0, w.view.version+1, testImageRotation{createFn: func(uint64) *NativeSuiteSet { lookups++; return NewNativeSuiteSet(1) }}
	scalar, identity, proof := in, w.input(t, 0, 3, false), w.input(t, 0, 3, false)
	scalar.payload, identity.payload[8], proof.payload[160] = scalar.payload[:119], identity.payload[8]+1, proof.payload[160]+1
	for i, bad := range []chunkInput{scalar, identity, proof, in} {
		logicalMDBXAssert(t, any(w.reject(t, t.Context(), bad, chunkStale, "", 0).Cause) == any(errImageEntryStaleView) && lookups == 0, "view before %s", []string{"scalar", "identity", "proof", "future"}[i])
	}
	w.view.version--
	w.commit(t, w.input(t, 0, 1, false))
	first, one := newChunkInput(t, entries[1:2], "pruned", 1, false)
	one.payload[160]++
	badProof := first.reject(t, t.Context(), one, chunkOld, "image_range", 0)
	one.payload[160]--
	o := first.reject(t, t.Context(), one, chunkOld, "image_semantics", 1)
	logicalMDBXAssert(t, any(badProof.Cause) == any(errImageChunkInput) && any(o.Cause) == any(errImageEntrySemantics), "future entry %v", o.Cause)
	for _, variant := range []string{"unavailable", "expired", "canceled", "expired wire", "canceled wire", "expired typed", "canceled typed"} {
		t.Run(variant, func(t *testing.T) {
			event, layer, pair := strings.Cut(variant, " ")
			n := 1 + int(boolByte(pair))
			deadline, input := newChunkInput(t, chunkSeed()[:n], "pruned", n, layer != "wire")
			synctest.Test(t, func(t *testing.T) {
				calls, size, win := 0, uint64(89*n), NewImageChunkWindowV1(time.Now().Add(time.Hour), chunkCredit())
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				stop, want := cancel, context.Canceled
				if event != "canceled" {
					ctx, stop, want = context.Background(), func() { synctest.Sleep(time.Hour) }, context.DeadlineExceeded
				}
				deadline.cfg.Window, deadline.cfg.Limits.LogicalBytes = win, map[bool]uint64{true: 1 << 30, false: size - 1}[event == "unavailable"]
				deadline.cfg.Rotation = testImageRotation{createFn: func(uint64) *NativeSuiteSet {
					calls++
					if calls == n {
						stop()
					}
					return map[bool]*NativeSuiteSet{false: NewNativeSuiteSet(1)}[event == "unavailable"]
				}}
				for range 2 {
					out := deadline.reject(t, ctx, input, wantImageEntryCancellation, "", 0)
					logicalMDBXAssert(t, calls == n && any(out.Cause) == any(want) && deadline.cfg.Window == win && win.state.left.Attempts == 127 && win.state.left.Passes == 640 && win.state.left.Retention == 1<<40 && win.state.left.NativeWork == 1<<40 && win.state.left.NativeBytes == 1<<55, "provider %s cause %v calls %d left %+v", event, out.Cause, calls, win.state.left)
					if event == "canceled" {
						deadline.cfg.Rotation, deadline.cfg.Limits.LogicalBytes = DefaultRotationProvider{}, size
						deadline.commit(t, input)
						break
					}
				}
			})
		})
	}
}

type chunkVersionView struct {
	imageReleaseView
	at     int32
	cancel context.CancelFunc
	drift  bool
}

func (v chunkVersionView) VersionV1() uint64 {
	n := v.imageReleaseView.VersionV1()
	if v.cancel != nil && v.viewReadCalls.Load() == v.at {
		v.cancel()
		return n + uint64(boolByte(v.drift))
	}
	return n
}

func (v chunkVersionView) released(want int) bool {
	p, r := v.counts()
	return p == want && r == want && !v.held.Load()
}

func TestImageChunkClaim(t *testing.T) {
	for _, point := range []string{"commit", "semantics", "commit late", "semantics late"} {
		semantic, late, fired := strings.HasPrefix(point, "semantics"), strings.HasSuffix(point, " late"), false
		w, in := newChunkInput(t, chunkSeed(), "pruned", 1, true)
		in.interval.Entries[0].Entry.Value = map[bool]uint64{false: 11}[semantic]
		pre, alias, other, win, during := w.image(t), *w.cfg.Session, newChunk(t, chunkSeed(), "archive"), w.cfg.Window, ImageChunkCreditV1{}
		live := alias.state.live
		beforeCAS := func() bool {
			fired, alias.state.live = w.view.held.Load() && !alias.state.invalidated.Load(), live
			alias.Invalidate()
			return live()
		}
		invalidate := map[bool]func(){false: alias.Invalidate, true: func() { alias.state.live = beforeCAS }}[late]
		w.view.onProt = func() { during, *w.cfg.Session = win.state.left, *other.cfg.Session; invalidate() }
		out, next := w.attempt(t.Context(), in), w.store.View(func(*mdbx.Reader) error { return nil })
		checkChunkOld(t, out, chunkStale, "")
		logicalMDBXAssert(t, fired == late && next == nil && w.view.released(1) && !alias.IsValid() && w.cfg.Session.IsValid() && !w.cfg.Choice.Excluded() && reflect.DeepEqual(pre, w.image(t)) && any(out.Cause) == any(errImageSessionInvalid) && any(out.Err) != any(out.Cause) && out.Err.Error() == "IMAGE chunk planner decision" && out.Decision == "", "revoked claim after substitution %s fired %t %+v", point, fired, out)
		logicalMDBXAssert(t, w.cfg.Window == win && win.state.left == during && during == w.guardCredit(1, 1, !semantic, !semantic), "lost claim credit %+v after %+v", during, win.state.left)
		other.commit(t, other.input(t, 0, 1, true))
	}
	w, in := newChunkInput(t, chunkSeed(), "pruned", 1, true)
	other, second := newChunkInput(t, chunkSeed(), "archive", 1, true)
	original, alias := w.cfg, *w.cfg.Session
	ctx := &imageEntryGuardCtx{Context: t.Context(), onErr: func() {
		*original.Session, w.cfg, *in.interval = *other.cfg.Session, ImageChunkConfigV1{}, UTXOImageRange{}
	}}
	out := w.attempt(ctx, in)
	w.cfg = original
	logicalMDBXAssert(t, out.Err == nil && out.Result == "" && !alias.IsValid() && w.cfg.Session.IsValid(), "captured session %+v", out)
	w.checkNew(t, out, 1)
	other.commit(t, second)
}

type chunkPure int

func (chunkPure) IsOpenV1() bool { panic("unrelated token") }
func TestImageChunkLifetime(t *testing.T) {
	for _, closeAtRelease := range []bool{false, true} {
		w, in := newChunkInput(t, chunkSeed(), "pruned", 1, true)
		cp, rows, nodes := w.expected(1)
		pure, err := newImagePrefixSessionV1(mdbx.CommitTruthNew, nil, chunkPure(3), w.initial)
		logicalMDBXAssert(t, err == nil && pure.IsValid() && pure.MatchesLineage(chunkPure(3), w.initial) == nil, "pure issue")
		successor, terminal, err := pure.advance(mdbx.CommitTruthNew, nil, chunkPure(3), w.initial, cp)
		logicalMDBXAssert(t, err == nil && !terminal && successor.IsValid(), "pure successor")
		live, alias, closed := w.cfg.Session, *w.cfg.Session, error(nil)
		w.view.after = map[bool]func(){true: func() { closed = w.store.Close() }}[closeAtRelease]
		o := w.attempt(t.Context(), in)
		if !closeAtRelease {
			logicalMDBXAssert(t, o.Session != nil && o.Session.IsValid() && o.Session.MatchesLineage(w.store, cp) == nil, "live successor %+v", o)
			live, alias = o.Session, *o.Session
			closed = w.store.Close()
		}
		valid, copyValid, lineage, calls := live.IsValid(), alias.IsValid(), alias.MatchesLineage(w.store, cp), 0
		next := w.store.View(func(*mdbx.Reader) error { calls++; return nil })
		logicalMDBXAssert(t, !valid && !copyValid && errors.Is(lineage, errImageSessionInvalid) && calls == 0 && closed == nil, "closed owner %v %v", closed, lineage)
		_ = chunkEngine(t, next, mdbx.EngineInvalidInput, "view", 0)
		if !closeAtRelease {
			final, _, _ := w.expected(3)
			nextPure, end, why := successor.advance(mdbx.CommitTruthNew, nil, chunkPure(3), cp, final)
			logicalMDBXAssert(t, nextPure == nil && end && why == nil, "pure terminal %v", why)
			got, end, why := live.advance(mdbx.CommitTruthNew, nil, w.store, cp, final)
			logicalMDBXAssert(t, got == nil && !end && any(why) == any(errImageSessionInvalid), "closed terminal %v %v", end, why)
		}
		w.cfg.Session = live
		checkChunkOld(t, w.attempt(t.Context(), in), chunkStale, "")
		want := ImageChunkOutcomeV1{CanonicalTruth: "NEW", Truth: mdbx.CommitTruthNew, Stage: mdbx.UpdateStageCommitMayHaveCrossed, Index: -1, Checkpoint: &cp, Session: o.Session}
		logicalMDBXAssert(t, w.view.released(1) && reflect.DeepEqual(o, want) && (o.Session == nil) == closeAtRelease && !w.cfg.Choice.Excluded(), "release outcome %+v", o)
		w.reopenClosed(t)
		w.checkStored(t, cp, rows, nodes)
		tree, present := w.readAuthority(t)
		logicalMDBXAssert(t, !alias.IsValid() && present && bytes.Equal(tree.Progress.Payload, logicalMDBXMust(cp.Encode())), "reopen revived right or lost checkpoint")
	}
}

func TestImageChunkServing(t *testing.T) {
	w, in := newChunkInput(t, chunkSeed(), "archive", 1, true)
	before := w.image(t)
	owner, err := mdbx.NewServingViewOwnerV1(time.Hour)
	logicalMDBXAssert(t, err == nil, "serving owner %v", err)
	first, last, early, busy, obs := error(nil), error(nil), ImageChunkOutcomeV1{}, ImageChunkOutcomeV1{}, mdbx.ServingViewOutcomeV1{}
	err = w.owner.WithOperation(mdbx.LaneOperation, func(a *mdbx.OperationAccount) error {
		obs, err = owner.WithViewV1(t.Context(), w.store, a, func(_ *mdbx.Reader, epoch *mdbx.ServingEpochV1) error {
			early, first = w.invoke(t.Context(), nil, in), epoch.CheckV1()
			busy, last = w.invoke(t.Context(), a, in), epoch.CheckV1()
			return nil
		})
		return err
	})
	checkChunkOld(t, early, chunkBad, "")
	checkChunkOld(t, busy, chunkBusy, "")
	_ = chunkEngine(t, busy.Err, mdbx.EngineConcurrency, "update", 0)
	_ = chunkEngine(t, last, mdbx.EngineConcurrency, "view", 0)
	logicalMDBXAssert(t, first == nil && err == nil && obs.EligibilityEndedV1() && w.cfg.Session.IsValid() && reflect.DeepEqual(before, w.image(t)), "serving refusal %v %v", first, err)
	w.commit(t, in)
}

func (w *chunkWorld) start(t *testing.T, join func(<-chan struct{}), run func(context.Context)) <-chan struct{} {
	var finished atomic.Bool
	ctx, done, cleanup := t.Context(), make(chan struct{}), w.claimCleanup()
	finish := func() {
		if finished.Swap(true) {
			cleanup()
		}
	}
	t.Cleanup(finish)
	t.Cleanup(func() { join(done) })
	go func() {
		defer close(done)
		defer finish()
		run(ctx)
	}()
	return done
}

func TestImageChunkContended(t *testing.T) {
	for _, closeLane := range []bool{false, true} {
		w, in := newChunkInput(t, chunkSeed()[:map[bool]int{true: 1, false: 3}[closeLane]], "archive", 1, true)
		pre, alias, views := w.image(t), *w.cfg.Session, 0
		entered, release, first, timedOut := make(chan struct{}), make(chan struct{}), ImageChunkOutcomeV1{}, false
		gate := sync.OnceFunc(func() { close(release) })
		pause := func() {
			close(entered)
			select {
			case <-release:
			case <-time.After(5 * time.Second):
				timedOut = true
			}
		}
		join := func(done <-chan struct{}) {
			gate()
			if waitImageEntryDone(t, done, "publisher exit") && timedOut {
				t.Error("publisher release timed out")
			}
		}
		if closeLane {
			closed, done := (*mdbx.OperationAccount)(nil), (<-chan struct{})(nil)
			w.cfg.Rotation = testImageRotation{createFn: func(uint64) *NativeSuiteSet { pause(); return NewNativeSuiteSet(1) }}
			err := w.owner.WithOperation(mdbx.LaneOperation, func(a *mdbx.OperationAccount) error {
				closed = a
				done = w.start(t, join, func(ctx context.Context) { first = w.invoke(ctx, a, in) })
				if !waitImageEntryDone(t, entered, "lookup") {
					return context.DeadlineExceeded
				}
				return nil
			})
			gate()
			logicalMDBXAssert(t, waitImageEntryDone(t, done, "growth") && err == nil, "missing growth refusal %v", err)
			next := w.store.View(func(*mdbx.Reader) error { views++; return nil })
			want := closed.WithReservation(0, func() error { return nil })
			checkChunkOld(t, first, chunkBad, "")
			logicalMDBXAssert(t, want != nil && any(first.Cause) == any(want) && any(first.Err) != any(want) && first.Err.Error() == "IMAGE chunk planner decision" && first.Decision == "", "growth refusal %+v", first)
			logicalMDBXAssert(t, next == nil && views == 1 && alias.IsValid() && w.cfg.Session.IsValid() && w.view.released(0) && !w.cfg.Choice.Excluded() && reflect.DeepEqual(pre, w.image(t)), "closed account effects")
			btReservationsReleased(t, w.owner)
			continue
		}
		other := newChunk(t, chunkSeed(), "pruned")
		contender := *w
		contender.cfg.Session = &alias
		w.view.onProt = pause
		done := w.start(t, join, func(ctx context.Context) { first = w.attempt(ctx, in) })
		logicalMDBXAssert(t, waitImageEntryDone(t, entered, "protection"), "missing protection")
		closeErr, open, busy := w.store.Close(), w.store.IsOpenV1(), w.attempt(t.Context(), in)
		copyBusy := contender.attempt(t.Context(), in)
		other.commit(t, other.input(t, 0, 1, false))
		gate()
		logicalMDBXAssert(t, waitImageEntryDone(t, done, "publication"), "missing publication")
		copySpent, spent := contender.attempt(t.Context(), in), w.attempt(t.Context(), in)
		_ = chunkEngine(t, closeErr, mdbx.EngineConcurrency, "close", 0)
		for _, out := range []ImageChunkOutcomeV1{busy, copyBusy} {
			checkChunkOld(t, out, chunkBusy, "")
			_ = chunkEngine(t, out.Err, mdbx.EngineConcurrency, "update", 0)
		}
		for _, out := range []ImageChunkOutcomeV1{copySpent, spent} {
			checkChunkOld(t, out, chunkStale, "")
			logicalMDBXAssert(t, any(out.Err) == any(errImageSessionInvalid) && any(out.Cause) == any(errImageSessionInvalid), "spent session preflight %+v", out)
		}
		logicalMDBXAssert(t, open && first.Err == nil && first.Result == "" && w.view.released(1) && !reflect.DeepEqual(pre, w.image(t)), "publication after contention %+v", first)
		w.checkNew(t, first, 1)
	}
}

func (w *chunkWorld) unwind(t *testing.T, in chunkInput, point string, exit bool) func() {
	t.Helper()
	raised, returned, calls := any(nil), false, 0
	stop := func() {
		calls++
		if exit {
			runtime.Goexit()
		}
		panic("unwind")
	}
	if point == "release" {
		w.view.after = stop
	} else {
		w.cfg.Rotation = testImageRotation{createFn: func(uint64) *NativeSuiteSet { stop(); return nil }}
	}
	done := w.start(t, func(done <-chan struct{}) { waitImageEntryDone(t, done, "unwind completion") }, func(ctx context.Context) {
		defer func() { raised = recover() }()
		if point == "nil view" {
			_ = w.owner.WithOperation(mdbx.LaneOperation, func(a *mdbx.OperationAccount) error {
				return AppendImageChunkMDBX(ctx, w.store, a, (*imageEntryView)(nil), &w.cfg, in.command, in.payload).Err
			})
		} else {
			w.attempt(ctx, in)
		}
		returned = true
	})
	logicalMDBXAssert(t, waitImageEntryDone(t, done, "unwind"), "missing unwind")
	return func() {
		_, nilView := raised.(runtime.Error)
		logicalMDBXAssert(t, nilView == (point == "nil view") && calls == int(boolByte(point != "nil view")), "view panic %v observer calls %d", raised, calls)
		logicalMDBXAssert(t, !returned && (raised == nil) == exit && (nilView || exit || raised == "unwind"), "unwind %v exit %t", raised, exit)
	}
}

func TestImageChunkUnwind(t *testing.T) {
	modes := map[string][]bool{"lookup": {false, true}, "release": {false, true}, "nil view": {false}}
	for _, point := range slices.Sorted(maps.Keys(modes)) {
		for _, exit := range modes[point] {
			t.Run(fmt.Sprint(point, exit), func(t *testing.T) {
				w, in := newChunkInput(t, chunkSeed(), "archive", 1, true)
				pre, alias := w.image(t), *w.cfg.Session
				check, spent := w.unwind(t, in, point, exit), point == "release"
				next := w.store.View(func(*mdbx.Reader) error { return nil })
				check()
				logicalMDBXAssert(t, next == nil && alias.IsValid() != spent && w.cfg.Session.IsValid() != spent && w.view.released(int(boolByte(spent))), "unwind next %v", next)
				btReservationsReleased(t, w.owner)
				logicalMDBXAssert(t, reflect.DeepEqual(pre, w.image(t)) != spent, "image after unwind")
				if spent {
					cp, rows, nodes := w.expected(1)
					w.checkStored(t, cp, rows, nodes)
					checkChunkOld(t, w.attempt(t.Context(), in), chunkStale, "")
				} else {
					w.cfg.Rotation = DefaultRotationProvider{}
					w.commit(t, in)
				}
			})
		}
	}
}

func TestImageChunkProjection(t *testing.T) {
	sentinel, pre, write := errors.New("stop"), mdbx.UpdateStagePrewrite, mdbx.UpdateStageWriteStartedDefinitelyPrecommit
	engine := func(class mdbx.EngineClass, code int) error { return &mdbx.EngineError{Class: class, Code: code} }
	integrity, capacity := engine(mdbx.EngineIntegrity, -30796), engine(mdbx.EngineCapacity, -30417)
	io, transaction, mismatch := engine(mdbx.EngineIO, 5), engine(mdbx.EngineTransaction, 7), engine(mdbx.EngineStateMismatch, -30799)
	check := func(stage mdbx.UpdateStage, result string, causes ...error) {
		t.Helper()
		for _, raw := range causes {
			c := imageChunkCall{sentinel: sentinel, out: ImageChunkOutcomeV1{Truth: mdbx.CommitTruthOld, CanonicalTruth: "OLD", Stage: stage, Index: -1, Err: raw, Result: chunkStale, Cause: context.Canceled}}
			c.project(t.Context())
			logicalMDBXAssert(t, c.out.Stage == stage && c.out.Truth == mdbx.CommitTruthOld && c.out.CanonicalTruth == "OLD" && c.out.Index == -1 && c.out.Result == result && any(c.out.Err) == any(raw) && any(c.out.Cause) == any(context.Canceled) && c.out.Checkpoint == nil && c.out.Session == nil && !c.out.Terminal && c.out.AfterBaseSupply == nil, "projection %v %+v want %s", raw, c.out, result)
		}
	}
	check(pre, chunkStale, sentinel, errors.Join(sentinel, io), &mdbx.EngineError{Class: mdbx.EngineStateMismatch, Diagnostic: "OLD/write snapshot mismatch"})
	check(pre, chunkBad, errors.New("stop"), fmt.Errorf("outer %w", sentinel), (*mdbx.EngineError)(nil), fmt.Errorf("outer %w", capacity), engine(mdbx.EngineInvalidInput, 22),
		engine(mdbx.EngineLocalInvariant, 1), errors.Join(sentinel, engine(mdbx.EngineLocalInvariant, 1)), engine(mdbx.EngineStateMismatch, -30798), mismatch)
	check(pre, chunkCorrupt, integrity, errors.Join(sentinel, integrity))
	check(pre, chunkCap, capacity)
	check(pre, "LOCAL_RESOURCE_UNAVAILABLE(storage_transaction)", errors.Join(transaction, io))
	check(pre, "LOCAL_RESOURCE_UNAVAILABLE(storage_io)", io, errors.Join(io, transaction))
	check(write, chunkCorrupt, integrity, errors.Join(io, integrity))
	check(write, chunkBad, mismatch, errors.Join(io, mismatch), fmt.Errorf("outer %w", integrity))
	check(write, "LOCAL_PERSISTENCE_ERROR(precommit)", io)
	c := imageChunkCall{sentinel: sentinel, out: ImageChunkOutcomeV1{Truth: mdbx.CommitTruthOld, Stage: mdbx.UpdateStagePrewrite, Err: sentinel, Result: chunkOld, Cause: errImageChunkInput}}
	c.project(t.Context())
	logicalMDBXAssert(t, c.out.Result == chunkOld && any(c.out.Err) == any(sentinel) && any(c.out.Cause) == any(errImageChunkInput), "private marker %+v", c.out)
	raw := &mdbx.EngineError{Class: mdbx.EngineIntegrity, Operation: "get", Code: -30796, ReopenRequired: true, Diagnostic: "MDBX_CORRUPTED: Database is corrupted"}
	c.privateRead, c.out = raw, ImageChunkOutcomeV1{Truth: mdbx.CommitTruthOld, Stage: mdbx.UpdateStagePrewrite, Index: -1, Err: raw, Cause: raw, Site: "entry", Role: mdbx.TreeRoleTargetCurrentV1}
	c.project(t.Context())
	logicalMDBXAssert(t, c.out.Result == chunkCorrupt && c.out.Decision == "" && any(c.out.Err) == any(raw) && any(c.out.Cause) == any(raw) && c.out.Site == "entry" && c.out.Role == mdbx.TreeRoleTargetCurrentV1, "private integrity %+v", c.out)
}
