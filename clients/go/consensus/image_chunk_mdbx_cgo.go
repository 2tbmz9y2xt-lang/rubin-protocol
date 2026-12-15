//go:build cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"math"
	"math/big"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

// ImageChunkChoiceV1 retains one admitted anchor and law across assignments,
// providers, drains and generation changes. Copies share the exclusion.
type ImageChunkChoiceV1 struct{ state *imageChunkChoice }

type imageChunkChoice struct {
	base     ImageBaseV1
	context  ImageContextV1
	excluded atomic.Bool
}

// NewImageChunkChoiceV1 starts an explicit choice after source qualification.
// Only a new choice, an anchor or law change, or restart ends the previous one.
func NewImageChunkChoiceV1(base ImageBaseV1, context ImageContextV1) ImageChunkChoiceV1 {
	return ImageChunkChoiceV1{&imageChunkChoice{base: base, context: context}}
}

// Excluded reports whether the scheduler must withhold further requests.
func (choice ImageChunkChoiceV1) Excluded() bool {
	return choice.state == nil || choice.state.excluded.Load()
}

// ImageChunkCreditV1 sets nonrefundable planning, BOTH retention and native grants including crossing.
type ImageChunkCreditV1 struct {
	Attempts, Bytes, Work, Retention uint64
	Passes, NativeWork, NativeBytes  uint64
}

// ImageChunkWindowV1 shares the original deadline and remaining grants across copies, retries and generations.
type ImageChunkWindowV1 struct{ state *imageChunkWindow }

type imageChunkWindow struct {
	mu            sync.Mutex
	deadline      time.Time
	initial, left ImageChunkCreditV1
}

// NewImageChunkWindowV1 captures the remaining resources at original admission.
// Zero ceilings or a missing deadline refuse before entering the Store.
func NewImageChunkWindowV1(deadline time.Time, credit ImageChunkCreditV1) ImageChunkWindowV1 {
	return ImageChunkWindowV1{&imageChunkWindow{deadline: deadline, initial: credit, left: credit}}
}

// debit polls under the window lock and admits a whole grant before its first use.
func (c *imageChunkCall) debit(d ImageChunkCreditV1, eligible bool) error {
	w := c.Window.state
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := c.poll(); err != nil {
		return err
	}
	b := &w.left
	if !allImageChecks(eligible, d.Attempts <= b.Attempts, d.Bytes <= b.Bytes, d.Work <= b.Work, d.Retention <= b.Retention,
		d.Passes <= b.Passes, d.NativeWork <= b.NativeWork, d.NativeBytes <= b.NativeBytes) {
		return c.stop(selectedSideCapacity, errImageChunkCapacity)
	}
	b.Attempts, b.Bytes, b.Work = b.Attempts-d.Attempts, b.Bytes-d.Bytes, b.Work-d.Work
	b.Retention, b.Passes = b.Retention-d.Retention, b.Passes-d.Passes
	b.NativeWork, b.NativeBytes = b.NativeWork-d.NativeWork, b.NativeBytes-d.NativeBytes
	return nil
}

// ImageChunkLimitsV1 bounds each operation and the prospective per-role prefix.
// OldRows and CandidateRows cover both roles' entries, nodes, surplus and possible crossing images.
// Each must admit the counter grant and at least 2*(n+max(0,2*n-1)) rows even for unfinished prefixes.
// CandidateRows also covers OldRows + 2*(P-1) for P pairs including the counter.
// Published covers the full frozen deployment set including ignored descriptors.
type ImageChunkLimitsV1 struct {
	Scratch, Payload, Entries, LogicalBytes, Nodes uint64
	OldRows, CandidateRows, Published              uint64
}

// ImageChunkConfigV1 binds the query separately from reply context. One contiguous consumer retains
// Choice and Window and keeps nested inputs, historical providers and verified bounds immutable through return.
type ImageChunkConfigV1 struct {
	Session             *ImagePrefixSessionV1
	Choice              ImageChunkChoiceV1
	Window              ImageChunkWindowV1
	Limits              ImageChunkLimitsV1
	Expected            UTXOImageQuery
	ReplyContext        ImageContextV1
	ExpectedViewVersion uint64
	Rotation            RotationProvider
}

// ImageChunkOutcomeV1 keeps raw Truth, Stage, Index and Err apart from the local Cause.
// CanonicalTruth is private. Only proved NEW acknowledges Checkpoint and Terminal, with supply at terminal.
// Only clean live nonterminal NEW transfers a Session. Target-local damage requires independent
// requalification and whole-pair cleanup before retry. UNKNOWN requires fresh classification.
type ImageChunkOutcomeV1 struct {
	Result, CanonicalTruth, Diagnostic, Decision, Site string
	Role                                               mdbx.TreeRoleSelectorV1
	Truth                                              mdbx.CommitTruth
	Stage                                              mdbx.UpdateStage
	Index                                              int
	Err, Cause                                         error
	Checkpoint                                         *ImageCheckpointV1
	Terminal                                           bool
	AfterBaseSupply                                    *big.Int
	Session                                            *ImagePrefixSessionV1
}

var (
	errImageChunkCapacity = errors.New("insufficient IMAGE chunk grant")
	errImageChunkPhase    = errors.New("store phase not eligible for IMAGE Tag 2 append")
	errImageChunkComplete = errors.New("IMAGE prefix already complete")
	errImageChunkExcluded = errors.New("IMAGE anchor excluded")
	errImageChunkInput    = errors.New("unavailable IMAGE reply")
	errImageChunkBinding  = errors.New("unexpected IMAGE endpoint binding")
	errImageChunkCounter  = errors.New("IMAGE prefix counter mismatch")
	errImageChunkEntry    = errors.New("IMAGE prefix entry mismatch")
	errImageChunkLeaf     = errors.New("IMAGE prefix leaf mismatch")
	errImageChunkMissing  = errors.New("missing IMAGE prefix row")
)

type imageChunkCall struct {
	ImageChunkConfigV1
	session               ImagePrefixSessionV1
	store                 *mdbx.Store
	view                  ReplayHeaderCandidateView148V1
	done                  <-chan struct{}
	grow                  func(uint64) error
	live                  uint64
	command               [12]byte
	payload, saved        []byte
	typed                 bool
	echo                  UTXOImageQuery
	interval              *UTXOImageRange
	tree                  mdbx.TreeAuthorityV1
	prev, next            ImageCheckpointV1
	records               []mdbx.TreeImageRecordV1
	supply                *big.Int
	sentinel, privateRead error
	release               func()
	winner                *imagePrefixSessionStateV1
	out                   ImageChunkOutcomeV1
}

// AppendImageChunkMDBX appends a complete admitted utxoimg on one LaneOperation. The caller qualifies
// the current assignment, source and headers. Durable lineage, scalar layout, correlation, proof,
// membership and guarded BOTH publication are checked in order. Even OLD can end serving. Same-owner
// retry requires a live unspent session, undamaged lineage and remaining grants. No canonical state is selected.
func AppendImageChunkMDBX(ctx context.Context, store *mdbx.Store, account *mdbx.OperationAccount, view ReplayHeaderCandidateView148V1, cfg *ImageChunkConfigV1, command [12]byte, payload []byte) ImageChunkOutcomeV1 {
	c := imageChunkCall{command: command, payload: payload}
	return c.run(ctx, store, account, view, cfg)
}

// AppendVerifiedImageChunkMDBX requires the unchanged Query and Range of a successful requester result
// after current correlation, size and proof checks. Payload must cover Expected.ByteLimit. Shape and cover
// infer neither wire length nor left proof. Ownership, publication and retry follow AppendImageChunkMDBX.
func AppendVerifiedImageChunkMDBX(ctx context.Context, store *mdbx.Store, account *mdbx.OperationAccount, view ReplayHeaderCandidateView148V1, cfg *ImageChunkConfigV1, query UTXOImageQuery, verified *UTXOImageRange) ImageChunkOutcomeV1 {
	c := imageChunkCall{typed: true, echo: query}
	if verified != nil {
		snapshot := *verified
		c.interval = &snapshot
	}
	return c.run(ctx, store, account, view, cfg)
}

// preflight snapshots scalar inputs and the shared continuation before context methods.
func (c *imageChunkCall) preflight(ctx context.Context, store *mdbx.Store, account *mdbx.OperationAccount, view ReplayHeaderCandidateView148V1, cfg *ImageChunkConfigV1) error {
	if cfg == nil || !allImageChecks(ctx != nil, store != nil, account.IsLaneOperationV1(), view != nil, cfg.Choice.state != nil, cfg.Window.state != nil) {
		return c.stop(selectedSideInvariant, errImageEntryInvalidArg)
	}
	c.ImageChunkConfigV1, c.store, c.view = *cfg, store, view
	if !cfg.Session.IsValid() || cfg.Session.state.instanceToken != store {
		return c.stop(replayEntryStale, errImageSessionInvalid)
	}
	c.session = *cfg.Session
	binding := *account
	if err := ctx.Err(); err != nil {
		return c.stop(imageEntryCanceledResult, err)
	}
	c.done = ctx.Done()
	if *account != binding {
		return c.stop(selectedSideInvariant, errImageEntryInvalidArg)
	}
	if !c.validLimits() {
		return c.stop(selectedSideCapacity, errImageEntryInvalidLimits)
	}
	return c.poll()
}

// validLimits rejects unrepresentable planning bounds before the first hold.
func (c *imageChunkCall) validLimits() bool {
	l, w, b := c.Limits, c.Window.state, c.Window.state.initial
	return allImageChecks(!w.deadline.IsZero(), b.Attempts > 0, b.Bytes > 0, b.Work > 0, b.Retention > 0, b.Passes > 0, b.NativeWork > 0, b.NativeBytes > 0,
		l.Scratch > 0, l.Scratch <= mdbx.LaneMaxBytes, l.Payload > 0, l.Payload <= utxoImageMaxPayload, l.Entries > 0, l.LogicalBytes > 0, l.Nodes > 0,
		l.OldRows > 0, l.CandidateRows >= l.OldRows, l.nativeWork(1) != 0, !c.typed || uint64(c.Expected.ByteLimit) <= l.Payload,
		l.Published > 0, l.Published <= (math.MaxInt-4096)/2048)
}

// run holds caller funding through native cleanup, release and projection.
func (c *imageChunkCall) run(ctx context.Context, store *mdbx.Store, account *mdbx.OperationAccount, view ReplayHeaderCandidateView148V1, cfg *ImageChunkConfigV1) ImageChunkOutcomeV1 {
	c.out = ImageChunkOutcomeV1{CanonicalTruth: "OLD", Truth: mdbx.CommitTruthOld, Stage: mdbx.UpdateStagePrewrite, Index: -1}
	c.sentinel = errors.New("IMAGE chunk planner decision")
	if c.preflight(ctx, store, account, view, cfg) != nil {
		return c.local(ctx)
	}
	if c.debit(ImageChunkCreditV1{Attempts: 1}, true) != nil {
		return c.local(ctx)
	}
	err := account.WithGrowingReservationV1(func(grow func(uint64) error) error {
		c.grow = grow
		if c.fund(4*mdbx.MaxMetadataBytes+1<<20, 8192) != nil {
			c.out = c.local(ctx)
			return nil
		}
		defer c.unlock()
		c.out.Truth, c.out.Stage, c.out.Index, c.out.Err = store.UpdateImageV1(account, c.plan)
		c.unlock()
		c.project(ctx)
		return nil
	})
	if err != nil {
		_ = c.stop(selectedSideInvariant, err)
		return c.local(ctx)
	}
	return c.out
}

// resolveCancellation calls the context only after native and guard release.
func (c *imageChunkCall) resolveCancellation(ctx context.Context) {
	if c.out.Result == imageEntryCanceledResult && c.out.Cause == nil {
		c.out.Cause = ctx.Err()
	}
}

func (c *imageChunkCall) local(ctx context.Context) ImageChunkOutcomeV1 {
	c.resolveCancellation(ctx)
	c.out.Err = c.out.Cause
	return c.out
}

// stop separates a planner decision from its native abort marker.
func (c *imageChunkCall) stop(result string, cause error) error {
	c.out.Result, c.out.Cause = result, cause
	return c.sentinel
}

// poll observes the captured channel before the original absolute deadline.
func (c *imageChunkCall) poll() error {
	select {
	case <-c.done:
		return c.stop(imageEntryCanceledResult, nil)
	default:
	}
	if !time.Now().Before(c.Window.state.deadline) {
		return c.stop(imageEntryCanceledResult, context.DeadlineExceeded)
	}
	return nil
}

// fund prepays planning work and retains the additional workspace on the lane.
func (c *imageChunkCall) fund(size, work uint64) error {
	if err := c.debit(ImageChunkCreditV1{Bytes: size, Work: work}, size <= c.Limits.Scratch-c.live); err != nil {
		return err
	}
	if err := c.grow(size); err != nil {
		if mdbx.IsOperationReservationCapacity(err) {
			return c.stop(selectedSideCapacity, err)
		}
		return c.stop(selectedSideInvariant, err)
	}
	c.live += size
	return c.poll()
}

// plan qualifies ORIGINAL OLD and claims only a complete protected descriptor.
func (c *imageChunkCall) plan(r *mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
	var zero mdbx.TreeImagePublicationV1
	if err := c.authority(r); err != nil {
		return zero, err
	}
	if err := c.prefix(r); err != nil {
		return zero, err
	}
	if c.Choice.Excluded() {
		return zero, c.stop(replayEntryRecovery, errImageChunkExcluded)
	}
	for _, step := range []func() error{c.version, c.receive, c.checkCover, c.membership} {
		if err := step(); err != nil {
			return zero, err
		}
	}
	pub, err := c.descriptor()
	if err != nil {
		return zero, err
	}
	if err := c.guard(); err != nil {
		return zero, err
	}
	return pub, nil
}

// authority distinguishes malformed persisted control from another coherent route.
func (c *imageChunkCall) authority(r *mdbx.Reader) error {
	if err := c.poll(); err != nil {
		return err
	}
	tree, present, err := r.ReadTreeAuthorityV1()
	if err != nil {
		return err
	}
	if !allImageChecks(present, tree.SourceKind == mdbx.TreeSourceImageV1) {
		cls, cause := ClassifyImageSourceAuthorityV1(tree, nil)
		if allImageChecks(present, cls.Route == ImageSourceRouteInvalidAuthorityV1) {
			return c.stop(selectedSideIntegrity, cause)
		}
		if cls.Route == ImageSourceRouteRetainedImageRecoveryV1 {
			if err := c.database(r, cls.Intent.DatabaseID); err != nil {
				return err
			}
		}
		return c.stop(replayEntryStale, errImageChunkPhase)
	}
	cp, err := DecodeImageCheckpointV1(tree.Progress.Payload)
	if err != nil {
		return c.stop(selectedSideIntegrity, err)
	}
	c.tree, c.prev = tree, cp
	return c.lineage(r)
}

// database checks the opened identity against the stored row and its persisted IMAGE binding.
func (c *imageChunkCall) database(r *mdbx.Reader, expected [32]byte) error {
	if err := c.fund(33, 2); err != nil {
		return err
	}
	meta, key := mdbx.TreeSchemaV1DBIs()[0], []byte{3}
	raw, _, err := r.Get(meta, key)
	if err != nil {
		return err
	}
	if mdbx.ValidateTreeRow(meta, key, raw) != nil {
		return c.stop(selectedSideIntegrity, errImageEntryMissingDBID)
	}
	id := [32]byte(raw)
	matches, err := r.MatchesTreeDatabaseIDV1(id)
	if err != nil {
		return err
	}
	if !allImageChecks(matches, id == expected) {
		return c.stop(selectedSideIntegrity, errImageEntryDatabaseMismatch)
	}
	return nil
}

// lineage validates the carrier and database before checking phase and caller identity.
func (c *imageChunkCall) lineage(r *mdbx.Reader) error {
	cp, choice, src := c.prev, c.Choice.state, c.tree.SourceIntent
	if !allImageChecks(checkpointMatchesTreeEnvelope(cp, c.tree), (src == nil) == cp.OriginalSourceIntent.Replacement) || src != nil && !ImageSourceIntentsEqualV1(src.Payload, cp) {
		return c.stop(selectedSideIntegrity, errImageEnvelopeInvalid)
	}
	if err := c.database(r, cp.Destination.DatabaseID); err != nil {
		return err
	}
	if cp.Status != mdbx.TreeProgressPartialV1 {
		return c.stop(replayEntryStale, errImageChunkPhase)
	}
	if cp.Terminal {
		return c.stop(replayEntryStale, errImageChunkComplete)
	}
	if !allImageChecks(cp.OriginalSourceIntent.Base == choice.base, cp.OriginalSourceIntent.Context == choice.context,
		c.session.MatchesLineage(c.store, cp) == nil) {
		return c.stop(replayEntryStale, errImageSessionInvalid)
	}
	return nil
}

// prefix checks the two targets in role order at each site.
func (c *imageChunkCall) prefix(r *mdbx.Reader) error {
	d, sites := c.prev.Destination, []string{"binding", "counter", "entry", "leaf"}
	if c.prev.EntryCount == 0 {
		sites = sites[:2]
	}
	for _, site := range sites {
		for i, g := range [...]uint64{d.TargetCurrentID, d.TargetLagID} {
			role := [...]mdbx.TreeRoleSelectorV1{mdbx.TreeRoleTargetCurrentV1, mdbx.TreeRoleTargetLagV1}[i]
			if err := c.read(r, site, g, role); err != nil {
				return err
			}
		}
	}
	return nil
}

// read preserves Reader errors. Only qualified private row damage permits target-local status on clean abort.
func (c *imageChunkCall) read(r *mdbx.Reader, site string, g uint64, role mdbx.TreeRoleSelectorV1) error {
	width, work := uint64(512), uint64(1)
	if site == "entry" {
		width, work = width+4*65596, work+4
	}
	if err := c.fund(width, work); err != nil {
		return err
	}
	db, key := c.key(site, g)
	raw, present, err := r.Get(db, key)
	if err != nil {
		c.out.Site, c.out.Role, c.out.Cause, c.privateRead = site, role, err, err
		return err
	}
	if site == "binding" {
		if present {
			c.out.Site, c.out.Role = site, role
			return c.stop(selectedSideIntegrity, errImageChunkBinding)
		}
		return nil
	}
	return c.checkRow(site, role, raw)
}

// key targets the authenticated last outpoint or its rank-eight leaf.
func (c *imageChunkCall) key(site string, g uint64) (mdbx.DBI, []byte) {
	db := mdbx.TreeSchemaV1DBIs()
	switch site {
	case "binding":
		return db[0], binary.BigEndian.AppendUint64([]byte{0x11}, g)
	case "counter":
		return db[0], binary.BigEndian.AppendUint64([]byte{0x10}, g)
	case "entry":
		k := c.prev.LastKey
		key, _ := mdbx.UTXOKey(g, [32]byte(k[:32]), binary.BigEndian.Uint32(k[32:]))
		return db[1], key
	default:
		key, _ := mdbx.TreeNodeKey(g, mdbx.TreeNodeIDV1{Kind: mdbx.TreeNodeLeafV1, Depth: 288, RoutingKey: *c.prev.LastKey})
		return db[8], key
	}
}

// checkRow records the first missing, malformed or inconsistent target row.
func (c *imageChunkCall) checkRow(site string, role mdbx.TreeRoleSelectorV1, raw []byte) error {
	var err error
	switch {
	case raw == nil:
		err = errImageChunkMissing
	case site == "entry":
		err = c.checkEntry(role, raw)
	case site == "counter":
		if !bytes.Equal(raw, mdbx.LogicalCounterValue(c.prev.LogicalBytes, c.prev.EntryCount)) {
			err = errImageChunkCounter
		}
	default:
		if !bytes.Equal(raw, c.prev.Frontier.LeafDigest[:]) {
			err = errImageChunkLeaf
		}
	}
	if err == nil {
		return nil
	}
	c.out.Site, c.out.Role, c.out.Decision = site, role, "target local"
	return c.stop(replayEntryRecovery, err)
}

// checkEntry authenticates CURRENT against the saved digest and LAG against CURRENT.
func (c *imageChunkCall) checkEntry(role mdbx.TreeRoleSelectorV1, raw []byte) error {
	v, err := mdbx.DecodeUTXOValue(raw)
	if err != nil {
		return err
	}
	k := c.prev.LastKey
	op := Outpoint{Txid: [32]byte(k[:32]), Vout: binary.BigEndian.Uint32(k[32:])}
	entry := logicalStateEntryBytes(op, UtxoEntry{Value: v.Value, CovenantType: v.CovenantType, CovenantData: v.CovenantData, CreationHeight: v.CreationHeight, CreatedByCoinbase: v.Coinbase})
	if role == mdbx.TreeRoleTargetCurrentV1 {
		if leafDigestFromStateEntryBytes(entry) != c.prev.Frontier.LeafDigest {
			return errImageChunkEntry
		}
		c.saved = entry
	} else if !bytes.Equal(c.saved, entry) {
		return errImageChunkEntry
	}
	return nil
}

// reject preserves the first source diagnostic separately from the native error.
func (c *imageChunkCall) reject(reason string, cause error) error {
	c.out.Diagnostic = reason
	return c.stop(replayEntryRecovery, cause)
}

// receive completes scalar validation before correlation and the range proof.
func (c *imageChunkCall) receive() error {
	if c.typed {
		return c.typedRange()
	}
	if string(c.command[:]) != utxoImageChunkCommand || len(c.payload) > utxoImageMaxPayload {
		return c.stop(replayEntryRecovery, errImageChunkInput)
	}
	return c.wireRange()
}

func (c *imageChunkCall) checkCover() error {
	if err := c.poll(); err != nil {
		return err
	}
	if !c.cover() {
		return c.reject("image_range", errImageChunkInput)
	}
	return nil
}

// correlate binds the complete echo and the independently supplied reply context.
func (c *imageChunkCall) correlate() error {
	if err := c.poll(); err != nil {
		return err
	}
	q, in := c.Expected, c.prev.OriginalSourceIntent
	if !allImageChecks(c.echo == q, q.Height == in.Base.Height, q.BlockHash == in.Base.BlockHash, q.Root == in.Base.UTXORoot, c.ReplyContext == in.Context) {
		return c.reject("image_identity", errImageChunkInput)
	}
	return nil
}

// wireRange funds scan and copy before decode, then proof, descriptors, recursion and clones after correlation.
func (c *imageChunkCall) wireRange() error {
	size := uint64(len(c.payload))
	if size > c.Limits.Payload {
		return c.stop(selectedSideCapacity, errImageChunkCapacity)
	}
	if err := c.fund(3*size, 2*size+1); err != nil {
		return err
	}
	reply, ok, reason := DecodeUTXOImageReply(c.command, c.payload)
	if !ok {
		return c.reject(reason, errImageChunkInput)
	}
	c.echo = reply.Query()
	if err := c.correlate(); err != nil {
		return err
	}
	if reply.PayloadLength() > c.echo.ByteLimit {
		return c.reject("image_count", errImageChunkInput)
	}
	if err := c.fund(8*size+1<<20, 128*size); err != nil {
		return err
	}
	interval, ok, reason := VerifyUTXOImageChunk(reply)
	if !ok {
		return c.reject(reason, errImageChunkInput)
	}
	c.interval = &interval
	return nil
}

// typedRange checks local widths without inferring the original wire length.
func (c *imageChunkCall) typedRange() error {
	v := c.interval
	if v == nil {
		return c.stop(replayEntryRecovery, errImageChunkInput)
	}
	n := uint64(len(v.Entries))
	if n > utxoImageMaxEntries {
		return c.reject("image_count", errImageChunkInput)
	}
	if err := c.fund(128*(n+1)+40*min(288, uint64(len(v.RightEdge))), 8*(n+1)+288); err != nil {
		return err
	}
	size, reason := utxoImageEntriesSize(v.Entries, v.Predecessor)
	if reason != "" {
		return c.reject(reason, errImageEntryEncoding)
	}
	if reason = utxoImageTypedEdgesReason(v.RightEdge); reason != "" {
		return c.reject(reason, errImageChunkInput)
	}
	if err := c.fund(size, size); err != nil {
		return err
	}
	return c.correlate()
}

// cover accepts only the scheduled start and strict, lowest-first terminal shape.
func (c *imageChunkCall) cover() bool {
	v, start := c.interval, imageZero36
	if c.prev.LastKey != nil {
		var ok bool
		start, ok = UTXOImageSuccessor(*c.prev.LastKey)
		if !ok {
			return false
		}
	}
	if !allImageChecks(start == c.Expected.StartKey, v.Terminal == (len(v.RightEdge) == 0), utxoImageOrdered(v.Entries)) {
		return false
	}
	if len(v.Entries) == 0 {
		return allImageChecks(c.prev.EntryCount == 0, v.Terminal, v.Predecessor == nil)
	}
	last := ImageRoutingKey(v.Entries[len(v.Entries)-1].Outpoint)
	return validImageRightEdgeSlice(last, v.RightEdge) && c.boundary(start)
}

// boundary compares the full canonical predecessor only when the successor is absent.
func (c *imageChunkCall) boundary(start [36]byte) bool {
	v := c.interval
	cmp := CompareImageRoutingKeys(ImageRoutingKey(v.Entries[0].Outpoint), start)
	if cmp < 0 {
		return false
	}
	if cmp == 0 || c.prev.EntryCount == 0 {
		return v.Predecessor == nil
	}
	p := v.Predecessor
	return p != nil && bytes.Equal(c.saved, logicalStateEntryBytes(p.Outpoint, p.Entry))
}

// membership counts only new entries and checks cancellation after each historical lookup.
func (c *imageChunkCall) membership() error {
	in, size := c.prev.OriginalSourceIntent, uint64(0)
	for _, e := range c.interval.Entries {
		if err := c.validationGrant(e.Entry); err != nil {
			return err
		}
		size += logicalStateEntryLength(e.Entry)
		kind, err := ValidateImageEntrySemanticsV1(e, in.Base.Height, in.Context.ChainID, c.Rotation)
		if canceled := c.poll(); canceled != nil {
			return canceled
		}
		if kind == ImageEntryRejectSemanticsV1 {
			return c.disqualify(kind.Diagnostic(), err)
		}
		if err != nil {
			return c.reject(kind.Diagnostic(), err)
		}
	}
	return c.advance(size)
}

// validationGrant prepays I/O, anchors, copying, sorting, hashing, filtering and activation tie counts.
func (c *imageChunkCall) validationGrant(e UtxoEntry) error {
	size, work := uint64(128+len(e.CovenantData)), uint64(128+len(e.CovenantData))
	simplicityWithRotation := e.CovenantType == COV_TYPE_CORE_SIMPLICITY && imageRotationPresent(c.Rotation)
	if simplicityWithRotation && simplicityDeploymentFromRotation(c.Rotation) != nil {
		n := c.Limits.Published
		size += 4096 + 2048*n
		work += 32 + 256*n
		for remaining := n; remaining != 0; remaining >>= 1 {
			work += 16 * n
		}
	}
	return c.fund(size, work)
}

// advance funds the frontier, bounded deltas and stable pairs. Each leaf can close unfinished levels.
func (c *imageChunkCall) advance(size uint64) error {
	v, cp, n := c.interval, c.prev, uint64(len(c.interval.Entries))
	if !c.fits(n, size) {
		return c.stop(selectedSideCapacity, errImageChunkCapacity)
	}
	maxPairs := 1 + 3*n + 288
	if err := c.fund(1024*maxPairs+2*size+1<<20, 128*maxPairs+8*size+imageSupplyStride); err != nil {
		return err
	}
	f, err := RestoreImageFrontierV1(cp.EntryCount, cp.LogicalBytes, cp.LastKey, cp.Frontier)
	if err != nil {
		return c.stop(selectedSideInvariant, err)
	}
	c.records = make([]mdbx.TreeImageRecordV1, n+1, maxPairs)
	for i, e := range v.Entries {
		if err := c.push(f, i+1, e); err != nil {
			return err
		}
	}
	if err := c.root(f); err != nil {
		return err
	}
	if !allImageChecks(c.next.EntryCount == cp.EntryCount+n, c.next.LogicalBytes == cp.LogicalBytes+size, validPrefixAdvanceProgress(cp, c.next)) {
		return c.stop(selectedSideInvariant, errImageCheckpointInvalid)
	}
	return nil
}

// fits uses the base structural bound. Prior validation and scalar caps keep both sums below 2^60.
func (c *imageChunkCall) fits(n, size uint64) bool {
	bound, total := maxCreatedLogicalStateBytes*(c.prev.OriginalSourceIntent.Base.Height+1), c.prev.EntryCount+n
	return allImageChecks(total <= min(c.Limits.Entries, bound/56), c.prev.LogicalBytes+size <= min(c.Limits.LogicalBytes, bound), imageChunkNodes(total) <= c.Limits.Nodes)
}

func imageChunkNodes(n uint64) uint64 { return max(1, 2*n) - 1 }

// push records an insertion and appends the completed nodes in postorder.
func (c *imageChunkCall) push(f *ImageFrontierV1, i int, e UTXOImageEntry) error {
	if err := c.poll(); err != nil {
		return err
	}
	u, op := e.Entry, e.Outpoint
	deltas, err := f.PushStateEntryBytes(logicalStateEntryBytes(op, u))
	if err != nil {
		return c.stop(selectedSideInvariant, err)
	}
	val, err := (mdbx.UTXOValue{Value: u.Value, CovenantType: u.CovenantType, CovenantData: u.CovenantData, CreationHeight: u.CreationHeight, Coinbase: u.CreatedByCoinbase}).Encode()
	if err != nil {
		return c.stop(selectedSideInvariant, err)
	}
	key, _ := mdbx.UTXOKey(c.prev.Destination.TargetCurrentID, op.Txid, op.Vout)
	c.records[i] = c.pair(1, key, val)
	return c.nodes(deltas)
}

// pair freezes equal insertion payloads under two independent generation keys.
func (c *imageChunkCall) pair(rank uint8, key, value []byte) mdbx.TreeImageRecordV1 {
	row := mdbx.Mutation{DBI: mdbx.TreeSchemaV1DBIs()[rank], Key: key, AfterKind: mdbx.AfterLiteral, Literal: value}
	lag := row
	lag.Key = bytes.Clone(key)
	binary.BigEndian.PutUint64(lag.Key, c.prev.Destination.TargetLagID)
	return mdbx.TreeImageRecordV1{Kind: 1, Rows: [4]mdbx.Mutation{row, lag}}
}

func (c *imageChunkCall) nodes(deltas []ImageTreeNodeDeltaV1) error {
	for _, d := range deltas {
		if err := c.poll(); err != nil {
			return err
		}
		val, err := d.Node.Encode(d.ID)
		if err != nil {
			return c.stop(selectedSideInvariant, err)
		}
		key, _ := mdbx.TreeNodeKey(c.prev.Destination.TargetCurrentID, d.ID)
		c.records = append(c.records, c.pair(8, key, val))
	}
	return nil
}

// root establishes terminal evidence independently before checkpoint encoding.
func (c *imageChunkCall) root(f *ImageFrontierV1) error {
	if err := c.poll(); err != nil {
		return err
	}
	c.next = c.prev
	c.next.EntryCount, c.next.LogicalBytes = f.Count(), f.Bytes()
	if key, ok := f.LastKey(); ok {
		c.next.LastKey = &key
	}
	c.next.Frontier, c.next.RightEdge, c.next.Terminal = f.State(), slices.Clone(c.interval.RightEdge), c.interval.Terminal
	base := c.next.OriginalSourceIntent.Base
	if !c.next.Terminal {
		root, err := f.RootWithRightEdge(c.next.RightEdge)
		if !allImageChecks(err == nil, root == base.UTXORoot) {
			return c.reject("image_range", errImageFrontierInvalid)
		}
		return nil
	}
	root, final, err := f.Finalize()
	if err != nil {
		return c.stop(selectedSideInvariant, err)
	}
	if root != base.UTXORoot {
		return c.disqualify("image_root", errImageFrontierInvalid)
	}
	if err := c.nodes(final); err != nil {
		return err
	}
	c.supply, _ = ImageAfterBaseSupplyV1(base.Height)
	return nil
}

// descriptor emits the replacement counter followed by entries and completed nodes.
func (c *imageChunkCall) descriptor() (mdbx.TreeImagePublicationV1, error) {
	var zero mdbx.TreeImagePublicationV1
	if err := c.poll(); err != nil {
		return zero, err
	}
	cp, d, pairs := c.next, c.next.Destination, c.records
	raw, err := EncodeImageAuthorityEnvelopeV1(c.tree, cp, !cp.OriginalSourceIntent.Replacement)
	if err != nil {
		return zero, c.stop(selectedSideInvariant, err)
	}
	p := uint64(len(pairs))
	pairs[0] = imagePairRecord(mdbx.TreeSchemaV1DBIs()[0], 0x10, d.TargetCurrentID, d.TargetLagID, mdbx.LogicalCounterValue(cp.LogicalBytes, cp.EntryCount))
	pairs[0].Rows[0].BeforePresent, pairs[0].Rows[1].BeforePresent = true, true
	if err := c.nativeGrant(p, uint64(len(raw))); err != nil {
		return zero, err
	}
	return mdbx.TreeImagePublicationV1{Tag: 2, Authority: raw, RecordLimit: p, Replay: func(_ *mdbx.Reader, yield func(mdbx.TreeImageRecordV1) error) error {
		for _, rec := range pairs {
			if err := yield(rec); err != nil {
				return err
			}
		}
		return nil
	}}, nil
}

// nativeWork returns zero if five passes exceed the byte grant's integer range.
// Pair counts are scalar-bounded. For CandidateRows >= OldRows the row cost is 3*C + 9*O.
func (l ImageChunkLimitsV1) nativeWork(p uint64) uint64 {
	fixed := 31*p + 39
	room := ((math.MaxUint64-32*mdbx.MaxMetadataBytes)/(4*65606) - fixed) / 3
	if l.CandidateRows > room || l.OldRows > (room-l.CandidateRows)/3 {
		return 0
	}
	return fixed + 9*l.OldRows + 3*l.CandidateRows
}

// nativeGrant submits the complete crossing and retention charge for a qualified proposal.
func (c *imageChunkCall) nativeGrant(p, authority uint64) error {
	o, k, g := c.Limits.OldRows, c.Limits.CandidateRows, c.Limits.nativeWork(p)
	prev, next := c.prev.EntryCount, c.next.EntryCount
	retained := authority + 2*(25+c.next.LogicalBytes-c.prev.LogicalBytes+8*(next-prev)+186*(p-1-(next-prev)))
	charge := ImageChunkCreditV1{Passes: 5, NativeWork: g, NativeBytes: g*(4*65606) + 32*mdbx.MaxMetadataBytes, Retention: retained}
	eligible := allImageChecks(g != 0, o >= 2*(prev+imageChunkNodes(prev)), k >= 2*(next+imageChunkNodes(next)), k-o >= 2*(p-1))
	return c.debit(charge, eligible)
}

// version checks the scalar before polling for subsequent work.
func (c *imageChunkCall) version() error {
	if c.view.VersionV1() != c.ExpectedViewVersion {
		return c.stop(replayEntryStale, errImageEntryStaleView)
	}
	return c.poll()
}

// guard holds protection through native return, including crossing readback.
func (c *imageChunkCall) guard() error {
	if err := c.poll(); err != nil {
		return err
	}
	if err := c.version(); err != nil {
		return err
	}
	current, release := c.view.ProtectV1(c.ExpectedViewVersion)
	if release == nil {
		return c.stop(selectedSideInvariant, errImageEntryNilRelease)
	}
	c.release = release
	if !current {
		return c.stop(replayEntryStale, errImageEntryStaleView)
	}
	if err := c.poll(); err != nil {
		return err
	}
	c.winner = c.session.claim()
	if c.winner == nil {
		return c.stop(replayEntryStale, errImageSessionInvalid)
	}
	return nil
}

// disqualify consumes the construction. Only semantic impossibility excludes the anchor.
func (c *imageChunkCall) disqualify(reason string, cause error) error {
	if err := c.guard(); err != nil {
		return err
	}
	if reason == "image_semantics" {
		c.Choice.state.excluded.Store(true)
	}
	return c.reject(reason, cause)
}

func (c *imageChunkCall) unlock() {
	if release := c.release; release != nil {
		c.release = nil
		release()
	}
}

// project separates private progress from retained truth. A direct recorded Get width error can localize damage to either target's counter, entry or leaf.
func (c *imageChunkCall) project(ctx context.Context) {
	o := &c.out
	c.resolveCancellation(ctx)
	if o.Stage == mdbx.UpdateStageCommitMayHaveCrossed {
		crossed := archiveSelectedSideCrossed(selectedSideOutcome{Truth: o.Truth, Stage: o.Stage, Err: o.Err})
		o.Result, o.CanonicalTruth = crossed.Result, crossed.CanonicalTruth
		if o.Truth == mdbx.CommitTruthNew {
			c.acknowledge()
		}
		return
	}
	if allImageChecks(o.Stage == mdbx.UpdateStagePrewrite, o.Truth == mdbx.CommitTruthOld) {
		if any(o.Err) == any(c.sentinel) {
			return
		}
		if allImageChecks(o.Site != "binding", any(o.Err) == any(c.privateRead), replayStepLagWidth148V1(o.Err)) {
			o.Result, o.Decision = replayEntryRecovery, "target local"
			return
		}
	}
	o.Decision = ""
	o.Result = c.causes()
	if o.Stage == mdbx.UpdateStageWriteStartedDefinitelyPrecommit {
		o.Result = replayEntryPrecommit(o.Result)
	}
}

// acknowledge transfers only a clean nonterminal winner after guard release.
func (c *imageChunkCall) acknowledge() {
	o, cp := &c.out, c.next
	o.Checkpoint, o.Terminal, o.AfterBaseSupply = &cp, cp.Terminal, c.supply
	if o.Err != nil || o.Terminal {
		return
	}
	session, _, err := c.winner.finish(o.Truth, o.Err, c.prev, c.next)
	if err != nil {
		o.Result, o.Cause = selectedSideInvariant, err
		return
	}
	o.Session = session
}

// causes scopes only the recorded Get and keeps native order with integrity and invariant precedence.
func (c *imageChunkCall) causes() string {
	call := replayEntryCall{sentinel: c.sentinel, result: c.out.Result, planned: replayTreeSnapshotOnly(c.out.Err)}
	result := ""
	for _, part := range genesisMDBXCauses(c.out.Err) {
		scoped := call
		if any(part) == any(c.privateRead) {
			scoped.step = replayEntryRecovery
		}
		next := imageEntryPrewriteCauses([]error{part}, &scoped)
		if next == selectedSideIntegrity || next == selectedSideInvariant {
			return next
		}
		if result == "" {
			result = next
		}
	}
	return result
}
