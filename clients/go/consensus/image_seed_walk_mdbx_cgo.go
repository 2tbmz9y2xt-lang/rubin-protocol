//go:build cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"context"
	"encoding/binary"
	"errors"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

// ImageSeedWalkOriginV1 classifies the terminal disposition of WalkImageSeedsMDBX
// without choosing public COMPLETE result-code strings
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
type ImageSeedWalkOriginV1 uint8

const (
	// ImageSeedWalkOriginNoneV1 indicates both CURRENT and LAG persisted seeds accepted.
	ImageSeedWalkOriginNoneV1 ImageSeedWalkOriginV1 = 0
	// ImageSeedWalkOriginDomainV1 indicates invalid arguments, a non-lane or closed account, invalid generations, or an invalid empty non-exhausted prefix page.
	ImageSeedWalkOriginDomainV1 ImageSeedWalkOriginV1 = 1
	// ImageSeedWalkOriginLimitsV1 indicates zero, out-of-range, or over-ceiling page or budget limits refused before reservation or context polling.
	ImageSeedWalkOriginLimitsV1 ImageSeedWalkOriginV1 = 2
	// ImageSeedWalkOriginCanceledV1 indicates context cancellation observed before or during the persisted-seed walk.
	ImageSeedWalkOriginCanceledV1 ImageSeedWalkOriginV1 = 3
	// ImageSeedWalkOriginCapacityV1 indicates OperationAccount capacity refusal or cumulative page or read-byte budget exhaustion before a refused copy.
	ImageSeedWalkOriginCapacityV1 ImageSeedWalkOriginV1 = 4
	// ImageSeedWalkOriginNativeV1 indicates a format-3 Reader check or Reader.PrefixPage failure carrying the unwrapped EngineError.
	ImageSeedWalkOriginNativeV1 ImageSeedWalkOriginV1 = 5
	// ImageSeedWalkOriginMismatchV1 indicates a CompareImageSeedRoleV1 persisted-seed mismatch with Err nil.
	ImageSeedWalkOriginMismatchV1 ImageSeedWalkOriginV1 = 6
)

// ImageSeedWalkStreamV1 identifies the rank stream on which a per-stream walk
// refusal occurred (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
type ImageSeedWalkStreamV1 uint8

const (
	// ImageSeedWalkStreamNoneV1 indicates an accept, preflight, role-level reservation, inter-role, or mismatch outcome outside a single stream read.
	ImageSeedWalkStreamNoneV1 ImageSeedWalkStreamV1 = 0
	// ImageSeedWalkStreamEntryV1 identifies a refusal on the rank-1 utxo-v1 entry stream.
	ImageSeedWalkStreamEntryV1 ImageSeedWalkStreamV1 = 1
	// ImageSeedWalkStreamNodeV1 identifies a refusal on the rank-8 tree-node-v1 node stream.
	ImageSeedWalkStreamNodeV1 ImageSeedWalkStreamV1 = 2
)

// ImageSeedWalkResultBytesV1 is the minimum OperationAccount reservation the
// caller holds from before WalkImageSeedsMDBX through last use of
// ImageSeedWalkOutcomeV1, covering returned verdicts, TreeTopV1 nodes, or
// Mismatch (RUBIN_COMPACT_BLOCKS.md Section 10).
const ImageSeedWalkResultBytesV1 uint64 = 512

const (
	imageSeedWalkMinEntryPageBytes uint64 = 65_604
	imageSeedWalkMinNodePageBytes  uint64 = 186
	imageSeedWalkRowOverheadBytes  uint64 = 96
	imageSeedWalkEntryPadBytes     uint64 = 8_192
	imageSeedWalkFixedFrameBytes   uint64 = 524_288
)

// ImageSeedWalkLimitsV1 bounds per-page copies and cumulative walk reads on one
// persisted-seed verification pass (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8;
// RUBIN_COMPACT_BLOCKS.md Section 10).
type ImageSeedWalkLimitsV1 struct {
	EntryPageRows  uint32
	EntryPageBytes uint64
	NodePageRows   uint32
	NodePageBytes  uint64
	MaxTotalPages  uint64
	MaxReadBytes   uint64
}

// ImageSeedWalkConfigV1 configures one two-role persisted-seed walk over a
// format-3 Reader (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
type ImageSeedWalkConfigV1 struct {
	CurrentGeneration uint64
	LagGeneration     uint64
	Expected          ImageSeedExpectedV1
	Limits            ImageSeedWalkLimitsV1
}

// ImageSeedRoleVerdictV1 holds one verified role's reconstructed root, counters,
// and freshly decoded mdbx.TreeTopV1 (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
type ImageSeedRoleVerdictV1 struct {
	Role         ImageSeedRoleV1
	Generation   uint64
	Verified     bool
	Root         [32]byte
	EntryCount   uint64
	LogicalBytes uint64
	Top          mdbx.TreeTopV1
}

// ImageSeedWalkOutcomeV1 reports the outcome of WalkImageSeedsMDBX. Accepted is
// true iff Origin is ImageSeedWalkOriginNoneV1, Role and Stream are zero,
// Mismatch and Err are nil, and both Current.Verified and Lag.Verified are true.
// On any non-accepted outcome both Current and Lag are Go-zero.
type ImageSeedWalkOutcomeV1 struct {
	Accepted bool
	Origin   ImageSeedWalkOriginV1
	Role     ImageSeedRoleV1
	Stream   ImageSeedWalkStreamV1
	Current  ImageSeedRoleVerdictV1
	Lag      ImageSeedRoleVerdictV1
	Mismatch *ImageSeedMismatchV1
	Err      error
}

var (
	// ErrImageSeedWalkInputV1 reports a nil walk argument, a non-LaneOperation account, or an invalid empty non-exhausted prefix page.
	ErrImageSeedWalkInputV1 = errors.New("invalid IMAGE seed walk input")
	// ErrImageSeedWalkLimitsV1 reports zero, out-of-range, or over-ceiling walk limits before reservation or context polling.
	ErrImageSeedWalkLimitsV1 = errors.New("invalid IMAGE seed walk limits")
	// ErrImageSeedWalkBudgetV1 reports cumulative page or read-byte budget exhaustion before a refused prefix-page copy.
	ErrImageSeedWalkBudgetV1 = errors.New("IMAGE seed walk cumulative budget exhausted")
)

type imageSeedWalkBudget struct {
	pagesLeft     uint64
	readBytesLeft uint64
}

type imageSeedWalkFault struct {
	origin ImageSeedWalkOriginV1
	stream ImageSeedWalkStreamV1
}

type imageSeedWalkSession struct {
	reader         *mdbx.Reader
	account        mdbx.OperationAccount
	cfg            ImageSeedWalkConfigV1
	roleFrameBytes uint64
	budget         imageSeedWalkBudget
}

type imageSeedPager struct {
	reader    *mdbx.Reader
	dbi       mdbx.DBI
	prefix    [8]byte
	stream    ImageSeedWalkStreamV1
	maxRows   uint32
	maxBytes  uint64
	budget    *imageSeedWalkBudget
	fault     *imageSeedWalkFault
	rows      []mdbx.PrefixRow
	idx       int
	afterBuf  [46]byte
	after     []byte
	exhausted bool
	lastKey   [46]byte
	hasLast   bool
}

// WalkImageSeedsMDBX walks rank-1 UTXO and rank-8 tree-node pages for CURRENT then LAG over a format-3 Reader using CompareImageSeedRoleV1 with zero database writes (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8; RUBIN_COMPACT_BLOCKS.md Section 10).
// Caller preconditions: hold at least ImageSeedWalkResultBytesV1 (512 bytes) on account from before WalkImageSeedsMDBX through last use of ImageSeedWalkOutcomeV1, releasing before Tag 4 Replay; hold no outer guard whose lock ctx.Err() could re-enter.
// Check order: validate non-nil ctx, reader, cfg, and LaneOperation account, snapshot account and cfg by value, and verify distinct nonzero generations (ImageSeedWalkOriginDomainV1); validate limits and ImageSeedWalkResultBytesV1 plus role working frame within mdbx.LaneMaxBytes (ImageSeedWalkOriginLimitsV1); poll ctx.Err() (ImageSeedWalkOriginCanceledV1); verify an active format-3 Reader via Reader.MatchesTreeDatabaseIDV1 (ImageSeedWalkOriginNativeV1).
// Each role reserves its working frame on account before its first Reader.PrefixPage copy, clears page buffers before refill and on exit, and releases the working frame before the inter-role check and before return (including on error, panic, or runtime.Goexit).
// Between CURRENT and LAG, polls ctx.Err() (ImageSeedWalkOriginCanceledV1 with ImageSeedRoleLagV1 and ImageSeedWalkStreamNoneV1) then checks remaining cumulative page and entry-page byte budgets before reserving LAG (ImageSeedWalkOriginCapacityV1 with ErrImageSeedWalkBudgetV1).
// Per-page order: yield buffered rows; return exhausted stream without extra reads; poll ctx.Err(); check cumulative budget; drop prior page, debit budget, and call Reader.PrefixPage; return any native error immediately unwrapped without a post-error ctx.Err() check; poll ctx.Err() before delivering rows; validate stop reason and copy continuation key.
// Error identity: generation-domain errors return ErrImageSeedCompareDomainV1; account capacity refusals return the unwrapped capacity error; cancellations return unwrapped ctx.Err(); native errors return the exact unwrapped *mdbx.EngineError pointer; mismatches return Mismatch != nil with Err nil.
// Postconditions: Accepted is true only when both roles match cfg.Expected with distinct fresh *mdbx.TreeNodeIDV1 pointers when EntryCount > 0 (nil when EntryCount == 0); any refusal returns Go-zero Current and Lag and zero retained walk working-frame bytes.
func WalkImageSeedsMDBX(ctx context.Context, reader *mdbx.Reader, account *mdbx.OperationAccount, cfg *ImageSeedWalkConfigV1) ImageSeedWalkOutcomeV1 {
	accountCopy, cfgCopy, roleFrameBytes, refused, ok := imageSeedWalkPreflight(ctx, reader, account, cfg)
	if !ok {
		return refused
	}
	session := imageSeedWalkSession{
		reader:         reader,
		account:        accountCopy,
		cfg:            cfgCopy,
		roleFrameBytes: roleFrameBytes,
		budget: imageSeedWalkBudget{
			pagesLeft:     cfgCopy.Limits.MaxTotalPages,
			readBytesLeft: cfgCopy.Limits.MaxReadBytes,
		},
	}
	current, refused, ok := session.walkRole(ctx, ImageSeedRoleCurrentV1, cfgCopy.CurrentGeneration)
	if !ok {
		return refused
	}
	if err := ctx.Err(); err != nil {
		return imageSeedWalkFailure(ImageSeedWalkOriginCanceledV1, ImageSeedRoleLagV1, err)
	}
	if session.budget.pagesLeft == 0 || session.budget.readBytesLeft < cfgCopy.Limits.EntryPageBytes {
		return imageSeedWalkFailure(ImageSeedWalkOriginCapacityV1, ImageSeedRoleLagV1, ErrImageSeedWalkBudgetV1)
	}
	lag, refused, ok := session.walkRole(ctx, ImageSeedRoleLagV1, cfgCopy.LagGeneration)
	if !ok {
		return refused
	}
	return ImageSeedWalkOutcomeV1{
		Accepted: true,
		Origin:   ImageSeedWalkOriginNoneV1,
		Current:  current,
		Lag:      lag,
	}
}

func imageSeedWalkFailure(origin ImageSeedWalkOriginV1, role ImageSeedRoleV1, err error) ImageSeedWalkOutcomeV1 {
	return ImageSeedWalkOutcomeV1{
		Origin: origin,
		Role:   role,
		Stream: ImageSeedWalkStreamNoneV1,
		Err:    err,
	}
}

// imageSeedWalkValidGenerations reports whether both generations are nonzero and distinct.
func imageSeedWalkValidGenerations(current, lag uint64) bool {
	return current != 0 && lag != 0 && current != lag
}

// imageSeedWalkRowsValid checks rank-1 and rank-8 row caps against Reader.PrefixPage bounds.
func imageSeedWalkRowsValid(limits ImageSeedWalkLimitsV1) bool {
	return limits.EntryPageRows >= 1 && limits.EntryPageRows <= mdbx.MaxPrefixPageRows &&
		limits.NodePageRows >= 1 && limits.NodePageRows <= mdbx.MaxPrefixPageRows
}

// imageSeedWalkBytesValid checks rank-1 and rank-8 page byte caps against Reader.PrefixPage bounds.
func imageSeedWalkBytesValid(limits ImageSeedWalkLimitsV1) bool {
	return limits.EntryPageBytes >= imageSeedWalkMinEntryPageBytes && limits.EntryPageBytes <= mdbx.MaxPrefixPageBytes &&
		limits.NodePageBytes >= imageSeedWalkMinNodePageBytes && limits.NodePageBytes <= mdbx.MaxPrefixPageBytes
}

// imageSeedWalkFrameBytes validates page and cumulative limits and returns the
// per-role working-frame charge covered alongside ImageSeedWalkResultBytesV1
// inside mdbx.LaneMaxBytes (RUBIN_COMPACT_BLOCKS.md Section 10).
func imageSeedWalkFrameBytes(limits ImageSeedWalkLimitsV1) (uint64, error) {
	if !imageSeedWalkRowsValid(limits) || !imageSeedWalkBytesValid(limits) {
		return 0, ErrImageSeedWalkLimitsV1
	}
	if limits.MaxTotalPages == 0 || limits.MaxReadBytes == 0 {
		return 0, ErrImageSeedWalkLimitsV1
	}
	rows := uint64(limits.EntryPageRows) + uint64(limits.NodePageRows)
	frame := limits.EntryPageBytes + limits.NodePageBytes +
		imageSeedWalkRowOverheadBytes*rows +
		imageSeedWalkEntryPadBytes*uint64(limits.EntryPageRows) +
		imageSeedWalkFixedFrameBytes
	if ImageSeedWalkResultBytesV1+frame > mdbx.LaneMaxBytes {
		return 0, ErrImageSeedWalkLimitsV1
	}
	return frame, nil
}

// imageSeedWalkValidateArgs checks arguments, snapshots account and cfg, and validates role generations before context or Reader access.
func imageSeedWalkValidateArgs(
	ctx context.Context,
	reader *mdbx.Reader,
	account *mdbx.OperationAccount,
	cfg *ImageSeedWalkConfigV1,
) (mdbx.OperationAccount, ImageSeedWalkConfigV1, ImageSeedWalkOutcomeV1, bool) {
	if ctx == nil || reader == nil || cfg == nil || !account.IsLaneOperationV1() {
		return mdbx.OperationAccount{}, ImageSeedWalkConfigV1{}, imageSeedWalkFailure(ImageSeedWalkOriginDomainV1, 0, ErrImageSeedWalkInputV1), false
	}
	accountCopy := *account
	cfgCopy := *cfg
	if !imageSeedWalkValidGenerations(cfgCopy.CurrentGeneration, cfgCopy.LagGeneration) {
		return mdbx.OperationAccount{}, ImageSeedWalkConfigV1{}, imageSeedWalkFailure(ImageSeedWalkOriginDomainV1, 0, ErrImageSeedCompareDomainV1), false
	}
	return accountCopy, cfgCopy, ImageSeedWalkOutcomeV1{}, true
}

// imageSeedWalkPreflight runs argument, limit, cancellation, and zero-I/O format-3 Reader checks before any reservation.
func imageSeedWalkPreflight(
	ctx context.Context,
	reader *mdbx.Reader,
	account *mdbx.OperationAccount,
	cfg *ImageSeedWalkConfigV1,
) (mdbx.OperationAccount, ImageSeedWalkConfigV1, uint64, ImageSeedWalkOutcomeV1, bool) {
	accountCopy, cfgCopy, refused, ok := imageSeedWalkValidateArgs(ctx, reader, account, cfg)
	if !ok {
		return mdbx.OperationAccount{}, ImageSeedWalkConfigV1{}, 0, refused, false
	}
	roleFrameBytes, err := imageSeedWalkFrameBytes(cfgCopy.Limits)
	if err != nil {
		return mdbx.OperationAccount{}, ImageSeedWalkConfigV1{}, 0, imageSeedWalkFailure(ImageSeedWalkOriginLimitsV1, 0, err), false
	}
	if err := ctx.Err(); err != nil {
		return mdbx.OperationAccount{}, ImageSeedWalkConfigV1{}, 0, imageSeedWalkFailure(ImageSeedWalkOriginCanceledV1, 0, err), false
	}
	if _, err := reader.MatchesTreeDatabaseIDV1([32]byte{}); err != nil {
		return mdbx.OperationAccount{}, ImageSeedWalkConfigV1{}, 0, imageSeedWalkFailure(ImageSeedWalkOriginNativeV1, 0, err), false
	}
	return accountCopy, cfgCopy, roleFrameBytes, ImageSeedWalkOutcomeV1{}, true
}

// walkRole reserves one role working frame, runs the role comparison, and releases the frame on exit or unwind.
func (s *imageSeedWalkSession) walkRole(ctx context.Context, role ImageSeedRoleV1, generation uint64) (ImageSeedRoleVerdictV1, ImageSeedWalkOutcomeV1, bool) {
	ran := false
	var verdict ImageSeedRoleVerdictV1
	var refused ImageSeedWalkOutcomeV1
	var accepted bool
	resErr := s.account.WithReservation(s.roleFrameBytes, func() error {
		ran = true
		verdict, refused, accepted = s.runRole(ctx, role, generation)
		return nil
	})
	if !ran {
		origin := ImageSeedWalkOriginDomainV1
		if mdbx.IsOperationReservationCapacity(resErr) {
			origin = ImageSeedWalkOriginCapacityV1
		}
		return ImageSeedRoleVerdictV1{}, imageSeedWalkFailure(origin, role, resErr), false
	}
	return verdict, refused, accepted
}

// runRole streams rank-1 entries and rank-8 nodes into CompareImageSeedRoleV1 and clears page slices on return.
func (s *imageSeedWalkSession) runRole(ctx context.Context, role ImageSeedRoleV1, generation uint64) (ImageSeedRoleVerdictV1, ImageSeedWalkOutcomeV1, bool) {
	dbis := mdbx.TreeSchemaV1DBIs()
	var fault imageSeedWalkFault
	entryPager := newImageSeedPager(s.reader, dbis[1], generation, ImageSeedWalkStreamEntryV1, s.cfg.Limits.EntryPageRows, s.cfg.Limits.EntryPageBytes, &s.budget, &fault)
	nodePager := newImageSeedPager(s.reader, dbis[8], generation, ImageSeedWalkStreamNodeV1, s.cfg.Limits.NodePageRows, s.cfg.Limits.NodePageBytes, &s.budget, &fault)
	defer func() {
		entryPager.clear()
		nodePager.clear()
	}()
	input := ImageSeedRoleInputV1{
		Generation:  generation,
		BindingRoot: s.cfg.Expected.UTXORoot,
		PullEntry:   func() ([]byte, []byte, bool, error) { return entryPager.pull(ctx) },
		PullNode:    func() ([]byte, []byte, bool, error) { return nodePager.pull(ctx) },
	}
	mismatch, err := CompareImageSeedRoleV1(role, input, s.cfg.Expected)
	if err != nil {
		return ImageSeedRoleVerdictV1{}, ImageSeedWalkOutcomeV1{
			Origin: fault.origin,
			Role:   role,
			Stream: fault.stream,
			Err:    err,
		}, false
	}
	if mismatch != nil {
		return ImageSeedRoleVerdictV1{}, ImageSeedWalkOutcomeV1{
			Origin:   ImageSeedWalkOriginMismatchV1,
			Role:     role,
			Stream:   ImageSeedWalkStreamNoneV1,
			Mismatch: mismatch,
		}, false
	}
	return ImageSeedRoleVerdictV1{
		Role:         role,
		Generation:   generation,
		Verified:     true,
		Root:         s.cfg.Expected.UTXORoot,
		EntryCount:   s.cfg.Expected.EntryCount,
		LogicalBytes: s.cfg.Expected.LogicalBytes,
		Top:          decodeImageSeedWalkTop(nodePager.hasLast, nodePager.lastKey),
	}, ImageSeedWalkOutcomeV1{}, true
}

// decodeImageSeedWalkTop decodes the last verified 46-byte rank-8 root key into a fresh TreeTopV1.
func decodeImageSeedWalkTop(hasLast bool, lastKey [46]byte) mdbx.TreeTopV1 {
	if !hasLast {
		return mdbx.TreeTopV1{Kind: mdbx.TreeTopEmptyV1}
	}
	// PrefixPage and CompareImageSeedRoleV1 validated the 46-byte canonical root key.
	_, id, _ := mdbx.DecodeTreeNodeKey(lastKey[:])
	nodeID := id
	return mdbx.TreeTopV1{
		Kind: mdbx.TreeTopKindV1(nodeID.Kind),
		Node: &nodeID,
	}
}

// newImageSeedPager binds one role generation and DBI to the shared cumulative budget and fault slot.
func newImageSeedPager(
	reader *mdbx.Reader,
	dbi mdbx.DBI,
	generation uint64,
	stream ImageSeedWalkStreamV1,
	maxRows uint32,
	maxBytes uint64,
	budget *imageSeedWalkBudget,
	fault *imageSeedWalkFault,
) imageSeedPager {
	var prefix [8]byte
	binary.BigEndian.PutUint64(prefix[:], generation)
	return imageSeedPager{
		reader:   reader,
		dbi:      dbi,
		prefix:   prefix,
		stream:   stream,
		maxRows:  maxRows,
		maxBytes: maxBytes,
		budget:   budget,
		fault:    fault,
	}
}

// clear releases the active page slice so no rows survive refill or role exit.
func (p *imageSeedPager) clear() {
	p.rows = nil
	p.idx = 0
}

// fail records the stream origin on the shared role fault slot and returns err unwrapped.
func (p *imageSeedPager) fail(origin ImageSeedWalkOriginV1, err error) error {
	p.fault.origin = origin
	p.fault.stream = p.stream
	return err
}

// nextBuffered yields the next buffered row and records its key for top-node derivation.
func (p *imageSeedPager) nextBuffered() ([]byte, []byte) {
	row := p.rows[p.idx]
	p.idx++
	copy(p.lastKey[:], row.Key)
	p.hasLast = true
	return row.Key, row.Value
}

// pull returns the next buffered row or refills one bounded PrefixPage when not exhausted.
func (p *imageSeedPager) pull(ctx context.Context) ([]byte, []byte, bool, error) {
	if p.idx < len(p.rows) {
		key, val := p.nextBuffered()
		return key, val, true, nil
	}
	if p.exhausted {
		p.clear()
		return nil, nil, false, nil
	}
	if err := p.fetchNextPage(ctx); err != nil {
		return nil, nil, false, err
	}
	if len(p.rows) == 0 {
		return nil, nil, false, nil
	}
	key, val := p.nextBuffered()
	return key, val, true, nil
}

// fetchNextPage enforces cancellation and budget before PrefixPage and preserves native errors over later cancellation.
func (p *imageSeedPager) fetchNextPage(ctx context.Context) error {
	p.clear()
	if err := ctx.Err(); err != nil {
		return p.fail(ImageSeedWalkOriginCanceledV1, err)
	}
	if p.budget.pagesLeft == 0 || p.budget.readBytesLeft < p.maxBytes {
		return p.fail(ImageSeedWalkOriginCapacityV1, ErrImageSeedWalkBudgetV1)
	}
	p.budget.pagesLeft--
	p.budget.readBytesLeft -= p.maxBytes
	page, err := p.reader.PrefixPage(p.dbi, p.prefix[:], p.after, p.maxRows, p.maxBytes)
	if err != nil {
		return p.fail(ImageSeedWalkOriginNativeV1, err)
	}
	if err := ctx.Err(); err != nil {
		page.Rows = nil
		return p.fail(ImageSeedWalkOriginCanceledV1, err)
	}
	return p.acceptPage(page)
}

// acceptPage validates the PrefixPage stop reason and copies any continuation key into afterBuf.
func (p *imageSeedPager) acceptPage(page mdbx.PrefixPage) error {
	switch page.Stop {
	case mdbx.PrefixPageExhausted:
		p.exhausted = true
	case mdbx.PrefixPageRowLimit, mdbx.PrefixPageByteLimit:
		if len(page.Rows) == 0 {
			return p.fail(ImageSeedWalkOriginDomainV1, ErrImageSeedWalkInputV1)
		}
		n := copy(p.afterBuf[:], page.Rows[len(page.Rows)-1].Key)
		p.after = p.afterBuf[:n]
	default:
		return p.fail(ImageSeedWalkOriginDomainV1, ErrImageSeedWalkInputV1)
	}
	p.rows = page.Rows
	p.idx = 0
	return nil
}
