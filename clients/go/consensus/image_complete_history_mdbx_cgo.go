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
	"math"
	"math/big"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

const (
	imageCompleteHistoryTempHoldV1, imageCompleteHistoryMaxPageBytes             uint64 = 8 * mdbx.MaxMetadataBytes, 4 * mdbx.MaxMetadataBytes
	imageCompleteHistoryMinIndexPageBytes, imageCompleteHistoryMinOwnerPageBytes uint64 = 120, 48
	imageCompleteHistoryBodyWindowBytes                                          uint64 = 65_536
	// Compile-time check that the temporary hold plus retained body frame fits inside LaneMaxBytes.
	_ = mdbx.LaneMaxBytes - (imageCompleteHistoryTempHoldV1 + retainedBodyFrameV1)
)

var (
	errImageCompleteHistoryInput   = errors.New("invalid IMAGE history check input")
	errImageCompleteHistoryControl = errors.New("stored IMAGE control row mismatch")
	errImageCompleteHistoryIndex   = errors.New("stored IMAGE target history index discrepancy")
	errImageCompleteHistoryShared  = errors.New("stored IMAGE shared history artifact damage")
	historyControlFields           = [3]ImageCompleteHistoryFieldV1{ImageCompleteHistoryFieldSchemaVersionV1, ImageCompleteHistoryFieldOpeningConfigV1, ImageCompleteHistoryFieldDatabaseIDV1}
	historyIndexOff                = [4]int{0, 32, 64, 104}
	historyIndexFields             = [3]ImageCompleteHistoryFieldV1{ImageCompleteHistoryFieldIndexHashV1, ImageCompleteHistoryFieldIndexParentV1, ImageCompleteHistoryFieldIndexWorkV1}
	historyMissingKind             = [8]ImageCompleteHistoryFailureKindV1{0: ImageCompleteHistoryFailureControlDamageV1, 2: ImageCompleteHistoryFailureIndexDamageV1, 3: ImageCompleteHistoryFailureSharedDamageV1, 7: ImageCompleteHistoryFailureIndexDamageV1}
	historyMissingCause            = [8]error{0: errImageCompleteHistoryControl, 2: errImageCompleteHistoryIndex, 3: errImageCompleteHistoryShared, 7: errImageCompleteHistoryIndex}
	historyFailureDisp             = [...]ImageCompleteHistoryDispositionV1{
		ImageCompleteHistoryFailureInvalidInputV1: ImageCompleteHistoryDispositionLocalInvariantV1, ImageCompleteHistoryFailureLimitsV1: ImageCompleteHistoryDispositionStorageCapacityV1, ImageCompleteHistoryFailureOverflowV1: ImageCompleteHistoryDispositionStorageCapacityV1, ImageCompleteHistoryFailureCapacityV1: ImageCompleteHistoryDispositionStorageCapacityV1,
		ImageCompleteHistoryFailureCanceledV1: ImageCompleteHistoryDispositionLocalCanceledV1, ImageCompleteHistoryFailureStaleGuardV1: ImageCompleteHistoryDispositionStaleLocalPlanV1, ImageCompleteHistoryFailureNativeReadV1: ImageCompleteHistoryDispositionIncompleteReadV1, ImageCompleteHistoryFailureControlDamageV1: ImageCompleteHistoryDispositionIntegrityV1, ImageCompleteHistoryFailureUnfinishedHistoryV1: ImageCompleteHistoryDispositionRecoveryArtifactV1,
		ImageCompleteHistoryFailureSourceRefusalV1: ImageCompleteHistoryDispositionRecoveryArtifactV1, ImageCompleteHistoryFailureInputContradictionV1: ImageCompleteHistoryDispositionLocalInvariantV1, ImageCompleteHistoryFailureIndexDamageV1: ImageCompleteHistoryDispositionTargetIndexV1, ImageCompleteHistoryFailureSharedDamageV1: ImageCompleteHistoryDispositionIntegrityV1,
	}
	historyFailureLoc = [...]ImageCompleteHistoryLocalizationV1{ImageCompleteHistoryDispositionIntegrityV1: ImageCompleteHistoryLocalizationNonLocalizableV1, ImageCompleteHistoryDispositionTargetIndexV1: ImageCompleteHistoryLocalizationTargetIndexCandidateV1}
	historyAuthLoc    = ImageCompleteHistoryFailureV1{Key: []byte{0x02}}
)

type (
	// ImageCompleteHistoryFailureKindV1 classifies the first refusal of CheckHistoryMDBX (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
	ImageCompleteHistoryFailureKindV1 uint8
	// ImageCompleteHistoryDispositionV1 classifies the local failure disposition category (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
	ImageCompleteHistoryDispositionV1 uint8
	// ImageCompleteHistoryLocalizationV1 distinguishes nonlocalizable damage, target-index candidates, and non-damage refusals.
	ImageCompleteHistoryLocalizationV1 uint8
	// ImageCompleteHistoryFieldV1 identifies the exact control, index, or shared artifact field where CheckHistoryMDBX stopped.
	ImageCompleteHistoryFieldV1 uint8
	// ImageCompleteHistoryFailureV1 records first-failure localization and origin context separately from the returned error.
	ImageCompleteHistoryFailureV1 struct {
		Kind               ImageCompleteHistoryFailureKindV1
		Disposition        ImageCompleteHistoryDispositionV1
		Localization       ImageCompleteHistoryLocalizationV1
		Field              ImageCompleteHistoryFieldV1
		Rank               uint8
		Key                []byte
		Role               ImageSeedRoleV1
		Generation, Height uint64
		HasHeight          bool
		Hash               [32]byte
		LawErr             *ImageCompleteErrorV1
		Cause              error
	}
	// ImageCompleteHeaderFactV1 carries one independently qualified original path header at Height (RUBIN_L1_CANONICAL.md Section 23).
	ImageCompleteHeaderFactV1 struct {
		Height              uint64
		Hash, Parent        [32]byte
		CumulativeChainwork [40]byte
		RawHeader           [mdbx.Initial148HeaderBytes]byte
	}
	// ImageCompleteHistorySourceV1 exposes a caller-guarded qualified original header path without reacquiring caller locks (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
	ImageCompleteHistorySourceV1 interface {
		IncarnationV1() uint64
		GuardCurrentV1() bool
		QualifiedHeaderAtV1(height uint64) (ImageCompleteHeaderFactV1, error)
	}
	// ImageCompleteHistoryBudgetV1 holds finite ceilings or cumulative debits across reads, pages, pulls, headers, bodies, bytes, comparisons, and work (RUBIN_COMPACT_BLOCKS.md Section 10).
	ImageCompleteHistoryBudgetV1 struct {
		PointReads, RangePages, CursorPulls, HeaderLookups, BodyVisits uint64
		PageBytes, BodyBytes, HashBytes, Comparisons, Work             uint64
	}
	// ImageCompleteHistoryObservedV1 tracks completed PrefixPage rows and observed cursor pulls separately from charged page bounds.
	ImageCompleteHistoryObservedV1 struct{ CompletedRows, ObservedPulls uint64 }
	// ImageCompleteHistoryLimitsV1 bounds per-page PrefixPage copies for rank-2 and rank-7 exhaustion (RUBIN_COMPACT_BLOCKS.md Section 10).
	ImageCompleteHistoryLimitsV1 struct {
		IndexPageRows, OwnerPageRows   uint32
		IndexPageBytes, OwnerPageBytes uint64
	}
	// ImageCompleteHistoryGrantV1 owns immutable initial ceilings, one original deadline, and a shared nonreplenishing balance (RUBIN_COMPACT_BLOCKS.md Section 10).
	ImageCompleteHistoryGrantV1 struct {
		state *imageCompleteHistoryGrantState
	}
	// ImageCompleteHistoryCoverageV1 is an ephemeral invocation-bound qualification receipt sharing one expiry state across shallow copies (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
	ImageCompleteHistoryCoverageV1 struct {
		state *imageCompleteHistoryCoverageState
	}
	// ImageCompletePlanInputV1 bundles the protected Reader, LaneOperation account, attempt identity, opening controls, terminal facts, source, grant, and page limits.
	ImageCompletePlanInputV1 struct {
		Reader           *mdbx.Reader
		Account          *mdbx.OperationAccount
		Attempt          any
		OpeningConfig    mdbx.ConfigV1
		DatabaseID       [32]byte
		OuterIntent      *ImageSourceIntentV1
		ExpectedOriginal ImageCompleteExpectedOriginalV1
		TerminalSummary  ImageCompleteTerminalSummaryV1
		Source           ImageCompleteHistorySourceV1
		Grant            *ImageCompleteHistoryGrantV1
		Limits           ImageCompleteHistoryLimitsV1
	}
	imageCompleteHistoryGrantState struct {
		mu             sync.Mutex
		deadline       time.Time
		clock          func() time.Time
		initial, spent ImageCompleteHistoryBudgetV1
		observed       ImageCompleteHistoryObservedV1
	}
	imageCompleteHistoryCoverageState struct {
		expired           atomic.Bool
		mu                sync.Mutex
		attempt           any
		reader            *mdbx.Reader
		account           *mdbx.OperationAccount
		grant             *imageCompleteHistoryGrantState
		checkpoint        ImageCheckpointV1
		cpDigest          [32]byte
		sourceIncarnation uint64
	}
	prefixSpec struct {
		dbi          mdbx.DBI
		role         ImageSeedRoleV1
		gen, maxByte uint64
		maxRows      uint32
	}
	imageCompleteHistorySession struct {
		ctx             context.Context
		in              ImageCompletePlanInputV1
		openingCfgBytes []byte
		incarnation     uint64
		cp              ImageCheckpointV1
		cpDigest        [32]byte
		deferred        *ImageCompleteErrorV1
		failure         *ImageCompleteHistoryFailureV1
	}
)

const (
	ImageCompleteHistoryFailureInvalidInputV1 ImageCompleteHistoryFailureKindV1 = iota + 1
	ImageCompleteHistoryFailureLimitsV1
	ImageCompleteHistoryFailureOverflowV1
	ImageCompleteHistoryFailureCapacityV1
	ImageCompleteHistoryFailureCanceledV1
	ImageCompleteHistoryFailureStaleGuardV1
	ImageCompleteHistoryFailureNativeReadV1
	ImageCompleteHistoryFailureControlDamageV1
	ImageCompleteHistoryFailureLawV1
	ImageCompleteHistoryFailureUnfinishedHistoryV1
	ImageCompleteHistoryFailureSourceRefusalV1
	ImageCompleteHistoryFailureInputContradictionV1
	ImageCompleteHistoryFailureIndexDamageV1
	ImageCompleteHistoryFailureSharedDamageV1
)

const (
	ImageCompleteHistoryDispositionLocalInvariantV1 ImageCompleteHistoryDispositionV1 = iota + 1
	ImageCompleteHistoryDispositionStorageCapacityV1
	ImageCompleteHistoryDispositionLocalCanceledV1
	ImageCompleteHistoryDispositionStaleLocalPlanV1
	ImageCompleteHistoryDispositionIncompleteReadV1
	ImageCompleteHistoryDispositionRecoveryArtifactV1
	ImageCompleteHistoryDispositionIntegrityV1
	ImageCompleteHistoryDispositionTargetIndexV1
	ImageCompleteHistoryLocalizationNoneV1                 ImageCompleteHistoryLocalizationV1 = 0
	ImageCompleteHistoryLocalizationNonLocalizableV1       ImageCompleteHistoryLocalizationV1 = 1
	ImageCompleteHistoryLocalizationTargetIndexCandidateV1 ImageCompleteHistoryLocalizationV1 = 2
)

const (
	ImageCompleteHistoryFieldNoneV1 ImageCompleteHistoryFieldV1 = iota
	ImageCompleteHistoryFieldSchemaVersionV1
	ImageCompleteHistoryFieldOpeningConfigV1
	ImageCompleteHistoryFieldDatabaseIDV1
	ImageCompleteHistoryFieldAuthorityV1
	ImageCompleteHistoryFieldMissingRowV1
	ImageCompleteHistoryFieldRowWidthV1
	ImageCompleteHistoryFieldIndexHashV1
	ImageCompleteHistoryFieldIndexParentV1
	ImageCompleteHistoryFieldIndexWorkV1
	ImageCompleteHistoryFieldInverseHeightV1
	ImageCompleteHistoryFieldSurplusRowV1
	ImageCompleteHistoryFieldSharedHeaderBytesV1
	ImageCompleteHistoryFieldBodyHeaderBindingV1
	ImageCompleteHistoryFieldBodyCommitmentsV1
	ImageCompleteHistoryFieldProtectedHeaderV1
)

// Error formats f safely without panicking on a nil receiver or a typed-nil Cause.
func (f *ImageCompleteHistoryFailureV1) Error() string {
	if f == nil {
		return "<nil>"
	}
	base := fmt.Sprintf("image complete history check failed: kind=%d disp=%d loc=%d field=%d rank=%d role=%d", f.Kind, f.Disposition, f.Localization, f.Field, f.Rank, f.Role)
	if f.Cause == nil {
		return base
	}
	if isNilInterfaceValue(f.Cause) {
		return fmt.Sprintf("%s: typed-nil %T", base, f.Cause)
	}
	return fmt.Sprintf("%s: %s", base, f.Cause.Error())
}

// Unwrap returns Cause when f is non-nil, or nil when f is nil.
func (f *ImageCompleteHistoryFailureV1) Unwrap() error {
	if f != nil {
		return f.Cause
	}
	return nil
}

// NewImageCompleteHistoryGrantV1 constructs a nonreplenishing grant using time.Now for deadline checks.
func NewImageCompleteHistoryGrantV1(deadline time.Time, ceiling ImageCompleteHistoryBudgetV1) *ImageCompleteHistoryGrantV1 {
	return NewImageCompleteHistoryGrantWithClockV1(deadline, ceiling, nil)
}

// NewImageCompleteHistoryGrantWithClockV1 constructs a nonreplenishing grant using now when non-nil, or time.Now otherwise.
func NewImageCompleteHistoryGrantWithClockV1(deadline time.Time, ceiling ImageCompleteHistoryBudgetV1, now func() time.Time) *ImageCompleteHistoryGrantV1 {
	if now == nil {
		now = time.Now
	}
	return &ImageCompleteHistoryGrantV1{state: &imageCompleteHistoryGrantState{deadline: deadline, clock: now, initial: ceiling}}
}

func (g *ImageCompleteHistoryGrantV1) snapshot() (ImageCompleteHistoryBudgetV1, ImageCompleteHistoryObservedV1, bool) {
	if g == nil || g.state == nil {
		return ImageCompleteHistoryBudgetV1{}, ImageCompleteHistoryObservedV1{}, false
	}
	g.state.mu.Lock()
	defer g.state.mu.Unlock()
	return g.state.spent, g.state.observed, true
}

// Initial returns the immutable initial ceilings captured at grant construction.
func (g *ImageCompleteHistoryGrantV1) Initial() ImageCompleteHistoryBudgetV1 {
	if g != nil && g.state != nil {
		return g.state.initial
	}
	return ImageCompleteHistoryBudgetV1{}
}

// Deadline returns the immutable original deadline captured at grant construction.
func (g *ImageCompleteHistoryGrantV1) Deadline() time.Time {
	if g != nil && g.state != nil {
		return g.state.deadline
	}
	return time.Time{}
}

// Spent returns a snapshot of the cumulative debits charged on g.
func (g *ImageCompleteHistoryGrantV1) Spent() ImageCompleteHistoryBudgetV1 {
	s, _, _ := g.snapshot()
	return s
}

// Observed returns the completed PrefixPage rows and observed cursor pulls recorded on g.
func (g *ImageCompleteHistoryGrantV1) Observed() ImageCompleteHistoryObservedV1 {
	_, o, _ := g.snapshot()
	return o
}

// Remaining returns Initial minus Spent (floored at zero) on g.
func (g *ImageCompleteHistoryGrantV1) Remaining() (out ImageCompleteHistoryBudgetV1) {
	if spent, _, ok := g.snapshot(); ok {
		lim := g.state.initial
		lf, sf, of := budgetFields(&lim), budgetFields(&spent), budgetFields(&out)
		for i := range lf {
			if *lf[i] > *sf[i] {
				*of[i] = *lf[i] - *sf[i]
			}
		}
	}
	return out
}

func (s *imageCompleteHistoryGrantState) apply(delta ImageCompleteHistoryBudgetV1, commit bool) (ImageCompleteHistoryFailureKindV1, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var next ImageCompleteHistoryBudgetV1
	sf, df, lf, nf := budgetFields(&s.spent), budgetFields(&delta), budgetFields(&s.initial), budgetFields(&next)
	for i := range sf {
		if *df[i] > math.MaxUint64-*sf[i] {
			return ImageCompleteHistoryFailureOverflowV1, errors.New("IMAGE history accounting uint64 overflow")
		}
		if *nf[i] = *sf[i] + *df[i]; *nf[i] > *lf[i] {
			return ImageCompleteHistoryFailureCapacityV1, errors.New("IMAGE history nonreplenishing grant exhausted")
		}
	}
	if commit {
		s.spent = next
	}
	return 0, nil
}

// IsValid reports whether c refers to a live, unexpired qualification receipt.
func (c ImageCompleteHistoryCoverageV1) IsValid() bool {
	return c.state != nil && !c.state.expired.Load()
}

// Expire irreversibly revokes c and shallow copies sharing its state, clearing captured references, and returns true only once.
func (c ImageCompleteHistoryCoverageV1) Expire() bool {
	if c.state == nil || !c.state.expired.CompareAndSwap(false, true) {
		return false
	}
	c.state.mu.Lock()
	c.state.attempt, c.state.reader, c.state.account, c.state.grant = nil, nil, nil, nil
	c.state.checkpoint, c.state.cpDigest, c.state.sourceIncarnation = ImageCheckpointV1{}, [32]byte{}, 0
	c.state.mu.Unlock()
	return true
}

func (c ImageCompleteHistoryCoverageV1) withLive(fn func(*imageCompleteHistoryCoverageState)) bool {
	if c.state == nil {
		return false
	}
	c.state.mu.Lock()
	defer c.state.mu.Unlock()
	if !c.state.expired.Load() {
		fn(c.state)
		return true
	}
	return false
}

// Checkpoint returns an independent copy of the bound checkpoint (including ARCHIVE q when present) if c is live.
func (c ImageCompleteHistoryCoverageV1) Checkpoint() (out ImageCheckpointV1, ok bool) {
	return out, c.withLive(func(s *imageCompleteHistoryCoverageState) {
		out = s.checkpoint
		out.LastKey, out.ArchiveBodyCount = clonePtr(out.LastKey), clonePtr(out.ArchiveBodyCount)
		out.Frontier.Levels, out.RightEdge = slices.Clone(out.Frontier.Levels), slices.Clone(out.RightEdge)
	})
}

// Destination returns the bound destination database and generation pair if c is live.
func (c ImageCompleteHistoryCoverageV1) Destination() (out ImageDestinationV1, ok bool) {
	return out, c.withLive(func(s *imageCompleteHistoryCoverageState) { out = s.checkpoint.Destination })
}

// SourceIncarnation returns the bound protected source incarnation if c is live.
func (c ImageCompleteHistoryCoverageV1) SourceIncarnation() (out uint64, ok bool) {
	return out, c.withLive(func(s *imageCompleteHistoryCoverageState) { out = s.sourceIncarnation })
}

// MatchesCheckpoint reports whether c is live and matches the canonical encoding of cp (including ARCHIVE q).
func (c ImageCompleteHistoryCoverageV1) MatchesCheckpoint(cp ImageCheckpointV1) (match bool) {
	raw, err := cp.Encode()
	return err == nil && c.withLive(func(s *imageCompleteHistoryCoverageState) { match = s.cpDigest == sha3.Sum256(raw) }) && match
}

// MatchesScope verifies that c is live and matches the exact attempt, Reader, account, grant identity, and source incarnation.
func (c ImageCompleteHistoryCoverageV1) MatchesScope(attempt any, reader *mdbx.Reader, account *mdbx.OperationAccount, grant *ImageCompleteHistoryGrantV1, sourceIncarnation uint64) (match bool) {
	if !allImageChecks(validImageCompleteAttemptToken(attempt), reader != nil, account != nil, grant != nil && grant.state != nil, sourceIncarnation != 0) {
		return false
	}
	return c.withLive(func(s *imageCompleteHistoryCoverageState) {
		match = allImageChecks(s.attempt == attempt, s.reader == reader, s.account == account, s.grant == grant.state, s.sourceIncarnation == sourceIncarnation)
	}) && match
}

// CheckHistoryMDBX verifies opening controls 0x00..0x03, stored/original/terminal IMAGE law invariants, and ARCHIVE committed
// history 0..q-1 plus 4-prefix exhaustion without writes (RUBIN_L1_CANONICAL.md §23; RUBIN_MEMPOOL_POLICY.md §6.4.1.8; RUBIN_COMPACT_BLOCKS.md §10).
func (in *ImageCompletePlanInputV1) CheckHistoryMDBX(ctx context.Context) (ImageCompleteHistoryCoverageV1, *ImageCompleteHistoryFailureV1, error) {
	s, fail, err := imageCompleteHistoryPreflight(ctx, in)
	if err != nil {
		return ImageCompleteHistoryCoverageV1{}, fail, err
	}
	if err := s.withHold(imageCompleteHistoryTempHoldV1, ImageCompleteHistoryFailureV1{}, s.runHeldCheck); err != nil {
		return ImageCompleteHistoryCoverageV1{}, s.failure, err
	}
	if err := s.checkLiveAt(ImageCompleteHistoryFailureV1{}); err != nil {
		return ImageCompleteHistoryCoverageV1{}, s.failure, err
	}
	if s.deferred != nil {
		err := s.failAt(ImageCompleteHistoryFailureUnfinishedHistoryV1, ImageCompleteHistoryFieldAuthorityV1, historyAuthLoc, s.deferred, s.deferred)
		s.failure.LawErr = s.deferred
		return ImageCompleteHistoryCoverageV1{}, s.failure, err
	}
	return ImageCompleteHistoryCoverageV1{state: &imageCompleteHistoryCoverageState{attempt: s.in.Attempt, reader: s.in.Reader, account: s.in.Account, grant: s.in.Grant.state, checkpoint: s.cp, cpDigest: s.cpDigest, sourceIncarnation: s.incarnation}}, nil, nil
}

func (s *imageCompleteHistorySession) runHeldCheck() (err error) {
	if s.openingCfgBytes, err = s.in.OpeningConfig.Encode(); err != nil {
		return s.failAt(ImageCompleteHistoryFailureInvalidInputV1, 0, ImageCompleteHistoryFailureV1{}, err, nil)
	}
	s.in.OuterIntent, s.in.TerminalSummary = clonePtr(s.in.OuterIntent), cloneImageCompleteSummary(s.in.TerminalSummary)
	if err := s.preflightLiveAndReader(); err != nil {
		return err
	}
	if s.cp, s.deferred, err = validateImageCompleteControlsMDBX(s); err != nil || s.cp.OriginalSourceIntent.Profile == mdbx.StorageProfilePrunedV1 {
		return err
	}
	return s.checkArchiveHistory(s.cp, *s.cp.ArchiveBodyCount)
}

func (s *imageCompleteHistorySession) withHold(bytes uint64, loc ImageCompleteHistoryFailureV1, fn func() error) error {
	ran := false
	resErr := s.in.Account.WithReservation(bytes, func() error { ran = true; return fn() })
	if !ran {
		kind := ImageCompleteHistoryFailureInvalidInputV1
		if mdbx.IsOperationReservationCapacity(resErr) {
			kind = ImageCompleteHistoryFailureCapacityV1
		}
		return s.failAt(kind, 0, loc, resErr, resErr)
	}
	return resErr
}

func preflightErr(kind ImageCompleteHistoryFailureKindV1, cause, ret error) (*imageCompleteHistorySession, *ImageCompleteHistoryFailureV1, error) {
	f := &ImageCompleteHistoryFailureV1{Kind: kind, Disposition: historyFailureDisp[kind], Cause: cause}
	return nil, f, cmp.Or(ret, error(f))
}

func validHistoryPlanInput(ctx context.Context, in *ImageCompletePlanInputV1) bool {
	return allImageChecks(ctx != nil, in.Reader != nil, in.Account.IsLaneOperationV1(), in.Grant != nil && in.Grant.state != nil, in.Source != nil && !isNilInterfaceValue(in.Source), validImageCompleteAttemptToken(in.Attempt), in.DatabaseID != ([32]byte{}))
}

func imageCompleteHistoryPreflight(ctx context.Context, in *ImageCompletePlanInputV1) (*imageCompleteHistorySession, *ImageCompleteHistoryFailureV1, error) {
	if in == nil {
		return preflightErr(ImageCompleteHistoryFailureInvalidInputV1, errImageCompleteHistoryInput, nil)
	}
	snap := *in
	if !validHistoryPlanInput(ctx, &snap) {
		return preflightErr(ImageCompleteHistoryFailureInvalidInputV1, errImageCompleteHistoryInput, nil)
	}
	l, init := snap.Limits, snap.Grant.state.initial
	limitsOK := allImageChecks(l.IndexPageRows >= 1, l.IndexPageRows <= mdbx.MaxPrefixPageRows, l.OwnerPageRows >= 1, l.OwnerPageRows <= mdbx.MaxPrefixPageRows, l.IndexPageBytes >= imageCompleteHistoryMinIndexPageBytes, l.IndexPageBytes <= imageCompleteHistoryMaxPageBytes, l.OwnerPageBytes >= imageCompleteHistoryMinOwnerPageBytes, l.OwnerPageBytes <= imageCompleteHistoryMaxPageBytes)
	budgetOK := !slices.Contains([]uint64{init.PointReads, init.RangePages, init.CursorPulls, init.HeaderLookups, init.BodyVisits, init.PageBytes, init.BodyBytes, init.HashBytes, init.Comparisons, init.Work}, 0)
	if !limitsOK || snap.Grant.state.deadline.IsZero() || !budgetOK {
		return preflightErr(ImageCompleteHistoryFailureLimitsV1, errors.New("invalid IMAGE history check limits"), nil)
	}
	if err := ctx.Err(); err != nil {
		return preflightErr(ImageCompleteHistoryFailureCanceledV1, err, err)
	}
	return &imageCompleteHistorySession{ctx: ctx, in: snap}, nil, nil
}

func (s *imageCompleteHistorySession) preflightLiveAndReader() error {
	if err := s.checkContextAndDeadlineAt(ImageCompleteHistoryFailureV1{}); err != nil {
		return err
	}
	if s.incarnation = s.in.Source.IncarnationV1(); s.incarnation == 0 {
		return s.failAt(ImageCompleteHistoryFailureInvalidInputV1, 0, ImageCompleteHistoryFailureV1{}, errImageCompleteHistoryInput, nil)
	}
	if !s.in.Source.GuardCurrentV1() {
		return s.failAt(ImageCompleteHistoryFailureStaleGuardV1, 0, ImageCompleteHistoryFailureV1{}, errors.New("protected IMAGE history source guard revoked"), nil)
	}
	if err := s.checkContextAndDeadlineAt(ImageCompleteHistoryFailureV1{}); err != nil {
		return err
	}
	matches, err := s.in.Reader.MatchesTreeDatabaseIDV1(s.in.DatabaseID)
	if err != nil {
		return s.failAt(ImageCompleteHistoryFailureInvalidInputV1, 0, ImageCompleteHistoryFailureV1{}, err, err)
	}
	if !matches {
		return s.failAt(ImageCompleteHistoryFailureInputContradictionV1, ImageCompleteHistoryFieldDatabaseIDV1, ImageCompleteHistoryFailureV1{}, errImageCompleteHistoryControl, nil)
	}
	return nil
}

// validateImageCompleteControlsMDBX verifies 0x00..0x03 on the Reader, runs stored/original/terminal law, and defers lawful ARCHIVE q <= b.
func validateImageCompleteControlsMDBX(s *imageCompleteHistorySession) (ImageCheckpointV1, *ImageCompleteErrorV1, error) {
	wants := [3][]byte{mdbx.TreeSchemaVersionValue(), s.openingCfgBytes, s.in.DatabaseID[:]}
	for i, key := range [3]byte{0x00, 0x01, 0x03} {
		loc := ImageCompleteHistoryFailureV1{Key: []byte{key}}
		val, err := s.getRequiredRow(loc)
		if err != nil {
			return ImageCheckpointV1{}, nil, err
		}
		if !bytes.Equal(val, wants[i]) {
			return ImageCheckpointV1{}, nil, s.failAt(ImageCompleteHistoryFailureControlDamageV1, historyControlFields[i], loc, errImageCompleteHistoryControl, nil)
		}
	}
	raw, err := s.getRequiredRow(historyAuthLoc)
	if err != nil {
		return ImageCheckpointV1{}, nil, err
	}
	tree, decErr := mdbx.DecodeTreeAuthorityV1(raw)
	if decErr != nil {
		return ImageCheckpointV1{}, nil, s.failAt(ImageCompleteHistoryFailureControlDamageV1, ImageCompleteHistoryFieldAuthorityV1, historyAuthLoc, decErr, nil)
	}
	return validateImageCompleteAuthorityLaw(s, tree)
}

func authorityFrontierHashBound(payloadLen uint64) uint64 {
	return 2 * max(uint64(19), min(uint64(288), payloadLen/34)*121)
}

func archiveBodyMaxHashBytes(bodyLen uint64) uint64 {
	if bodyLen < mdbx.Initial148HeaderBytes+22 {
		return 0
	}
	txBytes := bodyLen - mdbx.Initial148HeaderBytes - 1
	return 2*txBytes + 196*(txBytes/21) - 84
}

func historyHeightKey(gen, h uint64) []byte {
	return binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(make([]byte, 0, 16), gen), h)
}

func validateImageCompleteAuthorityLaw(s *imageCompleteHistorySession, tree mdbx.TreeAuthorityV1) (ImageCheckpointV1, *ImageCompleteErrorV1, error) {
	if err := s.chargeAt(historyAuthLoc, ImageCompleteHistoryBudgetV1{HashBytes: authorityFrontierHashBound(uint64(len(tree.Progress.Payload))), Comparisons: 1, Work: 1}, true); err != nil {
		return ImageCheckpointV1{}, nil, err
	}
	cp, err := validateImageCompleteStored(tree, s.in.OuterIntent)
	if err != nil {
		return ImageCheckpointV1{}, nil, s.failLaw(err)
	}
	if cp.Destination.DatabaseID != s.in.DatabaseID {
		return ImageCheckpointV1{}, nil, s.failAt(ImageCompleteHistoryFailureControlDamageV1, ImageCompleteHistoryFieldDatabaseIDV1, historyAuthLoc, errImageCompleteHistoryControl, nil)
	}
	if err := validateImageCompleteOriginal(cp, s.in.ExpectedOriginal); err != nil {
		return ImageCheckpointV1{}, nil, s.failLaw(err)
	}
	return finalizeImageCompleteTerminal(s, cp, tree.Progress.Payload)
}

func finalizeImageCompleteTerminal(s *imageCompleteHistorySession, cp ImageCheckpointV1, payload []byte) (ImageCheckpointV1, *ImageCompleteErrorV1, error) {
	_, termErr := validateImageCompleteTerminal(cp, s.in.ExpectedOriginal, s.in.TerminalSummary)
	var deferred *ImageCompleteErrorV1
	if termErr != nil && (!errors.As(termErr, &deferred) || !isDeferrableUnfinishedHistory(deferred)) {
		return ImageCheckpointV1{}, nil, s.failLaw(termErr)
	}
	if err := s.chargeAt(historyAuthLoc, ImageCompleteHistoryBudgetV1{HashBytes: uint64(len(payload)), Work: 1}, true); err != nil {
		return ImageCheckpointV1{}, nil, err
	}
	s.cpDigest = sha3.Sum256(payload)
	return cp, deferred, nil
}

func isDeferrableUnfinishedHistory(lawErr *ImageCompleteErrorV1) bool {
	return allImageChecks(lawErr.Kind == ImageCompleteFailureUnfinishedHistoryV1, lawErr.Source == ImageCompleteSourceStoredCheckpointV1, lawErr.Field == ImageCompleteFieldArchiveBodyCountV1, lawErr.Role == 0, lawErr.Cause == nil)
}

func (s *imageCompleteHistorySession) checkArchiveHistory(cp ImageCheckpointV1, q uint64) error {
	var prev ImageCompleteHeaderFactV1
	for h := uint64(0); h < q; h++ {
		fact, err := s.lookupProtectedHeader(cp, h, prev.Hash, prev.CumulativeChainwork)
		if err != nil {
			return err
		}
		if err := s.checkArchiveHeightRows(cp.Destination, fact); err != nil {
			return err
		}
		prev = fact
	}
	return s.exhaustArchivePrefixes(cp, q)
}

func (s *imageCompleteHistorySession) checkArchiveHeightRows(dest ImageDestinationV1, fact ImageCompleteHeaderFactV1) error {
	roles, gens := [2]ImageSeedRoleV1{ImageSeedRoleCurrentV1, ImageSeedRoleLagV1}, [2]uint64{dest.TargetCurrentID, dest.TargetLagID}
	for i := range roles {
		if err := s.checkArchiveIndexRow(roles[i], gens[i], fact); err != nil {
			return err
		}
	}
	for i := range roles {
		if err := s.checkArchiveOwnerRow(roles[i], gens[i], fact); err != nil {
			return err
		}
	}
	loc := ImageCompleteHistoryFailureV1{Rank: 3, Key: fact.Hash[:], Height: fact.Height, HasHeight: true, Hash: fact.Hash}
	val, err := s.getRequiredRow(loc)
	if err != nil {
		return err
	}
	if !bytes.Equal(val, fact.RawHeader[:]) {
		return s.failAt(ImageCompleteHistoryFailureSharedDamageV1, ImageCompleteHistoryFieldSharedHeaderBytesV1, loc, errImageCompleteHistoryShared, nil)
	}
	return s.checkArchiveSharedBody(fact)
}

func (s *imageCompleteHistorySession) lookupProtectedHeader(cp ImageCheckpointV1, h uint64, prevHash [32]byte, prevWork [40]byte) (ImageCompleteHeaderFactV1, error) {
	loc := ImageCompleteHistoryFailureV1{Height: h, HasHeight: true}
	if err := s.liveChargeAt(loc, ImageCompleteHistoryBudgetV1{HeaderLookups: 1, Work: 1}, true); err != nil {
		return ImageCompleteHeaderFactV1{}, err
	}
	fact, srcErr := s.in.Source.QualifiedHeaderAtV1(h)
	if srcErr != nil {
		return ImageCompleteHeaderFactV1{}, s.failAt(ImageCompleteHistoryFailureSourceRefusalV1, 0, loc, srcErr, srcErr)
	}
	loc.Hash = fact.Hash
	if err := s.liveChargeAt(loc, ImageCompleteHistoryBudgetV1{HashBytes: mdbx.Initial148HeaderBytes, Comparisons: 1, Work: 1}, true); err != nil {
		return ImageCompleteHeaderFactV1{}, err
	}
	if !validateImageCompleteProtectedHeader(cp, s.in.ExpectedOriginal, h, prevHash, prevWork, fact) {
		return ImageCompleteHeaderFactV1{}, s.failAt(ImageCompleteHistoryFailureInputContradictionV1, ImageCompleteHistoryFieldProtectedHeaderV1, loc, errors.New("contradictory protected IMAGE history header"), nil)
	}
	return fact, nil
}

func validateImageCompleteProtectedHeader(cp ImageCheckpointV1, exp ImageCompleteExpectedOriginalV1, h uint64, prevHash [32]byte, prevWork [40]byte, fact ImageCompleteHeaderFactV1) bool {
	parsed, bound := replayHeaderBind148(fact.RawHeader[:], fact.Hash)
	intent := cp.OriginalSourceIntent
	linkOK := fact.Hash == intent.Context.GenesisHash && fact.Parent == ([32]byte{})
	if h > 0 {
		linkOK = fact.Parent == prevHash && bytes.Compare(fact.CumulativeChainwork[:], prevWork[:]) > 0
	}
	pinOK := h != intent.Context.PinHeight || fact.Hash == intent.Context.PinBlockHash
	baseOK := bytes.Compare(fact.CumulativeChainwork[:], exp.BaseWork[:]) < 0
	if h == intent.Base.Height {
		baseOK = allImageChecks(fact.Hash == intent.Base.BlockHash, fact.CumulativeChainwork == exp.BaseWork, parsed.UtxoRoot == intent.Base.UTXORoot)
	}
	return allImageChecks(fact.Height == h, bound, parsed.PrevBlockHash == fact.Parent, validImageWork40(fact.CumulativeChainwork), linkOK, pinOK, baseOK)
}

func (s *imageCompleteHistorySession) checkArchiveIndexRow(role ImageSeedRoleV1, gen uint64, fact ImageCompleteHeaderFactV1) error {
	loc := ImageCompleteHistoryFailureV1{Rank: 2, Key: historyHeightKey(gen, fact.Height), Role: role, Generation: gen, Height: fact.Height, HasHeight: true, Hash: fact.Hash}
	val, err := s.getRequiredRow(loc)
	if err != nil {
		return err
	}
	for i, want := range [3][]byte{fact.Hash[:], fact.Parent[:], fact.CumulativeChainwork[:]} {
		if !bytes.Equal(val[historyIndexOff[i]:historyIndexOff[i+1]], want) {
			return s.failAt(ImageCompleteHistoryFailureIndexDamageV1, historyIndexFields[i], loc, errImageCompleteHistoryIndex, nil)
		}
	}
	return nil
}

func (s *imageCompleteHistorySession) checkArchiveOwnerRow(role ImageSeedRoleV1, gen uint64, fact ImageCompleteHeaderFactV1) error {
	loc := ImageCompleteHistoryFailureV1{Rank: 7, Key: append(binary.BigEndian.AppendUint64(make([]byte, 0, 40), gen), fact.Hash[:]...), Role: role, Generation: gen, Height: fact.Height, HasHeight: true, Hash: fact.Hash}
	val, err := s.getRequiredRow(loc)
	if err != nil {
		return err
	}
	if binary.BigEndian.Uint64(val) != fact.Height {
		return s.failAt(ImageCompleteHistoryFailureIndexDamageV1, ImageCompleteHistoryFieldInverseHeightV1, loc, errImageCompleteHistoryIndex, nil)
	}
	return nil
}

func (s *imageCompleteHistorySession) checkArchiveSharedBody(fact ImageCompleteHeaderFactV1) error {
	loc := ImageCompleteHistoryFailureV1{Rank: 4, Key: fact.Hash[:], Height: fact.Height, HasHeight: true, Hash: fact.Hash}
	if err := s.checkLiveAt(loc); err != nil {
		return err
	}
	return s.withHold(retainedBodyFrameV1, loc, func() error {
		if err := s.liveChargeAt(loc, ImageCompleteHistoryBudgetV1{BodyVisits: 1, PointReads: 1, Work: 1}, true); err != nil {
			return err
		}
		visitErr := s.in.Reader.VisitLargeImageV1(mdbx.LargeImageSelectorV1{Kind: mdbx.LargeImageBlockBodyV1, Hash: fact.Hash}, func(row mdbx.LargeImageRowV1) error { return s.inspectArchiveBodyRow(loc, fact, row) })
		if visitErr != nil && s.failure == nil {
			return s.failAt(ImageCompleteHistoryFailureNativeReadV1, 0, loc, visitErr, visitErr)
		}
		return visitErr
	})
}

func (s *imageCompleteHistorySession) inspectArchiveBodyRow(loc ImageCompleteHistoryFailureV1, fact ImageCompleteHeaderFactV1, row mdbx.LargeImageRowV1) error {
	if !row.Present() {
		return s.failAt(ImageCompleteHistoryFailureSharedDamageV1, ImageCompleteHistoryFieldMissingRowV1, loc, errImageCompleteHistoryShared, nil)
	}
	bodyLen := row.Length()
	if bodyLen < mdbx.Initial148HeaderBytes || bodyLen > mdbx.Initial148MaxBlockBytes {
		return s.failAt(ImageCompleteHistoryFailureSharedDamageV1, ImageCompleteHistoryFieldRowWidthV1, loc, errImageCompleteHistoryShared, nil)
	}
	chunks, hashCost := (bodyLen-1)/imageCompleteHistoryBodyWindowBytes+1, archiveBodyMaxHashBytes(bodyLen)
	if err := s.liveChargeAt(loc, ImageCompleteHistoryBudgetV1{PointReads: chunks, BodyBytes: bodyLen, HashBytes: hashCost, Comparisons: 1, Work: chunks}, false); err != nil {
		return err
	}
	raw := make([]byte, bodyLen)
	if err := s.readArchiveBodyWindows(loc, row, raw); err != nil {
		return err
	}
	return s.verifyArchiveBodyBytes(loc, fact, raw, hashCost)
}

func (s *imageCompleteHistorySession) readArchiveBodyWindows(loc ImageCompleteHistoryFailureV1, row mdbx.LargeImageRowV1, dst []byte) error {
	for off, bodyLen := uint64(0), uint64(len(dst)); off < bodyLen; off += imageCompleteHistoryBodyWindowBytes {
		end := min(off+imageCompleteHistoryBodyWindowBytes, bodyLen)
		if err := s.liveChargeAt(loc, ImageCompleteHistoryBudgetV1{PointReads: 1, BodyBytes: end - off, Work: 1}, true); err != nil {
			return err
		}
		if _, err := row.ReadAt(dst[off:end], off); err != nil {
			return s.failAt(ImageCompleteHistoryFailureNativeReadV1, 0, loc, err, err)
		}
	}
	return nil
}

func (s *imageCompleteHistorySession) verifyArchiveBodyBytes(loc ImageCompleteHistoryFailureV1, fact ImageCompleteHeaderFactV1, raw []byte, hashCost uint64) error {
	if err := s.chargeAt(loc, ImageCompleteHistoryBudgetV1{Comparisons: 1}, true); err != nil {
		return err
	}
	if !bytes.Equal(raw[:mdbx.Initial148HeaderBytes], fact.RawHeader[:]) {
		return s.failAt(ImageCompleteHistoryFailureSharedDamageV1, ImageCompleteHistoryFieldBodyHeaderBindingV1, loc, errImageCompleteHistoryShared, nil)
	}
	if err := s.liveChargeAt(loc, ImageCompleteHistoryBudgetV1{HashBytes: hashCost}, true); err != nil {
		return err
	}
	if err := ValidateInitial148BlockBodyCommitments(raw); err != nil {
		return s.failAt(ImageCompleteHistoryFailureSharedDamageV1, ImageCompleteHistoryFieldBodyCommitmentsV1, loc, err, nil)
	}
	return nil
}

func (s *imageCompleteHistorySession) exhaustArchivePrefixes(cp ImageCheckpointV1, q uint64) error {
	dbis, dest, lim := mdbx.TreeSchemaV1DBIs(), cp.Destination, s.in.Limits
	for _, sp := range [4]prefixSpec{
		{dbis[2], ImageSeedRoleCurrentV1, dest.TargetCurrentID, lim.IndexPageBytes, lim.IndexPageRows},
		{dbis[2], ImageSeedRoleLagV1, dest.TargetLagID, lim.IndexPageBytes, lim.IndexPageRows},
		{dbis[7], ImageSeedRoleCurrentV1, dest.TargetCurrentID, lim.OwnerPageBytes, lim.OwnerPageRows},
		{dbis[7], ImageSeedRoleLagV1, dest.TargetLagID, lim.OwnerPageBytes, lim.OwnerPageRows},
	} {
		if err := exhaustImageCompletePrefixMDBX(s, sp, func(seen uint64, row mdbx.PrefixRow) error { return s.checkExhaustRow(sp, q, seen, row) }); err != nil {
			return err
		}
	}
	return nil
}

func (s *imageCompleteHistorySession) checkExhaustRow(sp prefixSpec, q, seen uint64, row mdbx.PrefixRow) error {
	if sp.dbi.Rank == 2 {
		if seen < q {
			return nil
		}
		return s.failAt(ImageCompleteHistoryFailureIndexDamageV1, ImageCompleteHistoryFieldSurplusRowV1, ImageCompleteHistoryFailureV1{Rank: 2, Key: row.Key, Role: sp.role, Generation: sp.gen, Height: binary.BigEndian.Uint64(row.Key[8:16]), HasHeight: true, Hash: [32]byte(row.Value[:32])}, errImageCompleteHistoryIndex, nil)
	}
	rowH := binary.BigEndian.Uint64(row.Value)
	loc := ImageCompleteHistoryFailureV1{Rank: 7, Key: row.Key, Role: sp.role, Generation: sp.gen, Height: rowH, HasHeight: true, Hash: [32]byte(row.Key[8:40])}
	if seen < q && rowH < q {
		idxVal, err := s.getRequiredRow(ImageCompleteHistoryFailureV1{Rank: 2, Key: historyHeightKey(sp.gen, rowH), Role: sp.role, Generation: sp.gen, Height: rowH, HasHeight: true, Hash: loc.Hash})
		if err != nil || bytes.Equal(idxVal[:32], row.Key[8:40]) {
			return err
		}
	}
	return s.failAt(ImageCompleteHistoryFailureIndexDamageV1, ImageCompleteHistoryFieldSurplusRowV1, loc, errImageCompleteHistoryIndex, nil)
}

// exhaustImageCompletePrefixMDBX streams one 8-byte generation prefix via bounded PrefixPage calls, charging page/bytes/lookahead pulls first.
func exhaustImageCompletePrefixMDBX(s *imageCompleteHistorySession, sp prefixSpec, onRow func(uint64, mdbx.PrefixRow) error) error {
	prefix := binary.BigEndian.AppendUint64(make([]byte, 0, 8), sp.gen)
	var afterBuf [46]byte
	after, seen, pulls := []byte(nil), uint64(0), uint64(sp.maxRows)+1
	for {
		page, err := s.fetchPrefixPage(sp, prefix, after, pulls)
		if err != nil {
			return err
		}
		for _, row := range page.Rows {
			if err := s.chargeAt(ImageCompleteHistoryFailureV1{Rank: sp.dbi.Rank, Key: row.Key, Role: sp.role, Generation: sp.gen}, ImageCompleteHistoryBudgetV1{Comparisons: 1, Work: 1}, true); err != nil {
				return err
			}
			if err := onRow(seen, row); err != nil {
				return err
			}
			seen++
		}
		if page.Stop == mdbx.PrefixPageExhausted {
			return nil
		}
		after = afterBuf[:copy(afterBuf[:], page.Rows[len(page.Rows)-1].Key)]
	}
}

func (s *imageCompleteHistorySession) fetchPrefixPage(sp prefixSpec, prefix, after []byte, pulls uint64) (mdbx.PrefixPage, error) {
	loc := ImageCompleteHistoryFailureV1{Rank: sp.dbi.Rank, Key: prefix, Role: sp.role, Generation: sp.gen}
	if err := s.liveChargeAt(loc, ImageCompleteHistoryBudgetV1{RangePages: 1, CursorPulls: pulls, PageBytes: sp.maxByte, Work: pulls}, true); err != nil {
		return mdbx.PrefixPage{}, err
	}
	page, err := s.in.Reader.PrefixPage(sp.dbi, prefix, after, sp.maxRows, sp.maxByte)
	if err != nil {
		return mdbx.PrefixPage{}, s.failAt(ImageCompleteHistoryFailureNativeReadV1, 0, loc, err, err)
	}
	s.in.Grant.state.mu.Lock()
	s.in.Grant.state.observed.CompletedRows, s.in.Grant.state.observed.ObservedPulls = s.in.Grant.state.observed.CompletedRows+uint64(len(page.Rows)), s.in.Grant.state.observed.ObservedPulls+uint64(len(page.Rows))+1
	s.in.Grant.state.mu.Unlock()
	if err := s.checkLiveAt(loc); err != nil {
		return mdbx.PrefixPage{}, err
	}
	return page, nil
}

func (s *imageCompleteHistorySession) getRequiredRow(loc ImageCompleteHistoryFailureV1) ([]byte, error) {
	if err := s.liveChargeAt(loc, ImageCompleteHistoryBudgetV1{PointReads: 1, Comparisons: 1, Work: 1}, true); err != nil {
		return nil, err
	}
	val, present, err := s.in.Reader.Get(mdbx.TreeSchemaV1DBIs()[loc.Rank], loc.Key)
	if err != nil {
		return nil, s.failAt(ImageCompleteHistoryFailureNativeReadV1, 0, loc, err, err)
	}
	if !present {
		return nil, s.failAt(historyMissingKind[loc.Rank], ImageCompleteHistoryFieldMissingRowV1, loc, historyMissingCause[loc.Rank], nil)
	}
	return val, nil
}

func (s *imageCompleteHistorySession) checkContextAndDeadlineAt(loc ImageCompleteHistoryFailureV1) error {
	if err := s.ctx.Err(); err != nil {
		return s.failAt(ImageCompleteHistoryFailureCanceledV1, 0, loc, err, err)
	}
	if !s.in.Grant.state.clock().Before(s.in.Grant.state.deadline) {
		return s.failAt(ImageCompleteHistoryFailureCanceledV1, 0, loc, context.DeadlineExceeded, context.DeadlineExceeded)
	}
	if err := s.ctx.Err(); err != nil {
		return s.failAt(ImageCompleteHistoryFailureCanceledV1, 0, loc, err, err)
	}
	return nil
}

func (s *imageCompleteHistorySession) checkLiveAt(loc ImageCompleteHistoryFailureV1) error {
	if err := s.checkContextAndDeadlineAt(loc); err != nil {
		return err
	}
	if !s.in.Source.GuardCurrentV1() || s.in.Source.IncarnationV1() != s.incarnation {
		return s.failAt(ImageCompleteHistoryFailureStaleGuardV1, 0, loc, errors.New("protected IMAGE history source guard revoked"), nil)
	}
	return s.checkContextAndDeadlineAt(loc)
}

func (s *imageCompleteHistorySession) chargeAt(loc ImageCompleteHistoryFailureV1, delta ImageCompleteHistoryBudgetV1, commit bool) error {
	if kind, err := s.in.Grant.state.apply(delta, commit); err != nil {
		return s.failAt(kind, 0, loc, err, nil)
	}
	return nil
}

func (s *imageCompleteHistorySession) liveChargeAt(loc ImageCompleteHistoryFailureV1, delta ImageCompleteHistoryBudgetV1, commit bool) error {
	if err := s.checkLiveAt(loc); err != nil {
		return err
	}
	return s.chargeAt(loc, delta, commit)
}

func (s *imageCompleteHistorySession) failAt(kind ImageCompleteHistoryFailureKindV1, field ImageCompleteHistoryFieldV1, loc ImageCompleteHistoryFailureV1, cause, ret error) error {
	disp := historyFailureDisp[kind]
	var ee *mdbx.EngineError
	if kind == ImageCompleteHistoryFailureNativeReadV1 && errors.As(cause, &ee) && ee != nil && ee.Class == mdbx.EngineIntegrity {
		disp = ImageCompleteHistoryDispositionIntegrityV1
	}
	loc.Kind, loc.Disposition, loc.Localization, loc.Field, loc.Key, loc.Cause = kind, disp, historyFailureLoc[disp], field, bytes.Clone(loc.Key), cause
	s.failure = &loc
	return cmp.Or(ret, error(s.failure))
}

func (s *imageCompleteHistorySession) failLaw(err error) error {
	var lawErr *ImageCompleteErrorV1
	errors.As(err, &lawErr)
	disp := ImageCompleteHistoryDispositionIntegrityV1
	if lawErr.Kind == ImageCompleteFailureInvalidExpectedV1 || (lawErr.Kind == ImageCompleteFailureContradictionV1 && lawErr.Source == ImageCompleteSourceTerminalSummaryV1 && slices.Contains([]ImageCompleteFieldV1{ImageCompleteFieldExpectedRootV1, ImageCompleteFieldExpectedTopV1, ImageCompleteFieldAfterBaseSupplyV1}, lawErr.Field)) {
		disp = ImageCompleteHistoryDispositionLocalInvariantV1
	} else if slices.Contains([]ImageCompleteFailureKindV1{ImageCompleteFailureMissingQualificationV1, ImageCompleteFailureAlreadyCompleteV1, ImageCompleteFailureUnfinishedEntryV1}, lawErr.Kind) {
		disp = ImageCompleteHistoryDispositionRecoveryArtifactV1
	}
	s.failure = &ImageCompleteHistoryFailureV1{Kind: ImageCompleteHistoryFailureLawV1, Disposition: disp, Localization: historyFailureLoc[disp], Field: ImageCompleteHistoryFieldAuthorityV1, Key: []byte{0x02}, LawErr: lawErr, Cause: lawErr}
	return lawErr
}

func isNilInterfaceValue(x any) bool {
	v := reflect.ValueOf(x)
	return slices.Contains([]reflect.Kind{reflect.Chan, reflect.Func, reflect.Map, reflect.Pointer, reflect.Slice}, v.Kind()) && v.IsNil()
}

func validImageCompleteAttemptToken(tok any) bool {
	v := reflect.ValueOf(tok)
	return tok != nil && v.Comparable() && !v.IsZero() && v.Equal(reflect.ValueOf(tok))
}

func budgetFields(b *ImageCompleteHistoryBudgetV1) [10]*uint64 {
	return [10]*uint64{&b.PointReads, &b.RangePages, &b.CursorPulls, &b.HeaderLookups, &b.BodyVisits, &b.PageBytes, &b.BodyBytes, &b.HashBytes, &b.Comparisons, &b.Work}
}

func clonePtr[T any](p *T) *T {
	if p != nil {
		return new(*p)
	}
	return nil
}

func cloneImageCompleteSummary(s ImageCompleteTerminalSummaryV1) ImageCompleteTerminalSummaryV1 {
	s.LastKey, s.Top.Node = clonePtr(s.LastKey), clonePtr(s.Top.Node)
	s.Frontier.Levels = slices.Clone(s.Frontier.Levels[:min(len(s.Frontier.Levels), 289)])
	if s.AfterBaseSupply != nil {
		v := big.NewInt(-1)
		if s.AfterBaseSupply.Sign() >= 0 && s.AfterBaseSupply.BitLen() <= 128 {
			v.Set(s.AfterBaseSupply)
		}
		s.AfterBaseSupply = v
	}
	return s
}
