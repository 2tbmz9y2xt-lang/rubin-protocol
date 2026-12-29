package consensus

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"reflect"
	"sort"
)

const (
	maxLogicalStateBytes        uint64 = 1_649_267_441_664
	minLogicalStateEntryBytes   uint64 = 56
	maxLogicalStateEntryBytes   uint64 = 65_596
	maxCreatedLogicalStateBytes uint64 = 86_545_430
	logicalStateValidTotalLimit uint64 = 1 << 59
)

// MAX_BLOCK_NET_STATE_GROWTH_BYTES is the per-block logical-state growth limit.
const MAX_BLOCK_NET_STATE_GROWTH_BYTES uint64 = 773_120

type logicalStateFailureKind uint8

const (
	logicalStateFailureUnavailable logicalStateFailureKind = iota + 1
	logicalStateFailureStoreIntegrity
	logicalStateFailureLocalInvariant
)

type logicalStateFailure struct {
	kind  logicalStateFailureKind
	cause error
}

func (f *logicalStateFailure) Error() string { return f.cause.Error() }

type logicalStateCounters struct{ bytes, entries uint64 }

type logicalStateRowReadKind uint8

const (
	logicalStateRowPresent logicalStateRowReadKind = iota + 1
	logicalStateRowAbsent
	logicalStateRowUnavailable
	logicalStateRowStoreIntegrity
	logicalStateRowLocalInvariant
)

type logicalStateRowRead struct {
	kind  logicalStateRowReadKind
	entry UtxoEntry
	cause error
}

type logicalStateCounterReadKind uint8

const (
	logicalStateCountersPresent logicalStateCounterReadKind = iota + 1
	logicalStateCountersUnavailable
	logicalStateCountersStoreIntegrity
	logicalStateCountersLocalInvariant
)

type logicalStateCounterRead struct {
	kind     logicalStateCounterReadKind
	counters logicalStateCounters
	cause    error
}

type logicalStateView interface {
	Counters() logicalStateCounterRead
	Lookup(Outpoint) logicalStateRowRead
}

type logicalStateRecordView interface {
	logicalStateView
	recordedV1(Outpoint) (length uint32, present, ok bool)
}

type logicalStatePlanRow struct {
	entry             UtxoEntry
	entryBytes        uint64
	present, recorded bool
}

type logicalTouchedState struct {
	Outpoint     Outpoint
	FinalPresent bool
	Final        UtxoEntry
}

type logicalStateDelete struct {
	Outpoint   Outpoint
	EntryBytes uint32
}

type logicalStatePut struct {
	Outpoint Outpoint
	Entry    UtxoEntry
}

type logicalStatePlan[M any] struct {
	Deletes  []logicalStateDelete
	Puts     []logicalStatePut
	Parent   logicalStateCounters
	Result   logicalStateCounters
	Metadata M
}

type logicalStateCapRegistryRow struct {
	chainID          []byte
	activationHeight uint64
}

type validatedLogicalStateCapRegistryRow struct {
	chainID          [32]byte
	activationHeight uint64
}

type validatedLogicalStateCapRegistry struct {
	rows []validatedLogicalStateCapRegistryRow
}

func validateLogicalStateCapRegistry(rawRows []logicalStateCapRegistryRow) (validatedLogicalStateCapRegistry, error) {
	var validated validatedLogicalStateCapRegistry
	validated.rows = make([]validatedLogicalStateCapRegistryRow, len(rawRows))
	for i, raw := range rawRows {
		if len(raw.chainID) != 32 || raw.activationHeight > uint64(^uint32(0)) {
			return validatedLogicalStateCapRegistry{}, fmt.Errorf("invalid logical state cap registry row %d", i)
		}
		copy(validated.rows[i].chainID[:], raw.chainID)
		validated.rows[i].activationHeight = raw.activationHeight
		if i > 0 && bytes.Compare(validated.rows[i-1].chainID[:], validated.rows[i].chainID[:]) >= 0 {
			return validatedLogicalStateCapRegistry{}, fmt.Errorf("logical state cap registry is not strictly ordered at row %d", i)
		}
	}
	return validated, nil
}

func (r validatedLogicalStateCapRegistry) active(chainID [32]byte, height uint64) bool {
	for _, row := range r.rows {
		order := bytes.Compare(row.chainID[:], chainID[:])
		if order == 0 {
			return height >= row.activationHeight
		}
		if order > 0 {
			return false
		}
	}
	return false
}

func logicalStateEntryBytes(op Outpoint, entry UtxoEntry) []byte {
	b := make([]byte, 0, 64+len(entry.CovenantData))
	b = append(b, op.Txid[:]...)
	b = AppendU32le(b, op.Vout)
	b = AppendU64le(b, entry.Value)
	b = AppendU16le(b, entry.CovenantType)
	b = AppendCompactSize(b, uint64(len(entry.CovenantData)))
	b = append(b, entry.CovenantData...)
	b = AppendU64le(b, entry.CreationHeight)
	if entry.CreatedByCoinbase {
		return append(b, 1)
	}
	return append(b, 0)
}

// buildLogicalStatePlan derives sorted effects from checked parent facts and final entries.
func buildLogicalStatePlan[M any](height uint64, view logicalStateView, touched []logicalTouchedState, metadata M) (logicalStatePlan[M], *logicalStateFailure) {
	parent, failure := readLogicalStateCounters(height, view)
	if failure != nil {
		return logicalStatePlan[M]{}, failure
	}
	ordered, failure := prepareLogicalTouchedState(touched)
	if failure != nil {
		return logicalStatePlan[M]{}, failure
	}
	work := logicalStatePlanWork{parent: parent, result: parent}
	for _, touch := range ordered {
		row, readFailure := readLogicalStatePlanRow(height, view, touch.Outpoint)
		if readFailure != nil {
			return logicalStatePlan[M]{}, readFailure
		}
		failure = work.apply(touch, row)
		if failure != nil {
			return logicalStatePlan[M]{}, failure
		}
	}
	return logicalStatePlan[M]{Deletes: work.deletes, Puts: work.puts, Parent: parent, Result: work.result, Metadata: metadata}, nil
}

func prepareLogicalTouchedState(touched []logicalTouchedState) ([]logicalTouchedState, *logicalStateFailure) {
	ordered := append([]logicalTouchedState(nil), touched...)
	sort.Slice(ordered, func(i, j int) bool { return logicalOutpointLess(ordered[i].Outpoint, ordered[j].Outpoint) })
	for i, touch := range ordered {
		if i > 0 && touch.Outpoint == ordered[i-1].Outpoint {
			return nil, localLogicalStateFailure("duplicate touched outpoint")
		}
	}
	return ordered, nil
}

func readLogicalStateCounters(height uint64, view logicalStateView) (logicalStateCounters, *logicalStateFailure) {
	if height == 0 {
		return logicalStateCounters{}, nil
	}
	if view == nil {
		return logicalStateCounters{}, localLogicalStateFailure("nil logical state view")
	}
	read := view.Counters()
	switch read.kind {
	case logicalStateCountersPresent:
		if logicalStateCountersMalformed(read, height, true) {
			return logicalStateCounters{}, &logicalStateFailure{kind: logicalStateFailureStoreIntegrity, cause: errors.New("invalid logical state counters")}
		}
		return read.counters, nil
	case logicalStateCountersUnavailable, logicalStateCountersStoreIntegrity, logicalStateCountersLocalInvariant:
		if logicalStateCountersMalformed(read, height, false) {
			return logicalStateCounters{}, localLogicalStateFailure("malformed counter read")
		}
		return logicalStateCounters{}, &logicalStateFailure{kind: logicalStateFailureKind(read.kind-logicalStateCountersUnavailable) + 1, cause: read.cause}
	default:
		return logicalStateCounters{}, localLogicalStateFailure("unknown counter read kind")
	}
}

func validLogicalStateCounterEnvelope(c logicalStateCounters, height uint64) bool {
	if c.entries == 0 {
		return c.bytes == 0
	}
	if c.entries > height*1_545_454 {
		return false
	}
	return validLogicalStateResidualEnvelope(c.bytes, c.entries) &&
		c.bytes <= height*maxCreatedLogicalStateBytes
}

func readLogicalStateRow(height uint64, view logicalStateView, op Outpoint) (UtxoEntry, bool, *logicalStateFailure) {
	if height == 0 {
		return UtxoEntry{}, false, nil
	}
	read := view.Lookup(op)
	switch read.kind {
	case logicalStateRowPresent:
		if logicalStateSuccessRowMalformed(read, true) {
			return UtxoEntry{}, false, &logicalStateFailure{kind: logicalStateFailureStoreIntegrity, cause: errors.New("invalid present logical state row")}
		}
		return read.entry, true, nil
	case logicalStateRowAbsent:
		if logicalStateSuccessRowMalformed(read, false) {
			return UtxoEntry{}, false, &logicalStateFailure{kind: logicalStateFailureStoreIntegrity, cause: errors.New("invalid absent logical state row")}
		}
		return UtxoEntry{}, false, nil
	case logicalStateRowUnavailable, logicalStateRowStoreIntegrity, logicalStateRowLocalInvariant:
		if logicalStateFailedRowMalformed(read) {
			return UtxoEntry{}, false, localLogicalStateFailure("malformed row read")
		}
		return UtxoEntry{}, false, &logicalStateFailure{kind: logicalStateFailureKind(read.kind - logicalStateRowUnavailable + 1), cause: read.cause}
	default:
		return UtxoEntry{}, false, localLogicalStateFailure("unknown row read kind")
	}
}

type logicalStatePlanWork struct {
	deletes  []logicalStateDelete
	puts     []logicalStatePut
	parent   logicalStateCounters
	result   logicalStateCounters
	oldBytes uint64
	oldCount uint64
	putBytes uint64
}

// readLogicalStatePlanRow reuses recorded lengths without requesting row values.
func readLogicalStatePlanRow(height uint64, view logicalStateView, op Outpoint) (logicalStatePlanRow, *logicalStateFailure) {
	if records, ok := view.(logicalStateRecordView); ok && height != 0 {
		if length, present, found := records.recordedV1(op); found {
			return logicalStatePlanRow{entryBytes: uint64(length), present: present, recorded: true}, nil
		}
	}
	entry, present, failure := readLogicalStateRow(height, view, op)
	return logicalStatePlanRow{entry: entry, entryBytes: logicalStateEntryLength(entry), present: present}, failure
}

// apply validates parent and final state before emitting a row's accounting effects.
func (w *logicalStatePlanWork) apply(touch logicalTouchedState, old logicalStatePlanRow) *logicalStateFailure {
	entryBytes := old.entryBytes
	if failure := logicalStateParentFailure(w, entryBytes, old.present); failure != nil {
		return failure
	}
	if failure := logicalStateFinalFailure(touch); failure != nil {
		return failure
	}
	if old.present {
		unchanged, failure := w.remove(touch, old)
		if unchanged || failure != nil {
			return failure
		}
	}
	if touch.FinalPresent {
		entryBytes := logicalStateEntryLength(touch.Final)
		if logicalStatePutOverflow(w, entryBytes) {
			return localLogicalStateFailure("derived logical state counters exceed bounds")
		}
		w.putBytes += entryBytes
		w.result.bytes += entryBytes
		w.result.entries++
		w.puts = append(w.puts, logicalStatePut{Outpoint: touch.Outpoint, Entry: cloneUtxoEntry(touch.Final)})
	}
	return nil
}

// remove accounts for a checked parent row and emits its deletion when needed.
func (w *logicalStatePlanWork) remove(touch logicalTouchedState, old logicalStatePlanRow) (bool, *logicalStateFailure) {
	if old.entryBytes > uint64(^uint32(0)) {
		return false, localLogicalStateFailure("logical state DELETE length exceeds uint32")
	}
	if old.recorded && touch.FinalPresent {
		return false, localLogicalStateFailure("recorded parent row cannot be compared with its final entry")
	}
	w.oldCount++
	w.oldBytes += old.entryBytes
	if logicalStateEntriesEqual(old.entry, touch.Final, touch.FinalPresent) {
		return true, nil
	}
	w.result.entries--
	w.result.bytes -= old.entryBytes
	w.deletes = append(w.deletes, logicalStateDelete{Outpoint: touch.Outpoint, EntryBytes: uint32(old.entryBytes)})
	return false, nil
}

type logicalStateCapResult[M any] struct {
	active bool
	plan   logicalStatePlan[M]
}

func evaluateLogicalStateCap[M any](prior *TxError, registry validatedLogicalStateCapRegistry, chainID [32]byte, height uint64, view logicalStateView, touched []logicalTouchedState, metadata M) (logicalStateCapResult[M], error) {
	if prior != nil {
		return logicalStateCapResult[M]{}, prior
	}
	active := registry.active(chainID, height)
	plan, failure := buildLogicalStatePlan(height, view, touched, metadata)
	if failure != nil {
		return logicalStateCapResult[M]{}, failure
	}
	if err := checkLogicalStateCapAndGrowth(plan.Parent.bytes, plan.Result.bytes, active); err != nil {
		return logicalStateCapResult[M]{}, err
	}
	return logicalStateCapResult[M]{active: active, plan: plan}, nil
}

// checkLogicalStateCapAndGrowth applies the active cap, then the unconditional
// growth limit, to already-proven exact totals.
func checkLogicalStateCapAndGrowth(s0, s1 uint64, capActive bool) error {
	if capActive && logicalStateCapViolated(s0, s1) {
		return txerr(BLOCK_ERR_STATE_CAP_EXCEEDED, "logical state cap exceeded")
	}
	if s1 > s0 && s1-s0 > MAX_BLOCK_NET_STATE_GROWTH_BYTES {
		return txerr(BLOCK_ERR_STATE_GROWTH_EXCEEDED, "logical state growth exceeded")
	}
	return nil
}

func logicalStateCapViolated(s0, s1 uint64) bool {
	if s0 <= maxLogicalStateBytes {
		return s1 > maxLogicalStateBytes
	}
	return s1 > s0
}

// checkCompleteMapLogicalState is the complete-map projection of the cap and
// growth law. These paths have no cap-registry input, so the cap is inactive.
func checkCompleteMapLogicalState(height uint64, parent, final map[Outpoint]UtxoEntry) error {
	s0, failure := completeMapParentLogicalStateBytes(height, parent)
	if failure != nil {
		return failure
	}
	s1, failure := completeMapFinalLogicalStateBytes(final)
	if failure != nil {
		return failure
	}
	return checkLogicalStateCapAndGrowth(s0, s1, false)
}

// completeMapParentLogicalStateBytes sums a computed parent, so it applies the
// row domain to every row, then checked accumulation, and no height envelope.
func completeMapParentLogicalStateBytes(height uint64, parent map[Outpoint]UtxoEntry) (uint64, *logicalStateFailure) {
	if height == 0 {
		return 0, nil
	}
	for _, entry := range parent {
		if logicalStateSuccessRowMalformed(logicalStateRowRead{entry: entry}, true) {
			return 0, &logicalStateFailure{kind: logicalStateFailureStoreIntegrity, cause: errors.New("invalid present logical state row")}
		}
	}
	return sumLogicalStateEntryBytes(parent)
}

func completeMapFinalLogicalStateBytes(final map[Outpoint]UtxoEntry) (uint64, *logicalStateFailure) {
	for _, entry := range final {
		if failure := logicalStateFinalFailure(logicalTouchedState{FinalPresent: true, Final: entry}); failure != nil {
			return 0, failure
		}
	}
	return sumLogicalStateEntryBytes(final)
}

func sumLogicalStateEntryBytes(rows map[Outpoint]UtxoEntry) (uint64, *logicalStateFailure) {
	var total uint64
	for _, entry := range rows {
		var failure *logicalStateFailure
		if total, failure = addLogicalStateEntryBytes(total, entry); failure != nil {
			return 0, failure
		}
	}
	return total, nil
}

// addLogicalStateEntryBytes enforces the proven valid-total bound of CSM 2.5.
func addLogicalStateEntryBytes(total uint64, entry UtxoEntry) (uint64, *logicalStateFailure) {
	n := logicalStateEntryLength(entry)
	if total >= logicalStateValidTotalLimit || n >= logicalStateValidTotalLimit-total {
		return 0, localLogicalStateFailure("derived logical state counters exceed bounds")
	}
	return total + n, nil
}

func logicalOutpointLess(a, b Outpoint) bool {
	if order := bytes.Compare(a.Txid[:], b.Txid[:]); order != 0 {
		return order < 0
	}
	return a.Vout < b.Vout
}

func logicalStateEntryLength(entry UtxoEntry) uint64 {
	return 55 + compactSizeLen(uint64(len(entry.CovenantData))) + uint64(len(entry.CovenantData))
}

// LogicalStateEntryLength returns the StateEntryBytes byte length of entry (RUBIN_CONSENSUS_STATE_MACHINE.md Section 2.5).
func LogicalStateEntryLength(entry UtxoEntry) uint64 { return logicalStateEntryLength(entry) }

func logicalStateEntryZero(entry UtxoEntry) bool {
	return entry.Value == 0 && entry.CovenantType == 0 && len(entry.CovenantData) == 0 && entry.CreationHeight == 0 && !entry.CreatedByCoinbase
}

func logicalStateEntriesEqual(a, b UtxoEntry, present bool) bool {
	return present && a.Value == b.Value && a.CovenantType == b.CovenantType && bytes.Equal(a.CovenantData, b.CovenantData) &&
		a.CreationHeight == b.CreationHeight && a.CreatedByCoinbase == b.CreatedByCoinbase
}

func localLogicalStateFailure(message string) *logicalStateFailure {
	return &logicalStateFailure{kind: logicalStateFailureLocalInvariant, cause: errors.New(message)}
}

func logicalStateCountersMalformed(r logicalStateCounterRead, h uint64, present bool) bool {
	return present && (r.cause != nil || !validLogicalStateCounterEnvelope(r.counters, h)) || !present && (r.cause == nil || r.counters != (logicalStateCounters{}))
}

func logicalStateSuccessRowMalformed(r logicalStateRowRead, present bool) bool {
	return r.cause != nil || present && len(r.entry.CovenantData) > MAX_COVENANT_DATA_PER_OUTPUT || !present && !logicalStateEntryZero(r.entry)
}

func logicalStateFailedRowMalformed(r logicalStateRowRead) bool {
	return r.cause == nil || !logicalStateEntryZero(r.entry)
}

func logicalStateFinalFailure(t logicalTouchedState) *logicalStateFailure {
	if !t.FinalPresent && !logicalStateEntryZero(t.Final) || t.FinalPresent && len(t.Final.CovenantData) > MAX_COVENANT_DATA_PER_OUTPUT {
		return localLogicalStateFailure("invalid logical state plan mutation")
	}
	return nil
}

func logicalStateParentFailure(w *logicalStatePlanWork, entryBytes uint64, present bool) *logicalStateFailure {
	if !present {
		return nil
	}
	if w.oldCount >= w.parent.entries || entryBytes > w.parent.bytes-w.oldBytes {
		return &logicalStateFailure{kind: logicalStateFailureStoreIntegrity, cause: errors.New("parent counters are insufficient for present rows")}
	}
	remainingEntries := w.parent.entries - (w.oldCount + 1)
	remainingBytes := w.parent.bytes - (w.oldBytes + entryBytes)
	if !validLogicalStateResidualEnvelope(remainingBytes, remainingEntries) {
		return &logicalStateFailure{kind: logicalStateFailureStoreIntegrity, cause: errors.New("invalid residual logical state counters")}
	}
	return nil
}

func validLogicalStateResidualEnvelope(bytes, entries uint64) bool {
	if entries == 0 {
		return bytes == 0
	}
	// Division preserves the mathematical bounds even when 65596*entries
	// exceeds uint64. The lower bound also excludes a zero byte total here.
	upperQuotient := bytes / maxLogicalStateEntryBytes
	upperOK := entries > upperQuotient || entries == upperQuotient && bytes%maxLogicalStateEntryBytes == 0
	return entries <= bytes/minLogicalStateEntryBytes && upperOK
}

func logicalStatePutOverflow(w *logicalStatePlanWork, n uint64) bool {
	return n > maxCreatedLogicalStateBytes-w.putBytes || w.result.bytes > ^uint64(0)-n || w.result.entries == ^uint64(0)
}

// CanonicalImageOrigin distinguishes the selected image from a validated final plan.
type CanonicalImageOrigin uint8

const (
	CanonicalImageCurrent CanonicalImageOrigin = 1
	CanonicalImageFinal   CanonicalImageOrigin = 2
)

// CanonicalImageImport identifies the original evidence retained for a conditional prefix.
// In CanonicalImageFacts it names their own database and generation pair (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
type CanonicalImageImport struct {
	OriginalDatabaseID               [32]byte
	OriginalCurrentID, OriginalLagID uint64
	OriginalRole                     uint8
	EvidenceID                       [32]byte
}

// CanonicalImageFacts binds the endpoint and logical totals to one generation.
type CanonicalImageFacts struct {
	Origin                           CanonicalImageOrigin
	DatabaseID, ChainID, GenesisHash [32]byte
	Generation                       uint64
	CommitmentVersion                uint8
	RootDigest                       [32]byte
	Assurance                        uint8
	Import                           *CanonicalImageImport
	Applied                          bool
	Height                           uint64
	BlockHash                        [32]byte
	CumulativeChainwork              [40]byte
	LogicalStateBytes, UTXOEntries   uint64
}

// CanonicalImageEvidence carries the image and the cap selected for its next height.
type CanonicalImageEvidence struct {
	CanonicalImageFacts
	NextHeight uint64
	CapActive  bool
	CapBytes   uint64
}

// CanonicalImageKind separates read availability, persisted integrity and local contradictions.
type CanonicalImageKind string

const (
	CanonicalImagePresent        CanonicalImageKind = "PRESENT"
	CanonicalImageUnavailable    CanonicalImageKind = "UNAVAILABLE"
	CanonicalImageStoreIntegrity CanonicalImageKind = "STORE_INTEGRITY"
	CanonicalImageLocalInvariant CanonicalImageKind = "LOCAL_INVARIANT"
)

// CanonicalImageResult carries a detached value on success or the original cause on failure.
type CanonicalImageResult struct {
	Kind  CanonicalImageKind
	Value *CanonicalImageEvidence
	Cause error
}

// CanonicalImageError identifies a refusal without an underlying read error.
type CanonicalImageError string

func (e CanonicalImageError) Error() string { return string(e) }

const (
	ImageSourceMissing    CanonicalImageError = "canonical image source missing"
	ImagePairUnavailable  CanonicalImageError = "canonical image pair unavailable"
	ImageRegistryMissing  CanonicalImageError = "canonical image registry missing"
	ImageIdentityMismatch CanonicalImageError = "canonical image identity mismatch"
	ImageCounterMismatch  CanonicalImageError = "canonical image counter mismatch"
	ImageInvalidCarrier   CanonicalImageError = "invalid canonical image carrier"
)

// CanonicalImageRegistry is the validated selection input shared with block validation.
type CanonicalImageRegistry = validatedLogicalStateCapRegistry

// available distinguishes a validated empty registry from missing configuration.
func (r *validatedLogicalStateCapRegistry) available() bool {
	return r != nil && r.rows != nil
}

// validImageGeneration leaves room for LAG and the subsequent allocation cursor.
func validImageGeneration(current uint64) bool {
	return current != 0 && current <= math.MaxUint64-2
}

// validImagePair checks the allocation order before comparing with the next generation.
func validImagePair(current, lag uint64) bool {
	return validImageGeneration(current) && lag == current+1
}

// validImageImportPair excludes the initial active roles from the original IMAGE allocation.
func validImageImportPair(current, lag uint64) bool {
	return current >= 3 && validImagePair(current, lag)
}

// validAssurance checks the closed payload shape and binds an import to this image's own pair without authenticating history.
func (f CanonicalImageFacts) validAssurance() bool {
	switch f.Assurance {
	case 1:
		return f.Import == nil
	case 2:
		ref := f.Import
		return ref != nil && ref.OriginalRole == 1 && validImageImportPair(ref.OriginalCurrentID, ref.OriginalLagID) &&
			ref.OriginalDatabaseID == f.DatabaseID && ref.OriginalCurrentID == f.Generation
	default:
		return false
	}
}

// validEndpoint checks the prefix, cumulative work and root shape for the supplied height.
func (f CanonicalImageFacts) validEndpoint() bool {
	if !f.Applied {
		return allImageChecks(f.Height == 0, f.BlockHash == ([32]byte{}),
			f.CumulativeChainwork == ([40]byte{}), f.RootDigest == imageEmptyRoot, f.Assurance == 1)
	}
	return allImageChecks(f.Height <= 0xffffffff, validImageWork40(f.CumulativeChainwork),
		possibleImageWork(f.Height, f.CumulativeChainwork), (f.UTXOEntries == 0) == (f.RootDigest == imageEmptyRoot),
		sameHashAtHeight(f.Height, 0, f.BlockHash, f.GenesisHash))
}

// evidence binds the next operand only after checking endpoint and counter bounds.
func (f CanonicalImageFacts) evidence(registry *CanonicalImageRegistry) (*CanonicalImageEvidence, error) {
	if !allImageChecks(f.DatabaseID != ([32]byte{}), validImageGeneration(f.Generation), f.CommitmentVersion == 1,
		f.ChainID != ([32]byte{}), f.GenesisHash != ([32]byte{}), f.validEndpoint(), f.validAssurance()) {
		return nil, ImageIdentityMismatch
	}
	var next uint64
	if f.Applied {
		next = f.Height + 1
	}
	if !validLogicalStateCounterEnvelope(logicalStateCounters{bytes: f.LogicalStateBytes, entries: f.UTXOEntries}, next) {
		return nil, ImageCounterMismatch
	}
	if f.Import != nil {
		ref := *f.Import
		f.Import = &ref
	}
	out := &CanonicalImageEvidence{CanonicalImageFacts: f, NextHeight: next}
	if registry.active(f.ChainID, next) {
		out.CapActive, out.CapBytes = true, maxLogicalStateBytes
	}
	return out, nil
}

// PreparedCanonicalImageEvidence selects the final image's cap without reading the current image.
func PreparedCanonicalImageEvidence(offered CanonicalImageFacts, registry *CanonicalImageRegistry) CanonicalImageResult {
	if !registry.available() {
		return CanonicalImageResult{Kind: CanonicalImageUnavailable, Cause: ImageRegistryMissing}
	}
	if offered.Origin == CanonicalImageFinal {
		if value, err := offered.evidence(registry); err == nil {
			return CanonicalImageResult{Kind: CanonicalImagePresent, Value: value}
		}
	}
	return CanonicalImageResult{Kind: CanonicalImageLocalInvariant, Cause: ImageInvalidCarrier}
}

// CheckedCurrentImage returns an independent copy only for a complete match to the selected image.
func (f CanonicalImageFacts) CheckedCurrentImage(value *CanonicalImageEvidence, registry *CanonicalImageRegistry) CanonicalImageResult {
	if value == nil {
		return CanonicalImageResult{Kind: CanonicalImageLocalInvariant, Cause: ImageInvalidCarrier}
	}
	if !registry.available() {
		return CanonicalImageResult{Kind: CanonicalImageUnavailable, Cause: ImageRegistryMissing}
	}
	if f.Origin == CanonicalImageCurrent {
		if want, err := f.evidence(registry); err == nil && reflect.DeepEqual(value, want) {
			return CanonicalImageResult{Kind: CanonicalImagePresent, Value: want}
		}
	}
	return CanonicalImageResult{Kind: CanonicalImageLocalInvariant, Cause: ImageInvalidCarrier}
}
