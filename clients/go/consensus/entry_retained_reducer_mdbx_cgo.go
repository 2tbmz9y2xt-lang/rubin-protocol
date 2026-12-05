//go:build cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math/bits"
	"slices"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

// EntryRetainedRoleMetricsV1 contains a complete working-role binding and counters.
type EntryRetainedRoleMetricsV1 struct {
	Binding       [328]byte
	Generation    uint64
	S, N, J       uint64
	BindingLength uint16
	Role          mdbx.TreeOriginalRoleV1
}

// EntryRetainedMetricsValuesV1 contains the logical charges, zero QCurrentPlus/QLagPlus at ENTRY
// (RUBIN_COMPACT_BLOCKS.md Section 10.1), and unchanged limits.
type EntryRetainedMetricsValuesV1 struct {
	Current, Lag                           EntryRetainedRoleMetricsV1
	KPair, UndoOld, QCurrentPlus, QLagPlus uint64
	Limits                                 LimitsV1
}

// EntryRetainedMetricsV1 publishes values only after a complete inventory.
type EntryRetainedMetricsV1 struct {
	values   EntryRetainedMetricsValuesV1
	complete bool
}

// ValuesV1 returns a by-value snapshot, or zero and false before completion.
func (m EntryRetainedMetricsV1) ValuesV1() (EntryRetainedMetricsValuesV1, bool) {
	return m.values, m.complete
}

// EntryRetainedMetricsDamageV1 identifies a positively damaged captured artifact.
type EntryRetainedMetricsDamageV1 struct {
	Generation, Height uint64
	Hash               [32]byte
	Artifact           string
}

// EntryRetainedMetricsFailureV1 carries classified refusal and first-request provenance.
type EntryRetainedMetricsFailureV1 struct {
	Resource string
	Damage   *EntryRetainedMetricsDamageV1
	Source   *mdbx.EntryInventoryFailureV1
	Cause    error
}

const (
	entryRetainedMaxValueV1 = 65560 // DecodeUTXOValue encoded UTXO upper bound.
	entryRetainedReadSizeV1 = 65536 // Bounded per-chunk current-row read width.
	entryRetainedMaxKeyV1   = 32742 // MDBX default-table key limit at its largest page size.
)

type entryRetainedPointV1 struct {
	generation, height uint64
	hash               [32]byte
}

// One reducer consumes one inventory visit. Each successful callback advances
// the ordering state. Only a complete visit can publish the accumulated totals.
type entryRetainedReducerV1 struct {
	values                    EntryRetainedMetricsValuesV1
	failure                   *EntryRetainedMetricsFailureV1
	arena                     []byte
	undo                      cleanupUndoHealth
	last, capture, projection entryRetainedPointV1
	obsolete                  uint64
	rawKey                    [entryRetainedMaxKeyV1]byte
	rawLength                 int
	currentFullHistory        bool
	source, rawSource         uint8
	undoOpen, captured        bool
}

// newEntryRetainedReducerV1 gives the stream one reusable current-value arena.
func newEntryRetainedReducerV1(limits LimitsV1) entryRetainedReducerV1 {
	return entryRetainedReducerV1{values: EntryRetainedMetricsValuesV1{Limits: limits}, arena: make([]byte, entryRetainedMaxValueV1)}
}

// releaseV1 drops temporary value and outpoint backing.
func (r *entryRetainedReducerV1) releaseV1() {
	r.arena, r.undo.outpoints, r.rawLength, r.source = nil, nil, 0, 0
}

// readV1 reads a single bounded value into the reusable arena.
func (r *entryRetainedReducerV1) readV1(length uint64, read func([]byte, uint64) (int, error)) ([]byte, error) {
	if read == nil {
		return nil, localLogicalStateFailure("missing ENTRY current-row read")
	}
	value := r.arena[:length]
	for offset := 0; offset < len(value); offset += entryRetainedReadSizeV1 {
		chunk := value[offset:min(offset+entryRetainedReadSizeV1, len(value))]
		n, err := read(chunk, uint64(offset))
		if err != nil {
			return nil, err
		}
		if n != len(chunk) {
			return nil, io.ErrUnexpectedEOF
		}
	}
	return value, nil
}

// stepV1 reduces one event and latches the first refusal.
func (r *entryRetainedReducerV1) stepV1(row mdbx.EntryInventoryRowV1, read func([]byte, uint64) (int, error)) error {
	if r.failure == nil {
		r.failure = r.reduceV1(row, read)
	}
	if r.failure != nil {
		return r.failure.Cause
	}
	r.advanceV1(row)
	return nil
}

// reduceV1 rejects shape/order before reading or applying the corresponding tariff.
func (r *entryRetainedReducerV1) reduceV1(row mdbx.EntryInventoryRowV1, read func([]byte, uint64) (int, error)) *EntryRetainedMetricsFailureV1 {
	if !entryRetainedRowDomainV1(row) || !entryRetainedRowShapeV1(row) {
		return entryRetainedAPIV1("invalid ENTRY inventory row")
	}
	if r.arena == nil || !r.orderV1(row) {
		return entryRetainedAPIV1("invalid ENTRY inventory order")
	}
	switch row.Source {
	case 1, 2, 3, 4, 5, 9, 10, 16, 22:
		return r.reduceReadV1(row, read)
	default:
		charge, err := entryRetainedTariffV1(row)
		return r.accumulateV1(row.Source, charge, err)
	}
}

// reduceReadV1 separates key/length defects, read errors and decoded value defects.
func (r *entryRetainedReducerV1) reduceReadV1(row mdbx.EntryInventoryRowV1, read func([]byte, uint64) (int, error)) *EntryRetainedMetricsFailureV1 {
	if err := r.readGuardV1(row); err != nil {
		return entryRetainedLocalV1(row, 2, err)
	}
	if !row.Present {
		return nil
	}
	value, err := r.readV1(row.Length, read)
	if err != nil {
		return &EntryRetainedMetricsFailureV1{Cause: entryRetainedCauseV1(err)}
	}
	charge, err := r.payloadV1(row, value)
	if err != nil {
		return entryRetainedLocalV1(row, 3, err)
	}
	return r.accumulateV1(row.Source, charge, nil)
}

// entryRetainedValueBoundV1 bounds a stored UTXO suffix.
func entryRetainedValueBoundV1(length uint64) bool {
	return length >= 20 && length <= entryRetainedMaxValueV1
}

// readGuardV1 validates physical keys and advertised widths before copying a payload.
func (r *entryRetainedReducerV1) readGuardV1(row mdbx.EntryInventoryRowV1) error {
	switch row.Source {
	case 16:
		if len(row.Key) != 44 {
			return errors.New("invalid ENTRY UTXO key width")
		}
		if !entryRetainedValueBoundV1(row.Length) {
			return errors.New("invalid ENTRY UTXO value width")
		}
	case 5, 9, 10, 22:
		return r.undoGuardV1(row)
	}
	return nil
}

// undoGuardV1 refuses malformed keys, incomplete families and invalid widths before read.
func (r *entryRetainedReducerV1) undoGuardV1(row mdbx.EntryInventoryRowV1) error {
	if !entryRetainedUndoKeyV1(row.Key, row.Hash) {
		return errors.New("invalid ENTRY undo key")
	}
	if len(row.Key) == 33 {
		if r.undoOpen || row.Present && row.Length != 33 {
			return errors.New("invalid ENTRY undo manifest")
		}
		return nil
	}
	if !r.undoOpen || !entryRetainedValueBoundV1(row.Length) {
		return errors.New("invalid ENTRY undo entry")
	}
	return nil
}

// payloadV1 dispatches the bounded current value to its logical or undo decoder.
func (r *entryRetainedReducerV1) payloadV1(row mdbx.EntryInventoryRowV1, value []byte) (uint64, error) {
	switch row.Source {
	case 1, 2, 3, 4:
		return 0, r.roleV1(row, value)
	case 16:
		return RetainedStateEntryChargeV1(value)
	default:
		return r.undoValueV1(row, value)
	}
}

// roleV1 records the counter before validating the corresponding complete binding.
func (r *entryRetainedReducerV1) roleV1(row mdbx.EntryInventoryRowV1, value []byte) error {
	role := &r.values.Current
	if row.Role == 2 {
		role = &r.values.Lag
	}
	if row.Source == 1 || row.Source == 3 {
		s, n, err := mdbx.DecodeLogicalCounterValue(value)
		if err != nil || !validLogicalStateResidualEnvelope(s, n) {
			return errors.New("invalid ENTRY logical counter envelope")
		}
		*role = EntryRetainedRoleMetricsV1{Generation: row.Generation, Role: mdbx.TreeOriginalRoleV1(row.Role), S: s, N: n}
		return nil
	}
	return r.bindingV1(role, row, value)
}

// bindingV1 copies binding bytes only after validating their endpoint and pair.
func (r *entryRetainedReducerV1) bindingV1(role *EntryRetainedRoleMetricsV1, row mdbx.EntryInventoryRowV1, value []byte) error {
	root, err := mdbx.DecodeRootBindingV1(value)
	if err != nil {
		return err
	}
	if !entryRetainedBindingV1(role, row, &root) || row.Role == 2 && !r.pairV1(role, &root) {
		return errors.New("invalid ENTRY working-role binding")
	}
	role.J, role.BindingLength = row.IndexCount, uint16(min(row.Length, uint64(len(role.Binding))))
	clear(role.Binding[:])
	copy(role.Binding[:], value)
	if row.Role == 1 {
		r.currentFullHistory = root.Assurance.Kind == mdbx.TreeAssuranceFullHistoryV1
	}
	return nil
}

// roleOrderV1 keeps each working role's binding on its counter's generation.
func (r *entryRetainedReducerV1) roleOrderV1(row mdbx.EntryInventoryRowV1) bool {
	return row.Source == r.source+1 && (row.Source&1 == 1 || row.Generation == r.last.generation)
}

// entryRetainedBindingV1 checks working-role identity and the endpoint-dependent counters.
func entryRetainedBindingV1(role *EntryRetainedRoleMetricsV1, row mdbx.EntryInventoryRowV1, root *mdbx.RootBindingV1) bool {
	if ref := root.Assurance.Import; ref != nil && ref.OriginalRole != role.Role {
		return false
	}
	if root.Endpoint.Kind == mdbx.TreeEndpointPreGenesisV1 {
		return role.S == 0 && role.N == 0 && row.IndexCount == 0
	}
	return row.IndexCount == root.Endpoint.Height+1 && entryRetainedTopV1(role.N, root)
}

// entryRetainedTopV1 validates endpoint genesis identity and top-node cardinality.
func entryRetainedTopV1(count uint64, root *mdbx.RootBindingV1) bool {
	if root.Endpoint.Height == 0 && root.Endpoint.BlockHash != root.GenesisHash {
		return false
	}
	switch count {
	case 0:
		return root.Top.Kind == mdbx.TreeTopEmptyV1 && root.RootDigest == canonicalUTXORoot(nil)
	case 1:
		return root.Top.Kind == mdbx.TreeTopLeafV1
	default:
		// All routing keys under the top branch share its prefix.
		return root.Top.Kind == mdbx.TreeTopBranchV1 && bits.Len64(count-1) <= 288-int(root.Top.Node.Depth)
	}
}

// pairV1 compares origins and shared import provenance without retaining decoded objects.
func (r *entryRetainedReducerV1) pairV1(role *EntryRetainedRoleMetricsV1, lag *mdbx.RootBindingV1) bool {
	currentRole := &r.values.Current
	current, err := mdbx.DecodeRootBindingV1(currentRole.Binding[:currentRole.BindingLength])
	if err != nil || currentRole.Generation == role.Generation {
		return false
	}
	sameOrigin := current.DatabaseID == lag.DatabaseID && current.ChainID == lag.ChainID && current.GenesisHash == lag.GenesisHash
	return sameOrigin && entryRetainedImportsV1(current.Assurance.Import, lag.Assurance.Import)
}

// entryRetainedImportsV1 requires shared provenance when both roles are imported.
func entryRetainedImportsV1(current, lag *mdbx.TreeImportReferenceV1) bool {
	if current == nil || lag == nil {
		return true
	}
	return current.OriginalDatabaseID == lag.OriginalDatabaseID && current.OriginalCurrentID == lag.OriginalCurrentID &&
		current.OriginalLagID == lag.OriginalLagID && current.EvidenceID == lag.EvidenceID
}

// undoValueV1 checks increasing coordinates and closes a complete family in its final callback.
func (r *entryRetainedReducerV1) undoValueV1(row mdbx.EntryInventoryRowV1, value []byte) (uint64, error) {
	if len(row.Key) == 33 {
		if !entryRetainedManifestV1(row.Height, value) {
			return 0, errors.New("invalid ENTRY undo manifest")
		}
		r.undo.height = row.Height
	} else if len(r.undo.outpoints) != 0 && bytes.Compare(row.Key[33:41], r.undo.previous[:]) <= 0 {
		return 0, errors.New("invalid ENTRY undo coordinate order")
	}
	if err := r.undo.row(row.Key, value); err != nil {
		return 0, err
	}
	if err := r.closeUndoV1(); err != nil || len(row.Key) == 33 {
		return 0, err
	}
	return r.undoEntryChargeV1(row, value)
}

// undoEntryChargeV1 validates undo coordinates and returns the spent-entry charge.
func (r *entryRetainedReducerV1) undoEntryChargeV1(row mdbx.EntryInventoryRowV1, value []byte) (uint64, error) {
	if binary.BigEndian.Uint32(row.Key[37:41]) >= MAX_TX_INPUTS {
		return 0, errors.New("invalid ENTRY undo input index")
	}
	// Only full-history canonical undo proves the creating transaction satisfied the output-count limit.
	if row.Source != 22 && r.currentFullHistory && binary.BigEndian.Uint32(row.Key[73:77]) >= MAX_TX_OUTPUTS {
		return 0, errors.New("invalid ENTRY undo output index")
	}
	charge, err := RetainedStateEntryChargeV1(value)
	if err == nil && !entryRetainedUndoSpendV1(row, value) {
		return 0, errors.New("invalid ENTRY undo spent output")
	}
	return charge, err
}

// entryRetainedUndoSpendV1 checks creation height, spendability and coinbase maturity.
func entryRetainedUndoSpendV1(row mdbx.EntryInventoryRowV1, value []byte) bool {
	// The validated suffix ends with creation height (8 bytes) and the coinbase flag.
	created := binary.LittleEndian.Uint64(value[len(value)-9:])
	spendable := !isNonSpendableInputCovenant(binary.LittleEndian.Uint16(value[8:]))
	return created < row.Height && (row.Source == 22 ||
		spendable && (value[len(value)-1] == 0 || row.Height-created >= COINBASE_MATURITY))
}

// entryRetainedManifestV1 validates manifest version, tx count and spent-input bounds.
func entryRetainedManifestV1(height uint64, value []byte) bool {
	// Bound pre-block spends by the non-coinbase input count before allocating the outpoint vector.
	tx := uint64(binary.BigEndian.Uint32(value[25:29]))
	spent := uint64(binary.BigEndian.Uint32(value[29:33]))
	if value[0] != 1 || tx == 0 || spent > (tx-1)*MAX_TX_INPUTS {
		return false
	}
	return height != 0 || tx == 1 && [16]byte(value[9:25]) == ([16]byte{})
}

// closeUndoV1 checks outpoint distinctness and frees the vector at the closing entry.
func (r *entryRetainedReducerV1) closeUndoV1() error {
	outpoints := r.undo.outpoints
	r.undoOpen = len(outpoints) < cap(outpoints)
	if r.undoOpen {
		return nil
	}
	slices.SortFunc(outpoints, func(a, b [36]byte) int { return bytes.Compare(a[:], b[:]) })
	for i := 1; i < len(outpoints); i++ {
		if outpoints[i-1] == outpoints[i] {
			return errors.New("duplicate ENTRY undo outpoint")
		}
	}
	r.undo.outpoints = nil
	return nil
}

// entryRetainedHeadersV1 charges the checked canonical header aggregate.
func entryRetainedHeadersV1(count uint64) (uint64, error) {
	high, charge := bits.Mul64(count, RetainedHeaderChargeV1)
	if high != 0 {
		return 0, errRetainedArithmetic
	}
	return charge, nil
}

// entryRetainedTariffV1 charges only the established physical identity or observed length.
func entryRetainedTariffV1(row mdbx.EntryInventoryRowV1) (uint64, error) {
	switch row.Source {
	case 6:
		return entryRetainedHeadersV1(row.Count)
	case 7, 8, 12, 14, 21:
		return row.Length, nil
	case 11, 20:
		return RetainedHeaderChargeV1, nil
	case 17:
		return RetainedIndexChargeV1, nil
	case 23:
		return RetainedNodeChargeV1(row.Node.Kind)
	case 24:
		if row.Present {
			return RetainedRootChargeV1, nil
		}
	}
	return 0, nil
}

// accumulateV1 commits both totals only if both additions fit.
func (r *entryRetainedReducerV1) accumulateV1(source uint8, charge uint64, err error) *EntryRetainedMetricsFailureV1 {
	pair, carry := bits.Add64(r.values.KPair, charge, 0)
	undo := r.values.UndoOld
	if source == 5 {
		var overflow uint64
		undo, overflow = bits.Add64(undo, charge, 0)
		carry |= overflow
	}
	if err != nil || carry != 0 {
		return &EntryRetainedMetricsFailureV1{Resource: "storage_capacity", Cause: errRetainedArithmetic}
	}
	r.values.KPair, r.values.UndoOld = pair, undo
	return nil
}

// entryRetainedCauseV1 normalizes absent concrete causes without calling their methods.
func entryRetainedCauseV1(err error) error {
	if retainedCauseV1(err) {
		return err
	}
	return localLogicalStateFailure("invalid ENTRY inventory cause")
}

func entryRetainedAPIV1(message string) *EntryRetainedMetricsFailureV1 {
	return &EntryRetainedMetricsFailureV1{Cause: localLogicalStateFailure(message)}
}

// entryRetainedLocalV1 owns the failing key and reports the reached guard or decoder.
func entryRetainedLocalV1(row mdbx.EntryInventoryRowV1, access uint8, err error) *EntryRetainedMetricsFailureV1 {
	source := &mdbx.EntryInventoryFailureV1{
		Source: row.Source, Artifact: row.Artifact, Role: row.Role, Access: access, Observation: 4,
		Generation: row.Generation, Height: row.Height, Hash: row.Hash, Key: bytes.Clone(row.Key),
	}
	if row.Source == 16 && access == 2 {
		source.Prefix = source.Key[:8]
	}
	if row.Source == 22 {
		return &EntryRetainedMetricsFailureV1{Resource: "storage_capacity", Source: source, Cause: entryRetainedDisposableCauseV1(err)}
	}
	if row.Source == 16 {
		return &EntryRetainedMetricsFailureV1{Resource: "storage_capacity", Source: source, Cause: err}
	}
	return &EntryRetainedMetricsFailureV1{Source: source, Cause: retainedRequiredV1(err)}
}

// finalizeV1 checks for a native failure first because a missing
// artifact can stop the visit with a failure record and a nil visit error.
func (r *entryRetainedReducerV1) finalizeV1(native *mdbx.EntryInventoryFailureV1, visitErr error) (EntryRetainedMetricsV1, *EntryRetainedMetricsFailureV1, error) {
	defer r.releaseV1()
	switch {
	case native != nil:
		return EntryRetainedMetricsV1{}, classifyEntryNativeFailureV1(native), visitErr
	case r.failure != nil:
		return EntryRetainedMetricsV1{}, r.failure, visitErr
	case visitErr != nil:
		return EntryRetainedMetricsV1{}, &EntryRetainedMetricsFailureV1{Cause: entryRetainedCauseV1(visitErr)}, visitErr
	case r.completeV1():
		return EntryRetainedMetricsV1{values: r.values, complete: true}, nil, nil
	default:
		return EntryRetainedMetricsV1{}, entryRetainedAPIV1("incomplete ENTRY inventory"), nil
	}
}

// completeV1 requires a closed captured triple and any opened obsolete generation to end.
func (r *entryRetainedReducerV1) completeV1() bool {
	return !r.undoOpen && (r.source == 13 || r.source == 24)
}
