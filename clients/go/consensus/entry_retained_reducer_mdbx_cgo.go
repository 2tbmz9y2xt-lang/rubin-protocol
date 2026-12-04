//go:build cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math"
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

// EntryRetainedMetricsValuesV1 contains the logical charges and unchanged limits.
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
	entryRetainedMaxValueV1 = 65560
	entryRetainedReadSizeV1 = 65536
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
	return entryRetainedReducerV1{
		values: EntryRetainedMetricsValuesV1{Limits: limits},
		arena:  make([]byte, entryRetainedMaxValueV1),
	}
}

// releaseV1 drops temporary value and outpoint backing.
func (r *entryRetainedReducerV1) releaseV1() {
	r.arena, r.undo.outpoints, r.rawLength = nil, nil, 0
}

// entryRetainedPointOfV1 copies only the immutable identity of an event.
func entryRetainedPointOfV1(row mdbx.EntryInventoryRowV1) entryRetainedPointV1 {
	return entryRetainedPointV1{row.Generation, row.Height, row.Hash}
}

// entryRetainedGenerationKeyV1 checks membership before inspecting physical width.
func entryRetainedGenerationKeyV1(key []byte, generation uint64) bool {
	return len(key) >= 8 && len(key) <= entryRetainedMaxKeyV1 && binary.BigEndian.Uint64(key) == generation
}

// entryRetainedHeightKeyV1 matches a generation-height lookup key.
func entryRetainedHeightKeyV1(key []byte, generation, height uint64) bool {
	return len(key) == 16 && binary.BigEndian.Uint64(key) == generation && binary.BigEndian.Uint64(key[8:]) == height
}

// entryRetainedControlKeyV1 matches the tagged working or obsolete control key.
func entryRetainedControlKeyV1(key []byte, kind byte, generation uint64) bool {
	return len(key) == 9 && key[0] == kind && binary.BigEndian.Uint64(key[1:]) == generation
}

// entryRetainedUndoKeyV1 matches the manifest or entry tag and family hash.
func entryRetainedUndoKeyV1(key []byte, hash [32]byte) bool {
	manifest := len(key) == 33 && key[32] == 0
	entry := len(key) == 77 && key[32] == 1
	return (manifest || entry) && bytes.Equal(key[:32], hash[:])
}

// entryRetainedRowDomainV1 checks event discriminators and unused fields before event-specific checks.
func entryRetainedRowDomainV1(row mdbx.EntryInventoryRowV1) bool {
	artifacts := [...]uint8{0, 2, 11, 2, 11, 8, 6, 7, 7, 8, 8, 6, 7, 9, 7, 9, 3, 4, 5, 2, 6, 7, 8, 10, 11}
	roles := [...]uint8{0, 1, 1, 2, 2, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	s := row.Source
	if s == 0 || int(s) >= len(artifacts) {
		return false
	}
	domain := row.Artifact == artifacts[s] && row.Role == roles[s] && row.Generation != 0
	return domain && entryRetainedRowCountsV1(row) && entryRetainedRowTagsV1(row)
}

// entryRetainedRowCountsV1 reserves counters for their aggregate and binding events.
func entryRetainedRowCountsV1(row mdbx.EntryInventoryRowV1) bool {
	s := row.Source
	return (s == 6 || row.Count == 0) && (s == 2 || s == 4 || row.IndexCount == 0)
}

// entryRetainedRowTagsV1 reserves projection and node identity for their owning events.
func entryRetainedRowTagsV1(row mdbx.EntryInventoryRowV1) bool {
	switch row.Source {
	case 17:
		return (row.Projection == 1 || row.Projection == 3) && row.Node == (mdbx.TreeNodeIDV1{})
	case 23:
		return row.Projection == 0 && (row.Node.Kind == mdbx.TreeNodeLeafV1 || row.Node.Kind == mdbx.TreeNodeBranchV1)
	default:
		return row.Projection == 0 && row.Node == (mdbx.TreeNodeIDV1{})
	}
}

// entryRetainedRowShapeV1 validates the metadata the producer exposes with each event.
func entryRetainedRowShapeV1(row mdbx.EntryInventoryRowV1) bool {
	if !entryRetainedHeightV1(row.Source, row.Height) || !row.Present && row.Length != 0 {
		return false
	}
	switch row.Source {
	case 1, 2, 3, 4, 6, 19, 24:
		return entryRetainedControlShapeV1(row)
	case 16, 17, 18, 23:
		return row.Present && entryRetainedRawShapeV1(row)
	default:
		return entryRetainedArtifactShapeV1(row)
	}
}

// entryRetainedControlShapeV1 checks working-role and obsolete control shapes.
func entryRetainedControlShapeV1(row mdbx.EntryInventoryRowV1) bool {
	if row.Height != 0 || row.Hash != ([32]byte{}) {
		return false
	}
	switch row.Source {
	case 6:
		return row.Key == nil && !row.Present
	case 19:
		return entryRetainedControlKeyV1(row.Key, 0x10, row.Generation)
	case 24:
		return entryRetainedControlKeyV1(row.Key, 0x11, row.Generation)
	default:
		return entryRetainedWorkingControlV1(row)
	}
}

// entryRetainedWorkingControlV1 checks required counter and binding widths.
func entryRetainedWorkingControlV1(row mdbx.EntryInventoryRowV1) bool {
	if !row.Present {
		return false
	}
	if row.Source == 1 || row.Source == 3 {
		return row.Length == 16 && entryRetainedControlKeyV1(row.Key, 0x10, row.Generation)
	}
	return row.Length >= 133 && row.Length <= 328 && entryRetainedControlKeyV1(row.Key, 0x11, row.Generation)
}

// entryRetainedRawShapeV1 checks raw identities and independently projected forward keys.
func entryRetainedRawShapeV1(row mdbx.EntryInventoryRowV1) bool {
	if row.Projection == 3 {
		return row.Length == 104 && entryRetainedHeightKeyV1(row.Key, row.Generation, row.Height)
	}
	if row.Height != 0 || row.Hash != ([32]byte{}) {
		return false
	}
	if row.Source == 23 {
		g, id, err := mdbx.DecodeTreeNodeKey(row.Key)
		return err == nil && g == row.Generation && id == row.Node
	}
	return entryRetainedGenerationKeyV1(row.Key, row.Generation)
}

// entryRetainedArtifactShapeV1 checks the emitted identity and artifact shape.
func entryRetainedArtifactShapeV1(row mdbx.EntryInventoryRowV1) bool {
	switch row.Artifact {
	case 8:
		return entryRetainedUndoShapeV1(row)
	case 9:
		return row.Present && row.Length == 104 && entryRetainedHeightKeyV1(row.Key, row.Generation, row.Height)
	default:
		return bytes.Equal(row.Key, row.Hash[:]) && entryRetainedHashValueV1(row)
	}
}

// entryRetainedUndoShapeV1 admits absence only at a disposable family's manifest key.
func entryRetainedUndoShapeV1(row mdbx.EntryInventoryRowV1) bool {
	if row.Present {
		return true
	}
	return row.Source == 22 && len(row.Key) == 33 && entryRetainedUndoKeyV1(row.Key, row.Hash)
}

// entryRetainedHashValueV1 distinguishes proved and raw optional header/body widths.
func entryRetainedHashValueV1(row mdbx.EntryInventoryRowV1) bool {
	switch row.Source {
	case 11, 20:
		return row.Present && row.Length == 148
	case 21:
		return true
	default:
		return row.Present && row.Length >= 148 && row.Length <= 68000157
	}
}

// orderV1 rejects transitions before the next row can read or charge anything.
func (r *entryRetainedReducerV1) orderV1(row mdbx.EntryInventoryRowV1) bool {
	switch {
	case r.source < 4:
		return row.Source == r.source+1
	case r.undoOpen:
		return r.openUndoOrderV1(row)
	case r.sameUndoEntryV1(row):
		return true
	case row.Source <= 10:
		return row.Generation == r.values.Current.Generation && r.canonicalOrderV1(row)
	case row.Source <= 15:
		return r.captureOrderV1(row)
	default:
		return r.obsoleteOrderV1(row)
	}
}

// openUndoOrderV1 routes a subsequent canonical manifest to the open-family guard.
func (r *entryRetainedReducerV1) openUndoOrderV1(row mdbx.EntryInventoryRowV1) bool {
	if row.Source != r.source {
		return false
	}
	if entryRetainedPointOfV1(row) == r.last {
		return true
	}
	return row.Source <= 10 && row.Generation == r.last.generation &&
		len(row.Key) == 33 && r.canonicalOrderV1(row)
}

// sameUndoEntryV1 routes a late entry to the undo guard even after family closure.
func (r *entryRetainedReducerV1) sameUndoEntryV1(row mdbx.EntryInventoryRowV1) bool {
	return row.Artifact == 8 && row.Source == r.source && len(row.Key) != 33 && entryRetainedPointOfV1(row) == r.last
}

// canonicalOrderV1 requires the header aggregate before the body and undo groups.
func (r *entryRetainedReducerV1) canonicalOrderV1(row mdbx.EntryInventoryRowV1) bool {
	s := row.Source
	if r.source < 6 {
		return r.aggregateOrderV1(row)
	}
	if s < r.source {
		return false
	}
	return s != r.source || row.Height > r.last.height
}

// aggregateOrderV1 accepts the tip-down old undo prefix and the exact aggregate count.
func (r *entryRetainedReducerV1) aggregateOrderV1(row mdbx.EntryInventoryRowV1) bool {
	if row.Source == 6 {
		return row.Count != 0 && row.Count == r.values.Current.J
	}
	return row.Source == 5 && (r.source == 4 || row.Height < r.last.height)
}

// captureOrderV1 checks each captured header, body and link triple.
func (r *entryRetainedReducerV1) captureOrderV1(row mdbx.EntryInventoryRowV1) bool {
	if row.Source == 11 {
		return r.captureHeaderOrderV1(row)
	}
	if entryRetainedPointOfV1(row) != r.capture {
		return false
	}
	switch row.Source {
	case 12:
		return r.source == 11
	case 13:
		return r.source == 12
	case 14:
		return r.source == 11 && !r.captured
	default:
		return r.source == 14
	}
}

// captureHeaderOrderV1 starts a fresh triple only at an ascending member boundary.
func (r *entryRetainedReducerV1) captureHeaderOrderV1(row mdbx.EntryInventoryRowV1) bool {
	closed := r.source >= 6 && r.source <= 10 || r.source == 13 || r.source == 15
	ascending := r.capture.generation == 0 || row.Generation == r.capture.generation && row.Height > r.capture.height
	return closed && ascending
}

// obsoleteOrderV1 checks generation boundaries and the ordered raw/dependent groups.
func (r *entryRetainedReducerV1) obsoleteOrderV1(row mdbx.EntryInventoryRowV1) bool {
	if row.Source == 19 {
		return r.completeV1() && row.Generation > r.obsolete
	}
	if r.obsolete == 0 || row.Generation != r.obsolete || r.source == 24 {
		return false
	}
	if row.Source >= 20 && row.Source <= 22 {
		return r.dependentOrderV1(row)
	}
	return r.rawOrderV1(row)
}

// dependentOrderV1 admits only the proved forward identity's ordered dependents.
func (r *entryRetainedReducerV1) dependentOrderV1(row mdbx.EntryInventoryRowV1) bool {
	switch r.source {
	case 17, 20, 21:
		return entryRetainedPointOfV1(row) == r.projection && row.Source > r.source
	default:
		return false
	}
}

// rawOrderV1 keeps the key families ascending with the root last.
func (r *entryRetainedReducerV1) rawOrderV1(row mdbx.EntryInventoryRowV1) bool {
	switch row.Source {
	case 24:
		return true
	case 16, 17, 18, 23:
		return row.Source > r.rawSource ||
			row.Source == r.rawSource && bytes.Compare(row.Key, r.rawKey[:r.rawLength]) > 0
	default:
		return false
	}
}

// advanceV1 stores only bounded owned ordering state, never the callback row.
func (r *entryRetainedReducerV1) advanceV1(row mdbx.EntryInventoryRowV1) {
	r.source, r.last = row.Source, entryRetainedPointOfV1(row)
	switch row.Source {
	case 11:
		r.capture = r.last
	case 13, 15:
		r.captured = true
	case 19:
		r.obsolete, r.rawSource, r.rawLength = row.Generation, 0, 0
	case 16, 17, 18, 23:
		// The visitor can reuse row.Key on its next callback. The inline array
		// keeps the previous key in the reducer's fixed memory footprint.
		r.rawSource, r.rawLength = row.Source, copy(r.rawKey[:], row.Key)
		if row.Source == 17 {
			r.projection = entryRetainedPointV1{}
			if row.Projection == 3 {
				r.projection = r.last
			}
		}
	}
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
		if err != nil {
			return err
		}
		if !validLogicalStateResidualEnvelope(s, n) {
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

// entryRetainedBindingV1 checks working-role identity and the endpoint-dependent counters.
func entryRetainedBindingV1(role *EntryRetainedRoleMetricsV1, row mdbx.EntryInventoryRowV1, root *mdbx.RootBindingV1) bool {
	ref := root.Assurance.Import
	if row.Generation != role.Generation || ref != nil && ref.OriginalRole != role.Role {
		return false
	}
	if root.Endpoint.Kind == mdbx.TreeEndpointPreGenesisV1 {
		return role.S == 0 && role.N == 0 && row.IndexCount == 0
	}
	return row.IndexCount == root.Endpoint.Height+1 && entryRetainedTopV1(role.N, root)
}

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
	return current.OriginalDatabaseID == lag.OriginalDatabaseID &&
		current.OriginalCurrentID == lag.OriginalCurrentID &&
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

func entryRetainedUndoSpendV1(row mdbx.EntryInventoryRowV1, value []byte) bool {
	// The validated suffix ends with creation height (8 bytes) and the coinbase flag.
	created := binary.LittleEndian.Uint64(value[len(value)-9:])
	spendable := !isNonSpendableInputCovenant(binary.LittleEndian.Uint16(value[8:]))
	return created < row.Height && (row.Source == 22 ||
		spendable && (value[len(value)-1] == 0 || row.Height-created >= COINBASE_MATURITY))
}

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
	if row.Source == 16 || row.Source == 22 {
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

// classifyEntryReservationFailureV1 preserves the primitive reservation refusal.
func classifyEntryReservationFailureV1(err error) *EntryRetainedMetricsFailureV1 {
	f := &EntryRetainedMetricsFailureV1{Cause: entryRetainedCauseV1(err)}
	if mdbx.IsOperationReservationCapacity(err) {
		f.Resource = "storage_capacity"
	}
	return f
}

type entryRetainedRequestV1 struct {
	artifact, role    uint8
	point, seek, read uint8
}

// The masks select observations at the point, seek and current-row request sites.
var entryRetainedRequestsV1 = [...]entryRetainedRequestV1{
	1: {2, 1, 0b1011, 0, 1}, 2: {11, 1, 0b1011, 0, 1},
	3: {2, 2, 0b1011, 0, 1}, 4: {11, 2, 0b1011, 0, 1},
	5: {8, 1, 0b1011, 0b1001, 1},
	7: {7, 1, 0b1011, 0, 0}, 8: {7, 1, 0b1011, 0, 0},
	9: {8, 1, 0b1011, 0b1001, 1}, 10: {8, 1, 0b1011, 0b1001, 1},
	11: {6, 0, 0b1011, 0, 0}, 12: {7, 0, 0b1011, 0, 0},
	13: {9, 0, 0b1011, 0, 0}, 14: {7, 0, 0b1011, 0, 0}, 15: {9, 0, 0b1011, 0, 0},
	16: {3, 0, 0, 1, 1}, 17: {4, 0, 1, 1, 0}, 18: {5, 0, 0, 1, 0},
	19: {2, 0, 1, 0, 0}, 20: {6, 0, 0b1001, 0, 0}, 21: {7, 0, 1, 0, 0},
	22: {8, 0, 0b1001, 0b1001, 1}, 23: {10, 0, 0, 0b1001, 0}, 24: {11, 0, 1, 0, 0},
	25: {1, 0, 0b1011, 0, 0}, 26: {12, 1, 0b0011, 0, 0},
	27: {4, 1, 0b1011, 0, 0}, 28: {4, 1, 0b1001, 0, 0},
}

// entryRetainedRequestDomainV1 checks access, observation and owner before cause handling.
func entryRetainedRequestDomainV1(f *mdbx.EntryInventoryFailureV1) bool {
	if int(f.Source) >= len(entryRetainedRequestsV1) || f.Observation < 1 || f.Observation > 4 {
		return false
	}
	req := entryRetainedRequestsV1[f.Source]
	if f.Artifact != req.artifact || f.Role != req.role {
		req = entryRetainedAlternateRequestsV1[[3]uint8{f.Source, f.Artifact, f.Role}]
	}
	return req.admits(f)
}

var entryRetainedAlternateRequestsV1 = map[[3]uint8]entryRetainedRequestV1{
	{17, 5, 0}:  {point: 0b0101},
	{26, 12, 2}: {point: 0b0011},
	{27, 6, 1}:  {point: 0b1011},
	{28, 4, 2}:  {point: 0b1001},
	{28, 5, 1}:  {point: 0b1001},
	{28, 5, 2}:  {point: 0b1001},
}

// admits checks an observation only in the mask of the actual request access.
func (req entryRetainedRequestV1) admits(f *mdbx.EntryInventoryFailureV1) bool {
	mask := uint8(1 << (f.Observation - 1))
	switch f.Access {
	case 1:
		return req.point&mask != 0 && entryRetainedHeaderOwnerV1(f)
	case 2:
		return req.seek&mask != 0 && !f.ProjectedHeaderCanonical
	case 3:
		return req.read&mask != 0 && !f.ProjectedHeaderCanonical
	default:
		return false
	}
}

// entryRetainedHeaderOwnerV1 binds the projected header owner to actual header points.
func entryRetainedHeaderOwnerV1(f *mdbx.EntryInventoryFailureV1) bool {
	if f.Source != 20 {
		return !f.ProjectedHeaderCanonical
	}
	return f.Observation == 1 || f.ProjectedHeaderCanonical
}

// entryRetainedFailureKeyV1 checks the identity carried by the actual request.
func entryRetainedFailureKeyV1(f *mdbx.EntryInventoryFailureV1) bool {
	if (f.Generation == 0) != (f.Source == 25) || !entryRetainedHeightV1(f.Source, f.Height) {
		return false
	}
	if f.Access == 2 {
		return len(f.Key) <= entryRetainedMaxKeyV1 && entryRetainedFailureSeekV1(f)
	}
	if f.Prefix != nil {
		return false
	}
	if f.Source == 25 {
		return entryRetainedFailureUnlocatedV1(f) && bytes.Equal(f.Key, []byte{2})
	}
	return entryRetainedFailurePointV1(f)
}

func entryRetainedHeightV1(source uint8, height uint64) bool {
	suffix := source == 5 || source >= 11 && source <= 15
	return height <= math.MaxUint32 && (!suffix || height != 0)
}

// entryRetainedFailureUnlocatedV1 recognizes requests without a block identity.
func entryRetainedFailureUnlocatedV1(f *mdbx.EntryInventoryFailureV1) bool {
	return f.Height == 0 && f.Hash == ([32]byte{})
}

// entryRetainedFailureSeekV1 permits a reached key, an in-domain seek or the domain's end seek.
func entryRetainedFailureSeekV1(f *mdbx.EntryInventoryFailureV1) bool {
	prefix := f.Hash[:]
	var generation [8]byte
	if f.Artifact != 8 {
		if !entryRetainedFailureUnlocatedV1(f) {
			return false
		}
		binary.BigEndian.PutUint64(generation[:], f.Generation)
		prefix = generation[:]
	}
	if !bytes.Equal(f.Prefix, prefix) {
		return false
	}
	return entryRetainedFailureSeekKeyV1(f, prefix)
}

// entryRetainedFailureSeekKeyV1 checks the physical key shape for the requested artifact.
func entryRetainedFailureSeekKeyV1(f *mdbx.EntryInventoryFailureV1, prefix []byte) bool {
	inPrefix := bytes.HasPrefix(f.Key, prefix)
	switch {
	case f.Source == 16:
		return inPrefix && entryRetainedStateSeekWidthV1(f.Key)
	case f.Source == 23:
		return inPrefix && entryRetainedFailureNodeKeyV1(f)
	case f.Artifact == 8:
		return inPrefix && entryRetainedFailureUndoSeekV1(f)
	default:
		return inPrefix || entryRetainedEndSeekV1(f.Key, prefix)
	}
}

// entryRetainedStateSeekWidthV1 admits the initial seek and the successor of a canonical UTXO key.
func entryRetainedStateSeekWidthV1(key []byte) bool {
	const stateKeyWidth = 44
	return len(key) == 8 || len(key) == stateKeyWidth+1 && key[stateKeyWidth] == 0
}

// entryRetainedFailureUndoSeekV1 admits actual undo seeks and positive count or shape failures.
func entryRetainedFailureUndoSeekV1(f *mdbx.EntryInventoryFailureV1) bool {
	if f.Observation == 4 {
		return len(f.Key) != 33 || f.Key[32] != 0
	}
	if len(f.Key) == len(f.Prefix) {
		return true
	}
	last := len(f.Key) - 1
	if f.Key[last] != 0 || !entryRetainedUndoKeyV1(f.Key[:last], f.Hash) {
		return false
	}
	if last != 77 {
		return true
	}
	return f.Height != 0 && entryRetainedUndoCoordinateV1(f.Key)
}

func entryRetainedUndoCoordinateV1(key []byte) bool {
	txIndex := binary.BigEndian.Uint32(key[33:37])
	return txIndex >= 1 && txIndex < 1_545_454 && binary.BigEndian.Uint32(key[37:41]) < MAX_TX_INPUTS
}

// entryRetainedFailureNodeKeyV1 distinguishes malformed reached nodes from transient seeks.
func entryRetainedFailureNodeKeyV1(f *mdbx.EntryInventoryFailureV1) bool {
	key := f.Key
	if f.Observation == 4 {
		_, _, err := mdbx.DecodeTreeNodeKey(key)
		return err != nil
	}
	if len(key) == len(f.Prefix) {
		return true
	}
	const nodeKeyWidth = 46
	if len(key) != nodeKeyWidth+1 || key[nodeKeyWidth] != 0 {
		return false
	}
	_, _, err := mdbx.DecodeTreeNodeKey(key[:nodeKeyWidth])
	return err == nil
}

// entryRetainedEndSeekV1 recognizes the successor after a full-width terminal key.
func entryRetainedEndSeekV1(key, prefix []byte) bool {
	for i, value := range slices.Backward(prefix) {
		if value != 255 {
			return len(key) == i+1 && bytes.Equal(key[:i], prefix[:i]) && key[i] == value+1
		}
	}
	return false
}

// entryRetainedFailurePointV1 checks point and current-row key identities.
func entryRetainedFailurePointV1(f *mdbx.EntryInventoryFailureV1) bool {
	switch f.Artifact {
	case 2, 11, 12:
		return entryRetainedFailureControlV1(f)
	case 4, 5, 9:
		return entryRetainedFailureIndexV1(f)
	case 3:
		return entryRetainedFailureStateKeyV1(f)
	case 8:
		return entryRetainedUndoKeyV1(f.Key, f.Hash) && (len(f.Key) == 33 || f.Access == 3 && f.Height != 0)
	default:
		return bytes.Equal(f.Key, f.Hash[:])
	}
}

func entryRetainedFailureStateKeyV1(f *mdbx.EntryInventoryFailureV1) bool {
	return entryRetainedFailureUnlocatedV1(f) && len(f.Key) == 44 && entryRetainedGenerationKeyV1(f.Key, f.Generation)
}

// entryRetainedFailureControlV1 checks the control tag and generation context.
func entryRetainedFailureControlV1(f *mdbx.EntryInventoryFailureV1) bool {
	if !entryRetainedFailureUnlocatedV1(f) {
		return false
	}
	switch f.Artifact {
	case 2:
		return entryRetainedControlKeyV1(f.Key, 0x10, f.Generation)
	case 11:
		return entryRetainedControlKeyV1(f.Key, 0x11, f.Generation)
	default:
		return len(f.Key) == 33 && f.Key[0] == 0x12
	}
}

// entryRetainedFailureIndexV1 checks forward, reverse and link request identities.
func entryRetainedFailureIndexV1(f *mdbx.EntryInventoryFailureV1) bool {
	if f.Artifact == 5 {
		return (f.Source != 28 || f.Height == 0) && len(f.Key) == 40 &&
			entryRetainedGenerationKeyV1(f.Key, f.Generation) && bytes.Equal(f.Key[8:], f.Hash[:])
	}
	if f.Source == 27 && f.Hash != ([32]byte{}) {
		return false
	}
	return entryRetainedHeightKeyV1(f.Key, f.Generation, f.Height)
}

// classifyEntryNativeFailureV1 classifies complete request metadata without modifying it.
func classifyEntryNativeFailureV1(native *mdbx.EntryInventoryFailureV1) *EntryRetainedMetricsFailureV1 {
	f := &EntryRetainedMetricsFailureV1{Source: native}
	if !entryRetainedRequestDomainV1(native) || !entryRetainedFailureKeyV1(native) {
		f.Cause = localLogicalStateFailure("invalid ENTRY inventory failure")
		return f
	}
	switch {
	case native.Observation == 1 && retainedCauseV1(native.SourceError):
		entryRetainedTransientV1(f)
	case native.Observation != 1 && native.SourceError == nil:
		entryRetainedPositiveV1(f)
	default:
		f.Cause = localLogicalStateFailure("invalid ENTRY inventory failure cause")
	}
	return f
}

// entryRetainedTransientV1 preserves the primitive cause and applies required-owner priority.
func entryRetainedTransientV1(f *EntryRetainedMetricsFailureV1) {
	s := f.Source
	f.Cause = s.SourceError
	required := s.Source <= 10 || s.Source >= 26 || s.ProjectedHeaderCanonical
	if !required && s.Source != 25 {
		f.Resource = "branch_data"
		return
	}
	if entryRetainedEngineIntegrityV1(f.Cause) {
		f.Cause = retainedRequiredV1(f.Cause)
	} else if required {
		f.Resource = "canonical_artifact_read"
	}
}

func entryRetainedEngineIntegrityV1(err error) bool {
	var engine *mdbx.EngineError
	return errors.As(err, &engine) && engine != nil && engine.Class == mdbx.EngineIntegrity
}

// entryRetainedPositiveV1 classifies native positive absence, damage and unproven projection.
func entryRetainedPositiveV1(f *EntryRetainedMetricsFailureV1) {
	f.Cause = errors.New("ENTRY inventory artifact absent or invalid")
	switch f.Source.Source {
	case 11, 12, 14:
		tag := "body"
		if f.Source.Source == 11 {
			tag = "header"
		}
		f.Resource = "selected_damage"
		f.Damage = &EntryRetainedMetricsDamageV1{f.Source.Generation, f.Source.Height, f.Source.Hash, tag}
	case 17:
		f.Resource = "branch_data"
	case 22, 23:
		f.Resource = "storage_capacity"
	default:
		f.Cause = retainedRequiredV1(f.Cause)
	}
}
