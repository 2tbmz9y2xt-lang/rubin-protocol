//go:build cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"bytes"
	"encoding/binary"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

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
		return len(row.Key) <= entryRetainedMaxKeyV1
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
		return r.roleOrderV1(row)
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
	if !row.Present || row.Source != r.source {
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

// canonicalOrderV1 requires canonical heights below Current.J and the header aggregate first.
func (r *entryRetainedReducerV1) canonicalOrderV1(row mdbx.EntryInventoryRowV1) bool {
	if row.Height >= r.values.Current.J {
		return false
	}
	if r.source < 6 {
		return r.aggregateOrderV1(row)
	}
	return row.Source > r.source || row.Source == r.source && row.Height > r.last.height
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
	ascending := r.capture.generation == 0 && r.distinctGenerationV1(row.Generation, 0) ||
		row.Generation == r.capture.generation && row.Height > r.capture.height
	return closed && ascending
}

// obsoleteOrderV1 checks generation boundaries and the ordered raw/dependent groups.
func (r *entryRetainedReducerV1) obsoleteOrderV1(row mdbx.EntryInventoryRowV1) bool {
	if row.Source == 19 {
		return r.completeV1() && r.distinctGenerationV1(row.Generation, r.obsolete)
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
	if row.Source == 24 {
		return true
	}
	return row.Source > r.rawSource ||
		row.Source == r.rawSource && bytes.Compare(row.Key, r.rawKey[:r.rawLength]) > 0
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
