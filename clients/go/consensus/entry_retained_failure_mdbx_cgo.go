//go:build cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"slices"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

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
	{17, 5, 0}: {point: 0b0101}, {26, 12, 2}: {point: 0b0011}, {27, 6, 1}: {point: 0b1011},
	{28, 4, 2}: {point: 0b1001}, {28, 5, 1}: {point: 0b1001}, {28, 5, 2}: {point: 0b1001},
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

// entryRetainedHeightV1 checks uint32 height range and nonzero suffix heights.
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
	txIndex := binary.BigEndian.Uint32(f.Key[33:37])
	return txIndex >= 1 && txIndex < 1_545_454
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
		return entryRetainedUndoKeyV1(f.Key, f.Hash) && (len(f.Key) == 33 || f.Access == 3)
	default:
		return bytes.Equal(f.Key, f.Hash[:])
	}
}

// entryRetainedFailureStateKeyV1 checks the unlocated 44-byte generation-prefixed UTXO key.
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
		return (f.Source != 28 || f.Height == 0) && len(f.Key) == 40 && entryRetainedGenerationKeyV1(f.Key, f.Generation) && bytes.Equal(f.Key[8:], f.Hash[:])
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

// entryRetainedEngineIntegrityV1 reports whether err wraps a non-nil EngineIntegrity error.
func entryRetainedEngineIntegrityV1(err error) bool {
	return retainedCauseV1(err) && (entryRetainedNodeIntegrityV1(err) || entryRetainedUnwrapIntegrityV1(err))
}

// entryRetainedNodeIntegrityV1 checks the non-nil leaf error without recursive unwrap.
func entryRetainedNodeIntegrityV1(err error) bool {
	if engine, ok := any(err).(*mdbx.EngineError); ok {
		return engine.Class == mdbx.EngineIntegrity
	}
	var engine *mdbx.EngineError
	as, ok := any(err).(interface{ As(any) bool })
	return ok && as.As(&engine) && engine != nil && engine.Class == mdbx.EngineIntegrity
}

// entryRetainedUnwrapIntegrityV1 inspects wrapped and joined errors before leaf type checks.
func entryRetainedUnwrapIntegrityV1(err error) bool {
	switch x := any(err).(type) {
	case interface{ Unwrap() error }:
		return entryRetainedEngineIntegrityV1(x.Unwrap())
	case interface{ Unwrap() []error }:
		return slices.ContainsFunc(x.Unwrap(), entryRetainedEngineIntegrityV1)
	default:
		return false
	}
}

// entryRetainedDisposableCauseV1 strips internal selected-side wrappers from disposable storage errors.
func entryRetainedDisposableCauseV1(err error) error {
	if side, ok := any(err).(*selectedSideFailure); ok && side != nil && retainedCauseV1(side.cause) {
		return side.cause
	}
	return err
}

// distinctGenerationV1 rejects working-role, captured-side and non-ascending generations.
func (r *entryRetainedReducerV1) distinctGenerationV1(generation, after uint64) bool {
	return generation > after && generation != r.values.Current.Generation &&
		generation != r.values.Lag.Generation && generation != r.capture.generation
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
