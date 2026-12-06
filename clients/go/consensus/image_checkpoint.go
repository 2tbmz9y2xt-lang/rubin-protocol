package consensus

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"math/big"
	"slices"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

const (
	imageBaseHeightMinimum = 15120
	imageHeightMax         = uint64(0xffffffff)
	imageMaxRightEdge      = 288
)

// ImageBaseHeightV1 returns the fixed IMAGE base height b(H) =
// 720*floor((H-15120)/720) for 15120 <= H <= 0xffffffff (RUBIN_MEMPOOL_POLICY.md
// Section 6.4.1.8). Heights below 15120 have PRE_GENESIS and no downloadable
// IMAGE base, and heights above 0xffffffff leave the height domain, so both
// are refused with false.
func ImageBaseHeightV1(height uint64) (uint64, bool) {
	if height < imageBaseHeightMinimum || height > imageHeightMax {
		return 0, false
	}
	return 720 * ((height - imageBaseHeightMinimum) / 720), true
}

// ImageAfterBaseSupplyV1 returns already_generated(b+1) = sum(block_subsidy(i),
// i=1..b) for the fixed base height b, zero at b=0, in arbitrary precision
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8). The value derives solely from b
// through the BlockSubsidyBig recurrence; UTXO value sums, remote totals and
// genesis allocation never supply it.
func ImageAfterBaseSupplyV1(baseHeight uint64) *big.Int {
	total := new(big.Int)
	for height := uint64(1); height != 0 && height <= baseHeight; height++ {
		total.Add(total, new(big.Int).SetUint64(BlockSubsidyBig(height, total)))
	}
	return total
}

// ImageCheckpointStatusV1 distinguishes the two IMAGE checkpoint states.
type ImageCheckpointStatusV1 uint8

const (
	// ImageCheckpointPartialV1 is the PARTIAL construction state.
	ImageCheckpointPartialV1 ImageCheckpointStatusV1 = 1
	// ImageCheckpointCompleteV1 is the COMPLETE state with its tail cursor.
	ImageCheckpointCompleteV1 ImageCheckpointStatusV1 = 2
)

// ImageProfileV1 is the destination storage profile.
type ImageProfileV1 uint8

const (
	// ImageProfilePrunedV1 omits the archive body count.
	ImageProfilePrunedV1 ImageProfileV1 = 1
	// ImageProfileArchiveV1 carries the archive body count q.
	ImageProfileArchiveV1 ImageProfileV1 = 2
)

// ImageSourceIntentModeV1 is the operator replacement mode; only replacement
// intents carry it.
type ImageSourceIntentModeV1 uint8

const (
	// ImageSourceIntentEconomyV1 retires the OLD pair by deletion.
	ImageSourceIntentEconomyV1 ImageSourceIntentModeV1 = 1
	// ImageSourceIntentRetainedOldV1 preserves the retired OLD pair.
	ImageSourceIntentRetainedOldV1 ImageSourceIntentModeV1 = 2
)

// ImageSourceIntentV1 is the original source intent of an IMAGE construction:
// the qualified profile, target and base pinned by the frozen authentication
// context, plus the qualification evidence. Replacement carries the operator
// mode; first-install carries no mode (RUBIN_MEMPOOL_POLICY.md Section
// 6.4.1.8).
type ImageSourceIntentV1 struct {
	Replacement  bool
	OperatorMode ImageSourceIntentModeV1
	Profile      ImageProfileV1
	TargetHeight uint64
	TargetHash   [32]byte
	BaseHeight   uint64
	BaseHash     [32]byte
	Provenance   []byte
}

var errImageSourceIntent = errors.New("invalid IMAGE source intent bytes")

func encodeImageSourceIntentV1(intent ImageSourceIntentV1) ([]byte, error) {
	if !imageSourceIntentValidate(&intent) {
		return nil, errImageSourceIntent
	}
	provenanceLen := len(intent.Provenance)
	if provenanceLen > math.MaxUint32 {
		return nil, errImageSourceIntent
	}
	var replacement byte
	if intent.Replacement {
		replacement = 1
	}
	out := []byte{replacement, byte(intent.OperatorMode), byte(intent.Profile)}
	out = binary.BigEndian.AppendUint64(out, intent.TargetHeight)
	out = append(out, intent.TargetHash[:]...)
	out = binary.BigEndian.AppendUint64(out, intent.BaseHeight)
	out = append(out, intent.BaseHash[:]...)
	out = binary.BigEndian.AppendUint32(out, uint32(provenanceLen))
	out = append(out, intent.Provenance...)
	return out, nil
}

// The intent layout mirrors encodeImageSourceIntentV1: replacement, mode and
// profile bytes, target height and hash, base height and hash, then a u32
// provenance length and the provenance bytes ending the payload.
const (
	imageIntentSize      = 87
	imageIntentOffTarget = 3
	imageIntentOffBase   = 43
	imageIntentOffHash   = 51
	imageIntentOffLen    = 83
)

func decodeImageSourceIntentV1(b []byte) (ImageSourceIntentV1, error) {
	var intent ImageSourceIntentV1
	if len(b) < imageIntentSize || b[0] > 1 {
		return intent, errImageSourceIntent
	}
	intent.Replacement = b[0] == 1
	intent.OperatorMode = ImageSourceIntentModeV1(b[1])
	intent.Profile = ImageProfileV1(b[2])
	intent.TargetHeight = binary.BigEndian.Uint64(b[imageIntentOffTarget : imageIntentOffTarget+8])
	copy(intent.TargetHash[:], b[imageIntentOffTarget+8:imageIntentOffBase])
	intent.BaseHeight = binary.BigEndian.Uint64(b[imageIntentOffBase : imageIntentOffBase+8])
	copy(intent.BaseHash[:], b[imageIntentOffHash:imageIntentSize-4])
	length := int(binary.BigEndian.Uint32(b[imageIntentOffLen:]))
	if length > len(b)-imageIntentSize || imageIntentSize+length != len(b) {
		return intent, errImageSourceIntent
	}
	intent.Provenance = append([]byte(nil), b[imageIntentSize:imageIntentSize+length]...)
	if !imageSourceIntentValidate(&intent) {
		return intent, errImageSourceIntent
	}
	return intent, nil
}

func imageSourceIntentValidate(intent *ImageSourceIntentV1) bool {
	if !imageSourceIntentModeValidate(intent) {
		return false
	}
	if intent.Profile != ImageProfilePrunedV1 && intent.Profile != ImageProfileArchiveV1 {
		return false
	}
	base, ok := ImageBaseHeightV1(intent.TargetHeight)
	if !ok || base != intent.BaseHeight {
		return false
	}
	return intent.TargetHash != ([32]byte{}) && intent.BaseHash != ([32]byte{})
}

func imageSourceIntentModeValidate(intent *ImageSourceIntentV1) bool {
	// First-install carries no operator mode; replacement carries exactly one.
	if (intent.OperatorMode == 0) != !intent.Replacement ||
		(intent.Replacement && intent.OperatorMode > ImageSourceIntentRetainedOldV1) {
		return false
	}
	return true
}

// ImageRightEdgeV1 is one minimal right-edge witness step: a branch level and
// its digest (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
type ImageRightEdgeV1 struct {
	Depth uint16
	Hash  [32]byte
}

// ImageCheckpointV1 is the IMAGE construction checkpoint carried inside
// TreeProgressV1.Payload (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8). It freezes
// the authentication context, the fixed base and target, the destination
// binding, the retained original source intent and the admitted prefix
// evidence. PARTIAL carries no tail cursor; COMPLETE requires terminal
// evidence and exactly one CURRENT tail cursor at b..H with LAG fixed at b.
type ImageCheckpointV1 struct {
	Status               ImageCheckpointStatusV1
	ChainID              [32]byte
	GenesisHash          [32]byte
	CommitmentVersion    uint8
	HeaderLawVersion     uint8
	SuiteHistoryPin      [32]byte
	ReleasePin           [32]byte
	AnchorHeight         uint64
	AnchorHash           [32]byte
	MinWork              [40]byte
	TargetHeight         uint64
	TargetHash           [32]byte
	TargetWork           [40]byte
	BaseHeight           uint64
	BaseHash             [32]byte
	BaseRoot             [32]byte
	DatabaseID           [32]byte
	ActiveCurrentID      uint64
	ActiveLagID          uint64
	TargetCurrentID      uint64
	TargetLagID          uint64
	Profile              ImageProfileV1
	OriginalSourceIntent ImageSourceIntentV1
	AdmittedCount        uint64
	AdmittedBytes        uint64
	LastKey              [36]byte
	RightEdge            []ImageRightEdgeV1
	Terminal             bool
	ArchiveBodyCount     uint64
	TailHeight           uint64
	TailHash             [32]byte
}

var errImageCheckpoint = errors.New("invalid IMAGE checkpoint bytes")

// Encode returns the canonical checkpoint bytes. It refuses a checkpoint that
// fails the canonical layout, the frozen-context domain, the q domain or the
// prefix-evidence rules, so Encode and DecodeImageCheckpointV1 stay one-to-one.
func (ck ImageCheckpointV1) Encode() ([]byte, error) {
	if !imageCheckpointValidate(&ck) {
		return nil, errImageCheckpoint
	}
	intent, err := encodeImageSourceIntentV1(ck.OriginalSourceIntent)
	if err != nil {
		return nil, err
	}
	intentLen := len(intent)
	if intentLen > math.MaxUint32 {
		return nil, errImageCheckpoint
	}
	size := 432 + intentLen + 16 + 2 + 1 + 34*len(ck.RightEdge)
	if ck.AdmittedCount > 0 {
		size += 36
	}
	if ck.Profile == ImageProfileArchiveV1 {
		size += 8
	}
	if ck.Status == ImageCheckpointCompleteV1 {
		size += 40
	}
	out := make([]byte, 0, size)
	out = imageCheckpointEncodeFixedPrefix(out, ck)
	out = binary.BigEndian.AppendUint32(out, uint32(intentLen))
	out = append(out, intent...)
	out = binary.BigEndian.AppendUint64(out, ck.AdmittedCount)
	out = binary.BigEndian.AppendUint64(out, ck.AdmittedBytes)
	return imageCheckpointEncodeVariableTail(out, ck)
}

// imageCheckpointEncodeFixedPrefix appends the fixed checkpoint prefix: status,
// chain and genesis identity, law pins, the qualified anchor with its minimum
// work, the fixed target with its work, the fixed base, the destination
// binding and the profile.
func imageCheckpointEncodeFixedPrefix(out []byte, ck ImageCheckpointV1) []byte {
	out = append(out, byte(ck.Status))
	out = append(out, ck.ChainID[:]...)
	out = append(out, ck.GenesisHash[:]...)
	out = append(out, ck.CommitmentVersion, ck.HeaderLawVersion)
	out = append(out, ck.SuiteHistoryPin[:]...)
	out = append(out, ck.ReleasePin[:]...)
	out = binary.BigEndian.AppendUint64(out, ck.AnchorHeight)
	out = append(out, ck.AnchorHash[:]...)
	out = append(out, ck.MinWork[:]...)
	out = binary.BigEndian.AppendUint64(out, ck.TargetHeight)
	out = append(out, ck.TargetHash[:]...)
	out = append(out, ck.TargetWork[:]...)
	out = binary.BigEndian.AppendUint64(out, ck.BaseHeight)
	out = append(out, ck.BaseHash[:]...)
	out = append(out, ck.BaseRoot[:]...)
	out = append(out, ck.DatabaseID[:]...)
	out = binary.BigEndian.AppendUint64(out, ck.ActiveCurrentID)
	out = binary.BigEndian.AppendUint64(out, ck.ActiveLagID)
	out = binary.BigEndian.AppendUint64(out, ck.TargetCurrentID)
	out = binary.BigEndian.AppendUint64(out, ck.TargetLagID)
	out = append(out, byte(ck.Profile))
	return out
}

// imageCheckpointEncodeVariableTail appends the last key of a non-empty
// prefix, the right-edge witness, the terminal flag, the ARCHIVE body count
// and the COMPLETE tail cursor.
func imageCheckpointEncodeVariableTail(out []byte, ck ImageCheckpointV1) ([]byte, error) {
	if ck.AdmittedCount > 0 {
		out = append(out, ck.LastKey[:]...)
	}
	rightEdgeCount := len(ck.RightEdge)
	if rightEdgeCount > math.MaxUint16 {
		return nil, errImageCheckpoint
	}
	out = binary.BigEndian.AppendUint16(out, uint16(rightEdgeCount))
	for _, edge := range ck.RightEdge {
		out = binary.BigEndian.AppendUint16(out, edge.Depth)
		out = append(out, edge.Hash[:]...)
	}
	if ck.Terminal {
		out = append(out, 1)
	} else {
		out = append(out, 0)
	}
	if ck.Profile == ImageProfileArchiveV1 {
		out = binary.BigEndian.AppendUint64(out, ck.ArchiveBodyCount)
	}
	if ck.Status == ImageCheckpointCompleteV1 {
		out = binary.BigEndian.AppendUint64(out, ck.TailHeight)
		out = append(out, ck.TailHash[:]...)
	}
	return out, nil
}

// The fixed checkpoint prefix mirrors the leading appends of Encode up to the
// original source intent length field; the admitted prefix count and byte sum
// follow the variable-length intent bytes and are read through the cursor.
const (
	imageCheckpointFixedPrefixSize = 448
	imageOffStatus                 = 0
	imageOffChainID                = 1
	imageOffGenesisHash            = 33
	imageOffCommitmentVersion      = 65
	imageOffHeaderLawVersion       = 66
	imageOffSuiteHistoryPin        = 67
	imageOffReleasePin             = 99
	imageOffAnchorHeight           = 131
	imageOffAnchorHash             = 139
	imageOffMinWork                = 171
	imageOffTargetHeight           = 211
	imageOffTargetHash             = 219
	imageOffTargetWork             = 251
	imageOffBaseHeight             = 291
	imageOffBaseHash               = 299
	imageOffBaseRoot               = 331
	imageOffDatabaseID             = 363
	imageOffActiveCurrentID        = 395
	imageOffActiveLagID            = 403
	imageOffTargetCurrentID        = 411
	imageOffTargetLagID            = 419
	imageOffProfile                = 427
	imageOffIntentLength           = 428
)

// DecodeImageCheckpointV1 parses one canonical checkpoint payload. It refuses
// truncated, trailing, non-canonical or domain-invalid bytes and returns a
// fresh value sharing no byte with the input.
func DecodeImageCheckpointV1(b []byte) (ImageCheckpointV1, error) {
	ck, off, err := imageCheckpointDecodeFixedPrefix(b)
	if err != nil {
		return ck, errImageCheckpoint
	}
	r := imageCheckpointReader{b: b, off: off, ok: true}
	ck.AdmittedCount = r.u64()
	ck.AdmittedBytes = r.u64()
	if ck.AdmittedCount > 0 {
		ck.LastKey = r.key36()
	}
	count := r.u16()
	for i := uint16(0); i < count && r.ok; i++ {
		ck.RightEdge = append(ck.RightEdge, ImageRightEdgeV1{Depth: r.u16(), Hash: r.hash32()})
	}
	if !imageCheckpointDecodeSuffixEvidence(&r, &ck) {
		return ck, errImageCheckpoint
	}
	if !imageCheckpointValidate(&ck) {
		return ck, errImageCheckpoint
	}
	return ck, nil
}

// imageCheckpointDecodeFixedPrefix reads the fixed checkpoint prefix and the
// embedded original source intent; it returns the payload offset just past the
// intent bytes.
func imageCheckpointDecodeFixedPrefix(b []byte) (ImageCheckpointV1, int, error) {
	if len(b) < imageCheckpointFixedPrefixSize {
		return ImageCheckpointV1{}, 0, errImageCheckpoint
	}
	var ck ImageCheckpointV1
	ck.Status = ImageCheckpointStatusV1(b[imageOffStatus])
	copy(ck.ChainID[:], b[imageOffChainID:imageOffGenesisHash])
	copy(ck.GenesisHash[:], b[imageOffGenesisHash:imageOffCommitmentVersion])
	ck.CommitmentVersion = b[imageOffCommitmentVersion]
	ck.HeaderLawVersion = b[imageOffHeaderLawVersion]
	copy(ck.SuiteHistoryPin[:], b[imageOffSuiteHistoryPin:imageOffReleasePin])
	copy(ck.ReleasePin[:], b[imageOffReleasePin:imageOffAnchorHeight])
	ck.AnchorHeight = binary.BigEndian.Uint64(b[imageOffAnchorHeight : imageOffAnchorHeight+8])
	copy(ck.AnchorHash[:], b[imageOffAnchorHash:imageOffMinWork])
	copy(ck.MinWork[:], b[imageOffMinWork:imageOffTargetHeight])
	ck.TargetHeight = binary.BigEndian.Uint64(b[imageOffTargetHeight : imageOffTargetHeight+8])
	copy(ck.TargetHash[:], b[imageOffTargetHash:imageOffTargetWork])
	copy(ck.TargetWork[:], b[imageOffTargetWork:imageOffBaseHeight])
	ck.BaseHeight = binary.BigEndian.Uint64(b[imageOffBaseHeight : imageOffBaseHeight+8])
	copy(ck.BaseHash[:], b[imageOffBaseHash:imageOffBaseRoot])
	copy(ck.BaseRoot[:], b[imageOffBaseRoot:imageOffDatabaseID])
	copy(ck.DatabaseID[:], b[imageOffDatabaseID:imageOffActiveCurrentID])
	ck.ActiveCurrentID = binary.BigEndian.Uint64(b[imageOffActiveCurrentID:imageOffActiveLagID])
	ck.ActiveLagID = binary.BigEndian.Uint64(b[imageOffActiveLagID:imageOffTargetCurrentID])
	ck.TargetCurrentID = binary.BigEndian.Uint64(b[imageOffTargetCurrentID:imageOffTargetLagID])
	ck.TargetLagID = binary.BigEndian.Uint64(b[imageOffTargetLagID:imageOffProfile])
	ck.Profile = ImageProfileV1(b[imageOffProfile])
	intentLen := int(binary.BigEndian.Uint32(b[imageOffIntentLength:]))
	off := imageOffIntentLength + 4
	if intentLen > len(b)-off {
		return ck, off, errImageCheckpoint
	}
	intent, err := decodeImageSourceIntentV1(b[off : off+intentLen])
	if err != nil {
		return ck, off, errImageCheckpoint
	}
	ck.OriginalSourceIntent = intent
	return ck, off + intentLen, nil
}

// imageCheckpointDecodeSuffixEvidence reads the terminal flag, the ARCHIVE
// body count, the COMPLETE tail cursor and the exact-end check, latching
// failure on any malformed field or trailing byte.
func imageCheckpointDecodeSuffixEvidence(r *imageCheckpointReader, ck *ImageCheckpointV1) bool {
	terminal := r.u8()
	if terminal > 1 {
		r.ok = false
	}
	ck.Terminal = terminal == 1
	if ck.Profile == ImageProfileArchiveV1 {
		ck.ArchiveBodyCount = r.u64()
	}
	if ck.Status == ImageCheckpointCompleteV1 {
		ck.TailHeight = r.u64()
		ck.TailHash = r.hash32()
	}
	if r.off != len(r.b) {
		r.ok = false
	}
	return r.ok
}

// imageContextBindingV1 is the frozen target and base identity that the
// original source intent must agree with throughout the checkpoint.
type imageContextBindingV1 struct {
	Profile      ImageProfileV1
	TargetHeight uint64
	TargetHash   [32]byte
	BaseHeight   uint64
	BaseHash     [32]byte
}

func imageCheckpointValidate(ck *ImageCheckpointV1) bool {
	if !imageSourceIntentValidate(&ck.OriginalSourceIntent) {
		return false
	}
	return imageCheckpointStatusValidate(ck) &&
		imageCheckpointContextValidate(ck) &&
		imageCheckpointIdentityValidate(ck) &&
		imageCheckpointPrefixCountValidate(ck) &&
		imageCheckpointFrontierValidate(ck) &&
		imageCheckpointArchiveValidate(ck) &&
		imageCheckpointTailValidate(ck)
}

// imageCheckpointStatusValidate checks the checkpoint status, the frozen law
// pins and the COMPLETE terminal requirement (RUBIN_MEMPOOL_POLICY.md
// Section 6.4.1.8).
func imageCheckpointStatusValidate(ck *ImageCheckpointV1) bool {
	if ck.Status != ImageCheckpointPartialV1 && ck.Status != ImageCheckpointCompleteV1 {
		return false
	}
	if ck.CommitmentVersion != 1 || ck.HeaderLawVersion != 1 {
		return false
	}
	if ck.Status == ImageCheckpointCompleteV1 && !ck.Terminal {
		return false
	}
	return true
}

// imageCheckpointContextValidate checks the canonical work representations and
// the fixed base height against the target (RUBIN_MEMPOOL_POLICY.md Section
// 6.4.1.8).
func imageCheckpointContextValidate(ck *ImageCheckpointV1) bool {
	for _, work := range [2][40]byte{ck.MinWork, ck.TargetWork} {
		if !imageWorkCanonical(work) {
			return false
		}
	}
	if base, ok := ImageBaseHeightV1(ck.TargetHeight); !ok || base != ck.BaseHeight {
		return false
	}
	for _, identity := range [...][32]byte{ck.ChainID, ck.GenesisHash, ck.AnchorHash, ck.TargetHash, ck.BaseHash, ck.DatabaseID} {
		if identity == ([32]byte{}) {
			return false
		}
	}
	return true
}

// imageCheckpointIdentityValidate checks the nonzero distinct destination
// generation ids and the original source intent binding to the frozen target
// and base (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func imageCheckpointIdentityValidate(ck *ImageCheckpointV1) bool {
	ids := [4]uint64{ck.ActiveCurrentID, ck.ActiveLagID, ck.TargetCurrentID, ck.TargetLagID}
	for i, id := range ids {
		if id == 0 || slices.Contains(ids[:i], id) {
			return false
		}
	}
	intent := &ck.OriginalSourceIntent
	return (imageContextBindingV1{intent.Profile, intent.TargetHeight, intent.TargetHash, intent.BaseHeight, intent.BaseHash}) ==
		(imageContextBindingV1{ck.Profile, ck.TargetHeight, ck.TargetHash, ck.BaseHeight, ck.BaseHash})
}

// imageCheckpointPrefixCountValidate checks the admitted prefix count and byte
// sum against the structural bound and the terminal last-key rule
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func imageCheckpointPrefixCountValidate(ck *ImageCheckpointV1) bool {
	if ck.AdmittedCount == 0 {
		if ck.AdmittedBytes != 0 || ck.LastKey != ([36]byte{}) {
			return false
		}
	} else if ck.AdmittedCount > ck.AdmittedBytes/56 || (!ck.Terminal && ck.LastKey == imageTerminalRoutingKey()) {
		return false
	}
	return true
}

// imageCheckpointFrontierValidate checks the right-edge witness count, depths
// and terminal correspondence (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func imageCheckpointFrontierValidate(ck *ImageCheckpointV1) bool {
	if len(ck.RightEdge) > imageMaxRightEdge {
		return false
	}
	for _, edge := range ck.RightEdge {
		if edge.Depth >= imageMaxRightEdge {
			return false
		}
	}
	if ck.Terminal {
		if len(ck.RightEdge) > 0 {
			return false
		}
	} else if ck.AdmittedCount > 0 && len(ck.RightEdge) == 0 {
		return false
	}
	return true
}

// imageCheckpointArchiveValidate checks the ARCHIVE body count domain and its
// terminal-evidence requirement (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func imageCheckpointArchiveValidate(ck *ImageCheckpointV1) bool {
	if ck.Profile == ImageProfileArchiveV1 {
		if ck.ArchiveBodyCount > ck.BaseHeight+1 {
			return false
		}
		if ck.ArchiveBodyCount > 0 && !ck.Terminal {
			return false
		}
	} else if ck.ArchiveBodyCount != 0 {
		return false
	}
	return true
}

// imageCheckpointTailValidate checks the COMPLETE tail cursor range and the
// full ARCHIVE count at COMPLETE, and the absence of any tail cursor at
// PARTIAL (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func imageCheckpointTailValidate(ck *ImageCheckpointV1) bool {
	if ck.Status == ImageCheckpointCompleteV1 {
		if ck.TailHeight < ck.BaseHeight || ck.TailHeight > ck.TargetHeight ||
			(ck.Profile == ImageProfileArchiveV1 && ck.ArchiveBodyCount != ck.BaseHeight+1) {
			return false
		}
	} else if ck.TailHeight != 0 || ck.TailHash != ([32]byte{}) {
		return false
	}
	return true
}

func imageWorkCanonical(w [40]byte) bool {
	if w[0] != 0 || w[1] != 0 || w[2] != 0 {
		return false
	}
	for _, b := range w[4:] {
		if b != 0 {
			return w[3] == 0
		}
	}
	return w[3] == 1
}

// imageTerminalRoutingKey is the 36-byte maximum routing key, which has no
// successor and therefore only precedes terminal evidence.
func imageTerminalRoutingKey() [36]byte {
	var key [36]byte
	for i := range key {
		key[i] = 0xff
	}
	return key
}

type imageCheckpointReader struct {
	b   []byte
	off int
	ok  bool
}

func (r *imageCheckpointReader) take(u int) []byte {
	if r.off > len(r.b)-u {
		r.ok = false
		return make([]byte, u)
	}
	out := r.b[r.off : r.off+u]
	r.off += u
	return out
}

func (r *imageCheckpointReader) u8() uint8 {
	return r.take(1)[0]
}

func (r *imageCheckpointReader) u16() uint16 {
	return binary.BigEndian.Uint16(r.take(2))
}

func (r *imageCheckpointReader) u64() uint64 {
	return binary.BigEndian.Uint64(r.take(8))
}

func (r *imageCheckpointReader) hash32() [32]byte {
	var h [32]byte
	copy(h[:], r.take(32))
	return h
}

func (r *imageCheckpointReader) key36() [36]byte {
	var k [36]byte
	copy(k[:], r.take(36))
	return k
}

var (
	// ErrImageAuthorityMalformed refuses a malformed or missing required IMAGE
	// authority, checkpoint payload or source intent. There is no implicit
	// GENESIS_REPLAY fallback (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
	ErrImageAuthorityMalformed = errors.New("malformed IMAGE required authority")
	// ErrImageSourceIntentConflict refuses a retained source intent carrier
	// that disagrees with the checkpoint's original source intent.
	ErrImageSourceIntentConflict = errors.New("IMAGE source intent conflict")
)

// ClassifyImageAuthorityV1 classifies a decoded REPLAY/IMAGE authority for
// IMAGE prefix dispatch (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8). It returns
// nil when the authority admits IMAGE: the progress payload is a canonical
// ImageCheckpointV1 whose status agrees with the progress kind, its original
// source intent agrees with the frozen target and base, a present retained
// carrier equals the checkpoint's original source intent exactly, a missing
// carrier is legal only for a replacement intent, and the combined envelope
// fits MaxMetadataBytes through TreeAuthorityV1.Encode. Otherwise it refuses
// with ErrImageAuthorityMalformed or ErrImageSourceIntentConflict, and a
// malformed or missing required intent never falls through to GENESIS_REPLAY.
func ClassifyImageAuthorityV1(tree mdbx.TreeAuthorityV1) error {
	if tree.SourceKind != mdbx.TreeSourceImageV1 {
		return ErrImageAuthorityMalformed
	}
	checkpoint, err := DecodeImageCheckpointV1(tree.Progress.Payload)
	if err != nil {
		return ErrImageAuthorityMalformed
	}
	if (tree.Progress.Kind == mdbx.TreeProgressPartialV1) != (checkpoint.Status == ImageCheckpointPartialV1) {
		return ErrImageAuthorityMalformed
	}
	if err := imageClassifySourceIntentCarrier(tree, checkpoint); err != nil {
		return err
	}
	if _, err := tree.Encode(); err != nil {
		return ErrImageAuthorityMalformed
	}
	return nil
}

// imageClassifySourceIntentCarrier checks the retained source intent carrier:
// a missing carrier is legal only for a replacement intent, and a present
// carrier must equal the checkpoint's original source intent exactly.
func imageClassifySourceIntentCarrier(tree mdbx.TreeAuthorityV1, checkpoint ImageCheckpointV1) error {
	intent := checkpoint.OriginalSourceIntent
	if tree.SourceIntent == nil {
		if !intent.Replacement {
			return ErrImageAuthorityMalformed
		}
		return nil
	}
	if tree.SourceIntent.Kind != mdbx.TreeSourceIntentImageV1 || len(tree.SourceIntent.Payload) == 0 {
		return ErrImageAuthorityMalformed
	}
	retained, err := encodeImageSourceIntentV1(intent)
	if err != nil {
		return ErrImageAuthorityMalformed
	}
	if !bytes.Equal(tree.SourceIntent.Payload, retained) {
		return ErrImageSourceIntentConflict
	}
	return nil
}
