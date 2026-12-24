package consensus

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"math"
	"math/big"
	"reflect"
	"slices"
	"sync/atomic"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/imageorigin"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

const (
	// ImageMinBaseTipHeightV1 is the minimum tip height supporting a downloadable IMAGE base (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
	ImageMinBaseTipHeightV1                                                                                                  uint64 = MIN_DA_RETENTION_BLOCKS
	imageBaseStepBlocks, imageSupplyStride, imageSupplyTailStart, imageSupplyTailStartAG                                     uint64 = 720, 262144, 5_771_107, 4_880_049_936_696_791
	imageSourceIntentEncodedLen, imageFrontierLevelBytes, imageRightEdgeBytes, imageTailCursorBytes, imageCheckpointMinBytes int    = imageorigin.IntentBytes, 72, 34, 40, 619
)

var (
	imageZero36            [36]byte
	intent32Offsets        = [6]int{imageorigin.IntentDatabaseOffset, 104, 136, 176, 400, 432}
	imageSupplyCheckpoints = [23]uint64{
		0, 1083876617751836, 1928000475782431, 2585404719057033, 3097391597480055, 3496127331785242, 3806662996882005, 4048508387200494, 4236857744109832, 4383544353275380, 4497783985741073, 4586753890357208,
		4656043713482160, 4710006675557896, 4752033067669314, 4784763250853628, 4810253540108655, 4830105394974811, 4845566033246903, 4857606789004648, 4866984137899891, 4874287223691594, 4879974871947317,
	}
	errImageBaseHeightDomain   = errors.New("tip height outside IMAGE base domain")
	errImageSupplyHeightDomain = errors.New("base height exceeds u32 domain")
	errImageIntentInvalid      = errors.New("invalid IMAGE source intent")
	errImageCheckpointInvalid  = errors.New("invalid IMAGE checkpoint")
	errImageCodecTruncated     = errors.New("truncated IMAGE payload")
	errImageEnvelopeInvalid    = errors.New("invalid IMAGE authority envelope")
	errImageSessionInvalid     = errors.New("invalid IMAGE prefix session")
	errImageSessionMintRefused = errors.New("IMAGE prefix session mint requires clean CommitTruthNew")
)

const (
	// ImageLagAuthenticatedSeedAndPrefixV1 binds both roles from the same authenticated COMPLETE base (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
	ImageLagAuthenticatedSeedAndPrefixV1 ImageLagDispositionV1 = 1

	ImageReplacementNoneV1        ImageReplacementModeV1 = 0
	ImageReplacementEconomyV1     ImageReplacementModeV1 = 1
	ImageReplacementRetainedOldV1 ImageReplacementModeV1 = 2

	ImageSourceRouteInvalidAuthorityV1 ImageSourceRouteV1 = iota + 1
	ImageSourceRouteMissingIntentV1
	ImageSourceRouteOrdinaryGenesisReplayV1
	ImageSourceRouteImageReplayV1
	ImageSourceRouteRetainedImageRecoveryV1
	ImageSourceRouteNonRecoveryV1
)

type (
	// ImageLagDispositionV1 identifies the required LAG source disposition for IMAGE recovery.
	ImageLagDispositionV1 uint8
	// ImageReplacementModeV1 identifies the operator replacement mode carried in a replacement source intent.
	ImageReplacementModeV1 uint8
	// ImageSourceRouteV1 classifies the persisted recovery source authority without GENESIS_REPLAY fallthrough.
	ImageSourceRouteV1 uint8
	// ImageContextV1 freezes the immutable chain, law, release, and anchor-pin inputs for an IMAGE choice.
	ImageContextV1 struct {
		CommitmentVersion                                    uint8
		HeaderBytes                                          uint16
		ChainID, GenesisHash, LawPinDigest, ReleasePinDigest [32]byte
		PinHeight                                            uint64
		PinBlockHash                                         [32]byte
		MinChainWork                                         [40]byte
	}
	// ImageBaseV1 identifies the fixed base height, block hash, and canonical UTXO root of an IMAGE import.
	ImageBaseV1 struct {
		Height              uint64
		BlockHash, UTXORoot [32]byte
	}
	// ImageDestinationV1 identifies the destination database and the four distinct nonzero role generation IDs.
	ImageDestinationV1 struct {
		DatabaseID                                                 [32]byte
		ActiveCurrentID, ActiveLagID, TargetCurrentID, TargetLagID uint64
	}
	// ImageTailCursorV1 records the COMPLETE IMAGE CURRENT tail block height and hash within b..H.
	ImageTailCursorV1 struct {
		Height    uint64
		BlockHash [32]byte
	}
	// ImageFrontierLevelV1 records one unfinished zero-side branch subtree along the streaming right spine.
	ImageFrontierLevelV1 struct {
		Depth uint16
		Zero  mdbx.TreeChildV1
	}
	// ImageFrontierStateV1 captures the bounded streaming canonical tree frontier snapshot in a checkpoint.
	ImageFrontierStateV1 struct {
		LeafDigest [32]byte
		Levels     []ImageFrontierLevelV1
	}
	// ImageSourceIntentV1 encodes the frozen IMAGE source choice carried in mdbx.TreeSourceIntentV1.Payload.
	ImageSourceIntentV1 struct {
		Version         uint8
		Replacement     bool
		ReplacementMode ImageReplacementModeV1
		Profile         mdbx.StorageProfileV1
		LagDisposition  ImageLagDispositionV1
		DatabaseID      [32]byte
		Context         ImageContextV1
		Target          mdbx.RecoveryTargetV1
		Base            ImageBaseV1
	}
	// ImageCheckpointV1 encodes the durable PARTIAL or COMPLETE IMAGE progress inside mdbx.TreeProgressV1.Payload.
	ImageCheckpointV1 struct {
		Version                  uint8
		Status                   mdbx.TreeProgressKindV1
		OriginalSourceIntent     ImageSourceIntentV1
		Destination              ImageDestinationV1
		EntryCount, LogicalBytes uint64
		LastKey                  *[36]byte
		Frontier                 ImageFrontierStateV1
		RightEdge                []UTXOImageEdge
		Terminal                 bool
		ArchiveBodyCount         *uint64
		TailCursor               *ImageTailCursorV1
	}
	// ImageSourceClassificationV1 holds the source route decision and decoded IMAGE payloads when present.
	ImageSourceClassificationV1 struct {
		Route      ImageSourceRouteV1
		Checkpoint *ImageCheckpointV1
		Intent     *ImageSourceIntentV1
	}
)

// ImageBaseHeightV1 returns b(H) = 720*floor((H-15120)/720) strictly for 15120 <= H <= 0xffffffff (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func ImageBaseHeightV1(tipHeight uint64) (uint64, error) {
	if !allImageChecks(tipHeight >= ImageMinBaseTipHeightV1, tipHeight <= math.MaxUint32) {
		return 0, errImageBaseHeightDomain
	}
	return imageBaseStepBlocks * ((tipHeight - ImageMinBaseTipHeightV1) / imageBaseStepBlocks), nil
}

// ImageAfterBaseSupplyV1 returns exact already_generated(baseHeight+1) = sum(block_subsidy(i), i=1..baseHeight) for 0 <= baseHeight <= 0xffffffff.
func ImageAfterBaseSupplyV1(baseHeight uint64) (*big.Int, error) {
	if baseHeight > math.MaxUint32 {
		return nil, errImageSupplyHeightDomain
	}
	if baseHeight >= imageSupplyTailStart {
		tailCount := new(big.Int).SetUint64(baseHeight - imageSupplyTailStart + 1)
		tailTotal := new(big.Int).Mul(tailCount, new(big.Int).SetUint64(TAIL_EMISSION_PER_BLOCK))
		return tailTotal.Add(tailTotal, new(big.Int).SetUint64(imageSupplyTailStartAG)), nil
	}
	k := baseHeight / imageSupplyStride
	ag := new(big.Int).SetUint64(imageSupplyCheckpoints[k])
	mineableCap := new(big.Int).SetUint64(MINEABLE_CAP)
	var remaining big.Int
	for h := k*imageSupplyStride + 1; h <= baseHeight; h++ {
		remaining.Sub(mineableCap, ag)
		remaining.Rsh(&remaining, uint(EMISSION_SPEED_FACTOR))
		ag.Add(ag, &remaining)
	}
	return ag, nil
}

func allImageChecks(checks ...bool) bool { return !slices.Contains(checks, false) }

func imageRotationPresent(rotation RotationProvider) bool {
	if rotation == nil {
		return false
	}
	v := reflect.ValueOf(rotation)
	return !slices.Contains([]reflect.Kind{reflect.Chan, reflect.Func, reflect.Map, reflect.Pointer, reflect.Slice}, v.Kind()) || !v.IsNil()
}

func validImageWork40(w [40]byte) bool {
	return allImageChecks(w[0]|w[1]|w[2] == 0, w[3] <= 1, bytes.Equal(w[4:], imageZero36[:]) == (w[3] == 1))
}

// sameHashAtHeight reports whether two blocks of one chain have the same hash exactly when they have the same height.
func sameHashAtHeight(h, refH uint64, hHash, refHash [32]byte) bool {
	return (h == refH) == (hHash == refHash)
}

// possibleImageWork reports whether work is within the bounds of a chain up to height: each of its height+1 blocks, genesis included, adds 1 to 2^256 (RUBIN_L1_CANONICAL.md Section 23).
// This is necessary, not sufficient: the target schedule of Section 15 is not checked.
func possibleImageWork(height uint64, work [40]byte) bool {
	blocks, sum := new(big.Int).SetUint64(height), new(big.Int).SetBytes(work[:])
	blocks.Add(blocks, big.NewInt(1))
	return allImageChecks(sum.Cmp(blocks) >= 0, sum.Cmp(new(big.Int).Lsh(blocks, 256)) <= 0)
}

// Validate verifies all domain, context, pin, work, profile, base-height, and replacement-mode invariants of intent.
func (intent ImageSourceIntentV1) Validate() error {
	ctx, t, b := intent.Context, intent.Target, intent.Base
	wantBase, err := ImageBaseHeightV1(t.TipHeight)
	modeOK := intent.ReplacementMode == ImageReplacementNoneV1
	if intent.Replacement {
		modeOK = intent.ReplacementMode == ImageReplacementEconomyV1 || intent.ReplacementMode == ImageReplacementRetainedOldV1
	}
	if !allImageChecks(
		err == nil, b.Height == wantBase, intent.Version == 1, intent.LagDisposition == ImageLagAuthenticatedSeedAndPrefixV1,
		slices.Contains([]mdbx.StorageProfileV1{mdbx.StorageProfilePrunedV1, mdbx.StorageProfileArchiveV1}, intent.Profile),
		modeOK, ctx.CommitmentVersion == 1, ctx.HeaderBytes == mdbx.Initial148HeaderBytes, ctx.PinHeight <= t.TipHeight,
		!slices.Contains([][32]byte{intent.DatabaseID, ctx.ChainID, ctx.GenesisHash, ctx.LawPinDigest, ctx.ReleasePinDigest, ctx.PinBlockHash, t.TipHash, b.BlockHash, b.UTXORoot}, [32]byte{}),
		sameHashAtHeight(ctx.PinHeight, 0, ctx.PinBlockHash, ctx.GenesisHash), sameHashAtHeight(ctx.PinHeight, b.Height, ctx.PinBlockHash, b.BlockHash),
		sameHashAtHeight(ctx.PinHeight, t.TipHeight, ctx.PinBlockHash, t.TipHash), sameHashAtHeight(b.Height, 0, b.BlockHash, ctx.GenesisHash),
		sameHashAtHeight(t.TipHeight, 0, t.TipHash, ctx.GenesisHash), sameHashAtHeight(t.TipHeight, b.Height, t.TipHash, b.BlockHash),
		t.ChainID == ctx.ChainID, t.GenesisHash == ctx.GenesisHash, validImageWork40(ctx.MinChainWork), validImageWork40(t.CumulativeChainwork),
		bytes.Compare(t.CumulativeChainwork[:], ctx.MinChainWork[:]) >= 0, possibleImageWork(t.TipHeight, t.CumulativeChainwork),
	) {
		return errImageIntentInvalid
	}
	return nil
}

func intent32Ptrs(in *ImageSourceIntentV1) [6]*[32]byte {
	return [6]*[32]byte{&in.DatabaseID, &in.Context.LawPinDigest, &in.Context.ReleasePinDigest, &in.Context.PinBlockHash, &in.Base.BlockHash, &in.Base.UTXORoot}
}

func appendImageSourceIntent(out []byte, intent ImageSourceIntentV1) []byte {
	base := len(out)
	out = append(out, make([]byte, imageSourceIntentEncodedLen)...)
	putImageSourceIntent(out[base:], intent)
	return out
}

func putImageSourceIntent(buf []byte, intent ImageSourceIntentV1) {
	buf[0], buf[2], buf[3], buf[4] = intent.Version, byte(intent.ReplacementMode), byte(intent.Profile), byte(intent.LagDisposition)
	if intent.Replacement {
		buf[1] = 1
	}
	buf[37] = intent.Context.CommitmentVersion
	binary.BigEndian.PutUint16(buf[38:40], intent.Context.HeaderBytes)
	binary.BigEndian.PutUint64(buf[168:176], intent.Context.PinHeight)
	copy(buf[208:248], intent.Context.MinChainWork[:])
	wire := (*imageorigin.Intent)(buf)
	*wire.ContextChainID(), *wire.ContextGenesisHash() = intent.Context.ChainID, intent.Context.GenesisHash
	wire.SetTarget(imageorigin.Target(intent.Target))
	binary.BigEndian.PutUint64(buf[392:400], intent.Base.Height)
	for i, ptr := range intent32Ptrs(&intent) {
		copy(buf[intent32Offsets[i]:intent32Offsets[i]+32], ptr[:])
	}
}

// Encode serializes intent deterministically into its canonical 464-byte representation after validation.
func (intent ImageSourceIntentV1) Encode() ([]byte, error) {
	if err := intent.Validate(); err != nil {
		return nil, err
	}
	return appendImageSourceIntent(make([]byte, 0, imageSourceIntentEncodedLen), intent), nil
}

// DecodeImageSourceIntentV1 validates and decodes a canonical ImageSourceIntentV1 carrier payload.
func DecodeImageSourceIntentV1(raw []byte) (ImageSourceIntentV1, error) {
	if len(raw) != imageSourceIntentEncodedLen {
		return ImageSourceIntentV1{}, errImageIntentInvalid
	}
	wire := (*imageorigin.Intent)(raw)
	intent := ImageSourceIntentV1{
		Version: raw[0], Replacement: raw[1] == 1, ReplacementMode: ImageReplacementModeV1(raw[2]),
		Profile: mdbx.StorageProfileV1(raw[3]), LagDisposition: ImageLagDispositionV1(raw[4]),
		Context: ImageContextV1{CommitmentVersion: raw[37], HeaderBytes: binary.BigEndian.Uint16(raw[38:40]), PinHeight: binary.BigEndian.Uint64(raw[168:176])},
		Target:  mdbx.RecoveryTargetV1(wire.Target()),
		Base:    ImageBaseV1{Height: binary.BigEndian.Uint64(raw[392:400])},
	}
	intent.Context.ChainID, intent.Context.GenesisHash = *wire.ContextChainID(), *wire.ContextGenesisHash()
	copy(intent.Context.MinChainWork[:], raw[208:248])
	for i, ptr := range intent32Ptrs(&intent) {
		copy(ptr[:], raw[intent32Offsets[i]:intent32Offsets[i]+32])
	}
	if !allImageChecks(raw[1] <= 1, intent.Validate() == nil) {
		return ImageSourceIntentV1{}, errImageIntentInvalid
	}
	return intent, nil
}

func validImageDestination(d ImageDestinationV1, intentDB [32]byte) bool {
	r0, r1, r2, r3 := d.ActiveCurrentID, d.ActiveLagID, d.TargetCurrentID, d.TargetLagID
	return allImageChecks(d.DatabaseID != ([32]byte{}), d.DatabaseID == intentDB, r0 != 0, r1 != 0, r2 != 0, r3 != 0, r0 != r1, r0 != r2, r0 != r3, r1 != r2, r1 != r3, r2 != r3)
}

func validImageArchiveCount(cp ImageCheckpointV1) bool {
	if cp.ArchiveBodyCount == nil {
		return cp.OriginalSourceIntent.Profile == mdbx.StorageProfilePrunedV1
	}
	q, baseLimit := *cp.ArchiveBodyCount, cp.OriginalSourceIntent.Base.Height+1
	return allImageChecks(cp.OriginalSourceIntent.Profile == mdbx.StorageProfileArchiveV1, q <= baseLimit, q == 0 || cp.Terminal, cp.Status != mdbx.TreeProgressCompleteV1 || q == baseLimit)
}

func validImageTailCursor(cp ImageCheckpointV1) bool {
	if cp.Status == mdbx.TreeProgressPartialV1 {
		return cp.TailCursor == nil
	}
	tc, ctx, base, tip := cp.TailCursor, cp.OriginalSourceIntent.Context, cp.OriginalSourceIntent.Base, cp.OriginalSourceIntent.Target
	return tc != nil && allImageChecks(
		tc.Height >= base.Height, tc.Height <= tip.TipHeight, tc.BlockHash != ([32]byte{}),
		sameHashAtHeight(tc.Height, base.Height, tc.BlockHash, base.BlockHash),
		sameHashAtHeight(tc.Height, tip.TipHeight, tc.BlockHash, tip.TipHash),
		sameHashAtHeight(tc.Height, ctx.PinHeight, tc.BlockHash, ctx.PinBlockHash),
		sameHashAtHeight(tc.Height, 0, tc.BlockHash, ctx.GenesisHash),
	)
}

// Validate verifies all checkpoint invariants across status, intent, roles, N/S, lastK, frontier, right edge, profile q, and tail cursor.
func (cp ImageCheckpointV1) Validate() error {
	if !allImageChecks(
		cp.Version == 1, slices.Contains([]mdbx.TreeProgressKindV1{mdbx.TreeProgressPartialV1, mdbx.TreeProgressCompleteV1}, cp.Status),
		cp.Status != mdbx.TreeProgressCompleteV1 || cp.Terminal, cp.OriginalSourceIntent.Validate() == nil,
		validImageDestination(cp.Destination, cp.OriginalSourceIntent.DatabaseID),
		validImageCheckpointFrontier(cp), validImageArchiveCount(cp), validImageTailCursor(cp),
	) {
		return errImageCheckpointInvalid
	}
	return nil
}

// Encode serializes cp deterministically in canonical binary form after validation.
func (cp ImageCheckpointV1) Encode() ([]byte, error) {
	if err := cp.Validate(); err != nil {
		return nil, err
	}
	capHint := imageCheckpointMinBytes + len(cp.Frontier.Levels)*imageFrontierLevelBytes + len(cp.RightEdge)*imageRightEdgeBytes + imageTailCursorBytes
	term := byte(0)
	if cp.Terminal {
		term = 1
	}
	out := make([]byte, imageorigin.PrefixBytes, capHint)
	prefix := (*imageorigin.Prefix)(out)
	prefix[0], prefix[1], prefix[2] = cp.Version, byte(cp.Status), term
	putImageSourceIntent(prefix.Intent(), cp.OriginalSourceIntent)
	*prefix.Destination() = cp.Destination.DatabaseID
	for i, n := range [...]uint64{cp.Destination.ActiveCurrentID, cp.Destination.ActiveLagID, cp.Destination.TargetCurrentID, cp.Destination.TargetLagID, cp.EntryCount, cp.LogicalBytes} {
		prefix.SetWord(i, n)
	}
	if cp.EntryCount > 0 {
		out = append(append(out, cp.LastKey[:]...), cp.Frontier.LeafDigest[:]...)
		out = binary.BigEndian.AppendUint16(out, uint16(len(cp.Frontier.Levels))) // #nosec G115 -- Validate checked len <= 288.
		for _, lvl := range cp.Frontier.Levels {
			out = binary.BigEndian.AppendUint16(out, lvl.Depth)
			key, _ := mdbx.TreeNodeKey(1, lvl.Zero.ID)
			out = append(append(out, key[8:46]...), lvl.Zero.Digest[:]...)
		}
	}
	return appendImageCheckpointEdgesAndTail(out, cp), nil
}

func appendImageCheckpointEdgesAndTail(out []byte, cp ImageCheckpointV1) []byte {
	out = binary.BigEndian.AppendUint16(out, uint16(len(cp.RightEdge))) // #nosec G115 -- Validate checked len <= 288.
	for _, edge := range cp.RightEdge {
		out = binary.BigEndian.AppendUint16(out, edge.Depth)
		out = append(out, edge.Hash[:]...)
	}
	if cp.OriginalSourceIntent.Profile == mdbx.StorageProfileArchiveV1 {
		out = binary.BigEndian.AppendUint64(out, *cp.ArchiveBodyCount)
	}
	if cp.Status == mdbx.TreeProgressCompleteV1 {
		out = binary.BigEndian.AppendUint64(out, cp.TailCursor.Height)
		out = append(out, cp.TailCursor.BlockHash[:]...)
	}
	return out
}

type imageReader struct {
	b   []byte
	off int
	ok  bool
}

func (r *imageReader) take(n int) []byte {
	if !r.ok || n > len(r.b)-r.off {
		r.ok = false
		return nil
	}
	s := r.b[r.off : r.off+n]
	r.off += n
	return s
}

func (r *imageReader) boundedRows(stride int) []byte {
	cnt := r.take(2)
	if cnt == nil {
		return nil
	}
	n := int(binary.BigEndian.Uint16(cnt))
	if n > utxoImageMaxEdges {
		r.ok = false
		return nil
	}
	return r.take(n * stride)
}

func decodeCheckpointPrefix(r *imageReader, cp *ImageCheckpointV1) {
	raw := r.take(imageorigin.PrefixBytes)
	if raw == nil {
		return
	}
	prefix := (*imageorigin.Prefix)(raw)
	intent, err := DecodeImageSourceIntentV1(prefix.Intent())
	if err != nil {
		r.ok = false
		return
	}
	cp.OriginalSourceIntent = intent
	cp.Destination.DatabaseID = *prefix.Destination()
	dst := [...]*uint64{&cp.Destination.ActiveCurrentID, &cp.Destination.ActiveLagID, &cp.Destination.TargetCurrentID, &cp.Destination.TargetLagID, &cp.EntryCount, &cp.LogicalBytes}
	for i, p := range dst {
		*p = prefix.Word(i)
	}
}

func decodeCheckpointFrontier(r *imageReader, cp *ImageCheckpointV1) {
	if cp.EntryCount == 0 {
		return
	}
	if hdr := r.take(68); hdr != nil {
		lk := [36]byte(hdr[:36])
		cp.LastKey, cp.Frontier.LeafDigest = &lk, [32]byte(hdr[36:68])
	}
	raw := r.boundedRows(imageFrontierLevelBytes)
	var keyBuf [46]byte
	keyBuf[7] = 1
	for i := 0; i < len(raw); i += imageFrontierLevelBytes {
		row := raw[i:]
		copy(keyBuf[8:], row[2:40])
		_, id, err := mdbx.DecodeTreeNodeKey(keyBuf[:])
		if err != nil {
			r.ok = false
			return
		}
		cp.Frontier.Levels = append(cp.Frontier.Levels, ImageFrontierLevelV1{Depth: binary.BigEndian.Uint16(row[:2]), Zero: mdbx.TreeChildV1{ID: id, Digest: [32]byte(row[40:72])}})
	}
}

func decodeCheckpointEdgesAndTail(r *imageReader, cp *ImageCheckpointV1) {
	edgesRaw := r.boundedRows(imageRightEdgeBytes)
	for i := 0; i < len(edgesRaw); i += imageRightEdgeBytes {
		row := edgesRaw[i:]
		cp.RightEdge = append(cp.RightEdge, UTXOImageEdge{Depth: binary.BigEndian.Uint16(row[:2]), Hash: [32]byte(row[2:34])})
	}
	if cp.OriginalSourceIntent.Profile == mdbx.StorageProfileArchiveV1 {
		if qRaw := r.take(8); qRaw != nil {
			q := binary.BigEndian.Uint64(qRaw)
			cp.ArchiveBodyCount = &q
		}
	}
	if cp.Status == mdbx.TreeProgressCompleteV1 {
		if tcRaw := r.take(imageTailCursorBytes); tcRaw != nil {
			cp.TailCursor = &ImageTailCursorV1{Height: binary.BigEndian.Uint64(tcRaw[:8]), BlockHash: [32]byte(tcRaw[8:40])}
		}
	}
}

// DecodeImageCheckpointV1 parses, bounds-checks without untrusted pre-allocation, and validates raw checkpoint bytes.
func DecodeImageCheckpointV1(raw []byte) (ImageCheckpointV1, error) {
	if !allImageChecks(len(raw) >= imageorigin.HeaderBytes, len(raw) <= mdbx.MaxMetadataBytes) {
		return ImageCheckpointV1{}, errImageCodecTruncated
	}
	cp := ImageCheckpointV1{Version: raw[0], Status: mdbx.TreeProgressKindV1(raw[1]), Terminal: raw[2] == 1}
	r := imageReader{b: raw, ok: true}
	decodeCheckpointPrefix(&r, &cp)
	decodeCheckpointFrontier(&r, &cp)
	decodeCheckpointEdgesAndTail(&r, &cp)
	if !allImageChecks(raw[2] <= 1, r.ok, r.off == len(raw), cp.Validate() == nil) {
		return ImageCheckpointV1{}, errImageCheckpointInvalid
	}
	return cp, nil
}

// ImageSourceIntentsEqualV1 reports whether carrier encodes a valid ImageSourceIntentV1 byte-identical to checkpoint.OriginalSourceIntent.
func ImageSourceIntentsEqualV1(carrier []byte, checkpoint ImageCheckpointV1) bool {
	decoded, err := DecodeImageSourceIntentV1(carrier)
	return allImageChecks(err == nil, checkpoint.OriginalSourceIntent.Validate() == nil, decoded == checkpoint.OriginalSourceIntent)
}

// EncodeImageAuthorityEnvelopeV1 builds and encodes a TreeAuthorityV1 carrying checkpoint and the retained first-install carrier iff includeCarrier is true (required for first-install and forbidden for replacement), enforcing role/target consistency and MaxMetadataBytes.
func EncodeImageAuthorityEnvelopeV1(tree mdbx.TreeAuthorityV1, checkpoint ImageCheckpointV1, includeCarrier bool) ([]byte, error) {
	cpBytes, err := checkpoint.Encode()
	if err != nil {
		return nil, err
	}
	tree.Progress = mdbx.TreeProgressV1{Kind: checkpoint.Status, Payload: cpBytes}
	if !allImageChecks(checkpointMatchesTreeEnvelope(checkpoint, tree), includeCarrier != checkpoint.OriginalSourceIntent.Replacement) {
		return nil, errImageEnvelopeInvalid
	}
	tree.SourceIntent = nil
	if includeCarrier {
		intentBytes := appendImageSourceIntent(make([]byte, 0, imageSourceIntentEncodedLen), checkpoint.OriginalSourceIntent)
		tree.SourceIntent = &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: intentBytes}
	}
	encoded, err := tree.Encode()
	if err != nil {
		return nil, errImageEnvelopeInvalid
	}
	return encoded, nil
}

func checkpointMatchesTreeEnvelope(cp ImageCheckpointV1, tree mdbx.TreeAuthorityV1) bool {
	if !allImageChecks(tree.Authority.Phase == mdbx.StoragePhaseReplayV1, tree.Authority.Replay != nil, tree.SourceKind == mdbx.TreeSourceImageV1) {
		return false
	}
	r := tree.Authority.Replay
	return allImageChecks(cp.Status == tree.Progress.Kind, cp.Destination.ActiveCurrentID == tree.Authority.ActiveGenerationID, cp.Destination.ActiveLagID == tree.LagGenerationID, cp.Destination.TargetCurrentID == r.TargetGenerationID, cp.Destination.TargetLagID == tree.TargetLagGenerationID, cp.OriginalSourceIntent.Profile == r.TargetProfile, cp.OriginalSourceIntent.Target == r.Target)
}

func resolveImageSourceIntent(carrierRaw *mdbx.TreeSourceIntentV1, outerIntent *ImageSourceIntentV1) (*ImageSourceIntentV1, error) {
	var carrier *ImageSourceIntentV1
	if carrierRaw != nil {
		d, err := DecodeImageSourceIntentV1(carrierRaw.Payload)
		if !allImageChecks(err == nil, !d.Replacement) {
			return nil, errImageEnvelopeInvalid
		}
		carrier = &d
	}
	if outerIntent == nil {
		return carrier, nil
	}
	if !allImageChecks(outerIntent.Validate() == nil, carrier == nil || *carrier == *outerIntent) {
		return nil, errImageEnvelopeInvalid
	}
	c := *outerIntent
	return &c, nil
}

func classifyReplayAuthority(tree mdbx.TreeAuthorityV1, intent *ImageSourceIntentV1) (ImageSourceClassificationV1, error) {
	if tree.SourceKind == mdbx.TreeSourceGenesisReplayV1 {
		if intent != nil {
			return ImageSourceClassificationV1{Route: ImageSourceRouteInvalidAuthorityV1}, errImageEnvelopeInvalid
		}
		return ImageSourceClassificationV1{Route: ImageSourceRouteOrdinaryGenesisReplayV1}, nil
	}
	cp, err := DecodeImageCheckpointV1(tree.Progress.Payload)
	if !allImageChecks(err == nil, checkpointMatchesTreeEnvelope(cp, tree), tree.SourceIntent != nil || cp.OriginalSourceIntent.Replacement) {
		return ImageSourceClassificationV1{Route: ImageSourceRouteInvalidAuthorityV1}, errImageEnvelopeInvalid
	}
	if intent == nil {
		return ImageSourceClassificationV1{Route: ImageSourceRouteMissingIntentV1}, errImageIntentInvalid
	}
	if *intent != cp.OriginalSourceIntent {
		return ImageSourceClassificationV1{Route: ImageSourceRouteInvalidAuthorityV1}, errImageEnvelopeInvalid
	}
	return ImageSourceClassificationV1{Route: ImageSourceRouteImageReplayV1, Checkpoint: &cp, Intent: intent}, nil
}

func classifyPendingImageRecovery(pending *mdbx.StorageProfileV1, hasCarrier bool, intent *ImageSourceIntentV1) (ImageSourceClassificationV1, error) {
	if intent == nil {
		return ImageSourceClassificationV1{Route: ImageSourceRouteMissingIntentV1}, errImageIntentInvalid
	}
	if pending == nil || !allImageChecks(intent.Profile == *pending, hasCarrier || intent.Replacement) {
		return ImageSourceClassificationV1{Route: ImageSourceRouteInvalidAuthorityV1}, errImageEnvelopeInvalid
	}
	return ImageSourceClassificationV1{Route: ImageSourceRouteRetainedImageRecoveryV1, Intent: intent}, nil
}

func classifyNonReplayAuthority(tree mdbx.TreeAuthorityV1, intent *ImageSourceIntentV1) (ImageSourceClassificationV1, error) {
	if tree.Authority.Phase == mdbx.StoragePhaseOrdinaryApplyV1 {
		if intent != nil {
			return ImageSourceClassificationV1{Route: ImageSourceRouteInvalidAuthorityV1}, errImageEnvelopeInvalid
		}
		return ImageSourceClassificationV1{Route: ImageSourceRouteNonRecoveryV1}, nil
	}
	if tree.Authority.Lifecycle == mdbx.StorageLifecycleRecoveryRequiredV1 {
		return classifyPendingImageRecovery(tree.Authority.PendingTargetProfile, tree.SourceIntent != nil, intent)
	}
	if intent != nil && !intent.Replacement {
		return ImageSourceClassificationV1{Route: ImageSourceRouteInvalidAuthorityV1}, errImageIntentInvalid
	}
	return ImageSourceClassificationV1{Route: ImageSourceRouteNonRecoveryV1, Intent: intent}, nil
}

// ClassifyImageSourceAuthorityV1 routes a validated TreeAuthorityV1 and optional outer intent without falling back to GENESIS_REPLAY on missing or malformed IMAGE intent.
func ClassifyImageSourceAuthorityV1(tree mdbx.TreeAuthorityV1, outerIntent *ImageSourceIntentV1) (ImageSourceClassificationV1, error) {
	if _, err := tree.Encode(); err != nil {
		return ImageSourceClassificationV1{Route: ImageSourceRouteInvalidAuthorityV1}, errImageEnvelopeInvalid
	}
	intent, err := resolveImageSourceIntent(tree.SourceIntent, outerIntent)
	if err != nil {
		return ImageSourceClassificationV1{Route: ImageSourceRouteInvalidAuthorityV1}, err
	}
	if tree.Authority.Phase == mdbx.StoragePhaseReplayV1 {
		return classifyReplayAuthority(tree, intent)
	}
	return classifyNonReplayAuthority(tree, intent)
}

// ClassifyImageAuthorityBytesV1 decodes raw TreeAuthorityV1 bytes within MaxMetadataBytes and classifies the source route.
func ClassifyImageAuthorityBytesV1(raw []byte, outerIntent *ImageSourceIntentV1) (ImageSourceClassificationV1, error) {
	tree, err := mdbx.DecodeTreeAuthorityV1(raw)
	if err != nil {
		return ImageSourceClassificationV1{Route: ImageSourceRouteInvalidAuthorityV1}, errImageEnvelopeInvalid
	}
	return ClassifyImageSourceAuthorityV1(tree, outerIntent)
}

type imagePrefixSessionStateV1 struct {
	instanceToken any
	cpDigest      [32]byte
	invalidated   atomic.Bool
	live          func() bool
}

// ImagePrefixSessionV1 is an opaque same-process handle binding IMAGE prefix continuation to one live storage instance and checkpoint lineage.
// Zero-value and nil handles fail closed, and shallow copies share single-use state so consumed or invalidated handles cannot be reused.
type ImagePrefixSessionV1 struct {
	state *imagePrefixSessionStateV1
}

func comparableImageInstanceToken(tok any) bool {
	if tok == nil {
		return false
	}
	v := reflect.ValueOf(tok)
	return allImageChecks(v.Comparable(), v.Kind() != reflect.Pointer || !v.IsNil())
}

func imagePrefixSessionCheckpointEligible(cp ImageCheckpointV1) bool {
	return cp.Status == mdbx.TreeProgressPartialV1 && (cp.ArchiveBodyCount == nil || *cp.ArchiveBodyCount == 0)
}

func newImagePrefixSessionV1(truth mdbx.CommitTruth, commitErr error, instanceToken any, cp ImageCheckpointV1) (*ImagePrefixSessionV1, error) {
	if !allImageChecks(commitErr == nil, truth == mdbx.CommitTruthNew, comparableImageInstanceToken(instanceToken)) {
		return nil, errImageSessionMintRefused
	}
	rawCP, err := cp.Encode()
	if !allImageChecks(err == nil, imagePrefixSessionCheckpointEligible(cp), !cp.Terminal) {
		return nil, errImageSessionInvalid
	}
	return &ImagePrefixSessionV1{state: &imagePrefixSessionStateV1{instanceToken: instanceToken, cpDigest: sha3.Sum256(rawCP)}}, nil
}

// IsValid reports whether s is non-nil, live, unconsumed, and not invalidated.
func (s *ImagePrefixSessionV1) IsValid() bool {
	return s != nil && s.state != nil && !s.state.invalidated.Load() && (s.state.live == nil || s.state.live())
}

// bindLive checks the issuing instance at the point of transfer.
func (s *ImagePrefixSessionV1) bindLive(live func() bool) *ImagePrefixSessionV1 {
	s.state.live = live
	if !s.IsValid() {
		return nil
	}
	return s
}

// Invalidate irreversibly revokes s and any shallow copies sharing its underlying state.
func (s *ImagePrefixSessionV1) Invalidate() {
	if s != nil && s.state != nil {
		s.state.invalidated.Store(true)
	}
}

func (s *ImagePrefixSessionV1) matchesLineageFields(instanceToken any, cp ImageCheckpointV1) bool {
	if !allImageChecks(s != nil && s.state != nil, comparableImageInstanceToken(instanceToken)) {
		return false
	}
	rawCP, err := cp.Encode()
	return allImageChecks(err == nil, s.state.instanceToken == instanceToken, sha3.Sum256(rawCP) == s.state.cpDigest)
}

// MatchesLineage verifies that s is active, matches the comparable live storage token, and matches the canonical digest of cp.
func (s *ImagePrefixSessionV1) MatchesLineage(instanceToken any, cp ImageCheckpointV1) error {
	if !s.IsValid() || !s.matchesLineageFields(instanceToken, cp) {
		return errImageSessionInvalid
	}
	return nil
}

func validPrefixAdvanceProgress(prev, next ImageCheckpointV1) bool {
	if !allImageChecks(
		imagePrefixSessionCheckpointEligible(next), next.OriginalSourceIntent == prev.OriginalSourceIntent,
		next.Destination == prev.Destination, next.EntryCount >= prev.EntryCount, next.LogicalBytes >= prev.LogicalBytes,
	) {
		return false
	}
	if next.EntryCount == prev.EntryCount {
		return allImageChecks(prev.EntryCount == 0, next.LogicalBytes == 0, next.Terminal)
	}
	keyInc := prev.EntryCount == 0 || bytes.Compare(next.LastKey[:], prev.LastKey[:]) > 0
	return allImageChecks(keyInc, validLogicalStateResidualEnvelope(next.LogicalBytes-prev.LogicalBytes, next.EntryCount-prev.EntryCount))
}

// claim consumes a previously matched lineage before handing off a publication.
func (s *ImagePrefixSessionV1) claim() *imagePrefixSessionStateV1 {
	if !s.IsValid() || !s.state.invalidated.CompareAndSwap(false, true) {
		return nil
	}
	return s.state
}

func (s *ImagePrefixSessionV1) advance(truth mdbx.CommitTruth, commitErr error, instanceToken any, prev, next ImageCheckpointV1) (*ImagePrefixSessionV1, bool, error) {
	if !s.matchesLineageFields(instanceToken, prev) {
		return nil, false, errImageSessionInvalid
	}
	return s.claim().finish(truth, commitErr, prev, next)
}

// finish transfers the winner's instance and liveness check only on clean NEW.
func (winner *imagePrefixSessionStateV1) finish(truth mdbx.CommitTruth, commitErr error, prev, next ImageCheckpointV1) (*ImagePrefixSessionV1, bool, error) {
	if winner == nil {
		return nil, false, errImageSessionInvalid
	}
	if !allImageChecks(commitErr == nil, truth == mdbx.CommitTruthNew) {
		return nil, false, errImageSessionMintRefused
	}
	nextRaw, err := next.Encode()
	if err != nil || !validPrefixAdvanceProgress(prev, next) {
		return nil, false, errImageSessionInvalid
	}
	if next.Terminal {
		return nil, true, nil
	}
	s := &ImagePrefixSessionV1{state: &imagePrefixSessionStateV1{instanceToken: winner.instanceToken, cpDigest: sha3.Sum256(nextRaw)}}
	return s.bindLive(winner.live), false, nil
}
