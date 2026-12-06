package consensus

import (
	"bytes"
	"errors"
	"math"
	"math/big"
	"reflect"
	"testing"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

func imageWorkTestBase(high bool) [40]byte {
	var w [40]byte
	if high {
		w[4] = 1
	} else {
		w[3] = 1
	}
	return w
}

// imageCheckpointTestBase returns a valid PARTIAL ARCHIVE checkpoint with one
// admitted entry's prefix evidence and a first-install original source intent.
func imageCheckpointTestBase() ImageCheckpointV1 {
	return ImageCheckpointV1{
		Status:            ImageCheckpointPartialV1,
		ChainID:           [32]byte{0x11},
		GenesisHash:       [32]byte{0x22},
		CommitmentVersion: 1,
		HeaderLawVersion:  1,
		SuiteHistoryPin:   [32]byte{0x33},
		ReleasePin:        [32]byte{0x44},
		AnchorHeight:      15840,
		AnchorHash:        [32]byte{0x55},
		MinWork:           imageWorkTestBase(false),
		TargetHeight:      20000,
		TargetHash:        [32]byte{0x66},
		TargetWork:        imageWorkTestBase(true),
		BaseHeight:        4320,
		BaseHash:          [32]byte{0x88},
		BaseRoot:          [32]byte{0x99},
		DatabaseID:        [32]byte{0xaa},
		ActiveCurrentID:   1,
		ActiveLagID:       2,
		TargetCurrentID:   3,
		TargetLagID:       4,
		Profile:           ImageProfileArchiveV1,
		OriginalSourceIntent: ImageSourceIntentV1{
			Profile:      ImageProfileArchiveV1,
			TargetHeight: 20000,
			TargetHash:   [32]byte{0x66},
			BaseHeight:   4320,
			BaseHash:     [32]byte{0x88},
		},
		AdmittedCount: 1,
		AdmittedBytes: 100,
		LastKey:       [36]byte{0x77},
		RightEdge:     []ImageRightEdgeV1{{Depth: 3, Hash: [32]byte{0x1e}}},
	}
}

// imageCheckpointCompleteTestBase returns a valid COMPLETE ARCHIVE checkpoint
// with terminal evidence, the full archive body count and a tail cursor.
func imageCheckpointCompleteTestBase() ImageCheckpointV1 {
	ck := imageCheckpointTestBase()
	ck.Status = ImageCheckpointCompleteV1
	ck.Terminal = true
	ck.RightEdge = nil
	ck.ArchiveBodyCount = 4321
	ck.TailHeight = 20000
	ck.TailHash = [32]byte{0x7a}
	return ck
}

func imageAuthorityTreeFixture(t *testing.T, ck ImageCheckpointV1, carrier *mdbx.TreeSourceIntentV1) mdbx.TreeAuthorityV1 {
	t.Helper()
	payload, err := ck.Encode()
	if err != nil {
		t.Fatalf("encode checkpoint: %v", err)
	}
	kind := mdbx.TreeProgressPartialV1
	if ck.Status == ImageCheckpointCompleteV1 {
		kind = mdbx.TreeProgressCompleteV1
	}
	work := [40]byte{}
	work[3] = 1
	return mdbx.TreeAuthorityV1{
		Authority: mdbx.StorageAuthorityV1{
			Version:            1,
			ActiveProfile:      mdbx.StorageProfilePrunedV1,
			ActiveGenerationID: 1,
			NextGenerationID:   5,
			Phase:              mdbx.StoragePhaseReplayV1,
			Lifecycle:          mdbx.StorageLifecycleRecoveryRequiredV1,
			// An odd-length consensus error token keeps the authority size
			// odd so the combined envelope can reach MaxMetadataBytes exactly.
			ExcludedInvalidBranch: &mdbx.InvalidBranchV1{
				FirstInvalidHeight:    15840,
				FirstInvalidBlockHash: [32]byte{0x55},
				ExactConsensusError:   []byte("BLOCK_ERR_LINKAGE_INVALID"),
			},
			Replay: &mdbx.ReplayV1{
				TargetProfile:      mdbx.StorageProfileArchiveV1,
				TargetGenerationID: 3,
				Target: mdbx.RecoveryTargetV1{
					ChainID:             [32]byte{0x11},
					GenesisHash:         [32]byte{0x22},
					TipHash:             [32]byte{0x66},
					TipHeight:           20000,
					CumulativeChainwork: work,
				},
				Cursor: mdbx.ReplayCursorV1{},
			},
		},
		LagGenerationID:       2,
		TargetLagGenerationID: 4,
		SourceKind:            mdbx.TreeSourceImageV1,
		Progress:              mdbx.TreeProgressV1{Kind: kind, Payload: payload},
		SourceIntent:          carrier,
	}
}

func imageClassifyTreeFixture(t *testing.T, ck ImageCheckpointV1) mdbx.TreeAuthorityV1 {
	t.Helper()
	intent, err := encodeImageSourceIntentV1(ck.OriginalSourceIntent)
	if err != nil {
		t.Fatalf("encode original source intent: %v", err)
	}
	carrier := &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: intent}
	return imageAuthorityTreeFixture(t, ck, carrier)
}

func TestImageCheckpointRoundTripVariants(t *testing.T) {
	pruned := func(ck ImageCheckpointV1) ImageCheckpointV1 {
		ck.Profile = ImageProfilePrunedV1
		ck.OriginalSourceIntent.Profile = ImageProfilePrunedV1
		ck.ArchiveBodyCount = 0
		return ck
	}
	empty := imageCheckpointTestBase()
	empty.AdmittedCount, empty.AdmittedBytes = 0, 0
	empty.LastKey = [36]byte{}
	empty.RightEdge = nil
	terminalQ := imageCheckpointTestBase()
	terminalQ.Terminal = true
	terminalQ.RightEdge = nil
	terminalQ.ArchiveBodyCount = 5
	replacement := imageCheckpointTestBase()
	replacement.OriginalSourceIntent.Replacement = true
	replacement.OriginalSourceIntent.OperatorMode = ImageSourceIntentRetainedOldV1
	variants := []ImageCheckpointV1{
		empty,
		pruned(empty),
		imageCheckpointTestBase(),
		terminalQ,
		imageCheckpointCompleteTestBase(),
		pruned(imageCheckpointCompleteTestBase()),
		replacement,
	}
	for i, ck := range variants {
		raw, err := ck.Encode()
		if err != nil {
			t.Fatalf("variant %d: encode: %v", i, err)
		}
		snapshot := append([]byte(nil), raw...)
		decoded, err := DecodeImageCheckpointV1(raw)
		if err != nil {
			t.Fatalf("variant %d: decode: %v", i, err)
		}
		if !reflect.DeepEqual(decoded, ck) {
			t.Fatalf("variant %d: round-trip mismatch", i)
		}
		reencoded, err := decoded.Encode()
		if err != nil || !bytes.Equal(reencoded, raw) {
			t.Fatalf("variant %d: re-encode mismatch: %v", i, err)
		}
		if !bytes.Equal(raw, snapshot) {
			t.Fatalf("variant %d: encode mutated its input", i)
		}
	}
}

func TestImageCheckpointEnvelopeRoundTripAndClassification(t *testing.T) {
	ck := imageCheckpointTestBase()
	tree := imageClassifyTreeFixture(t, ck)
	encoded, err := tree.Encode()
	if err != nil {
		t.Fatalf("encode envelope: %v", err)
	}
	decoded, err := mdbx.DecodeTreeAuthorityV1(encoded)
	if err != nil {
		t.Fatalf("decode envelope: %v", err)
	}
	if err := ClassifyImageAuthorityV1(decoded); err != nil {
		t.Fatalf("classify admitted tree: %v", err)
	}
	got, err := DecodeImageCheckpointV1(decoded.Progress.Payload)
	if err != nil || !reflect.DeepEqual(got, ck) {
		t.Fatalf("checkpoint round-trip through envelope: %v", err)
	}
	replacement := imageCheckpointTestBase()
	replacement.OriginalSourceIntent.Replacement = true
	replacement.OriginalSourceIntent.OperatorMode = ImageSourceIntentEconomyV1
	if err := ClassifyImageAuthorityV1(imageAuthorityTreeFixture(t, replacement, nil)); err != nil {
		t.Fatalf("replacement without in-store carrier: %v", err)
	}
}

func TestImageAuthorityClassificationRejections(t *testing.T) {
	valid := imageClassifyTreeFixture(t, imageCheckpointTestBase())
	if err := ClassifyImageAuthorityV1(valid); err != nil {
		t.Fatalf("classify valid tree: %v", err)
	}
	cases := []struct {
		name  string
		build func(t *testing.T) mdbx.TreeAuthorityV1
		want  error
	}{
		{"carrier conflicting with original intent", func(t *testing.T) mdbx.TreeAuthorityV1 {
			tree := imageClassifyTreeFixture(t, imageCheckpointTestBase())
			tree.SourceIntent.Payload[len(tree.SourceIntent.Payload)-1] ^= 0x01
			return tree
		}, ErrImageSourceIntentConflict},
		{"first-install without carrier", func(t *testing.T) mdbx.TreeAuthorityV1 {
			return imageAuthorityTreeFixture(t, imageCheckpointTestBase(), nil)
		}, ErrImageAuthorityMalformed},
		{"progress kind conflicting with checkpoint status", func(t *testing.T) mdbx.TreeAuthorityV1 {
			tree := imageClassifyTreeFixture(t, imageCheckpointTestBase())
			tree.Progress.Kind = mdbx.TreeProgressCompleteV1
			return tree
		}, ErrImageAuthorityMalformed},
		{"source kind not image", func(t *testing.T) mdbx.TreeAuthorityV1 {
			tree := imageClassifyTreeFixture(t, imageCheckpointTestBase())
			tree.SourceKind = mdbx.TreeSourceGenesisReplayV1
			return tree
		}, ErrImageAuthorityMalformed},
		{"corrupt checkpoint payload", func(t *testing.T) mdbx.TreeAuthorityV1 {
			tree := imageClassifyTreeFixture(t, imageCheckpointTestBase())
			tree.Progress.Payload[0] ^= 0x01
			return tree
		}, ErrImageAuthorityMalformed},
		{"carrier with non-image kind", func(t *testing.T) mdbx.TreeAuthorityV1 {
			tree := imageClassifyTreeFixture(t, imageCheckpointTestBase())
			tree.SourceIntent.Kind = mdbx.TreeSourceIntentNoneV1
			tree.SourceIntent.Payload[len(tree.SourceIntent.Payload)-1] ^= 0x01
			return tree
		}, ErrImageAuthorityMalformed},
		{"carrier with empty payload", func(t *testing.T) mdbx.TreeAuthorityV1 {
			tree := imageClassifyTreeFixture(t, imageCheckpointTestBase())
			tree.SourceIntent.Payload = []byte{}
			return tree
		}, ErrImageAuthorityMalformed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if err := ClassifyImageAuthorityV1(c.build(t)); !errors.Is(err, c.want) {
				t.Fatalf("classify: got %v, want %v", err, c.want)
			}
		})
	}
}

func TestImageCheckpointMalformedCorpus(t *testing.T) {
	structural := []struct {
		name   string
		mutate func(*ImageCheckpointV1)
	}{
		{"base height inconsistent with target", func(ck *ImageCheckpointV1) { ck.BaseHeight = 4321 }},
		{"target height above the height domain", func(ck *ImageCheckpointV1) { ck.TargetHeight = 0x100000000 }},
		{"target height below the base domain", func(ck *ImageCheckpointV1) { ck.TargetHeight = 15119 }},
		{"zero generation id", func(ck *ImageCheckpointV1) { ck.TargetLagID = 0 }},
		{"duplicate generation id", func(ck *ImageCheckpointV1) { ck.ActiveLagID = ck.ActiveCurrentID }},
		{"non-canonical work", func(ck *ImageCheckpointV1) { ck.MinWork[0] = 1 }},
		{"unknown profile", func(ck *ImageCheckpointV1) { ck.Profile = 3 }},
		{"last key at zero admitted count", func(ck *ImageCheckpointV1) {
			ck.AdmittedCount, ck.AdmittedBytes, ck.RightEdge = 0, 0, nil
		}},
		{"byte sum below the structural bound", func(ck *ImageCheckpointV1) {
			ck.AdmittedCount, ck.AdmittedBytes = 2, 56
		}},
		{"terminal with right edge", func(ck *ImageCheckpointV1) { ck.Terminal = true }},
		{"admitted count without right edge", func(ck *ImageCheckpointV1) { ck.RightEdge = nil }},
		{"maximum last key non-terminal", func(ck *ImageCheckpointV1) { ck.LastKey = imageTerminalRoutingKey() }},
		{"archive count above the base bound", func(ck *ImageCheckpointV1) { ck.ArchiveBodyCount = 4322 }},
		{"archive count without terminal", func(ck *ImageCheckpointV1) { ck.ArchiveBodyCount = 5 }},
		{"complete without terminal", func(ck *ImageCheckpointV1) { ck.Status = ImageCheckpointCompleteV1 }},
		{"pruned carrying archive count", func(ck *ImageCheckpointV1) {
			ck.Profile = ImageProfilePrunedV1
			ck.OriginalSourceIntent.Profile = ImageProfilePrunedV1
			ck.ArchiveBodyCount = 5
		}},
		{"replacement mode on first-install intent", func(ck *ImageCheckpointV1) {
			ck.OriginalSourceIntent.Replacement = false
			ck.OriginalSourceIntent.OperatorMode = ImageSourceIntentEconomyV1
		}},
		{"replacement without operator mode", func(ck *ImageCheckpointV1) {
			ck.OriginalSourceIntent.Replacement = true
			ck.OriginalSourceIntent.OperatorMode = 0
		}},
		{"unknown replacement mode", func(ck *ImageCheckpointV1) {
			ck.OriginalSourceIntent.Replacement = true
			ck.OriginalSourceIntent.OperatorMode = 3
		}},
		{"intent target disagreeing with checkpoint", func(ck *ImageCheckpointV1) {
			ck.OriginalSourceIntent.TargetHeight = 20001
		}},
		{"intent zero base hash", func(ck *ImageCheckpointV1) { ck.OriginalSourceIntent.BaseHash = [32]byte{} }},
		{"byte sum at zero admitted count", func(ck *ImageCheckpointV1) {
			ck.AdmittedCount, ck.AdmittedBytes, ck.LastKey, ck.RightEdge = 0, 56, [36]byte{}, nil
		}},
		{"non-canonical work second byte", func(ck *ImageCheckpointV1) { ck.MinWork[1] = 1 }},
		{"non-canonical work third byte", func(ck *ImageCheckpointV1) { ck.MinWork[2] = 1 }},
		{"partial carrying tail height only", func(ck *ImageCheckpointV1) { ck.TailHeight = 20000 }},
		{"partial carrying tail hash only", func(ck *ImageCheckpointV1) { ck.TailHash = [32]byte{0x7a} }},
	}
	for _, c := range structural {
		t.Run(c.name, func(t *testing.T) {
			ck := imageCheckpointTestBase()
			c.mutate(&ck)
			if _, err := ck.Encode(); err == nil {
				t.Fatal("malformed checkpoint encoded without error")
			}
		})
	}
	complete := []struct {
		name   string
		mutate func(*ImageCheckpointV1)
	}{
		{"partial carrying tail cursor", func(ck *ImageCheckpointV1) { ck.Status = ImageCheckpointPartialV1 }},
		{"tail cursor below base", func(ck *ImageCheckpointV1) { ck.TailHeight = 4319 }},
		{"tail cursor above target", func(ck *ImageCheckpointV1) { ck.TailHeight = 20001 }},
		{"complete archive count not full", func(ck *ImageCheckpointV1) { ck.ArchiveBodyCount = 4320 }},
		{"complete without terminal", func(ck *ImageCheckpointV1) { ck.Terminal = false }},
		{"complete pruned without terminal", func(ck *ImageCheckpointV1) {
			ck.Profile = ImageProfilePrunedV1
			ck.OriginalSourceIntent.Profile = ImageProfilePrunedV1
			ck.ArchiveBodyCount = 0
			ck.Terminal = false
			ck.AdmittedCount, ck.AdmittedBytes, ck.LastKey = 0, 0, [36]byte{}
		}},
	}
	for _, c := range complete {
		t.Run(c.name, func(t *testing.T) {
			ck := imageCheckpointCompleteTestBase()
			c.mutate(&ck)
			if _, err := ck.Encode(); err == nil {
				t.Fatal("malformed complete checkpoint encoded without error")
			}
		})
	}
	byteCorpus := []struct {
		name   string
		offset int
		mask   byte
	}{
		{"admitted count byte without matching sum", 439, 0x01},
		{"profile byte", 427, 0x01},
		{"intent length byte", 431, 0x01},
		{"terminal flag byte", 607, 0x02},
	}
	for _, c := range byteCorpus {
		t.Run(c.name, func(t *testing.T) {
			raw, err := imageCheckpointTestBase().Encode()
			if err != nil {
				t.Fatalf("encode fixture: %v", err)
			}
			mutated := append([]byte(nil), raw...)
			mutated[c.offset] ^= c.mask
			if _, err := DecodeImageCheckpointV1(mutated); err == nil {
				t.Fatal("mutated payload decoded without error")
			}
		})
	}
}

func TestImageEnvelopeCombinedMaxMetadataBytesFit(t *testing.T) {
	ck := imageCheckpointTestBase()
	sizeAt := func(length int) int {
		provenance := make([]byte, length)
		for i := range provenance {
			provenance[i] = byte(i*7 + 1)
		}
		ck.OriginalSourceIntent.Provenance = provenance
		intent, err := encodeImageSourceIntentV1(ck.OriginalSourceIntent)
		if err != nil {
			t.Fatalf("encode intent at %d: %v", length, err)
		}
		carrier := &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: intent}
		encoded, err := imageAuthorityTreeFixture(t, ck, carrier).Encode()
		if err != nil {
			t.Fatalf("encode envelope at %d: %v", length, err)
		}
		return len(encoded)
	}
	gap := mdbx.MaxMetadataBytes - sizeAt(0)
	if gap < 0 || gap%2 != 0 {
		t.Fatalf("fixture cannot reach the exact envelope fit: gap %d", gap)
	}
	length := gap / 2
	if got := sizeAt(length); got != mdbx.MaxMetadataBytes {
		t.Fatalf("exact fit: got %d, want %d", got, mdbx.MaxMetadataBytes)
	}
	ck.OriginalSourceIntent.Provenance = make([]byte, length)
	for i := range ck.OriginalSourceIntent.Provenance {
		ck.OriginalSourceIntent.Provenance[i] = byte(i*7 + 1)
	}
	intent, err := encodeImageSourceIntentV1(ck.OriginalSourceIntent)
	if err != nil {
		t.Fatalf("encode intent: %v", err)
	}
	carrier := &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: intent}
	tree := imageAuthorityTreeFixture(t, ck, carrier)
	if err := ClassifyImageAuthorityV1(tree); err != nil {
		t.Fatalf("exact-fit tree refused: %v", err)
	}
	ck.OriginalSourceIntent.Provenance = append(ck.OriginalSourceIntent.Provenance, 0x00)
	intent, err = encodeImageSourceIntentV1(ck.OriginalSourceIntent)
	if err != nil {
		t.Fatalf("encode intent over the bound: %v", err)
	}
	carrier.Payload = intent
	over := imageAuthorityTreeFixture(t, ck, carrier)
	if _, err := over.Encode(); err == nil {
		t.Fatal("envelope over MaxMetadataBytes encoded without error")
	}
	if err := ClassifyImageAuthorityV1(over); !errors.Is(err, ErrImageAuthorityMalformed) {
		t.Fatalf("over-bound classification: got %v, want malformed", err)
	}
}

func TestImageBaseHeightBoundaries(t *testing.T) {
	cases := []struct{ height, want uint64 }{
		{15120, 0},
		{15839, 0},
		{15840, 720},
		{20159, 4320},
		{20160, 5040},
		{4294967295, 4294951920},
	}
	for _, c := range cases {
		got, ok := ImageBaseHeightV1(c.height)
		if !ok || got != c.want {
			t.Fatalf("b(%d): got (%d, %v), want (%d, true)", c.height, got, ok, c.want)
		}
	}
}

func TestImageBaseHeightDomainRefusals(t *testing.T) {
	for _, height := range []uint64{0, 1, 15119, 0x100000000, math.MaxUint64} {
		if got, ok := ImageBaseHeightV1(height); ok {
			t.Fatalf("b(%d): accepted %d, want refusal", height, got)
		}
	}
}

func TestImageAfterBaseSupplyRecurrence(t *testing.T) {
	if got := ImageAfterBaseSupplyV1(0); got.Sign() != 0 {
		t.Fatalf("after-base supply at b=0: got %v, want 0", got)
	}
	firstSubsidy := new(big.Int).Rsh(new(big.Int).SetUint64(MINEABLE_CAP), uint(EMISSION_SPEED_FACTOR))
	if got := ImageAfterBaseSupplyV1(1); got.Cmp(firstSubsidy) != 0 {
		t.Fatalf("after-base supply at b=1: got %v, want the first block subsidy %v", got, firstSubsidy)
	}
	for _, base := range []uint64{1, 720, 721, 1441, 100000, 730000, 5775000} {
		want := new(big.Int)
		for height := uint64(1); height <= base; height++ {
			want.Add(want, new(big.Int).SetUint64(BlockSubsidyBig(height, want)))
		}
		if got := ImageAfterBaseSupplyV1(base); got.Cmp(want) != 0 {
			t.Fatalf("after-base supply at b=%d: got %v, want %v", base, got, want)
		}
	}
}

func TestImageCheckpointTruncationAndMutationSweep(t *testing.T) {
	pruned := imageCheckpointTestBase()
	pruned.Profile = ImageProfilePrunedV1
	pruned.OriginalSourceIntent.Profile = ImageProfilePrunedV1
	pruned.AdmittedCount, pruned.AdmittedBytes = 0, 0
	pruned.LastKey = [36]byte{}
	pruned.RightEdge = nil
	prunedComplete := imageCheckpointCompleteTestBase()
	prunedComplete.Profile = ImageProfilePrunedV1
	prunedComplete.OriginalSourceIntent.Profile = ImageProfilePrunedV1
	prunedComplete.ArchiveBodyCount = 0
	checkpoints := []ImageCheckpointV1{imageCheckpointTestBase(), imageCheckpointCompleteTestBase(), pruned, prunedComplete}
	for i, ck := range checkpoints {
		raw, err := ck.Encode()
		if err != nil {
			t.Fatalf("checkpoint %d: encode: %v", i, err)
		}
		for cut := 0; cut < len(raw); cut++ {
			if _, err := DecodeImageCheckpointV1(raw[:cut]); err == nil {
				t.Fatalf("checkpoint %d: truncated prefix of length %d accepted", i, cut)
			}
		}
		if _, err := DecodeImageCheckpointV1(append(append([]byte{}, raw...), 0x00)); err == nil {
			t.Fatalf("checkpoint %d: trailing byte accepted", i)
		}
		for _, pos := range []int{0, 65, 66, 427, 428, 431, 439} {
			for bit := 0; bit < 8; bit++ {
				flipped := append([]byte(nil), raw...)
				flipped[pos] ^= 1 << bit
				if _, err := DecodeImageCheckpointV1(flipped); err == nil {
					t.Fatalf("checkpoint %d: byte %d bit %d flip accepted", i, pos, bit)
				}
			}
		}
		tight := make([]byte, 520)
		copy(tight, raw[:520])
		if _, err := DecodeImageCheckpointV1(tight); err == nil {
			t.Fatalf("checkpoint %d: tight-capacity truncation accepted", i)
		}
	}
	intents := []ImageSourceIntentV1{
		{Profile: ImageProfileArchiveV1, TargetHeight: 20000, TargetHash: [32]byte{0x66}, BaseHeight: 4320, BaseHash: [32]byte{0x88}},
		{Replacement: true, OperatorMode: ImageSourceIntentEconomyV1, Profile: ImageProfilePrunedV1, TargetHeight: 15840, TargetHash: [32]byte{0x66}, BaseHeight: 720, BaseHash: [32]byte{0x88}},
	}
	for i, intent := range intents {
		raw, err := encodeImageSourceIntentV1(intent)
		if err != nil {
			t.Fatalf("intent %d: encode: %v", i, err)
		}
		for cut := 0; cut < len(raw); cut++ {
			if _, err := decodeImageSourceIntentV1(raw[:cut]); err == nil {
				t.Fatalf("intent %d: truncated prefix of length %d accepted", i, cut)
			}
		}
		if _, err := decodeImageSourceIntentV1(append(append([]byte{}, raw...), 0x00)); err == nil {
			t.Fatalf("intent %d: trailing byte accepted", i)
		}
		for _, pos := range []int{0, 1, 2, 83, 86} {
			for bit := 0; bit < 8; bit++ {
				flipped := append([]byte(nil), raw...)
				flipped[pos] ^= 1 << bit
				if _, err := decodeImageSourceIntentV1(flipped); err == nil {
					t.Fatalf("intent %d: byte %d bit %d flip accepted", i, pos, bit)
				}
			}
		}
	}
	validIntent, err := encodeImageSourceIntentV1(intents[0])
	if err != nil {
		t.Fatalf("encode intent fixture: %v", err)
	}
	zeroTargetHash := append([]byte(nil), validIntent...)
	copy(zeroTargetHash[11:43], make([]byte, 32))
	if _, err := decodeImageSourceIntentV1(zeroTargetHash); err == nil {
		t.Fatal("intent with zero target hash accepted")
	}
	zeroBaseHash := append([]byte(nil), validIntent...)
	copy(zeroBaseHash[51:83], make([]byte, 32))
	if _, err := decodeImageSourceIntentV1(zeroBaseHash); err == nil {
		t.Fatal("intent with zero base hash accepted")
	}
}

// TestImageCheckpointMaximumLastKeyWithTerminalEvidence pins the acceptance
// counterpart of the maximum last key rule: the maximum routing key has no
// successor, so it is valid as the admitted prefix last key exactly when
// terminal evidence follows it.
func TestImageCheckpointMaximumLastKeyWithTerminalEvidence(t *testing.T) {
	ck := imageCheckpointCompleteTestBase()
	ck.LastKey = imageTerminalRoutingKey()
	raw, err := ck.Encode()
	if err != nil {
		t.Fatalf("encode terminal checkpoint with maximum last key: %v", err)
	}
	decoded, err := DecodeImageCheckpointV1(raw)
	if err != nil {
		t.Fatalf("decode terminal checkpoint with maximum last key: %v", err)
	}
	if !decoded.Terminal || decoded.LastKey != imageTerminalRoutingKey() {
		t.Fatalf("round trip lost terminal last key: %+v", decoded)
	}
}
