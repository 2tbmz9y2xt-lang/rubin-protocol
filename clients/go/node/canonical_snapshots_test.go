//go:build cgo && (darwin || linux) && (amd64 || arm64)

package node

import (
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"reflect"
	"runtime"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/consensus"
)

type imageFixture struct {
	engine     *SyncEngine
	result     consensus.CanonicalImageResult
	oldApplied bool
	calls      int
}

// imageFacts pins one independently expected generation and the published first endpoint.
func imageFacts(applied bool) consensus.CanonicalImageFacts {
	f := consensus.CanonicalImageFacts{
		Origin: 1, DatabaseID: [32]byte{7}, Generation: 1, CommitmentVersion: 1, Assurance: 1,
		GenesisHash: decodeHexToBytes32("f063746adc88e7f7b63edc754fc76ccc9db96f9e08f3a09697e125b453421f30"),
		ChainID:     decodeHexToBytes32("a0843219272b9068c0318fd1ba86c17ce1a119c69dbeb5d9f7d1a88dfeb4c039"),
		RootDigest:  sha3.Sum256([]byte("RUBIN_UTXO_TREE_V1\x00")),
	}
	if applied {
		f.Applied, f.BlockHash, f.CumulativeChainwork[39] = true, f.GenesisHash, 1
		f.RootDigest = decodeHexToBytes32("c53b167dd819e13c2442bde23729bfe6c09d899624ebaf7e98e0bb44466c694b")
		f.LogicalStateBytes, f.UTXOEntries = 89, 1
	}
	return f
}

func imageImport() *consensus.CanonicalImageImport {
	return &consensus.CanonicalImageImport{
		OriginalDatabaseID: [32]byte{6}, OriginalCurrentID: 7, OriginalLagID: 8, OriginalRole: 1,
		EvidenceID: decodeHexToBytes32("9affa0c1517ebed2e777de92911124b072824cb0f5f526e8da042ece22cb87db"),
	}
}

// bindImageImport makes the image an import on its own active pair 7/8 of database 06.
func bindImageImport(v *consensus.CanonicalImageFacts) {
	v.DatabaseID, v.Generation, v.Assurance, v.Import = [32]byte{6}, 7, 2, imageImport()
}

// imagePresent describes the expected selection for activation at height one.
func imagePresent(applied bool) consensus.CanonicalImageResult {
	value := &consensus.CanonicalImageEvidence{CanonicalImageFacts: imageFacts(applied)}
	if applied {
		value.NextHeight, value.CapActive, value.CapBytes = 1, true, 1649267441664
	}
	return consensus.CanonicalImageResult{Kind: "PRESENT", Value: value}
}

func imageRegistry(t *testing.T, active bool) *consensus.CanonicalImageRegistry {
	t.Helper()
	var rows []consensus.CandidateRootCapRow
	if active {
		rows = []consensus.CandidateRootCapRow{{ChainID: imageFacts(true).ChainID, ActivationHeight: 1}}
	}
	registry, err := consensus.NewCandidateRootCapRegistry(rows)
	if err != nil {
		t.Fatal(err)
	}
	return registry.ImageRegistry()
}

// newImageFixture binds a single synchronous source without an installed storage owner.
func newImageFixture(t *testing.T, applied bool) *imageFixture {
	t.Helper()
	s := NewChainState()
	f := &imageFixture{engine: &SyncEngine{chainState: s}, result: imagePresent(applied), oldApplied: applied}
	s.imageSource = canonicalImageSource{
		current: imageFacts(applied), registry: imageRegistry(t, true),
		read: func() consensus.CanonicalImageResult {
			f.calls++
			return f.result
		},
	}
	return f
}

// newPublishedImageFixture keeps an independently observable tip through bound reads.
func newPublishedImageFixture(t *testing.T) *imageFixture {
	t.Helper()
	f := newImageFixture(t, true)
	f.publishGenesis(t)
	return f
}

// guarded enters through the terminal fence before borrowing the protected source.
func (f *imageFixture) guarded(expected consensus.CanonicalImageFacts) (consensus.CanonicalImageResult, bool) {
	s := f.engine.chainState
	if !s.admissionMu.RLockUnlessTerminal() {
		return consensus.CanonicalImageResult{}, false
	}
	defer s.admissionMu.RUnlock()
	return s.captureCanonicalImage(expected), true
}

func (f *imageFixture) capture(t *testing.T, expected consensus.CanonicalImageFacts) consensus.CanonicalImageResult {
	t.Helper()
	published := f.publication()
	source := &f.engine.chainState.imageSource
	bound, registry := copyImageFacts(source.current), source.registry
	before := f.calls
	got, entered := f.guarded(expected)
	if after := f.publication(); after != published {
		t.Errorf("current capture changed published state from %+v to %+v", published, after)
	}
	if source.registry != registry || !reflect.DeepEqual(source.current, bound) {
		t.Errorf("current capture changed the bound registry or image")
	}
	if !entered || f.calls != before+1 {
		t.Fatalf("guard entry %v, source calls %d, want one", entered, f.calls-before)
	}
	return got
}

// repeat reads the unchanged binding twice before inspecting either result.
func (f *imageFixture) repeat(t *testing.T, expected consensus.CanonicalImageFacts) [2]consensus.CanonicalImageResult {
	t.Helper()
	published := f.publication()
	before := f.calls
	first, entered := f.guarded(expected)
	after := f.publication()
	reads := f.calls - before
	next := f.capture(t, expected)
	published.requireUnchanged(t, after, f.publication())
	if !entered || reads != 1 {
		t.Fatalf("first guard entry %v, source calls %d, want one", entered, reads)
	}
	if f.engine.TerminalFaulted() || f.engine.mutationAllowed() != nil {
		t.Fatal("repeated capture changed mutation permission")
	}
	return [2]consensus.CanonicalImageResult{first, next}
}

// retry checks the next guarded operation on this owner before examining the latch.
func (f *imageFixture) retry(t *testing.T) {
	t.Helper()
	f.result = imagePresent(true)
	got := f.capture(t, imageFacts(true))
	requireImageValue(t, got, imagePresent(true))
	if f.engine.TerminalFaulted() || f.engine.mutationAllowed() != nil {
		t.Fatal("observation left a terminal fault")
	}
}

func requireImageValue(t *testing.T, got, want consensus.CanonicalImageResult) {
	t.Helper()
	if got.Kind != "PRESENT" || got.Cause != nil || !reflect.DeepEqual(got.Value, want.Value) {
		t.Fatalf("image = %s/%v/%+v, want PRESENT with %+v", got.Kind, got.Cause, got.Value, want.Value)
	}
}

func requireImageRefusal(t *testing.T, got consensus.CanonicalImageResult, kind consensus.CanonicalImageKind, cause error) {
	t.Helper()
	if got.Kind != kind || got.Value != nil {
		t.Fatalf("image = %s/%+v, want %s without value", got.Kind, got.Value, kind)
	}
	if !reflect.ValueOf(got.Cause).Equal(reflect.ValueOf(cause)) || !errors.Is(got.Cause, cause) {
		t.Fatalf("image cause %v, want %v", got.Cause, cause)
	}
}

func requireImageLocal(t *testing.T, got consensus.CanonicalImageResult) {
	t.Helper()
	requireImageRefusal(t, got, "LOCAL_INVARIANT", consensus.CanonicalImageError("invalid canonical image carrier"))
}

type imagePublication struct {
	view    chainStateView
	request HeaderRequest
}

// publication observes chain state independently of the bound image source.
func (f *imageFixture) publication() imagePublication {
	return imagePublication{view: f.engine.chainState.view(), request: f.engine.HeaderSyncRequest()}
}

// publishGenesis establishes a map-backed tip independent of the supplied image.
func (f *imageFixture) publishGenesis(t *testing.T) {
	t.Helper()
	target := consensus.POW_LIMIT
	if _, err := f.engine.chainState.ConnectBlock(devnetGenesisBlockBytes, &target, nil, devnetGenesisChainID); err != nil {
		t.Fatal(err)
	}
	hash := decodeHexToBytes32("8d48b863805b96e5fcb79ee9652cd6257ae352b2f52088af921212039f9e8aff")
	want := imagePublication{
		view:    chainStateView{hasTip: true, tipHash: hash, utxoCount: 1},
		request: HeaderRequest{HasFrom: true, FromHash: hash},
	}
	if got := f.publication(); got != want {
		t.Fatalf("published genesis = %+v, want %+v", got, want)
	}
}

func (p imagePublication) requireUnchanged(t *testing.T, after, next imagePublication) {
	t.Helper()
	if after != p || next != p {
		t.Fatalf("capture changed published state from %+v to %+v then %+v", p, after, next)
	}
}

// prepared checks the next admitted current read after releasing the transition guard.
func (f *imageFixture) prepared(t *testing.T, offer, expected consensus.CanonicalImageFacts, registry *consensus.CanonicalImageRegistry) consensus.CanonicalImageResult {
	t.Helper()
	old := imagePresent(f.oldApplied)
	source := &f.engine.chainState.imageSource
	bound := *source
	published := f.publication()
	before, fault := f.calls, f.engine.persistenceFault
	got := func() consensus.CanonicalImageResult {
		f.engine.mutationMu.Lock()
		defer f.engine.mutationMu.Unlock()
		s := f.engine.chainState
		s.admissionMu.Lock()
		defer s.admissionMu.Unlock()
		return s.capturePreparedImage(offer, expected, registry)
	}()
	after := f.publication()
	reads := f.calls - before
	current := f.capture(t, old.Value.CanonicalImageFacts)
	published.requireUnchanged(t, after, f.publication())
	if reads != 0 {
		t.Fatalf("prepared capture read current %d times", reads)
	}
	requireImageValue(t, current, old)
	if source.registry != bound.registry || source.current != bound.current {
		t.Fatal("prepared capture changed the current registry or image")
	}
	if f.engine.persistenceFault != fault || f.engine.TerminalFaulted() || f.engine.mutationAllowed() != nil {
		t.Fatal("prepared capture changed the terminal fault or mutation permission")
	}
	return got
}

func TestCanonicalImageEvidencePrepared(t *testing.T) {
	t.Run("multipleRows", checkImageActivationRows)
	for _, tc := range []struct {
		name       string
		generation uint64
	}{
		{"sameGeneration", 1},
		{"distinctGeneration", 9},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newImageFixture(t, false)
			requireImageValue(t, f.capture(t, imageFacts(false)), imagePresent(false))
			offer, want := imageFacts(true), imagePresent(true)
			offer.Origin, offer.Generation = 2, tc.generation
			want.Value.Origin, want.Value.Generation = 2, tc.generation
			registry := imageRegistry(t, true)
			got := f.prepared(t, offer, want.Value.CanonicalImageFacts, registry)
			requireImageValue(t, got, want)
			offer.ChainID[0] ^= 1
			otherWant := *want.Value
			otherWant.ChainID[0] ^= 1
			otherWant.CapActive, otherWant.CapBytes = false, 0
			other := f.prepared(t, offer, otherWant.CanonicalImageFacts, registry)
			requireImageValue(t, other, consensus.CanonicalImageResult{Kind: "PRESENT", Value: &otherWant})
			requireImageValue(t, got, want)
		})
	}
}

// checkImageActivationRows observes the same wide operands through final and guarded current capture.
func checkImageActivationRows(t *testing.T) {
	registry, err := consensus.NewCandidateRootCapRegistry([]consensus.CandidateRootCapRow{
		{ChainID: [32]byte{8}, ActivationHeight: 0},
		{ChainID: imageFacts(true).ChainID, ActivationHeight: 0xffffffff},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name                        string
		next, total, entries, limit uint64
	}{
		{"beforeLast", 4294967294, 89, 1, 0},
		{"atLast", 4294967295, 89, 1, 1649267441664},
		{"pastLast", 4294967296, 371709791468257280, 6637674387472384, 1649267441664},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newImageFixture(t, false)
			want := imagePresent(true)
			v := want.Value
			v.Height, v.BlockHash, v.NextHeight = tc.next-1, [32]byte{0xac}, tc.next
			binary.BigEndian.PutUint64(v.CumulativeChainwork[32:], tc.next)
			v.LogicalStateBytes, v.UTXOEntries = tc.total, tc.entries
			v.CapActive, v.CapBytes = tc.limit != 0, tc.limit
			final := *v
			final.Origin = 2
			got := f.prepared(t, final.CanonicalImageFacts, final.CanonicalImageFacts, registry.ImageRegistry())
			requireImageValue(t, got, consensus.CanonicalImageResult{Kind: "PRESENT", Value: &final})
			input := *v
			f.result.Value = &input
			source := &f.engine.chainState.imageSource
			source.current, source.registry = input.CanonicalImageFacts, registry.ImageRegistry()
			for _, current := range f.repeat(t, v.CanonicalImageFacts) {
				requireImageValue(t, current, want)
			}
		})
	}
}

func TestCanonicalImageEvidencePreparedRefusal(t *testing.T) {
	t.Run("identity", checkPreparedImageIdentity)
	t.Run("expected", func(t *testing.T) { checkImageExpectation(t, "prepared") })
	t.Run("countWithinBounds", func(t *testing.T) {
		f := newImageFixture(t, false)
		registry := imageRegistry(t, true)
		want := imagePresent(true)
		want.Value.Origin, want.Value.LogicalStateBytes = 2, 112
		expected := want.Value.CanonicalImageFacts
		offer := expected
		offer.UTXOEntries = 2
		two := imagePresent(true)
		two.Value.Origin, two.Value.LogicalStateBytes, two.Value.UTXOEntries = 2, 112, 2
		requireImageValue(t, f.prepared(t, offer, offer, registry), two)
		got := f.prepared(t, offer, expected, registry)
		retry := f.prepared(t, expected, expected, registry)
		requireImageLocal(t, got)
		requireImageValue(t, retry, want)
	})
	cases := []struct {
		name   string
		change func(*consensus.CanonicalImageFacts)
	}{
		{"currentOrigin", func(f *consensus.CanonicalImageFacts) { f.Origin = 1 }},
		{"endpoint", func(f *consensus.CanonicalImageFacts) {
			f.Height, f.BlockHash, f.CumulativeChainwork[39] = 1, [32]byte{0xac}, 2
		}},
		{"count", func(f *consensus.CanonicalImageFacts) { f.UTXOEntries++ }},
		{"bytes", func(f *consensus.CanonicalImageFacts) { f.LogicalStateBytes++ }},
		{"generation", func(f *consensus.CanonicalImageFacts) { f.Generation = 9 }},
		{"old", func(f *consensus.CanonicalImageFacts) { *f = imageFacts(false); f.Origin = 2 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newImageFixture(t, false)
			expected := imageFacts(true)
			expected.Origin = 2
			offer := expected
			tc.change(&offer)
			registry := imageRegistry(t, true)
			got := f.prepared(t, offer, expected, registry)
			retry := f.prepared(t, expected, expected, registry)
			requireImageLocal(t, got)
			want := imagePresent(true)
			want.Value.Origin = 2
			requireImageValue(t, retry, want)
		})
	}
}

// checkPreparedImageIdentity compares two structurally admissible offers that differ in one field.
// The database differs under full history because an import binds its image to the database it names.
func checkPreparedImageIdentity(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*consensus.CanonicalImageFacts)
	}{
		{"database", func(v *consensus.CanonicalImageFacts) { v.DatabaseID[0] = 5 }},
		{"work", func(v *consensus.CanonicalImageFacts) { v.CumulativeChainwork[39] = 2 }},
		{"evidence", func(v *consensus.CanonicalImageFacts) { v.Import.EvidenceID[0] ^= 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newImageFixture(t, false)
			registry := imageRegistry(t, true)
			want := imagePresent(true)
			if tc.name != "database" {
				bindImageImport(&want.Value.CanonicalImageFacts)
			}
			want.Value.Origin = 2
			expected := copyImageFacts(want.Value.CanonicalImageFacts)
			offer := copyImageFacts(expected)
			tc.change(&offer)
			changed := *want.Value
			changed.CanonicalImageFacts = copyImageFacts(offer)
			match := copyImageFacts(offer)
			control := f.prepared(t, offer, match, registry)
			requireImageValue(t, control, consensus.CanonicalImageResult{Kind: "PRESENT", Value: &changed})
			got := f.prepared(t, offer, expected, registry)
			retry := f.prepared(t, expected, expected, registry)
			requireImageLocal(t, got)
			requireImageValue(t, retry, want)
		})
	}
}

// checkImageExpectation varies one participant in a previously matching image.
func checkImageExpectation(t *testing.T, path string) {
	for _, tc := range []struct {
		name   string
		change func(*consensus.CanonicalImageFacts)
	}{
		{"origin", func(v *consensus.CanonicalImageFacts) { v.Origin = 3 - v.Origin }},
		{"database", func(v *consensus.CanonicalImageFacts) { v.DatabaseID[0] = 5 }},
		{"chain", func(v *consensus.CanonicalImageFacts) { v.ChainID[0] ^= 1 }},
		{"genesis", func(v *consensus.CanonicalImageFacts) { v.GenesisHash[0] ^= 1 }},
		{"generation", func(v *consensus.CanonicalImageFacts) { v.Generation = 9 }},
		{"commitment", func(v *consensus.CanonicalImageFacts) { v.CommitmentVersion = 2 }},
		{"root", func(v *consensus.CanonicalImageFacts) { v.RootDigest[0] ^= 1 }},
		{"applied", func(v *consensus.CanonicalImageFacts) { v.Applied = false }},
		{"height", func(v *consensus.CanonicalImageFacts) { v.Height = 2 }},
		{"hash", func(v *consensus.CanonicalImageFacts) { v.BlockHash = [32]byte{0xad} }},
		{"work", func(v *consensus.CanonicalImageFacts) { v.CumulativeChainwork[39] = 3 }},
		{"bytes", func(v *consensus.CanonicalImageFacts) { v.LogicalStateBytes++ }},
		{"count", func(v *consensus.CanonicalImageFacts) { v.UTXOEntries = 2 }},
		{"assurance", func(v *consensus.CanonicalImageFacts) { v.Assurance = 1 }},
		{"missingImport", func(v *consensus.CanonicalImageFacts) { v.Import = nil }},
		{"fullHistory", func(v *consensus.CanonicalImageFacts) { v.Assurance, v.Import = 1, nil }},
		{"originalDatabase", func(v *consensus.CanonicalImageFacts) { v.Import.OriginalDatabaseID[0] = 5 }},
		{"originalCurrent", func(v *consensus.CanonicalImageFacts) { v.Import.OriginalCurrentID = 9 }},
		{"originalLag", func(v *consensus.CanonicalImageFacts) { v.Import.OriginalLagID = 10 }},
		{"originalPair", func(v *consensus.CanonicalImageFacts) { v.Import.OriginalCurrentID, v.Import.OriginalLagID = 9, 10 }},
		{"originalRole", func(v *consensus.CanonicalImageFacts) { v.Import.OriginalRole = 2 }},
		{"evidence", func(v *consensus.CanonicalImageFacts) { v.Import.EvidenceID[0] ^= 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := imagePresent(true)
			v := want.Value
			v.Height, v.BlockHash, v.NextHeight = 1, [32]byte{0xac}, 2
			v.CumulativeChainwork[39], v.LogicalStateBytes = 2, 112
			if tc.name == "height" {
				v.CumulativeChainwork[39] = 3
			}
			if path == "prepared" {
				v.Origin = 2
			}
			bindImageImport(&v.CanonicalImageFacts)
			stale := copyImageFacts(v.CanonicalImageFacts)
			tc.change(&stale)
			checkStaleImage(t, path, want, stale)
		})
	}
}

// copyImageFacts separates the import reference from the original facts.
func copyImageFacts(facts consensus.CanonicalImageFacts) consensus.CanonicalImageFacts {
	if facts.Import != nil {
		ref := *facts.Import
		facts.Import = &ref
	}
	return facts
}

// staleTarget identifies the single input that differs during the refused observation.
func (f *imageFixture) staleTarget(t *testing.T, path string, expected *consensus.CanonicalImageFacts) *consensus.CanonicalImageFacts {
	t.Helper()
	switch path {
	case "source":
		return &f.engine.chainState.imageSource.current
	case "value":
		return &f.result.Value.CanonicalImageFacts
	case "prepared", "expected":
		return expected
	default:
		t.Fatalf("unknown image input %q", path)
		return nil
	}
}

// checkStaleImage restores only the changed participant before retrying on the same owner.
func checkStaleImage(t *testing.T, path string, want consensus.CanonicalImageResult, stale consensus.CanonicalImageFacts) {
	t.Helper()
	f := newPublishedImageFixture(t)
	offer := copyImageFacts(want.Value.CanonicalImageFacts)
	expected := copyImageFacts(offer)
	source := &f.engine.chainState.imageSource
	if offer.Origin == 1 {
		source.current = offer
		input := *want.Value
		input.CanonicalImageFacts = copyImageFacts(offer)
		f.result.Value = &input
	}
	observe := func() consensus.CanonicalImageResult {
		if offer.Origin == 2 {
			return f.prepared(t, offer, expected, source.registry)
		}
		return f.capture(t, expected)
	}
	registry := source.registry
	control := observe()
	changed := f.staleTarget(t, path, &expected)
	original := *changed
	*changed = copyImageFacts(stale)
	got := observe()
	unchanged := source.registry == registry && reflect.DeepEqual(*changed, stale)
	*changed = original
	retry := observe()
	requireImageValue(t, control, want)
	requireImageLocal(t, got)
	requireImageValue(t, retry, want)
	if !unchanged {
		t.Fatal("capture changed the supplied registry or image facts")
	}
	if f.engine.TerminalFaulted() || f.engine.mutationAllowed() != nil {
		t.Fatal("stale image changed mutation permission")
	}
}

func TestCanonicalImageEvidencePreparedRegistry(t *testing.T) {
	t.Run("applied", func(t *testing.T) {
		f := newPublishedImageFixture(t)
		registry := imageRegistry(t, false)
		final := imageFacts(true)
		final.Origin = 2
		stale := final
		stale.Generation = 9
		refused := f.prepared(t, final, stale, registry)
		retry := f.prepared(t, final, final, registry)
		requireImageLocal(t, refused)
		want := imagePresent(true)
		want.Value.Origin = 2
		want.Value.CapActive, want.Value.CapBytes = false, 0
		requireImageValue(t, retry, want)
	})
	for _, tc := range []struct {
		name     string
		registry *consensus.CanonicalImageRegistry
	}{
		{"missing", nil},
		{"unvalidated", new(consensus.CanonicalImageRegistry)},
		{"empty", imageRegistry(t, false)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newImageFixture(t, false)
			expected := imageFacts(true)
			expected.Origin = 2
			got := f.prepared(t, expected, expected, tc.registry)
			want := imagePresent(true)
			want.Value.Origin = 2
			want.Value.CapActive, want.Value.CapBytes = false, 0
			if tc.name == "empty" {
				requireImageValue(t, got, want)
			} else {
				retry := f.prepared(t, expected, expected, imageRegistry(t, false))
				requireImageRefusal(t, got, "UNAVAILABLE", consensus.CanonicalImageError("canonical image registry missing"))
				requireImageValue(t, retry, want)
				stale := expected
				stale.Generation = 9
				got = f.prepared(t, expected, stale, tc.registry)
				retry = f.prepared(t, expected, expected, imageRegistry(t, false))
				requireImageRefusal(t, got, "UNAVAILABLE", consensus.CanonicalImageError("canonical image registry missing"))
				requireImageValue(t, retry, want)
			}
		})
	}
}

func TestCanonicalImageEvidencePriority(t *testing.T) {
	f := newPublishedImageFixture(t)
	expected := imageFacts(true)
	expected.Generation = 9
	leaf := errors.New("stored logical total out of bounds")
	native := &canonicalStoreIntegrityError{cause: leaf}
	wrapped := fmt.Errorf("current counters: %w", native)
	f.result = consensus.CanonicalImageResult{Kind: "STORE_INTEGRITY", Cause: wrapped}
	failure := f.capture(t, expected)
	f.result = imagePresent(true)
	healthy := f.capture(t, expected)
	f.retry(t)
	requireImageRefusal(t, failure, "STORE_INTEGRITY", wrapped)
	requireImageCauseChain(t, failure.Cause, native, leaf)
	requireImageLocal(t, healthy)

	f.result = consensus.CanonicalImageResult{Kind: "STORE_INTEGRITY", Cause: consensus.ImageCounterMismatch}
	direct := f.capture(t, expected)
	f.retry(t)
	requireImageRefusal(t, direct, "STORE_INTEGRITY", consensus.CanonicalImageError("canonical image counter mismatch"))
	stale := f.capture(t, imageFacts(false))
	f.retry(t)
	requireImageLocal(t, stale)
	t.Run("expected", func(t *testing.T) { checkImageExpectation(t, "expected") })
}

// requireImageCauseChain checks the typed wrapper and the original error below it.
func requireImageCauseChain(t *testing.T, cause error, native *canonicalStoreIntegrityError, leaf error) {
	t.Helper()
	var original *canonicalStoreIntegrityError
	if !errors.As(cause, &original) || original != native {
		t.Fatal("observation lost the original typed cause")
	}
	if !reflect.ValueOf(errors.Unwrap(cause)).Equal(reflect.ValueOf(native)) {
		t.Fatal("observation changed the wrapped cause")
	}
	if !reflect.ValueOf(errors.Unwrap(original)).Equal(reflect.ValueOf(leaf)) || !errors.Is(cause, leaf) {
		t.Fatal("observation changed the underlying error")
	}
}

func TestCanonicalImageEvidenceLocal(t *testing.T) {
	t.Run("value", func(t *testing.T) { checkImageExpectation(t, "value") })
	t.Run("detached", checkDetachedCurrent)
	cases := []struct {
		name   string
		change func(*consensus.CanonicalImageEvidence)
	}{
		{"generation", func(v *consensus.CanonicalImageEvidence) { v.Generation = 9 }},
		{"database", func(v *consensus.CanonicalImageEvidence) { v.DatabaseID[0]++ }},
		{"chain", func(v *consensus.CanonicalImageEvidence) { v.ChainID[0]++ }},
		{"genesis", func(v *consensus.CanonicalImageEvidence) { v.GenesisHash[0]++ }},
		{"commitment", func(v *consensus.CanonicalImageEvidence) { v.CommitmentVersion++ }},
		{"root", func(v *consensus.CanonicalImageEvidence) { v.RootDigest[0]++ }},
		{"applied", func(v *consensus.CanonicalImageEvidence) { v.Applied = false }},
		{"height", func(v *consensus.CanonicalImageEvidence) { v.Height = 1 }},
		{"tip", func(v *consensus.CanonicalImageEvidence) { v.BlockHash[0]++ }},
		{"work", func(v *consensus.CanonicalImageEvidence) { v.CumulativeChainwork[39]++ }},
		{"total", func(v *consensus.CanonicalImageEvidence) { v.LogicalStateBytes++ }},
		{"count", func(v *consensus.CanonicalImageEvidence) { v.UTXOEntries++ }},
		{"origin", func(v *consensus.CanonicalImageEvidence) { v.Origin = 3 }},
		{"final", func(v *consensus.CanonicalImageEvidence) { v.Origin = 2 }},
		{"nextZero", func(v *consensus.CanonicalImageEvidence) { v.NextHeight = 0 }},
		{"nextTwo", func(v *consensus.CanonicalImageEvidence) { v.NextHeight = 2 }},
		{"activeZero", func(v *consensus.CanonicalImageEvidence) { v.CapBytes = 0 }},
		{"activeShort", func(v *consensus.CanonicalImageEvidence) { v.CapBytes = 1649267441663 }},
		{"activeOff", func(v *consensus.CanonicalImageEvidence) { v.CapActive, v.CapBytes = false, 0 }},
		{"wrongBit", func(v *consensus.CanonicalImageEvidence) { v.CapActive = false }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newPublishedImageFixture(t)
			tc.change(f.result.Value)
			got := f.capture(t, imageFacts(true))
			f.retry(t)
			requireImageLocal(t, got)
		})
	}
}

// checkDetachedCurrent changes the caller's first copy before reading the same full-history image.
func checkDetachedCurrent(t *testing.T) {
	f := newPublishedImageFixture(t)
	first := f.capture(t, imageFacts(true))
	if first.Value != nil {
		first.Value.LogicalStateBytes++
	}
	next := f.capture(t, imageFacts(true))
	want, changed := imagePresent(true), imagePresent(true)
	changed.Value.LogicalStateBytes = 90
	requireImageValue(t, next, want)
	requireImageValue(t, f.result, want)
	requireImageValue(t, first, changed)
	if f.engine.chainState.imageSource.current != imageFacts(true) {
		t.Fatal("returned image changed the protected binding")
	}
	f.result.Value.RootDigest[0] ^= 1
	first.Value.UTXOEntries++
	changed.Value.UTXOEntries = 2
	requireImageValue(t, next, want)
	requireImageValue(t, first, changed)
	if f.engine.TerminalFaulted() || f.engine.mutationAllowed() != nil {
		t.Fatal("detached capture changed mutation permission")
	}
}

func TestCanonicalImageEvidenceInactive(t *testing.T) {
	for _, tc := range []struct {
		name   string
		active bool
		limit  uint64
	}{
		{"inactive", false, 0},
		{"extra", false, 1},
		{"active", true, 1649267441664},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPublishedImageFixture(t)
			f.engine.chainState.imageSource.registry = imageRegistry(t, false)
			f.result.Value.CapActive, f.result.Value.CapBytes = tc.active, tc.limit
			want := imagePresent(true)
			want.Value.CapActive, want.Value.CapBytes = false, 0
			got := f.capture(t, imageFacts(true))
			f.result = imagePresent(true)
			f.result.Value.CapActive, f.result.Value.CapBytes = false, 0
			retry := f.capture(t, imageFacts(true))
			if tc.limit == 0 {
				requireImageValue(t, got, want)
			} else {
				requireImageLocal(t, got)
			}
			requireImageValue(t, retry, want)
			if f.engine.TerminalFaulted() || f.engine.mutationAllowed() != nil {
				t.Fatal("inactive capture changed mutation permission")
			}
		})
	}
}

// Keep the source, expectation and returned fields equal to isolate structural validation.
func TestCanonicalImageEvidenceStructure(t *testing.T) {
	t.Run("repeatedGenesis", checkRepeatedGenesis)
	t.Run("applied", checkAppliedImageBounds)
	for _, tc := range []struct {
		name    string
		applied bool
		change  func(*consensus.CanonicalImageEvidence)
	}{
		{"origin", true, func(v *consensus.CanonicalImageEvidence) { v.Origin = 3 }},
		{"zeroOrigin", true, func(v *consensus.CanonicalImageEvidence) { v.Origin = 0 }},
		{"finalOrigin", true, func(v *consensus.CanonicalImageEvidence) { v.Origin = 2 }},
		{"database", true, func(v *consensus.CanonicalImageEvidence) { v.DatabaseID = [32]byte{} }},
		{"generation", true, func(v *consensus.CanonicalImageEvidence) { v.Generation = 0 }},
		{"commitment", true, func(v *consensus.CanonicalImageEvidence) { v.CommitmentVersion = 2 }},
		{"chain", true, func(v *consensus.CanonicalImageEvidence) { v.ChainID = [32]byte{}; v.CapActive, v.CapBytes = false, 0 }},
		{"genesis", false, func(v *consensus.CanonicalImageEvidence) { v.GenesisHash = [32]byte{} }},
		{"initialHash", true, func(v *consensus.CanonicalImageEvidence) { v.BlockHash[0]++ }},
		{"zeroWork", true, func(v *consensus.CanonicalImageEvidence) { v.CumulativeChainwork = [40]byte{} }},
		{"excessWork", true, func(v *consensus.CanonicalImageEvidence) { v.CumulativeChainwork[3] = 1 }},
		{"wrapped", true, func(v *consensus.CanonicalImageEvidence) {
			v.Height, v.NextHeight, v.BlockHash = ^uint64(0), 0, [32]byte{0xac}
			v.CumulativeChainwork, v.RootDigest = [40]byte{31: 1}, imageFacts(false).RootDigest
			v.LogicalStateBytes, v.UTXOEntries, v.CapActive, v.CapBytes = 0, 0, false, 0
		}},
		{"aboveHeight", true, func(v *consensus.CanonicalImageEvidence) {
			v.Height, v.NextHeight, v.BlockHash = 4294967296, 4294967297, [32]byte{0xac}
			v.CumulativeChainwork = [40]byte{35: 1, 39: 1}
		}},
		{"emptyHeight", false, func(v *consensus.CanonicalImageEvidence) { v.Height = 1 }},
		{"emptyHash", false, func(v *consensus.CanonicalImageEvidence) { v.BlockHash = v.GenesisHash }},
		{"emptyWork", false, func(v *consensus.CanonicalImageEvidence) { v.CumulativeChainwork[39] = 1 }},
		{"emptyRoot", false, func(v *consensus.CanonicalImageEvidence) { v.RootDigest[0]++ }},
		{"emptyImported", false, func(v *consensus.CanonicalImageEvidence) { bindImageImport(&v.CanonicalImageFacts) }},
		{"unknownAssurance", true, func(v *consensus.CanonicalImageEvidence) { v.Assurance = 3 }},
		{"fullWithImport", true, func(v *consensus.CanonicalImageEvidence) { bindImageImport(&v.CanonicalImageFacts); v.Assurance = 1 }},
		{"missingImport", true, func(v *consensus.CanonicalImageEvidence) { v.Assurance = 2 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPublishedImageFixture(t)
			f.result = imagePresent(tc.applied)
			tc.change(f.result.Value)
			expected := f.result.Value.CanonicalImageFacts
			f.engine.chainState.imageSource.current = expected
			got := f.capture(t, expected)
			f.engine.chainState.imageSource.current = imageFacts(true)
			f.retry(t)
			requireImageLocal(t, got)
		})
	}
}

func checkAppliedImageBounds(t *testing.T) {
	empty := decodeHexToBytes32("0a978e2cf0e03934b2ec7c369b301f8f3a687aed501227a7af76730a8e64f8bb")
	root := imageFacts(true).RootDigest
	for _, tc := range []struct {
		name                 string
		next, total, entries uint64
		root                 [32]byte
		work                 [40]byte
		valid                bool
	}{
		{"minimumWork", 2, 89, 1, root, [40]byte{39: 2}, true},
		{"shortWork", 2, 89, 1, root, [40]byte{39: 1}, false},
		{"maximumWork", 1, 89, 1, root, [40]byte{7: 1}, true},
		{"excessWork", 1, 89, 1, root, [40]byte{7: 1, 39: 1}, false},
		{"empty", 2, 0, 0, empty, [40]byte{39: 2}, true},
		{"emptyWithLeaf", 2, 0, 0, root, [40]byte{39: 2}, false},
		{"entryWithEmptyRoot", 2, 89, 1, empty, [40]byte{39: 2}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPublishedImageFixture(t)
			v := f.result.Value
			if tc.next == 2 {
				v.Height, v.BlockHash = 1, [32]byte{0xac}
			}
			v.RootDigest, v.CumulativeChainwork, v.NextHeight = tc.root, tc.work, tc.next
			v.LogicalStateBytes, v.UTXOEntries = tc.total, tc.entries
			expected := v.CanonicalImageFacts
			s := f.engine.chainState
			s.imageSource.current = expected
			if tc.valid {
				want := consensus.CanonicalImageEvidence{CanonicalImageFacts: expected, NextHeight: tc.next, CapActive: true, CapBytes: 1649267441664}
				for _, got := range f.repeat(t, expected) {
					requireImageValue(t, got, consensus.CanonicalImageResult{Kind: "PRESENT", Value: &want})
				}
			} else {
				got := f.capture(t, expected)
				s.imageSource.current = imageFacts(true)
				f.retry(t)
				requireImageLocal(t, got)
			}
		})
	}
}

func checkRepeatedGenesis(t *testing.T) {
	f := newPublishedImageFixture(t)
	v := f.result.Value
	v.Height, v.NextHeight, v.CumulativeChainwork[39] = 1, 2, 2
	v.BlockHash = [32]byte{0xac}
	s := f.engine.chainState
	s.imageSource.current = v.CanonicalImageFacts
	want := imagePresent(true)
	want.Value.Height, want.Value.NextHeight = 1, 2
	want.Value.BlockHash, want.Value.CumulativeChainwork[39] = [32]byte{0xac}, 2
	requireImageValue(t, f.capture(t, v.CanonicalImageFacts), want)
	v.BlockHash = v.GenesisHash
	s.imageSource.current = v.CanonicalImageFacts
	got := f.capture(t, v.CanonicalImageFacts)
	s.imageSource.current = imageFacts(true)
	f.retry(t)
	requireImageLocal(t, got)
}

// A zero original pair selects full history.
func TestCanonicalImageEvidenceGenerations(t *testing.T) {
	const last = math.MaxUint64 - 2
	for _, tc := range []struct {
		name                   string
		current, original, lag uint64
		valid                  bool
	}{
		{"imported", 7, 7, 8, true},
		{"olderPair", 9, 7, 8, false},
		{"zero", 0, 0, 0, false},
		{"lastCurrent", last, 0, 0, true},
		{"noNext", last + 1, 0, 0, false},
		{"noLag", last + 2, 0, 0, false},
		{"initialPair", 1, 1, 2, false},
		{"belowFirstImport", 2, 2, 3, false},
		{"firstImport", 3, 3, 4, true},
		{"gap", 7, 7, 9, false},
		{"reversed", 8, 8, 7, false},
		{"lastImport", last, last, last + 1, true},
		{"exhaustedImport", 7, last + 1, last + 2, false},
		{"wrappedImport", 7, last + 2, 0, false},
	} {
		want := imagePresent(true)
		if tc.original != 0 {
			bindImageImport(&want.Value.CanonicalImageFacts)
			want.Value.Import.OriginalCurrentID, want.Value.Import.OriginalLagID = tc.original, tc.lag
		}
		want.Value.Generation = tc.current
		t.Run(tc.name+"/current", func(t *testing.T) { checkImageGeneration(t, want, 1, tc.valid) })
		t.Run(tc.name+"/prepared", func(t *testing.T) { checkImageGeneration(t, want, 2, tc.valid) })
	}
}

// checkImageGeneration keeps source, value and expectation equal and restores the source before the next read.
func checkImageGeneration(t *testing.T, want consensus.CanonicalImageResult, origin consensus.CanonicalImageOrigin, valid bool) {
	f := newPublishedImageFixture(t)
	s := f.engine.chainState
	want.Value.Origin = origin
	offer := copyImageFacts(want.Value.CanonicalImageFacts)
	var got consensus.CanonicalImageResult
	if origin == 2 {
		got = f.prepared(t, offer, want.Value.CanonicalImageFacts, s.imageSource.registry)
	} else {
		s.imageSource.current = offer
		f.result.Value.CanonicalImageFacts = offer
		got = f.capture(t, want.Value.CanonicalImageFacts)
		s.imageSource.current = imageFacts(true)
		f.retry(t)
	}
	if valid {
		requireImageValue(t, got, want)
	} else {
		requireImageLocal(t, got)
	}
}

func TestCanonicalImageEvidenceImport(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*consensus.CanonicalImageImport)
	}{
		{"database", func(ref *consensus.CanonicalImageImport) { ref.OriginalDatabaseID = [32]byte{} }},
		{"current", func(ref *consensus.CanonicalImageImport) { ref.OriginalCurrentID = 0 }},
		{"lag", func(ref *consensus.CanonicalImageImport) { ref.OriginalLagID = 0 }},
		{"same", func(ref *consensus.CanonicalImageImport) { ref.OriginalLagID = 7 }},
		{"role", func(ref *consensus.CanonicalImageImport) { ref.OriginalRole = 2 }},
		{"zeroRole", func(ref *consensus.CanonicalImageImport) { ref.OriginalRole = 0 }},
		{"evidence", func(ref *consensus.CanonicalImageImport) { ref.EvidenceID[0]++ }},
		{"otherDatabase", func(ref *consensus.CanonicalImageImport) { ref.OriginalDatabaseID[0] = 5 }},
		{"otherPair", func(ref *consensus.CanonicalImageImport) { ref.OriginalCurrentID, ref.OriginalLagID = 9, 10 }},
		{"detached", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPublishedImageFixture(t)
			bindImageImport(&f.result.Value.CanonicalImageFacts)
			expected := imageFacts(true)
			bindImageImport(&expected)
			if tc.change != nil {
				tc.change(f.result.Value.Import)
				switch tc.name {
				case "database", "current", "lag", "same", "role", "zeroRole":
					tc.change(expected.Import)
				}
			}
			bound := copyImageFacts(expected)
			f.engine.chainState.imageSource.current = bound
			if tc.change == nil {
				results := f.repeat(t, expected)
				f.result.Value.Import.EvidenceID[0]++
				expected.Import.EvidenceID[0]++
				bound.Import.EvidenceID[0]++
				want := imagePresent(true)
				bindImageImport(&want.Value.CanonicalImageFacts)
				for _, got := range results {
					requireImageValue(t, got, want)
				}
			} else {
				got := f.capture(t, expected)
				f.engine.chainState.imageSource.current = imageFacts(true)
				f.retry(t)
				requireImageLocal(t, got)
			}
		})
	}
}

func TestCanonicalImageEvidenceShapes(t *testing.T) {
	t.Run("causeChain", checkImageCauseChain)
	t.Run("missingValueAndInvalidGeneration", func(t *testing.T) {
		f := newPublishedImageFixture(t)
		expected := imageFacts(true)
		expected.Generation = 0
		f.engine.chainState.imageSource.current = expected
		f.result.Value = nil
		requireImageLocal(t, expected.CheckedCurrentImage(nil, f.engine.chainState.imageSource.registry))
		got := f.capture(t, expected)
		f.engine.chainState.imageSource.current = imageFacts(true)
		f.retry(t)
		requireImageLocal(t, got)
	})
	t.Run("directPairFailure", func(t *testing.T) {
		f := newPublishedImageFixture(t)
		f.result = consensus.CanonicalImageResult{Kind: "UNAVAILABLE", Cause: consensus.ImagePairUnavailable}
		got := f.capture(t, imageFacts(true))
		f.retry(t)
		requireImageRefusal(t, got, "UNAVAILABLE", consensus.CanonicalImageError("canonical image pair unavailable"))
	})
	for _, kind := range []consensus.CanonicalImageKind{"PRESENT", "UNAVAILABLE", "STORE_INTEGRITY", "LOCAL_INVARIANT", "unknown", ""} {
		for _, value := range []bool{false, true} {
			for _, cause := range []string{"nil", "wrapped", "typedNil"} {
				t.Run(fmt.Sprintf("%s/value_%t/%s", kind, value, cause), func(t *testing.T) {
					checkImageShape(t, kind, value, cause)
				})
			}
		}
	}
}

func checkImageCauseChain(t *testing.T) {
	native := &canonicalStoreIntegrityError{}
	var typedNil *canonicalStoreIntegrityError
	single := errors.Join(native)
	multiple := errors.Join(native, consensus.ImageRegistryMissing)
	for _, tc := range []struct {
		name  string
		cause error
		valid bool
	}{
		{"leaf", native, true},
		{"singleJoin", single, true},
		{"wrappedSingleJoin", fmt.Errorf("observation: %w", single), true},
		{"emptyGroup", &atomicWriteError{}, false},
		{"multiple", multiple, false},
		{"wrappedMultiple", fmt.Errorf("observation: %w", multiple), false},
		{"joinedMultiple", errors.Join(multiple), false},
		{"wrappedTypedNil", &canonicalStoreIntegrityError{cause: typedNil}, false},
		{"joinedTypedNil", errors.Join(typedNil), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPublishedImageFixture(t)
			f.result = consensus.CanonicalImageResult{Kind: "STORE_INTEGRITY", Cause: tc.cause}
			got := f.capture(t, imageFacts(true))
			f.retry(t)
			if !tc.valid {
				requireImageLocal(t, got)
				return
			}
			requireImageRefusal(t, got, "STORE_INTEGRITY", tc.cause)
			var lower *canonicalStoreIntegrityError
			if !errors.As(got.Cause, &lower) || lower != native {
				t.Fatal("image failure changed the underlying cause")
			}
			if !errors.Is(got.Cause, native) || errors.Unwrap(lower) != nil {
				t.Fatal("image failure changed the terminal cause")
			}
		})
	}
}

// checkImageShape supplies one exact result at the capture boundary and checks its disposition.
func checkImageShape(t *testing.T, kind consensus.CanonicalImageKind, value bool, cause string) {
	t.Helper()
	f := newPublishedImageFixture(t)
	leaf := errors.New(string(kind))
	native := &canonicalStoreIntegrityError{cause: leaf}
	wrapped := fmt.Errorf("observation: %w", native)
	f.result.Kind = kind
	if !value {
		f.result.Value = nil
	}
	switch cause {
	case "typedNil":
		f.result.Cause = (*canonicalStoreIntegrityError)(nil)
	case "wrapped":
		f.result.Cause = wrapped
	}
	got := f.capture(t, imageFacts(true))
	f.retry(t)
	validFailure := kind == "UNAVAILABLE" || kind == "STORE_INTEGRITY" || kind == "LOCAL_INVARIANT"
	switch {
	case kind == "PRESENT" && value && cause == "nil":
		requireImageValue(t, got, imagePresent(true))
	case validFailure && !value && cause == "wrapped":
		requireImageRefusal(t, got, kind, wrapped)
		requireImageCauseChain(t, got.Cause, native, leaf)
	default:
		requireImageLocal(t, got)
	}
}

// captureBinding restores only the supplied difference before the next guarded read.
func (f *imageFixture) captureBinding(t *testing.T, expected consensus.CanonicalImageFacts, bound canonicalImageSource) consensus.CanonicalImageResult {
	t.Helper()
	source := &f.engine.chainState.imageSource
	before := *source
	got := f.capture(t, expected)
	unchanged := source.read != nil && source.current == before.current && source.registry == before.registry
	if before.current.Generation != bound.current.Generation {
		source.current.Generation = bound.current.Generation
	} else {
		source.registry = bound.registry
	}
	f.retry(t)
	if !unchanged {
		t.Fatal("capture changed the protected source")
	}
	return got
}

func TestCanonicalImageEvidenceBinding(t *testing.T) {
	t.Run("source", func(t *testing.T) { checkImageExpectation(t, "source") })
	t.Run("preGenesisSource", func(t *testing.T) {
		checkStaleImage(t, "source", imagePresent(true), imageFacts(false))
	})
	t.Run("failureBeforeRegistry", func(t *testing.T) {
		f := newPublishedImageFixture(t)
		source := &f.engine.chainState.imageSource
		bound := *source
		source.registry = nil
		f.result = consensus.CanonicalImageResult{Kind: "UNAVAILABLE", Cause: consensus.ImagePairUnavailable}
		expected := imageFacts(true)
		expected.Generation = 9
		got := f.captureBinding(t, expected, bound)
		requireImageRefusal(t, got, "UNAVAILABLE", consensus.CanonicalImageError("canonical image pair unavailable"))
	})
	for _, tc := range []struct {
		name             string
		source, expected uint64
		registry         *consensus.CanonicalImageRegistry
		missingValue     bool
		local            bool
	}{
		{"staleSource", 9, 1, imageRegistry(t, true), false, true},
		{"missingRegistry", 1, 1, nil, false, false},
		{"zeroRegistry", 1, 1, new(consensus.CanonicalImageRegistry), false, false},
		{"missingBeforeStale", 1, 9, nil, false, false},
		{"zeroBeforeStale", 1, 9, new(consensus.CanonicalImageRegistry), false, false},
		{"missingValueAndRegistry", 1, 1, nil, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPublishedImageFixture(t)
			s := f.engine.chainState
			bound := s.imageSource
			expected := imageFacts(true)
			expected.Generation = tc.expected
			s.imageSource.current.Generation, s.imageSource.registry = tc.source, tc.registry
			if tc.missingValue {
				f.result.Value = nil
			}
			got := f.captureBinding(t, expected, bound)
			if tc.local {
				requireImageLocal(t, got)
			} else {
				requireImageRefusal(t, got, "UNAVAILABLE", consensus.CanonicalImageError("canonical image registry missing"))
			}
		})
	}
}

func TestCanonicalImageEvidenceAdmission(t *testing.T) {
	newImageFixture(t, true).checkAdmissionInputs(t, imagePresent(true))
	t.Run("published", func(t *testing.T) {
		newPublishedImageFixture(t).checkAdmissionInputs(t, imagePresent(true))
	})
	t.Run("matchingTip", func(t *testing.T) {
		f := newPublishedImageFixture(t)
		v := f.result.Value
		v.BlockHash, v.GenesisHash, v.ChainID = devnetGenesisBlockHash, devnetGenesisBlockHash, devnetGenesisChainID
		v.CapActive, v.CapBytes = false, 0
		f.engine.chainState.imageSource.current = v.CanonicalImageFacts
		want := imagePresent(true)
		want.Value.BlockHash = decodeHexToBytes32("8d48b863805b96e5fcb79ee9652cd6257ae352b2f52088af921212039f9e8aff")
		want.Value.GenesisHash = want.Value.BlockHash
		want.Value.ChainID = decodeHexToBytes32("88f8a9acdeeb902e27aa2fdcb8c46ecf818bf68dec5273ec1bcc5084e2333103")
		want.Value.CapActive, want.Value.CapBytes = false, 0
		f.checkAdmissionInputs(t, want)
	})
	t.Run("empty", func(t *testing.T) {
		f := newImageFixture(t, true)
		f.checkMissingSource(t, imagePresent(f.oldApplied))
	})
	t.Run("preGenesis", func(t *testing.T) {
		f := newImageFixture(t, false)
		f.checkMissingSource(t, imagePresent(f.oldApplied))
	})
}

func (f *imageFixture) checkAdmissionInputs(t *testing.T, want consensus.CanonicalImageResult) {
	t.Helper()
	s := f.engine.chainState
	input := consensus.Outpoint{Vout: 1}
	s.Utxos[input] = consensus.UtxoEntry{Value: 42, CovenantData: []byte{9}}
	s.Utxos[consensus.Outpoint{Vout: 2}] = consensus.UtxoEntry{Value: 23, CovenantData: []byte{7}}
	f.checkMissingSource(t, want)

	for i := uint32(3); i <= 4; i++ {
		s.Utxos[consensus.Outpoint{Vout: i}] = consensus.UtxoEntry{Value: uint64(i)}
		requireImageValue(t, f.capture(t, want.Value.CanonicalImageFacts), want)
		first := s.admissionSnapshotForInputs([]consensus.Outpoint{input})
		requireImageInput(t, first, input)
		first.utxos[input].CovenantData[0] = 1
		requireImageInput(t, s.admissionSnapshotForInputs([]consensus.Outpoint{input}), input)
	}
}

// checkMissingSource records the unbound state before the next guarded read and writer.
func (f *imageFixture) checkMissingSource(t *testing.T, want consensus.CanonicalImageResult) {
	t.Helper()
	s := f.engine.chainState
	bound := s.imageSource
	before := copyUtxoSet(s.Utxos)
	s.imageSource = canonicalImageSource{}
	published := f.publication()
	missing, entered := f.guarded(want.Value.CanonicalImageFacts)
	after := f.publication()
	unbound := reflect.DeepEqual(s.imageSource, canonicalImageSource{})
	unchanged := reflect.DeepEqual(s.Utxos, before)
	s.imageSource = bound
	present, retried := f.guarded(want.Value.CanonicalImageFacts)
	next := f.publication()
	f.nextImageWriter(t)
	published.requireUnchanged(t, after, next)
	if !entered {
		t.Fatal("unbound source prevented admission")
	}
	requireImageRefusal(t, missing, "UNAVAILABLE", consensus.CanonicalImageError("canonical image source missing"))
	requireImageValue(t, present, want)
	if !retried || f.calls != 1 {
		t.Fatalf("bound retry entered=%v calls=%d, want one", retried, f.calls)
	}
	stable := unbound && unchanged && reflect.DeepEqual(s.Utxos, before)
	if !stable {
		t.Fatal("observation changed the unbound source or stored entries")
	}
	if f.engine.mutationAllowed() != nil {
		t.Fatal("observation changed mutation permission")
	}
}

func requireImageInput(t *testing.T, got *chainStateAdmissionSnapshot, input consensus.Outpoint) {
	t.Helper()
	if got == nil || len(got.utxos) != 1 || got.utxos[input].Value != 42 || !slices.Equal(got.utxos[input].CovenantData, []byte{9}) {
		t.Fatalf("selected input snapshot = %+v, want one entry with value 42 and byte 9", got)
	}
}

func TestCanonicalImageEvidenceTerminal(t *testing.T) {
	for _, bound := range []bool{false, true} {
		t.Run(fmt.Sprintf("bound_%t", bound), func(t *testing.T) {
			f := newImageFixture(t, true)
			s := f.engine.chainState
			if !bound {
				s.imageSource = canonicalImageSource{}
			}
			cause := &canonicalStoreIntegrityError{cause: errors.New("terminal canonical image")}
			fault := &storagePersistenceFault{cause: cause}
			s.admissionMu.Lock()
			defer s.admissionMu.Unlock()
			f.engine.storeTerminalFault(fault)
			for range 2 {
				got, entered := f.guarded(imageFacts(true))
				if entered || got != (consensus.CanonicalImageResult{}) || f.calls != 0 {
					t.Fatalf("terminal capture entered=%v result=%+v calls=%d", entered, got, f.calls)
				}
			}
			if !f.engine.TerminalFaulted() || !errors.Is(f.engine.mutationAllowed(), errStoragePersistenceFault) || f.engine.persistenceFault != fault || !errors.Is(fault, cause) {
				t.Fatal("terminal class or original latch cause changed")
			}
		})
	}
}

// A real watchdog remains outside the bubble because a blocked RWMutex cannot advance virtual time.
func TestCanonicalImageEvidenceHolds(t *testing.T) {
	for _, hold := range []string{"waitingWriter", "exclusive"} {
		t.Run(hold, func(t *testing.T) {
			timeout, cleanup := make(chan struct{}), make(chan struct{})
			watchdog := time.AfterFunc(5*time.Second, func() { close(timeout) })
			defer watchdog.Stop()
			drain := time.AfterFunc(10*time.Second, func() { close(cleanup) })
			defer drain.Stop()
			synctest.Test(t, func(t *testing.T) {
				f := newImageFixture(t, true)
				f.heldCapture(t, hold, timeout, cleanup)
				synctest.Wait()
				if f.calls != 1 {
					t.Fatalf("source calls after releasing %s = %d, want one", hold, f.calls)
				}
				f.nextImageWriter(t)
				s := f.engine.chainState
				if !s.admissionMu.RLockUnlessTerminal() {
					t.Fatalf("admission became terminal after %s", hold)
				}
				s.admissionMu.RUnlock()
			})
		})
	}
}

// heldCapture releases the caller's holds before joining the parked writer and capture.
func (f *imageFixture) heldCapture(t *testing.T, hold string, timeout, cleanup <-chan struct{}) {
	t.Helper()
	s := f.engine.chainState
	done := make(chan struct{})
	var writer <-chan struct{}
	started := false
	defer func() {
		if started {
			defer waitImageWorker(t, done, cleanup)
		}
		if writer != nil {
			s.admissionMu.RUnlock()
			waitImageWorker(t, writer, cleanup)
		} else {
			s.admissionMu.Unlock()
			f.engine.mutationMu.Unlock()
		}
	}()
	if hold == "waitingWriter" {
		s.admissionMu.RLock()
		entered, finished := make(chan struct{}), make(chan struct{})
		writer = finished
		go func() {
			defer close(finished)
			close(entered)
			s.admissionMu.Lock()
			defer s.admissionMu.Unlock()
		}()
		waitImageWorker(t, entered, timeout)
		requirePendingImageWriter(t, s, timeout)
	} else {
		f.engine.mutationMu.Lock()
		s.admissionMu.Lock()
	}
	var got consensus.CanonicalImageResult
	started = true
	go func() {
		defer close(done)
		got = s.captureCanonicalImage(imageFacts(true))
	}()
	select {
	case <-done:
		if f.calls != 1 {
			t.Fatalf("source calls under %s = %d, want one", hold, f.calls)
		}
		requireImageValue(t, got, imagePresent(true))
	case <-timeout:
		t.Fatalf("capture did not return under %s", hold)
	}
}

func requirePendingImageWriter(t *testing.T, s *ChainState, timeout <-chan struct{}) {
	t.Helper()
	for s.admissionMu.TryRLock() {
		s.admissionMu.RUnlock()
		select {
		case <-timeout:
			t.Fatal("writer did not register under held reader")
		default:
			runtime.Gosched()
		}
	}
}

func waitImageWorker(t *testing.T, done, timeout <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-timeout:
		t.Fatal("guard worker did not signal")
	}
}

func (f *imageFixture) nextImageWriter(t *testing.T) {
	t.Helper()
	if !f.engine.mutationMu.TryLock() {
		t.Fatal("next mutation refused")
	}
	defer f.engine.mutationMu.Unlock()
	s := f.engine.chainState
	if !s.admissionMu.TryLock() {
		t.Fatal("next admission writer refused")
	}
	defer s.admissionMu.Unlock()
}

func TestCanonicalImageEvidencePreparedProvenance(t *testing.T) {
	f := newPublishedImageFixture(t)
	registry := imageRegistry(t, true)
	offer := imageFacts(true)
	wrong := f.prepared(t, offer, offer, registry)
	bindImageImport(&offer)
	offer.Origin = 2
	expected := copyImageFacts(offer)
	got := f.prepared(t, offer, expected, registry)
	offer.Import.EvidenceID[0]++
	expected.Import.EvidenceID[0]++
	requireImageLocal(t, wrong)
	want := imagePresent(true)
	bindImageImport(&want.Value.CanonicalImageFacts)
	want.Value.Origin = 2
	requireImageValue(t, got, want)
	for _, origin := range []consensus.CanonicalImageOrigin{0, 3} {
		t.Run(fmt.Sprintf("origin_%d", origin), func(t *testing.T) {
			owner := newPublishedImageFixture(t)
			final := imageFacts(true)
			final.Origin = origin
			refused := owner.prepared(t, final, final, registry)
			final.Origin = 2
			retry := owner.prepared(t, final, final, registry)
			requireImageLocal(t, refused)
			accepted := imagePresent(true)
			accepted.Value.Origin = 2
			requireImageValue(t, retry, accepted)
		})
	}
}
