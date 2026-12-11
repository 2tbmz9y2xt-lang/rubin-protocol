// Package imageorigin owns the fixed identity-bearing prefix of the IMAGE wire
// format. It does not authenticate source pins, a UTXO root, or a Merkle proof.
package imageorigin

import "encoding/binary"

const (
	IntentBytes          = 464
	IntentDatabaseOffset = 5
	HeaderBytes          = 3
	destinationStart     = HeaderBytes + IntentBytes
	wordsStart           = destinationStart + 32
	PrefixBytes          = wordsStart + 6*8 // four generations, N and S
)

// Prefix is an exact fixed-width checkpoint view used by the codec in both directions.
type Prefix [PrefixBytes]byte

func (p *Prefix) Intent() []byte          { return p[HeaderBytes:destinationStart] }
func (p *Prefix) Destination() *[32]byte  { return (*[32]byte)(p[destinationStart:wordsStart]) }
func (p *Prefix) Word(i int) uint64       { return binary.BigEndian.Uint64(p[wordsStart:][i*8:]) }
func (p *Prefix) SetWord(i int, n uint64) { binary.BigEndian.PutUint64(p[wordsStart:][i*8:], n) }

// Target is the complete recovery target carried by a canonical source intent.
type Target struct {
	ChainID, GenesisHash, TipHash [32]byte
	TipHeight                     uint64
	CumulativeChainwork           [40]byte
}

// Intent is the fixed-width wire owner used by the producer and its admission projection.
type Intent [IntentBytes]byte

const (
	contextChainStart   = 40
	contextGenesisStart = contextChainStart + 32
	contextOriginEnd    = contextGenesisStart + 32
	chainStart          = 248
	genesisStart        = chainStart + 32
	tipStart            = genesisStart + 32
	heightStart         = tipStart + 32
	workStart           = heightStart + 8
	targetEnd           = workStart + 40
)

func (i *Intent) ContextChainID() *[32]byte {
	return (*[32]byte)(i[contextChainStart:contextGenesisStart])
}

func (i *Intent) ContextGenesisHash() *[32]byte {
	return (*[32]byte)(i[contextGenesisStart:contextOriginEnd])
}

func (i *Intent) matchesTarget(t Target) bool {
	return i.Target() == t && *i.ContextChainID() == t.ChainID && *i.ContextGenesisHash() == t.GenesisHash
}

func (i *Intent) Target() Target {
	return Target{[32]byte(i[chainStart:genesisStart]), [32]byte(i[genesisStart:tipStart]), [32]byte(i[tipStart:heightStart]), binary.BigEndian.Uint64(i[heightStart:workStart]), [40]byte(i[workStart:targetEnd])}
}

func (i *Intent) SetTarget(t Target) {
	copy(i[chainStart:genesisStart], t.ChainID[:])
	copy(i[genesisStart:tipStart], t.GenesisHash[:])
	copy(i[tipStart:heightStart], t.TipHash[:])
	binary.BigEndian.PutUint64(i[heightStart:workStart], t.TipHeight)
	copy(i[workStart:targetEnd], t.CumulativeChainwork[:])
}

// InitialDestination projects an empty PARTIAL checkpoint. The two intent
// copies must match, and the retained context and target must agree with the
// outer target. Zero means absent or invalid, never a Store identity. The
// application codec still owns intent and checkpoint semantics.
func InitialDestination(intent, checkpoint []byte, profile byte, archive bool, outer Target) [32]byte {
	tail := 2 // empty right-edge count
	if archive {
		tail += 8 // initial q=0
	}
	if len(intent) != IntentBytes || len(checkpoint) != PrefixBytes+tail {
		return [32]byte{}
	}
	p := (*Prefix)(checkpoint)
	if !initialHeader(p, intent, profile) || !initialCounts(p, checkpoint[PrefixBytes:]) {
		return [32]byte{}
	}
	id := *p.Destination()
	if id != [32]byte(intent[IntentDatabaseOffset:]) || !(*Intent)(intent).matchesTarget(outer) {
		return [32]byte{}
	}
	return id
}

func initialHeader(p *Prefix, intent []byte, profile byte) bool {
	return [3]byte(p[:]) == [3]byte{1, 1, 0} && [5]byte(intent) == [5]byte{1, 0, 0, profile, 1} && [IntentBytes]byte(intent) == [IntentBytes]byte(p.Intent())
}

func initialCounts(p *Prefix, tail []byte) bool {
	for i, want := range [...]uint64{1, 2, 3, 4, 0, 0} {
		if p.Word(i) != want {
			return false
		}
	}
	for _, b := range tail {
		if b != 0 {
			return false
		}
	}
	return true
}
