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

// InitialDestination projects an empty PARTIAL checkpoint. A supplied carrier
// must match the ordinary intent exactly. A nil carrier requires an ECONOMY
// or RETAINED_OLD replacement. The embedded context and target must agree with
// the outer target. Zero means absent or invalid, never a Store identity.
// The application codec still owns intent and checkpoint semantics.
func InitialDestination(carrier, checkpoint []byte, profile byte, archive bool, outer Target) [32]byte {
	tail := 2 // empty right-edge count
	if archive {
		tail += 8 // initial q=0
	}
	if len(checkpoint) != PrefixBytes+tail {
		return [32]byte{}
	}
	p := (*Prefix)(checkpoint)
	if !initialHeader(p, carrier, profile) || !initialCounts(p, checkpoint[PrefixBytes:]) {
		return [32]byte{}
	}
	id := *p.Destination()
	intent := (*Intent)(p.Intent())
	if id != [32]byte(intent[IntentDatabaseOffset:]) || !intent.matchesTarget(outer) {
		return [32]byte{}
	}
	return id
}

// initialHeader binds the embedded intent form to carrier presence.
func initialHeader(p *Prefix, carrier []byte, profile byte) bool {
	i := (*Intent)(p.Intent())
	if [3]byte(p[:]) != [3]byte{1, 1, 0} || [3]byte{i[0], i[3], i[4]} != [3]byte{1, profile, 1} {
		return false
	}
	form := [2]byte(i[1:])
	if carrier == nil {
		return form == [2]byte{1, 1} || form == [2]byte{1, 2}
	}
	ordinary := form == [2]byte{}
	return ordinary && len(carrier) == IntentBytes && *(*Intent)(carrier) == *i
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
