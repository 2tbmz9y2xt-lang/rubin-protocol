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

// InitialDestination projects an empty PARTIAL checkpoint. The two intent
// copies must match. Zero means absent or invalid, never a Store identity. Only the identity and initial wire shape are qualified;
// the application codec remains responsible for intent and checkpoint meaning.
func InitialDestination(intent, checkpoint []byte, profile byte, archive bool) [32]byte {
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
	if id != [32]byte(intent[IntentDatabaseOffset:]) {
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
