package imageorigin

import (
	"bytes"
	"testing"
)

func TestInitialDestination(t *testing.T) {
	for _, tc := range []struct {
		profile byte
		archive bool
		width   int
	}{{1, false, 2}, {2, true, 10}} {
		cp := make([]byte, PrefixBytes+tc.width)
		p := (*Prefix)(cp)
		p[0], p[1] = 1, 1
		copy(p.Intent(), []byte{1, 0, 0, tc.profile, 1})
		id := [32]byte{0: 7, 31: 9}
		*p.Destination() = id
		copy(p.Intent()[IntentDatabaseOffset:], id[:])
		for i := range 4 {
			p.SetWord(i, uint64(i)+1)
		}
		intent := bytes.Clone(p.Intent())
		if got := InitialDestination(intent, cp, tc.profile, tc.archive, Target{}); got != id {
			t.Fatal(got)
		}
		for i := range len(cp) {
			if InitialDestination(intent, cp[:i], tc.profile, tc.archive, Target{}) != ([32]byte{}) {
				t.Fatal("truncated", i)
			}
			cp[i] ^= 1
			if InitialDestination(intent, cp, tc.profile, tc.archive, Target{}) != ([32]byte{}) {
				t.Fatal("altered", i)
			}
			cp[i] ^= 1
		}
		if InitialDestination(intent, append(bytes.Clone(cp), 0), tc.profile, tc.archive, Target{}) != ([32]byte{}) {
			t.Fatal("trailing byte")
		}
	}
}
