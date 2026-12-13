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
		var outer Target
		i := p.Intent()
		check := func(carrier, progress []byte, want [32]byte, offset int) {
			t.Helper()
			before, saved := bytes.Clone(carrier), bytes.Clone(progress)
			project := func() {
				if got := InitialDestination(carrier, progress, tc.profile, tc.archive, outer); got != want {
					t.Fatalf("profile=%d form=%x nil=%t widths=%d/%d offset=%d destination=%x want=%x", tc.profile, i[1:3], carrier == nil, len(carrier), len(progress), offset, got, want)
				}
			}
			project()
			if want == id {
				if allocs := testing.AllocsPerRun(50, project); allocs != 0 {
					t.Fatalf("profile=%d mode=%d allocations=%v want=0", tc.profile, i[2], allocs)
				}
			}
			if !bytes.Equal(before, carrier) || !bytes.Equal(saved, progress) {
				t.Fatal("projection changed input")
			}
		}
		check(bytes.Clone(i), cp, id, -1)
		outer = Target{[32]byte{1}, [32]byte{2}, [32]byte{3}, 20160, [40]byte{39: 5}}
		i[40], i[72] = 1, 2
		i[248], i[280], i[312] = 1, 2, 3
		i[350], i[351], i[391] = 0x4e, 0xc0, 5
		checkInitialForms(cp, id, check)
	}
}

func checkInitialForms(cp []byte, id [32]byte, check func([]byte, []byte, [32]byte, int)) {
	i := (*Prefix)(cp).Intent()
	var zero [32]byte
	carrier := bytes.Clone(i)
	check(carrier, cp, id, -1)
	check(nil, cp, zero, -1)
	check(carrier[:463], cp, zero, -1)
	check(append(bytes.Clone(carrier), 0), cp, zero, -1)
	carrier[463] ^= 1
	check(carrier, cp, zero, 463)
	carrier[463] ^= 1
	for pos := range cp {
		check(carrier, cp[:pos], zero, pos)
		cp[pos] ^= 1
		check(carrier, cp, zero, pos)
		cp[pos] ^= 1
	}
	check(carrier, append(bytes.Clone(cp), 0), zero, -1)
	for _, mode := range []byte{1, 2} {
		i[1], i[2] = 1, mode
		check(nil, cp, id, -1)
		check([]byte{}, cp, zero, -1)
		check(bytes.Clone(i), cp, zero, -1)
		check(nil, append(bytes.Clone(cp), 0), zero, -1)
		check(nil, append(bytes.Clone(cp), make([]byte, 8)...), zero, -1)
		for pos := range cp {
			check(nil, cp[:pos], zero, pos)
		}
		// Header, intent identity, context, target and destination through the tail.
		for _, span := range [][2]int{{0, 4}, {6, 40}, {43, 107}, {251, 395}, {467, len(cp)}} {
			for pos := span[0]; pos < span[1]; pos++ {
				cp[pos] ^= 3
				check(nil, cp, zero, pos)
				cp[pos] ^= 3
			}
		}
	}
	for _, form := range [][2]byte{{0, 1}, {0, 2}, {1, 0}, {1, 3}, {2, 1}} {
		i[1], i[2] = form[0], form[1]
		check(nil, cp, zero, -1)
		check(bytes.Clone(i), cp, zero, -1)
	}
}
