package paircontrol

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/policycontrol"
)

const (
	leafA = "outer-control.a"
	leafB = "outer-control.b"
)

// frameBytes serializes one frame without the production encoder. The digest covers the given
// parts, also when they disagree.
func frameBytes(magic string, generation, length uint64, image []byte) []byte {
	b := binary.LittleEndian.AppendUint64([]byte(magic), generation)
	b = append(binary.LittleEndian.AppendUint64(b, length), image...)
	digest := sha256.Sum256(b)
	b = append(b, digest[:]...)
	return append(b, make([]byte, 16632-len(b))...)
}

// stampBytes puts eight bytes of the generation before 504 bytes of the frame, 33 times.
func stampBytes(generation uint64, frame []byte) []byte {
	var b []byte
	for at := 0; at < 16632; at += 504 {
		b = binary.LittleEndian.AppendUint64(b, generation)
		b = append(b, frame[at:at+504]...)
	}
	return b
}

func controlFile(generation uint64, image []byte) []byte {
	return stampBytes(generation, frameBytes("RBNPAIR\x01", generation, uint64(len(image)), image))
}

func recordFile(generation uint64, v RecordV1) []byte {
	return controlFile(generation, fixtureBytes(v))
}

// changed alters byte 100 of one unit of 512 bytes.
func changed(file []byte, unit int) []byte {
	file = bytes.Clone(file)
	file[unit*512+100] ^= 0xa5
	return file
}

// torn joins the first 8,192 bytes of one file and the rest of another.
func torn(head, tail []byte) []byte { return slices.Concat(head[:8192], tail[8192:]) }

func intended() RecordV1 {
	v, i := selected(), replacement()
	v.Sequence, v.Intent = 18, &i
	return v
}

func retired() RecordV1 {
	v := intended()
	v.Sequence, v.Selector, v.Selected = 19, 3, nil
	v.Retired = &RetirementV1{originalPair(), 1, reference()}
	return v
}

func otherInstallation(v RecordV1) RecordV1 {
	v.Identity.InstallationID[1] = 1
	return v
}

// otherPair changes the selected pair of a record without an intent and keeps the sequence.
func otherPair(v RecordV1) RecordV1 {
	pair := *v.Selected
	pair.AuthoritySequence++
	v.Selected = &pair
	return v
}

// largestRecord is a retired record with an incident intent and variable fields at their limits.
func largestRecord() RecordV1 {
	i := h1Value()
	i.Old.Database.Location = "/" + strings.Repeat("o", 767)
	i.Destination.Location = strings.Repeat("d", 255)
	ref := ReferenceV1{OwnerID: [32]byte{0x66}, Opaque: bytes.Repeat([]byte("r"), 1024)}
	i.SourceRef, i.ComparandRef = ref, &ref
	h := i.H1Binding
	h.Diagnosis.Error, h.Diagnosis.Source, h.Diagnosis.Trigger = ref.Opaque, ref.Opaque, ref.Opaque
	h.Admission.Old, h.Admission.Destination = leafBytes(i.Old.Database), leafBytes(i.Destination)
	v := RecordV1{Identity: identity(), Sequence: 17, Selector: 3, Intent: &i}
	v.Identity.DatabaseRoot = "/" + strings.Repeat("r", 767)
	v.Retired = &RetirementV1{*i.Old, 2, ref}
	return v
}

// place replaces one name by a regular file, a special file or, for nil, nothing.
func place(t *testing.T, dir, leaf string, state any) {
	t.Helper()
	path := filepath.Join(dir, leaf)
	require(t, os.RemoveAll(path))
	switch state := state.(type) {
	case nil:
	case []byte:
		require(t, os.WriteFile(path, state, 0o600))
	case string:
		switch state {
		case "symlink":
			target := filepath.Join(t.TempDir(), "target")
			require(t, os.WriteFile(target, recordFile(40, selected()), 0o600))
			require(t, os.Symlink(target, path))
		case "symlink_to_empty":
			target := filepath.Join(t.TempDir(), "target")
			require(t, os.WriteFile(target, nil, 0o600))
			require(t, os.Symlink(target, path))
		case "directory":
			require(t, os.Mkdir(path, 0o700))
		case "fifo":
			require(t, syscall.Mkfifo(path, 0o600))
		default:
			t.Fatalf("unknown special file %q", state)
		}
	default:
		t.Fatalf("unknown file state %T", state)
	}
}

func installation(t *testing.T, a, b any) string {
	t.Helper()
	dir := directory(t)
	place(t, dir, leafA, a)
	place(t, dir, leafB, b)
	return dir
}

// wantFiles compares both files with exact bytes. Nil requires an absent name.
func wantFiles(t *testing.T, dir string, a, b []byte) {
	t.Helper()
	for _, file := range []struct {
		leaf string
		want []byte
	}{{leafA, a}, {leafB, b}} {
		got, err := os.ReadFile(filepath.Join(dir, file.leaf))
		if file.want == nil {
			if !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("%s is present: %v", file.leaf, err)
			}
			continue
		}
		require(t, err)
		if !bytes.Equal(got, file.want) {
			at := 0
			for at < min(len(got), len(file.want)) && got[at] == file.want[at] {
				at++
			}
			t.Fatalf("%s: %d bytes, want %d, first difference at unit %d byte %d", file.leaf, len(got), len(file.want), at/512, at%512)
		}
	}
}

func wantNames(t *testing.T, dir string, want ...string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require(t, err)
	var got []string
	for _, entry := range entries {
		got = append(got, entry.Name())
	}
	if !slices.Equal(got, want) {
		t.Fatalf("directory holds %v, want %v", got, want)
	}
}

// The steps of the file calls. A file is opened for reading, created or modified. The closes are
// named close, created and finish.
const (
	readA   = "open:A read:A close:A"
	readB   = "open:B read:B close:B"
	writeA  = "modify:A write:A sync:A finish:A"
	writeB  = "modify:B write:B sync:B finish:B"
	syncDir = "open:dir sync:dir close:dir"
	makeA   = "create:A created:A " + syncDir
	makeB   = "create:B created:B " + syncDir
)

func stepList(parts ...string) []string { return strings.Fields(strings.Join(parts, " ")) }

// wantSteps compares the complete call order.
func wantSteps(t *testing.T, o *observedFS, want ...string) {
	t.Helper()
	wantStepsFrom(t, o, 0, want...)
}

// wantStepsFrom compares the call order after the first n events. Consecutive reads or writes of one
// file count once, because their number is free while each call makes progress. It does not show a
// repeated call without progress. A repeated call of another kind stays visible.
func wantStepsFrom(t *testing.T, o *observedFS, n int, want ...string) {
	t.Helper()
	got := slices.CompactFunc(slices.Clone(o.events[n:]), func(later, earlier string) bool {
		return earlier == later && (strings.HasPrefix(later, "read:") || strings.HasPrefix(later, "write:"))
	})
	if !slices.Equal(got, stepList(want...)) {
		t.Fatalf("file calls:\n got %v\nwant %v", got, stepList(want...))
	}
}

// startBounded runs one constructor and bounds its wait. A call that waits for the writing end of a
// fifo is released by that end and joined before the test fails.
func startBounded(t *testing.T, dir string, start func() (*Store, error)) (*Store, error) {
	t.Helper()
	var s *Store
	var err error
	done := make(chan struct{})
	go func() {
		defer close(done)
		s, err = start()
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		releaseReader(t, dir, done)
		releaseAtEnd(t, s)
		t.Fatal("constructor waited on a file of the installation")
	}
	return s, err
}

// releaseReader opens the writing end of each fifo that has a waiting reader and joins the reader.
func releaseReader(t *testing.T, dir string, done <-chan struct{}) {
	t.Helper()
	for _, leaf := range []string{leafA, leafB} {
		if end, err := os.OpenFile(filepath.Join(dir, leaf), os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			defer func() { _ = end.Close() }()
		}
	}
	await(t, done)
}

// openWith requires every opened file to be closed, also behind a refusal.
func openWith(t *testing.T, dir string, faults ...faultAt) (*Store, *observedFS, error) {
	t.Helper()
	holder := &Store{dir: dir}
	o := installFaults(t, holder, faults...)
	s, err := startBounded(t, dir, func() (*Store, error) { return startV1(dir, identity(), nil, holder.ops) })
	releaseAtEnd(t, s)
	wantConsumed(t, o)
	return s, o, err
}

// createWith has the same requirement as openWith.
func createWith(t *testing.T, dir string, id IdentityV1, faults ...faultAt) (*Store, *observedFS, error) {
	t.Helper()
	holder := &Store{dir: dir}
	o := installFaults(t, holder, faults...)
	s, err := startBounded(t, dir, func() (*Store, error) { return startV1(dir, id, &NewInstallationProofV1{id}, holder.ops) })
	releaseAtEnd(t, s)
	wantConsumed(t, o)
	return s, o, err
}

// wantReopen requires one record in both files at one generation and closes the owner.
func wantReopen(t *testing.T, dir string, want RecordV1, generation uint64) {
	t.Helper()
	s, err := OpenV1(dir, want.Identity)
	require(t, err)
	releaseAtEnd(t, s)
	wantRecord(t, s, want)
	wantFiles(t, dir, recordFile(generation, want), recordFile(generation, want))
	require(t, s.CloseV1())
}

// wantNextOpen opens once, requires the record in both files and changes it on that owner.
func wantNextOpen(t *testing.T, dir string, want RecordV1, generation uint64) {
	t.Helper()
	s, err := OpenV1(dir, want.Identity)
	require(t, err)
	releaseAtEnd(t, s)
	wantRecord(t, s, want)
	wantFiles(t, dir, recordFile(generation, want), recordFile(generation, want))
	wantNextChange(t, s, want, generation)
	require(t, s.CloseV1())
}

// wantNextChange selects, adds an intent or retires, by the given record. It requires the next
// sequence and the next generation in both files.
func wantNextChange(t *testing.T, s *Store, v RecordV1, generation uint64) {
	t.Helper()
	next, i := v, replacement()
	next.Sequence++
	var r ResultV1
	var err error
	switch {
	case v.Selector == 1:
		pair := initialPair()
		next.Selector, next.Selected = 2, &pair
		r, err = s.SelectFirstV1(context.Background(), v.Identity, pair)
	case v.Intent == nil:
		i.Old, next.Intent = v.Selected, &i
		r, err = s.PersistIntentV1(context.Background(), v.Sequence, i, nil)
	default:
		next.Selector, next.Selected = 3, nil
		next.Retired = &RetirementV1{*v.Intent.Old, 1, reference()}
		r, err = s.RetireV1(context.Background(), v.Sequence, v.Intent.ID, reference(), nil)
	}
	wantResult(t, r, err, ResultV1{2, next.Sequence, false}, "next change on the owner")
	wantFiles(t, s.dir, recordFile(generation+1, next), recordFile(generation+1, next))
}

// repairRow is one readable state with the calls that follow both reads.
type repairRow struct {
	name       string
	a, b       []byte
	want       RecordV1
	generation uint64
	reads      string
	repair     string
}

// place writes the present files of the row into a new directory.
func (row repairRow) place(t *testing.T) string {
	t.Helper()
	dir := directory(t)
	if row.a != nil {
		place(t, dir, leafA, row.a)
	}
	if row.b != nil {
		place(t, dir, leafB, row.b)
	}
	return dir
}

// repairRows holds the states with a record, one per kind of missing, older or damaged file.
func repairRows() []repairRow {
	old, next, first := recordFile(40, selected()), recordFile(41, intended()), unselected(identity())
	reads, both := readA+" "+readB, writeA+" "+writeB
	return []repairRow{
		{"equal", old, old, selected(), 40, reads, writeB},
		{"working_newer", next, old, intended(), 41, reads, both},
		{"backup_empty_frame", recordFile(1, first), controlFile(0, nil), first, 1, reads, both},
		{"backup_damaged", old, changed(old, 17), selected(), 40, reads, writeB},
		{"working_damaged", changed(old, 17), old, selected(), 41, reads, both},
		{"working_absent", nil, old, selected(), 41, "open:A " + readB, makeA + " " + both},
		{"working_zero_length", []byte{}, old, selected(), 41, reads, "remove:A " + makeA + " " + both},
		{"backup_absent", old, nil, selected(), 40, readA + " open:B", makeB + " " + writeB},
		{"backup_zero_length", old, []byte{}, selected(), 40, reads, "remove:B " + makeB + " " + writeB},
	}
}

// damagedRows holds further kinds of damage. The frames with a matching digest differ from a valid
// one only in the named part. No record is valid at generation 0.
func damagedRows() []repairRow {
	old, next := recordFile(40, selected()), recordFile(41, intended())
	image, magic := fixtureBytes(selected()), "RBNPAIR\x01"
	size, large := uint64(len(image)), largestRecord()
	reads, both := readA+" "+readB, writeA+" "+writeB
	return []repairRow{
		{"backup_short", old, old[:8192], selected(), 40, reads, writeB},
		{"backup_rest_not_zero", old, changed(old, 30), selected(), 40, reads, writeB},
		{"backup_large_record_byte", recordFile(40, large), changed(recordFile(40, large), 20), large, 40, reads, writeB},
		{"working_torn", torn(next, old), old, selected(), 41, reads, both},
		{"working_zero_bytes", make([]byte, 16896), old, selected(), 41, reads, "remove:A " + makeA + " " + both},
		{"working_magic", stampBytes(40, frameBytes("RBNPAIR\x02", 40, size, image)), old, selected(), 41, reads, both},
		{"working_frame_generation", stampBytes(40, frameBytes(magic, 41, size, image)), old, selected(), 41, reads, both},
		{"working_length_above_limit", controlFile(40, make([]byte, 16385)), old, selected(), 41, reads, both},
		{"working_length_above_int", stampBytes(40, frameBytes(magic, 40, 1<<63+size, image)), old, selected(), 41, reads, both},
		{"working_generation_zero", recordFile(0, selected()), old, selected(), 41, reads, both},
		{"working_without_last_unit", slices.Concat(next[:16384], old[16384:]), old, selected(), 41, reads, both},
	}
}

func TestOpenRepairsBothFiles(t *testing.T) {
	if n := len(fixtureBytes(largestRecord())); n != 10351 {
		t.Fatalf("largest record has %d bytes", n)
	}
	for _, row := range slices.Concat(repairRows(), damagedRows()) {
		t.Run(row.name, func(t *testing.T) {
			dir := row.place(t)
			holder := &Store{dir: dir}
			o := installFaults(t, holder)
			s, err := startV1(dir, row.want.Identity, nil, holder.ops)
			require(t, err)
			releaseAtEnd(t, s)
			wantSteps(t, o, row.reads, row.repair)
			wantFiles(t, dir, recordFile(row.generation, row.want), recordFile(row.generation, row.want))
			wantRecord(t, s, row.want)
			wantConsumed(t, o)
			wantNames(t, dir, leafA, leafB)
			require(t, s.CloseV1())
			wantReopen(t, dir, row.want, row.generation)
		})
	}
}

func TestOpenBesideForeignName(t *testing.T) {
	dir := installation(t, recordFile(40, selected()), recordFile(40, selected()))
	place(t, dir, "foreign", []byte("kept"))
	s, o, err := openWith(t, dir)
	require(t, err)
	wantSteps(t, o, readA, readB, writeB)
	wantRecord(t, s, selected())
	require(t, s.CloseV1())
	wantNextOpen(t, dir, selected(), 40)
	wantNames(t, dir, "foreign", leafA, leafB)
	kept, err := os.ReadFile(filepath.Join(dir, "foreign"))
	require(t, err)
	if string(kept) != "kept" {
		t.Fatal("open changed a foreign file")
	}
}

// TestTransitionAfterRepair changes the record on the owner that repaired the files. The largest
// record has no change without a policy store and is left out.
func TestTransitionAfterRepair(t *testing.T) {
	for _, row := range slices.Concat(repairRows(), damagedRows()) {
		if row.name == "backup_large_record_byte" {
			continue
		}
		t.Run(row.name, func(t *testing.T) {
			s, _, err := openWith(t, row.place(t))
			require(t, err)
			wantNextChange(t, s, row.want, row.generation)
			require(t, s.CloseV1())
		})
	}
}

// TestOpenRepairsOneChangedStamp changes one byte of one stamp, in the 33 units and in the eight
// places of the last stamp.
func TestOpenRepairsOneChangedStamp(t *testing.T) {
	old, repaired := recordFile(40, selected()), recordFile(41, selected())
	var places []int
	for unit := range 33 {
		places = append(places, unit*512)
	}
	for at := range 8 {
		places = append(places, 32*512+at)
	}
	for _, at := range slices.Compact(places) {
		t.Run(fmt.Sprintf("unit_%d_byte_%d", at/512, at%512), func(t *testing.T) {
			view := bytes.Clone(old)
			view[at] ^= 0xa5
			dir := installation(t, view, old)
			s, _, err := openWith(t, dir)
			require(t, err)
			wantFiles(t, dir, repaired, repaired)
			require(t, s.CloseV1())
		})
	}
}

// refusalRow is a state that a constructor refuses with one cause. A cause without a name in the
// package is an unnamedError.
type refusalRow struct {
	name   string
	a, b   any
	faults []faultAt
	code   string
	cause  error
}

func recordRefusals() []refusalRow {
	old, next, other := recordFile(40, selected()), recordFile(41, intended()), recordFile(40, otherInstallation(selected()))
	undecoded, last := controlFile(40, fixtureBytes(selected())[:182]), recordFile(math.MaxUint64, selected())
	long, damaged := append(bytes.Clone(old), 0), changed(old, 17)
	return []refusalRow{
		{"working_longer", long, old, nil, "integrity", errShapeV1},
		{"backup_longer", old, long, nil, "integrity", errShapeV1},
		{"both_longer", long, long, nil, "integrity", errShapeV1},
		{"both_undecoded", undecoded, undecoded, nil, "integrity", errShapeV1},
		{"older_foreign_backup", next, other, nil, "identity", errShapeV1},
		{"foreign_working", recordFile(41, otherInstallation(selected())), old, nil, "identity", errShapeV1},
		{"damaged_beside_foreign", damaged, other, nil, "identity", errShapeV1},
		{"one_generation_two_records", old, recordFile(40, intended()), nil, "integrity", errShapeV1},
		{"one_generation_one_sequence", old, recordFile(40, otherPair(selected())), nil, "integrity", errShapeV1},
		{"generation_zero_beside_absent", recordFile(0, selected()), nil, nil, "integrity", errShapeV1},
		{"backup_newer", old, next, nil, "integrity", errShapeV1},
		{"backup_newer_same_record", old, recordFile(41, selected()), nil, "integrity", errShapeV1},
		{"undecoded_backup", damaged, undecoded, nil, "integrity", errShapeV1},
		{"undecoded_working", undecoded, old, nil, "integrity", errShapeV1},
		{"undecoded_at_length_limit", controlFile(40, make([]byte, 16384)), old, nil, "integrity", errShapeV1},
		{"damaged_beside_last_generation", damaged, last, nil, "refused", errGenerationV1},
		{"absent_beside_last_generation", nil, last, nil, "refused", errGenerationV1},
		{"foreign_beside_longer", other, long, nil, "integrity", errShapeV1},
		{"newer_foreign_backup", old, recordFile(41, otherInstallation(selected())), nil, "identity", errShapeV1},
	}
}

// identityEdits changes one field of a valid identity at a time. The policy profile has one valid
// value, so its change is no valid identity.
func identityEdits() []struct {
	name string
	edit func(*IdentityV1)
} {
	return []struct {
		name string
		edit func(*IdentityV1)
	}{
		{"installation", func(id *IdentityV1) { id.InstallationID[31] = 1 }},
		{"chain", func(id *IdentityV1) { id.ChainID[31] = 1 }},
		{"genesis", func(id *IdentityV1) { id.GenesisHash[31] = 1 }},
		{"database_root", func(id *IdentityV1) { id.DatabaseRoot = "/db2" }},
		{"profile", func(id *IdentityV1) { id.Profile = 2 }},
	}
}

// otherIdentityRefusals stores a record that differs from the given identity in one field. No
// record holds another profile.
func otherIdentityRefusals() []refusalRow {
	var rows []refusalRow
	for _, field := range identityEdits() {
		if field.name == "profile" {
			continue
		}
		v := selected()
		field.edit(&v.Identity)
		rows = append(rows, refusalRow{"other_" + field.name, recordFile(40, v), recordFile(40, v), nil, "identity", errShapeV1})
	}
	return rows
}

// orderedRefusals gives states that break two rules of an open. The refusal of the earlier rule is
// required.
func orderedRefusals() []refusalRow {
	old, next, foreign := recordFile(40, selected()), recordFile(41, intended()), otherInstallation(selected())
	undecoded, last := controlFile(40, fixtureBytes(selected())[:182]), recordFile(math.MaxUint64, selected())
	long, damaged, fault := append(bytes.Clone(old), 0), changed(old, 17), errors.New("file fault")
	at := func(event string) []faultAt { return []faultAt{{event, 1, fault, false}} }
	return []refusalRow{
		{"failed_close_of_newer_backup", old, next, at("close:B"), "unreadable", fault},
		{"failed_read_beside_damaged", damaged, damaged, at("read:B"), "unreadable", fault},
		{"failed_close_of_last_generation", damaged, last, at("close:B"), "unreadable", fault},
		{"longer_beside_foreign", long, recordFile(40, foreign), nil, "integrity", errShapeV1},
		{"foreign_beside_newer_backup", recordFile(40, foreign), next, nil, "identity", errShapeV1},
		{"foreign_of_one_generation", old, recordFile(40, foreign), nil, "identity", errShapeV1},
		{"longer_beside_last_generation", long, last, nil, "integrity", errShapeV1},
		{"undecoded_beside_foreign", undecoded, recordFile(40, foreign), nil, "integrity", errShapeV1},
		{"foreign_beside_undecoded", recordFile(41, foreign), undecoded, nil, "integrity", errShapeV1},
		{"undecoded_beside_last_generation", undecoded, last, nil, "integrity", errShapeV1},
		{"damaged_beside_foreign_last_generation", damaged, recordFile(math.MaxUint64, foreign), nil, "identity", errShapeV1},
		{"empty_frame_beside_last_generation", controlFile(0, nil), last, nil, "integrity", errShapeV1},
	}
}

// otherState is what one name holds beside the name under test.
type otherState struct {
	name  string
	state any
}

// statesWithoutRecord lists an absent name, an empty file, an empty frame and a damaged file.
func statesWithoutRecord() []otherState {
	return []otherState{
		{"absent", nil},
		{"zero_length", []byte{}},
		{"empty_frame", controlFile(0, nil)},
		{"damaged", changed(recordFile(40, selected()), 17)},
	}
}

// statesRefusedLater lists files that a constructor refuses only after both files are read: one above
// the exact size, an undecoded record, a record of another installation and one at the last generation.
func statesRefusedLater() []otherState {
	old := recordFile(40, selected())
	return []otherState{
		{"longer", append(old, 0)},
		{"undecoded", controlFile(40, fixtureBytes(selected())[:182])},
		{"other_installation", recordFile(40, otherInstallation(selected()))},
		{"last_generation", recordFile(math.MaxUint64, selected())},
	}
}

// refusedReadingRows refuses the reading of one name beside a valid record, beside the states without
// one and beside those that are refused later. The refusal does not depend on the other name. A
// refused permission counts only for an empty regular file, and another error for none.
func refusedReadingRows() []refusalRow {
	old := recordFile(40, selected())
	denied, failed, fault := fmt.Errorf("refused opening: %w", syscall.EACCES), fmt.Errorf("failed opening: %w", syscall.EIO), errors.New("file fault")
	others := slices.Concat(statesWithoutRecord(), statesRefusedLater(), []otherState{{"record", old}})
	var rows []refusalRow
	for _, row := range []struct {
		name, verb string
		state      any
		err        error
	}{
		{"denied_one_byte", "open:", []byte{0}, denied},
		{"denied_record", "open:", old, denied},
		{"denied_directory", "open:", "directory", denied},
		{"denied_fifo", "open:", "fifo", denied},
		{"denied_symlink", "open:", "symlink_to_empty", denied},
		{"denied_absent", "open:", nil, denied},
		{"failed_empty", "open:", []byte{}, failed},
		{"failed_stat", "stat:", old, os.ErrClosed},
		{"failed_read", "read:", old, fault},
		{"failed_close", "close:", old, fault},
		{"longer_failed_close", "close:", append(bytes.Clone(old), 0), fault},
		{"directory", "", "directory", errShapeV1},
	} {
		for _, other := range others {
			name := row.name + "_beside_" + other.name
			var a, b []faultAt
			if row.verb != "" {
				a, b = []faultAt{{row.verb + "A", 1, row.err, false}}, []faultAt{{row.verb + "B", 1, row.err, false}}
			}
			rows = append(rows,
				refusalRow{"working_" + name, row.state, other.state, a, "unreadable", row.err},
				refusalRow{"backup_" + name, other.state, row.state, b, "unreadable", row.err})
		}
	}
	return rows
}

type lateReadFault struct {
	name  string
	fault faultAt
}

// lateReadFaults fails a reading after bytes of the file were returned: at the second call, together
// with the bytes of the first one, or after the last byte.
func lateReadFaults(leaf string, err error) []lateReadFault {
	return []lateReadFault{
		{"failed_second_read", faultAt{"read:" + leaf, 2, err, false}},
		{"failed_read_with_bytes", faultAt{"read:" + leaf, 1, err, true}},
		{"failed_end", faultAt{event: "end:" + leaf, err: err}},
	}
}

// lateReadRows fails the reading of a newer record after some of its bytes. Such a file is not a
// damaged one, so an open writes no older record over it and a creation does not remove it.
func lateReadRows() []refusalRow {
	next, fault := recordFile(41, intended()), errors.New("late read")
	var rows []refusalRow
	for _, other := range append(statesWithoutRecord(), otherState{"record", recordFile(40, selected())}) {
		for _, late := range lateReadFaults("A", fault) {
			rows = append(rows, refusalRow{"working_" + late.name + "_beside_" + other.name, next, other.state, []faultAt{late.fault}, "unreadable", fault})
		}
		for _, late := range lateReadFaults("B", fault) {
			rows = append(rows, refusalRow{"backup_" + late.name + "_beside_" + other.name, other.state, next, []faultAt{late.fault}, "unreadable", fault})
		}
	}
	return rows
}

// twoReadingRefusals refuses the reading of both names. The cause of the working file counts.
func twoReadingRefusals() []refusalRow {
	old, first, second := recordFile(40, selected()), errors.New("working fault"), errors.New("backup fault")
	both := func(verbA, verbB string) []faultAt {
		return []faultAt{{verbA + "A", 1, first, false}, {verbB + "B", 1, second, false}}
	}
	return []refusalRow{
		{"both_failed_openings", old, old, both("open:", "open:"), "unreadable", first},
		{"failed_opening_and_read", old, old, both("open:", "read:"), "unreadable", first},
		{"failed_read_and_opening", old, old, both("read:", "open:"), "unreadable", first},
		{"failed_opening_and_directory", old, "directory", both("open:", "open:")[:1], "unreadable", first},
		{"both_directories", "directory", "directory", nil, "unreadable", errShapeV1},
		{"directory_and_failed_opening", "directory", old, both("open:", "open:")[1:], "unreadable", errShapeV1},
	}
}

// deniedWithoutRecord refuses the opening of an empty file for lack of permission beside a name
// without a record. The empty file is blank, so no record is reported and not the refused opening.
func deniedWithoutRecord() []refusalRow {
	zero, denyA, denyB := []byte{}, faultAt{"open:A", 1, syscall.EACCES, false}, faultAt{"open:B", 1, syscall.EACCES, false}
	rows := []refusalRow{{"both_denied_empty", zero, zero, []faultAt{denyA, denyB}, "integrity", errShapeV1}}
	for _, other := range statesWithoutRecord() {
		rows = append(rows,
			refusalRow{"working_denied_empty_beside_" + other.name, zero, other.state, []faultAt{denyA}, "integrity", errShapeV1},
			refusalRow{"backup_denied_empty_beside_" + other.name, other.state, zero, []faultAt{denyB}, "integrity", errShapeV1})
	}
	return rows
}

// deniedBesideRefused refuses the opening of an empty file for lack of permission beside a file that
// the open or the creation refuses. Code and cause are those of the other file. An open repairs an
// empty backup beside a working file at the last generation, so that state is no refusal of an open.
func deniedBesideRefused(creating bool) []refusalRow {
	zero, others := []byte{}, statesRefusedLater()
	if creating {
		others = append(others, otherState{"record", recordFile(40, selected())})
	}
	var rows []refusalRow
	for _, other := range others {
		code, cause := laterRefusal(other.name, creating)
		rows = append(rows, refusalRow{"working_denied_empty_beside_" + other.name, zero, other.state, []faultAt{{"open:A", 1, syscall.EACCES, false}}, code, cause})
		if creating || other.name != "last_generation" {
			rows = append(rows, refusalRow{"backup_denied_empty_beside_" + other.name, other.state, zero, []faultAt{{"open:B", 1, syscall.EACCES, false}}, code, cause})
		}
	}
	return rows
}

// laterRefusal gives code and cause of a file that is read completely and then refused.
func laterRefusal(name string, creating bool) (string, error) {
	switch {
	case name == "longer" || name == "undecoded":
		return "integrity", errShapeV1
	case creating:
		return "refused", unnamedError(recordText)
	case name == "last_generation":
		return "refused", errGenerationV1
	default:
		return "identity", errShapeV1
	}
}

// TestOpenRemakesDeniedEmptyFile refuses the opening of an empty file for lack of permission. The
// open makes its name anew without a read of it.
func TestOpenRemakesDeniedEmptyFile(t *testing.T) {
	old := recordFile(40, selected())
	for _, denied := range []syscall.Errno{syscall.EACCES, syscall.EPERM} {
		for _, row := range []struct {
			name       string
			a, b       []byte
			event      string
			steps      string
			generation uint64
		}{
			{"working", []byte{}, old, "open:A", "open:A " + readB + " remove:A " + makeA + " " + writeA + " " + writeB, 41},
			{"backup", old, []byte{}, "open:B", readA + " open:B remove:B " + makeB + " " + writeB, 40},
		} {
			t.Run(fmt.Sprintf("%s/errno_%d", row.name, int(denied)), func(t *testing.T) {
				dir := installation(t, row.a, row.b)
				s, o, err := openWith(t, dir, faultAt{row.event, 1, denied, false})
				require(t, err)
				wantSteps(t, o, row.steps)
				wantFiles(t, dir, recordFile(row.generation, selected()), recordFile(row.generation, selected()))
				wantNextChange(t, s, selected(), row.generation)
				require(t, s.CloseV1())
			})
		}
	}
}

func missingRecordRefusals() []refusalRow {
	old := recordFile(40, selected())
	damaged, empty, zero := changed(old, 17), controlFile(0, nil), []byte{}
	return []refusalRow{
		{"both_absent", nil, nil, nil, "missing", fs.ErrNotExist},
		{"both_damaged", damaged, damaged, nil, "integrity", errShapeV1},
		{"damaged_beside_empty_frame", damaged, empty, nil, "integrity", errShapeV1},
		{"zero_length_beside_empty_frame", zero, empty, nil, "integrity", errShapeV1},
		{"both_zero_length", zero, zero, nil, "integrity", errShapeV1},
		{"absent_beside_damaged", nil, damaged, nil, "integrity", errShapeV1},
		{"damaged_beside_absent", damaged, nil, nil, "integrity", errShapeV1},
		{"absent_beside_empty_frame", nil, empty, nil, "integrity", errShapeV1},
		{"absent_beside_zero_length", nil, zero, nil, "integrity", errShapeV1},
		{"zero_length_beside_absent", zero, nil, nil, "integrity", errShapeV1},
	}
}

func specialFileRefusals() []refusalRow {
	old := recordFile(40, selected())
	return []refusalRow{
		{"working_symlink", "symlink", old, nil, "unreadable", syscall.ELOOP},
		{"working_fifo", "fifo", old, nil, "unreadable", errShapeV1},
		{"backup_symlink", old, "symlink", nil, "unreadable", syscall.ELOOP},
		{"backup_fifo", old, "fifo", nil, "unreadable", errShapeV1},
	}
}

// wantUnchanged requires only calls that read, then one release of the lock, and the same names and
// bytes.
func wantUnchanged(t *testing.T, o *observedFS, dir string, before []byte) {
	t.Helper()
	last := len(o.events) - 1
	if last < 0 || o.events[last] != "release" || o.releases != 1 {
		t.Fatalf("refusal does not end with one release: %v", o.events)
	}
	for _, event := range o.events[:last] {
		verb, _, _ := strings.Cut(event, ":")
		if !slices.Contains([]string{"open", "read", "close"}, verb) {
			t.Fatalf("unexpected effect %s in %v", event, o.events)
		}
	}
	wantConsumed(t, o)
	if !bytes.Equal(before, diskBytes(t, dir)) {
		t.Fatal("refusal changed the installation")
	}
}

// unnamedError gives the text of a cause that has no name in the package or in a library.
type unnamedError string

func (e unnamedError) Error() string { return string(e) }

// wantOneCause requires a single cause. It compares the identity of an error with a name and the
// text of an unnamedError.
func wantOneCause(t *testing.T, e *ErrorV1, want error) {
	t.Helper()
	leaves := causeLeaves(e.Cause)
	if len(leaves) != 1 {
		t.Fatalf("causes %v, want one", leaves)
	}
	var text unnamedError
	same := errors.Is(leaves[0], want)
	if errors.As(want, &text) {
		same = leaves[0].Error() == string(text)
	}
	if !same {
		t.Fatalf("cause %v, want %v", leaves[0], want)
	}
}

func TestOpenRefusesWithoutEffect(t *testing.T) {
	for _, row := range slices.Concat(recordRefusals(), otherIdentityRefusals(), orderedRefusals(), refusedReadingRows(), lateReadRows(), twoReadingRefusals(), deniedWithoutRecord(), deniedBesideRefused(false), missingRecordRefusals(), specialFileRefusals()) {
		t.Run(row.name, func(t *testing.T) {
			dir := installation(t, row.a, row.b)
			setOtherMode(t, dir)
			before := diskBytes(t, dir)
			s, o, err := openWith(t, dir, row.faults...)
			e := wantNilStore(t, s, err, "open", row.code)
			wantOneCause(t, e, row.cause)
			wantUnchanged(t, o, dir, before)
			if row.faults == nil {
				s, err = OpenV1(dir, identity())
				_ = wantNilStore(t, s, err, "open", row.code)
			}
		})
	}
}

// TestInterruptedRepairKeepsBackup stops a second repair of a file whose first repair reached the
// medium only in part. The view of the file then reverts to its earlier damaged bytes.
func TestInterruptedRepairKeepsBackup(t *testing.T) {
	old, repair := recordFile(40, selected()), recordFile(41, selected())
	damaged := changed(old, 17)
	for _, row := range []struct {
		name     string
		from, to int
	}{
		{"unit", 17 * 512, 18 * 512},
		{"block", 16 * 512, 24 * 512},
		{"unit_without_end", 17 * 512, 17*512 + 504},
	} {
		t.Run(row.name, func(t *testing.T) {
			view := slices.Concat(damaged[:row.from], repair[row.from:row.to], damaged[row.to:])
			dir := installation(t, view, old)
			stop := errors.New("stopped write")
			s, o, err := openWith(t, dir, faultAt{"write:A", 1, stop, true})
			wantSteps(t, o, readA, readB, "modify:A write:A finish:A release")
			wantCauses(t, wantNilStore(t, s, err, "open", "unreadable"), stop)
			wantFiles(t, dir, torn(repair, view), old)
			place(t, dir, leafA, damaged)
			wantNextOpen(t, dir, selected(), 41)
		})
	}
}

// TestSecondInterruptionKeepsRecord replaces file bytes by those of the last successful sync.
func TestSecondInterruptionKeepsRecord(t *testing.T) {
	t.Run("equal_view_of_torn_backup", testTornBackupViewedEqual)
	t.Run("complete_view_of_torn_working", testTornWorkingViewedComplete)
	t.Run("absent_backup", testStoppedWriteOfMadeBackup)
	t.Run("first_record", testUnsyncedFirstRecord)
	t.Run("unsynced_working", testUnsyncedWorkingRepair)
}

func testTornBackupViewedEqual(t *testing.T) {
	old, next, stop := recordFile(40, selected()), recordFile(41, intended()), errors.New("stopped write")
	dir := installation(t, next, next)
	s, o, err := openWith(t, dir)
	require(t, err)
	wantSteps(t, o, readA, readB, writeB)
	wantRecord(t, s, intended())
	o.add(faultAt{"write:A", 1, stop, true})
	r, err := s.RetireV1(context.Background(), 18, replacement().ID, reference(), nil)
	e := wantLocal(t, r, err, "retire", "unresolved", ResultV1{3, 0, true})
	checkBlockedNext(t, s, o, e, r, intended(), retired())
	require(t, s.CloseV1())
	wantFiles(t, dir, torn(recordFile(42, retired()), next), next)
	place(t, dir, leafB, o.durableOr("B", torn(next, old)))
	wantNextOpen(t, dir, intended(), 42)
}

func testTornWorkingViewedComplete(t *testing.T) {
	old, next, stop := recordFile(40, selected()), recordFile(41, intended()), errors.New("stopped write")
	dir := installation(t, next, old)
	s, o, err := openWith(t, dir, faultAt{"write:B", 1, stop, true})
	wantSteps(t, o, readA, readB, writeA, "modify:B write:B finish:B release")
	wantCauses(t, wantNilStore(t, s, err, "open", "unreadable"), stop)
	place(t, dir, leafA, o.durableOr("A", torn(next, old)))
	wantFiles(t, dir, next, torn(next, old))
	wantNextOpen(t, dir, intended(), 41)
}

func testStoppedWriteOfMadeBackup(t *testing.T) {
	old, stop := recordFile(40, selected()), errors.New("stopped write")
	dir := installation(t, old, nil)
	s, o, err := openWith(t, dir, faultAt{"write:B", 1, stop, true})
	wantSteps(t, o, readA, "open:B", makeB, "modify:B write:B finish:B release")
	wantCauses(t, wantNilStore(t, s, err, "open", "unreadable"), stop)
	wantFiles(t, dir, old, old[:8192])
	wantNextOpen(t, dir, selected(), 40)
}

func testUnsyncedFirstRecord(t *testing.T) {
	dir, first, stop := directory(t), unselected(identity()), errors.New("failed sync")
	s, _, err := createWith(t, dir, identity(), faultAt{"sync:A", 1, stop, false})
	wantCauses(t, wantNilStore(t, s, err, "create", "unresolved"), stop)
	wantFiles(t, dir, recordFile(1, first), controlFile(0, nil))
	s, o, err := openWith(t, dir)
	require(t, err)
	wantSteps(t, o, readA, readB, writeA, writeB)
	wantRecord(t, s, first)
	require(t, s.CloseV1())
}

func testUnsyncedWorkingRepair(t *testing.T) {
	old, next, stop := recordFile(40, selected()), recordFile(41, intended()), errors.New("failed sync")
	dir := installation(t, next, old)
	s, _, err := openWith(t, dir, faultAt{"sync:A", 1, stop, false})
	wantCauses(t, wantNilStore(t, s, err, "open", "unreadable"), stop)
	wantFiles(t, dir, next, old)
	place(t, dir, leafA, torn(next, old))
	wantNextOpen(t, dir, selected(), 41)
}

const lastGeneration = uint64(math.MaxUint64)

// openLast opens one record whose files have no further generation.
func openLast(t *testing.T, v RecordV1) (*Store, *observedFS) {
	t.Helper()
	dir := installation(t, recordFile(lastGeneration, v), recordFile(lastGeneration, v))
	s, o, err := openWith(t, dir)
	require(t, err)
	wantRecord(t, s, v)
	o.resetCounts()
	return s, o
}

// wantLimitRefusal requires a latched refusal with the given cause and without a file call, and the
// same record afterwards.
func wantLimitRefusal(t *testing.T, s *Store, o *observedFS, v RecordV1, op string, r ResultV1, err, cause error) {
	t.Helper()
	want := ResultV1{1, v.Sequence, true}
	e := wantLocal(t, r, err, op, "refused", want)
	wantEvents(t, o, 0)
	wantOneCause(t, e, cause)
	checkBlockedNext(t, s, o, e, want, v, v)
	wantFiles(t, s.dir, recordFile(lastGeneration, v), recordFile(lastGeneration, v))
	require(t, s.CloseV1())
	wantReopen(t, s.dir, v, lastGeneration)
}

func TestLastGeneration(t *testing.T) {
	t.Run("identical", func(t *testing.T) {
		s, o := openLast(t, intended())
		r, err := s.PersistIntentV1(context.Background(), 18, replacement(), nil)
		wantResult(t, r, err, ResultV1{1, 18, false}, "identical intent")
		wantEvents(t, o, 0)
		require(t, s.CloseV1())
	})
	t.Run("operator_intent", func(t *testing.T) {
		s, o := openLast(t, selected())
		r, err := s.PersistIntentV1(context.Background(), 17, replacement(), nil)
		wantLimitRefusal(t, s, o, selected(), "persist_intent", r, err, errGenerationV1)
	})
	t.Run("closed_policy", func(t *testing.T) {
		p, intent := h1Policy(t)
		require(t, p.Close())
		s, o := openLast(t, selected())
		r, err := s.PersistIntentV1(context.Background(), 17, intent, p)
		wantLimitRefusal(t, s, o, selected(), "persist_intent", r, err, errGenerationV1)
		if errors.Is(err, policycontrol.ErrClosed) {
			t.Fatalf("the exhausted generation reports the closed policy: %v", err)
		}
	})
	t.Run("first_selection", func(t *testing.T) {
		v := unselected(identity())
		s, o := openLast(t, v)
		r, err := s.SelectFirstV1(context.Background(), identity(), initialPair())
		wantLimitRefusal(t, s, o, v, "select_first", r, err, errGenerationV1)
	})
	t.Run("largest_sequence", func(t *testing.T) {
		v := selected()
		v.Sequence = math.MaxUint64
		s, o := openLast(t, v)
		r, err := s.PersistIntentV1(context.Background(), math.MaxUint64, replacement(), nil)
		wantLimitRefusal(t, s, o, v, "persist_intent", r, err, unnamedError("paircontrol: sequence exhausted"))
	})
	t.Run("last_transition", testLastTransition)
	t.Run("last_repair", testLastRepair)
	t.Run("backup_repair", testLastGenerationKept)
}

// testLastGenerationKept repairs a backup from a working file at the largest generation, which needs
// no further one.
func testLastGenerationKept(t *testing.T) {
	last := recordFile(lastGeneration, selected())
	for _, row := range []struct {
		name   string
		b      any
		steps  string
		faults []faultAt
	}{
		{"damaged", changed(last, 17), readA + " " + readB + " " + writeB, nil},
		{"absent", nil, readA + " open:B " + makeB + " " + writeB, nil},
		{"older", recordFile(lastGeneration-1, selected()), readA + " " + readB + " " + writeA + " " + writeB, nil},
		{"denied_empty", []byte{}, readA + " open:B remove:B " + makeB + " " + writeB, []faultAt{{"open:B", 1, syscall.EACCES, false}}},
	} {
		t.Run(row.name, func(t *testing.T) {
			dir := installation(t, last, row.b)
			s, o, err := openWith(t, dir, row.faults...)
			require(t, err)
			wantSteps(t, o, row.steps)
			wantRecord(t, s, selected())
			wantFiles(t, dir, last, last)
			require(t, s.CloseV1())
			wantReopen(t, dir, selected(), lastGeneration)
		})
	}
}

// testLastTransition reaches the largest generation by a transition and refuses the next one.
func testLastTransition(t *testing.T) {
	before := recordFile(lastGeneration-1, selected())
	dir := installation(t, before, before)
	s, o, err := openWith(t, dir)
	require(t, err)
	r, err := s.PersistIntentV1(context.Background(), 17, replacement(), nil)
	wantResult(t, r, err, ResultV1{2, 18, false}, "transition to the largest generation")
	wantFiles(t, dir, recordFile(lastGeneration, intended()), recordFile(lastGeneration, intended()))
	o.resetCounts()
	r, err = s.RetireV1(context.Background(), 18, replacement().ID, reference(), nil)
	wantLimitRefusal(t, s, o, intended(), "retire", r, err, errGenerationV1)
}

// testLastRepair reaches the largest generation by a repair and refuses the next transition.
func testLastRepair(t *testing.T) {
	before := recordFile(lastGeneration-1, selected())
	dir := installation(t, changed(before, 17), before)
	s, o, err := openWith(t, dir)
	require(t, err)
	wantFiles(t, dir, recordFile(lastGeneration, selected()), recordFile(lastGeneration, selected()))
	o.resetCounts()
	r, err := s.PersistIntentV1(context.Background(), 17, replacement(), nil)
	wantLimitRefusal(t, s, o, selected(), "persist_intent", r, err, errGenerationV1)
}
