package paircontrol

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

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

// wantSteps compares the complete call order. Consecutive calls of one kind count once.
func wantSteps(t *testing.T, o *observedFS, want ...string) {
	t.Helper()
	if got := slices.Compact(slices.Clone(o.events)); !slices.Equal(got, stepList(want...)) {
		t.Fatalf("file calls:\n got %v\nwant %v", got, stepList(want...))
	}
}

// wantOnlyReads refuses a call that can change a name or a file.
func wantOnlyReads(t *testing.T, o *observedFS) {
	t.Helper()
	for _, event := range o.events {
		verb, _, _ := strings.Cut(event, ":")
		if !slices.Contains([]string{"open", "read", "close", "release", "ack"}, verb) {
			t.Fatalf("unexpected effect %s in %v", event, o.events)
		}
	}
}

func openWith(t *testing.T, dir string, faults ...faultAt) (*Store, *observedFS, error) {
	t.Helper()
	holder := &Store{dir: dir}
	o := installFaults(t, holder, faults...)
	s, err := startV1(dir, identity(), nil, holder.ops)
	return s, o, err
}

func createWith(t *testing.T, dir string, id IdentityV1, faults ...faultAt) (*Store, *observedFS, error) {
	t.Helper()
	holder := &Store{dir: dir}
	o := installFaults(t, holder, faults...)
	s, err := startV1(dir, id, &NewInstallationProofV1{id}, holder.ops)
	return s, o, err
}

// wantNextOpen requires one record in both files at one generation and closes the owner.
func wantNextOpen(t *testing.T, dir string, want RecordV1, generation uint64) {
	t.Helper()
	s, err := OpenV1(dir, want.Identity)
	require(t, err)
	wantRecord(t, s, want)
	wantFiles(t, dir, recordFile(generation, want), recordFile(generation, want))
	require(t, s.CloseV1())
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
// one only in the named part.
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
	}
}

func TestOpenRepairsBothFiles(t *testing.T) {
	if n := len(fixtureBytes(largestRecord())); n != 10351 {
		t.Fatalf("largest record has %d bytes", n)
	}
	for _, row := range slices.Concat(repairRows(), damagedRows()) {
		t.Run(row.name, func(t *testing.T) {
			dir := directory(t)
			for leaf, file := range map[string][]byte{leafA: row.a, leafB: row.b} {
				if file != nil {
					place(t, dir, leaf, file)
				}
			}
			holder := &Store{dir: dir}
			o := installFaults(t, holder)
			s, err := startV1(dir, row.want.Identity, nil, holder.ops)
			require(t, err)
			wantSteps(t, o, row.reads, row.repair)
			wantFiles(t, dir, recordFile(row.generation, row.want), recordFile(row.generation, row.want))
			wantRecord(t, s, row.want)
			wantConsumed(t, o)
			wantNames(t, dir, leafA, leafB)
			require(t, s.CloseV1())
			wantNextOpen(t, dir, row.want, row.generation)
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

func TestTransitionAfterRepair(t *testing.T) {
	old := recordFile(40, selected())
	dir := installation(t, changed(old, 17), old)
	s, _, err := openWith(t, dir)
	require(t, err)
	r, err := s.PersistIntentV1(context.Background(), 17, replacement(), nil)
	wantResult(t, r, err, ResultV1{2, 18, false}, "first transition after a repair")
	wantFiles(t, dir, recordFile(42, intended()), recordFile(42, intended()))
	require(t, s.CloseV1())
}

// refusalRow is a state that an open refuses. A nil cause accepts a cause that is not nil.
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
	fault := errors.New("file fault")
	return []refusalRow{
		{"working_longer", long, old, nil, "integrity", errShapeV1},
		{"backup_longer", old, long, nil, "integrity", errShapeV1},
		{"older_foreign_backup", next, other, nil, "identity", errShapeV1},
		{"foreign_working", recordFile(41, otherInstallation(selected())), old, nil, "identity", errShapeV1},
		{"damaged_beside_foreign", damaged, other, nil, "identity", errShapeV1},
		{"one_generation_two_records", old, recordFile(40, intended()), nil, "integrity", errShapeV1},
		{"backup_newer", old, next, nil, "integrity", errShapeV1},
		{"undecoded_backup", damaged, undecoded, nil, "integrity", errShapeV1},
		{"undecoded_working", undecoded, old, nil, "integrity", errShapeV1},
		{"undecoded_at_length_limit", controlFile(40, make([]byte, 16384)), old, nil, "integrity", errShapeV1},
		{"damaged_beside_last_generation", damaged, last, nil, "refused", nil},
		{"absent_beside_last_generation", nil, last, nil, "refused", nil},
		{"longer_with_failed_close", long, old, []faultAt{{"close:A", 1, fault, false}}, "unreadable", fault},
		{"longer_beside_failed_read", long, old, []faultAt{{"read:B", 1, fault, false}}, "unreadable", fault},
		{"foreign_beside_longer", other, long, nil, "integrity", errShapeV1},
		{"newer_foreign_backup", old, recordFile(41, otherInstallation(selected())), nil, "identity", errShapeV1},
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
		{"working_directory", "directory", old, nil, "unreadable", errShapeV1},
		{"working_fifo", "fifo", old, nil, "unreadable", errShapeV1},
		{"backup_symlink", old, "symlink", nil, "unreadable", syscall.ELOOP},
		{"backup_directory", old, "directory", nil, "unreadable", errShapeV1},
		{"backup_fifo", old, "fifo", nil, "unreadable", errShapeV1},
	}
}

// wantUnchanged requires one released lock, closed files and no effect on names or bytes.
func wantUnchanged(t *testing.T, o *observedFS, dir string, before []byte) {
	t.Helper()
	wantOnlyReads(t, o)
	wantConsumed(t, o)
	if o.releases != 1 || !bytes.Equal(before, diskBytes(t, dir)) {
		t.Fatalf("refusal changed the installation or released the lock %d times", o.releases)
	}
}

func TestOpenRefusesWithoutEffect(t *testing.T) {
	for _, row := range slices.Concat(recordRefusals(), missingRecordRefusals(), specialFileRefusals()) {
		t.Run(row.name, func(t *testing.T) {
			dir := installation(t, row.a, row.b)
			before := diskBytes(t, dir)
			s, o, err := openWith(t, dir, row.faults...)
			e := wantNilStore(t, s, err, "open", row.code)
			if e.Cause == nil || row.cause != nil && !errors.Is(e, row.cause) || len(causeLeaves(e.Cause)) != 1 {
				t.Fatalf("cause %v, want %v", e.Cause, row.cause)
			}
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
	_ = wantLocal(t, r, err, "retire", "unresolved", ResultV1{3, 0, true})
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

// wantLimitRefusal requires a latched refusal without a file call and the same record afterwards.
func wantLimitRefusal(t *testing.T, s *Store, o *observedFS, v RecordV1, op string, r ResultV1, err error) *ErrorV1 {
	t.Helper()
	want := ResultV1{1, v.Sequence, true}
	e := wantLocal(t, r, err, op, "refused", want)
	wantEvents(t, o, 0)
	if e.Cause == nil {
		t.Fatal("limit refusal has no cause")
	}
	checkBlockedNext(t, s, o, e, want, v, v)
	require(t, s.CloseV1())
	wantNextOpen(t, s.dir, v, lastGeneration)
	return e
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
		_ = wantLimitRefusal(t, s, o, selected(), "persist_intent", r, err)
	})
	t.Run("closed_policy", func(t *testing.T) {
		p, intent := h1Policy(t)
		require(t, p.Close())
		s, o := openLast(t, selected())
		r, err := s.PersistIntentV1(context.Background(), 17, intent, p)
		e := wantLimitRefusal(t, s, o, selected(), "persist_intent", r, err)
		if errors.Is(e, policycontrol.ErrClosed) {
			t.Fatal("limit refusal came from the policy store")
		}
	})
	t.Run("first_selection", func(t *testing.T) {
		v := unselected(identity())
		s, o := openLast(t, v)
		r, err := s.SelectFirstV1(context.Background(), identity(), initialPair())
		_ = wantLimitRefusal(t, s, o, v, "select_first", r, err)
	})
	t.Run("largest_sequence", func(t *testing.T) {
		v := selected()
		v.Sequence = math.MaxUint64
		s, o := openLast(t, v)
		r, err := s.PersistIntentV1(context.Background(), math.MaxUint64, replacement(), nil)
		e := wantLimitRefusal(t, s, o, v, "persist_intent", r, err)
		if e.Cause.Error() != "paircontrol: sequence exhausted" {
			t.Fatalf("limit cause %v", e.Cause)
		}
	})
}
