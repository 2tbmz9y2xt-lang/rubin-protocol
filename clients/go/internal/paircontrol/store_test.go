package paircontrol

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

func await(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal("synchronous owner did not reach/finish bounded test point")
	}
}

func directory(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	require(t, os.Chmod(dir, 0o700))
	return dir
}

// writeFixture stores one record image in both files at generation 40.
func writeFixture(t *testing.T, dir string, image []byte) {
	t.Helper()
	place(t, dir, leafA, controlFile(40, image))
	place(t, dir, leafB, controlFile(40, image))
}

func existing(t *testing.T, v RecordV1) (*Store, string) {
	t.Helper()
	dir := directory(t)
	writeFixture(t, dir, fixtureBytes(v))
	s, err := OpenV1(dir, v.Identity)
	require(t, err)
	t.Cleanup(func() { require(t, s.CloseV1()) })
	return s, dir
}

// diskBytes joins name, type, mode and content of the directory entries in name order.
func diskBytes(t *testing.T, dir string) []byte {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require(t, err)
	var all []byte
	for _, entry := range entries {
		info, err := entry.Info()
		require(t, err)
		all = fmt.Appendf(all, "%s %v\n", entry.Name(), info.Mode())
		if entry.Type().IsRegular() {
			b, err := os.ReadFile(filepath.Join(dir, entry.Name()))
			require(t, err)
			all = fmt.Appendf(all, "%x\n", b)
		}
	}
	return all
}

// diskImage returns the record image that both files hold at one generation. It rebuilds the whole
// file from the read image, so another layout fails.
func diskImage(t *testing.T, dir string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, leafA))
	require(t, err)
	if len(b) != 16896 {
		t.Fatalf("control file has %d bytes", len(b))
	}
	var frame []byte
	for at := 0; at < len(b); at += 512 {
		frame = append(frame, b[at+8:at+512]...)
	}
	length := binary.LittleEndian.Uint64(frame[16:])
	if length > 16384 {
		t.Fatalf("record length %d", length)
	}
	image := frame[24 : 24+length]
	want := controlFile(binary.LittleEndian.Uint64(b), image)
	wantFiles(t, dir, want, want)
	return image
}

func wantRecord(t *testing.T, s *Store, want RecordV1) {
	t.Helper()
	got, err := s.ObserveV1()
	require(t, err)
	if !reflect.DeepEqual(got, want) || !bytes.Equal(diskImage(t, s.dir), fixtureBytes(want)) {
		t.Fatalf("record or actual durable bytes differ: got %+v want %+v", got, want)
	}
}

func wantLocal(t *testing.T, got ResultV1, err error, op, code string, want ResultV1) *ErrorV1 {
	t.Helper()
	var e *ErrorV1
	if got != want || !errors.As(err, &e) || e.Operation != op || e.Code != code {
		t.Fatalf("local tuple: %+v %v; want %+v %s/%s", got, err, want, op, code)
	}
	return e
}

func wantResult(t *testing.T, got ResultV1, err error, want ResultV1, label string) {
	t.Helper()
	require(t, err)
	if got != want {
		t.Fatalf("%s: got %+v want %+v", label, got, want)
	}
}

// releaseAtEnd frees the directory of an owner that a failing test leaves open. A second close of
// the owner is no failure.
func releaseAtEnd(t *testing.T, s *Store) {
	t.Helper()
	if s != nil {
		t.Cleanup(func() { _ = s.CloseV1() })
	}
}

func wantNilStore(t *testing.T, s *Store, err error, op, code string) *ErrorV1 {
	t.Helper()
	releaseAtEnd(t, s)
	if s != nil {
		t.Fatal("failed constructor escaped a Store")
	}
	return wantLocal(t, ResultV1{}, err, op, code, ResultV1{})
}

func wantClosed(t *testing.T, s *Store) {
	t.Helper()
	got, err := s.ObserveV1()
	wantLocal(t, ResultV1{}, err, "observe", "closed", ResultV1{})
	if !reflect.DeepEqual(got, RecordV1{}) {
		t.Fatal("closed Observe exposed record")
	}
	r, err := s.RecoverV1()
	wantLocal(t, r, err, "recover", "closed", ResultV1{})
	require(t, s.CloseV1())
}

func TestConstructorsAndReadOnly(t *testing.T) {
	dir, id := directory(t), identity()
	s, err := CreateV1(dir, id, NewInstallationProofV1{Identity: id})
	require(t, err)
	releaseAtEnd(t, s)
	want := RecordV1{Identity: id, Selector: 1}
	wantRecord(t, s, want)
	attempt, err := s.PersistIntentV1(context.Background(), 0, replacement(), nil)
	wantLocal(t, attempt, err, "persist_intent", "refused", ResultV1{1, 0, false})
	wantRecord(t, s, want)
	r, err := s.RecoverV1()
	wantResult(t, r, err, ResultV1{}, "no attempt Recover minted truth")
	before := diskBytes(t, dir)
	for range 2 {
		got, err := s.ObserveV1()
		require(t, err)
		got.Identity.DatabaseRoot = "/changed"
		wantRecord(t, s, want)
	}
	other, err := OpenV1(dir, id)
	wantNilStore(t, other, err, "open", "busy")
	other, err = CreateV1(dir, id, NewInstallationProofV1{Identity: id})
	wantNilStore(t, other, err, "create", "busy")
	require(t, s.CloseV1())
	wantClosed(t, s)
	r, err = s.PersistIntentV1(context.Background(), 0, replacement(), nil)
	wantLocal(t, r, err, "persist_intent", "closed", ResultV1{})
	s, err = OpenV1(dir, id)
	require(t, err)
	releaseAtEnd(t, s)
	wantRecord(t, s, want)
	require(t, s.CloseV1())
	if !bytes.Equal(before, diskBytes(t, dir)) {
		t.Fatal("read/open/close changed bytes")
	}
	other, err = CreateV1(dir, id, NewInstallationProofV1{Identity: id})
	wantNilStore(t, other, err, "create", "refused")
}

func TestConstructorRefusals(t *testing.T) {
	for _, name := range []string{"zero_identity", "bad_root", "zero_proof", "other_proof", "nonempty", "missing", "malformed", "other_identity", "foreign_name", "symlink", "directory", "oversized", "wrong_mode", "empty_create", "empty_open", "cwd_create", "cwd_open"} {
		t.Run(name, func(t *testing.T) {
			dir, id, proof := directory(t), identity(), NewInstallationProofV1{Identity: identity()}
			creating, code := true, "refused"
			switch name {
			case "zero_identity":
				id.InstallationID = [32]byte{}
				code = "identity"
			case "bad_root":
				id.DatabaseRoot = "/db/../db"
				code = "identity"
			case "zero_proof":
				proof = NewInstallationProofV1{}
			case "other_proof":
				proof.Identity.ChainID[1] = 1
			case "nonempty":
				require(t, os.WriteFile(filepath.Join(dir, "other"), []byte{1}, 0o600))
			case "missing":
				creating, code = false, "missing"
			case "malformed":
				creating, code = false, "integrity"
				place(t, dir, leafA, []byte{1})
			case "other_identity":
				creating, code = false, "identity"
				v := selected()
				v.Identity.ChainID[1] = 1
				writeFixture(t, dir, fixtureBytes(v))
			case "foreign_name":
				creating, code = false, "missing"
				place(t, dir, "outer-control.pending", []byte{})
			case "symlink":
				creating, code = false, "unreadable"
				require(t, os.Symlink("missing", filepath.Join(dir, leafA)))
			case "directory":
				creating, code = false, "unreadable"
				place(t, dir, leafA, "directory")
			case "oversized":
				creating, code = false, "integrity"
				place(t, dir, leafA, make([]byte, 16897))
			case "wrong_mode":
				code = "unreadable"
				require(t, os.Chmod(dir, 0o755))
			case "empty_create", "empty_open", "cwd_create", "cwd_open":
				creating, code = strings.HasSuffix(name, "create"), "unreadable"
				if !creating {
					code = "missing"
				}
				if name == "empty_open" {
					writeFixture(t, dir, fixtureBytes(selected()))
				}
				t.Chdir(dir)
				if strings.HasPrefix(name, "cwd_") {
					require(t, os.Remove(dir))
					dir = "relative"
				} else {
					dir = ""
				}
			}
			_, absCause := filepath.Abs(dir)
			var s *Store
			var err error
			if creating {
				s, err = CreateV1(dir, id, proof)
			} else {
				s, err = OpenV1(dir, id)
			}
			e := wantNilStore(t, s, err, map[bool]string{true: "create", false: "open"}[creating], code)
			if strings.HasPrefix(name, "cwd_") {
				if !errors.Is(e.Cause, syscall.ENOENT) || absCause != nil && (reflect.TypeOf(e.Cause) != reflect.TypeOf(absCause) || e.Cause.Error() != absCause.Error()) || absCause == nil && reflect.TypeOf(e.Cause) != reflect.TypeOf(syscall.ENOENT) {
					t.Fatalf("removed-cwd cause: %T %v; captured Abs cause: %T %v", e.Cause, e.Cause, absCause, absCause)
				}
			}
		})
	}
}

// The calls of a creation after the listing and both reads.
const (
	createFiles = "create:A created:A create:B created:B"
	firstRecord = createFiles + " " + writeB + " " + syncDir + " " + writeA + " " + writeB + " ack"
)

// TestCreateReplacesFilesWithoutRecord writes the first record of 120 bytes. It also compares the
// backup at its first sync, before the record replaces the empty frame.
func TestCreateReplacesFilesWithoutRecord(t *testing.T) {
	record := unselected(identity())
	if n := len(fixtureBytes(record)); n != 120 {
		t.Fatalf("first record has %d bytes", n)
	}
	first := recordFile(40, record)
	damaged, empty, zero := changed(first, 0), controlFile(0, nil), []byte{}
	denied := func(leaf string) []faultAt { return []faultAt{{"open:" + leaf, 1, syscall.EACCES, false}} }
	for _, row := range []struct {
		name         string
		a, b         any
		reads, clear string
		faults       []faultAt
	}{
		{"empty_directory", nil, nil, "open:A open:B", "", nil},
		{"both_zero_length", zero, zero, readA + " " + readB, "remove:A remove:B", nil},
		{"damaged_beside_empty_frame", damaged, empty, readA + " " + readB, "remove:A remove:B", nil},
		{"both_damaged", damaged, damaged, readA + " " + readB, "remove:A remove:B", nil},
		{"damaged_working", damaged, nil, readA + " open:B", "remove:A", nil},
		{"damaged_backup", nil, damaged, "open:A " + readB, "remove:B", nil},
		{"zero_length_working", zero, nil, readA + " open:B", "remove:A", nil},
		{"zero_length_backup", nil, zero, "open:A " + readB, "remove:B", nil},
		{"both_denied_empty", zero, zero, "open:A open:B", "remove:A remove:B", append(denied("A"), denied("B")...)},
		{"denied_empty_working", zero, nil, "open:A open:B", "remove:A", denied("A")},
		{"denied_empty_backup", nil, zero, "open:A open:B", "remove:B", denied("B")},
	} {
		t.Run(row.name, func(t *testing.T) {
			dir := installation(t, row.a, row.b)
			s, o, err := createWith(t, dir, identity(), row.faults...)
			require(t, err)
			wantSteps(t, o, "open:dir close:dir", row.reads, row.clear, firstRecord)
			want := recordFile(1, record)
			wantFiles(t, dir, want, want)
			if synced := o.synced["B"]; len(synced) != 2 || !bytes.Equal(synced[0], empty) {
				t.Fatal("the first sync of the backup does not hold the empty frame")
			}
			wantNames(t, dir, leafA, leafB)
			wantRecord(t, s, record)
			wantConsumed(t, o)
			r, err := s.SelectFirstV1(context.Background(), identity(), initialPair())
			wantResult(t, r, err, ResultV1{2, 1, false}, "first selection")
			require(t, s.CloseV1())
			wantNextOpen(t, dir, firstSelected(identity(), initialPair()), 2)
		})
	}
}

// The texts of two refusals of a creation.
const (
	foreignNameText = "paircontrol: installation directory holds another name"
	recordText      = "paircontrol: installation already holds a record"
)

// createRefusals covers states and calls that a creation refuses. A row named foreign adds one name.
func createRefusals() []refusalRow {
	old, fault, name, record := recordFile(40, selected()), errors.New("file fault"), unnamedError(foreignNameText), unnamedError(recordText)
	other, damaged := recordFile(40, otherInstallation(selected())), changed(old, 17)
	long, undecoded := append(bytes.Clone(old), 0), controlFile(40, fixtureBytes(selected())[:182])
	at := func(event string) []faultAt { return []faultAt{{event, 1, fault, false}} }
	rows := []refusalRow{
		{"foreign_name", nil, nil, nil, "refused", name},
		{"foreign_beside_failed_read", damaged, damaged, at("read:A"), "refused", name},
		{"foreign_beside_directory", nil, "directory", nil, "refused", name},
		{"foreign_beside_longer", long, nil, nil, "refused", name},
		{"foreign_beside_undecoded", nil, undecoded, nil, "refused", name},
		{"foreign_beside_record", old, old, nil, "refused", name},
		{"record_in_working", old, nil, nil, "refused", record},
		{"record_in_backup", nil, old, nil, "refused", record},
		{"record_of_other_installation", other, other, nil, "refused", record},
		{"longer_working", long, nil, nil, "integrity", errShapeV1},
		{"longer_backup", nil, long, nil, "integrity", errShapeV1},
		{"both_longer", long, long, nil, "integrity", errShapeV1},
		{"both_undecoded", undecoded, undecoded, nil, "integrity", errShapeV1},
		{"undecoded_working", undecoded, nil, nil, "integrity", errShapeV1},
		{"undecoded_backup", nil, undecoded, nil, "integrity", errShapeV1},
		{"longer_beside_record", long, old, nil, "integrity", errShapeV1},
		{"record_beside_longer", old, long, nil, "integrity", errShapeV1},
		{"undecoded_working_beside_record", undecoded, old, nil, "integrity", errShapeV1},
		{"undecoded_beside_record", old, undecoded, nil, "integrity", errShapeV1},
		{"directory_open", nil, nil, at("open:dir"), "unreadable", fault},
		{"directory_open_beside_longer", long, nil, at("open:dir"), "unreadable", fault},
		{"directory_open_beside_record", old, old, at("open:dir"), "unreadable", fault},
		{"directory_close", nil, nil, at("close:dir"), "unreadable", fault},
		{"working_open", damaged, damaged, at("open:A"), "unreadable", fault},
		{"working_read", damaged, damaged, at("read:A"), "unreadable", fault},
		{"backup_close", damaged, damaged, at("close:B"), "unreadable", fault},
		{"failed_read_beside_record", old, damaged, at("read:B"), "unreadable", fault},
	}
	for _, special := range specialFileRefusals() {
		special.a, special.b = withoutRecord(special.a), withoutRecord(special.b)
		rows = append(rows, special)
	}
	return slices.Concat(rows, refusedReadingRows(), lateReadRows(), twoReadingRefusals(), deniedBesideRefused(true))
}

// withoutRecord keeps a special file and drops a regular one.
func withoutRecord(state any) any {
	if _, regular := state.([]byte); regular {
		return nil
	}
	return state
}

func TestCreateRefusesWithoutEffect(t *testing.T) {
	for _, row := range createRefusals() {
		t.Run(row.name, func(t *testing.T) {
			dir := installation(t, row.a, row.b)
			if strings.HasPrefix(row.name, "foreign") {
				place(t, dir, "outer-control.c", []byte{})
			}
			setOtherMode(t, dir)
			before := diskBytes(t, dir)
			s, o, err := createWith(t, dir, identity(), row.faults...)
			e := wantNilStore(t, s, err, "create", row.code)
			wantOneCause(t, e, row.cause)
			wantUnchanged(t, o, dir, before)
		})
	}
	t.Run("directory_listing", func(t *testing.T) { checkListingFailure(t) })
	t.Run("directory_listing_and_close", func(t *testing.T) {
		checkListingFailure(t, faultAt{"created:regular", 1, errors.New("close"), false}, faultAt{"release", 1, errors.New("release"), false})
	})
	t.Run("whole_listing", testCreateReadsWholeListing)
}

// testCreateReadsWholeListing requires a refused creation to have read the three present names, so
// the refusal does not depend on the order in which the file system lists them.
func testCreateReadsWholeListing(t *testing.T) {
	damaged := changed(recordFile(40, selected()), 17)
	dir := installation(t, damaged, damaged)
	place(t, dir, "foreign", []byte{})
	holder := &Store{dir: dir}
	o := installFaults(t, holder)
	closing := holder.ops.close
	var unread []string
	var listing error
	holder.ops.close = func(f *os.File) error {
		if o.opened[f].leaf == "dir" {
			unread, listing = f.Readdirnames(-1)
		}
		return closing(f)
	}
	before := diskBytes(t, dir)
	s, err := startV1(dir, identity(), &NewInstallationProofV1{identity()}, holder.ops)
	require(t, listing)
	if len(unread) != 0 {
		t.Fatalf("names left unread by the listing: %v", unread)
	}
	wantOneCause(t, wantNilStore(t, s, err, "create", "refused"), unnamedError(foreignNameText))
	wantUnchanged(t, o, dir, before)
}

// TestListingJudgement gives the names read before a failure together with its error, as a listing
// can return them. The failure counts before a foreign name.
func TestListingJudgement(t *testing.T) {
	fault, name := errors.New("listing"), unnamedError(foreignNameText)
	for _, row := range []struct {
		name  string
		names []string
		err   error
		code  string
		cause error
	}{
		{"name_and_error", []string{leafA, "foreign"}, fault, "unreadable", fault},
		{"own_name_and_error", []string{leafA}, fault, "unreadable", fault},
		{"error", nil, fault, "unreadable", fault},
		{"end", nil, io.EOF, "unreadable", nil},
		{"own_names", []string{leafB, leafA}, nil, "unreadable", nil},
		{"name", []string{leafB, "foreign", leafA}, nil, "refused", name},
	} {
		t.Run(row.name, func(t *testing.T) {
			code, err := judgeListingV1(row.names, row.err)
			if code != row.code || (err == nil) != (row.cause == nil) {
				t.Fatalf("listing gives %s with %v, want %s with %v", code, err, row.code, row.cause)
			}
			if err != nil {
				wantOneCause(t, localV1("create", code, err), row.cause)
			}
		})
	}
}

// checkListingFailure opens a regular file at the first open of the directory, so that listing fails.
// The errors of the given faults follow the error of the listing.
func checkListingFailure(t *testing.T, faults ...faultAt) {
	dir, holder := directory(t), &Store{}
	holder.dir = dir
	o := installFaults(t, holder, faults...)
	before, open := diskBytes(t, dir), holder.ops.open
	holder.ops.open = func(path string, flags int, mode fs.FileMode) (*os.File, error) {
		if path == dir && o.count("shared:regular") == 0 {
			path, flags = filepath.Join(t.TempDir(), "regular"), os.O_RDWR|os.O_CREATE
		}
		return open(path, flags, mode)
	}
	s, err := startV1(dir, identity(), &NewInstallationProofV1{identity()}, holder.ops)
	wantCausesAfter(t, wantNilStore(t, s, err, "create", "unreadable"), syscall.ENOTDIR, failedStep{faults: faults}.causes()...)
	wantConsumed(t, o)
	wantSteps(t, o, "shared:regular created:regular release")
	if !bytes.Equal(before, diskBytes(t, dir)) || o.releases != 1 {
		t.Fatal("failed listing changed the directory or kept the lock")
	}
}

// TestConstructorOrderBeforeFiles breaks two rules at a time: the shape of the identity comes before
// the proof, the proof before the lock and the lock before the directory and its files.
func TestConstructorOrderBeforeFiles(t *testing.T) {
	empty, wrongMode := directory(t), directory(t)
	require(t, os.Chmod(wrongMode, 0o755))
	_, held := existing(t, selected())
	place(t, held, leafA, "directory")
	place(t, held, "foreign", []byte{})
	missing := filepath.Join(directory(t), "missing")
	id, malformed, badRoot, otherProfile := identity(), identity(), identity(), identity()
	malformed.InstallationID, badRoot.DatabaseRoot, otherProfile.Profile = [32]byte{}, "/db/../db", 2
	for _, row := range []struct {
		name, dir string
		id        IdentityV1
		proof     *NewInstallationProofV1
		code      string
	}{
		{"open_zero_installation", empty, malformed, nil, "identity"},
		{"open_other_profile", empty, otherProfile, nil, "identity"},
		{"open_bad_root", empty, badRoot, nil, "identity"},
		{"open_identity_before_wrong_mode", wrongMode, malformed, nil, "identity"},
		{"create_identity_before_wrong_mode", wrongMode, malformed, &NewInstallationProofV1{malformed}, "identity"},
		{"create_identity_before_busy", held, malformed, &NewInstallationProofV1{malformed}, "identity"},
		{"open_identity_before_missing", missing, malformed, nil, "identity"},
		{"open_identity_before_busy", held, malformed, nil, "identity"},
		{"open_busy_before_files", held, id, nil, "busy"},
		{"create_identity_before_proof", missing, malformed, &NewInstallationProofV1{id}, "identity"},
		{"create_proof_before_missing", missing, id, &NewInstallationProofV1{}, "refused"},
		{"create_proof_before_busy", held, id, &NewInstallationProofV1{}, "refused"},
		{"create_busy_before_files", held, id, &NewInstallationProofV1{id}, "busy"},
	} {
		t.Run(row.name, func(t *testing.T) {
			if row.proof == nil {
				s, err := OpenV1(row.dir, row.id)
				_ = wantNilStore(t, s, err, "open", row.code)
				return
			}
			s, err := CreateV1(row.dir, row.id, *row.proof)
			_ = wantNilStore(t, s, err, "create", row.code)
		})
	}
}

// TestCreateRefusesOtherProof changes one field of the proof at a time and creates nothing.
func TestCreateRefusesOtherProof(t *testing.T) {
	for _, field := range identityEdits() {
		t.Run(field.name, func(t *testing.T) {
			dir, proof := directory(t), NewInstallationProofV1{identity()}
			field.edit(&proof.Identity)
			s, err := CreateV1(dir, identity(), proof)
			e := wantNilStore(t, s, err, "create", "refused")
			wantOneCause(t, e, unnamedError("paircontrol: positive installation proof required"))
			wantNames(t, dir)
		})
	}
}

// withUmask runs one constructor under the given umask of the process and restores it at once.
func withUmask(mask int, start func() (*Store, error)) (*Store, error) {
	earlier := syscall.Umask(mask)
	defer syscall.Umask(earlier)
	return start()
}

// TestCreatedFilesIgnoreUmask creates and repairs under a umask that denies the owner to read, and
// under one that denies to write. The next open uses the earlier umask.
func TestCreatedFilesIgnoreUmask(t *testing.T) {
	for _, mask := range []int{0o400, 0o277} {
		for _, creating := range []bool{true, false} {
			t.Run(fmt.Sprintf("%#o/create_%t", mask, creating), func(t *testing.T) {
				dir, want, generation := directory(t), unselected(identity()), uint64(1)
				start := func() (*Store, error) { return CreateV1(dir, identity(), NewInstallationProofV1{identity()}) }
				if !creating {
					want, generation = selected(), 40
					place(t, dir, leafA, recordFile(40, want))
					start = func() (*Store, error) { return OpenV1(dir, identity()) }
				}
				s, err := withUmask(mask, start)
				require(t, err)
				releaseAtEnd(t, s)
				require(t, s.CloseV1())
				wantOwnerMode(t, dir)
				wantNextOpen(t, dir, want, generation)
			})
		}
	}
}

// TestInterruptedCreationUnderUmask leaves an empty file whose owner may not read it, by a real umask
// and a failed change of the mode. The next constructors run under the same umask, and after a
// creation first an open that reports no record. A privileged user can open the file and gets the
// same results.
func TestInterruptedCreationUnderUmask(t *testing.T) {
	old := recordFile(40, selected())
	for _, row := range []struct {
		name, leaf string
		a, b       any
		creating   bool
		want       RecordV1
		generation uint64
	}{
		{"create", "A", nil, nil, true, unselected(identity()), 1},
		{"repair_working", "A", nil, old, false, selected(), 41},
		{"repair_backup", "B", old, nil, false, selected(), 40},
	} {
		t.Run(row.name, func(t *testing.T) {
			dir := installation(t, row.a, row.b)
			s, err := withUmask(0o400, func() (*Store, error) {
				s, _, err := constructWith(t, dir, row.creating, faultAt{event: "chmod:" + row.leaf, nth: 1})
				return s, err
			})
			call, code := "open", "unreadable"
			if row.creating {
				call, code = "create", "precommit"
			}
			_ = wantNilStore(t, s, err, call, code)
			left := filepath.Join(dir, map[string]string{"A": leafA, "B": leafB}[row.leaf])
			wantDeniedEmptyFile(t, left)
			if row.creating {
				s, err = withUmask(0o400, func() (*Store, error) { return OpenV1(dir, identity()) })
				wantOneCause(t, wantNilStore(t, s, err, "open", "integrity"), errShapeV1)
				wantDeniedEmptyFile(t, left)
				wantNames(t, dir, leafA)
			}
			s, err = withUmask(0o400, func() (*Store, error) {
				s, _, err := constructWith(t, dir, row.creating)
				return s, err
			})
			require(t, err)
			require(t, s.CloseV1())
			wantOwnerMode(t, dir)
			wantNextOpen(t, dir, row.want, row.generation)
		})
	}
}

func constructWith(t *testing.T, dir string, creating bool, faults ...faultAt) (*Store, *observedFS, error) {
	t.Helper()
	if creating {
		return createWith(t, dir, identity(), faults...)
	}
	return openWith(t, dir, faults...)
}

// wantDeniedEmptyFile requires an empty file with mode 0200. A user other than root may not open it.
func wantDeniedEmptyFile(t *testing.T, path string) {
	t.Helper()
	info, err := os.Stat(path)
	require(t, err)
	if info.Mode() != 0o200 || info.Size() != 0 {
		t.Fatalf("interrupted creation left mode %v and %d bytes", info.Mode(), info.Size())
	}
	if os.Geteuid() == 0 {
		return
	}
	f, err := os.Open(path)
	if err == nil {
		require(t, f.Close())
	}
	if !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("opening for reading gives %v", err)
	}
}

// setOtherMode gives the regular control files a mode that the package never sets.
func setOtherMode(t *testing.T, dir string) {
	t.Helper()
	for _, leaf := range []string{leafA, leafB} {
		path := filepath.Join(dir, leaf)
		if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() {
			require(t, os.Chmod(path, 0o640))
		}
	}
}

// wantOwnerMode requires mode 0600 for both control files.
func wantOwnerMode(t *testing.T, dir string) {
	t.Helper()
	for _, leaf := range []string{leafA, leafB} {
		info, err := os.Stat(filepath.Join(dir, leaf))
		require(t, err)
		if info.Mode() != 0o600 {
			t.Fatalf("%s has mode %v", leaf, info.Mode())
		}
	}
}
