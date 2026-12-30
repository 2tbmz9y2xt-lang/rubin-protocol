package paircontrol

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/filelock"
)

// faultAt fails the nth event of one name. A write with after set reports the error once its first
// 8,192 bytes have reached the file, a read returns its bytes together with the error. A write fault
// without an error returns 0 and no error. A fault named end replaces the end of a file at a read.
type faultAt struct {
	event string
	nth   int
	err   error
	after bool
}

// observedFS names a call by its kind and leaf. An open is open, create or modify, and the close
// of such a file is close, created or finish. A creation without O_EXCL is named shared. A fault
// named stat makes the nth open for reading of its leaf return an ended file, one named chmod the
// nth creation.
type observedFS struct {
	dir             string
	faults          []faultAt
	counts          map[string]int
	events          []string
	files           map[*os.File]int
	opened          map[*os.File]openedFile
	written         map[*os.File][]byte
	synced          map[string][][]byte
	readBytes       int
	releases        int
	partial         bool
	block           string
	entered, resume chan struct{}
}

// openedFile names the leaf of an open file and the event of its close. An ended file was closed
// before the open returned it, so its stat or chmod fails and its later close reports no error.
type openedFile struct {
	leaf, closing string
	ended         bool
}

func (o *observedFS) fault(name string) (faultAt, error) {
	o.events = append(o.events, name)
	o.counts[name]++
	if o.block == name {
		o.block = ""
		close(o.entered)
		<-o.resume
	}
	for _, f := range o.faults {
		if f.event == name && o.counts[name] == f.nth {
			return f, f.err
		}
	}
	return faultAt{}, nil
}

func (o *observedFS) failedEnd(leaf string, err error) error {
	for _, f := range o.faults {
		if errors.Is(err, io.EOF) && f.event == "end:"+leaf {
			return f.err
		}
	}
	return err
}

func (o *observedFS) event(name string) error {
	_, err := o.fault(name)
	return err
}

func (o *observedFS) leaf(path string) string {
	if path == o.dir {
		return "dir"
	}
	switch name := filepath.Base(path); name {
	case leafA:
		return "A"
	case leafB:
		return "B"
	default:
		return name
	}
}

// durableOr returns the bytes that one handle wrote before the last successful sync of a leaf, or the
// given bytes without such a sync.
func (o *observedFS) durableOr(leaf string, earlier []byte) []byte {
	if n := len(o.synced[leaf]); n != 0 {
		return o.synced[leaf][n-1]
	}
	return earlier
}

func (o *observedFS) count(name string) int { return o.counts[name] }

func (o *observedFS) resetCounts() {
	o.counts = map[string]int{}
	o.events = nil
}

func (o *observedFS) add(f faultAt) { o.faults = append(o.faults, f) }

func openKinds(flags int) (opening, closing string) {
	switch {
	case flags&os.O_CREATE != 0 && flags&os.O_EXCL == 0:
		return "shared:", "created:"
	case flags&os.O_CREATE != 0:
		return "create:", "created:"
	case flags&os.O_WRONLY != 0:
		return "modify:", "finish:"
	default:
		return "open:", "close:"
	}
}

func (o *observedFS) open(path string, flags int, mode fs.FileMode) (*os.File, error) {
	opening, closing := openKinds(flags)
	if err := o.event(opening + o.leaf(path)); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, flags, mode)
	if f == nil {
		return f, err
	}
	ending := map[string]string{"open:": "stat:", "create:": "chmod:"}[opening] + o.leaf(path)
	nth := o.count(opening + o.leaf(path))
	ended := slices.ContainsFunc(o.faults, func(f faultAt) bool { return f.event == ending && f.nth == nth })
	if ended {
		err = f.Close()
	}
	o.files[f], o.opened[f] = 0, openedFile{o.leaf(path), closing + o.leaf(path), ended}
	return f, err
}

func (o *observedFS) write(f *os.File, b []byte) (int, error) {
	hit, err := o.fault("write:" + o.opened[f].leaf)
	switch {
	case hit.after:
		n, writeErr := o.record(f, b[:8192])
		return n, errors.Join(err, writeErr)
	case err != nil:
		return 0, err
	case hit.event != "":
		return 0, nil
	case o.partial:
		b = b[:min(len(b), 1000)]
	}
	return o.record(f, b)
}

// record writes and keeps the bytes that reached the file through this handle.
func (o *observedFS) record(f *os.File, b []byte) (int, error) {
	n, err := f.Write(b)
	o.written[f] = append(o.written[f], b[:n]...)
	return n, err
}

var errUnwritten = errors.New("sync of a control file that its handle did not write as a whole")

// sync fails for a control file unless its handle wrote the 16,896 bytes that the file shows. Bytes
// that an earlier handle left there may not be durable.
func (o *observedFS) sync(f *os.File) error {
	leaf := o.opened[f].leaf
	if err := o.event("sync:" + leaf); err != nil {
		return err
	}
	if leaf == "dir" {
		return f.Sync()
	}
	visible, err := os.ReadFile(f.Name())
	if err != nil {
		return err
	}
	if len(o.written[f]) != 16896 || !bytes.Equal(visible, o.written[f]) {
		return errUnwritten
	}
	if err = f.Sync(); err == nil {
		o.synced[leaf] = append(o.synced[leaf], o.written[f])
	}
	return err
}

func installFaults(t *testing.T, s *Store, faults ...faultAt) *observedFS {
	t.Helper()
	o := &observedFS{
		dir: s.dir, faults: faults, counts: map[string]int{},
		files: map[*os.File]int{}, opened: map[*os.File]openedFile{}, written: map[*os.File][]byte{}, synced: map[string][][]byte{},
	}
	s.ops = fileOpsV1{
		open: o.open, write: o.write, sync: o.sync,
		read: func(f *os.File, b []byte) (int, error) {
			hit, injected := o.fault("read:" + o.opened[f].leaf)
			if injected != nil && !hit.after {
				return 0, injected
			}
			n, err := f.Read(b)
			o.readBytes += n
			if hit.after {
				err = injected
			}
			return n, o.failedEnd(o.opened[f].leaf, err)
		},
		close: func(f *os.File) error {
			injected := o.event(o.opened[f].closing)
			o.files[f]++
			// Real Close is unconditional and occurs exactly once, even on a reported fault.
			closed := f.Close()
			if o.opened[f].ended {
				closed = nil
			}
			return errors.Join(closed, injected)
		},
		remove: func(path string) error {
			if err := o.event("remove:" + o.leaf(path)); err != nil {
				return err
			}
			return os.Remove(path)
		},
		release: func(h *filelock.Handle) error {
			o.releases++
			injected := o.event("release")
			return errors.Join(h.Release(), injected)
		},
		ack: func() error { return o.event("ack") },
	}
	return o
}

func wantConsumed(t *testing.T, o *observedFS) {
	t.Helper()
	for f, n := range o.files {
		if n != 1 {
			t.Fatalf("file %s Close count %d", f.Name(), n)
		}
		if _, err := f.Stat(); !errors.Is(err, os.ErrClosed) {
			t.Fatal("reported consumed file remains open")
		}
	}
}

func causeLeaves(err error) []error {
	if err == nil {
		return nil
	}
	if many, ok := err.(interface{ Unwrap() []error }); ok {
		var leaves []error
		for _, child := range many.Unwrap() {
			leaves = append(leaves, causeLeaves(child)...)
		}
		return leaves
	}
	return []error{err}
}

func wantCauses(t *testing.T, e *ErrorV1, want ...error) {
	t.Helper()
	if got := causeLeaves(e.Cause); !slices.Equal(got, want) {
		t.Fatalf("ordered original causes: got %#v want %#v", got, want)
	}
	for _, cause := range want {
		if !errors.Is(e, cause) {
			t.Fatal("original error interface identity lost")
		}
	}
}

// checkBlockedNext makes the next calls on a latched owner and requires the retained result, the
// original error and no file call. The latch admits no recovery read. It reads no file, so its
// callers compare the files afterwards.
func checkBlockedNext(t *testing.T, s *Store, o *observedFS, original *ErrorV1, want ResultV1, old, next RecordV1) {
	t.Helper()
	n := len(o.events)
	expected := map[TruthV1]RecordV1{1: old, 2: next, 3: {}}[want.Truth]
	wantObserved(t, s, expected, original)
	r, err := s.RecoverV1()
	wantBlockedCall(t, r, err, "recover", want, original)
	r, err = s.PersistIntentV1(context.Background(), 17, replacement(), nil)
	wantBlockedCall(t, r, err, "persist_intent", want, original)
	r, err = s.RetireV1(context.Background(), 18, replacement().ID, reference(), nil)
	wantBlockedCall(t, r, err, "retire", want, original)
	wantEvents(t, o, n)
	wantHeldLock(t, s)
}

// wantHeldLock requires an independent open to find the directory of the owner locked.
func wantHeldLock(t *testing.T, s *Store) {
	t.Helper()
	other, err := OpenV1(s.dir, identity())
	_ = wantNilStore(t, other, err, "open", "busy")
}

func wantBlockedCall(t *testing.T, r ResultV1, err error, op string, want ResultV1, original *ErrorV1) {
	t.Helper()
	if e := wantLocal(t, r, err, op, "unresolved", want); !sameError(e.Cause, original) {
		t.Fatalf("%s replaced the original error by %v", op, e.Cause)
	}
}

// failedStep is one step of a complete call order that fails with the first fault. Further faults fail
// the close after it, the release of the directory lock, or both in this order.
type failedStep struct {
	name   string
	faults []faultAt
	at     int
	steps  []string
}

func (f failedStep) causes() []error {
	var causes []error
	for _, fault := range f.faults {
		causes = append(causes, fault.err)
	}
	return causes
}

// withRelease adds a failed release of the directory lock.
func (f failedStep) withRelease() failedStep {
	f.faults = append(slices.Clone(f.faults), faultAt{"release", 1, errors.New("release"), false})
	return f
}

func occurrences(steps []string, event string) int {
	n := 0
	for _, step := range steps {
		if step == event {
			n++
		}
	}
	return n
}

// failedSteps fails the steps of a complete call order one at a time, a write also after 8,192
// bytes. The expected steps end with the close of a file or directory that is still open.
func failedSteps(steps []string, cause error) []failedStep {
	var rows []failedStep
	for at, event := range steps {
		want := append(slices.Clone(steps[:at+1]), stepList(closingStep(event))...)
		name, nth := fmt.Sprintf("%02d_%s", at, event), occurrences(steps[:at+1], event)
		rows = append(rows, failedStep{name, []faultAt{{event, nth, cause, false}}, at, want})
		if strings.HasPrefix(event, "write:") {
			rows = append(rows, failedStep{name + "_part", []faultAt{{event, nth, cause, true}}, at, want})
		}
	}
	return rows
}

// failedPairs keeps the failed steps on an open file or directory and also fails its close.
func failedPairs(steps []string) []failedStep {
	var rows []failedStep
	for _, failed := range failedSteps(steps, errors.New("primary")) {
		if closing := closingStep(steps[failed.at]); closing != "" {
			failed.faults = append(failed.faults, faultAt{closing, occurrences(steps[:failed.at], closing) + 1, errors.New("close"), false})
			rows = append(rows, failed)
		}
	}
	return rows
}

// filesAfter applies the steps before the failed one, and the written part of that one, to the
// given bytes of both files. The writes carry the given contents in order.
func filesAfter(a, b []byte, failed failedStep, writes ...[]byte) (afterA, afterB []byte) {
	files := map[string][]byte{"A": a, "B": b}
	for at, event := range failed.steps[:failed.at+1] {
		verb, leaf, _ := strings.Cut(event, ":")
		if at == failed.at && !failed.faults[0].after {
			break
		}
		switch verb {
		case "remove":
			files[leaf] = nil
		case "create":
			files[leaf] = []byte{}
		case "write":
			if at == failed.at {
				rest := files[leaf]
				writes[0] = slices.Concat(writes[0][:8192], rest[min(8192, len(rest)):])
			}
			files[leaf], writes = writes[0], writes[1:]
		}
	}
	return files["A"], files["B"]
}

// closingStep returns the close that follows a failed call on an open file or directory.
func closingStep(event string) string {
	verb, leaf, _ := strings.Cut(event, ":")
	switch {
	case verb == "read" || event == "sync:dir":
		return "close:" + leaf
	case verb == "write" || verb == "sync":
		return "finish:" + leaf
	default:
		return ""
	}
}

// transitionRow is one failure of a transition from generation 40 at sequence 17 to 41 at 18.
type transitionRow struct {
	name   string
	faults []faultAt
	truth  TruthV1
	code   string
	steps  string
	a, b   []byte
	reopen RecordV1
}

func transitionRows(cause error) []transitionRow {
	old, next := recordFile(40, selected()), recordFile(41, intended())
	at := func(event string, after bool) []faultAt { return []faultAt{{event, 1, cause, after}} }
	return []transitionRow{
		{"working_open", at("modify:A", false), 1, "precommit", "modify:A", old, old, selected()},
		{"working_write", at("write:A", false), 3, "unresolved", "modify:A write:A finish:A", old, old, selected()},
		{"working_write_part", at("write:A", true), 3, "unresolved", "modify:A write:A finish:A", torn(next, old), old, selected()},
		{"working_sync", at("sync:A", false), 3, "unresolved", writeA, next, old, intended()},
		{"working_close", at("finish:A", false), 3, "unresolved", writeA, next, old, intended()},
		{"backup_open", at("modify:B", false), 3, "unresolved", writeA + " modify:B", next, old, intended()},
		{"backup_write", at("write:B", false), 3, "unresolved", writeA + " modify:B write:B finish:B", next, old, intended()},
		{"backup_write_part", at("write:B", true), 3, "unresolved", writeA + " modify:B write:B finish:B", next, torn(next, old), intended()},
		{"backup_sync", at("sync:B", false), 3, "unresolved", writeA + " " + writeB, next, next, intended()},
		{"backup_close", at("finish:B", false), 2, "postcommit_new", writeA + " " + writeB, next, next, intended()},
	}
}

func TestActualFileFailureMatrix(t *testing.T) {
	for _, row := range transitionRows(errors.New("failed call")) {
		t.Run(row.name, func(t *testing.T) { checkFailedTransition(t, row) })
	}
	for _, row := range transitionRows(fmt.Errorf("failed call: %w", syscall.EIO)) {
		t.Run("eio/"+row.name, func(t *testing.T) { checkFailedTransition(t, row) })
	}
	old, next, cause := recordFile(40, selected()), recordFile(41, intended()), errors.New("failed sync")
	for _, row := range []struct {
		name, event, leaf string
		reopen            RecordV1
	}{
		{"working_sync_lost_part", "sync:A", leafA, selected()},
		{"backup_sync_lost_part", "sync:B", leafB, intended()},
	} {
		t.Run(row.name, func(t *testing.T) {
			s, dir := existing(t, selected())
			o := installFaults(t, s, faultAt{row.event, 1, cause, false})
			r, err := s.PersistIntentV1(context.Background(), 17, replacement(), nil)
			e := wantLocal(t, r, err, "persist_intent", "unresolved", ResultV1{3, 0, true})
			wantCauses(t, e, cause)
			checkBlockedNext(t, s, o, e, r, selected(), intended())
			wantFiles(t, dir, next, map[string][]byte{leafA: old, leafB: next}[row.leaf])
			require(t, s.CloseV1())
			place(t, dir, row.leaf, torn(next, old))
			wantNextOpen(t, dir, row.reopen, 41)
		})
	}
	t.Run("retirement_close", testFailedCloseOfRetirement)
}

// testFailedCloseOfRetirement keeps the owner of a completely written retirement latched.
func testFailedCloseOfRetirement(t *testing.T) {
	s, dir := existing(t, intended())
	cause := errors.New("failed close")
	o := installFaults(t, s, faultAt{"finish:B", 1, cause, false})
	r, err := s.RetireV1(context.Background(), 18, replacement().ID, reference(), nil)
	e := wantLocal(t, r, err, "retire", "postcommit_new", ResultV1{2, 19, true})
	wantCauses(t, e, cause)
	checkBlockedNext(t, s, o, e, r, intended(), retired())
	require(t, s.CloseV1())
	wantNextOpen(t, dir, retired(), 41)
}

func checkFailedTransition(t *testing.T, row transitionRow) {
	s, dir := existing(t, selected())
	o := installFaults(t, s, row.faults...)
	r, err := s.PersistIntentV1(context.Background(), 17, replacement(), nil)
	want := ResultV1{row.truth, map[TruthV1]uint64{1: 17, 2: 18, 3: 0}[row.truth], row.truth != 1}
	wantSteps(t, o, row.steps)
	e := wantLocal(t, r, err, "persist_intent", row.code, want)
	wantCauses(t, e, failedStep{faults: row.faults}.causes()...)
	wantConsumed(t, o)
	if row.truth == 1 {
		wantSnapshot(t, s, selected())
		r, err = s.RecoverV1()
		wantResult(t, r, err, ResultV1{}, "recovery after a refused opening")
		checkRepeatedTransition(t, row)
	} else {
		checkBlockedNext(t, s, o, e, want, selected(), intended())
	}
	wantFiles(t, dir, row.a, row.b)
	wantNames(t, dir, leafA, leafB)
	require(t, s.CloseV1())
	if o.releases != 1 {
		t.Fatalf("directory releases: %d", o.releases)
	}
	generation := map[uint64]uint64{17: 40, 18: 41}[row.reopen.Sequence]
	if row.name == "working_write_part" {
		generation = 41
	}
	wantNextOpen(t, dir, row.reopen, generation)
	fresh, err := CreateV1(dir, identity(), NewInstallationProofV1{identity()})
	_ = wantNilStore(t, fresh, err, "create", "refused")
}

// wantSnapshot requires an open observation of the record and reads no file.
func wantSnapshot(t *testing.T, s *Store, want RecordV1) {
	t.Helper()
	got, err := s.ObserveV1()
	require(t, err)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("observed record %+v, want %+v", got, want)
	}
}

// checkRepeatedTransition observes an owner after the refused opening of the row and then repeats
// the call on it without the fault.
func checkRepeatedTransition(t *testing.T, row transitionRow) {
	s, dir := existing(t, selected())
	o := installFaults(t, s, row.faults...)
	r, err := s.PersistIntentV1(context.Background(), 17, replacement(), nil)
	_ = wantLocal(t, r, err, "persist_intent", row.code, ResultV1{1, 17, false})
	wantSnapshot(t, s, selected())
	o.faults = nil
	r, err = s.PersistIntentV1(context.Background(), 17, replacement(), nil)
	wantResult(t, r, err, ResultV1{2, 18, false}, "repeated transition")
	wantFiles(t, dir, recordFile(41, intended()), recordFile(41, intended()))
	require(t, s.CloseV1())
	wantNextOpen(t, dir, intended(), 41)
}

// TestCleanupCauseProducts fails a write or sync together with the close of the same file.
func TestCleanupCauseProducts(t *testing.T) {
	for _, row := range transitionRows(errors.New("primary")) {
		closing := closingStep(row.faults[0].event)
		if closing == "" {
			continue
		}
		row.faults = append(row.faults, faultAt{closing, 1, errors.New("close"), false})
		t.Run(row.name, func(t *testing.T) { checkFailedTransition(t, row) })
	}
}

// TestConstructorCleanupCauseProducts fails one call, the close after it and the release.
func TestConstructorCleanupCauseProducts(t *testing.T) {
	for _, row := range repairRows() {
		if row.name != "working_damaged" && row.name != "working_absent" {
			continue
		}
		for _, failed := range failedPairs(stepList(row.reads, row.repair)) {
			t.Run("open/"+row.name+"/"+failed.name, func(t *testing.T) { checkFailedOpen(t, row, failed.withRelease()) })
		}
	}
	for _, failed := range failedPairs(createSteps()) {
		if failed.at >= createReads {
			t.Run("create/"+failed.name, func(t *testing.T) { checkFailedCreate(t, failed.withRelease()) })
		}
	}
	t.Run("create/failed_read", testFailedReadOfCreation)
	t.Run("create/foreign_name", testForeignNameAndClose)
	t.Run("create/mode", testFailedModeOfCreation)
	t.Run("open/mode", testFailedModeOfRepair)
}

// modeFaults fails the mode of a created file, its close and the release.
func modeFaults(leaf string) (faults []faultAt, closing, release error) {
	closing, release = errors.New("close"), errors.New("release")
	return []faultAt{{event: "chmod:" + leaf, nth: 1}, {"created:" + leaf, 1, closing, false}, {"release", 1, release, false}}, closing, release
}

// wantCausesAfter requires a first cause of the given identity and then exactly the given causes.
func wantCausesAfter(t *testing.T, e *ErrorV1, first error, after ...error) {
	t.Helper()
	leaves := causeLeaves(e.Cause)
	if len(leaves) != 1+len(after) || !errors.Is(leaves[0], first) || !slices.Equal(leaves[1:], after) {
		t.Fatalf("ordered causes %v, want %v and %v", leaves, first, after)
	}
}

func testFailedModeOfCreation(t *testing.T) {
	for _, row := range []struct {
		leaf, steps string
		b           []byte
	}{{"A", "", nil}, {"B", "create:B created:B", []byte{}}} {
		dir := directory(t)
		faults, closing, release := modeFaults(row.leaf)
		s, o, err := createWith(t, dir, identity(), faults...)
		wantCausesAfter(t, wantNilStore(t, s, err, "create", "precommit"), os.ErrClosed, closing, release)
		wantSteps(t, o, "open:dir close:dir open:A open:B create:A created:A", row.steps, "release")
		wantFiles(t, dir, []byte{}, row.b)
		wantOpenThenCreate(t, dir, "integrity")
	}
}

func testFailedModeOfRepair(t *testing.T) {
	old := recordFile(40, selected())
	faults, closing, release := modeFaults("B")
	for _, row := range []struct {
		faults []faultAt
		causes []error
	}{{faults, []error{closing, release}}, {faults[:1], nil}} {
		dir := installation(t, old, nil)
		s, o, err := openWith(t, dir, row.faults...)
		wantCausesAfter(t, wantNilStore(t, s, err, "open", "unreadable"), os.ErrClosed, row.causes...)
		wantSteps(t, o, readA, "open:B create:B created:B release")
		wantFiles(t, dir, old, []byte{})
		wantNextOpen(t, dir, selected(), 40)
	}
}

// examinedRefusal is a file that is refused after its opening, by its examination or by a read.
type examinedRefusal struct {
	name   string
	state  any
	faults []faultAt
	cause  error
}

// examinedRefusals refuses a file before its first read, because it is not regular or its stat fails.
func examinedRefusals(leaf string) []examinedRefusal {
	return []examinedRefusal{
		{"directory_" + leaf, "directory", nil, errShapeV1},
		{"failed_stat_" + leaf, recordFile(41, intended()), []faultAt{{event: "stat:" + leaf, nth: 1}}, os.ErrClosed},
	}
}

// TestExaminedFileAndCloseCauses fails the close of a file that was refused before its first read.
func TestExaminedFileAndCloseCauses(t *testing.T) {
	for _, creating := range []bool{false, true} {
		for _, leaf := range []string{"A", "B"} {
			for _, refused := range examinedRefusals(leaf) {
				t.Run(fmt.Sprintf("create_%t/%s", creating, refused.name), func(t *testing.T) { checkExaminedFile(t, creating, leaf, refused) })
			}
		}
	}
}

func checkExaminedFile(t *testing.T, creating bool, leaf string, refused examinedRefusal) {
	a, b, steps := any(recordFile(41, intended())), refused.state, readA+" open:B close:B release"
	if leaf == "A" {
		a, b, steps = b, a, "open:A close:A release"
	}
	call := "open"
	if creating {
		call, steps = "create", "open:dir close:dir "+steps
	}
	dir, closing, release := installation(t, a, b), errors.New("close"), errors.New("release")
	before := diskBytes(t, dir)
	faults := append(slices.Clone(refused.faults), faultAt{"close:" + leaf, 1, closing, false}, faultAt{"release", 1, release, false})
	s, o, err := constructWith(t, dir, creating, faults...)
	wantCausesAfter(t, wantNilStore(t, s, err, call, "unreadable"), refused.cause, closing, release)
	wantSteps(t, o, steps)
	wantUnchanged(t, o, dir, before)
}

// testFailedReadOfCreation requires a failed read of either file to leave both damaged files.
func testFailedReadOfCreation(t *testing.T) {
	damaged := changed(recordFile(40, selected()), 17)
	for _, failed := range failedPairs(createSteps()[:createReads]) {
		failed = failed.withRelease()
		dir := installation(t, damaged, damaged)
		before := diskBytes(t, dir)
		s, o, err := createWith(t, dir, identity(), failed.faults...)
		wantSteps(t, o, strings.Join(failed.steps, " "), "release")
		wantCauses(t, wantNilStore(t, s, err, "create", "unreadable"), failed.causes()...)
		wantUnchanged(t, o, dir, before)
		wantOpenThenCreate(t, dir, "integrity")
	}
}

func testForeignNameAndClose(t *testing.T) {
	dir, closing, release := directory(t), errors.New("close"), errors.New("release")
	place(t, dir, "foreign", []byte{})
	before := diskBytes(t, dir)
	s, o, err := createWith(t, dir, identity(), faultAt{"close:dir", 1, closing, false}, faultAt{"release", 1, release, false})
	wantSteps(t, o, "open:dir close:dir release")
	e := wantNilStore(t, s, err, "create", "refused")
	leaves := causeLeaves(e.Cause)
	if len(leaves) != 3 || leaves[0].Error() != foreignNameText || !slices.Equal(leaves[1:], []error{closing, release}) {
		t.Fatalf("foreign name causes: %v", leaves)
	}
	wantUnchanged(t, o, dir, before)
	require(t, os.Remove(filepath.Join(dir, "foreign")))
	wantOpenThenCreate(t, dir, "missing")
}

// wantOpenThenCreate requires an open without a record and then a complete creation.
func wantOpenThenCreate(t *testing.T, dir, code string) {
	t.Helper()
	s, err := OpenV1(dir, identity())
	_ = wantNilStore(t, s, err, "open", code)
	s, err = CreateV1(dir, identity(), NewInstallationProofV1{identity()})
	require(t, err)
	releaseAtEnd(t, s)
	wantRecord(t, s, unselected(identity()))
	require(t, s.CloseV1())
}

func TestOpenFailureResourceMatrix(t *testing.T) {
	for _, row := range repairRows() {
		for _, failed := range failedSteps(stepList(row.reads, row.repair), errors.New("failed call")) {
			t.Run(row.name+"/"+failed.name+"/release_false", func(t *testing.T) { checkFailedOpen(t, row, failed) })
			t.Run(row.name+"/"+failed.name+"/release_true", func(t *testing.T) { checkFailedOpen(t, row, failed.withRelease()) })
		}
	}
}

// checkFailedOpen requires the next open to repeat the complete repair where only the directory
// sync failed, so a name without a durable entry is made anew.
func checkFailedOpen(t *testing.T, row repairRow, failed failedStep) {
	dir := row.place(t)
	s, o, err := openWith(t, dir, failed.faults...)
	e := wantNilStore(t, s, err, "open", "unreadable")
	wantSteps(t, o, strings.Join(failed.steps, " "), "release")
	wantCauses(t, e, failed.causes()...)
	repaired := recordFile(row.generation, row.want)
	a, b := filesAfter(row.a, row.b, failed, repaired, repaired)
	wantFiles(t, dir, a, b)
	s, o, err = openWith(t, dir)
	require(t, err)
	if failed.faults[0].event == "sync:dir" {
		remake := "remove:B " + makeB + " " + writeB
		if strings.Contains(row.repair, makeA) {
			remake = "remove:A " + makeA + " " + writeA + " " + writeB
		}
		wantSteps(t, o, readA, readB, remake)
	}
	wantRecord(t, s, row.want)
	wantFiles(t, dir, repaired, repaired)
	wantNextChange(t, s, row.want, row.generation)
	require(t, s.CloseV1())
	s, err = CreateV1(dir, identity(), NewInstallationProofV1{identity()})
	_ = wantNilStore(t, s, err, "create", "refused")
}

func TestFullWriteAndRequiredOperationOrder(t *testing.T) {
	t.Run("transitions", func(t *testing.T) {
		s, dir := existing(t, selected())
		o := installFaults(t, s)
		o.partial = true
		r, err := s.PersistIntentV1(context.Background(), 17, replacement(), nil)
		wantResult(t, r, err, ResultV1{2, 18, false}, "transition with partial writes")
		wantSteps(t, o, writeA, writeB, "ack")
		wantFiles(t, dir, recordFile(41, intended()), recordFile(41, intended()))
		wantNames(t, dir, leafA, leafB)
		n := len(o.events)
		r, err = s.PersistIntentV1(context.Background(), 18, replacement(), nil)
		wantResult(t, r, err, ResultV1{1, 18, false}, "identical transition")
		wantEvents(t, o, n)
		r, err = s.RetireV1(context.Background(), 18, replacement().ID, reference(), nil)
		wantResult(t, r, err, ResultV1{2, 19, false}, "second transition")
		wantFiles(t, dir, recordFile(42, retired()), recordFile(42, retired()))
		wantConsumed(t, o)
	})
	t.Run("write_without_progress", func(t *testing.T) {
		s, dir := existing(t, selected())
		o := installFaults(t, s, faultAt{event: "write:A", nth: 1})
		r, err := s.PersistIntentV1(context.Background(), 17, replacement(), nil)
		e := wantLocal(t, r, err, "persist_intent", "unresolved", ResultV1{3, 0, true})
		wantCauses(t, e, io.ErrShortWrite)
		wantSteps(t, o, "modify:A write:A finish:A")
		wantConsumed(t, o)
		checkBlockedNext(t, s, o, e, r, selected(), intended())
		wantFiles(t, dir, recordFile(40, selected()), recordFile(40, selected()))
		require(t, s.CloseV1())
		wantNextOpen(t, dir, selected(), 40)
	})
}

// createReads counts the calls of the listing and both reads of a creation over two empty files.
const createReads = 8

func createSteps() []string {
	return stepList("open:dir close:dir", readA, readB, "remove:A remove:B", firstRecord)
}

func TestCreateFaultMatrix(t *testing.T) {
	for _, failed := range failedSteps(createSteps(), errors.New("failed call"))[createReads:] {
		t.Run(failed.name+"/release_false", func(t *testing.T) { checkFailedCreate(t, failed) })
		t.Run(failed.name+"/release_true", func(t *testing.T) { checkFailedCreate(t, failed.withRelease()) })
	}
	for _, failed := range failedSteps(createSteps(), fmt.Errorf("failed call: %w", syscall.EIO))[createReads:] {
		t.Run(failed.name+"/eio", func(t *testing.T) { checkFailedCreate(t, failed) })
	}
}

// failedCreateRow gives the code of a failed step of the creation and what the next open finds.
// The steps are counted from the listing. Step 22 is the first write call of the record and step 28 its last close.
func failedCreateRow(failed failedStep) (code, reopen string) {
	switch {
	case failed.at < 22:
		code = "precommit"
	case failed.at == 28:
		code = "postcommit_new"
	default:
		code = "unresolved"
	}
	switch {
	case failed.at >= 23:
		return code, ""
	case failed.faults[0].event == "create:A":
		return code, "missing"
	default:
		return code, "integrity"
	}
}

func checkFailedCreate(t *testing.T, failed failedStep) {
	dir := installation(t, []byte{}, []byte{})
	code, reopen := failedCreateRow(failed)
	s, o, err := createWith(t, dir, identity(), failed.faults...)
	e := wantNilStore(t, s, err, "create", code)
	wantSteps(t, o, strings.Join(failed.steps, " "), "release")
	wantCauses(t, e, failed.causes()...)
	first := recordFile(1, unselected(identity()))
	a, b := filesAfter([]byte{}, []byte{}, failed, controlFile(0, nil), first, first)
	wantFiles(t, dir, a, b)
	if reopen != "" {
		wantOpenThenCreate(t, dir, reopen)
		return
	}
	wantNextOpen(t, dir, unselected(identity()), 1)
	s, err = CreateV1(dir, identity(), NewInstallationProofV1{identity()})
	_ = wantNilStore(t, s, err, "create", "refused")
}

const childExit = 71

// runLockChild is the body of the child process. It either finds the directory owned or ends the
// process after the named successful sync.
func runLockChild(t *testing.T, dir, stage string) {
	if stage == "contended" {
		s, err := OpenV1(dir, identity())
		_ = wantNilStore(t, s, err, "open", "busy")
		s, err = CreateV1(dir, identity(), NewInstallationProofV1{identity()})
		_ = wantNilStore(t, s, err, "create", "busy")
		return
	}
	call, event, _ := strings.Cut(stage, "/")
	holder := &Store{dir: dir}
	o := installFaults(t, holder)
	exitAfterSync := func(f *os.File) error {
		err := o.sync(f)
		if err == nil && "sync:"+o.leaf(f.Name()) == event {
			os.Exit(childExit)
		}
		return err
	}
	if call == "open" {
		holder.ops.sync = exitAfterSync
		_, _ = startV1(dir, identity(), nil, holder.ops)
	} else {
		s, err := OpenV1(dir, identity())
		require(t, err)
		releaseAtEnd(t, s)
		s.ops = holder.ops
		s.ops.sync = exitAfterSync
		_, _ = s.PersistIntentV1(context.Background(), 17, replacement(), nil)
	}
	t.Fatal("requested actual process exit point was not reached")
}

func startLockChild(t *testing.T, dir, stage string) ([]byte, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestActualProcessLockAndExit$")
	cmd.Env = append(os.Environ(), "PAIRCONTROL_CHILD_DIR="+dir, "PAIRCONTROL_CHILD_STAGE="+stage)
	return cmd.CombinedOutput()
}

func TestActualProcessLockAndExit(t *testing.T) {
	if dir := os.Getenv("PAIRCONTROL_CHILD_DIR"); dir != "" {
		runLockChild(t, dir, os.Getenv("PAIRCONTROL_CHILD_STAGE"))
		return
	}
	old := recordFile(40, selected())
	for _, row := range []struct {
		stage string
		a     []byte
		want  RecordV1
		b     []byte
	}{
		{"persist/sync:A", old, intended(), old},
		{"persist/sync:B", old, intended(), recordFile(41, intended())},
		{"open/sync:A", changed(old, 17), selected(), old},
		{"open/sync:B", changed(old, 17), selected(), recordFile(41, selected())},
	} {
		t.Run(row.stage, func(t *testing.T) {
			dir := installation(t, row.a, old)
			out, err := startLockChild(t, dir, row.stage)
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != childExit {
				t.Fatalf("child exit: %v %s", err, out)
			}
			wantFiles(t, dir, recordFile(41, row.want), row.b)
			wantNextOpen(t, dir, row.want, 41)
			fresh, err := CreateV1(dir, identity(), NewInstallationProofV1{identity()})
			_ = wantNilStore(t, fresh, err, "create", "refused")
		})
	}
	t.Run("contended", func(t *testing.T) {
		s, dir := existing(t, selected())
		out, err := startLockChild(t, dir, "contended")
		if err != nil {
			t.Fatalf("child beside a live owner: %v %s", err, out)
		}
		require(t, s.CloseV1())
	})
	t.Run("contended_repair", testContendedRepair)
}

func testContendedRepair(t *testing.T) {
	old := recordFile(40, selected())
	dir := installation(t, changed(old, 17), old)
	holder := &Store{dir: dir}
	o := installFaults(t, holder)
	o.block, o.entered, o.resume = "write:A", make(chan struct{}), make(chan struct{})
	resume := sync.OnceFunc(func() { close(o.resume) })
	done := make(chan struct{})
	var s *Store
	var openErr error
	go func() {
		defer close(done)
		s, openErr = startV1(dir, identity(), nil, holder.ops)
	}()
	t.Cleanup(func() {
		resume()
		await(t, done)
		if s != nil {
			_ = s.CloseV1()
		}
	})
	await(t, o.entered)
	out, err := startLockChild(t, dir, "contended")
	if err != nil {
		t.Fatalf("child during a repair: %v %s", err, out)
	}
	resume()
	await(t, done)
	require(t, openErr)
	wantRecord(t, s, selected())
	require(t, s.CloseV1())
}

func TestCloseConsumesReportedReleaseFailureOnce(t *testing.T) {
	s, dir := existing(t, selected())
	before := diskBytes(t, dir)
	cause := errors.New("reported release failure")
	o := installFaults(t, s, faultAt{"release", 1, cause, false})
	err := s.CloseV1()
	e := wantLocal(t, ResultV1{}, err, "close", "unresolved", ResultV1{})
	wantCauses(t, e, cause)
	require(t, s.CloseV1())
	if o.releases != 1 || !bytes.Equal(before, diskBytes(t, dir)) {
		t.Fatal("Close retried consumed flock or changed control")
	}
	wantClosed(t, s)
	r, err := s.PersistIntentV1(context.Background(), 17, replacement(), nil)
	wantLocal(t, r, err, "persist_intent", "closed", ResultV1{})
	// The adapter reports failure only after actual Release; fresh ownership is
	// proved by this actual acquisition, never inferred from consumed Go state.
	fresh, err := OpenV1(dir, identity())
	require(t, err)
	releaseAtEnd(t, fresh)
	wantRecord(t, fresh, selected())
	require(t, fresh.CloseV1())
}
