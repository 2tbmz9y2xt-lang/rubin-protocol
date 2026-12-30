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
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/filelock"
)

// faultAt fails the nth event of one name. A write with after set reports the error once its first
// 8,192 bytes have reached the file.
type faultAt struct {
	event string
	nth   int
	err   error
	after bool
}

// observedFS names a call by its kind and leaf. An open is open, create or modify, and the close
// of such a file is close, created or finish.
type observedFS struct {
	dir             string
	faults          []faultAt
	counts          map[string]int
	events          []string
	files           map[*os.File]int
	opened          map[*os.File]openedFile
	durable         map[string][]byte
	readBytes       int
	releases        int
	partial         bool
	zero            bool
	block           string
	entered, resume chan struct{}
}

// openedFile names the leaf of an open file and the event of its close.
type openedFile struct{ leaf, closing string }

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

// durableOr returns the bytes of the last successful sync of a leaf, or the given bytes without one.
func (o *observedFS) durableOr(leaf string, earlier []byte) []byte {
	if b, synced := o.durable[leaf]; synced {
		return b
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
	if f != nil {
		o.files[f], o.opened[f] = 0, openedFile{o.leaf(path), closing + o.leaf(path)}
	}
	return f, err
}

func (o *observedFS) write(f *os.File, b []byte) (int, error) {
	hit, err := o.fault("write:" + o.opened[f].leaf)
	switch {
	case hit.after:
		n, writeErr := f.Write(b[:8192])
		return n, errors.Join(err, writeErr)
	case err != nil:
		return 0, err
	case o.zero:
		return 0, nil
	case o.partial:
		b = b[:min(len(b), 1000)]
	}
	return f.Write(b)
}

func (o *observedFS) sync(f *os.File) error {
	leaf := o.opened[f].leaf
	if err := o.event("sync:" + leaf); err != nil {
		return err
	}
	if leaf != "dir" {
		b, err := os.ReadFile(f.Name())
		if err != nil {
			return err
		}
		o.durable[leaf] = b
	}
	return f.Sync()
}

func installFaults(t *testing.T, s *Store, faults ...faultAt) *observedFS {
	t.Helper()
	o := &observedFS{
		dir: s.dir, faults: faults, counts: map[string]int{},
		files: map[*os.File]int{}, opened: map[*os.File]openedFile{}, durable: map[string][]byte{},
	}
	s.ops = fileOpsV1{
		open: o.open, write: o.write, sync: o.sync,
		read: func(f *os.File, b []byte) (int, error) {
			if err := o.event("read:" + o.opened[f].leaf); err != nil {
				return 0, err
			}
			n, err := f.Read(b)
			o.readBytes += n
			return n, err
		},
		close: func(f *os.File) error {
			injected := o.event(o.opened[f].closing)
			o.files[f]++
			// Real Close is unconditional and occurs exactly once, even on a reported fault.
			return errors.Join(f.Close(), injected)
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
// original error and no effect. It leaves out the recovery that a lost acknowledgement admits.
func checkBlockedNext(t *testing.T, s *Store, o *observedFS, original *ErrorV1, want ResultV1, old, next RecordV1) {
	t.Helper()
	n, before := len(o.events), diskBytes(t, s.dir)
	expected := map[TruthV1]RecordV1{1: old, 2: next, 3: {}}[want.Truth]
	wantObserved(t, s, expected, original)
	if want.Truth != 3 || o.count("ack") == 0 {
		r, err := s.RecoverV1()
		wantBlockedCall(t, r, err, "recover", want, original)
	}
	r, err := s.PersistIntentV1(context.Background(), 17, replacement(), nil)
	wantBlockedCall(t, r, err, "persist_intent", want, original)
	r, err = s.RetireV1(context.Background(), 18, replacement().ID, reference(), nil)
	wantBlockedCall(t, r, err, "retire", want, original)
	wantEvents(t, o, n)
	if !bytes.Equal(before, diskBytes(t, s.dir)) {
		t.Fatal("blocked calls changed the installation")
	}
}

func wantBlockedCall(t *testing.T, r ResultV1, err error, op string, want ResultV1, original *ErrorV1) {
	t.Helper()
	if e := wantLocal(t, r, err, op, "unresolved", want); !sameError(e.Cause, original) {
		t.Fatalf("%s replaced the original error by %v", op, e.Cause)
	}
}

// failedStep is one step of a complete call order that fails.
type failedStep struct {
	name  string
	fault faultAt
	at    int
	steps []string
}

// failedSteps fails the steps of a complete call order one at a time, a write also after 8,192
// bytes. The expected steps end with the close of a file or directory that is still open.
func failedSteps(steps []string, cause error) []failedStep {
	var rows []failedStep
	for at, event := range steps {
		nth := 0
		for _, earlier := range steps[:at+1] {
			if earlier == event {
				nth++
			}
		}
		want := append(slices.Clone(steps[:at+1]), stepList(closingStep(event))...)
		name := fmt.Sprintf("%02d_%s", at, event)
		rows = append(rows, failedStep{name, faultAt{event, nth, cause, false}, at, want})
		if strings.HasPrefix(event, "write:") {
			rows = append(rows, failedStep{name + "_part", faultAt{event, nth, cause, true}, at, want})
		}
	}
	return rows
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
	fault  faultAt
	truth  TruthV1
	code   string
	steps  string
	a, b   []byte
	reopen RecordV1
}

func transitionRows() []transitionRow {
	old, next := recordFile(40, selected()), recordFile(41, intended())
	at := func(event string, after bool) faultAt { return faultAt{event, 1, errors.New(event), after} }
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
	for _, row := range transitionRows() {
		t.Run(row.name, func(t *testing.T) { checkFailedTransition(t, row) })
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
			_ = installFaults(t, s, faultAt{row.event, 1, cause, false})
			r, err := s.PersistIntentV1(context.Background(), 17, replacement(), nil)
			wantCauses(t, wantLocal(t, r, err, "persist_intent", "unresolved", ResultV1{3, 0, true}), cause)
			require(t, s.CloseV1())
			place(t, dir, row.leaf, torn(next, old))
			wantNextOpen(t, dir, row.reopen, 41)
		})
	}
}

func checkFailedTransition(t *testing.T, row transitionRow) {
	s, dir := existing(t, selected())
	o := installFaults(t, s, row.fault)
	r, err := s.PersistIntentV1(context.Background(), 17, replacement(), nil)
	want := ResultV1{row.truth, map[TruthV1]uint64{1: 17, 2: 18, 3: 0}[row.truth], row.truth != 1}
	wantSteps(t, o, row.steps)
	e := wantLocal(t, r, err, "persist_intent", row.code, want)
	wantCauses(t, e, row.fault.err)
	wantConsumed(t, o)
	if row.truth == 1 {
		wantRecord(t, s, selected())
		r, err = s.RecoverV1()
		wantResult(t, r, err, ResultV1{}, "recovery after a refused opening")
		o.faults = nil
		r, err = s.PersistIntentV1(context.Background(), 17, replacement(), nil)
		wantResult(t, r, err, ResultV1{2, 18, false}, "repeated transition")
		row.a, row.b, row.reopen = recordFile(41, intended()), recordFile(41, intended()), intended()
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

// writeClosePairs joins one failed write or sync with the failed close of the same file.
func writeClosePairs() []string {
	return []string{"write:A finish:A", "sync:A finish:A", "write:B finish:B", "sync:B finish:B"}
}

func TestCleanupCauseProducts(t *testing.T) {
	for _, pair := range writeClosePairs() {
		t.Run(pair, func(t *testing.T) {
			s, _ := existing(t, selected())
			primary, secondary := errors.New("primary"), errors.New("close")
			events := stepList(pair)
			o := installFaults(t, s, faultAt{events[0], 1, primary, false}, faultAt{events[1], 1, secondary, false})
			r, err := s.PersistIntentV1(context.Background(), 17, replacement(), nil)
			e := wantLocal(t, r, err, "persist_intent", "unresolved", ResultV1{3, 0, true})
			wantCauses(t, e, primary, secondary)
			wantConsumed(t, o)
			checkBlockedNext(t, s, o, e, r, selected(), intended())
		})
	}
}

// TestConstructorCleanupCauseProducts fails one call, the close after it and the release. The nth
// call of a creation skips the empty frame of the backup and the directory listing.
func TestConstructorCleanupCauseProducts(t *testing.T) {
	damaged := changed(recordFile(40, selected()), 17)
	pairs := append(writeClosePairs(), "read:A close:A", "read:B close:B", "sync:dir close:dir")
	for _, creating := range []bool{false, true} {
		for _, pair := range pairs {
			t.Run(fmt.Sprintf("create_%t/%s", creating, pair), func(t *testing.T) {
				primary, closing, release := errors.New("primary"), errors.New("close"), errors.New("release")
				events, first, second := stepList(pair), 1, 1
				a, b, call, code := any(damaged), any(recordFile(40, selected())), "open", "unreadable"
				if pair == "sync:dir close:dir" {
					a = nil
				}
				if creating {
					b, call = damaged, "create"
					code, first, second = createFaultPosition(pair)
				}
				dir := installation(t, a, b)
				faults := []faultAt{{events[0], first, primary, false}, {events[1], second, closing, false}, {"release", 1, release, false}}
				s, o, err := constructWith(t, dir, creating, faults...)
				e := wantNilStore(t, s, err, call, code)
				wantCauses(t, e, primary, closing, release)
				wantConsumed(t, o)
				if o.releases != 1 {
					t.Fatalf("directory releases: %d", o.releases)
				}
			})
		}
	}
	t.Run("foreign_name_and_close", func(t *testing.T) {
		dir, closing, release := directory(t), errors.New("close"), errors.New("release")
		place(t, dir, "foreign", []byte{})
		s, _, err := createWith(t, dir, identity(), faultAt{"close:dir", 1, closing, false}, faultAt{"release", 1, release, false})
		e := wantNilStore(t, s, err, "create", "refused")
		if leaves := causeLeaves(e.Cause); len(leaves) != 3 || !slices.Equal(leaves[1:], []error{closing, release}) {
			t.Fatalf("foreign name causes: %v", leaves)
		}
	})
}

// createFaultPosition returns the code and the two call numbers of one pair in a creation.
func createFaultPosition(pair string) (code string, first, second int) {
	switch pair {
	case "write:B finish:B", "sync:B finish:B":
		return "unresolved", 2, 2
	case "read:A close:A", "read:B close:B":
		return "unreadable", 1, 1
	case "sync:dir close:dir":
		return "precommit", 1, 2
	default:
		return "unresolved", 1, 1
	}
}

func constructWith(t *testing.T, dir string, creating bool, faults ...faultAt) (*Store, *observedFS, error) {
	t.Helper()
	if creating {
		return createWith(t, dir, identity(), faults...)
	}
	return openWith(t, dir, faults...)
}

func TestOpenFailureResourceMatrix(t *testing.T) {
	for _, row := range repairRows() {
		steps := stepList(row.reads, row.repair)
		for _, failed := range failedSteps(steps, errors.New("failed call")) {
			for _, failRelease := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/release_%t", row.name, failed.name, failRelease), func(t *testing.T) {
					checkFailedOpen(t, row, failed, failRelease)
				})
			}
		}
	}
}

// checkFailedOpen requires the next open to repeat the complete repair where only the directory
// sync failed, so a name without a durable entry is made anew.
func checkFailedOpen(t *testing.T, row repairRow, failed failedStep, failRelease bool) {
	dir := directory(t)
	for leaf, file := range map[string][]byte{leafA: row.a, leafB: row.b} {
		if file != nil {
			place(t, dir, leaf, file)
		}
	}
	before, faults, causes := diskBytes(t, dir), []faultAt{failed.fault}, []error{failed.fault.err}
	if failRelease {
		release := errors.New("release")
		faults, causes = append(faults, faultAt{"release", 1, release, false}), append(causes, release)
	}
	s, o, err := openWith(t, dir, faults...)
	e := wantNilStore(t, s, err, "open", "unreadable")
	wantSteps(t, o, strings.Join(failed.steps, " "), "release")
	wantCauses(t, e, causes...)
	wantConsumed(t, o)
	if failed.at < len(stepList(row.reads)) && !bytes.Equal(before, diskBytes(t, dir)) {
		t.Fatal("failed read changed the installation")
	}
	s, o, err = openWith(t, dir)
	require(t, err)
	if failed.fault.event == "sync:dir" {
		remake := "remove:B " + makeB + " " + writeB
		if strings.Contains(row.repair, makeA) {
			remake = "remove:A " + makeA + " " + writeA + " " + writeB
		}
		wantSteps(t, o, readA, readB, remake)
	}
	wantRecord(t, s, row.want)
	wantFiles(t, dir, recordFile(row.generation, row.want), recordFile(row.generation, row.want))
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
		o := installFaults(t, s)
		o.zero = true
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

func TestCreateFaultMatrix(t *testing.T) {
	prefix := stepList("open:dir close:dir", readA, readB)
	steps := stepList(strings.Join(prefix, " "), "remove:A remove:B", firstRecord)
	for _, failed := range failedSteps(steps, errors.New("failed call")) {
		if failed.at < len(prefix) {
			continue
		}
		for _, failRelease := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/release_%t", failed.name, failRelease), func(t *testing.T) {
				checkFailedCreate(t, failed, failRelease)
			})
		}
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
	case failed.fault.event == "create:A":
		return code, "missing"
	default:
		return code, "integrity"
	}
}

func checkFailedCreate(t *testing.T, failed failedStep, failRelease bool) {
	dir := installation(t, []byte{}, []byte{})
	faults, causes := []faultAt{failed.fault}, []error{failed.fault.err}
	if failRelease {
		release := errors.New("release")
		faults, causes = append(faults, faultAt{"release", 1, release, false}), append(causes, release)
	}
	code, reopen := failedCreateRow(failed)
	s, o, err := createWith(t, dir, identity(), faults...)
	e := wantNilStore(t, s, err, "create", code)
	wantSteps(t, o, strings.Join(failed.steps, " "), "release")
	wantCauses(t, e, causes...)
	wantConsumed(t, o)
	if reopen == "" {
		wantNextOpen(t, dir, unselected(identity()), 1)
		s, err = CreateV1(dir, identity(), NewInstallationProofV1{identity()})
		_ = wantNilStore(t, s, err, "create", "refused")
		return
	}
	s, err = OpenV1(dir, identity())
	_ = wantNilStore(t, s, err, "open", reopen)
	s, err = CreateV1(dir, identity(), NewInstallationProofV1{identity()})
	require(t, err)
	wantRecord(t, s, unselected(identity()))
	require(t, s.CloseV1())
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
	}{
		{"persist/sync:A", old, intended()},
		{"persist/sync:B", old, intended()},
		{"open/sync:A", changed(old, 17), selected()},
		{"open/sync:B", changed(old, 17), selected()},
	} {
		t.Run(row.stage, func(t *testing.T) {
			dir := installation(t, row.a, old)
			out, err := startLockChild(t, dir, row.stage)
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != childExit {
				t.Fatalf("child exit: %v %s", err, out)
			}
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
	wantRecord(t, fresh, selected())
	require(t, fresh.CloseV1())
}
