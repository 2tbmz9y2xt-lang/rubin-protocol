package paircontrol

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"syscall"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/filelock"
)

// The working file is written before the backup file. Neither is renamed or shortened.
const (
	workingV1 = "outer-control.a"
	backupV1  = "outer-control.b"
)

// TruthV1 describes this aggregate's transition, independently of P/native truth.
type TruthV1 uint8

const (
	OLDV1 TruthV1 = iota + 1
	NEWV1
	UNKNOWNV1
)

// ResultV1 establishes Sequence only for OLD/NEW; zero means no attempt.
type ResultV1 struct {
	Truth    TruthV1
	Sequence uint64
	Latched  bool
}

// ErrorV1 names the called operation, its closed local code and the retained causes. These are the
// first failed call or refusal, the failed closes after it and a failed release of the lock. A
// refused recovery keeps the first error before the cause of the file. If both files are refused,
// only the cause of the working file is kept.
type ErrorV1 struct {
	Operation, Code string
	Cause           error
}

// Error reports local disposition without dereferencing a possibly typed-nil cause.
func (e *ErrorV1) Error() string { return "paircontrol: " + e.Operation + "/" + e.Code }

// Unwrap returns the retained causes with their identity and wrappers unchanged.
func (e *ErrorV1) Unwrap() error { return e.Cause }

// localV1 constructs only package-owned output classifications.
func localV1(op, code string, cause error) *ErrorV1 {
	return &ErrorV1{Operation: op, Code: code, Cause: cause}
}

var errGenerationV1 = errors.New("paircontrol: physical generation exhausted")

// NewInstallationProofV1 is the caller's independent positive installation attestation.
type NewInstallationProofV1 struct{ Identity IdentityV1 }

// fileOpsV1 forwards the bounded physical boundary; production uses only real OS calls.
type fileOpsV1 struct {
	open        func(string, int, fs.FileMode) (*os.File, error)
	read, write func(*os.File, []byte) (int, error)
	sync, close func(*os.File) error
	remove      func(string) error
	release     func(*filelock.Handle) error
	ack         func() error
}

// realOpsV1 has no mutable package-global hook or exposed test capability.
func realOpsV1() fileOpsV1 {
	return fileOpsV1{
		open: os.OpenFile, read: (*os.File).Read, write: (*os.File).Write,
		sync: (*os.File).Sync, close: (*os.File).Close, remove: os.Remove,
		release: (*filelock.Handle).Release, ack: func() error { return nil },
	}
}

// Store owns one inode flock and immutable bounded data, never a source/native lease.
type Store struct {
	dir        string
	lock       *filelock.Handle
	ops        fileOpsV1
	mu         sync.Mutex
	record     RecordV1
	image      []byte
	generation uint64
	blocked    *blockedV1
	closed     bool
}

// blockedV1 retains terminal local truth; only ackRead permits one readback.
type blockedV1 struct {
	result    ResultV1
	err       *ErrorV1
	old, next []byte
	ackRead   bool
}

// CreateV1 writes the first record of a positively new installation. The directory may hold only
// the two control files, and neither may hold a valid record. After create/precommit no write call
// of the record was made. After create/unresolved the record may be present, complete or in part.
// After create/postcommit_new it is durable in both files, although no Store is returned. After
// each of these the caller opens first and creates again only if the open reports no record and
// its proof still stands.
func CreateV1(dir string, id IdentityV1, proof NewInstallationProofV1) (*Store, error) {
	return startV1(dir, id, &proof, realOpsV1())
}

// OpenV1 strictly qualifies the existing control files and returns the newest valid record. It
// repairs a missing, older or damaged file and returns the Store only after the record is durable
// in both files. A refused state is left unchanged. After a failed repair a later open continues.
func OpenV1(dir string, id IdentityV1) (*Store, error) {
	return startV1(dir, id, nil, realOpsV1())
}

// startV1 consumes every acquired object on failure, including release errors.
func startV1(dir string, id IdentityV1, proof *NewInstallationProofV1, ops fileOpsV1) (*Store, error) {
	op := "open"
	if proof != nil {
		op = "create"
	}
	if !identityValidV1(id) {
		return nil, localV1(op, "identity", errShapeV1)
	}
	if proof != nil && proof.Identity != id {
		return nil, localV1(op, "refused", errors.New("paircontrol: positive installation proof required"))
	}
	s := &Store{dir: dir, ops: ops}
	if err := s.acquireV1(op); err != nil {
		return nil, err
	}
	var failure *ErrorV1
	if proof == nil {
		failure = s.openV1(id)
	} else {
		failure = s.createV1(id)
	}
	if failure != nil {
		failure.Cause = errors.Join(failure.Cause, s.ops.release(s.lock))
		s.lock = nil
		return nil, failure
	}
	return s, nil
}

// acquireDirectoryV1 binds the normalized path before acquiring its directory inode.
func acquireDirectoryV1(dir string) (string, *filelock.Handle, filelock.Result, error) {
	var err error
	if dir != "" {
		dir, err = filepath.Abs(dir)
	}
	if err != nil {
		return "", nil, filelock.ResultInvalidOrUnopenable, err
	}
	h, result, err := filelock.AcquireDirectory(dir)
	return dir, h, result, err
}

// acquireV1 accepts only a real held directory inode owner.
func (s *Store) acquireV1(op string) *ErrorV1 {
	dir, h, result, err := acquireDirectoryV1(s.dir)
	if h != nil && result == "" && err == nil {
		s.dir, s.lock = dir, h
		return nil
	}
	code := "unreadable"
	if result == filelock.ResultContended {
		code = "busy"
	}
	if op == "open" && errors.Is(err, fs.ErrNotExist) {
		code = "missing"
	}
	if h != nil {
		err = errors.Join(err, s.ops.release(h))
	}
	return localV1(op, code, err)
}

// openV1 qualifies both files completely before the first repair effect.
func (s *Store) openV1(id IdentityV1) *ErrorV1 {
	a, b, failure := s.readPairV1("open")
	if failure == nil {
		failure = qualifyPairV1(&a, &b, id)
	}
	if failure != nil {
		return failure
	}
	if err := s.repairV1(&a, &b); err != nil {
		return localV1("open", "unreadable", err)
	}
	return nil
}

// createV1 refuses a foreign name and a valid record of any installation before it removes a file.
func (s *Store) createV1(id IdentityV1) *ErrorV1 {
	if failure := s.vacantV1(); failure != nil {
		return failure
	}
	a, b, failure := s.readPairV1("create")
	if failure != nil {
		return failure
	}
	if a.holdsV1() || b.holdsV1() {
		return localV1("create", "refused", errors.New("paircontrol: installation already holds a record"))
	}
	v := RecordV1{Identity: id, Selector: 1}
	image, err := encodeV1(v)
	if err != nil {
		return localV1("create", "refused", err)
	}
	if err := s.renewV1(&a, &b); err != nil {
		return localV1("create", "precommit", err)
	}
	_, failure = s.crossV1("create", v, image)
	return failure
}

// vacantV1 refuses a name other than the two control files. Three names hold at least one other.
func (s *Store) vacantV1() *ErrorV1 {
	f, err := s.openDirectoryV1()
	if err != nil {
		return localV1("create", "unreadable", err)
	}
	code, err := judgeListingV1(f.Readdirnames(3))
	err = errors.Join(err, s.ops.close(f))
	if err != nil {
		return localV1("create", code, err)
	}
	return nil
}

// judgeListingV1 refuses a failed listing before it judges the names read so far. The end of the
// directory is no failure.
func judgeListingV1(names []string, err error) (code string, refusal error) {
	if errors.Is(err, io.EOF) {
		err = nil
	}
	if err != nil {
		return "unreadable", err
	}
	if slices.ContainsFunc(names, foreignNameV1) {
		return "refused", errors.New("paircontrol: installation directory holds another name")
	}
	return "unreadable", nil
}

// foreignNameV1 reports a directory entry other than the two control files.
func foreignNameV1(name string) bool { return name != workingV1 && name != backupV1 }

// openDirectoryV1 opens the installation directory without following its final component.
func (s *Store) openDirectoryV1() (*os.File, error) {
	return s.ops.open(s.dir, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC|syscall.O_DIRECTORY, 0)
}

// syncDirectoryV1 makes the present names durable and closes the directory once.
func (s *Store) syncDirectoryV1() error {
	f, err := s.openDirectoryV1()
	if err != nil {
		return err
	}
	return errors.Join(s.ops.sync(f), s.ops.close(f))
}

// leafV1 is one control file as read. A valid frame has a generation. A decoded record keeps its
// image. Malformed is a file above the exact size or a valid frame whose record does not decode.
type leafV1 struct {
	name             string
	absent           error
	file             []byte
	generation       uint64
	image            []byte
	record           RecordV1
	valid, malformed bool
}

// holdsV1 reports a valid file with a record. An empty frame holds none.
func (l *leafV1) holdsV1() bool { return len(l.image) != 0 }

// missingV1 reports an absent name.
func (l *leafV1) missingV1() bool { return l.absent != nil }

// blankV1 reports an absent name, an empty file or a file without a nonzero byte.
func (l *leafV1) blankV1() bool { return zeroV1(l.file) }

// foreignV1 reports a record of another installation.
func (l *leafV1) foreignV1(id IdentityV1) bool { return l.holdsV1() && l.record.Identity != id }

// readPairV1 reads both files completely before it judges the content of either.
func (s *Store) readPairV1(op string) (a, b leafV1, failure *ErrorV1) {
	a, err := s.readLeafV1(workingV1)
	if err == nil {
		b, err = s.readLeafV1(backupV1)
	}
	if err != nil {
		return a, b, localV1(op, "unreadable", err)
	}
	if a.malformed || b.malformed {
		return a, b, localV1(op, "integrity", errShapeV1)
	}
	return a, b, nil
}

// readLeafV1 consumes one no-follow regular file up to one byte past the exact size. An absent
// name is reported in the leaf and is no error. An empty file that its owner may not open is blank:
// its creation ended before its mode was set.
func (s *Store) readLeafV1(name string) (leafV1, error) {
	l := leafV1{name: name}
	f, err := s.ops.open(filepath.Join(s.dir, name), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if errors.Is(err, fs.ErrNotExist) {
		l.absent = err
		return l, nil
	}
	if errors.Is(err, fs.ErrPermission) && s.emptyLeafV1(name) {
		return l, nil
	}
	if err != nil {
		return l, err
	}
	l.file, err = s.readFileV1(f)
	err = errors.Join(err, s.ops.close(f))
	if err != nil {
		return l, err
	}
	l.generation, l.image, l.valid = decodeFrameV1(l.file)
	l.malformed = len(l.file) > fileSizeV1
	if l.holdsV1() {
		l.record, err = decodeV1(l.image)
		l.malformed = err != nil
	}
	return l, nil
}

// emptyLeafV1 reports a regular file of zero length under the name itself, without following a link.
func (s *Store) emptyLeafV1(name string) bool {
	info, err := os.Lstat(filepath.Join(s.dir, name))
	return err == nil && info.Mode().IsRegular() && info.Size() == 0
}

// readFileV1 checks the type before the first read and bounds the bytes that it keeps.
func (s *Store) readFileV1(f *os.File) ([]byte, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errShapeV1
	}
	return io.ReadAll(io.LimitReader(fileReaderV1{s.ops, f}, fileSizeV1+1))
}

// fileReaderV1 passes sequential reads of one file to the physical boundary.
type fileReaderV1 struct {
	ops fileOpsV1
	f   *os.File
}

// Read returns the result of the physical read unchanged.
func (r fileReaderV1) Read(b []byte) (int, error) { return r.ops.read(r.f, b) }

// qualifyPairV1 refuses a foreign record, an impossible order, a missing record and a repair
// without a further generation, in this order.
func qualifyPairV1(a, b *leafV1, id IdentityV1) *ErrorV1 {
	switch {
	case a.foreignV1(id) || b.foreignV1(id):
		return localV1("open", "identity", errShapeV1)
	case conflictV1(a, b):
		return localV1("open", "integrity", errShapeV1)
	case a.holdsV1():
		return nil
	case !b.holdsV1():
		return noRecordV1(a, b)
	case b.generation == math.MaxUint64:
		return localV1("open", "refused", errGenerationV1)
	}
	return nil
}

// conflictV1 reports two valid files that the write order cannot leave: a newer backup, or one
// generation with different bytes.
func conflictV1(a, b *leafV1) bool {
	return a.valid && b.valid && a.generation <= b.generation && !bytes.Equal(a.file, b.file)
}

// noRecordV1 separates two absent names from present files without a record.
func noRecordV1(a, b *leafV1) *ErrorV1 {
	if a.missingV1() && b.missingV1() {
		return localV1("open", "missing", a.absent)
	}
	return localV1("open", "integrity", errShapeV1)
}

// repairV1 makes the newest record durable in both files before the owner adopts it. A working file
// newer than the backup is written again, because its bytes as read may not be durable.
func (s *Store) repairV1(a, b *leafV1) error {
	newest, file := a, a.file
	var err error
	switch {
	case !a.holdsV1():
		newest = b
		b.generation++
		file = encodeFrameV1(b.generation, b.image)
		err = s.rewriteV1(a, file)
	case b.valid && b.generation < a.generation:
		err = s.rewriteV1(a, file)
	}
	if err == nil {
		err = s.rewriteV1(b, file)
	}
	if err != nil {
		return err
	}
	s.record, s.image, s.generation = newest.record, newest.image, newest.generation
	return nil
}

// rewriteV1 makes a blank name anew and then writes the whole file and its sync.
func (s *Store) rewriteV1(l *leafV1, file []byte) error {
	if l.blankV1() {
		if err := s.makeV1(l); err != nil {
			return err
		}
	}
	_, _, err := s.writeLeafV1(l.name, file)
	return err
}

// makeV1 replaces a blank name by an exclusively created one and makes that name durable.
func (s *Store) makeV1(l *leafV1) error {
	if err := s.clearV1(l); err != nil {
		return err
	}
	if err := s.createLeafV1(l.name); err != nil {
		return err
	}
	return s.syncDirectoryV1()
}

// clearV1 removes a present name.
func (s *Store) clearV1(l *leafV1) error {
	if l.missingV1() {
		return nil
	}
	return s.ops.remove(filepath.Join(s.dir, l.name))
}

// createLeafV1 creates only an exclusive private file without content. Its mode does not depend on
// the umask of the process, so later opens by name can read and write it.
func (s *Store) createLeafV1(name string) error {
	f, err := s.ops.open(filepath.Join(s.dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return err
	}
	return errors.Join(f.Chmod(0o600), s.ops.close(f))
}

// renewV1 leaves an empty working file and a durable empty frame in the backup file. A first record
// in the working file is then newer than the backup and is written again at open.
func (s *Store) renewV1(a, b *leafV1) error {
	for _, step := range []func() error{
		func() error { return s.clearV1(a) },
		func() error { return s.clearV1(b) },
		func() error { return s.createLeafV1(a.name) },
		func() error { return s.createLeafV1(b.name) },
		func() error {
			_, _, err := s.writeLeafV1(b.name, encodeFrameV1(0, nil))
			return err
		},
		s.syncDirectoryV1,
	} {
		if err := step(); err != nil {
			return err
		}
	}
	return nil
}

// writeLeafV1 writes and syncs one whole present file and closes it once. Started reports the
// first write call, synced a successful sync, independently of the close.
func (s *Store) writeLeafV1(name string, file []byte) (started, synced bool, err error) {
	f, err := s.ops.open(filepath.Join(s.dir, name), os.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false, false, err
	}
	err = writeFullV1(s.ops, f, file)
	if err == nil {
		err = s.ops.sync(f)
	}
	return true, err == nil, errors.Join(err, s.ops.close(f))
}

// writeFullV1 continues a partial write and reports a call without progress as a short write.
func writeFullV1(ops fileOpsV1, f *os.File, b []byte) error {
	for len(b) != 0 {
		n, err := ops.write(f, b)
		if err != nil {
			return err
		}
		if n <= 0 || n > len(b) {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

// writePairV1 writes the working file and then the backup file. OLD means that no write call was
// made, NEW that the backup sync succeeded, even with a later close error.
func (s *Store) writePairV1(file []byte) (TruthV1, error) {
	started, _, err := s.writeLeafV1(workingV1, file)
	if !started {
		return OLDV1, err
	}
	if err != nil {
		return UNKNOWNV1, err
	}
	_, synced, err := s.writeLeafV1(backupV1, file)
	if !synced {
		return UNKNOWNV1, err
	}
	return NEWV1, err
}

// crossV1 writes one new image into both files. It retains a usable owner before the first write
// call, unknown truth until the backup sync and proved NEW across a later close error. Only a lost
// acknowledgement admits one later read.
func (s *Store) crossV1(op string, next RecordV1, image []byte) (ResultV1, *ErrorV1) {
	unknown := ResultV1{Truth: UNKNOWNV1, Latched: true}
	truth, err := s.writePairV1(encodeFrameV1(s.generation+1, image))
	if truth == OLDV1 {
		return ResultV1{Truth: OLDV1, Sequence: s.record.Sequence}, localV1(op, "precommit", err)
	}
	if truth == UNKNOWNV1 {
		return s.latchV1(blockedV1{result: unknown, err: localV1(op, "unresolved", err)})
	}
	if err == nil {
		if lost := s.ops.ack(); lost != nil {
			return s.latchV1(blockedV1{result: unknown, err: localV1(op, "unresolved", lost), old: s.image, next: image, ackRead: true})
		}
	}
	s.record, s.image, s.generation = next, image, s.generation+1
	r := ResultV1{Truth: NEWV1, Sequence: next.Sequence, Latched: err != nil}
	if err != nil {
		return s.latchV1(blockedV1{result: r, err: localV1(op, "postcommit_new", err)})
	}
	return r, nil
}

// latchV1 retains one terminal disposition for later calls and returns it.
func (s *Store) latchV1(p blockedV1) (ResultV1, *ErrorV1) {
	s.blocked = &p
	return p.result, p.err
}

// CloseV1 consumes the flock once, retaining actual release failure separately.
func (s *Store) CloseV1() error {
	if !s.mu.TryLock() {
		return localV1("close", "busy", nil)
	}
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	h := s.lock
	s.lock = nil
	if err := s.ops.release(h); err != nil {
		return localV1("close", "unresolved", err)
	}
	return nil
}
