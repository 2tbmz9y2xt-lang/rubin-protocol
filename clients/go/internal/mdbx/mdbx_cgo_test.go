//go:build cgo && (darwin || linux) && (amd64 || arm64)

package mdbx

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/hex"
	"errors"
	"fmt"
	"go/ast"
	"go/build"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/filelock"
)

func sameError(got, want error) bool {
	if got == nil || want == nil {
		return got == nil && want == nil
	}
	gotValue, wantValue := reflect.ValueOf(got), reflect.ValueOf(want)
	return gotValue.Type() == wantValue.Type() && gotValue.Kind() == reflect.Pointer && gotValue.Pointer() == wantValue.Pointer()
}

func initial148NativeLiteral(t *testing.T) []byte {
	t.Helper()
	value, err := hex.DecodeString("78563412" +
		"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" +
		"202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f" +
		"0102030405060708" +
		"8000000000000000000000000000000000000000000000000000000000000001" +
		"404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f" +
		"1112131415161718")
	if err != nil || len(value) != 148 {
		t.Fatalf("independent initial148 literal: %x %v", value, err)
	}
	return value
}

func TestInitial148NativeRows(t *testing.T) {
	header := initial148NativeLiteral(t)
	key := sha3.Sum256(header)
	for _, row := range []struct {
		name   string
		length int
		block  bool
	}{{"header148", 148, false}, {"block148", 148, true}, {"block149", 149, true}, {"block68000157", 68_000_157, true}} {
		t.Run(row.name, func(t *testing.T) {
			input := make([]byte, row.length)
			copy(input, header)
			snapshot, keyBefore := bytes.Clone(input), key
			got, err := HashBoundInitial148Value(key, input, row.block)
			if err != nil || !bytes.Equal(got, snapshot) {
				t.Fatalf("initial148 row exact copy: length %d/%d, %v", len(got), row.length, err)
			}
			got[0] ^= 1
			got[len(got)-1] ^= 1
			if !bytes.Equal(input, snapshot) || key != keyBefore {
				t.Fatal("initial148 row ownership")
			}
		})
	}
}

func TestInitial148NativeRowRefusal(t *testing.T) {
	header := initial148NativeLiteral(t)
	key := sha3.Sum256(header)
	for _, row := range []struct {
		name   string
		length int
		block  bool
	}{{"nil header", -1, false}, {"empty header", 0, false}, {"header116", 116, false}, {"header147", 147, false}, {"header149", 149, false}, {"block147", 147, true}, {"block68000158", 68_000_158, true}} {
		t.Run(row.name, func(t *testing.T) {
			var input []byte
			if row.length >= 0 {
				input = make([]byte, row.length)
				copy(input, header)
			}
			before, keyBefore := bytes.Clone(input), key
			for _, candidate := range [][32]byte{key, {}} {
				got, err := HashBoundInitial148Value(candidate, input, row.block)
				if got != nil || !sameError(err, errSchema) || !bytes.Equal(input, before) || key != keyBefore {
					t.Fatal("initial148 row refusal: width before key, nil output, unchanged input")
				}
			}
		})
	}
	for _, block := range []bool{false, true} {
		before := bytes.Clone(header)
		got, err := HashBoundInitial148Value([32]byte{}, header, block)
		if got != nil || !sameError(err, errSchema) || !bytes.Equal(header, before) {
			t.Fatal("initial148 row refusal: wrong key")
		}
	}
}

func TestInitial148NativeRootBound(t *testing.T) {
	header := initial148NativeLiteral(t)
	key := sha3.Sum256(header)
	for _, index := range []int{108, 139} {
		for _, block := range []bool{false, true} {
			changed := bytes.Clone(header)
			changed[index] ^= 1
			before := bytes.Clone(changed)
			got, err := HashBoundInitial148Value(key, changed, block)
			if got != nil || !sameError(err, errSchema) || !bytes.Equal(changed, before) {
				t.Fatalf("initial148 root bound to key: root byte %d", index)
			}
			got, err = HashBoundInitial148Value(sha3.Sum256(changed), changed, block)
			if err != nil || !bytes.Equal(got, changed) {
				t.Fatalf("initial148 root bound to key: independently rekeyed byte %d", index)
			}
		}
	}
	got, err := HashBoundInitial148Value(sha3.Sum256(header[:116]), header, false)
	if got != nil || !sameError(err, errSchema) {
		t.Fatal("initial148 root bound to key: prefix116 digest admitted")
	}
}

type nilPointerError struct{}

func (*nilPointerError) Error() string { return "nil pointer" }
func (*nilPointerError) Unwrap() error { return syscall.ENOSPC }

type panicErrorWrapper struct{ cause error }

func (w panicErrorWrapper) Error() string { return w.cause.Error() }
func (panicErrorWrapper) Unwrap() error   { panic("Unwrap called") }
func (panicErrorWrapper) As(any) bool     { panic("As called") }

var pinnedNegativeDiagnostics = map[int]string{
	-1:     "error -1",
	-30799: "MDBX_KEYEXIST: Key/data pair already exists",
	-30798: "MDBX_NOTFOUND: No matching key/data pair found",
	-30797: "MDBX_PAGE_NOTFOUND: Requested page not found",
	-30796: "MDBX_CORRUPTED: Database is corrupted",
	-30795: "MDBX_PANIC: Environment had fatal error",
	-30794: "MDBX_VERSION_MISMATCH: DB version mismatch libmdbx",
	-30793: "MDBX_INVALID: File is not an MDBX file",
	-30792: "MDBX_MAP_FULL: Environment mapsize limit reached",
	-30791: "MDBX_DBS_FULL: Too many DBI-handles (maxdbs reached)",
	-30790: "MDBX_READERS_FULL: Too many readers (maxreaders reached)",
	-30788: "MDBX_TXN_FULL: Transaction has too many dirty pages, i.e transaction is too big",
	-30787: "MDBX_CURSOR_FULL: Cursor stack limit reached - this usually indicates corruption, i.e branch-pages loop",
	-30786: "MDBX_PAGE_FULL: Internal error - Page has no more space",
	-30785: "MDBX_UNABLE_EXTEND_MAPSIZE: Database engine was unable to extend mapping, e.g. since address space is unavailable or busy, or Operation system not supported such operations",
	-30784: "MDBX_INCOMPATIBLE: Environment or database is not compatible with the requested operation or the specified flags",
	-30783: "MDBX_BAD_RSLOT: Reader locktable slot was unexpectly reused or cleared by an enemy thread",
	-30782: "MDBX_BAD_TXN: Transaction is not valid for requested operation, e.g. had errored and be must aborted, has a child, or is invalid",
	-30781: "MDBX_BAD_VALSIZE: Invalid size or alignment of key or data for target database, either invalid table name",
	-30780: "MDBX_BAD_DBI: The specified DBI-handle is invalid or changed by another thread/transaction",
	-30779: "MDBX_PROBLEM: Unexpected internal error, transaction should be aborted",
	-30778: "MDBX_BUSY: Another write transaction is running, or environment is already used while opening with MDBX_EXCLUSIVE flag",
	-30421: "MDBX_EMULTIVAL: The specified key has more than one associated value",
	-30420: "MDBX_EBADSIGN: Wrong signature of a runtime object(s), e.g. memory corruption or double-free",
	-30419: "MDBX_WANNA_RECOVERY: Database should be recovered, but this could NOT be done automatically for now since it opened in read-only mode",
	-30418: "MDBX_EKEYMISMATCH: The given key value is mismatched to the current cursor position",
	-30417: "MDBX_TOO_LARGE: Database is too large for current system, e.g. could NOT be mapped into RAM",
	-30416: "MDBX_THREAD_MISMATCH: A thread has attempted to use a not owned object, e.g. a transaction that started by another thread",
	-30415: "MDBX_TXN_OVERLAPPING: Overlapping read and write transactions for the current thread",
	-30414: "error -30414",
	-30413: "MDBX_DUPLICATED_LCK: Alternative/Duplicate LCK-file is exists, please keep one and remove unused other",
	-30412: "MDBX_DANGLING_DBI: Some cursors and/or other resources should be closed before table or corresponding DBI-handle could be (re)used",
	-30411: "MDBX_OUSTED: The parked read transaction was outed for the sake of recycling old MVCC snapshots",
	-30410: "MDBX_MVCC_RETARDED: MVCC snapshot used by parked transaction was bygone",
	-30409: "An operation cannot continue because a lagging reader is interfering with the reclaiming of GC and old MVCC-snapshots",
}

func expectedNativeDiagnostic(code int) string {
	if diagnostic, ok := pinnedNegativeDiagnostics[code]; ok {
		return diagnostic
	}
	return fmt.Sprintf("error %d", code)
}

//nolint:errorlint // Exact direct EngineError output is required.
func requireEngineError(t *testing.T, err error, class EngineClass, operation engineOperation, code int) *EngineError {
	t.Helper()
	engine, ok := err.(*EngineError)
	if !ok || engine == nil || engine.Class != class || engine.Operation != string(operation) || engine.Code != code {
		t.Fatalf("error=%v, want %s/%s/%d", err, class, operation, code)
	}
	return engine
}

func directTestEngineError(err error) (*EngineError, bool) {
	var engine *EngineError
	ok := reflect.TypeOf(err) == reflect.TypeFor[*EngineError]() && errors.As(err, &engine)
	return engine, ok && engine != nil
}

func requireFallback(t *testing.T, operation engineOperation, order errorOrder, primary, result error, diagnostic, causeText string, identities ...error) {
	got := requireEngineError(t, orderedErrors(operation, order, primary, result), EngineLocalInvariant, operation, codeProblem)
	if got.Diagnostic != diagnostic || (got.Cause == nil) != (causeText == "") || got.Cause != nil && got.Cause.Error() != causeText {
		t.Fatalf("fallback=%+v, want %q / %q", got, diagnostic, causeText)
	}
	for _, identity := range identities {
		if !errors.Is(got, identity) {
			t.Fatalf("fallback %v lost %v", got, identity)
		}
	}
}

//nolint:errorlint // Exact unwrap identity is part of the error contract.
func TestEngineErrorAndPinnedMapping(t *testing.T) {
	cause := errors.New("cause")
	var nilEngine *EngineError
	if nilEngine.Error() != "<nil>" || errors.Unwrap(nilEngine) != nil {
		t.Fatal("nil EngineError receiver changed")
	}
	err := &EngineError{Class: EngineIO, Operation: "open", Code: 7, Diagnostic: "diagnostic", Cause: cause}
	if got, want := err.Error(), "open: IO: code 7: diagnostic: cause"; got != want || !errors.Is(err, cause) || errors.Unwrap(err) != cause {
		t.Fatalf("EngineError=%q unwrap=%v", got, errors.Unwrap(err))
	}
	if got := (&EngineError{Class: EngineIO, Operation: "open", Code: 7, Diagnostic: "diagnostic"}).Error(); got != "open: IO: code 7: diagnostic" {
		t.Fatalf("nil-cause EngineError=%q", got)
	}
	if got, want := fmt.Sprint([...]EngineClass{EngineInvalidInput, EngineIntegrity, EngineCapacity, EngineConcurrency, EngineTransaction, EngineIO, EngineStateMismatch, EngineLocalInvariant}), "[InvalidInput Integrity Capacity Concurrency Transaction IO StateMismatch LocalInvariant]"; got != want {
		t.Fatalf("EngineClass values=%s", got)
	}
	if got, want := [...]engineOperation{operationCreate, operationOpen, operationInit, operationAbort, operationClose, operationView, operationGet, operationPrefixPage, operationInspect, operationUpdate}, [...]engineOperation{"create", "open", "init", "abort", "close", "view", "get", "prefix-page", "inspect", "update"}; got != want {
		t.Fatalf("engine operations=%v, want %v", got, want)
	}
	remoteCode := int(syscall.ENOTBLK)
	if runtime.GOOS == "linux" {
		remoteCode = 121
	}
	if got, want := [...]int{codeEINVAL, codeEAccess, codeENOMEM, codeEROFS, codeEIO, codeEPerm, codeEIntr, codeEExist, codeENOFile, codeEDeadlock, codeEREMOTE, codeENODEV, codeESTALE, codeENOSPC, codeEDQUOT}, [...]int{int(syscall.EINVAL), int(syscall.EACCES), int(syscall.ENOMEM), int(syscall.EROFS), int(syscall.EIO), int(syscall.EPERM), int(syscall.EINTR), int(syscall.EEXIST), int(syscall.ENOENT), int(syscall.EDEADLK), remoteCode, int(syscall.ENODEV), int(syscall.ESTALE), int(syscall.ENOSPC), int(syscall.EDQUOT)}; got != want {
		t.Fatalf("positive errno bindings=%v, want %v", got, want)
	}
	if got, want := [...]int{codeSuccess, codeEINVAL, codeENOMEM, codeEIO, codeResultTrue, codeKeyExist, codeNotFound, codePageNotFound, codeCorrupted, codePanic, codeVersionMismatch, codeInvalid, codeMapFull, codeDBsFull, codeReadersFull, codeTxnFull, codeCursorFull, codePageFull, codeUnableExtendMapsize, codeIncompatible, codeBadRSlot, codeBadTxn, codeBadValSize, codeBadDBI, codeProblem, codeBusy, codeMultiValue, codeBadSignature, codeWannaRecovery, codeKeyMismatch, codeTooLarge, codeThreadMismatch, codeTxnOverlapping, codeBacklogDepleted, codeDuplicatedLock, codeDanglingDBI, codeOusted, codeMVCCRetarded, codeLaggardReader}, [...]int{0, int(syscall.EINVAL), int(syscall.ENOMEM), int(syscall.EIO), -1, -30799, -30798, -30797, -30796, -30795, -30794, -30793, -30792, -30791, -30790, -30788, -30787, -30786, -30785, -30784, -30783, -30782, -30781, -30780, -30779, -30778, -30421, -30420, -30419, -30418, -30417, -30416, -30415, -30414, -30413, -30412, -30411, -30410, -30409}; got != want {
		t.Fatalf("negative MDBX bindings=%v, want %v", got, want)
	}
	for _, tc := range []struct {
		code int
		want string
	}{{codeCorrupted, "MDBX_CORRUPTED: Database is corrupted"}, {int(syscall.EIO), "error 5"}, {-12345, "error -12345"}, {-1 << 31, "error -2147483648"}, {1<<31 - 1, "error 2147483647"}, {1 << 31, "error code 2147483648 outside C int range"}, {-(1 << 31) - 1, "error code -2147483649 outside C int range"}, {1 << 32, "error code 4294967296 outside C int range"}, {-(1 << 32), "error code -4294967296 outside C int range"}} {
		if got := nativeDiagnostic(tc.code); got != tc.want {
			t.Errorf("nativeDiagnostic(%d)=%q, want %q", tc.code, got, tc.want)
		}
	}
	cases := []struct {
		name      string
		operation engineOperation
		code      int
		class     EngineClass
		reopen    bool
	}{
		{"BAD_VALSIZE", operationInit, codeBadValSize, EngineInvalidInput, false},
		{"EINVAL", operationInit, codeEINVAL, EngineInvalidInput, false},
		{"PAGE_NOTFOUND", operationInit, codePageNotFound, EngineIntegrity, true},
		{"CORRUPTED", operationInit, codeCorrupted, EngineIntegrity, true},
		{"PANIC", operationInit, codePanic, EngineIntegrity, true},
		{"VERSION_MISMATCH", operationInit, codeVersionMismatch, EngineIntegrity, true},
		{"INVALID", operationInit, codeInvalid, EngineIntegrity, true},
		{"WANNA_RECOVERY", operationInit, codeWannaRecovery, EngineIntegrity, true},
		{"DUPLICATED_LCK", operationInit, codeDuplicatedLock, EngineIntegrity, true},
		{"CURSOR_FULL", operationInit, codeCursorFull, EngineIntegrity, true},
		{"MAP_FULL", operationInit, codeMapFull, EngineCapacity, false},
		{"UNABLE_EXTEND_MAPSIZE", operationInit, codeUnableExtendMapsize, EngineCapacity, true},
		{"ENOMEM", operationInit, codeENOMEM, EngineCapacity, false},
		{"ENOSPC", operationInit, codeENOSPC, EngineCapacity, false},
		{"EDQUOT", operationInit, codeEDQUOT, EngineCapacity, false},
		{"READERS_FULL", operationInit, codeReadersFull, EngineConcurrency, false},
		{"BUSY", operationInit, codeBusy, EngineConcurrency, false},
		{"LAGGARD_READER", operationInit, codeLaggardReader, EngineConcurrency, false},
		{"EDEADLK", operationInit, codeEDeadlock, EngineConcurrency, false},
		{"TXN_FULL", operationInit, codeTxnFull, EngineTransaction, false},
		{"RESULT_TRUE", operationInit, codeResultTrue, EngineTransaction, false},
		{"BAD_RSLOT", operationInit, codeBadRSlot, EngineLocalInvariant, false},
		{"PAGE_FULL", operationInit, codePageFull, EngineLocalInvariant, false},
		{"BAD_DBI", operationInit, codeBadDBI, EngineLocalInvariant, false},
		{"DBS_FULL", operationInit, codeDBsFull, EngineLocalInvariant, false},
		{"EMULTIVAL", operationInit, codeMultiValue, EngineLocalInvariant, false},
		{"EKEYMISMATCH", operationInit, codeKeyMismatch, EngineLocalInvariant, false},
		{"BAD_TXN", operationInit, codeBadTxn, EngineLocalInvariant, false},
		{"THREAD_MISMATCH", operationInit, codeThreadMismatch, EngineLocalInvariant, true},
		{"TXN_OVERLAPPING", operationInit, codeTxnOverlapping, EngineLocalInvariant, false},
		{"OUSTED", operationInit, codeOusted, EngineLocalInvariant, false},
		{"MVCC_RETARDED", operationInit, codeMVCCRetarded, EngineLocalInvariant, false},
		{"PROBLEM", operationInit, codeProblem, EngineLocalInvariant, false},
		{"BACKLOG_DEPLETED", operationInit, codeBacklogDepleted, EngineLocalInvariant, false},
		{"DANGLING_DBI", operationInit, codeDanglingDBI, EngineLocalInvariant, false},
		{"EBADSIGN", operationInit, codeBadSignature, EngineLocalInvariant, true},
		{"KEYEXIST native", operationInit, codeKeyExist, EngineLocalInvariant, false},
		{"NOTFOUND native", operationOpen, codeNotFound, EngineLocalInvariant, false},
		{"unknown negative", operationInit, -12345, EngineLocalInvariant, false},
		{"negative EROFS collision", operationInit, -int(syscall.EROFS), EngineLocalInvariant, false},
		{"ENOFILE", operationInit, codeENOFile, EngineIO, false},
		{"EIO", operationInit, codeEIO, EngineIO, false},
		{"EROFS", operationInit, codeEROFS, EngineIO, false},
		{"ENODEV", operationInit, codeENODEV, EngineIO, false},
		{"ESTALE", operationInit, codeESTALE, EngineIO, false},
		{"EREMOTE", operationInit, codeEREMOTE, EngineIO, false},
		{"EACCESS", operationInit, codeEAccess, EngineIO, false},
		{"EPERM", operationInit, codeEPerm, EngineIO, false},
		{"EINTR", operationInit, codeEIntr, EngineIO, false},
		{"unknown positive", operationInit, 12345, EngineIO, false},
		{"create INCOMPATIBLE", operationCreate, codeIncompatible, EngineInvalidInput, false},
		{"open INCOMPATIBLE", operationOpen, codeIncompatible, EngineIntegrity, false},
		{"init INCOMPATIBLE", operationInit, codeIncompatible, EngineLocalInvariant, false},
		{"abort INCOMPATIBLE", operationAbort, codeIncompatible, EngineLocalInvariant, false},
		{"close INCOMPATIBLE", operationClose, codeIncompatible, EngineLocalInvariant, false},
		{"create TOO_LARGE", operationCreate, codeTooLarge, EngineInvalidInput, false},
		{"open TOO_LARGE", operationOpen, codeTooLarge, EngineCapacity, false},
		{"create EEXIST", operationCreate, codeEExist, EngineInvalidInput, false},
		{"open EEXIST", operationOpen, codeEExist, EngineIO, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := nativeError(tc.operation, tc.code)
			if got.Class != tc.class || got.Operation != string(tc.operation) || got.Code != tc.code || got.ReopenRequired != tc.reopen || got.Diagnostic != expectedNativeDiagnostic(tc.code) || got.Cause != nil {
				t.Fatalf("error=%+v, want %s/%s/%d reopen=%v", got, tc.class, tc.operation, tc.code, tc.reopen)
			}
		})
	}
}

func TestEngineDomainClosure(t *testing.T) {
	cause := errors.New("cause")
	invalid := engineOperation("invalid")
	if nativeError(operationInit, codeSuccess) != nil || metadataError(operationInit, codeSuccess, codeNotFound) != nil {
		t.Fatal("native or metadata success returned an error")
	}
	for _, tc := range []struct {
		err        error
		keepsCause bool
	}{
		{nativeError(invalid, codeCorrupted), false},
		{nativeError(invalid, codeSuccess), false},
		{metadataError(invalid, codeNotFound, codeNotFound), false},
		{metadataError(invalid, codeSuccess, codeNotFound), false},
		{adapterError(invalid, EngineIO, codeEIO, "ignored", cause), true},
		{integrityError(invalid, "ignored", cause), true},
		{ioError(invalid, "ignored", cause), true},
		{writerLockError(invalid, filelock.ResultInvalidOrUnopenable, cause), true},
		{requiredValueResult(invalid, codeNotFound, 4, true, 4), false},
		{requiredValueResult(invalid, codeSuccess, 4, true, 4), false},
		{orderedErrors(invalid, orderResultCausesPrimary, cause, errors.New("result")), true},
	} {
		got := requireEngineError(t, tc.err, EngineLocalInvariant, operationInit, codeProblem)
		if got.Diagnostic != "unsupported engine operation" || errors.Is(got, cause) != tc.keepsCause {
			t.Errorf("invalid-operation error=%+v cause=%v", got, errors.Unwrap(got))
		}
	}
	invalidPrimary, invalidResult := errors.New("invalid primary"), errors.New("invalid result")
	for _, order := range []errorOrder{orderNone, orderPrimary} {
		got := requireEngineError(t, orderedErrors(invalid, order, invalidPrimary, invalidResult), EngineLocalInvariant, operationInit, codeProblem)
		if got.Diagnostic != "unsupported engine operation" || got.Cause == nil || got.Cause.Error() != "invalid primary\ninvalid result" || !errors.Is(got, invalidPrimary) || !errors.Is(got, invalidResult) {
			t.Errorf("invalid-operation order %d=%+v", order, got)
		}
	}
	if got := adapterError("", EngineStateMismatch, codeInvalid, "ignored", cause); got.Operation != "init" || got.Diagnostic != "unsupported engine operation" || !errors.Is(got, cause) {
		t.Fatalf("empty operation precedence=%+v", got)
	}
	if got := adapterError(operationUpdate, EngineStateMismatch, codeProblem, "mismatch", cause); got.Class != EngineStateMismatch || got.Operation != string(operationUpdate) || got.Code != codeProblem || got.Diagnostic != "mismatch" || !errors.Is(got, cause) {
		t.Fatal("StateMismatch operation closure drifted")
	}
	if got := adapterError(operationOpen, EngineStateMismatch, codeProblem, "recognized schema", cause); got.Class != EngineStateMismatch || got.Operation != "open" || got.Code != -30779 || got.Diagnostic != "recognized schema" || !sameError(got.Cause, cause) || got.ReopenRequired {
		t.Fatal("recognized schema StateMismatch open domain")
	}

	for _, operation := range []engineOperation{operationCreate, operationInit, operationAbort, operationClose, operationView, operationGet, operationPrefixPage, operationInspect} {
		got := adapterError(operation, EngineStateMismatch, codeProblem, "mismatch", cause)
		if got.Class != EngineLocalInvariant || got.Operation != string(operation) || got.Code != codeProblem || got.Diagnostic != "unsupported engine class" || !errors.Is(got, cause) {
			t.Fatal("StateMismatch operation closure drifted")
		}
	}
	for _, class := range []EngineClass{EngineStateMismatch, "Persistence"} {
		got := requireEngineError(t, adapterError(operationAbort, class, codeInvalid, "ignored", cause), EngineLocalInvariant, operationAbort, codeProblem)
		if got.Diagnostic != "unsupported engine class" || !errors.Is(got, cause) {
			t.Errorf("class %q closure=%+v", class, got)
		}
	}
}

func TestMetadataAndRequiredValueResults(t *testing.T) {
	for _, tc := range []struct {
		name      string
		operation engineOperation
		code      int
		ownership int
		class     EngineClass
		reopen    bool
	}{
		{"owned KEYEXIST", operationInit, codeKeyExist, codeKeyExist, EngineIntegrity, false},
		{"owned NOTFOUND", operationOpen, codeNotFound, codeNotFound, EngineIntegrity, false},
		{"unowned KEYEXIST", operationInit, codeKeyExist, codeNotFound, EngineLocalInvariant, false},
		{"unowned NOTFOUND", operationOpen, codeNotFound, codeKeyExist, EngineLocalInvariant, false},
		{"MAP_FULL same", operationInit, codeMapFull, codeMapFull, EngineCapacity, false},
		{"TXN_FULL same", operationInit, codeTxnFull, codeTxnFull, EngineTransaction, false},
		{"EIO same", operationOpen, codeEIO, codeEIO, EngineIO, false},
		{"unknown same", operationInit, -12345, -12345, EngineLocalInvariant, false},
		{"reopen native same", operationOpen, codePageNotFound, codePageNotFound, EngineIntegrity, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := metadataError(tc.operation, tc.code, tc.ownership)
			if got.Class != tc.class || got.Operation != string(tc.operation) || got.Code != tc.code || got.Diagnostic != expectedNativeDiagnostic(tc.code) || got.ReopenRequired != tc.reopen || got.Cause != nil {
				t.Fatalf("error=%+v, want %s/%s/%d", got, tc.class, tc.operation, tc.code)
			}
		})
	}
	for _, tc := range []struct {
		name, diagnostic string
		rc, code         int
		length, expected uint64
		present, success bool
		class            EngineClass
	}{
		{"success", "", codeSuccess, 0, 4, 4, true, true, ""},
		{"non-4 success", "", codeSuccess, 0, 16, 16, true, true, ""},
		{"not found", "MDBX_NOTFOUND: No matching key/data pair found", codeNotFound, codeNotFound, 0, 4, false, false, EngineIntegrity},
		{"map full", "MDBX_MAP_FULL: Environment mapsize limit reached", codeMapFull, codeMapFull, 0, 4, false, false, EngineCapacity},
		{"wrong width", "required metadata width mismatch", codeSuccess, codeInvalid, 3, 4, true, false, EngineIntegrity},
		{"too wide", "required metadata width mismatch", codeSuccess, codeInvalid, 5, 4, true, false, EngineIntegrity},
		{"nil value", "required metadata width mismatch", codeSuccess, codeInvalid, 4, 4, false, false, EngineIntegrity},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := requiredValueResult(operationOpen, tc.rc, tc.length, tc.present, tc.expected)
			if tc.success {
				if err != nil {
					t.Fatalf("error=%v, want nil", err)
				}
				return
			}
			got := requireEngineError(t, err, tc.class, operationOpen, tc.code)
			if got.Diagnostic != tc.diagnostic || got.Cause != nil || errors.Unwrap(got) != nil {
				t.Fatalf("error=%+v, want diagnostic %q with nil cause", got, tc.diagnostic)
			}
		})
	}
}

//nolint:errorlint // Exact cause and passthrough identity are under test.
func TestIOAndWriterLockResults(t *testing.T) {
	var nilCause *nilPointerError
	if got := adapterError(operationInit, EngineIO, codeEIO, "typed nil", nilCause); got.Cause != nilCause || errors.Unwrap(got) != nilCause || got.Error() != fmt.Sprintf("init: IO: code %d: typed nil: nil pointer", int(syscall.EIO)) {
		t.Fatalf("typed-nil adapter cause=%+v", got)
	}
	if got := ioError(operationOpen, "typed nil", nilCause); got.Class != EngineCapacity || got.Code != int(syscall.ENOSPC) || got.Cause != nilCause || !errors.Is(got, syscall.ENOSPC) {
		t.Fatalf("typed-nil IO cause=%+v", got)
	}
	if joinErrors(nilCause) != nilCause || orderedErrors(operationAbort, orderPrimary, nilCause, nil) != nilCause {
		t.Fatal("typed-nil identity was not preserved")
	}
	var nilEngine *EngineError
	wrappedNil := fmt.Errorf("wrapped nil: %w", nilEngine)
	if got := ioError(operationOpen, "wrapped", wrappedNil); got.Class != EngineIO || got.Code != codeEIO || got.Cause != wrappedNil || got.Error() != fmt.Sprintf("open: IO: code %d: wrapped: wrapped nil: <nil>", int(syscall.EIO)) || !errors.Is(got, nilEngine) {
		t.Fatalf("wrapped typed-nil IO cause=%+v", got)
	}
	for _, tc := range []struct {
		name      string
		operation engineOperation
		cause     error
		class     EngineClass
		code      int
	}{
		{"create EEXIST", operationCreate, fmt.Errorf("wrapped: %w", syscall.EEXIST), EngineInvalidInput, int(syscall.EEXIST)},
		{"open EEXIST", operationOpen, fmt.Errorf("wrapped: %w", syscall.EEXIST), EngineIO, int(syscall.EEXIST)},
		{"ENOSPC", operationOpen, fmt.Errorf("wrapped: %w", syscall.ENOSPC), EngineCapacity, int(syscall.ENOSPC)},
		{"EDQUOT", operationCreate, fmt.Errorf("wrapped: %w", syscall.EDQUOT), EngineCapacity, int(syscall.EDQUOT)},
		{"EDEADLK", operationOpen, fmt.Errorf("wrapped: %w", syscall.EDEADLK), EngineConcurrency, int(syscall.EDEADLK)},
		{"fallback", operationOpen, errors.New("plain"), EngineIO, codeEIO},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ioError(tc.operation, "diagnostic", tc.cause)
			if got.Class != tc.class || got.Code != tc.code || got.Diagnostic != "diagnostic" || errors.Unwrap(got) != tc.cause {
				t.Fatalf("error=%+v, want %s/%d with exact cause", got, tc.class, tc.code)
			}
		})
	}
	for _, tc := range []struct {
		name       string
		operation  engineOperation
		diagnostic string
		result     filelock.Result
		cause      error
		class      EngineClass
		code       int
	}{
		{"contended", operationOpen, "Rubin writer lock is already held", filelock.ResultContended, errors.New("contended"), EngineConcurrency, codeBusy},
		{"invalid ENOSPC", operationOpen, "acquire Rubin writer lock", filelock.ResultInvalidOrUnopenable, fmt.Errorf("wrapped: %w", syscall.ENOSPC), EngineIO, int(syscall.ENOSPC)},
		{"invalid create EEXIST", operationCreate, "acquire Rubin writer lock", filelock.ResultInvalidOrUnopenable, fmt.Errorf("wrapped: %w", syscall.EEXIST), EngineIO, int(syscall.EEXIST)},
		{"unsupported", operationCreate, "unsupported writer-lock result", filelock.ResultUnsupportedHost, errors.New("unsupported"), EngineLocalInvariant, codeProblem},
		{"unknown", operationClose, "unsupported writer-lock result", filelock.Result("unknown"), errors.New("unknown"), EngineLocalInvariant, codeProblem},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := writerLockError(tc.operation, tc.result, tc.cause)
			if got.Class != tc.class || got.Operation != string(tc.operation) || got.Code != tc.code || got.Diagnostic != tc.diagnostic || errors.Unwrap(got) != tc.cause {
				t.Fatalf("error=%+v, want %s/%s/%d/%q with exact cause", got, tc.class, tc.operation, tc.code, tc.diagnostic)
			}
		})
	}
	if !integrityError(operationInit, "invalid", nil).ReopenRequired || !adapterError(operationAbort, EngineLocalInvariant, codeThreadMismatch, "thread", nil).ReopenRequired {
		t.Fatal("adapter reopen bits changed")
	}
}

//nolint:errorlint // Exact result identity and ordering are under test.
func TestPureOwnershipTransitionsAndErrorOrder(t *testing.T) {
	if got, want := [...]storeState{storeOPEN, storeCLOSEBLOCKED, storeCLOSED, storePOISONEDTHREAD}, [...]storeState{"OPEN", "CLOSE_BLOCKED", "CLOSED", "POISONED_THREAD"}; got != want {
		t.Fatalf("store-state tokens=%v, want %v", got, want)
	}
	for _, tc := range []struct {
		name      string
		got, want nativeTransition
	}{
		{"commit success", commitTransition(codeSuccess), nativeTransition{true, storeOPEN, orderNone}},
		{"commit RESULT_TRUE", commitTransition(codeResultTrue), nativeTransition{true, storeCLOSED, orderResult}},
		{"commit mismatch", commitTransition(codeThreadMismatch), nativeTransition{false, storePOISONEDTHREAD, orderResult}},
		{"commit busy", commitTransition(codeBusy), nativeTransition{true, storeCLOSED, orderResult}},
		{"commit error", commitTransition(codeEIO), nativeTransition{true, storeCLOSED, orderResult}},
		{"abort success", abortTransition(codeSuccess, false), nativeTransition{true, storeOPEN, orderNone}},
		{"abort primary", abortTransition(codeSuccess, true), nativeTransition{true, storeCLOSED, orderPrimary}},
		{"abort RESULT_TRUE", abortTransition(codeResultTrue, true), nativeTransition{true, storeCLOSED, orderPrimaryResult}},
		{"abort mismatch", abortTransition(codeThreadMismatch, true), nativeTransition{false, storePOISONEDTHREAD, orderResultCausesPrimary}},
		{"abort mismatch alone", abortTransition(codeThreadMismatch, false), nativeTransition{false, storePOISONEDTHREAD, orderResult}},
		{"abort busy", abortTransition(codeBusy, false), nativeTransition{true, storeCLOSED, orderResult}},
		{"abort error", abortTransition(codeEIO, true), nativeTransition{true, storeCLOSED, orderPrimaryResult}},
		{"close success", closeTransition(codeSuccess, false), nativeTransition{true, storeCLOSED, orderNone}},
		{"close primary", closeTransition(codeSuccess, true), nativeTransition{true, storeCLOSED, orderPrimary}},
		{"close RESULT_TRUE", closeTransition(codeResultTrue, false), nativeTransition{true, storeCLOSED, orderResult}},
		{"close mismatch", closeTransition(codeThreadMismatch, true), nativeTransition{true, storeCLOSED, orderPrimaryResult}},
		{"close busy", closeTransition(codeBusy, false), nativeTransition{false, storeCLOSEBLOCKED, orderResult}},
		{"close busy primary", closeTransition(codeBusy, true), nativeTransition{false, storeCLOSEBLOCKED, orderResultCausesPrimary}},
		{"close error", closeTransition(codeEIO, true), nativeTransition{true, storeCLOSED, orderPrimaryResult}},
	} {
		if tc.got != tc.want {
			t.Errorf("%s transition=%+v, want %+v", tc.name, tc.got, tc.want)
		}
	}
	primary, result, release := errors.New("primary"), errors.New("result"), errors.New("release")
	var typedNil *EngineError
	valueErr := error(syscall.EIO)
	if joinErrors(valueErr) != valueErr {
		t.Fatal("non-nilable value error was omitted")
	}
	if joinErrors(nil) != nil || joinErrors(nil, primary, nil) != primary || joinErrors(typedNil, nil) != typedNil {
		t.Fatal("nil omission or lone-error identity changed")
	}
	if joined := joinErrors(typedNil, primary); joined.Error() != "<nil>\nprimary" || !errors.Is(joined, typedNil) || !errors.Is(joined, primary) {
		t.Fatalf("typed-nil join order=%v", joined)
	}
	input := []error{primary, nil, typedNil, result, release}
	before := [5]error(input)
	if joined := joinErrors(input...); [5]error(input) != before || joined.Error() != "primary\n<nil>\nresult\nrelease" || !errors.Is(joined, primary) || !errors.Is(joined, typedNil) || !errors.Is(joined, result) || !errors.Is(joined, release) {
		t.Fatalf("joined order/causes=%v", joined)
	}
	resultEngine := adapterError(operationAbort, EngineLocalInvariant, codeThreadMismatch, "result", nil)
	if orderedErrors(operationAbort, orderNone, nil, nil) != nil || orderedErrors(operationAbort, orderPrimary, primary, nil) != primary || orderedErrors(operationAbort, orderPrimary, typedNil, nil) != typedNil || orderedErrors(operationAbort, orderResult, nil, resultEngine) != resultEngine {
		t.Fatal("single-result ordering changed")
	}
	requireFallback(t, operationAbort, orderNone, primary, nil, "native errors do not match ordering", "primary", primary)
	requireFallback(t, operationAbort, orderNone, nil, result, "native errors do not match ordering", "result", result)
	requireFallback(t, operationAbort, orderPrimary, nil, nil, "native errors do not match ordering", "")
	requireFallback(t, operationAbort, orderPrimary, primary, result, "native errors do not match ordering", "primary\nresult", primary, result)
	requireFallback(t, operationAbort, orderResult, primary, resultEngine, "native errors do not match ordering", "primary\n"+resultEngine.Error(), primary, resultEngine)
	requireFallback(t, operationAbort, orderPrimaryResult, nil, resultEngine, "native errors do not match ordering", resultEngine.Error(), resultEngine)
	requireFallback(t, operationAbort, orderResultCausesPrimary, nil, resultEngine, "native errors do not match ordering", resultEngine.Error(), resultEngine)
	if ordered := orderedErrors(operationAbort, orderPrimaryResult, primary, resultEngine); ordered.Error() != "primary\n"+resultEngine.Error() || !errors.Is(ordered, primary) || !errors.Is(ordered, resultEngine) {
		t.Fatalf("primary/result order=%v", ordered)
	}
	if got := requireEngineError(t, orderedErrors(operationAbort, orderResultCausesPrimary, primary, resultEngine), EngineLocalInvariant, operationAbort, codeThreadMismatch); errors.Unwrap(got) != primary || got.Error() != "abort: LocalInvariant: code -30416: result: primary" || resultEngine.Cause != nil {
		t.Fatalf("retained result ordering=%v original=%+v", got, resultEngine)
	}
	busy := adapterError(operationClose, EngineConcurrency, codeBusy, "busy", nil)
	if got := requireEngineError(t, orderedErrors(operationClose, orderResultCausesPrimary, primary, busy), EngineConcurrency, operationClose, codeBusy); got.ReopenRequired || errors.Unwrap(got) != primary || got.Error() != "close: Concurrency: code -30778: busy: primary" || busy.Cause != nil {
		t.Fatalf("reopen-false retained result=%v original=%+v", got, busy)
	}
	forgedBusy := &EngineError{Class: EngineConcurrency, Operation: "close", Code: codeBusy, Diagnostic: "busy", ReopenRequired: true}
	requireFallback(t, operationClose, orderResultCausesPrimary, primary, forgedBusy, "native result is not an EngineError", "primary\n"+forgedBusy.Error(), primary, forgedBusy)
	forgedBusyClass := &EngineError{Class: EngineIO, Operation: "close", Code: codeBusy, Diagnostic: "forged"}
	requireFallback(t, operationClose, orderResultCausesPrimary, primary, forgedBusyClass, "native result is not an EngineError", "primary\n"+forgedBusyClass.Error(), primary, forgedBusyClass)
	forgedSuccess := &EngineError{Class: EngineIO, Operation: "close", Code: codeSuccess, Diagnostic: "forged"}
	requireFallback(t, operationClose, orderResultCausesPrimary, primary, forgedSuccess, "native result is not an EngineError", "primary\n"+forgedSuccess.Error(), primary, forgedSuccess)
	prior := errors.New("prior")
	caused := adapterError(operationAbort, EngineLocalInvariant, codeThreadMismatch, "result", prior)
	if got := requireEngineError(t, orderedErrors(operationAbort, orderResultCausesPrimary, primary, caused), EngineLocalInvariant, operationAbort, codeThreadMismatch); got.Cause.Error() != "primary\nprior" || !errors.Is(got, primary) || !errors.Is(got, prior) || caused.Cause != prior || got.Error() != "abort: LocalInvariant: code -30416: result: primary\nprior" {
		t.Fatalf("prior-cause retention=%v original=%+v", got, caused)
	}
	wrapped := fmt.Errorf("wrapped result: %w", resultEngine)
	wrappedNil := fmt.Errorf("wrapped nil: %w", typedNil)
	requireFallback(t, operationAbort, orderResult, nil, result, "native result is not an EngineError", "result", result)
	requireFallback(t, operationAbort, orderResult, nil, nil, "native errors do not match ordering", "")
	if got := requireEngineError(t, orderedErrors(operationAbort, orderResult, nil, typedNil), EngineLocalInvariant, operationAbort, codeProblem); got.Cause != typedNil || errors.Unwrap(got) != typedNil || got.Error() != "abort: LocalInvariant: code -30779: native result is not an EngineError: <nil>" {
		t.Fatalf("typed-nil result identity=%+v", got)
	}
	requireFallback(t, operationAbort, orderPrimaryResult, primary, result, "native result is not an EngineError", "primary\nresult", primary, result)
	requireFallback(t, operationAbort, orderPrimaryResult, primary, nil, "native errors do not match ordering", "primary", primary)
	requireFallback(t, operationAbort, orderPrimaryResult, primary, typedNil, "native result is not an EngineError", "primary\n<nil>", primary, typedNil)
	requireFallback(t, operationAbort, orderResultCausesPrimary, primary, result, "native result is not an EngineError", "primary\nresult", primary, result)
	requireFallback(t, operationAbort, orderResultCausesPrimary, primary, wrapped, "native result is not an EngineError", "primary\n"+wrapped.Error(), primary, wrapped, resultEngine)
	requireFallback(t, operationClose, orderResultCausesPrimary, primary, nil, "native errors do not match ordering", "primary", primary)
	requireFallback(t, operationAbort, orderResultCausesPrimary, primary, typedNil, "native result is not an EngineError", "primary\n<nil>", primary, typedNil)
	requireFallback(t, operationClose, orderResultCausesPrimary, primary, wrappedNil, "native result is not an EngineError", "primary\n"+wrappedNil.Error(), primary, wrappedNil, typedNil)
	requireFallback(t, operationClose, orderResultCausesPrimary, primary, resultEngine, "native result is not an EngineError", "primary\n"+resultEngine.Error(), primary, resultEngine)
	forgedClass := &EngineError{Class: EngineStateMismatch, Operation: "abort", Code: codeInvalid, Diagnostic: "forged", ReopenRequired: true}
	requireFallback(t, operationAbort, orderResultCausesPrimary, primary, forgedClass, "native result is not an EngineError", "primary\n"+forgedClass.Error(), primary, forgedClass)
	forgedReopen := &EngineError{Class: EngineLocalInvariant, Operation: "abort", Code: codeThreadMismatch, Diagnostic: "forged"}
	requireFallback(t, operationAbort, orderResultCausesPrimary, primary, forgedReopen, "native result is not an EngineError", "primary\n"+forgedReopen.Error(), primary, forgedReopen)
	requireFallback(t, operationAbort, errorOrder(255), primary, result, "invalid native result ordering", "primary\nresult", primary, result)
	requireFallback(t, operationClose, errorOrder(255), primary, result, "invalid native result ordering", "primary\nresult", primary, result)
}

func environmentConfig() ConfigV1 {
	return ConfigV1{Lower: 1 << 20, Now: 2 << 20, Upper: 256 << 20, Growth: 1 << 20, Shrink: 2 << 20, PageSize: 4096, MaxReaders: 492}
}

func createAndClose(path string, cfg ConfigV1) error {
	store, err := Create(path, cfg)
	if err != nil {
		return err
	}
	return store.Close()
}

func requireEnvironmentError(t *testing.T, err error, class EngineClass, operation engineOperation, code int, diagnostic string) *EngineError {
	engine := requireEngineError(t, err, class, operation, code)
	if engine.Diagnostic != diagnostic {
		t.Fatalf("diagnostic=%q, want %q", engine.Diagnostic, diagnostic)
	}
	return engine
}

func requireNoStore(t *testing.T, store *Store, err error, class EngineClass, operation engineOperation, code int, diagnostic string) *EngineError {
	if store != nil {
		t.Fatal("rejected environment operation returned Store")
	}
	return requireEnvironmentError(t, err, class, operation, code, diagnostic)
}

func mustEnvironment(t *testing.T, err error) {
	if err != nil {
		t.Fatal(err)
	}
}

func closedEnvironment(t *testing.T) string {
	path := filepath.Join(t.TempDir(), "db")
	mustEnvironment(t, createAndClose(path, environmentConfig()))
	return path
}

func requireEnvironmentStore(t *testing.T, store *Store, cfg ConfigV1) {
	if store == nil || store.self != store || store.state != storeOPEN || store.env == nil || store.writer == nil || store.txn != nil || store.terminal != nil || store.terminalTruth != 0 || store.config != cfg || !validRetainedDBIs(store.dbis) {
		t.Fatalf("Store is not one exact OPEN owner: %+v", store)
	}
}

func requireShapeRejection(t *testing.T, store *Store, mutate, restore func()) {
	t.Helper()
	mutate()
	self, env, writer, txn, cfg, dbis, state, terminal, terminalTruth := store.self, store.env, store.writer, store.txn, store.config, store.dbis, store.state, store.terminal, store.terminalTruth
	requireEnvironmentError(t, store.Close(), EngineLocalInvariant, operationClose, -30779, "invalid Store resource shape")
	if store.self != self || store.env != env || store.writer != writer || store.txn != txn || store.config != cfg || store.dbis != dbis || store.state != state || !sameError(store.terminal, terminal) || store.terminalTruth != terminalTruth {
		t.Fatal("shape rejection mutated Store")
	}
	restore()
}

func TestEnvironmentPrevalidationAndNormalization(t *testing.T) {
	if os.Getenv("RUBIN_MDBX_DEBUG_CHILD") == "1" {
		base, cfg := os.Getenv("RUBIN_MDBX_DEBUG_PATH"), environmentConfig()
		type created struct {
			store *Store
			err   error
		}
		start, release := make(chan struct{}), make(chan struct{})
		ready, results := make(chan created, 4), make(chan error, 4)
		for i := 0; i < 4; i++ {
			go func(path string) {
				<-start
				store, err := Create(path, cfg)
				ready <- created{store, err}
				<-release
				if err == nil {
					err = store.Close()
				}
				results <- err
			}(fmt.Sprintf("%s-%d", base, i))
		}
		close(start)
		for i := 0; i < 4; i++ {
			result := <-ready
			mustEnvironment(t, result.err)
			requireEnvironmentStore(t, result.store, cfg)
		}
		close(release)
		for i := 0; i < 4; i++ {
			mustEnvironment(t, <-results)
		}
		mustEnvironment(t, createAndClose(base+"-repeat", cfg))
		store, err := Open(base+"-0", cfg)
		mustEnvironment(t, err)
		mustEnvironment(t, store.Close())
		return
	}
	parent := t.TempDir()
	for _, path := range []string{"", "relative", parent + string(os.PathSeparator) + "x" + string(os.PathSeparator) + "..", filepath.Join(parent, "nul") + "\x00"} {
		created, createErr := Create(path, ConfigV1{})
		opened, openErr := Open(path, ConfigV1{})
		if created != nil || opened != nil {
			t.Fatal("invalid path returned Store")
		}
		requireEnvironmentError(t, createErr, EngineInvalidInput, operationCreate, int(syscall.EINVAL), "path must be nonempty, NUL-free, absolute and clean")
		requireEnvironmentError(t, openErr, EngineInvalidInput, operationOpen, int(syscall.EINVAL), "path must be nonempty, NUL-free, absolute and clean")
	}
	existing := filepath.Join(parent, "existing")
	mustEnvironment(t, os.Mkdir(existing, 0o700))
	store, err := Create(existing, ConfigV1{})
	requireNoStore(t, store, err, EngineInvalidInput, operationCreate, int(syscall.EEXIST), "Create path already exists")
	absent := filepath.Join(parent, "absent")
	store, err = Open(absent, ConfigV1{})
	requireNoStore(t, store, err, EngineInvalidInput, operationOpen, int(syscall.ENOENT), "Open path is absent")
	invalidOpen := closedEnvironment(t)
	store, err = Open(invalidOpen, ConfigV1{})
	if invalid := requireNoStore(t, store, err, EngineInvalidInput, operationOpen, int(syscall.EINVAL), "invalid ConfigV1"); !sameError(invalid.Cause, errSchema) {
		t.Fatalf("invalid Open ConfigV1 cause=%v", invalid.Cause)
	}
	supplied := environmentConfig()
	supplied.MaxReaders++
	store, err = Open(invalidOpen, supplied)
	if mismatch := requireNoStore(t, store, err, EngineIntegrity, operationOpen, codeInvalid, "effective environment mismatch"); mismatch.Cause == nil || mismatch.Cause.Error() != "MaxReaders: got 492, want 493" {
		t.Fatalf("stored/caller mismatch Cause=%v", mismatch.Cause)
	}
	invalidTarget := filepath.Join(parent, "invalid-config")
	store, err = Create(invalidTarget, ConfigV1{})
	if invalid := requireNoStore(t, store, err, EngineInvalidInput, operationCreate, int(syscall.EINVAL), "invalid ConfigV1"); !sameError(invalid.Cause, errSchema) {
		t.Fatalf("invalid ConfigV1 cause=%v", invalid.Cause)
	}
	if _, statErr := os.Lstat(invalidTarget); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("invalid ConfigV1 mutated filesystem: %v", statErr)
	}
	limitTarget, oversized := filepath.Join(parent, "native-limit"), environmentConfig()
	oversized.Upper = 0x7fff_ffff_ffff_f000
	store, err = Create(limitTarget, oversized)
	limit := requireNoStore(t, store, err, EngineInvalidInput, operationCreate, codeTooLarge, "ConfigV1 exceeds pinned native limits")
	if limit.Cause == nil || limit.Cause.Error() != "geometry [1048576,2097152,9223372036854771712] outside [12288,8796093022208]" {
		t.Fatalf("pinned-limit Cause=%q", limit.Cause)
	}
	if _, statErr := os.Lstat(limitTarget); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("pinned-limit Create mutated filesystem: %v", statErr)
	}
	store, err = Open(invalidOpen, oversized)
	openLimit := requireNoStore(t, store, err, EngineInvalidInput, operationOpen, codeTooLarge, "ConfigV1 exceeds pinned native limits")
	if openLimit.Cause == nil || openLimit.Cause.Error() != limit.Cause.Error() {
		t.Fatalf("Open pinned-limit Cause=%v", openLimit.Cause)
	}
	missingParent := filepath.Join(parent, "missing", "db")
	store, err = Create(missingParent, environmentConfig())
	requireNoStore(t, store, err, EngineIO, operationCreate, int(syscall.ENOENT), "create environment directory")
	if _, statErr := os.Lstat(filepath.Dir(missingParent)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("Create made parent hierarchy: %v", statErr)
	}

	debugVars := []string{"MDBX_DBG_ASSERT", "MDBX_DBG_AUDIT", "MDBX_DBG_JITTER", "MDBX_DBG_DUMP", "MDBX_DBG_LEGACY_MULTIOPEN", "MDBX_DBG_LEGACY_OVERLAP", "MDBX_DBG_DONT_UPGRADE"}
	debugSet := make(map[string]bool, len(debugVars))
	rows := make([][]string, 0, 15)
	for _, name := range debugVars {
		debugSet[name] = true
		rows = append(rows, []string{name + "="}, []string{name + "=1"})
	}
	all := make([]string, len(debugVars))
	for i, name := range debugVars {
		all[i] = name + "=1"
	}
	rows = append(rows, all)
	for i, row := range rows {
		t.Run(fmt.Sprintf("fresh-process-%02d", i), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "db")
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestEnvironmentPrevalidationAndNormalization$", "-test.count=1")
			for _, entry := range os.Environ() {
				key := strings.SplitN(entry, "=", 2)[0]
				if key != "RUBIN_MDBX_DEBUG_CHILD" && key != "RUBIN_MDBX_DEBUG_PATH" && !debugSet[key] {
					cmd.Env = append(cmd.Env, entry)
				}
			}
			cmd.Env = append(cmd.Env, "RUBIN_MDBX_DEBUG_CHILD=1", "RUBIN_MDBX_DEBUG_PATH="+path)
			cmd.Env = append(cmd.Env, row...)
			if output, runErr := cmd.CombinedOutput(); runErr != nil {
				t.Fatalf("child failed: %v\n%s", runErr, output)
			}
		})
	}
}

func TestStoreIsOpen(t *testing.T) {
	var zero Store
	zero.self = &zero
	if (*Store)(nil).IsOpenV1() || zero.IsOpenV1() {
		t.Fatal("unconstructed owner is open")
	}
	failed := errors.New("construction failed")
	if got, err := finishConstruction(&zero, transactionOutcome{poisoned: true, err: failed}); got != &zero || any(err) != any(failed) || zero.IsOpenV1() {
		t.Fatal("poisoned construction published an open owner or changed the failure")
	}
	for _, tree := range []bool{false, true} {
		t.Run(fmt.Sprint(tree), func(t *testing.T) {
			path, cfg, id := filepath.Join(t.TempDir(), "db"), environmentConfig(), [32]byte{1}
			for _, construct := range map[bool][2]func() (*Store, error){
				false: {func() (*Store, error) { return Create(path, cfg) }, func() (*Store, error) { return Open(path, cfg) }},
				true:  {func() (*Store, error) { return CreateTreeV1(path, cfg, id) }, func() (*Store, error) { return OpenTreeV1(path, cfg, id) }},
			}[tree] {
				s, err := construct()
				mustEnvironment(t, err)
				t.Cleanup(func() { _ = s.Close() })
				copied, busy, open, calls := new(Store), error(nil), false, 0
				reflect.ValueOf(copied).Elem().Set(reflect.ValueOf(s).Elem())
				if !s.IsOpenV1() || copied.IsOpenV1() {
					t.Fatal("owner identity")
				}
				mustEnvironment(t, s.View(func(*Reader) error { busy = s.Close(); open = s.IsOpenV1(); return nil }))
				mustEnvironment(t, s.View(func(*Reader) error { calls++; return nil }))
				_ = requireEnvironmentError(t, busy, EngineConcurrency, operationClose, -30778, "store operation in progress")
				if !open || calls != 1 {
					t.Fatal("contended close ended admission")
				}
				mustEnvironment(t, s.Close())
				open, err = s.IsOpenV1(), s.View(func(*Reader) error { calls++; return nil })
				var e *EngineError
				if open || calls != 1 || !errors.As(err, &e) || e.Class != EngineInvalidInput {
					t.Fatalf("effective close %v %d %v", open, calls, err)
				}
			}
		})
	}
}

func TestEnvironmentCreateOpenCloseAndShapes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db")
	cfg := environmentConfig()
	store, err := func() (*Store, error) {
		oldMask := syscall.Umask(0o100)
		defer syscall.Umask(oldMask)
		return Create(path, cfg)
	}()
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	requireEnvironmentStore(t, store, cfg)
	requireArtifact(t, path, 0o700, false)
	for _, name := range []string{"rubin-writer.lock", "mdbx.dat", "mdbx.lck"} {
		requireArtifact(t, filepath.Join(path, name), 0o600, name == "rubin-writer.lock")
	}
	mustEnvironment(t, createAndClose(filepath.Join(t.TempDir(), "db"), cfg))
	second, secondErr := Open(path, cfg)
	requireNoStore(t, second, secondErr, EngineConcurrency, operationOpen, -30778, "Rubin writer lock is already held")
	env, writer, dbis := store.env, store.writer, store.dbis
	forged := &Store{self: store, env: env, writer: writer, config: cfg, dbis: dbis, state: storeOPEN}
	requireEnvironmentError(t, forged.Close(), EngineLocalInvariant, operationClose, -30779, "invalid Store resource shape")
	if store.self != store || store.env != env || store.writer != writer || store.state != storeOPEN {
		t.Fatal("forged value copy changed original owner")
	}
	busyTerminal := nativeError(operationClose, codeBusy)
	published := &Store{env: env, writer: writer, config: cfg, dbis: dbis, state: storeCLOSEBLOCKED, terminal: busyTerminal}
	published.self = published
	published.format.Store(2)
	construction := &Store{env: env, writer: writer, state: storeCLOSEBLOCKED, terminal: orderedErrors(operationClose, orderResultCausesPrimary, errors.New("construction"), busyTerminal)}
	construction.self = construction
	unknown := &Store{state: "UNKNOWN"}
	unknown.self = unknown
	if !validStoreShape(published) || !validStoreShape(construction) || validStoreShape(unknown) {
		t.Fatal("published, construction or unknown Store shape changed")
	}
	store.operations.RLock()
	busy := store.Close()
	store.operations.RUnlock()
	requireEnvironmentError(t, busy, EngineConcurrency, operationClose, -30778, "store operation in progress")
	if store.env != env || store.writer != writer || store.dbis != dbis || store.state != storeOPEN || store.terminal != nil {
		t.Fatal("adapter contention mutated Store")
	}
	zeroDBI, duplicateDBI := dbis, dbis
	zeroDBI[0], duplicateDBI[1] = 0, duplicateDBI[0]
	if validRetainedDBIs(zeroDBI) || validRetainedDBIs(duplicateDBI) {
		t.Fatal("zero or duplicate retained DBI accepted")
	}
	for _, state := range []storeState{"", "UNKNOWN"} {
		store.state = state
		requireEnvironmentError(t, store.Close(), EngineLocalInvariant, operationClose, -30779, "invalid Store state")
	}
	store.state = storeOPEN
	for _, shape := range []struct{ mutate, restore func() }{
		{func() { store.env = nil }, func() { store.env = env }},
		{func() { store.writer = nil }, func() { store.writer = writer }},
		{func() { store.config = ConfigV1{} }, func() { store.config = cfg }},
		{func() { store.dbis = zeroDBI }, func() { store.dbis = dbis }},
		{func() { store.terminal = errors.New("forged") }, func() { store.terminal = nil }},
		{func() { store.terminalTruth = CommitTruthOld }, func() { store.terminalTruth = 0 }},
		{func() { store.self = nil }, func() { store.self = store }},
	} {
		requireShapeRejection(t, store, shape.mutate, shape.restore)
	}
	encoded, encodeErr := cfg.Encode()
	mustEnvironment(t, encodeErr)
	duplicate := runLocked(func() transactionOutcome { return store.initializeLocked(cfg, encoded) })
	requireEnvironmentError(t, duplicate.err, EngineIntegrity, operationInit, codeKeyExist, expectedNativeDiagnostic(codeKeyExist))
	if duplicate.poisoned {
		t.Fatal("duplicate initialization poisoned owner thread")
	}
	mustEnvironment(t, os.Remove(filepath.Join(path, "rubin-writer.lock")))
	second, secondErr = Open(path, cfg)
	requireNoStore(t, second, secondErr, EngineInvalidInput, operationOpen, int(syscall.ENOENT), "rubin-writer.lock is absent")
	requireEnvironmentStore(t, store, cfg)
	if _, statErr := os.Lstat(filepath.Join(path, "rubin-writer.lock")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("missing sidecar Open created a replacement: %v", statErr)
	}
	mustEnvironment(t, store.Close())
	if store.self != store || store.state != storeCLOSED || store.env != nil || store.writer != nil || store.txn != nil || store.config != (ConfigV1{}) || store.terminal != nil || store.terminalTruth != 0 {
		t.Fatalf("Close did not clear ownership: %+v", store)
	}
	for _, dbi := range store.dbis {
		if dbi != 0 {
			t.Fatal("Close retained a DBI")
		}
	}
	closeNative := nativeError(operationClose, codeEIO)
	closeRelease := releaseResult(errors.New("release"))
	for _, terminal := range []error{nil, closeNative, closeRelease, joinErrors(closeNative, closeRelease)} {
		store.terminal = terminal
		if !sameError(store.Close(), terminal) {
			t.Fatal("CLOSED terminal identity changed")
		}
	}
	store.terminal = nil
	closedDBIs := store.dbis
	for _, shape := range []struct{ mutate, restore func() }{
		{func() { store.env = env }, func() { store.env = nil }},
		{func() { store.writer = writer }, func() { store.writer = nil }},
		{func() { store.config = cfg }, func() { store.config = ConfigV1{} }},
		{func() { store.dbis = dbis }, func() { store.dbis = closedDBIs }},
		{func() { store.terminal = errors.New("forged") }, func() { store.terminal = nil }},
		{func() { store.terminalTruth = CommitTruth(4) }, func() { store.terminalTruth = 0 }},
		{func() { store.self = nil }, func() { store.self = store }},
	} {
		requireShapeRejection(t, store, shape.mutate, shape.restore)
	}
	var nilStore *Store
	requireEnvironmentError(t, nilStore.Close(), EngineInvalidInput, operationClose, int(syscall.EINVAL), "nil Store")
	handle, result, lockErr := filelock.AcquireDirectory(path)
	if lockErr != nil || result != "" || handle == nil {
		t.Fatalf("writer lock not released: %q %v", result, lockErr)
	}
	mustEnvironment(t, handle.Release())
	mustEnvironment(t, os.WriteFile(filepath.Join(path, "ignored.extra"), []byte{1}, 0o600))
	reopened, err := Open(path, cfg)
	requireNoStore(t, reopened, err, EngineInvalidInput, operationOpen, int(syscall.ENOENT), "rubin-writer.lock is absent")
	if _, statErr := os.Lstat(filepath.Join(path, "rubin-writer.lock")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("missing sidecar Open created a replacement: %v", statErr)
	}
	mustEnvironment(t, os.WriteFile(filepath.Join(path, "rubin-writer.lock"), nil, 0o600))
	reopened, err = Open(path, cfg)
	if err != nil {
		t.Fatalf("Open with recreated sidecar and extra entry: %v", err)
	}
	requireEnvironmentStore(t, reopened, cfg)
	mustEnvironment(t, reopened.Close())
	if extra, readErr := os.ReadFile(filepath.Join(path, "ignored.extra")); readErr != nil || string(extra) != "\x01" {
		t.Fatalf("Open/Close changed ignored sibling: %x/%v", extra, readErr)
	}
	fixedCfg, fixedPath := cfg, filepath.Join(t.TempDir(), "db")
	fixedCfg.MaxReaders = 1004
	mustEnvironment(t, createAndClose(fixedPath, fixedCfg))
	mustEnvironment(t, os.Truncate(filepath.Join(fixedPath, "mdbx.lck"), 0))
	fixed, err := Open(fixedPath, fixedCfg)
	mustEnvironment(t, err)
	requireEnvironmentStore(t, fixed, fixedCfg)
	mustEnvironment(t, fixed.Close())
	smallPageCfg, smallPagePath := cfg, filepath.Join(t.TempDir(), "db")
	smallPageCfg.PageSize = 256
	mustEnvironment(t, createAndClose(smallPagePath, smallPageCfg))
	smallPage, err := Open(smallPagePath, smallPageCfg)
	mustEnvironment(t, err)
	requireEnvironmentStore(t, smallPage, smallPageCfg)
	mustEnvironment(t, smallPage.Close())
}

func TestEnvironmentDirectoryLockSurvivesMarkerReplacement(t *testing.T) {
	const childPath = "RUBIN_MDBX_DIRECTORY_LOCK_CHILD_PATH"
	if path := os.Getenv(childPath); path != "" {
		store, err := Open(path, environmentConfig())
		requireNoStore(t, store, err, EngineConcurrency, operationOpen, -30778, "Rubin writer lock is already held")
		return
	}

	path := filepath.Join(t.TempDir(), "db")
	cfg := environmentConfig()
	parent, err := Create(path, cfg)
	mustEnvironment(t, err)
	requireEnvironmentStore(t, parent, cfg)
	markerPath := filepath.Join(path, "rubin-writer.lock")
	mustEnvironment(t, os.Remove(markerPath))
	marker, err := os.OpenFile(markerPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	mustEnvironment(t, err)
	mustEnvironment(t, marker.Close())
	requireArtifact(t, markerPath, 0o600, true)

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestEnvironmentDirectoryLockSurvivesMarkerReplacement$", "-test.count=1")
	cmd.Env = append(os.Environ(), childPath+"="+path)
	if output, runErr := cmd.CombinedOutput(); runErr != nil {
		t.Fatalf("child Open did not observe directory-lock contention: %v\n%s", runErr, output)
	}
	requireEnvironmentStore(t, parent, cfg)
	mustEnvironment(t, parent.Close())
	reopened, err := Open(path, cfg)
	mustEnvironment(t, err)
	requireEnvironmentStore(t, reopened, cfg)
	mustEnvironment(t, reopened.Close())
}

func requireArtifact(t *testing.T, path string, mode os.FileMode, empty bool) {
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.IsDir() {
		if exactPermissionBits(info.Mode()) != mode {
			t.Fatalf("%s mode=%v", path, info.Mode())
		}
		return
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || exactPermissionBits(info.Mode()) != mode || uint64(stat.Nlink) != 1 || empty && info.Size() != 0 {
		t.Fatalf("%s mode=%v links=%v size=%d", path, info.Mode(), ok && uint64(stat.Nlink) == 1, info.Size())
	}
}

func TestEnvironmentRejectsArtifactDrift(t *testing.T) {
	mutations := []struct {
		name string
		run  func(string) error
	}{
		{"mode", func(path string) error { return os.Chmod(path, 0o644) }},
		{"hardlink", func(path string) error { return os.Link(path, path+".alias") }},
		{"fifo", func(path string) error { return errors.Join(os.Remove(path), syscall.Mkfifo(path, 0o600)) }},
		{"symlink", func(path string) error {
			return errors.Join(os.Rename(path, path+".target"), os.Symlink(path+".target", path))
		}},
	}
	for _, artifact := range []string{"mdbx.dat", "mdbx.lck", "rubin-writer.lock"} {
		for _, mutation := range mutations {
			t.Run(artifact+"/"+mutation.name, func(t *testing.T) {
				path := closedEnvironment(t)
				mustEnvironment(t, mutation.run(filepath.Join(path, artifact)))
				requireOpenEnvironmentError(t, path, EngineIntegrity, -30793, artifact+" is unsafe")
			})
		}
	}
	for _, tc := range []struct {
		name, diagnostic string
		class            EngineClass
		code             int
		prepare          func(*testing.T) string
	}{
		{"writer-nonempty", "rubin-writer.lock is unsafe", EngineIntegrity, -30793, func(t *testing.T) string {
			path := closedEnvironment(t)
			mustEnvironment(t, os.WriteFile(filepath.Join(path, "rubin-writer.lock"), []byte{1}, 0o600))
			return path
		}},
		{"missing-mdbx.dat", "mdbx.dat is absent", EngineInvalidInput, int(syscall.ENOENT), func(t *testing.T) string {
			path := closedEnvironment(t)
			mustEnvironment(t, os.Remove(filepath.Join(path, "mdbx.dat")))
			return path
		}},
		{"missing-mdbx.lck", "mdbx.lck is absent", EngineInvalidInput, int(syscall.ENOENT), func(t *testing.T) string {
			path := closedEnvironment(t)
			mustEnvironment(t, os.Remove(filepath.Join(path, "mdbx.lck")))
			return path
		}},
		{"directory-mode", "environment directory is unsafe", EngineIntegrity, -30793, func(t *testing.T) string {
			path := closedEnvironment(t)
			mustEnvironment(t, os.Chmod(path, 0o755))
			return path
		}},
		{"directory-symlink", "environment directory is unsafe", EngineIntegrity, -30793, func(t *testing.T) string {
			real := closedEnvironment(t)
			path := filepath.Join(filepath.Dir(real), "linked")
			mustEnvironment(t, os.Symlink(real, path))
			return path
		}},
		{"directory-nondirectory", "environment directory is unsafe", EngineIntegrity, -30793, func(t *testing.T) string {
			path := filepath.Join(t.TempDir(), "db")
			mustEnvironment(t, os.WriteFile(path, nil, 0o700))
			return path
		}},
	} {
		t.Run(tc.name, func(t *testing.T) { requireOpenEnvironmentError(t, tc.prepare(t), tc.class, tc.code, tc.diagnostic) })
	}
	undersizedCfg, undersized := environmentConfig(), closedEnvironment(t)
	undersizedCfg.PageSize = 256
	dataPath := filepath.Join(undersized, "mdbx.dat")
	lockPath := filepath.Join(undersized, "rubin-writer.lock")
	lockBefore, statErr := os.Lstat(lockPath)
	mustEnvironment(t, statErr)
	mustEnvironment(t, os.Truncate(dataPath, 1000))
	before, readErr := os.ReadFile(dataPath)
	mustEnvironment(t, readErr)
	store, openErr := Open(undersized, undersizedCfg)
	requireNoStore(t, store, openErr, EngineIntegrity, operationOpen, codeInvalid, "mdbx.dat is undersized")
	after, readErr := os.ReadFile(dataPath)
	mustEnvironment(t, readErr)
	lockAfter, statErr := os.Lstat(lockPath)
	mustEnvironment(t, statErr)
	if len(after) != 1000 || string(after) != string(before) {
		t.Fatal("undersized Open changed mdbx.dat")
	}
	if !os.SameFile(lockBefore, lockAfter) {
		t.Fatal("undersized Open replaced writer lock")
	}
	handle, result, lockErr := filelock.AcquireDirectory(undersized)
	if handle == nil || result != "" || lockErr != nil {
		t.Fatalf("undersized Open retained writer lock: %v/%q/%v", handle, result, lockErr)
	}
	mustEnvironment(t, handle.Release())
}

func requireOpenEnvironmentError(t *testing.T, path string, class EngineClass, code int, diagnostic string) *EngineError {
	store, err := Open(path, environmentConfig())
	return requireNoStore(t, store, err, class, operationOpen, code, diagnostic)
}

func consumeNativeTestStore(t *testing.T, store *Store) {
	t.Helper()
	if retained, err := store.consume(nil); retained || err != nil {
		t.Fatalf("direct native cleanup retained=%v err=%v", retained, err)
	}
}

func TestEnvironmentNativeNegativePaths(t *testing.T) {
	primary := nativeError(operationOpen, codeCorrupted)
	failed := &Store{}
	if store, err := finishConstruction(failed, transactionOutcome{err: primary}); store != nil || !sameError(err, primary) || failed.state != storeCLOSED {
		t.Fatalf("failed construction=%v/%v/%s", store, err, failed.state)
	}
	poisoned, poisonErr := &Store{}, nativeError(operationInit, codeThreadMismatch)
	if store, err := finishConstruction(poisoned, transactionOutcome{err: poisonErr, poisoned: true}); store != poisoned || !sameError(err, poisonErr) {
		t.Fatalf("poisoned construction identity=%v/%v", store, err)
	}
	_, artifactErr := validateOpenArtifacts("\x00")
	artifact := requireEnvironmentError(t, artifactErr, EngineInvalidInput, operationOpen, int(syscall.EINVAL), "inspect environment directory")
	_, fileErr := inspectOpenFile("\x00", "mdbx.dat", false, false)
	file := requireEnvironmentError(t, fileErr, EngineInvalidInput, operationOpen, int(syscall.EINVAL), "inspect mdbx.dat")
	if !errors.Is(artifact, syscall.EINVAL) || !errors.Is(file, syscall.EINVAL) {
		t.Fatal("filesystem diagnostic lost immediate errno Cause")
	}
	unsafe := t.TempDir()
	requireEnvironmentError(t, normalizeOwnedFile(unsafe, "mdbx.dat", false, operationCreate, "normalize", "read"), EngineIntegrity, operationCreate, codeInvalid, "mdbx.dat is unsafe")
	requireEnvironmentError(t, readOwnedFile(unsafe, "mdbx.dat", false, operationOpen, "read"), EngineIntegrity, operationOpen, codeInvalid, "mdbx.dat is unsafe")
	absentLockDir := t.TempDir()
	mustEnvironment(t, os.Chmod(absentLockDir, 0o700))
	absentHandle, absentLockErr := acquireWriter(absentLockDir, operationOpen, false)
	if absentHandle != nil {
		t.Fatal("absent writer returned Handle")
	}
	requireEnvironmentError(t, absentLockErr, EngineIO, operationOpen, int(syscall.ENOENT), "read back Rubin writer lock")
	if !errors.Is(absentLockErr, syscall.ENOENT) {
		t.Fatalf("absent writer lost ENOENT: %v", absentLockErr)
	}
	if _, statErr := os.Lstat(filepath.Join(absentLockDir, "rubin-writer.lock")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("absent writer created sidecar: %v", statErr)
	}
	existingMarkerDir := t.TempDir()
	mustEnvironment(t, os.Chmod(existingMarkerDir, 0o700))
	existingMarkerPath := filepath.Join(existingMarkerDir, "rubin-writer.lock")
	mustEnvironment(t, os.WriteFile(existingMarkerPath, []byte("preserve"), 0o600))
	mustEnvironment(t, os.Chmod(existingMarkerPath, 0o600))
	existingHandle, existingErr := acquireWriter(existingMarkerDir, operationCreate, true)
	if existingHandle != nil {
		t.Fatal("existing marker returned Handle")
	}
	requireEnvironmentError(t, existingErr, EngineIO, operationCreate, int(syscall.EEXIST), "acquire Rubin writer lock")
	if preserved, readErr := os.ReadFile(existingMarkerPath); readErr != nil || string(preserved) != "preserve" {
		t.Fatalf("Create overwrote existing marker: %q/%v", preserved, readErr)
	}
	existingHandle, _, existingErr = filelock.AcquireDirectory(existingMarkerDir)
	if existingHandle == nil || existingErr != nil {
		t.Fatalf("existing-marker failure retained directory lock: %v/%v", existingHandle, existingErr)
	}
	mustEnvironment(t, existingHandle.Release())
	lockDir := t.TempDir()
	mustEnvironment(t, os.Chmod(lockDir, 0o700))
	mustEnvironment(t, os.WriteFile(filepath.Join(lockDir, "rubin-writer.lock"), nil, 0o644))
	mustEnvironment(t, os.Chmod(filepath.Join(lockDir, "rubin-writer.lock"), 0o644))
	handle, lockErr := acquireWriter(lockDir, operationOpen, false)
	if handle != nil {
		t.Fatal("unsafe writer mode returned Handle")
	}
	requireEnvironmentError(t, lockErr, EngineIntegrity, operationOpen, codeInvalid, "rubin-writer.lock is unsafe")
	mustEnvironment(t, os.Chmod(filepath.Join(lockDir, "rubin-writer.lock"), 0o600))
	handle, _, lockErr = filelock.AcquireDirectory(lockDir)
	if handle == nil || lockErr != nil {
		t.Fatalf("unsafe writer cleanup retained lock: %v/%v", handle, lockErr)
	}
	mustEnvironment(t, handle.Release())
	empty := &Store{}
	_, effectiveErr := readEffective(empty.env, nil, operationOpen)
	if effectiveErr == nil {
		t.Fatal("nil environment accepted by readEffective")
	}
	requireEnvironmentError(t, effectiveErr, EngineInvalidInput, operationOpen, int(syscall.EINVAL), expectedNativeDiagnostic(int(syscall.EINVAL)))
	encoded, encodeErr := environmentConfig().Encode()
	mustEnvironment(t, encodeErr)
	initOutcome := empty.initializeLocked(environmentConfig(), encoded)
	requireEnvironmentError(t, initOutcome.err, EngineInvalidInput, operationInit, int(syscall.EINVAL), expectedNativeDiagnostic(int(syscall.EINVAL)))
	openOutcome := empty.inspectOpenLocked(environmentConfig())
	requireEnvironmentError(t, openOutcome.err, EngineInvalidInput, operationOpen, int(syscall.EINVAL), expectedNativeDiagnostic(int(syscall.EINVAL)))
	if initOutcome.poisoned || openOutcome.poisoned {
		t.Fatal("nil environment produced a poison owner")
	}
	_, initSchemaErr := initializeSchema(empty.txn, encoded, 2, [32]byte{})
	requireEnvironmentError(t, initSchemaErr, EngineInvalidInput, operationInit, int(syscall.EINVAL), expectedNativeDiagnostic(int(syscall.EINVAL)))
	for _, create := range []bool{false, true} {
		_, schemaErr := openSchemaDBIs(empty.txn, create, map[bool]engineOperation{false: operationOpen, true: operationInit}[create])
		requireEnvironmentError(t, schemaErr, EngineInvalidInput, map[bool]engineOperation{false: operationOpen, true: operationInit}[create], int(syscall.EINVAL), expectedNativeDiagnostic(int(syscall.EINVAL)))
	}
	requireEnvironmentError(t, putRequiredMeta(empty.txn, empty.dbis[0], encoded), EngineLocalInvariant, operationInit, codeBadDBI, expectedNativeDiagnostic(codeBadDBI))
	requireEnvironmentError(t, verifyMainCardinality(empty.txn, operationOpen), EngineInvalidInput, operationOpen, int(syscall.EINVAL), expectedNativeDiagnostic(int(syscall.EINVAL)))
	requireEnvironmentError(t, verifyCreatedMeta(empty.txn, empty.dbis[0], encoded), EngineInvalidInput, operationInit, int(syscall.EINVAL), expectedNativeDiagnostic(int(syscall.EINVAL)))
	_, metaErr := readRequiredMeta(empty.txn, empty.dbis[0])
	requireEnvironmentError(t, metaErr, EngineInvalidInput, operationOpen, int(syscall.EINVAL), expectedNativeDiagnostic(int(syscall.EINVAL)))
	requireEnvironmentError(t, verifyExactValue(empty.txn, empty.dbis[0], []byte{1}, encoded, operationOpen), EngineInvalidInput, operationOpen, int(syscall.EINVAL), expectedNativeDiagnostic(int(syscall.EINVAL)))
	_, valueErr := getSizedValue(empty.txn, empty.dbis[0], []byte{1}, len(encoded), operationOpen)
	requireEnvironmentError(t, valueErr, EngineInvalidInput, operationOpen, int(syscall.EINVAL), expectedNativeDiagnostic(int(syscall.EINVAL)))
	abortOutcome := empty.abortLocked(empty.txn, nil)
	requireEnvironmentError(t, abortOutcome.err, EngineInvalidInput, operationAbort, int(syscall.EINVAL), expectedNativeDiagnostic(int(syscall.EINVAL)))
	if abortOutcome.poisoned {
		t.Fatal("nil transaction abort produced a poison owner")
	}
	native := &Store{}
	mustEnvironment(t, native.allocateEnvironment(operationOpen))
	requireEnvironmentError(t, openNativeEnvironment(native.env, filepath.Join(t.TempDir(), "missing", "db"), 0, 0, operationOpen), EngineIO, operationOpen, int(syscall.ENOENT), expectedNativeDiagnostic(int(syscall.ENOENT)))
	consumeNativeTestStore(t, native)
	invalidReaders, cfg := &Store{}, environmentConfig()
	invalidReaders.format.Store(2)
	cfg.MaxReaders = 0
	requireEnvironmentError(t, invalidReaders.configureCreateEnvironment(t.TempDir(), cfg), EngineInvalidInput, operationCreate, int(syscall.EINVAL), expectedNativeDiagnostic(int(syscall.EINVAL)))
	consumeNativeTestStore(t, invalidReaders)
	invalidGeometry := &Store{}
	invalidGeometry.format.Store(2)
	cfg = environmentConfig()
	cfg.PageSize = 3
	requireEnvironmentError(t, invalidGeometry.configureCreateEnvironment(t.TempDir(), cfg), EngineInvalidInput, operationCreate, int(syscall.EINVAL), expectedNativeDiagnostic(int(syscall.EINVAL)))
	consumeNativeTestStore(t, invalidGeometry)
	invalidOpenReaders := &Store{}
	invalidOpenReaders.format.Store(2)
	cfg, cfg.MaxReaders = environmentConfig(), 0
	requireEnvironmentError(t, invalidOpenReaders.openEnvironment(t.TempDir(), cfg), EngineInvalidInput, operationOpen, int(syscall.EINVAL), expectedNativeDiagnostic(int(syscall.EINVAL)))
	consumeNativeTestStore(t, invalidOpenReaders)
	normalizedCfg, normalizedPath := environmentConfig(), filepath.Join(t.TempDir(), "normalized")
	normalizedCfg.PageSize, normalizedCfg.Growth, normalizedCfg.Shrink = 256, 256, 512
	normalized, normalizedErr := Create(normalizedPath, normalizedCfg)
	normalization := requireNoStore(t, normalized, normalizedErr, EngineInvalidInput, operationCreate, int(syscall.EINVAL), "ConfigV1 geometry is not natively representable")
	if normalization.Cause == nil || normalization.Cause.Error() != fmt.Sprintf("Growth: got %d, want 256", os.Getpagesize()) {
		t.Fatalf("native normalization Cause=%v", normalization.Cause)
	}
	if _, statErr := os.Lstat(normalizedPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("native normalization mutated filesystem: %v", statErr)
	}
	original, geometryPath := environmentConfig(), closedEnvironment(t)
	geometryWriter, geometryErr := acquireWriter(geometryPath, operationOpen, false)
	mustEnvironment(t, geometryErr)
	changed := original
	changed.Upper *= 2
	geometry := &Store{writer: geometryWriter}
	geometry.self = geometry
	geometry.format.Store(2)
	mustEnvironment(t, geometry.configureCreateEnvironment(geometryPath, changed))
	mustEnvironment(t, geometry.createEnvironment(geometryPath, changed))
	geometryOutcome := runLocked(func() transactionOutcome { return geometry.inspectOpenLocked(original) })
	geometryMismatch := requireEnvironmentError(t, geometryOutcome.err, EngineIntegrity, operationOpen, codeInvalid, "effective environment mismatch")
	if geometryMismatch.Cause == nil || geometryMismatch.Cause.Error() != "Upper: got 536870912, want 268435456" {
		t.Fatalf("effective geometry Cause=%v", geometryMismatch.Cause)
	}
	consumeNativeTestStore(t, geometry)
	for _, tc := range []struct {
		encoded    []byte
		diagnostic string
		cause      error
	}{{[]byte{1}, "required metadata width mismatch", nil}, {make([]byte, 48), "invalid ConfigV1 row", errSchema}} {
		path := filepath.Join(t.TempDir(), "malformed")
		malformed := &Store{}
		malformed.self = malformed
		malformed.format.Store(2)
		mustEnvironment(t, malformed.configureCreateEnvironment(path, original))
		mustEnvironment(t, createDirectory(path))
		writer, err := acquireWriter(path, operationCreate, true)
		mustEnvironment(t, err)
		malformed.writer = writer
		mustEnvironment(t, malformed.createEnvironment(path, original))
		outcome := runLocked(func() transactionOutcome { return malformed.initializeLocked(original, tc.encoded) })
		if outcome.err != nil || outcome.poisoned || malformed.state != storeOPEN {
			t.Fatalf("malformed preparation=%v/%v/%s", outcome.err, outcome.poisoned, malformed.state)
		}
		mustEnvironment(t, malformed.Close())
		opened := requireOpenEnvironmentError(t, path, EngineIntegrity, codeInvalid, tc.diagnostic)
		if !sameError(opened.Cause, tc.cause) {
			t.Fatalf("malformed %s Cause=%v", tc.diagnostic, opened.Cause)
		}
	}
	nativeLink := closedEnvironment(t)
	mustEnvironment(t, os.Link(filepath.Join(nativeLink, "mdbx.dat"), filepath.Join(nativeLink, "mdbx.dat.alias")))
	linked := &Store{}
	linked.format.Store(2)
	mustEnvironment(t, linked.configureCreateEnvironment(nativeLink, environmentConfig()))
	requireEnvironmentError(t, linked.createEnvironment(nativeLink, environmentConfig()), EngineIntegrity, operationCreate, codeInvalid, "mdbx.dat is unsafe")
	consumeNativeTestStore(t, linked)
	maskedTarget := filepath.Join(t.TempDir(), "owner-rwx-masked")
	masked, maskedErr := func() (*Store, error) {
		old := syscall.Umask(0o777)
		defer syscall.Umask(old)
		return Create(maskedTarget, environmentConfig())
	}()
	if maskedErr != nil {
		requireNoStore(t, masked, maskedErr, EngineIO, operationCreate, int(syscall.EACCES), expectedNativeDiagnostic(int(syscall.EACCES)))
		if _, statErr := os.Lstat(filepath.Join(maskedTarget, "rubin-writer.lock")); statErr != nil {
			t.Fatalf("failed Create removed owned residue: %v", statErr)
		}
	} else {
		requireEnvironmentStore(t, masked, environmentConfig())
		for _, name := range []string{"rubin-writer.lock", "mdbx.dat", "mdbx.lck"} {
			requireArtifact(t, filepath.Join(maskedTarget, name), 0o600, name == "rubin-writer.lock")
		}
		mustEnvironment(t, masked.Close())
	}
	missingSidecar := closedEnvironment(t)
	mustEnvironment(t, os.Remove(filepath.Join(missingSidecar, "rubin-writer.lock")))
	missingHandle, missingErr := acquireWriter(missingSidecar, operationOpen, false)
	if missingHandle != nil {
		t.Fatal("disappeared marker returned Handle")
	}
	requireEnvironmentError(t, missingErr, EngineIO, operationOpen, int(syscall.ENOENT), "read back Rubin writer lock")
	missingHandle, _, missingErr = filelock.AcquireDirectory(missingSidecar)
	if missingHandle == nil || missingErr != nil {
		t.Fatalf("disappeared-marker failure retained directory lock: %v/%v", missingHandle, missingErr)
	}
	mustEnvironment(t, missingHandle.Release())
	staticCorrupt := t.TempDir()
	mustEnvironment(t, os.Chmod(staticCorrupt, 0o700))
	mustEnvironment(t, os.WriteFile(filepath.Join(staticCorrupt, "mdbx.dat"), []byte(strings.Repeat("x", 262144)), 0o600))
	mustEnvironment(t, os.WriteFile(filepath.Join(staticCorrupt, "mdbx.lck"), []byte(strings.Repeat("x", 262144)), 0o600))
	mustEnvironment(t, os.WriteFile(filepath.Join(staticCorrupt, "rubin-writer.lock"), nil, 0o600))
	requireOpenEnvironmentError(t, staticCorrupt, EngineIntegrity, codeInvalid, expectedNativeDiagnostic(codeInvalid))
	corrupt := closedEnvironment(t)
	mustEnvironment(t, os.WriteFile(filepath.Join(corrupt, "mdbx.dat"), []byte("not mdbx"), 0o600))
	requireOpenEnvironmentError(t, corrupt, EngineIntegrity, codeInvalid, "mdbx.dat is undersized")
	handle, result, lockErr := filelock.AcquireDirectory(corrupt)
	if handle == nil || result != "" || lockErr != nil {
		t.Fatalf("corrupt Open retained writer: %v/%q/%v", handle, result, lockErr)
	}
	mustEnvironment(t, handle.Release())
}

func TestEnvironmentPureMatrices(t *testing.T) {
	direct := nativeError(operationInit, codeThreadMismatch)
	var typedNil *EngineError
	if engine, ok := directEngineError(direct); !ok || engine == nil {
		t.Fatal("direct EngineError rejected")
	}
	if engine, ok := directEngineError(panicErrorWrapper{cause: direct}); ok || engine != nil {
		t.Fatal("wrapped EngineError accepted")
	}
	if engine, ok := directEngineError(typedNil); ok || engine != nil {
		t.Fatal("typed-nil EngineError accepted")
	}
	for _, tc := range []struct {
		first, second int
		diagnostic    string
	}{
		{-1, 0, "MDBX debug normalization failed"},
		{-1, 0x00030000, "MDBX debug normalization failed"},
		{0, 0, "MDBX debug normalization did not stabilize"},
		{0x00030000, 0x00030001, "MDBX debug normalization did not stabilize"},
	} {
		requireEnvironmentError(t, debugNormalizationError(tc.first, tc.second), EngineLocalInvariant, operationInit, -30779, tc.diagnostic)
	}
	if debugNormalizationError(0, 0x00030000) != nil || debugNormalizationError(0x7fffffff, 0x00030000) != nil {
		t.Fatal("valid packed debug result rejected")
	}
	for _, diagnostic := range []string{"mdbx_env_create returned invalid result shape", "mdbx_txn_begin returned invalid result shape"} {
		mustEnvironment(t, nativePointerResultError(operationOpen, diagnostic, 0, true))
		requireEnvironmentError(t, nativePointerResultError(operationOpen, diagnostic, 0, false), EngineLocalInvariant, operationOpen, -30779, diagnostic)
		native := requireEnvironmentError(t, nativePointerResultError(operationOpen, diagnostic, -30778, false), EngineConcurrency, operationOpen, -30778, expectedNativeDiagnostic(-30778))
		contradiction := requireEnvironmentError(t, nativePointerResultError(operationOpen, diagnostic, -30778, true), EngineLocalInvariant, operationOpen, -30779, diagnostic)
		if errors.Unwrap(contradiction) == nil || !errors.Is(contradiction, native) && contradiction.Cause.Error() != native.Error() {
			t.Fatal("failure+nonnil lost native cause")
		}
	}
	shapeDiagnostic := "mdbx_txn_begin returned invalid result shape"
	for i, tc := range []struct {
		err   error
		valid bool
	}{
		{nativeError(operationInit, -30416), true},
		{nativeError(operationAbort, -30416), true},
		{adapterError(operationInit, EngineLocalInvariant, -30779, shapeDiagnostic, nativeError(operationInit, -30778)), true},
		{adapterError(operationOpen, EngineLocalInvariant, -30779, shapeDiagnostic, nativeError(operationOpen, -30778)), true},
		{adapterError(operationView, EngineLocalInvariant, -30779, shapeDiagnostic, nativeError(operationView, -30778)), true},
		{adapterError(operationInspect, EngineLocalInvariant, -30779, shapeDiagnostic, nativeError(operationInspect, -30778)), true},
		{nativeError(operationOpen, -30416), false},
		{adapterError(operationGet, EngineLocalInvariant, -30779, shapeDiagnostic, nativeError(operationGet, -30778)), false},
		{adapterError(operationInit, EngineLocalInvariant, -30778, shapeDiagnostic, nativeError(operationInit, -30778)), false},
		{adapterError(operationInit, EngineLocalInvariant, -30779, "forged", nativeError(operationInit, -30778)), false},
		{adapterError(operationInit, EngineLocalInvariant, -30779, shapeDiagnostic, nil), false},
		{adapterError(operationInit, EngineLocalInvariant, -30779, shapeDiagnostic, nativeError(operationOpen, -30778)), false},
		{nil, false},
	} {
		if validPoisonTerminal(tc.err) != tc.valid {
			t.Fatalf("poison terminal row %d validity changed", i)
		}
	}
	requireEnvironmentError(t, nativePointerResultError("unknown", "ignored", 0, true), EngineLocalInvariant, operationInit, -30779, "unsupported engine operation")
	releaseCause := fmt.Errorf("wrapped: %w", syscall.ENOSPC)
	release := requireEnvironmentError(t, releaseResult(releaseCause), EngineCapacity, operationClose, int(syscall.ENOSPC), "release Rubin writer lock")
	if releaseResult(nil) != nil || !sameError(errors.Unwrap(release), releaseCause) {
		t.Fatal("release result or cause identity changed")
	}
	requireEnvironmentError(t, requireCreateTargetAbsent("\x00"), EngineInvalidInput, operationCreate, int(syscall.EINVAL), "inspect Create path")
	requireEnvironmentError(t, normalizeOwnedFile("\x00", "mdbx.dat", false, operationCreate, "normalize", "read"), EngineInvalidInput, operationCreate, int(syscall.EINVAL), "read")
	requireEnvironmentError(t, readOwnedFile("\x00", "mdbx.dat", false, operationOpen, "read"), EngineInvalidInput, operationOpen, int(syscall.EINVAL), "read")
	cfg := environmentConfig()
	valid := effectiveConfig{flags: 0x02200000, mode: 0, pageSize: 4096, systemPageSize: 4096, maxReaders: 492, lower: 1 << 20, current: 2 << 20, upper: 256 << 20, growth: 1 << 20, shrink: 2 << 20, maxKey: 77, maxValue: 68_000_125, limits: nativeLimits{minDB: 1, maxDB: 1 << 40, maxKey: 77, maxValue: 68_000_125}}
	if err := validateEffective(cfg, valid); err != nil {
		t.Fatalf("valid effective tuple: %v", err)
	}
	if err := validateStoredConfig(cfg, cfg); err != nil {
		t.Fatalf("identical stored ConfigV1: %v", err)
	}
	for _, tc := range []struct {
		requested, systemPageSize, effective uint32
		want                                 string
	}{
		{492, 4096, 491, "MaxReaders: got 491 outside native rounding [492,619] for system page 4096"},
		{492, 4096, 492, ""},
		{492, 4096, 619, ""},
		{492, 4096, 620, "MaxReaders: got 620 outside native rounding [492,619] for system page 4096"},
		{32767, 4096, 32767, ""},
		{32767, 4096, 32768, "MaxReaders: got 32768 outside native rounding [32767,32767] for system page 4096"},
		{492, 256, 492, ""},
		{492, 16 * 1024 * 1024, 492, ""},
		{492, 0, 492, "SystemPageSize: got 0 outside supported power-of-two [256,16777216]"},
		{492, 16, 492, "SystemPageSize: got 16 outside supported power-of-two [256,16777216]"},
		{492, 768, 492, "SystemPageSize: got 768 outside supported power-of-two [256,16777216]"},
		{492, 16*1024*1024 + 1, 492, "SystemPageSize: got 16777217 outside supported power-of-two [256,16777216]"},
	} {
		err := validateEffectiveMaxReaders(tc.requested, tc.effective, tc.systemPageSize)
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || err.Error() != tc.want) {
			t.Fatalf("reader envelope (%d,%d,%d)=%v, want %q", tc.requested, tc.systemPageSize, tc.effective, err, tc.want)
		}
	}
	for _, tc := range []struct {
		want string
		set  func(*ConfigV1)
	}{
		{"Lower: got 1052672, want 1048576", func(v *ConfigV1) { v.Lower += 4096 }},
		{"Now: got 2101248, want 2097152", func(v *ConfigV1) { v.Now += 4096 }},
		{"Upper: got 268439552, want 268435456", func(v *ConfigV1) { v.Upper += 4096 }},
		{"Growth: got 1052672, want 1048576", func(v *ConfigV1) { v.Growth += 4096 }},
		{"Shrink: got 2101248, want 2097152", func(v *ConfigV1) { v.Shrink += 4096 }},
		{"PageSize: got 8192, want 4096", func(v *ConfigV1) { v.PageSize = 8192 }},
		{"MaxReaders: got 493, want 492", func(v *ConfigV1) { v.MaxReaders++ }},
	} {
		stored := cfg
		tc.set(&stored)
		if err := validateStoredConfig(stored, cfg); err == nil || err.Error() != tc.want {
			t.Fatalf("stored mismatch=%v, want %q", err, tc.want)
		}
	}
	lower, upper := valid, valid
	lower.current, upper.current = cfg.Lower, cfg.Upper
	if validateEffective(cfg, lower) != nil || validateEffective(cfg, upper) != nil {
		t.Fatal("inclusive Current boundary rejected")
	}
	mutations := []func(*effectiveConfig){
		func(v *effectiveConfig) { v.flags = 0x00200000 }, func(v *effectiveConfig) { v.flags = 0x02200001 }, func(v *effectiveConfig) { v.mode = 1 },
		func(v *effectiveConfig) { v.pageSize = 8192 }, func(v *effectiveConfig) { v.systemPageSize = 768 }, func(v *effectiveConfig) { v.maxReaders = 620 }, func(v *effectiveConfig) { v.lower++ },
		func(v *effectiveConfig) { v.upper-- }, func(v *effectiveConfig) { v.growth++ }, func(v *effectiveConfig) { v.shrink++ },
		func(v *effectiveConfig) { v.current = cfg.Lower - uint64(cfg.PageSize) }, func(v *effectiveConfig) { v.current = cfg.Upper + uint64(cfg.PageSize) }, func(v *effectiveConfig) { v.current = cfg.Lower + 1 },
		func(v *effectiveConfig) { v.maxKey = 76 }, func(v *effectiveConfig) { v.maxValue = 68_000_124 },
		func(v *effectiveConfig) { v.limits.maxDB = 1 },
	}
	for i, mutate := range mutations {
		got := valid
		mutate(&got)
		if validateEffective(cfg, got) == nil {
			t.Fatalf("effective mutation %d accepted", i)
		}
	}
	limits := nativeLimits{minDB: int64(cfg.Lower), maxDB: int64(cfg.Upper), maxKey: 77, maxValue: 68_000_125}
	if validateLimits(cfg, limits) != nil {
		t.Fatal("exact native limits rejected")
	}
	for _, bad := range []nativeLimits{{minDB: -1, maxDB: 1, maxKey: 77, maxValue: 68_000_125}, {minDB: 1, maxDB: 0, maxKey: 77, maxValue: 68_000_125}, {minDB: 1, maxDB: 1 << 40, maxKey: 76, maxValue: 68_000_125}, {minDB: 1, maxDB: 1 << 40, maxKey: 77, maxValue: 68_000_124}} {
		if validateLimits(cfg, bad) == nil {
			t.Fatalf("invalid native limits accepted: %+v", bad)
		}
	}
}

func readDBIsLiteral() [8]DBI {
	return [8]DBI{{Name: "meta-v1", Rank: 0}, {Name: "utxo-v1", Rank: 1}, {Name: "canonical-v1", Rank: 2}, {Name: "headers-v1", Rank: 3}, {Name: "blocks-v1", Rank: 4}, {Name: "undo-v1", Rank: 5}, {Name: "staged-v1", Rank: 6}, {Name: "canonical-owner-v1", Rank: 7}}
}

const (
	planAfterAbsent      AfterKind = 1
	planAfterLiteral     AfterKind = 2
	planAfterOldValueRef AfterKind = 3
)

func updatePlanHashRow() ([]byte, []byte) {
	value := make([]byte, 116)
	hash := sha3.Sum256(value)
	return hash[:], value
}

func updatePlanBatch(t *testing.T) Batch {
	t.Helper()
	dbis := readDBIsLiteral()
	var block, spent [32]byte
	block[0], spent[0] = 1, 2
	utxoDelete, err := UTXOKey(1, spent, 1)
	if err != nil {
		t.Fatal(err)
	}
	utxoLiteral, err := UTXOKey(2, spent, 2)
	if err != nil {
		t.Fatal(err)
	}
	refKey, err := UTXOKey(3, spent, 9)
	if err != nil {
		t.Fatal(err)
	}
	utxoValue, err := (UTXOValue{}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	metaCounter, err := MetaKey(0x10, 1)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := HeightKey(1, 1)
	if err != nil {
		t.Fatal(err)
	}
	staged, err := HeightKey(1, 2)
	if err != nil {
		t.Fatal(err)
	}
	headerKey, headerValue := updatePlanHashRow()
	blockKey, blockValue := updatePlanHashRow()
	undoEntry := UndoEntryKey(block, spent, 0, 0, 9)
	return Batch{Mutations: []Mutation{
		{DBI: dbis[0], Key: []byte{2}, AfterKind: planAfterLiteral, Literal: admissionNone()},
		{DBI: dbis[0], Key: metaCounter, BeforePresent: true, AfterKind: planAfterLiteral, Literal: LogicalCounterValue(0, 0)},
		{DBI: dbis[1], Key: utxoDelete, BeforePresent: true, AfterKind: planAfterAbsent},
		{DBI: dbis[1], Key: utxoLiteral, AfterKind: planAfterLiteral, Literal: utxoValue},
		{DBI: dbis[2], Key: canonical, AfterKind: planAfterLiteral, Literal: ChainValue([32]byte{}, [32]byte{}, [40]byte{})},
		{DBI: dbis[3], Key: headerKey, AfterKind: planAfterLiteral, Literal: headerValue},
		{DBI: dbis[4], Key: blockKey, AfterKind: planAfterLiteral, Literal: blockValue},
		{DBI: dbis[5], Key: UndoManifestKey(block), AfterKind: planAfterLiteral, Literal: UndoManifestValue(0, [16]byte{}, 0, 0)},
		{DBI: dbis[5], Key: undoEntry, AfterKind: planAfterOldValueRef, RefDBI: dbis[1], RefKey: refKey},
		{DBI: dbis[6], Key: staged, AfterKind: planAfterLiteral, Literal: ChainValue([32]byte{}, [32]byte{}, [40]byte{})},
	}}
}

func requirePlanInvalid(t *testing.T, batch Batch, marker string) {
	t.Helper()
	before := fmt.Sprintf("%#v", batch)
	if _, err := updateOwnedBatch(batch); err == nil {
		t.Fatal(marker)
	} else {
		_ = requireEnvironmentError(t, err, EngineClass("InvalidInput"), engineOperation("update"), int(syscall.EINVAL), "invalid Update Batch")
	}
	if fmt.Sprintf("%#v", batch) != before {
		t.Fatal("invalid admission changed caller input: " + marker)
	}
}

// planCapacitySnapshot copies batch for planCapacityUnchanged without formatting it. Every slice and byte slice gets
// its own backing with nil kept apart from empty, so a later write through the caller's shared buffers stays visible;
// pointer fields are kept by identity and never dereferenced, as the former "%#v" snapshot printed them by address.
func planCapacitySnapshot(batch Batch) Batch {
	snapshot := batch
	snapshot.Mutations = slices.Clone(batch.Mutations)
	for i := range snapshot.Mutations {
		row := &snapshot.Mutations[i]
		row.Key, row.Literal, row.RefKey = bytes.Clone(row.Key), bytes.Clone(row.Literal), bytes.Clone(row.RefKey)
	}
	snapshot.Consulted = slices.Clone(batch.Consulted)
	for i := range snapshot.Consulted {
		snapshot.Consulted[i].Key = bytes.Clone(snapshot.Consulted[i].Key)
	}
	snapshot.LargeConsulted = slices.Clone(batch.LargeConsulted)
	snapshot.ObsoleteDeletes = slices.Clone(batch.ObsoleteDeletes)
	snapshot.ObsoleteConsulted = slices.Clone(batch.ObsoleteConsulted)
	return snapshot
}

// planCapacityUnchanged reports whether batch still matches snapshot in every dimension the former "%#v" comparison
// observed: content and nil-versus-empty of every byte slice; nil-versus-empty, length and order of every slice; every
// scalar and string field; and the identity of every pointer, which it never dereferences.
func planCapacityUnchanged(snapshot, batch Batch) bool {
	sameBytes := func(a, b []byte) bool { return (a == nil) == (b == nil) && bytes.Equal(a, b) }
	return snapshot.Reverse == batch.Reverse && snapshot.ContextConsulted == batch.ContextConsulted &&
		planCapacitySame(snapshot.Mutations, batch.Mutations, func(a, b Mutation) bool {
			return a.DBI == b.DBI && a.BeforePresent == b.BeforePresent && a.AfterKind == b.AfterKind && a.RefDBI == b.RefDBI &&
				sameBytes(a.Key, b.Key) && sameBytes(a.Literal, b.Literal) && sameBytes(a.RefKey, b.RefKey)
		}) &&
		planCapacitySame(snapshot.Consulted, batch.Consulted, func(a, b ConsultedRow) bool { return a.DBI == b.DBI && sameBytes(a.Key, b.Key) }) &&
		planCapacitySame(snapshot.LargeConsulted, batch.LargeConsulted, planCapacityEqual) &&
		planCapacitySame(snapshot.ObsoleteDeletes, batch.ObsoleteDeletes, planCapacityEqual) &&
		planCapacitySame(snapshot.ObsoleteConsulted, batch.ObsoleteConsulted, planCapacityEqual)
}

// planCapacitySame compares two slices element by element in order and keeps nil apart from empty.
func planCapacitySame[E any](a, b []E, same func(E, E) bool) bool {
	return (a == nil) == (b == nil) && slices.EqualFunc(a, b, same)
}

// planCapacityEqual compares by value; for ObsoleteRowV1 and ObsoletePageWitnessV1 that is the identity of their
// Reader-scoped pointer.
func planCapacityEqual[E comparable](a, b E) bool { return a == b }

func requirePlanCapacity(t *testing.T, batch Batch) {
	t.Helper()
	before := planCapacitySnapshot(batch)
	if _, err := updateOwnedBatch(batch); err == nil {
		t.Fatal("plan bound row accepted")
	} else {
		_ = requireEnvironmentError(t, err, EngineClass("Capacity"), engineOperation("update"), -30417, "Update Batch exceeds bound")
	}
	if !planCapacityUnchanged(before, batch) {
		t.Fatal("capacity admission changed caller input")
	}
}

// TestRequirePlanCapacitySnapshot proves planCapacityUnchanged without the capacity refusal: untouched call-site
// producers stay unchanged, each dimension the former "%#v" comparison observed reports a change, a write through the
// caller's shared key buffer is seen, and a pointee changed through the same pointer is not, as "%#v" printed its address.
func TestRequirePlanCapacitySnapshot(t *testing.T) {
	for typ, fields := range map[reflect.Type]int{reflect.TypeFor[Batch](): 7, reflect.TypeFor[Mutation](): 7, reflect.TypeFor[ConsultedRow](): 2} {
		if typ.NumField() != fields {
			t.Fatalf("%v has %d fields; planCapacityUnchanged compares %d", typ, typ.NumField(), fields)
		}
	}
	dbis := readDBIsLiteral()
	flip := func(b []byte) []byte { b = bytes.Clone(b); b[len(b)-1] ^= 1; return b }
	aux := func(t *testing.T) Batch { return updatePlanAuxBatch(t, 16_385) }
	bulk := func(*testing.T) Batch { return reverseBulkBatch(16_385, false) }
	mixed := func(*testing.T) Batch { return reverseBulkBatch(16_385, true) }
	deletes := func(*testing.T) Batch {
		return Batch{Reverse: true, Mutations: reverseBatchDeletes(dbis[5], reverseBatchKeys(16_385, 77))}
	}
	none := func(*testing.T) Batch { return Batch{} }
	empty := func(*testing.T) Batch {
		return Batch{Mutations: []Mutation{}, Consulted: []ConsultedRow{}, LargeConsulted: []LargeImageSelectorV1{}, ObsoleteDeletes: []ObsoleteRowV1{}, ObsoleteConsulted: []ObsoletePageWitnessV1{}}
	}
	// full sets every Batch field; Mutations[2] and Consulted[2] hold nil byte slices, Mutations[3] and Consulted[3] empty ones.
	full := func(*testing.T) Batch {
		batch := reverseBulkBatch(2, true)
		batch.Mutations = append(batch.Mutations, Mutation{}, Mutation{Key: []byte{}, Literal: []byte{}, RefKey: []byte{}})
		batch.Consulted = []ConsultedRow{{DBI: dbis[1], Key: []byte{1, 2}}, {DBI: dbis[5], Key: []byte{3}}, {}, {Key: []byte{}}}
		batch.ContextConsulted = &CanonicalContextWindowV1{Generation: 1, FirstHeight: 2, Count: 3}
		batch.LargeConsulted = []LargeImageSelectorV1{{Kind: LargeImageBlockBodyV1, Hash: [32]byte{4}}}
		batch.ObsoleteDeletes = []ObsoleteRowV1{{span: &obsoleteSpan{key: []byte{5}, rank: 1}}}
		batch.ObsoleteConsulted = []ObsoletePageWitnessV1{{scope: &obsoleteWitness{points: []obsoletePoint{{rank: 1, key: []byte{6}}}}}}
		return batch
	}
	for _, row := range []struct {
		name    string
		build   func(*testing.T) Batch
		mutate  func(*Batch)
		changed bool
	}{
		{"A3 updatePlanAuxBatch(16385)", aux, nil, false},
		{"A3 reverseBulkBatch(16385, false)", bulk, nil, false},
		{"A3 reverseBulkBatch(16385, true)", mixed, nil, false},
		{"A3 reverseBatchDeletes(16385)", deletes, nil, false},
		{"A2 every field set", full, nil, false},
		{"R1 Mutations[0].Key byte", mixed, func(b *Batch) { b.Mutations[0].Key = flip(b.Mutations[0].Key) }, true},
		{"R1 Mutations[8192].Key byte", mixed, func(b *Batch) { b.Mutations[8_192].Key = flip(b.Mutations[8_192].Key) }, true},
		{"R1 Mutations[16384].Key byte", mixed, func(b *Batch) { b.Mutations[16_384].Key = flip(b.Mutations[16_384].Key) }, true},
		{"R1 Mutations[0].Literal byte", aux, func(b *Batch) { b.Mutations[0].Literal = flip(b.Mutations[0].Literal) }, true},
		{"R1 Mutations[8192].Literal byte", aux, func(b *Batch) { b.Mutations[8_192].Literal = flip(b.Mutations[8_192].Literal) }, true},
		{"R1 Mutations[16384].Literal byte", aux, func(b *Batch) { b.Mutations[16_384].Literal = flip(b.Mutations[16_384].Literal) }, true},
		{"R1 Mutations[0].RefKey byte", mixed, func(b *Batch) { b.Mutations[0].RefKey = flip(b.Mutations[0].RefKey) }, true},
		{"R1 Mutations[8192].RefKey byte", mixed, func(b *Batch) { b.Mutations[8_192].RefKey = flip(b.Mutations[8_192].RefKey) }, true},
		{"R1 Mutations[16384].RefKey byte", mixed, func(b *Batch) { b.Mutations[16_384].RefKey = flip(b.Mutations[16_384].RefKey) }, true},
		{"R2 Mutations nil to empty", none, func(b *Batch) { b.Mutations = []Mutation{} }, true},
		{"R2 Mutations empty to nil", empty, func(b *Batch) { b.Mutations = nil }, true},
		{"R2 Literal nil to empty", full, func(b *Batch) { b.Mutations[2].Literal = []byte{} }, true},
		{"R2 Literal empty to nil", full, func(b *Batch) { b.Mutations[3].Literal = nil }, true},
		{"R2 Key nil to empty", full, func(b *Batch) { b.Mutations[2].Key = []byte{} }, true},
		{"R2 Key empty to nil", full, func(b *Batch) { b.Mutations[3].Key = nil }, true},
		{"R2 RefKey nil to empty", full, func(b *Batch) { b.Mutations[2].RefKey = []byte{} }, true},
		{"R2 RefKey empty to nil", full, func(b *Batch) { b.Mutations[3].RefKey = nil }, true},
		{"R2 Consulted Key nil to empty", full, func(b *Batch) { b.Consulted[2].Key = []byte{} }, true},
		{"R2 Consulted Key empty to nil", full, func(b *Batch) { b.Consulted[3].Key = nil }, true},
		{"R3 Mutations appended", aux, func(b *Batch) { b.Mutations = append(b.Mutations, b.Mutations[0]) }, true},
		{"R3 Mutations truncated", aux, func(b *Batch) { b.Mutations = b.Mutations[:len(b.Mutations)-1] }, true},
		{"R4 Reverse", full, func(b *Batch) { b.Reverse = !b.Reverse }, true},
		{"R4 BeforePresent", full, func(b *Batch) { b.Mutations[1].BeforePresent = !b.Mutations[1].BeforePresent }, true},
		{"R4 AfterKind", full, func(b *Batch) { b.Mutations[1].AfterKind++ }, true},
		{"R4 DBI.Rank", full, func(b *Batch) { b.Mutations[1].DBI.Rank++ }, true},
		{"R4 DBI.Name", full, func(b *Batch) { b.Mutations[1].DBI.Name += "x" }, true},
		{"R4 DBI.Flags", full, func(b *Batch) { b.Mutations[1].DBI.Flags++ }, true},
		{"R4 RefDBI.Rank", full, func(b *Batch) { b.Mutations[1].RefDBI.Rank++ }, true},
		{"R4 RefDBI.Name", full, func(b *Batch) { b.Mutations[1].RefDBI.Name += "x" }, true},
		{"R4 RefDBI.Flags", full, func(b *Batch) { b.Mutations[1].RefDBI.Flags++ }, true},
		{"R5 ContextConsulted nil to non-nil", none, func(b *Batch) { b.ContextConsulted = &CanonicalContextWindowV1{} }, true},
		{"R5 ContextConsulted non-nil to nil", full, func(b *Batch) { b.ContextConsulted = nil }, true},
		{"R5 ContextConsulted equal-content replacement", full, func(b *Batch) { window := *b.ContextConsulted; b.ContextConsulted = &window }, true},
		{"R6 ObsoleteDeletes nil to empty", none, func(b *Batch) { b.ObsoleteDeletes = []ObsoleteRowV1{} }, true},
		{"R6 ObsoleteDeletes empty to nil", empty, func(b *Batch) { b.ObsoleteDeletes = nil }, true},
		{"R6 ObsoleteDeletes appended", full, func(b *Batch) { b.ObsoleteDeletes = append(b.ObsoleteDeletes, b.ObsoleteDeletes[0]) }, true},
		{"R6 ObsoleteDeletes equal-content replacement", full, func(b *Batch) { span := *b.ObsoleteDeletes[0].span; b.ObsoleteDeletes[0].span = &span }, true},
		{"R6 ObsoleteConsulted nil to empty", none, func(b *Batch) { b.ObsoleteConsulted = []ObsoletePageWitnessV1{} }, true},
		{"R6 ObsoleteConsulted empty to nil", empty, func(b *Batch) { b.ObsoleteConsulted = nil }, true},
		{"R6 ObsoleteConsulted truncated", full, func(b *Batch) { b.ObsoleteConsulted = b.ObsoleteConsulted[:0] }, true},
		{"R6 ObsoleteConsulted equal-content replacement", full, func(b *Batch) { scope := *b.ObsoleteConsulted[0].scope; b.ObsoleteConsulted[0].scope = &scope }, true},
		{"R7 Consulted[0].Key byte", full, func(b *Batch) { b.Consulted[0].Key = flip(b.Consulted[0].Key) }, true},
		{"R7 Consulted[1].DBI", full, func(b *Batch) { b.Consulted[1].DBI.Rank++ }, true},
		{"R7 Consulted nil to empty", none, func(b *Batch) { b.Consulted = []ConsultedRow{} }, true},
		{"R7 Consulted empty to nil", empty, func(b *Batch) { b.Consulted = nil }, true},
		{"R7 Consulted truncated", full, func(b *Batch) { b.Consulted = b.Consulted[:3] }, true},
		{"R7 LargeConsulted[0].Hash byte", full, func(b *Batch) { b.LargeConsulted[0].Hash[31] ^= 1 }, true},
		{"R7 LargeConsulted[0].Kind", full, func(b *Batch) { b.LargeConsulted[0].Kind++ }, true},
		{"R7 LargeConsulted nil to empty", none, func(b *Batch) { b.LargeConsulted = []LargeImageSelectorV1{} }, true},
		{"R7 LargeConsulted empty to nil", empty, func(b *Batch) { b.LargeConsulted = nil }, true},
		{"R7 LargeConsulted appended", full, func(b *Batch) { b.LargeConsulted = append(b.LargeConsulted, b.LargeConsulted[0]) }, true},
		{"R8 Mutations[0] and Mutations[16384] swapped", aux, func(b *Batch) { b.Mutations[0], b.Mutations[16_384] = b.Mutations[16_384], b.Mutations[0] }, true},
		{"H1 in-place write through the shared targets buffer", bulk, func(b *Batch) { b.Mutations[8_192].Key[43] ^= 1 }, true},
		{"H2 ContextConsulted pointee", full, func(b *Batch) { b.ContextConsulted.Generation++ }, false},
		{"H2 ObsoleteDeletes span key pointee", full, func(b *Batch) { b.ObsoleteDeletes[0].span.key[0] ^= 1 }, false},
		{"H2 ObsoleteConsulted scope points pointee", full, func(b *Batch) { b.ObsoleteConsulted[0].scope.points = nil }, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			batch := row.build(t)
			snapshot := planCapacitySnapshot(batch)
			if row.mutate != nil {
				row.mutate(&batch)
			}
			if changed := !planCapacityUnchanged(snapshot, batch); changed != row.changed {
				t.Fatalf("planCapacityUnchanged changed=%v, want %v", changed, row.changed)
			}
		})
	}
}

func TestUpdatePlanPayloadMatrix(t *testing.T) {
	for _, empty := range []Batch{{}, {Mutations: []Mutation{}}} {
		requirePlanInvalid(t, empty, "plan empty Batch guard drifted")
	}
	batch := updatePlanBatch(t)
	if plan, err := updateOwnedBatch(batch); err != nil || len(plan) != 10 || !bytes.Equal(plan[0].literal, admissionNone()) {
		t.Fatalf("valid prepared plan=%d/%v", len(plan), err)
	}
	absent := func(m Mutation) Mutation {
		m.BeforePresent, m.AfterKind, m.Literal, m.RefDBI, m.RefKey = true, planAfterAbsent, nil, DBI{}, nil
		return m
	}
	replacement := func(m Mutation) Mutation { m.BeforePresent = true; return m }
	for _, mutation := range []Mutation{batch.Mutations[0], replacement(batch.Mutations[0]), batch.Mutations[1], absent(batch.Mutations[1]), batch.Mutations[2], batch.Mutations[3], replacement(batch.Mutations[3]), batch.Mutations[4], replacement(batch.Mutations[4]), absent(batch.Mutations[4]), batch.Mutations[5], absent(batch.Mutations[5]), batch.Mutations[6], absent(batch.Mutations[6]), batch.Mutations[7], absent(batch.Mutations[7]), batch.Mutations[8], absent(batch.Mutations[8]), batch.Mutations[9], replacement(batch.Mutations[9]), absent(batch.Mutations[9])} {
		if _, err := updateOwnedBatch(Batch{Mutations: []Mutation{mutation}}); err != nil {
			t.Fatalf("allowed action rejected: %+v / %v", mutation, err)
		}
	}
	for _, kind := range []AfterKind{0, 4, 255} {
		candidate := updatePlanBatch(t)
		candidate.Mutations[0].AfterKind = kind
		requirePlanInvalid(t, candidate, "plan closed domain drifted")
	}
	candidate := updatePlanBatch(t)
	candidate.Mutations[2].BeforePresent = false
	requirePlanInvalid(t, candidate, "plan ABSENT BeforePresent guard drifted")
	for _, mutate := range []func(*Batch){
		func(batch *Batch) { batch.Mutations[0].DBI = DBI{} },
		func(batch *Batch) { batch.Mutations[0].Key = nil },
		func(batch *Batch) { batch.Mutations[2].Literal = []byte{0} },
		func(batch *Batch) { batch.Mutations[2].Literal = []byte{} },
		func(batch *Batch) { batch.Mutations[2].RefDBI = batch.Mutations[1].DBI },
		func(batch *Batch) { batch.Mutations[2].RefKey = []byte{} },
		func(batch *Batch) { batch.Mutations[2].RefKey = []byte{0} },
		func(batch *Batch) { batch.Mutations[3].Literal = nil },
		func(batch *Batch) { batch.Mutations[3].Literal = []byte{} },
		func(batch *Batch) { batch.Mutations[3].RefDBI = batch.Mutations[1].DBI },
		func(batch *Batch) { batch.Mutations[3].RefKey = []byte{} },
		func(batch *Batch) { batch.Mutations[3].RefKey = []byte{0} },
		func(batch *Batch) { batch.Mutations[8].Literal = []byte{} },
		func(batch *Batch) { batch.Mutations[8].Literal = []byte{0} },
		func(batch *Batch) { batch.Mutations[8].RefKey = nil },
		func(batch *Batch) { batch.Mutations[8].RefKey = []byte{} },
		func(batch *Batch) { batch.Mutations[8].RefDBI = DBI{} },
		func(batch *Batch) { batch.Mutations[8].RefDBI = batch.Mutations[4].DBI },
		func(batch *Batch) { batch.Mutations[8].RefKey[8] ^= 1 },
		func(batch *Batch) { batch.Mutations[8].BeforePresent = true },
	} {
		candidate := updatePlanBatch(t)
		mutate(&candidate)
		requirePlanInvalid(t, candidate, "plan payload shape drifted")
	}
	for _, mutate := range []func(*Batch){
		func(batch *Batch) { batch.Mutations[0].Key = []byte{0} },
		func(batch *Batch) { batch.Mutations[0].Key = []byte{1} },
		func(batch *Batch) {
			batch.Mutations[0].AfterKind, batch.Mutations[0].BeforePresent, batch.Mutations[0].Literal = planAfterAbsent, true, nil
		},
		func(batch *Batch) { batch.Mutations[5].BeforePresent = true },
		func(batch *Batch) { batch.Mutations[6].BeforePresent = true },
		func(batch *Batch) {
			batch.Mutations[7].AfterKind, batch.Mutations[7].BeforePresent, batch.Mutations[7].Literal = planAfterOldValueRef, false, nil
			batch.Mutations[7].RefDBI, batch.Mutations[7].RefKey = batch.Mutations[8].RefDBI, batch.Mutations[8].RefKey
		},
		func(batch *Batch) {
			batch.Mutations[8].AfterKind, batch.Mutations[8].Literal = planAfterLiteral, batch.Mutations[3].Literal
			batch.Mutations[8].RefDBI, batch.Mutations[8].RefKey = DBI{}, nil
		},
	} {
		candidate := updatePlanBatch(t)
		mutate(&candidate)
		requirePlanInvalid(t, candidate, "plan action authority drifted")
	}
}

func updatePlanAuxBatch(t *testing.T, count int) Batch {
	t.Helper()
	dbi := readDBIsLiteral()[2]
	rows := make([]Mutation, count)
	value := ChainValue([32]byte{}, [32]byte{}, [40]byte{})
	for i := range rows {
		key, err := HeightKey(1, uint64(i+1))
		if err != nil {
			t.Fatal(err)
		}
		rows[i] = Mutation{DBI: dbi, Key: key, AfterKind: planAfterLiteral, Literal: value}
	}
	return Batch{Mutations: rows}
}

func TestUpdatePlanOrderAndBounds(t *testing.T) {
	for _, mutate := range []func(*Batch){
		func(batch *Batch) { batch.Mutations[0], batch.Mutations[1] = batch.Mutations[1], batch.Mutations[0] },
		func(batch *Batch) { batch.Mutations[1] = batch.Mutations[0] },
	} {
		batch := updatePlanBatch(t)
		mutate(&batch)
		requirePlanInvalid(t, batch, "plan canonical order drifted")
	}
	if plan, err := updateOwnedBatch(updatePlanAuxBatch(t, 16_384)); err != nil || len(plan) != 16_384 {
		t.Fatalf("exact auxiliary cap=%d/%v", len(plan), err)
	}
	invalidTail := updatePlanAuxBatch(t, 16_385)
	invalidTail.Mutations[len(invalidTail.Mutations)-1].Literal = nil
	requirePlanInvalid(t, invalidTail, "plan payload shape drifted")
	requirePlanCapacity(t, updatePlanAuxBatch(t, 16_385))
	batch := updatePlanBatch(t)
	rows := []struct {
		row   Mutation
		limit uint64
		set   func(*updateBudget, uint64)
	}{
		{batch.Mutations[2], 414_634, func(b *updateBudget, n uint64) { b.utxoDeletes = n }},
		{batch.Mutations[8], 414_634, func(b *updateBudget, n uint64) { b.undoRefs = n }},
		{batch.Mutations[3], 1_545_454, func(b *updateBudget, n uint64) { b.utxoLiterals = n }},
		{batch.Mutations[4], 16_384, func(b *updateBudget, n uint64) { b.aux = n }},
	}
	for _, row := range rows {
		before := fmt.Sprintf("%#v", row.row)
		budget := updateBudget{}
		row.set(&budget, row.limit-1)
		if err := updateScanMutation(true, Mutation{}, row.row, &budget); err != nil {
			t.Fatalf("exact family cap: %v", err)
		}
		if err := updateScanMutation(true, Mutation{}, row.row, &budget); err == nil {
			t.Fatal("plan bound row accepted")
		} else {
			_ = requireEnvironmentError(t, err, EngineClass("Capacity"), engineOperation("update"), -30417, "Update Batch exceeds bound")
		}
		if fmt.Sprintf("%#v", row.row) != before {
			t.Fatal("family capacity admission changed caller mutation")
		}
	}
	for _, row := range []struct {
		mutation Mutation
		used     uint64
		set      func(*updateBudget, uint64)
	}{
		{batch.Mutations[4], 2_391_105, func(b *updateBudget, n uint64) { b.mutations = n }},
		{batch.Mutations[2], 137_676_154 - uint64(len(batch.Mutations[2].Key)), func(b *updateBudget, n uint64) { b.keyBytes = n }},
		{batch.Mutations[8], 137_676_154 - uint64(len(batch.Mutations[8].Key)) - uint64(len(batch.Mutations[8].RefKey)), func(b *updateBudget, n uint64) { b.keyBytes = n }},
		{batch.Mutations[3], 155_659_727 - uint64(len(batch.Mutations[3].Literal)), func(b *updateBudget, n uint64) { b.literals = n }},
	} {
		before := fmt.Sprintf("%#v", row.mutation)
		budget := updateBudget{}
		row.set(&budget, row.used)
		if err := updateScanMutation(true, Mutation{}, row.mutation, &budget); err != nil {
			t.Fatalf("exact aggregate cap: %v", err)
		}
		if err := updateScanMutation(true, Mutation{}, row.mutation, &budget); err == nil {
			t.Fatal("plan bound row accepted")
		} else {
			_ = requireEnvironmentError(t, err, EngineClass("Capacity"), engineOperation("update"), -30417, "Update Batch exceeds bound")
		}
		if fmt.Sprintf("%#v", row.mutation) != before {
			t.Fatal("aggregate capacity admission changed caller mutation")
		}
	}
	refCharge := uint64(len(batch.Mutations[8].Key) + len(batch.Mutations[8].RefKey))
	budget := updateBudget{keyBytes: 137_676_154 - refCharge + 1}
	before := fmt.Sprintf("%#v", batch.Mutations[8])
	if err := updateScanMutation(true, Mutation{}, batch.Mutations[8], &budget); err == nil {
		t.Fatal("plan bound row accepted")
	} else {
		_ = requireEnvironmentError(t, err, EngineClass("Capacity"), engineOperation("update"), -30417, "Update Batch exceeds bound")
	}
	if fmt.Sprintf("%#v", batch.Mutations[8]) != before {
		t.Fatal("reference-key capacity admission changed caller mutation")
	}
	budget = updateBudget{keyBytes: ^uint64(0)}
	before = fmt.Sprintf("%#v", batch.Mutations[2])
	if err := updateScanMutation(true, Mutation{}, batch.Mutations[2], &budget); err == nil {
		t.Fatal("plan bound row accepted")
	} else {
		_ = requireEnvironmentError(t, err, EngineClass("Capacity"), engineOperation("update"), -30417, "Update Batch exceeds bound")
	}
	if fmt.Sprintf("%#v", batch.Mutations[2]) != before {
		t.Fatal("key-byte overflow admission changed caller mutation")
	}
}

func TestUpdatePlanCopyIsolation(t *testing.T) {
	batch := updatePlanBatch(t)
	plan, err := updateOwnedBatch(batch)
	if err != nil {
		t.Fatal(err)
	}
	if plan[0].literal == nil {
		t.Fatal("prepared plan alias drifted")
	}
	sources := append([]Mutation(nil), batch.Mutations...)
	for i, mutation := range sources {
		if plan[i].dbi != mutation.DBI || !bytes.Equal(plan[i].key, mutation.Key) || plan[i].beforePresent != mutation.BeforePresent || plan[i].after != mutation.AfterKind || !bytes.Equal(plan[i].literal, mutation.Literal) || plan[i].refDBI != mutation.RefDBI || !bytes.Equal(plan[i].refKey, mutation.RefKey) || (plan[i].literal == nil) != (mutation.Literal == nil) || (plan[i].refKey == nil) != (mutation.RefKey == nil) {
			t.Fatal("prepared plan alias drifted")
		}
	}
	keys, literals, refs := make([][]byte, len(plan)), make([][]byte, len(plan)), make([][]byte, len(plan))
	for i := range plan {
		keys[i], literals[i], refs[i] = append([]byte(nil), plan[i].key...), append([]byte(nil), plan[i].literal...), append([]byte(nil), plan[i].refKey...)
	}
	for i := range batch.Mutations {
		if len(batch.Mutations[i].Key) != 0 {
			batch.Mutations[i].Key[0] ^= 0xff
		}
		if len(batch.Mutations[i].Literal) != 0 {
			batch.Mutations[i].Literal[0] ^= 0xff
		}
		if len(batch.Mutations[i].RefKey) != 0 {
			batch.Mutations[i].RefKey[0] ^= 0xff
		}
		batch.Mutations[i].DBI, batch.Mutations[i].BeforePresent, batch.Mutations[i].AfterKind, batch.Mutations[i].RefDBI = DBI{}, !batch.Mutations[i].BeforePresent, 0, DBI{}
	}
	for i := range plan {
		if plan[i].dbi != sources[i].DBI || !bytes.Equal(plan[i].key, keys[i]) || plan[i].beforePresent != sources[i].BeforePresent || plan[i].after != sources[i].AfterKind || !bytes.Equal(plan[i].literal, literals[i]) || plan[i].refDBI != sources[i].RefDBI || !bytes.Equal(plan[i].refKey, refs[i]) || (plan[i].literal == nil) != (sources[i].Literal == nil) || (plan[i].refKey == nil) != (sources[i].RefKey == nil) {
			t.Fatal("prepared plan alias drifted")
		}
	}
	shared, values := make([]byte, 32), make([]byte, 208)
	shared[7], shared[15], shared[23], shared[31] = 1, 1, 1, 2
	dbi := readDBIsLiteral()[2]
	alias := Batch{Mutations: []Mutation{{DBI: dbi, Key: shared[:16], AfterKind: planAfterLiteral, Literal: values[:104]}, {DBI: dbi, Key: shared[16:], AfterKind: planAfterLiteral, Literal: values[104:]}}}
	owned, err := updateOwnedBatch(alias)
	if err != nil {
		t.Fatal(err)
	}
	shared[7], values[0], values[104] = 9, 9, 9
	if owned[0].key[7] != 1 || owned[0].literal[0] != 0 || owned[1].literal[0] != 0 {
		t.Fatal("prepared plan alias drifted")
	}
	for _, reverse := range []bool{false, true} {
		for _, sharedBacking := range []bool{false, true} {
			t.Run(fmt.Sprintf("target-ref clone reverse=%v shared=%v", reverse, sharedBacking), func(t *testing.T) {
				destination, source := reverseKeys(t, 3, 7)
				ref := forwardRefRow(source, destination)
				if reverse {
					ref = reverseRefRow(destination, source)
				}
				key := append([]byte(nil), ref.RefKey...)
				if sharedBacking {
					ref.RefKey = key
				}
				target := Mutation{DBI: ref.RefDBI, Key: key, BeforePresent: true, AfterKind: AfterKind(1)}
				rows := []Mutation{target, ref}
				if reverse {
					rows = []Mutation{ref, target}
				}
				owned, err := updateOwnedBatch(Batch{Mutations: rows, Reverse: reverse})
				mustEnvironment(t, err)
				refAt, targetAt := 1, 0
				if reverse {
					refAt, targetAt = 0, 1
				}
				if &owned[refAt].refKey[0] != &owned[targetAt].key[0] || &owned[refAt].refKey[0] == &ref.RefKey[0] {
					t.Fatal("target reference did not share the owned target clone")
				}
				wantRef, wantDestination := append([]byte(nil), key...), append([]byte(nil), ref.Key...)
				key[0], ref.RefKey[len(ref.RefKey)-1], ref.Key[0] = 0xff, 0xff, 0xff
				if !bytes.Equal(owned[refAt].refKey, wantRef) || !bytes.Equal(owned[targetAt].key, wantRef) || !bytes.Equal(owned[refAt].key, wantDestination) {
					t.Fatal("caller mutation changed target-reference identity")
				}
			})
		}
	}
	t.Run("non-target and prefix references own independent clones", func(t *testing.T) {
		destination, source := reverseKeys(t, 1, 3)
		ref := forwardRefRow(source, destination)
		// A raw obsolete target can be a proper prefix; full binary equality must still refuse sharing.
		plan := []ownedMutation{{dbi: ref.RefDBI, key: updateClone(ref.RefKey[:len(ref.RefKey)-1]), beforePresent: true, after: AfterKind(1)}, {dbi: ref.DBI, key: updateClone(ref.Key), after: AfterKind(3), refDBI: ref.RefDBI, refKey: ref.RefKey}}
		updateOwnReferences(plan)
		want := append([]byte(nil), ref.RefKey...)
		if &plan[1].refKey[0] == &ref.RefKey[0] || &plan[1].refKey[0] == &plan[0].key[0] {
			t.Fatal("non-target reference borrowed caller or prefix target")
		}
		ref.RefKey[0] = 0xff
		if !bytes.Equal(plan[1].refKey, want) {
			t.Fatal("non-target reference lost independent key copy")
		}
	})
}

func TestUpdatePlanSurfaceOwnership(t *testing.T) {
	planType, bytesType := reflect.TypeFor[ownedMutation](), reflect.TypeFor[[]byte]()
	if planType.NumField() != 7 || planType.Field(0).Type != reflect.TypeFor[DBI]() || planType.Field(1).Type != bytesType || planType.Field(2).Type.Kind() != reflect.Bool || planType.Field(3).Type != reflect.TypeFor[AfterKind]() || planType.Field(4).Type != bytesType || planType.Field(5).Type != reflect.TypeFor[DBI]() || planType.Field(6).Type != bytesType {
		t.Fatal("prepared-plan representation drifted")
	}
	source, err := os.ReadFile("mdbx_cgo.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "mdbx_cgo.go", source, 0)
	if err != nil {
		t.Fatal(err)
	}
	var planEnd token.Pos
	for _, declaration := range file.Decls {
		if function, ok := declaration.(*ast.FuncDecl); ok && function.Name.Name == "updateOwnReferences" {
			planEnd = function.End()
		}
	}
	if planEnd == token.NoPos {
		t.Fatal("prepared-plan owner is missing")
	}
	planStart := strings.Index(string(source), "type ownedMutation")
	if planStart < 0 {
		t.Fatal("prepared-plan representation is missing")
	}
	planText := string(source[planStart:fset.Position(planEnd).Offset])
	for _, forbidden := range []string{"CommitTruth", "CommitError", "rubin_mdbx_del", "rubin_mdbx_put_nooverwrite", "rubin_mdbx_bytes_equal", "func (s *Store) Update"} {
		if strings.Contains(planText, forbidden) {
			t.Fatalf("prepared-plan surface gained forbidden owner: %s", forbidden)
		}
	}
	for _, declaration := range file.Decls {
		function, ok := declaration.(*ast.FuncDecl)
		if !ok || function.Pos() > planEnd || !strings.HasPrefix(function.Name.Name, "update") {
			continue
		}
		var native bool
		ast.Inspect(function.Body, func(node ast.Node) bool {
			if selector, ok := node.(*ast.SelectorExpr); ok {
				if base, ok := selector.X.(*ast.Ident); ok && base.Name == "C" {
					native = true
				}
			}
			return true
		})
		if native {
			t.Fatalf("prepared-plan function reached C: %s", function.Name.Name)
		}
	}
	// The raw extension remains Go-only admission; inspect its complete reachable
	// control closure without excluding the new ordinary source from package inventory.
	var rawDecls []ast.Decl
	for _, name := range []string{"obsolete_raw_cgo.go", "tree_stream_cgo.go"} {
		raw, err := os.ReadFile(name)
		mustEnvironment(t, err)
		rawFile, err := parser.ParseFile(fset, name, raw, 0)
		mustEnvironment(t, err)
		rawDecls = append(rawDecls, rawFile.Decls...)
	}
	owners := map[string]bool{}
	for _, name := range []string{
		"updateOwnedObsolete", "obsoleteWitnesses", "obsoleteAdmitRows", "obsoleteRowCurrent", "obsoleteCovered", "obsoleteCharge", "obsoleteCompileRows", "updateObsoleteScope", "obsoleteDomainOrdered", "obsoleteCoalesce", "obsoleteMergeable", "obsoleteCoalescePoints", "obsoleteRetainControls", "obsoleteControlKeys", "obsoleteControlKey", "obsoleteContains", "obsoleteUniqueWitnesses", "obsoleteDBI", "obsoleteMutationCmp", "obsoleteRowCmp", "obsoleteDomainCmp", "obsoletePointCmp", "obsoleteScopeArrays", "obsoleteWitnessPoints", "obsoleteExactCopy",
		"treePrewriteBytesV1", "treeScopeBytesV1", "treeWitnessChargeV1", "treeScopeRowsV1", "scopeCompileV1", "admitScopedV1", "treeScopePresentV1", "treeScopeShapeV1", "treeScopeAdmitV1", "treeScopeProvenanceV1", "treeEmptyOperationV1", "treeAdmitSlotV1",
	} {
		owners[name] = false
	}
	for _, declaration := range rawDecls {
		function, ok := declaration.(*ast.FuncDecl)
		if !ok {
			continue
		}
		if _, owned := owners[function.Name.Name]; !owned {
			continue
		}
		owners[function.Name.Name] = true
		ast.Inspect(function.Body, func(node ast.Node) bool {
			if selector, ok := node.(*ast.SelectorExpr); ok {
				if base, ok := selector.X.(*ast.Ident); ok && base.Name == "C" {
					t.Fatalf("raw plan admission reached C: %s", function.Name.Name)
				}
			}
			return true
		})
	}
	for name, present := range owners {
		if !present {
			t.Fatalf("raw admission closure missing owner: %s", name)
		}
	}
}

func TestReadOperationDomain(t *testing.T) {
	want := [...]engineOperation{"create", "open", "init", "abort", "close", "view", "get", "prefix-page", "inspect", "update"}
	got := [...]engineOperation{operationCreate, operationOpen, operationInit, operationAbort, operationClose, operationView, operationGet, operationPrefixPage, operationInspect, operationUpdate}
	if got != want {
		t.Fatalf("read operation domain drifted: %v", got)
	}
	for _, operation := range got {
		if !validEngineOperation(operation) {
			t.Fatalf("read operation domain drifted: %q", operation)
		}
	}
	for _, operation := range []engineOperation{"", "read", "write"} {
		err := adapterError(operation, EngineIO, codeEIO, "ignored", nil)
		if err.Class != EngineLocalInvariant || err.Operation != "init" || err.Code != codeProblem || err.Diagnostic != "unsupported engine operation" {
			t.Fatalf("read operation domain drifted: %+v", err)
		}
	}
}

func prefixPageRequest(rank uint8, id byte) ([]byte, []byte, uint64) {
	prefix := []byte{0, 0, 0, 0, 0, 0, 0, id}
	switch rank {
	case 1:
		return prefix, append(append([]byte(nil), prefix...), make([]byte, 36)...), 65_604
	case 2, 6:
		return prefix, append(append([]byte(nil), prefix...), make([]byte, 8)...), 120
	case 7:
		return prefix, append(append([]byte(nil), prefix...), make([]byte, 32)...), 48
	default:
		prefix = make([]byte, 32)
		prefix[0] = id
		return prefix, append(append([]byte(nil), prefix...), byte(0)), 65_637
	}
}

func requirePrefixPageError(t *testing.T, page PrefixPage, err error, diagnostic string, cause error) {
	t.Helper()
	if page.Rows != nil || page.Stop != 0 {
		t.Fatalf("PrefixPage error returned partial page: %#v", page)
	}
	engine := requireEnvironmentError(t, err, EngineInvalidInput, engineOperation("prefix-page"), codeEINVAL, diagnostic)
	if !sameError(engine.Cause, cause) || engine.ReopenRequired {
		t.Fatalf("PrefixPage input Cause/Reopen=%v/%v, want %v/false", engine.Cause, engine.ReopenRequired, cause)
	}
}

func TestReaderPrefixPageInputMatrix(t *testing.T) {
	dbis := readDBIsLiteral()
	prefix, continuation, minimum := prefixPageRequest(1, 1)
	page, err := (*Reader)(nil).PrefixPage(dbis[1], prefix, nil, 1, minimum)
	requirePrefixPageError(t, page, err, "Reader is not active", nil)
	malformed := &Reader{}
	malformed.self = malformed
	malformed.active.Store(true)
	page, err = malformed.PrefixPage(dbis[1], prefix, nil, 1, minimum)
	requirePrefixPageError(t, page, err, "Reader is not active", nil)
	for name, reader := range map[string]*Reader{"nil": nil, "malformed": malformed} {
		page, err = reader.PrefixPage(DBI{Name: "forged", Rank: 1}, []byte{1}, []byte{}, 0, 0)
		requirePrefixPageError(t, page, err, "Reader is not active", nil)
		if reader != nil && reader.failure != nil {
			t.Fatalf("%s inactive Reader latched combined-invalid input: %v", name, reader.failure)
		}
	}

	store, createErr := Create(filepath.Join(t.TempDir(), "db"), environmentConfig())
	mustEnvironment(t, createErr)
	defer func() { _ = store.Close() }()
	var escaped, copied *Reader
	mustEnvironment(t, store.View(func(reader *Reader) error {
		escaped = reader
		copied = &Reader{self: reader.self, txn: reader.txn, dbis: reader.dbis}
		copied.active.Store(true)
		page, err = copied.PrefixPage(dbis[1], prefix, nil, 1, minimum)
		requirePrefixPageError(t, page, err, "Reader is not active", nil)

		assertRejected := func(dbi DBI, prefix, after []byte, rows uint32, bytes uint64, diagnostic string, cause error) {
			t.Helper()
			page, err := reader.PrefixPage(dbi, prefix, after, rows, bytes)
			requirePrefixPageError(t, page, err, diagnostic, cause)
			value, present, getErr := reader.Get(dbis[0], []byte{1})
			if getErr != nil || !present || len(value) != 48 {
				t.Fatalf("input rejection disabled sibling Get: %d/%v/%v", len(value), present, getErr)
			}
		}

		assertRejected(DBI{Name: "utxo-v1-forged", Rank: 1}, nil, nil, 0, 0, "invalid SchemaV2 DBI", errSchema)
		for _, rank := range []uint8{0, 3, 4} {
			assertRejected(dbis[rank], nil, nil, 0, 0, "unsupported prefix-page DBI", nil)
		}
		for _, rank := range []uint8{1, 2, 6, 7} {
			for _, invalid := range [][]byte{nil, make([]byte, 7), make([]byte, 9), make([]byte, 8)} {
				assertRejected(dbis[rank], invalid, nil, 0, 0, "invalid prefix-page prefix", nil)
			}
		}
		undoPrefix, undoContinuation, _ := prefixPageRequest(5, 0)
		for _, invalid := range [][]byte{nil, make([]byte, 31), make([]byte, 33)} {
			assertRejected(dbis[5], invalid, nil, 0, 0, "invalid prefix-page prefix", nil)
		}
		assertRejected(dbis[1], prefix, []byte{}, 0, 0, "invalid prefix-page continuation", nil)
		assertRejected(dbis[1], make([]byte, 7), []byte{}, 0, 0, "invalid prefix-page prefix", nil)
		assertRejected(dbis[1], prefix, continuation[:15], 0, 0, "invalid prefix-page continuation", nil)
		wrongPrefix := append([]byte(nil), continuation...)
		wrongPrefix[7] = 2
		assertRejected(dbis[1], prefix, wrongPrefix, 0, 0, "invalid prefix-page continuation", nil)
		invalidUndo := append([]byte(nil), undoContinuation...)
		invalidUndo[32] = 2
		assertRejected(dbis[5], undoPrefix, invalidUndo, 0, 0, "invalid prefix-page continuation", nil)
		invalidUndoEntry := append(append([]byte(nil), undoPrefix...), make([]byte, 44)...)
		invalidUndoEntry[32] = 1
		assertRejected(dbis[5], undoPrefix, invalidUndoEntry, 0, 0, "invalid prefix-page continuation", nil)
		assertRejected(dbis[1], prefix, continuation, 0, 0, "invalid prefix-page row limit", nil)
		assertRejected(dbis[1], prefix, continuation, 1_441, 0, "invalid prefix-page row limit", nil)
		assertRejected(dbis[1], prefix, continuation, 1, minimum-1, "invalid prefix-page byte limit", nil)
		assertRejected(dbis[1], prefix, continuation, 1, 154_611_152, "invalid prefix-page byte limit", nil)

		for _, rank := range []uint8{1, 2, 5, 6, 7} {
			validPrefix, validAfter, minBytes := prefixPageRequest(rank, 7)
			assertRejected(dbis[rank], validPrefix, validAfter, 1, minBytes-1, "invalid prefix-page byte limit", nil)
			assertRejected(dbis[rank], validPrefix, validAfter[:len(validAfter)-1], 1, minBytes, "invalid prefix-page continuation", nil)
			wrongPrefix := append([]byte(nil), validAfter...)
			wrongPrefix[0] = 1
			assertRejected(dbis[rank], validPrefix, wrongPrefix, 1, minBytes, "invalid prefix-page continuation", nil)
			for name, after := range map[string][]byte{"nil": nil, "existing-or-absent": validAfter} {
				page, err := reader.PrefixPage(dbis[rank], validPrefix, after, 1, minBytes)
				if err != nil || page.Rows != nil || page.Stop != PrefixPageStop(1) {
					t.Fatalf("valid %s rank %d request=%#v/%v", name, rank, page, err)
				}
			}
			page, err := reader.PrefixPage(dbis[rank], validPrefix, nil, 1_440, 154_611_151)
			if err != nil || page.Rows != nil || page.Stop != PrefixPageStop(1) {
				t.Fatalf("upper bounds rank %d=%#v/%v", rank, page, err)
			}
		}
		highBytePrefix := []byte{0x80, 0, 0, 0, 0, 0, 0, 0}
		page, err := reader.PrefixPage(dbis[1], highBytePrefix, nil, 1, 65_604)
		if err != nil || page.Rows != nil || page.Stop != PrefixPageStop(1) {
			t.Fatalf("high-byte image prefix=%#v/%v", page, err)
		}
		maxGenerationPrefix := []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
		for _, rank := range []uint8{2, 6, 7} {
			page, err := reader.PrefixPage(dbis[rank], maxGenerationPrefix, nil, 1, 120)
			if err != nil || page.Rows != nil || page.Stop != PrefixPageStop(1) {
				t.Fatalf("maximum generation prefix rank %d=%#v/%v", rank, page, err)
			}
		}
		return nil
	}))
	for name, reader := range map[string]*Reader{"escaped": escaped, "copied": copied} {
		page, err := reader.PrefixPage(dbis[1], prefix, nil, 1, minimum)
		requirePrefixPageError(t, page, err, "Reader is not active", nil)
		if reader.failure != nil {
			t.Fatalf("%s Reader input error latched: %v", name, reader.failure)
		}
	}
}

func TestReaderPrefixPagePublicPath(t *testing.T) {
	store, err := Create(filepath.Join(t.TempDir(), "db"), environmentConfig())
	mustEnvironment(t, err)
	defer func() { mustEnvironment(t, store.Close()) }()
	dbi := readDBIsLiteral()[2]
	firstKey, err := HeightKey(23, 1)
	mustEnvironment(t, err)
	secondKey, err := HeightKey(23, 2)
	mustEnvironment(t, err)
	firstHash, secondHash := [32]byte{1}, [32]byte{2}
	firstValue := ChainValue(firstHash, [32]byte{}, [40]byte{})
	secondValue := ChainValue(secondHash, firstHash, [40]byte{3})
	truth, _, err := store.Update(func(*Reader) (Batch, error) {
		return Batch{Mutations: []Mutation{
			{DBI: dbi, Key: firstKey, AfterKind: AfterLiteral, Literal: firstValue},
			{DBI: dbi, Key: secondKey, AfterKind: AfterLiteral, Literal: secondValue},
			canonicalOwnerLiteral(23, 1, firstHash), canonicalOwnerLiteral(23, 2, secondHash),
		}}, nil
	})
	if truth != CommitTruthNew || err != nil {
		t.Fatalf("PrefixPage seed=%s/%v", truth, err)
	}
	prefix := append([]byte(nil), firstKey[:8]...)
	_, shapeErr := prefixPageNativeRow(dbi, prefix, prefix, codeSuccess, nil, 1, nil, 0)
	requireEnvironmentError(t, shapeErr, EngineLocalInvariant, operationPrefixPage, codeProblem, "mdbx_get_equal_or_great returned invalid result shape")
	mustEnvironment(t, store.View(func(reader *Reader) error {
		rowPage, pageErr := reader.PrefixPage(dbi, prefix, nil, 1, 1_000)
		if pageErr != nil || rowPage.Stop != PrefixPageStop(2) || len(rowPage.Rows) != 1 || !bytes.Equal(rowPage.Rows[0].Key, firstKey) || !bytes.Equal(rowPage.Rows[0].Value, firstValue) {
			t.Fatalf("PrefixPage public row limit=%#v/%v", rowPage, pageErr)
		}
		bytePage, pageErr := reader.PrefixPage(dbi, prefix, nil, 10, 120)
		if pageErr != nil || bytePage.Stop != PrefixPageStop(3) || len(bytePage.Rows) != 1 || !bytes.Equal(bytePage.Rows[0].Key, firstKey) || !bytes.Equal(bytePage.Rows[0].Value, firstValue) {
			t.Fatalf("PrefixPage public byte limit=%#v/%v", bytePage, pageErr)
		}
		finalPage, pageErr := reader.PrefixPage(dbi, prefix, firstKey, 10, 1_000)
		if pageErr != nil || finalPage.Stop != PrefixPageStop(1) || len(finalPage.Rows) != 1 || !bytes.Equal(finalPage.Rows[0].Key, secondKey) || !bytes.Equal(finalPage.Rows[0].Value, secondValue) {
			t.Fatalf("PrefixPage public continuation=%#v/%v", finalPage, pageErr)
		}
		return nil
	}))
}

func waitForPrefixPageMutex(t *testing.T) {
	t.Helper()
	stack := make([]byte, 1<<20)
	deadline := time.Now().Add(5 * time.Second)
	for {
		n := runtime.Stack(stack, true)
		for _, trace := range strings.Split(string(stack[:n]), "\n\n") {
			if strings.Contains(trace, "sync.(*Mutex).Lock") && strings.Contains(trace, "(*Reader).PrefixPage") {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("PrefixPage waiter did not block at Reader.getMu")
		}
		runtime.Gosched()
	}
}

func TestReaderPrefixPageLifetimeAndConcurrentGet(t *testing.T) {
	store, err := Create(filepath.Join(t.TempDir(), "db"), environmentConfig())
	mustEnvironment(t, err)
	defer func() { _ = store.Close() }()
	dbis := readDBIsLiteral()
	prefix, _, minimum := prefixPageRequest(2, 1)

	mustEnvironment(t, store.View(func(reader *Reader) error {
		start := make(chan struct{})
		results := make(chan error, 2)
		go func() {
			<-start
			_, _, getErr := reader.Get(dbis[0], []byte{1})
			results <- getErr
		}()
		go func() {
			<-start
			page, pageErr := reader.PrefixPage(dbis[2], prefix, nil, 1, minimum)
			if pageErr == nil && (page.Rows != nil || page.Stop != PrefixPageStop(1)) {
				pageErr = errors.New("concurrent PrefixPage result drifted")
			}
			results <- pageErr
		}()
		close(start)
		for range 2 {
			if concurrentErr := <-results; concurrentErr != nil {
				return concurrentErr
			}
		}
		return nil
	}))

	waiterPassed, waiter := make(chan struct{}), make(chan error, 1)
	mustEnvironment(t, store.View(func(reader *Reader) error {
		reader.getMu.Lock()
		go func() {
			for reader.active.Load() {
				runtime.Gosched()
			}
			reader.getMu.Unlock()
		}()
		go func() {
			if !reader.usable() {
				waiter <- errors.New("PrefixPage waiter did not pass initial lifetime guard")
				return
			}
			close(waiterPassed)
			_, getErr := reader.PrefixPage(dbis[2], prefix, nil, 1, minimum)
			waiter <- getErr
		}()
		<-waiterPassed
		waitForPrefixPageMutex(t)
		return nil
	}))
	requireEnvironmentError(t, <-waiter, EngineInvalidInput, engineOperation("prefix-page"), codeEINVAL, "Reader is not active")
}

func TestReaderPrefixPageSourceOwnership(t *testing.T) { assertReadSurfaceOwnershipAST(t) }

func TestReaderGetResultMatrix(t *testing.T) {
	dbis := readDBIsLiteral()
	rows := []struct {
		name       string
		dbi        DBI
		key        []byte
		minimum    uint64
		maximum    uint64
		nonDefault uint64
	}{
		{"meta00", dbis[0], []byte{0x00}, 4, 4, 0},
		{"meta01", dbis[0], []byte{0x01}, 48, 48, 0},
		{"meta02", dbis[0], []byte{0x02}, 0, 1_048_576, 17},
		{"meta10", dbis[0], []byte{0x10, 0, 0, 0, 0, 0, 0, 0, 1}, 16, 16, 0},
		{"utxo", dbis[1], append([]byte{0, 0, 0, 0, 0, 0, 0, 1}, make([]byte, 36)...), 20, 65_560, 21},
		{"canonical", dbis[2], append([]byte{0, 0, 0, 0, 0, 0, 0, 1}, make([]byte, 8)...), 104, 104, 0},
		{"headers", dbis[3], make([]byte, 32), 116, 116, 0},
		{"blocks", dbis[4], make([]byte, 32), 116, 68_000_125, 117},
		{"undo manifest", dbis[5], make([]byte, 33), 33, 33, 0},
		{"undo entry", dbis[5], append(append(make([]byte, 32), 1), make([]byte, 44)...), 20, 65_560, 21},
		{"staged", dbis[6], append([]byte{0, 0, 0, 0, 0, 0, 0, 1}, make([]byte, 8)...), 104, 104, 0},
		{"canonical owner", dbis[7], append([]byte{0, 0, 0, 0, 0, 0, 0, 1}, make([]byte, 32)...), 8, 8, 0},
	}
	for _, row := range rows {
		minimum, maximum := rawValueBounds(row.dbi, row.key)
		if minimum != row.minimum || maximum != row.maximum {
			t.Fatalf("raw bound row accepted: %s=%d..%d", row.name, minimum, maximum)
		}
		if row.minimum > 0 {
			for _, present := range []bool{false, true} {
				if getResultDecision(codeSuccess, present, 0, row.minimum, row.maximum) != getResultInvalidBound {
					t.Fatalf("raw bound row accepted: %s zero", row.name)
				}
			}
		} else if getResultDecision(codeSuccess, false, 0, 0, row.maximum) != getResultEmpty || getResultDecision(codeSuccess, true, 0, 0, row.maximum) != getResultEmpty {
			t.Fatalf("raw bound row accepted: %s zero", row.name)
		}
		if row.minimum > 1 && getResultDecision(codeSuccess, true, row.minimum-1, row.minimum, row.maximum) != getResultInvalidBound {
			t.Fatalf("raw bound row accepted: %s lower-1", row.name)
		}
		if row.minimum > 0 && getResultDecision(codeSuccess, true, row.minimum, row.minimum, row.maximum) != getResultCopy {
			t.Fatalf("raw bound row accepted: %s lower", row.name)
		}
		if getResultDecision(codeSuccess, true, row.maximum, row.minimum, row.maximum) != getResultCopy {
			t.Fatalf("raw bound row accepted: %s upper", row.name)
		}
		if getResultDecision(codeSuccess, true, row.maximum+1, row.minimum, row.maximum) != getResultInvalidBound {
			t.Fatalf("raw bound row accepted: %s upper+1", row.name)
		}
		if row.nonDefault != 0 && getResultDecision(codeSuccess, true, row.nonDefault, row.minimum, row.maximum) != getResultCopy {
			t.Fatalf("raw bound row accepted: %s non-default", row.name)
		}
	}
	shapes := []struct {
		name                 string
		rc                   int
		present              bool
		length, minimum, max uint64
		want                 getResult
	}{
		{"absent", codeNotFound, false, 0, 0, 9, getResult(0)},
		{"notfound pointer", codeNotFound, true, 0, 0, 9, getResult(3)},
		{"notfound length", codeNotFound, false, 1, 0, 9, getResult(3)},
		{"empty below minimum nil", codeSuccess, false, 0, 4, 4, getResult(4)},
		{"empty below minimum pointer", codeSuccess, true, 0, 4, 4, getResult(4)},
		{"empty nil", codeSuccess, false, 0, 0, 4, getResult(1)},
		{"empty pointer", codeSuccess, true, 0, 0, 4, getResult(1)},
		{"positive nil", codeSuccess, false, 4, 4, 4, getResult(3)},
		{"copy", codeSuccess, true, 4, 4, 4, getResult(2)},
		{"native", codeEIO, true, 99, 4, 4, getResult(5)},
	}
	for _, shape := range shapes {
		if got := getResultDecision(shape.rc, shape.present, shape.length, shape.minimum, shape.max); got != shape.want {
			t.Fatalf("Get result shape %s=%d, want %d", shape.name, got, shape.want)
		}
	}
}

//nolint:errorlint // Exact identity and order are the read-disposition contract.
func TestReadDispositionEffects(t *testing.T) {
	newStore := func(t *testing.T) *Store {
		t.Helper()
		store, err := Create(filepath.Join(t.TempDir(), "db"), environmentConfig())
		mustEnvironment(t, err)
		return store
	}
	requireClosed := func(t *testing.T, store *Store, terminal error) {
		t.Helper()
		zeroDBIs := true
		for _, dbi := range store.dbis {
			zeroDBIs = zeroDBIs && dbi == 0
		}
		if store.state != storeCLOSED || store.env != nil || store.writer != nil || store.txn != nil || store.config != (ConfigV1{}) || !zeroDBIs || !sameError(store.terminal, terminal) {
			t.Fatalf("read consume resource shape drifted: %s/%p/%p/%p/%v", store.state, store.env, store.writer, store.txn, store.terminal)
		}
		if !sameError(store.View(func(*Reader) error { t.Fatal("terminal View callback invoked"); return nil }), terminal) {
			t.Fatal("terminal View legality drifted")
		}
		if inspection, err := store.Inspect(); inspection != (Inspection{}) || !sameError(err, terminal) || !sameError(store.Close(), terminal) {
			t.Fatal("terminal Inspect/Close legality drifted")
		}
	}

	t.Run("begin nil consumes", func(t *testing.T) {
		store, primary := newStore(t), nativeError(operationView, codeEIO)
		got := store.failedReadBegin(nil, primary)
		if got != primary {
			t.Fatalf("begin nil error identity drifted: %v", got)
		}
		requireClosed(t, store, got)
	})
	t.Run("begin nonnil poisons", func(t *testing.T) {
		store := newStore(t)
		cfg, dbis := store.config, store.dbis
		format, identity := store.format.Load(), store.databaseID
		txn := store.txn
		mustEnvironment(t, store.View(func(reader *Reader) error { txn = reader.txn; return nil }))
		primary := nativePointerResultError(operationView, "mdbx_txn_begin returned invalid result shape", codeEIO, true)
		got := store.failedReadBegin(txn, primary)
		if got != primary || store.state != storePOISONEDTHREAD || store.txn != txn || !validStoreShape(store) || store.Close() != primary {
			t.Fatalf("begin nonnil poison ownership drifted: %v/%s", got, store.state)
		}
		store.state, store.txn, store.config, store.dbis, store.terminal = storeOPEN, nil, cfg, dbis, nil
		store.format.Store(format)
		store.databaseID = identity
		mustEnvironment(t, store.Close())
	})
	t.Run("application stays open", func(t *testing.T) {
		store, callbackErr := newStore(t), errors.New("callback")
		if got := store.applyReadAbort(nil, callbackErr, false, codeSuccess); got != callbackErr || store.state != storeOPEN {
			t.Fatalf("application disposition drifted: %v/%s", got, store.state)
		}
		_, err := store.Inspect()
		mustEnvironment(t, err)
		mustEnvironment(t, store.Close())
	})
	t.Run("infrastructure consumes", func(t *testing.T) {
		store, primary := newStore(t), nativeError(operationGet, codeEIO)
		got := store.applyReadAbort(nil, primary, true, codeSuccess)
		if got != primary {
			t.Fatalf("infrastructure identity drifted: %v", got)
		}
		requireClosed(t, store, got)
	})
	t.Run("abort failure consumes in order", func(t *testing.T) {
		store, primary := newStore(t), errors.New("callback")
		got := store.applyReadAbort(nil, primary, false, codeEIO)
		parts, ok := got.(interface{ Unwrap() []error })
		if !ok || len(parts.Unwrap()) != 2 || parts.Unwrap()[0] != primary {
			t.Fatalf("abort failure order drifted: %v", got)
		}
		requireEnvironmentError(t, parts.Unwrap()[1], EngineIO, operationAbort, codeEIO, expectedNativeDiagnostic(codeEIO))
		requireClosed(t, store, got)
	})
	t.Run("thread mismatch poisons", func(t *testing.T) {
		store := newStore(t)
		cfg, dbis := store.config, store.dbis
		format, identity := store.format.Load(), store.databaseID
		txn := store.txn
		mustEnvironment(t, store.View(func(reader *Reader) error { txn = reader.txn; return nil }))
		primary := errors.New("callback")
		got := store.applyReadAbort(txn, primary, false, codeThreadMismatch)
		engine := requireEnvironmentError(t, got, EngineLocalInvariant, operationAbort, codeThreadMismatch, expectedNativeDiagnostic(codeThreadMismatch))
		if engine.Cause != primary || store.state != storePOISONEDTHREAD || store.txn != txn || !validStoreShape(store) || store.Close() != got {
			t.Fatalf("abort mismatch disposition drifted: %v/%s", got, store.state)
		}
		store.state, store.txn, store.config, store.dbis, store.terminal = storeOPEN, nil, cfg, dbis, nil
		store.format.Store(format)
		store.databaseID = identity
		mustEnvironment(t, store.Close())
	})
	t.Run("Inspect integrity consumes", func(t *testing.T) {
		store := newStore(t)
		store.config.Lower, store.config.Now = 3<<20, 3<<20
		inspection, got := store.Inspect()
		if inspection != (Inspection{}) {
			t.Fatal("Inspect returned partial infrastructure result")
		}
		requireEnvironmentError(t, got, EngineIntegrity, operationInspect, codeInvalid, "effective ConfigV1 Now is invalid")
		requireClosed(t, store, got)
	})
}

func TestViewReaderLifetimeAndConcurrentGet(t *testing.T) {
	for _, format := range []uint8{2, 3} {
		t.Run(fmt.Sprintf("format%d", format), func(t *testing.T) {
			path, cfg := filepath.Join(t.TempDir(), "db"), environmentConfig()
			var store *Store
			var err error
			if format == 2 {
				store, err = Create(path, cfg)
			} else {
				store, err = CreateTreeV1(path, cfg, [32]byte{7})
			}
			mustEnvironment(t, err)
			defer func() { mustEnvironment(t, store.Close()) }()
			dbis := readDBIsLiteral()
			requireInactive := func(reader *Reader, dbi DBI, key []byte) {
				t.Helper()
				value, present, getErr := reader.Get(dbi, key)
				treeNativeError(t, getErr, operationGet, EngineClass("InvalidInput"), 22, "Reader is not active", nil)
				if value != nil || present {
					t.Fatal("inactive Reader returned value")
				}
				if reader != nil && reader.failure != nil {
					t.Fatal("inactive Reader recorded static refusal")
				}
			}
			var nilReader *Reader
			requireInactive(nilReader, DBI{}, nil)
			malformed := &Reader{}
			malformed.self = malformed
			malformed.active.Store(true)
			requireInactive(malformed, dbis[0], []byte{0})
			var escaped *Reader
			var copied *Reader
			err = store.View(func(reader *Reader) error {
				escaped = reader
				copied = &Reader{self: reader.self, txn: reader.txn, dbis: reader.dbis, format: reader.format, databaseID: reader.databaseID, treeConfig: reader.treeConfig}
				copied.active.Store(true)
				requireInactive(copied, dbis[0], []byte{0})
				value, present, dbiErr := reader.Get(DBI{}, nil)
				treeNativeError(t, dbiErr, operationGet, EngineClass("InvalidInput"), 22, "invalid SchemaV2 DBI", errSchema)
				if value != nil || present || reader.failure != nil || !reader.usable() {
					t.Fatal("invalid descriptor changed active Reader")
				}
				value, present, keyErr := reader.Get(dbis[0], nil)
				treeNativeError(t, keyErr, operationGet, EngineClass("InvalidInput"), 22, "invalid SchemaV2 key", nil)
				if value != nil || present || reader.failure != nil || !reader.usable() {
					t.Fatal("invalid key changed active Reader")
				}
				value, present, getErr := reader.Get(dbis[0], []byte{0})
				if getErr != nil || !present || !bytes.Equal(value, []byte{0, 0, 0, format}) {
					t.Fatalf("raw Get after static refusals: %x/%v/%v", value, present, getErr)
				}
				start := make(chan struct{})
				results := make(chan error, 2)
				var workers sync.WaitGroup
				workers.Add(2)
				for range 2 {
					go func() {
						defer workers.Done()
						<-start
						value, present, getErr := reader.Get(dbis[0], []byte{1})
						if getErr == nil && (!present || len(value) != 48) {
							getErr = errors.New("concurrent Get serialization drifted")
						}
						results <- getErr
					}()
				}
				close(start)
				workers.Wait()
				for range 2 {
					if getErr := <-results; getErr != nil {
						t.Fatal(getErr)
					}
				}
				return nil
			})
			mustEnvironment(t, err)
			requireInactive(escaped, dbis[0], []byte{0})
			requireInactive(copied, dbis[0], []byte{0})
			waiterReady, waiter := make(chan struct{}), make(chan error, 1)
			mustEnvironment(t, store.View(func(reader *Reader) error {
				reader.getMu.Lock()
				go func() {
					if !reader.usable() {
						waiter <- errors.New("waiter did not pass initial lifetime check")
						return
					}
					close(waiterReady)
					value, present, getErr := reader.Get(dbis[0], []byte{0})
					if value != nil || present {
						waiter <- errors.New("expired waiter returned value")
						return
					}
					waiter <- getErr
				}()
				<-waiterReady
				for range 100 {
					runtime.Gosched()
				}
				go func() {
					for reader.active.Load() {
						runtime.Gosched()
					}
					reader.getMu.Unlock()
				}()
				return nil
			}))
			treeNativeError(t, <-waiter, operationGet, EngineClass("InvalidInput"), 22, "Reader is not active", nil)
			mustEnvironment(t, store.View(func(reader *Reader) error {
				value, present, err := reader.Get(dbis[0], []byte{0})
				if err != nil || !present || !bytes.Equal(value, []byte{0, 0, 0, format}) {
					t.Fatal("next View after expired waiter failed")
				}
				return nil
			}))
			_, err = store.Inspect()
			mustEnvironment(t, err)
		})
	}
}

func panicNilViewCallback(*Reader) error {
	_, _ = fmt.Fprintln(os.Stderr, "RUBIN_MDBX_PANICNIL_TARGET_REACHED")
	panic(nil) //nolint:govet // Exercises the supported GODEBUG=panicnil=1 compatibility mode.
}

//nolint:errorlint // Exact callback and panic identities are part of the View contract.
func TestViewErrorPanicAndCloseCoordination(t *testing.T) {
	for _, row := range []struct {
		name    string
		version byte
		create  func(string, ConfigV1) (*Store, error)
	}{
		{"schema2", 2, Create},
		{"tree", 3, func(path string, cfg ConfigV1) (*Store, error) { return CreateTreeV1(path, cfg, [32]byte{7}) }},
	} {
		t.Run(row.name, func(t *testing.T) {
			if path := os.Getenv("RUBIN_MDBX_PANICNIL_CHILD_PATH"); path != "" {
				store, err := row.create(path, environmentConfig())
				mustEnvironment(t, err)
				t.Fatalf("View returned after panic(nil): %v", store.View(panicNilViewCallback))
			}
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestViewErrorPanicAndCloseCoordination$/^"+row.name+"$", "-test.count=1")
			cmd.Env = append(os.Environ(), "GODEBUG=panicnil=1", "RUBIN_MDBX_PANICNIL_CHILD_PATH="+filepath.Join(t.TempDir(), "db"))
			output, runErr := cmd.CombinedOutput()
			switch {
			case !strings.Contains(string(output), "RUBIN_MDBX_PANICNIL_TARGET_REACHED"):
				t.Fatalf("child did not reach View target: %v\n%s", runErr, output)
			case runErr == nil || !strings.Contains(string(output), "panic: nil") || !strings.Contains(string(output), "panicNilViewCallback"):
				t.Fatalf("child did not escape through panicNilViewCallback: %v\n%s", runErr, output)
			}
			store, err := row.create(filepath.Join(t.TempDir(), "db"), environmentConfig())
			mustEnvironment(t, err)
			readVersion := func(reader *Reader) error {
				value, present, err := reader.Get(DBI{Name: "meta-v1", Rank: 0}, []byte{0})
				if err != nil || !present || !bytes.Equal(value, []byte{0, 0, 0, row.version}) {
					t.Fatalf("View format read drifted: %x/%v/%v", value, present, err)
				}
				return nil
			}
			callbackErr := errors.New("callback")
			if got := store.View(func(reader *Reader) error {
				_ = readVersion(reader)
				return callbackErr
			}); got != callbackErr {
				t.Fatalf("callback identity changed: %v", got)
			}
			abortErr := nativeError(operationAbort, codeEIO)
			joined := orderedErrors(operationAbort, orderPrimaryResult, callbackErr, abortErr)
			parts := joined.(interface{ Unwrap() []error }).Unwrap()
			if len(parts) != 2 || parts[0] != callbackErr || parts[1] != abortErr {
				t.Fatalf("callback/abort order drifted: %v", joined)
			}
			retained := orderedErrors(operationAbort, orderResultCausesPrimary, callbackErr, nativeError(operationAbort, codeThreadMismatch))
			if engine := requireEnvironmentError(t, retained, EngineLocalInvariant, operationAbort, codeThreadMismatch, expectedNativeDiagnostic(codeThreadMismatch)); engine.Cause != callbackErr {
				t.Fatalf("poison ownership drifted: %+v", engine)
			}
			panicValue := &struct{ value string }{"panic"}
			var recovered any
			func() {
				defer func() { recovered = recover() }()
				_ = store.View(func(reader *Reader) error {
					_ = readVersion(reader)
					panic(panicValue)
				})
			}()
			if recovered != panicValue {
				t.Fatalf("panic cleanup/order drifted: %v", recovered)
			}
			entered, release, reentered, done := make(chan struct{}), make(chan struct{}), make(chan [3]error, 1), make(chan error, 1)
			var once sync.Once
			releaseView := func() { once.Do(func() { close(release) }) }
			defer releaseView()
			go func() {
				done <- store.View(func(reader *Reader) error {
					_ = readVersion(reader)
					close(entered)
					var invoked bool
					viewErr := store.View(func(*Reader) error { invoked = true; return nil })
					inspection, inspectErr := store.Inspect()
					if invoked || inspection != (Inspection{}) {
						viewErr = errors.New("exclusive observation ownership drifted")
					}
					reentered <- [3]error{viewErr, inspectErr, store.Close()}
					<-release
					return nil
				})
			}()
			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				t.Fatal("exclusive observation ownership drifted")
			}
			var results [3]error
			select {
			case results = <-reentered:
			case <-time.After(5 * time.Second):
				t.Fatal("exclusive observation ownership drifted")
			}
			for i, operation := range []engineOperation{operationView, operationInspect, operationClose} {
				requireEnvironmentError(t, results[i], EngineConcurrency, operation, codeBusy, "store operation in progress")
			}
			if store.state != storeOPEN || store.terminal != nil {
				t.Fatal("Store operation did not return Concurrency")
			}
			releaseView()
			select {
			case viewErr := <-done:
				mustEnvironment(t, viewErr)
			case <-time.After(5 * time.Second):
				t.Fatal("panic cleanup/order drifted")
			}
			mustEnvironment(t, store.View(readVersion))
			mustEnvironment(t, store.Close())
		})
	}
}

func TestReadStoreStates(t *testing.T) {
	var nilStore *Store
	requireEnvironmentError(t, nilStore.View(func(*Reader) error { return nil }), EngineInvalidInput, operationView, codeEINVAL, "nil Store")
	inspection, inspectErr := nilStore.Inspect()
	if inspection != (Inspection{}) {
		t.Fatal("Inspect returned partial output")
	}
	requireEnvironmentError(t, inspectErr, EngineInvalidInput, operationInspect, codeEINVAL, "nil Store")
	store, err := Create(filepath.Join(t.TempDir(), "db"), environmentConfig())
	mustEnvironment(t, err)
	store.operations.Lock()
	nilCallback := store.View(nil)
	store.operations.Unlock()
	requireEnvironmentError(t, nilCallback, EngineInvalidInput, operationView, codeEINVAL, "nil View callback")
	retainedTxn := store.txn
	mustEnvironment(t, store.View(func(reader *Reader) error { retainedTxn = reader.txn; return nil }))
	cfg, dbis := store.config, store.dbis
	format, identity := store.format.Load(), store.databaseID
	store.state = "UNKNOWN"
	requireEnvironmentError(t, store.View(func(*Reader) error { return nil }), EngineLocalInvariant, operationView, codeProblem, "invalid Store state")
	store.state = storeOPEN
	store.self = nil
	inspection, inspectErr = store.Inspect()
	if inspection != (Inspection{}) {
		t.Fatal("Inspect returned partial output")
	}
	requireEnvironmentError(t, inspectErr, EngineLocalInvariant, operationInspect, codeProblem, "invalid Store resource shape")
	store.self = store
	busy := nativeError(operationClose, codeBusy)
	store.state, store.terminal = storeCLOSEBLOCKED, busy
	if !sameError(store.View(func(*Reader) error { t.Fatal("closed callback invoked"); return nil }), busy) {
		t.Fatal("CLOSE_BLOCKED terminal identity changed")
	}
	if got, gotErr := store.Inspect(); got != (Inspection{}) || !sameError(gotErr, busy) {
		t.Fatal("CLOSE_BLOCKED Inspect identity changed")
	}
	poison := nativeError(operationAbort, codeThreadMismatch)
	zeroDBIs := store.dbis
	for i := range zeroDBIs {
		zeroDBIs[i] = 0
	}
	store.state, store.txn, store.config, store.dbis, store.terminal = storePOISONEDTHREAD, retainedTxn, ConfigV1{}, zeroDBIs, poison
	store.format.Store(0)
	store.databaseID = [32]byte{}
	if !sameError(store.View(func(*Reader) error { return nil }), poison) {
		t.Fatal("POISONED terminal identity changed")
	}
	if got, gotErr := store.Inspect(); got != (Inspection{}) || !sameError(gotErr, poison) {
		t.Fatal("POISONED Inspect identity changed")
	}
	store.state, store.txn, store.config, store.dbis, store.terminal = storeOPEN, nil, cfg, dbis, nil
	store.format.Store(format)
	store.databaseID = identity
	mustEnvironment(t, store.Close())
	terminal := nativeError(operationClose, codeEIO)
	store.terminal = terminal
	if !sameError(store.View(func(*Reader) error { return nil }), terminal) {
		t.Fatal("CLOSED terminal identity changed")
	}
	if got, gotErr := store.Inspect(); got != (Inspection{}) || !sameError(gotErr, terminal) {
		t.Fatal("CLOSED Inspect identity changed")
	}
	store.terminal = nil
	first := requireEnvironmentError(t, store.View(func(*Reader) error { return nil }), EngineInvalidInput, operationView, codeEINVAL, "Store is closed")
	second := requireEnvironmentError(t, store.View(func(*Reader) error { return nil }), EngineInvalidInput, operationView, codeEINVAL, "Store is closed")
	if first == second || first.Cause != nil || first.ReopenRequired || second.Cause != nil || second.ReopenRequired {
		t.Fatal("clean CLOSED View error was not fresh")
	}
	if got, gotErr := store.Inspect(); got != (Inspection{}) {
		t.Fatal("Inspect returned partial output")
	} else if engine := requireEnvironmentError(t, gotErr, EngineInvalidInput, operationInspect, codeEINVAL, "Store is closed"); engine.Cause != nil || engine.ReopenRequired {
		t.Fatal("clean CLOSED Inspect tuple drifted")
	}
}

func TestInspectObservation(t *testing.T) {
	cfg := environmentConfig()
	store, err := Create(filepath.Join(t.TempDir(), "db"), cfg)
	mustEnvironment(t, err)
	inspection, err := store.Inspect()
	mustEnvironment(t, err)
	wantConfig := cfg
	wantConfig.Now = inspection.Config.Now
	if inspection.Config != wantConfig || !validEffectiveCurrent(cfg, inspection.Config.Now) || inspection.MapSize == 0 || inspection.FileSize == 0 || inspection.AllocatedSize == 0 || inspection.MaxReaders < cfg.MaxReaders || inspection.ReaderTableLength == 0 || inspection.RecentTxnID == 0 {
		t.Fatalf("Inspection provenance drifted: %+v", inspection)
	}
	wantDBIs := readDBIsLiteral()
	if inspection.DBIs[8] != (DBIInspection{}) {
		t.Fatal("historical unused slot is not zero")
	}
	for i, row := range inspection.DBIs[:8] {
		wantEntries := uint64(0)
		if i == 0 {
			wantEntries = 2
		}
		if row.DBI != wantDBIs[i] || row.Entries != wantEntries || row.PageSize != cfg.PageSize {
			t.Fatalf("Inspection provenance drifted: row %d %+v", i, row)
		}
	}
	mustEnvironment(t, store.Close())
	assertReadSurfaceOwnershipAST(t)
}

func TestReadSurfaceOwnershipAST(t *testing.T) { assertReadSurfaceOwnershipAST(t) }

func assertReadSurfaceOwnershipAST(t *testing.T) {
	t.Helper()
	source, err := os.ReadFile("mdbx_cgo.go")
	mustEnvironment(t, err)
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "mdbx_cgo.go", source, 0)
	mustEnvironment(t, err)
	functions := map[string]*ast.FuncDecl{}
	for _, declaration := range file.Decls {
		if fn, ok := declaration.(*ast.FuncDecl); ok {
			functions[fn.Name.Name] = fn
		}
	}
	body := func(name string) string {
		fn := functions[name]
		if fn == nil {
			t.Fatalf("exclusive observation ownership drifted: missing %s", name)
		}
		return string(source[fset.Position(fn.Body.Lbrace).Offset:fset.Position(fn.Body.Rbrace).Offset])
	}
	requireOrder := func(name, diagnostic string, parts ...string) {
		t.Helper()
		text, position := body(name), -1
		for _, part := range parts {
			start := position + 1
			relative := strings.Index(text[start:], part)
			if relative < 0 {
				t.Fatalf("%s: %s at %q", diagnostic, name, part)
			}
			position = start + relative
		}
	}
	for _, name := range []string{"viewWithStartupCompletion", "Inspect"} {
		text := body(name)
		if strings.Count(text, "s.operations.TryLock()") != 1 || strings.Count(text, "defer s.operations.Unlock()") != 1 || strings.Count(text, "s.operations.Unlock()") != 1 || strings.Contains(text, ".RLock(") || strings.Contains(text, ".TryRLock(") || strings.Contains(text, "go func") {
			t.Fatalf("exclusive observation ownership drifted: %s", name)
		}
		requireOrder(name, "exclusive observation ownership drifted", "s.operations.TryLock()", "defer s.operations.Unlock()", "s.observationStateError", "C.rubin_mdbx_txn_begin")
		if strings.Count(text, "s.failedReadBegin(begun.txn, beginErr)") != 1 || strings.Count(text, "s.abortReadLocked") != 1 || strings.Index(text, "s.failedReadBegin(begun.txn, beginErr)") > strings.Index(text, "s.abortReadLocked") {
			t.Fatalf("ambiguous txn ownership drifted: %s", name)
		}
	}
	requireOrder("viewWithStartupCompletion", "panic cleanup/order drifted", "reader.active.Store(true)", "reader.expire()", "readPrimary", "s.abortReadLocked", "s.observeServingReadV1(observed, true)", "s.canonicalOwnerVerified = true")
	requireOrder("viewWithStartupCompletion", "serving native-opening deadline drifted", "servingOpeningV1(observed)", "C.rubin_mdbx_txn_begin", "reader.active.Store(true)", "callback(reader)")
	if strings.Count(body("View"), "s.viewWithStartupCompletion(") != 1 || strings.Count(body("StartupVerifyCanonicalV1"), "s.viewWithStartupCompletion(") != 1 || strings.Count(string(source), "s.viewWithStartupCompletion(") != 2 {
		t.Fatal("shared readonly lifecycle caller ownership drifted")
	}
	requireOrder("viewWithStartupCompletion", "startup normal completion drifted", "completion, err = callback(reader)", "returned = true")
	if !strings.Contains(body("startupPublicationAllowed"), "startup && returned && completion == StartupCanonicalActiveAndReplayCompleteV1 && final == nil && recorded == nil && state == storeOPEN") || !strings.Contains(body("viewWithStartupCompletion"), "startupPublicationAllowed(startup, returned, completion, err, reader.failure, s.state)") || strings.Count(body("viewWithStartupCompletion"), "s.canonicalOwnerVerified =") != 1 {
		t.Fatal("startup finalized publication admission drifted")
	}
	for name, wanted := range map[string]map[string]int{
		"viewWithStartupCompletion": {
			"s.operations.TryLock": 1, "adapterError": 2, "s.operations.Unlock": 1,
			"s.observationStateError": 1, "C.rubin_mdbx_txn_begin": 1,
			"nativePointerResultError": 1, "int": 1, "s.failedReadBegin": 1,
			"newReader": 1, "uint8": 1, "s.format.Load": 1, "uint64": 1, "limitsForPage": 1, "reader.captureLineageV1": 1, "reader.active.Store": 1,
			"<closure>": 1, "reader.expire().retire": 1, "reader.expire": 1,
			"readPrimary": 1, "s.abortReadLocked": 1, "startupPublicationAllowed": 1,
			"s.observeServingReadV1": 2, "servingOpeningV1": 1, "s.notifyServingCompletionV1": 1,
			"callback": 1, "startupCompletionResult": 1,
		},
		"StartupCanonicalNextV1": {
			"r.usable": 2, "prefixPageInputError": 2, "binary.BigEndian.PutUint64": 1,
			"validateStartupCanonicalRequest": 1, "newPrefixPageScan": 1,
			"r.getMu.Lock": 1, "r.getMu.Unlock": 1, "r.startupCanonicalRead": 1,
			"r.active.Store": 1,
		},
		"startupCanonicalRead": {
			"C.rubin_mdbx_get_equal_or_great": 1, "unsafe.Pointer": 3,
			"C.size_t": 1, "len": 1, "runtime.KeepAlive": 1,
			"prefixPageNativeResult": 1, "int": 1, "copyPrefixPageRow": 1,
		},
	} {
		observed := map[string]int{}
		ast.Inspect(functions[name].Body, func(node ast.Node) bool {
			if call, ok := node.(*ast.CallExpr); ok {
				label := "<closure>"
				if _, closure := call.Fun.(*ast.FuncLit); !closure {
					var text strings.Builder
					mustEnvironment(t, format.Node(&text, fset, call.Fun))
					label = text.String()
				}
				observed[label]++
			}
			return true
		})
		if !reflect.DeepEqual(observed, wanted) {
			t.Fatalf("startup helper closure ownership drifted: %s %v", name, observed)
		}
	}
	requireOrder("Get", "post-native Get failure was not recorded", "C.rubin_mdbx_get", "copiedGetResult", "r.failure = err", "r.active.Store(false)", "return result")
	requireOrder("GetOptionalSide", "post-native optional-side failure was not recorded", "C.rubin_mdbx_get", "optionalSideResult", "r.failure = err", "r.active.Store(false)", "return result")
	requireOrder("GetInitial148OptionalSide", "post-native initial148 failure was not recorded", "C.rubin_mdbx_get", "initial148OptionalSideResult", "r.failure = err", "r.active.Store(false)", "return result")
	requireOrder("PrefixPage", "post-native PrefixPage failure was not recorded", "prefixPageRead", "r.failure = err", "r.active.Store(false)", "return page")
	call := func(expr ast.Expr, path ...string) bool {
		for i := len(path) - 1; i > 0; i-- {
			selector, ok := expr.(*ast.SelectorExpr)
			if !ok || selector.Sel.Name != path[i] {
				return false
			}
			expr = selector.X
		}
		identifier, ok := expr.(*ast.Ident)
		return ok && identifier.Name == path[0]
	}
	checkLockedRead := func(name string, nativePath ...string) {
		fn := functions[name]
		if fn == nil {
			t.Fatalf("concurrent read serialization drifted: missing %s", name)
		}
		guards, lock, unlock, native := []int{}, -1, -1, -1
		locks, unlocks := 0, 0
		for i, statement := range fn.Body.List {
			switch statement := statement.(type) {
			case *ast.IfStmt:
				if initial, ok := statement.Init.(*ast.AssignStmt); ok && len(initial.Rhs) == 1 {
					if invocation, ok := initial.Rhs[0].(*ast.CallExpr); ok && call(invocation.Fun, "r", "treeContext") {
						guards = append(guards, i)
					}
				}
				if negation, ok := statement.Cond.(*ast.UnaryExpr); ok && negation.Op == token.NOT {
					if usable, ok := negation.X.(*ast.CallExpr); ok && call(usable.Fun, "r", "usable") {
						guards = append(guards, i)
					}
				}
			case *ast.ExprStmt:
				if invocation, ok := statement.X.(*ast.CallExpr); ok && call(invocation.Fun, "r", "getMu", "Lock") {
					lock, locks = i, locks+1
				}
			case *ast.DeferStmt:
				if call(statement.Call.Fun, "r", "getMu", "Unlock") {
					unlock, unlocks = i, unlocks+1
				}
			case *ast.AssignStmt:
				for _, rhs := range statement.Rhs {
					if invocation, ok := rhs.(*ast.CallExpr); ok && call(invocation.Fun, nativePath...) {
						native = i
					}
				}
			}
		}
		if len(guards) != 2 || locks != 1 || unlocks != 1 || unlock != lock+1 || guards[0] >= lock || guards[1] <= unlock || native <= guards[1] {
			t.Fatalf("concurrent %s serialization drifted", name)
		}
	}
	checkLockedRead("ReadTreeAuthorityV1", "treeAuthorityRead")
	checkLockedRead("ReadTreeRootBindingV1", "treeNativeGet")
	checkLockedRead("ReadTreeEvidenceV1", "treeNativeGet")
	checkLockedRead("Get", "C", "rubin_mdbx_get")
	checkLockedRead("GetOptionalSide", "C", "rubin_mdbx_get")
	checkLockedRead("GetInitial148OptionalSide", "C", "rubin_mdbx_get")
	checkLockedRead("PrefixPage", "r", "prefixPageRead")
	checkLockedRead("StartupCanonicalNextV1", "r", "startupCanonicalRead")
	requireOrder("StartupCanonicalNextV1", "startup pull native failure was not recorded", "startupCanonicalRead", "r.failure = err", "r.active.Store(false)", "return row")
	requireOrder("startupCanonicalRead", "startup pull bound/copy order drifted", "C.rubin_mdbx_get_equal_or_great", "prefixPageNativeResult", "exhausted || row.outside", "copyPrefixPageRow")
	if strings.Count(body("startupCanonicalRead"), "C.rubin_mdbx_get_equal_or_great") != 1 || strings.Contains(body("startupCanonicalRead"), "advancePrefixPageSeek") || strings.Contains(body("startupCanonicalRead"), "for ") {
		t.Fatal("startup pull gained successor lookahead")
	}
	checkLockedRead("CanonicalTipV1", "r", "canonicalTipAcquire")
	requireOrder("canonicalTipAcquire", "post-native endpoint failure was not recorded", "canonicalTipEndpoint", "canonicalTipPoint", "r.failure = err", "r.active.Store(false)", "return nil, err")
	nativeCalls := strings.Count(body("Get"), "C.rubin_mdbx_get") + strings.Count(body("GetOptionalSide"), "C.rubin_mdbx_get") + strings.Count(body("GetInitial148OptionalSide"), "C.rubin_mdbx_get") + strings.Count(body("getSizedValue"), "C.rubin_mdbx_get")
	if nativeCalls != 4 || strings.Count(body("prefixPageRead"), "C.rubin_mdbx_get_equal_or_great") != 1 || strings.Count(body("PrefixPage"), "r.prefixPageRead(") != 1 {
		t.Fatal("concurrent Get serialization drifted")
	}
	if strings.Count(body("ReadRequiredSideLink"), "r.Get(schemaDBIs[6], key)") != 1 || strings.Count(body("ReadStorageAuthorityV1"), "r.Get(schemaDBIs[0], []byte{2})") != 1 || strings.Count(body("ReadRequiredSideLink")+body("ReadStorageAuthorityV1"), "bootstrapFailure(r, ") != 3 || strings.Contains(body("ReadRequiredSideLink")+body("ReadStorageAuthorityV1"), "C.") {
		t.Fatal("selected-side required reads left the recorded Get boundary")
	}
	requireOrder("expire", "expired Reader reached native Get", "r.active.Store(false)", "r.getMu.Lock()", "r.getMu.Unlock()")
	production := string(source)
	const prefixWrapperSignature = "static rubin_mdbx_prefix_result rubin_mdbx_get_equal_or_great"
	prefixWrapperStart := strings.Index(production, prefixWrapperSignature)
	prefixWrapperEnd := -1
	if prefixWrapperStart >= 0 {
		prefixWrapperEnd = strings.Index(production[prefixWrapperStart:], "\n}\n")
	}
	if prefixWrapperStart < 0 || prefixWrapperEnd < 0 {
		t.Fatal("prefix-page native wrapper framing drifted")
	}
	prefixWrapper := production[prefixWrapperStart : prefixWrapperStart+prefixWrapperEnd+2]
	const expectedPrefixWrapper = `static rubin_mdbx_prefix_result rubin_mdbx_get_equal_or_great(const MDBX_txn *txn, MDBX_dbi dbi, const void *seek_bytes, size_t seek_len) {
	MDBX_val key = {(void *)seek_bytes, seek_len}, value = {NULL, 0};
	rubin_mdbx_prefix_result result = {MDBX_EINVAL, NULL, 0, NULL, 0};
	result.rc = mdbx_get_equal_or_great(txn, dbi, &key, &value);
	if (result.rc == MDBX_SUCCESS || result.rc == MDBX_RESULT_TRUE) {
		result.key_bytes = key.iov_base;
		result.key_len = key.iov_len;
		result.value_bytes = value.iov_base;
		result.value_len = value.iov_len;
	}
	return result;
}`
	if prefixWrapper != expectedPrefixWrapper {
		t.Fatal("prefix-page native lower-bound closure drifted")
	}
	if strings.Count(prefixWrapper, "result.rc = mdbx_get_equal_or_great(") != 1 {
		t.Fatal("prefix-page native lower-bound call drifted")
	}
	prefixWrapperParts := []string{
		"MDBX_val key = {(void *)seek_bytes, seek_len}, value = {NULL, 0};",
		"rubin_mdbx_prefix_result result = {MDBX_EINVAL, NULL, 0, NULL, 0};",
		"result.rc = mdbx_get_equal_or_great(txn, dbi, &key, &value);",
		"result.rc == MDBX_SUCCESS || result.rc == MDBX_RESULT_TRUE",
		"result.key_bytes = key.iov_base;", "result.key_len = key.iov_len;",
		"result.value_bytes = value.iov_base;", "result.value_len = value.iov_len;",
	}
	position := -1
	for _, part := range prefixWrapperParts {
		next := strings.Index(prefixWrapper, part)
		if next <= position || strings.Count(prefixWrapper, part) != 1 {
			t.Fatalf("prefix-page native result ABI drifted at %q", part)
		}
		position = next
	}
	for _, forbidden := range []string{"MDBX_cursor", "mdbx_cursor_open", "mdbx_cursor_close", "mdbx_put(", "mdbx_del(", "mdbx_replace(", "mdbx_drop(", "MDBX_TXN_READWRITE"} {
		if strings.Contains(prefixWrapper, forbidden) {
			t.Fatalf("prefix-page native wrapper gained forbidden owner: %s", forbidden)
		}
	}
	if strings.Count(body("copiedGetResultFor"), "C.GoBytes(") != 1 || strings.Count(body("optionalSideResult"), "C.GoBytes(") != 1 || strings.Count(body("initial148OptionalSideResult"), "C.GoBytes(") != 1 || strings.Count(body("copyPrefixPageRow"), "C.GoBytes(") != 2 || strings.Count(production, "C.GoBytes(") != 6 || strings.Contains(body("copiedGetResultFor"), "unsafe.Slice") || strings.Contains(body("optionalSideResult"), "unsafe.Slice") || strings.Contains(body("initial148OptionalSideResult"), "unsafe.Slice") || strings.Count(production, "unsafe.Slice(") != 6 || strings.Count(body("prefixPageNativeKey"), "unsafe.Slice(") != 1 || strings.Count(body("canonicalTipFound"), "unsafe.Slice(") != 1 || strings.Count(body("canonicalTipPoint"), "unsafe.Slice(") != 1 || strings.Count(body("canonicalTipEqual"), "unsafe.Slice(") != 3 {
		t.Fatal("borrowed native bytes accepted")
	}
	requireOrder("canonicalTipFound", "endpoint native envelope order drifted", "int(result.rc)", "canonicalTipResultShape", "unsafe.Slice", "bytes.Compare")
	requireOrder("canonicalTipPoint", "endpoint source qualification order drifted", "len(row.key) != 16", "height > 0xffffffff", "row.image.length != 104", "unsafe.Slice", "validWork", "copy(point.BlockHash")
	requireOrder("canonicalTipEqual", "endpoint candidate envelope order drifted", "canonicalTipEndpoint", "len(row.key) != 16", "row.image.length != 104", "unsafe.Slice")
	requireOrder("copiedGetResultFor", "bound must precede copy", "readerValueBounds", "getResultDecision", "case getResultCopy", "C.GoBytes")
	requireOrder("optionalSideResult", "optional-side bound must precede copy", "rawValueBounds", "getResultDecision", "case getResultInvalidBound", "case getResultCopy", "C.GoBytes")
	requireOrder("initial148OptionalSideResult", "initial148 bound must precede copy", "uint64(Initial148HeaderBytes)", "maximum = Initial148MaxBlockBytes", "getResultDecision", "case getResultInvalidBound", "case getResultCopy", "C.GoBytes")
	requireOrder("prefixPageRead", "PrefixPage bound must precede copy", "prefixPageNativeResult", "prefixPageStop", "copyPrefixPageRow")
	requireOrder("prefixPageNativeRow", "PrefixPage native envelope order drifted", "prefixPageValueShape", "prefixPageNativeKey")
	requireOrder("prefixPageNativeKey", "PrefixPage native key defense drifted", "keyBytes == nil", "keyLength == 0", "keyLength > C.size_t(77)", "unsafe.Slice", "bytes.Compare")
	requireOrder("prefixPageValueShape", "PrefixPage native value defense drifted", "valueLength != 0", "valueBytes == nil", "prefixPageShapeError")
	requireOrder("copyPrefixPageRow", "PrefixPage copy ownership drifted", "C.GoBytes", "C.GoBytes")
	header, headerErr := os.ReadFile("../../../../third_party/libmdbx/mdbx.h")
	mustEnvironment(t, headerErr)
	headerText := string(header)
	if !strings.Contains(headerText, "On success return \\ref MDBX_SUCCESS if key found exactly") || !strings.Contains(headerText, "and \\ref MDBX_RESULT_TRUE otherwise") || !strings.Contains(headerText, "Updates BOTH the key and the data for pointing to the actual key-value") {
		t.Fatal("pinned mdbx_get_equal_or_great result ABI drifted")
	}
	ident := func(expr ast.Expr, name string) bool { value, ok := expr.(*ast.Ident); return ok && value.Name == name }
	zeroInspection := func(expr ast.Expr) bool {
		literal, ok := expr.(*ast.CompositeLit)
		return ok && len(literal.Elts) == 0 && ident(literal.Type, "Inspection")
	}
	render := func(node ast.Node) string {
		var text strings.Builder
		if err := format.Node(&text, fset, node); err != nil {
			t.Fatalf("Inspection provenance drifted: %v", err)
		}
		return text.String()
	}
	literalFields := func(typeName string) map[string]string {
		var matches []*ast.CompositeLit
		ast.Inspect(functions["inspectReadLocked"].Body, func(node ast.Node) bool {
			literal, ok := node.(*ast.CompositeLit)
			if ok && len(literal.Elts) != 0 && ident(literal.Type, typeName) {
				matches = append(matches, literal)
			}
			return true
		})
		if len(matches) != 1 {
			t.Fatalf("Inspection provenance drifted: %s literals=%d", typeName, len(matches))
		}
		fields := make(map[string]string, len(matches[0].Elts))
		for _, element := range matches[0].Elts {
			keyed, ok := element.(*ast.KeyValueExpr)
			if !ok {
				t.Fatalf("Inspection provenance drifted: unkeyed %s field", typeName)
			}
			key, keyedName := keyed.Key.(*ast.Ident)
			if !keyedName {
				t.Fatalf("Inspection provenance drifted: unnamed %s field", typeName)
			}
			_, duplicate := fields[key.Name]
			if duplicate {
				t.Fatalf("Inspection provenance drifted: invalid %s field", typeName)
			}
			fields[key.Name] = render(keyed.Value)
		}
		return fields
	}
	wantInspection := map[string]string{"Config": "s.config", "MapSize": "uint64(info.mi_mapsize)", "FileSize": "uint64(info.mi_dxb_fsize)", "AllocatedSize": "uint64(info.mi_dxb_fallocated)", "MaxReaders": "uint32(info.mi_maxreaders)", "ReaderTableLength": "uint32(info.mi_numreaders)", "RecentTxnID": "uint64(info.mi_recent_txnid)", "LatterReaderTxnID": "uint64(info.mi_latter_reader_txnid)", "UnsyncBytes": "uint64(info.mi_unsync_volume)"}
	wantDBIInspection := map[string]string{"DBI": "dbi", "Entries": "uint64(stat.ms_entries)", "Depth": "uint32(stat.ms_depth)", "BranchPages": "uint64(stat.ms_branch_pages)", "LeafPages": "uint64(stat.ms_leaf_pages)", "OverflowPages": "uint64(stat.ms_overflow_pages)", "PageSize": "uint32(stat.ms_psize)"}
	if !reflect.DeepEqual(literalFields("Inspection"), wantInspection) || !reflect.DeepEqual(literalFields("DBIInspection"), wantDBIInspection) {
		t.Fatal("Inspection provenance drifted: field mapping")
	}
	rootedAt := func(expr ast.Expr, name string) bool {
		for {
			switch node := expr.(type) {
			case *ast.Ident:
				return node.Name == name
			case *ast.SelectorExpr:
				expr = node.X
			case *ast.IndexExpr:
				expr = node.X
			case *ast.ParenExpr:
				expr = node.X
			case *ast.StarExpr:
				expr = node.X
			default:
				return false
			}
		}
	}
	var infoCalls, statCalls []*ast.CallExpr
	var ranges []*ast.RangeStmt
	var currentWrites, inspectionWrites []*ast.AssignStmt
	invalidWrites, infoPointers, statPointers, currentPointers, inspectionPointers := 0, 0, 0, 0, 0
	ast.Inspect(functions["inspectReadLocked"].Body, func(node ast.Node) bool {
		switch node := node.(type) {
		case *ast.CallExpr:
			switch render(node.Fun) {
			case "C.mdbx_env_info_ex":
				infoCalls = append(infoCalls, node)
			case "C.mdbx_dbi_stat":
				statCalls = append(statCalls, node)
			}
		case *ast.RangeStmt:
			ranges = append(ranges, node)
		case *ast.AssignStmt:
			for _, lhs := range node.Lhs {
				if rootedAt(lhs, "inspection") {
					inspectionWrites = append(inspectionWrites, node)
				}
				if rootedAt(lhs, "current") {
					currentWrites = append(currentWrites, node)
				}
				if rootedAt(lhs, "info") || rootedAt(lhs, "stat") {
					invalidWrites++
				}
			}
		case *ast.IncDecStmt:
			if rootedAt(node.X, "inspection") || rootedAt(node.X, "current") || rootedAt(node.X, "info") || rootedAt(node.X, "stat") {
				invalidWrites++
			}
		case *ast.UnaryExpr:
			if node.Op == token.AND {
				if rootedAt(node.X, "info") {
					infoPointers++
				}
				if rootedAt(node.X, "stat") {
					statPointers++
				}
				if rootedAt(node.X, "current") {
					currentPointers++
				}
				if rootedAt(node.X, "inspection") {
					inspectionPointers++
				}
			}
		}
		return true
	})
	if len(infoCalls) != 1 || render(infoCalls[0]) != "C.mdbx_env_info_ex(s.env, txn, &info, C.size_t(unsafe.Sizeof(info)))" || infoPointers != 1 || len(currentWrites) != 1 || render(currentWrites[0]) != "current := uint64(info.mi_geo.current)" || currentPointers != 0 || infoCalls[0].Pos() >= currentWrites[0].Pos() {
		t.Fatal("Inspection provenance drifted: environment producer")
	}
	if len(ranges) != 1 || ranges[0].Tok != token.DEFINE || !ident(ranges[0].Key, "i") || !ident(ranges[0].Value, "dbi") || render(ranges[0].X) != "formatDBIs(uint8(s.format.Load()))" || len(statCalls) != 1 || render(statCalls[0]) != "C.mdbx_dbi_stat(txn, s.dbis[i], &stat, C.size_t(unsafe.Sizeof(stat)))" || statPointers != 1 || statCalls[0].Pos() < ranges[0].Body.Pos() || statCalls[0].End() > ranges[0].Body.End() {
		t.Fatal("Inspection provenance drifted: DBI producer")
	}
	if len(inspectionWrites) != 3 || invalidWrites != 0 {
		t.Fatal("Inspection provenance drifted: unexpected overwrite")
	}
	initial, now, dbiRow := inspectionWrites[0], inspectionWrites[1], inspectionWrites[2]
	if len(initial.Rhs) != 1 || len(dbiRow.Rhs) != 1 {
		t.Fatal("Inspection provenance drifted: consumer shape")
	}
	initialLiteral, initialOK := initial.Rhs[0].(*ast.CompositeLit)
	dbiLiteral, dbiOK := dbiRow.Rhs[0].(*ast.CompositeLit)
	if render(initial.Lhs[0]) != "inspection" || initial.Tok != token.DEFINE || !initialOK || !ident(initialLiteral.Type, "Inspection") || render(now) != "inspection.Config.Now = current" || now.Pos() <= currentWrites[0].Pos() || render(dbiRow.Lhs[0]) != "inspection.DBIs[i]" || dbiRow.Tok != token.ASSIGN || !dbiOK || !ident(dbiLiteral.Type, "DBIInspection") || statCalls[0].Pos() >= dbiRow.Pos() || dbiRow.Pos() < ranges[0].Body.Pos() || dbiRow.End() > ranges[0].Body.End() || inspectionPointers != 0 {
		t.Fatal("Inspection provenance drifted: consumer chain")
	}
	for _, name := range []string{"inspectReadLocked", "Inspect"} {
		successReturns := 0
		ast.Inspect(functions[name].Body, func(node ast.Node) bool {
			result, ok := node.(*ast.ReturnStmt)
			if ok {
				if len(result.Results) != 2 {
					t.Fatal("Inspection provenance drifted")
				} else if ident(result.Results[0], "inspection") && ident(result.Results[1], "nil") {
					successReturns++
				} else if !zeroInspection(result.Results[0]) || ident(result.Results[1], "nil") {
					t.Fatal("Inspection provenance drifted")
				}
			}
			return true
		})
		if successReturns != 1 {
			t.Fatal("Inspection provenance drifted")
		}
	}
	readBodies := body("ReadTreeAuthorityV1") + body("treeAuthorityRead") + body("ReadTreeRootBindingV1") + body("ReadTreeEvidenceV1") + body("treeContext") + body("treeRecord") + body("treeNativeGet") + body("treeRequired") + body("treeEmptyCensus") + body("treeControlRows") + body("treeEvidenceOrigin") + body("treeResolvedEvidence") + body("readerDBI") + body("readerKey") + body("readerValueBounds") + body("treeMetaBounds") + body("validReaderFormat") + body("selectedFormat") + body("copiedGetResult") + body("copiedGetResultFor") + body("View") + body("viewWithStartupCompletion") + body("Get") + body("GetOptionalSide") + body("optionalSideResult") + body("GetInitial148OptionalSide") + body("initial148OptionalSideResult") + body("ReadRequiredSideLink") + body("ReadStorageAuthorityV1") + body("PrefixPage") + body("prefixPageInputError") + body("supportedPrefixPageDBI") + body("validPrefixPagePrefix") + body("validPrefixPageContinuation") + body("prefixPageMinimumBytes") + body("validatePrefixPageRequest") + body("validatePrefixPageLimits") + body("newPrefixPageScan") + body("prefixPageShapeError") + body("prefixPageNativeKey") + body("prefixPageFoundCode") + body("prefixPageValueShape") + body("prefixPageNativeRow") + body("prefixPageStoredRow") + body("prefixPageValueLength") + body("prefixPageNativeResult") + body("prefixPageStop") + body("copyPrefixPageRow") + body("advancePrefixPageSeek") + body("prefixPageRead") + body("Inspect") + body("inspectReadLocked")
	readBodies += body("observeServingReadV1")
	servingSource, err := os.ReadFile("serving_view_cgo.go")
	mustEnvironment(t, err)
	readBodies += updateNativeBody(t, servingSource, "servingOpeningV1")
	for _, forbidden := range []string{"mdbx_cursor", "filepath.", "os.", "MDBX_TXN_READWRITE", "context.", "time.Sleep", "time.After", "retry"} {
		if strings.Contains(readBodies, forbidden) {
			t.Fatalf("read surface gained forbidden path: %s", forbidden)
		}
	}
	fixture, err := os.ReadFile("mdbx_fixture_cgo.go")
	mustEnvironment(t, err)
	if !strings.HasPrefix(string(fixture), "//go:build rubin_mdbx_fixture && cgo") || strings.Contains(production, "rubin_fixture_put") {
		t.Fatal("read surface fixture boundary drifted")
	}
}

func packageTypeProofs(files map[string]*ast.File) map[string]*ast.TypeSpec {
	types := map[string]*ast.TypeSpec{}
	for _, file := range files {
		for _, declaration := range file.Decls {
			general, ok := declaration.(*ast.GenDecl)
			if !ok || general.Tok != token.TYPE {
				continue
			}
			for _, specification := range general.Specs {
				if named, ok := specification.(*ast.TypeSpec); ok {
					types[named.Name.Name] = named
				}
			}
		}
	}
	return types
}

type assignmentTypeProof struct {
	types  map[string]*ast.TypeSpec
	owners map[*ast.TypeSpec]*ast.File
}

func assignmentTypes(files map[string]*ast.File) assignmentTypeProof {
	proof := assignmentTypeProof{types: map[string]*ast.TypeSpec{}, owners: map[*ast.TypeSpec]*ast.File{}}
	for _, file := range files {
		for _, declaration := range file.Decls {
			general, ok := declaration.(*ast.GenDecl)
			if !ok || general.Tok != token.TYPE {
				continue
			}
			for _, specification := range general.Specs {
				named := specification.(*ast.TypeSpec)
				if _, duplicate := proof.types[named.Name.Name]; duplicate {
					proof.types[named.Name.Name] = nil
					continue
				}
				proof.types[named.Name.Name], proof.owners[named] = named, file
			}
		}
	}
	return proof
}

func (proof assignmentTypeProof) declaration(name *ast.Ident) (*ast.TypeSpec, *ast.File) {
	declaration := proof.types[name.Name]
	if declaration == nil || declaration.TypeParams != nil {
		return nil, nil
	}
	if name.Obj != nil && name.Obj.Decl != declaration {
		return nil, nil
	}
	return declaration, proof.owners[declaration]
}

func (proof assignmentTypeProof) aggregate(expression ast.Expr, seen map[*ast.TypeSpec]bool) (*ast.StructType, *ast.File) {
	name, ok := ast.Unparen(expression).(*ast.Ident)
	if !ok {
		return nil, nil
	}
	declaration, owner := proof.declaration(name)
	if declaration == nil || seen[declaration] {
		return nil, nil
	}
	seen[declaration] = true
	if shape, ok := ast.Unparen(declaration.Type).(*ast.StructType); ok {
		return shape, owner
	}
	return proof.aggregate(declaration.Type, seen)
}

func (proof assignmentTypeProof) imported(expression *ast.SelectorExpr, owner *ast.File) bool {
	qualifier, ok := ast.Unparen(expression.X).(*ast.Ident)
	if !ok || owner == nil || qualifier.Obj != nil || qualifier.Name == "_" {
		return false
	}
	if _, shadowed := proof.types[qualifier.Name]; shadowed {
		return false
	}
	matches := 0
	for _, imported := range owner.Imports {
		if assignmentImportName(imported) == qualifier.Name {
			matches++
		}
	}
	return matches == 1
}

func assignmentImportName(imported *ast.ImportSpec) string {
	if imported.Name != nil {
		return imported.Name.Name
	}
	return filepath.Base(importPath(imported))
}

// importPath decodes the path of an import in either quote form, or returns the empty path for an invalid one.
func importPath(imported *ast.ImportSpec) string {
	path, err := strconv.Unquote(imported.Path.Value)
	if err != nil {
		return ""
	}
	return path
}

func (proof assignmentTypeProof) copiedValue(expression ast.Expr, owner *ast.File, seen map[*ast.TypeSpec]bool) bool {
	switch value := ast.Unparen(expression).(type) {
	case *ast.Ident:
		return proof.copiedNamed(value, seen)
	case *ast.StructType:
		return proof.copiedFields(value, owner, seen)
	case *ast.ArrayType:
		return proof.copiedValue(value.Elt, owner, seen)
	case *ast.StarExpr:
		// Copying a declared pointer field does not write its pointee.
		shape, _ := proof.aggregate(value.X, map[*ast.TypeSpec]bool{})
		return shape != nil || proof.copiedValue(value.X, owner, seen)
	case *ast.SelectorExpr:
		return proof.imported(value, owner)
	}
	return false
}

func (proof assignmentTypeProof) copiedFields(shape *ast.StructType, owner *ast.File, seen map[*ast.TypeSpec]bool) bool {
	names := map[string]bool{}
	for _, field := range shape.Fields.List {
		if !assignmentFieldNames(field, names) || !proof.copiedValue(field.Type, owner, seen) {
			return false
		}
	}
	return true
}

func assignmentFieldNames(field *ast.Field, seen map[string]bool) bool {
	names := field.Names
	if len(names) == 0 {
		expression := ast.Unparen(field.Type)
		if pointer, ok := expression.(*ast.StarExpr); ok {
			expression = ast.Unparen(pointer.X)
		}
		if selected, ok := expression.(*ast.SelectorExpr); ok {
			expression = selected.Sel
		}
		name, ok := expression.(*ast.Ident)
		if !ok {
			return false
		}
		names = []*ast.Ident{name}
	}
	for _, name := range names {
		if name.Name != "_" && seen[name.Name] {
			return false
		}
		seen[name.Name] = true
	}
	return true
}

func (proof assignmentTypeProof) copiedNamed(value *ast.Ident, seen map[*ast.TypeSpec]bool) bool {
	declaration, owner := proof.declaration(value)
	if declaration == nil {
		return provenScalarOrSequence(proof.types, value, map[*ast.TypeSpec]bool{})
	}
	if value.Name == "Store" || value.Name == "Reader" || seen[declaration] {
		return false
	}
	if _, pointerAlias := ast.Unparen(declaration.Type).(*ast.StarExpr); pointerAlias {
		return false
	}
	seen[declaration] = true
	defer delete(seen, declaration)
	return proof.copiedValue(declaration.Type, owner, seen)
}

func (proof assignmentTypeProof) target(fn *ast.FuncDecl, expression ast.Expr) ast.Expr {
	if name, ok := ast.Unparen(expression).(*ast.Ident); ok {
		declared, _ := directFunctionBinding(fn, name)
		return declared
	}
	selected, ok := ast.Unparen(expression).(*ast.SelectorExpr)
	if !ok {
		return nil
	}
	name, ok := ast.Unparen(selected.X).(*ast.Ident)
	if !ok {
		return nil
	}
	declared, bound := directFunctionBinding(fn, name)
	pointer, ok := ast.Unparen(declared).(*ast.StarExpr)
	if !bound || !ok {
		return nil
	}
	shape, _ := proof.aggregate(pointer.X, map[*ast.TypeSpec]bool{})
	if shape == nil {
		return nil
	}
	return assignmentField(shape, selected.Sel.Name)
}

func assignmentField(shape *ast.StructType, name string) ast.Expr {
	var target ast.Expr
	for _, field := range shape.Fields.List {
		for _, candidate := range field.Names {
			if candidate.Name == name {
				if target != nil {
					return nil
				}
				target = field.Type
			}
		}
	}
	return target
}

func protectedWholePointerWrite(proof assignmentTypeProof, fn *ast.FuncDecl, lhs ast.Expr) bool {
	dereference, ok := ast.Unparen(lhs).(*ast.StarExpr)
	if !ok {
		return false
	}
	declared := proof.target(fn, dereference.X)
	pointer, ok := ast.Unparen(declared).(*ast.StarExpr)
	if !ok {
		return true
	}
	if provenScalarOrSequence(proof.types, pointer.X, map[*ast.TypeSpec]bool{}) {
		return false
	}
	shape, owner := proof.aggregate(pointer.X, map[*ast.TypeSpec]bool{})
	return shape == nil || !proof.copiedValue(pointer.X, owner, map[*ast.TypeSpec]bool{})
}

// protectedReach reports whether target selects one of fields or reaches into one by selector, index or slice.
func protectedReach(target ast.Expr, fields ...string) bool {
	for {
		switch value := target.(type) {
		case *ast.ParenExpr:
			target = value.X
		case *ast.IndexExpr:
			target = value.X
		case *ast.SliceExpr:
			target = value.X
		case *ast.SelectorExpr:
			if slices.Contains(fields, value.Sel.Name) {
				return true
			}
			target = value.X
		default:
			return false
		}
	}
}

// protectedField reports whether target has the name of a protected Store or Reader field or is a part of such a field. It
// knows a field by its name alone, so a field of the same name in a copy or in another struct counts too.
func protectedField(target ast.Expr) bool {
	return protectedReach(target, "state", "config", "dbis", "terminalTruth", "canonicalOwnerVerified", "ownerVerified", "format", "databaseID", "treeConfig")
}

// protectedAddress reports whether node takes the address of a protected field or of a part of one.
func protectedAddress(node ast.Node) bool {
	address, ok := node.(*ast.UnaryExpr)
	return ok && address.Op == token.AND && protectedField(address.X)
}

// packageNames lists the names that files declare at package level, methods excluded.
func packageNames(files map[string]*ast.File) map[string]bool {
	names := map[string]bool{}
	for _, file := range files {
		for _, declaration := range file.Decls {
			switch value := declaration.(type) {
			case *ast.FuncDecl:
				names[value.Name.Name] = names[value.Name.Name] || value.Recv == nil
			case *ast.GenDecl:
				specificationNames(names, value.Specs)
			}
		}
	}
	return names
}

func specificationNames(names map[string]bool, specifications []ast.Spec) {
	for _, specification := range specifications {
		switch value := specification.(type) {
		case *ast.TypeSpec:
			names[value.Name.Name] = true
		case *ast.ValueSpec:
			for _, name := range value.Names {
				names[name.Name] = true
			}
		}
	}
}

// readOperands returns the operands that node only reads: arguments of a reading call, an element, the operand of a range
// clause that assigns no protected field, and a value assigned to the blank name.
func readOperands(types map[string]*ast.TypeSpec, file *ast.File, declared map[string]bool, node ast.Node) []ast.Expr {
	switch value := node.(type) {
	case *ast.CallExpr:
		return readArguments(types, file, declared, value)
	case *ast.IndexExpr:
		return []ast.Expr{value}
	case *ast.RangeStmt:
		if !protectedField(value.Key) && !protectedField(value.Value) {
			return []ast.Expr{value.X}
		}
	case *ast.AssignStmt:
		return blankValues(value.Lhs, value.Rhs)
	case *ast.ValueSpec:
		return blankValues(value.Names, value.Values)
	}
	return nil
}

// blankValues returns the values that go to the blank name one by one.
func blankValues[N ast.Expr](names []N, values []ast.Expr) []ast.Expr {
	if len(names) != len(values) {
		return nil
	}
	var blank []ast.Expr
	for i, value := range values {
		if name, ok := ast.Expr(names[i]).(*ast.Ident); ok && name.Name == "_" {
			blank = append(blank, value)
		}
	}
	return blank
}

// readArguments returns the arguments of call that it only reads: those of len, cap, string and of Equal, Compare and Clone of
// bytes, the source of copy and of append with an ellipsis, and the operand of a conversion to an array, which copies the
// elements. A hidden builtin or package name has none.
func readArguments(types map[string]*ast.TypeSpec, file *ast.File, declared map[string]bool, call *ast.CallExpr) []ast.Expr {
	if arrayType(types, call.Fun) {
		return call.Args
	}
	switch function := ast.Unparen(call.Fun).(type) {
	case *ast.Ident:
		if function.Obj == nil && !declared[function.Name] {
			return builtinReads(function.Name, call)
		}
	case *ast.SelectorExpr:
		if slices.Contains([]string{"Equal", "Compare", "Clone"}, function.Sel.Name) && importedPackage(file, function.X, "bytes") {
			return call.Args
		}
	}
	return nil
}

// arrayType reports whether expression is an array type or a type name for one. A slice and a pointer to an array are none.
func arrayType(types map[string]*ast.TypeSpec, expression ast.Expr) bool {
	current := scopedType{expression: expression}
	for range 1000 {
		current.expression = ast.Unparen(current.expression)
		switch value := current.expression.(type) {
		case *ast.ArrayType:
			return value.Len != nil
		case *ast.StarExpr, nil:
			return false
		}
		current = typeStep(types, current)
	}
	return false
}

func builtinReads(name string, call *ast.CallExpr) []ast.Expr {
	switch {
	case name == "len" || name == "cap" || name == "string":
		return call.Args
	case name == "copy" && len(call.Args) == 2, name == "append" && call.Ellipsis.IsValid():
		return call.Args[1:]
	}
	return nil
}

// importedPackage reports whether expression names the import of the package path in file.
func importedPackage(file *ast.File, expression ast.Expr, path string) bool {
	name, ok := ast.Unparen(expression).(*ast.Ident)
	return ok && name.Obj == nil && slices.ContainsFunc(file.Imports, func(imported *ast.ImportSpec) bool {
		return importPath(imported) == path && assignmentImportName(imported) == name.Name
	})
}

// writeTargets returns the expressions of node through which a write can follow: assigned, incremented and addressed ones and
// the operands of a selector and of a slice, which can take an address.
func writeTargets(node ast.Node) []ast.Expr {
	switch value := node.(type) {
	case *ast.AssignStmt:
		return value.Lhs
	case *ast.RangeStmt:
		return []ast.Expr{value.Key, value.Value}
	case *ast.IncDecStmt:
		return []ast.Expr{value.X}
	case *ast.UnaryExpr:
		if value.Op == token.AND {
			return []ast.Expr{value.X}
		}
	case *ast.SelectorExpr:
		return []ast.Expr{value.X}
	case *ast.SliceExpr:
		return []ast.Expr{value.X}
	}
	return nil
}

// markElements marks the index expressions that target reaches through.
func markElements(marked map[ast.Node]bool, target ast.Expr) {
	for {
		switch value := target.(type) {
		case *ast.ParenExpr:
			target = value.X
		case *ast.SelectorExpr:
			target = value.X
		case *ast.SliceExpr:
			target = value.X
		case *ast.IndexExpr:
			marked[value] = true
			target = value.X
		default:
			return
		}
	}
}

// readSlices marks the slice expressions in file that are read operands or whose element is one, with the slices that they
// slice again. An element that is a write target is no read.
func readSlices(types map[string]*ast.TypeSpec, file *ast.File, declared map[string]bool) map[ast.Node]bool {
	reads, written := map[ast.Node]bool{}, map[ast.Node]bool{}
	var operands []ast.Expr
	ast.Inspect(file, func(node ast.Node) bool {
		operands = append(operands, readOperands(types, file, declared, node)...)
		for _, target := range writeTargets(node) {
			markElements(written, target)
		}
		return true
	})
	for _, operand := range operands {
		operand = ast.Unparen(operand)
		if element, ok := operand.(*ast.IndexExpr); ok && !written[element] {
			operand = ast.Unparen(element.X)
		}
		slice, sliced := operand.(*ast.SliceExpr)
		for sliced {
			reads[slice] = true
			slice, sliced = ast.Unparen(slice.X).(*ast.SliceExpr)
		}
	}
	return reads
}

// formatMutator reports whether node selects a method of atomic.Uint32 that changes the value, on a field named format. A call
// and a method value both select it; Load does not count.
func formatMutator(node ast.Node) bool {
	selected, ok := node.(*ast.SelectorExpr)
	if !ok || !slices.Contains([]string{"Store", "Swap", "CompareAndSwap", "Add", "And", "Or"}, selected.Sel.Name) {
		return false
	}
	owner, ok := ast.Unparen(selected.X).(*ast.SelectorExpr)
	return ok && owner.Sel.Name == "format"
}

// protectedSlice reports whether node slices a protected field outside reads. An assignment, a return, the destination of a
// copy and an argument of another call count, because a write through the slice can follow.
func protectedSlice(reads map[ast.Node]bool, node ast.Node) bool {
	slice, ok := node.(*ast.SliceExpr)
	return ok && !reads[slice] && protectedField(slice.X)
}

// protectedSlices lists filename:declaration:text for the slices of protected fields in file that are no read, in source order.
// Reads are the operands of len, cap, string, bytes.Equal, bytes.Compare and bytes.Clone, the source of copy and of append with
// an ellipsis, the operand of a conversion to an array, a range operand, a value for the blank name and an element that is no
// write target.
func protectedSlices(types map[string]*ast.TypeSpec, fset *token.FileSet, filename string, file *ast.File, source []byte, declared map[string]bool) []string {
	var found []string
	reads := readSlices(types, file, declared)
	visitDeclarations(file, func(fn *ast.FuncDecl, node ast.Node) {
		if protectedSlice(reads, node) {
			found = append(found, filename+":"+fn.Name.Name+":"+string(source[fset.Position(node.Pos()).Offset:fset.Position(node.End()).Offset]))
		}
	})
	return found
}

// boundType returns the declaration that a type name is bound to: the one resolved in its file, a local one first, else the
// package type of that name. A name bound to anything but a type has none.
func boundType(types map[string]*ast.TypeSpec, name *ast.Ident) *ast.TypeSpec {
	if name.Obj == nil {
		return types[name.Name]
	}
	spec, ok := name.Obj.Decl.(*ast.TypeSpec)
	if !ok {
		return nil
	}
	return spec
}

// typeParameter identifies a type parameter by the field that declares it and by its name, as one field can declare several.
type typeParameter struct {
	declaration any
	name        string
}

func parameterOf(name *ast.Ident) typeParameter {
	if name.Obj == nil {
		return typeParameter{}
	}
	return typeParameter{name.Obj.Decl, name.Name}
}

// scopedType is a type expression with the arguments of the generic instance around it. An argument keeps the scope in which
// its instance is written, so instances of one generic type do not share arguments.
type scopedType struct {
	expression ast.Expr
	arguments  map[typeParameter]scopedType
}

// instance returns the generic type that expression names, scoped to arguments written in the scope of outer.
func (outer scopedType) instance(types map[string]*ast.TypeSpec, expression ast.Expr, arguments ...ast.Expr) scopedType {
	inner := scopedType{expression, map[typeParameter]scopedType{}}
	name, ok := ast.Unparen(expression).(*ast.Ident)
	if !ok {
		return inner
	}
	spec := boundType(types, name)
	if spec == nil || spec.TypeParams == nil {
		return inner
	}
	for _, field := range spec.TypeParams.List {
		for _, parameter := range field.Names {
			if len(arguments) != 0 {
				inner.arguments[parameterOf(parameter)] = scopedType{arguments[0], outer.arguments}
				arguments = arguments[1:]
			}
		}
	}
	return inner
}

// typeStep returns the type one step behind current: the target of a pointer, the generic type of an instance, the argument of a
// type parameter or the type of a declaration. A type that has none gives no expression.
func typeStep(types map[string]*ast.TypeSpec, current scopedType) scopedType {
	switch value := current.expression.(type) {
	case *ast.StarExpr:
		return scopedType{value.X, current.arguments}
	case *ast.IndexExpr:
		return current.instance(types, value.X, value.Index)
	case *ast.IndexListExpr:
		return current.instance(types, value.X, value.Indices...)
	case *ast.Ident:
		if argument, ok := current.arguments[parameterOf(value)]; ok {
			return argument
		}
		if spec := boundType(types, value); spec != nil {
			return scopedType{spec.Type, current.arguments}
		}
	}
	return scopedType{}
}

// typeShape follows type names, instances, parentheses and pointers to the package type Store or Reader, which it names, or to a
// type that is no declared name. A cycle ends after more steps than a declared chain has.
func typeShape(types map[string]*ast.TypeSpec, current scopedType) (scopedType, string) {
	for range 1000 {
		current.expression = ast.Unparen(current.expression)
		name, ok := current.expression.(*ast.Ident)
		if ok && slices.Contains([]string{"Store", "Reader"}, name.Name) && boundType(types, name) == types[name.Name] {
			return current, name.Name
		}
		next := typeStep(types, current)
		if next.expression == nil {
			return current, ""
		}
		current = next
	}
	return current, ""
}

// unsafePointers marks the expressions in files that name the type unsafe.Pointer through the imports of their file.
func unsafePointers(files map[string]*ast.File) map[ast.Expr]bool {
	marked := map[ast.Expr]bool{}
	for _, file := range files {
		ast.Inspect(file, func(node ast.Node) bool {
			selected, ok := node.(*ast.SelectorExpr)
			if ok && selected.Sel.Name == "Pointer" && importedPackage(file, selected.X, "unsafe") {
				marked[selected] = true
			}
			return true
		})
	}
	return marked
}

// unsafeConversion reports whether a conversion function is in pointers or a type name for one of them.
func unsafeConversion(types map[string]*ast.TypeSpec, pointers map[ast.Expr]bool, function ast.Expr) bool {
	if _, pointer := ast.Unparen(function).(*ast.StarExpr); pointer {
		return false
	}
	shape, _ := typeShape(types, scopedType{expression: function})
	return pointers[shape.expression]
}

// unprovenPointer reports whether a declared parameter type is, through type names too, a pointer to anything but a proved
// scalar or sequence. A type parameter and an instance of a generic type are unproven.
func unprovenPointer(types map[string]*ast.TypeSpec, declared ast.Expr) bool {
	seen := map[*ast.TypeSpec]bool{}
	for {
		switch value := ast.Unparen(declared).(type) {
		case *ast.StarExpr:
			return !provenScalarOrSequence(types, value.X, map[*ast.TypeSpec]bool{})
		case *ast.IndexExpr, *ast.IndexListExpr:
			return true
		case *ast.Ident:
			spec := boundType(types, value)
			if spec == nil || seen[spec] {
				return spec != nil || value.Obj != nil
			}
			seen[spec] = true
			declared = spec.Type
		default:
			return false
		}
	}
}

// pointerEscape reports whether node converts a name to unsafe.Pointer that is no parameter or an unproven pointer. A whole
// Store pointer that escapes to an unsafe or C wrapper hides a permission write.
func pointerEscape(types map[string]*ast.TypeSpec, pointers map[ast.Expr]bool, fn *ast.FuncDecl, node ast.Node) bool {
	call, ok := node.(*ast.CallExpr)
	if !ok || len(call.Args) != 1 || !unsafeConversion(types, pointers, call.Fun) {
		return false
	}
	name, named := ast.Unparen(call.Args[0]).(*ast.Ident)
	if !named {
		return false
	}
	declared, found := directFunctionBinding(fn, name)
	return !found || unprovenPointer(types, declared)
}

// compositeOmitted records in omitted the key and element types of literal for its inner literals written without a type.
func compositeOmitted(omitted map[*ast.CompositeLit]scopedType, literal *ast.CompositeLit, shape scopedType) {
	var key, element ast.Expr
	switch value := shape.expression.(type) {
	case *ast.ArrayType:
		element = value.Elt
	case *ast.MapType:
		key, element = value.Key, value.Value
	}
	note := func(expression, typ ast.Expr) {
		if inner, ok := expression.(*ast.CompositeLit); ok && inner.Type == nil {
			omitted[inner] = scopedType{typ, shape.arguments}
		}
	}
	for _, value := range literal.Elts {
		if pair, keyed := value.(*ast.KeyValueExpr); keyed {
			note(pair.Key, key)
			value = pair.Value
		}
		note(value, element)
	}
}

// protectedComposites lists Store or Reader for the composite literals of that type with elements, in source order,
// including a literal whose type the source omits inside another one.
func protectedComposites(types map[string]*ast.TypeSpec, file *ast.File) []string {
	var found []string
	omitted := map[*ast.CompositeLit]scopedType{}
	ast.Inspect(file, func(node ast.Node) bool {
		literal, ok := node.(*ast.CompositeLit)
		if !ok || len(literal.Elts) == 0 {
			return true
		}
		shape := scopedType{expression: literal.Type}
		if literal.Type == nil {
			shape = omitted[literal]
		}
		shape, protected := typeShape(types, shape)
		if protected != "" {
			found = append(found, protected)
		}
		compositeOmitted(omitted, literal, shape)
		return true
	})
	return found
}

// protectedStoreWrite reports whether node, an assignment, a range clause or an increment, writes a protected Store or
// Reader field, a part of one, or a whole protected object through a pointer. Parentheses around the target change nothing.
func protectedStoreWrite(proof assignmentTypeProof, fn *ast.FuncDecl, node ast.Node) bool {
	var targets []ast.Expr
	switch value := node.(type) {
	case *ast.AssignStmt:
		targets = value.Lhs
	case *ast.RangeStmt:
		targets = []ast.Expr{value.Key, value.Value}
	case *ast.IncDecStmt:
		return protectedField(value.X)
	}
	return slices.ContainsFunc(targets, func(target ast.Expr) bool {
		return protectedWholePointerWrite(proof, fn, target) || protectedField(target)
	})
}

// visitDeclarations walks the top-level declarations of file in source order. A declaration that is no function is visited
// under a function named package. A function literal in it is visited with its own parameters and those around it.
func visitDeclarations(file *ast.File, visit func(fn *ast.FuncDecl, node ast.Node)) {
	for _, declaration := range file.Decls {
		fn, ok := declaration.(*ast.FuncDecl)
		if !ok {
			visitPackageNode(declaration, nil, visit)
			continue
		}
		ast.Inspect(declaration, func(node ast.Node) bool {
			visit(fn, node)
			return true
		})
	}
}

// visitPackageNode walks root under a function named package with params and enters an inner function literal with its own added.
func visitPackageNode(root ast.Node, params []*ast.Field, visit func(fn *ast.FuncDecl, node ast.Node)) {
	fn := &ast.FuncDecl{Name: ast.NewIdent("package"), Type: &ast.FuncType{Params: &ast.FieldList{List: params}}}
	ast.Inspect(root, func(node ast.Node) bool {
		literal, ok := node.(*ast.FuncLit)
		if ok && node != root {
			visitPackageNode(literal, slices.Concat(params, literal.Type.Params.List), visit)
			return false
		}
		visit(fn, node)
		return true
	})
}

// treeEntryUses lists file:declaration:name for the identifiers of the shared tree entry, its locked owner, the initialization
// publisher, its locked and funded steps, its call type, the methods that build its plan and the exact-empty binding, outside
// a function's own name. Calls, method values, literals, type names and captured references count alike. The match goes by
// name alone, so a use of another declaration of the same name is listed too.
func treeEntryUses(filename string, file *ast.File) []string {
	var uses []string
	visitDeclarations(file, func(fn *ast.FuncDecl, node ast.Node) {
		name, ok := node.(*ast.Ident)
		if ok && name.Pos() != fn.Name.Pos() && slices.Contains([]string{"treeEntryGateV1", "treeEntryLockedV1", "InitializeTreePairV1", "initializeTreePairLockedV1", "treeInitialFundedV1", "treeInitialCallV1", "planV1", "operationV1", "exactEmpty"}, name.Name) {
			uses = append(uses, filename+":"+fn.Name.Name+":"+name.Name)
		}
	})
	return uses
}

// planHandovers counts the calls of treeEntryLockedV1 in treeInitialFundedV1 whose plan argument is directly the method value
// planV1 of the call parameter.
func planHandovers(file *ast.File) int {
	count := 0
	visitDeclarations(file, func(fn *ast.FuncDecl, node ast.Node) {
		call, ok := node.(*ast.CallExpr)
		if !ok || fn.Name.Name != "treeInitialFundedV1" || len(call.Args) != 2 {
			return
		}
		if selectedOperand(call.Fun, "treeEntryLockedV1") != nil && initialCall(fn, selectedOperand(call.Args[1], "planV1")) {
			count++
		}
	})
	return count
}

// selectedOperand returns the operand of a selector of name, or nil for any other expression.
func selectedOperand(expression ast.Expr, name string) ast.Expr {
	selector, ok := ast.Unparen(expression).(*ast.SelectorExpr)
	if !ok || selector.Sel.Name != name {
		return nil
	}
	return selector.X
}

// initialCall reports whether expression is a parameter of fn of type *treeInitialCallV1.
func initialCall(fn *ast.FuncDecl, expression ast.Expr) bool {
	name, ok := ast.Unparen(expression).(*ast.Ident)
	if !ok {
		return false
	}
	declared, _ := directFunctionBinding(fn, name)
	pointer, ok := ast.Unparen(declared).(*ast.StarExpr)
	if !ok {
		return false
	}
	typ, ok := pointer.X.(*ast.Ident)
	return ok && typ.Name == "treeInitialCallV1"
}

func directFunctionBinding(fn *ast.FuncDecl, name *ast.Ident) (ast.Expr, bool) {
	if name.Obj == nil {
		return nil, false
	}
	for _, fields := range []*ast.FieldList{fn.Recv, fn.Type.Params} {
		if fields == nil {
			continue
		}
		for _, field := range fields.List {
			for _, candidate := range field.Names {
				if candidate.Obj == name.Obj {
					return field.Type, true
				}
			}
		}
	}
	return nil, false
}

func provenScalarOrSequence(types map[string]*ast.TypeSpec, expression ast.Expr, seen map[*ast.TypeSpec]bool) bool {
	switch value := ast.Unparen(expression).(type) {
	case *ast.ArrayType:
		return provenScalarOrSequence(types, value.Elt, seen)
	case *ast.Ident:
		if value.Obj != nil {
			declaration, ok := value.Obj.Decl.(*ast.TypeSpec)
			bound, declared := types[value.Name]
			if !ok || !declared || bound != declaration || seen[declaration] {
				return false
			}
			seen[declaration] = true
			return provenScalarOrSequence(types, declaration.Type, seen)
		}
		if _, shadowed := types[value.Name]; shadowed {
			return false
		}
		switch value.Name {
		case "bool", "byte", "complex64", "complex128", "float32", "float64", "int", "int8", "int16", "int32", "int64", "rune", "string", "uint", "uint8", "uint16", "uint32", "uint64", "uintptr":
			return true
		}
	}
	return false
}

// TestNoPackageLocalEnvironmentEntrypointCaller pins native and metadata-write ownership.
func TestNoPackageLocalEnvironmentEntrypointCaller(t *testing.T) {
	require := func(ok bool, format string, args ...any) {
		t.Helper()
		if !ok {
			t.Fatalf(format, args...)
		}
	}
	context := build.Default
	context.CgoEnabled = true
	pkg, err := context.ImportDir(".", 0)
	if err != nil {
		t.Fatal(err)
	}
	names := append(append([]string{}, pkg.GoFiles...), pkg.CgoFiles...)
	sort.Strings(names)
	fset := token.NewFileSet()
	files, sources := make(map[string]*ast.File, len(names)), make(map[string][]byte, len(names))
	var ordinarySource strings.Builder
	for _, name := range names {
		source, readErr := os.ReadFile(name)
		require(readErr == nil, "%v", readErr)
		file, parseErr := parser.ParseFile(fset, name, source, 0)
		require(parseErr == nil, "%v", parseErr)
		files[name], sources[name] = file, source
		ordinarySource.Write(source)
	}
	typeProofs, unsafeNames := packageTypeProofs(files), unsafePointers(files)
	assignmentProofs := assignmentTypes(files)
	require(files["obsolete_raw_cgo.go"] != nil, "ordinary build omitted obsolete raw source")
	file, source := files["mdbx_cgo.go"], sources["mdbx_cgo.go"]
	require(file != nil, "ordinary build omitted mdbx_cgo.go")
	allowed := map[token.Pos]bool{}
	decls := map[string][]*ast.FuncDecl{}
	functions := map[string]*ast.FuncDecl{}
	for _, parsed := range files {
		for _, declaration := range parsed.Decls {
			if fn, ok := declaration.(*ast.FuncDecl); ok {
				if parsed == file {
					functions[fn.Name.Name] = fn
				}
				if fn.Recv == nil && (fn.Name.Name == "Create" || fn.Name.Name == "Open" || fn.Name.Name == "CreateTreeV1" || fn.Name.Name == "OpenTreeV1") {
					allowed[fn.Name.Pos()] = true
					decls[fn.Name.Name] = append(decls[fn.Name.Name], fn)
				}
			}
		}
	}
	require(len(decls["Create"]) == 1 && len(decls["Open"]) == 1 && len(decls["CreateTreeV1"]) == 1 && len(decls["OpenTreeV1"]) == 1, "entrypoint declarations Create/Open=%d/%d, want 1/1", len(decls["Create"]), len(decls["Open"]))
	for _, parsed := range files {
		ast.Inspect(parsed, func(node ast.Node) bool {
			if ident, ok := node.(*ast.Ident); ok && (ident.Name == "Create" || ident.Name == "Open" || ident.Name == "CreateTreeV1" || ident.Name == "OpenTreeV1") && !allowed[ident.Pos()] {
				t.Errorf("package-local %s identifier at %s", ident.Name, fset.Position(ident.Pos()))
			}
			return true
		})
	}
	body := func(name string) string {
		fn := functions[name]
		return string(source[fset.Position(fn.Body.Lbrace).Offset:fset.Position(fn.Body.Rbrace).Offset])
	}
	nodeText := func(node ast.Node) string {
		return string(source[fset.Position(node.Pos()).Offset:fset.Position(node.End()).Offset])
	}
	compact := func(node ast.Node) string { return strings.Join(strings.Fields(nodeText(node)), " ") }
	callName := func(call *ast.CallExpr) string {
		switch fn := call.Fun.(type) {
		case *ast.Ident:
			return fn.Name
		case *ast.SelectorExpr:
			if base, ok := fn.X.(*ast.Ident); ok {
				return base.Name + "." + fn.Sel.Name
			}
		}
		return compact(call.Fun)
	}
	var normalizeSpecs []*ast.ValueSpec
	for _, declaration := range file.Decls {
		declaration, ok := declaration.(*ast.GenDecl)
		if !ok {
			continue
		}
		for _, raw := range declaration.Specs {
			spec, ok := raw.(*ast.ValueSpec)
			if ok && len(spec.Names) == 1 && spec.Names[0].Name == "normalizeMDBXModule" {
				normalizeSpecs = append(normalizeSpecs, spec)
			}
		}
	}
	require(len(normalizeSpecs) == 1 && functions["normalizeMDBXModule"] == nil && compact(normalizeSpecs[0]) == "normalizeMDBXModule = sync.OnceValue(func() error { result := C.rubin_mdbx_normalize_debug() return debugNormalizationError(int(result.first), int(result.second)) })", "normalizeMDBXModule OnceValue ownership drifted")
	for name, expected := range map[string]string{"Create": "validateCreateStatic", "CreateTreeV1": "validateCreateTreeStatic"} {
		fn, normalizeAt := functions[name], token.NoPos
		ast.Inspect(fn.Body, func(node ast.Node) bool {
			if call, ok := node.(*ast.CallExpr); ok && callName(call) == "normalizeMDBXModule" {
				normalizeAt = call.Pos()
			}
			return true
		})
		var got []string
		ast.Inspect(fn.Body, func(node ast.Node) bool {
			if call, ok := node.(*ast.CallExpr); ok && call.Pos() < normalizeAt {
				got = append(got, callName(call))
			}
			return true
		})
		if normalizeAt == token.NoPos || strings.Join(got, ",") != expected {
			t.Errorf("%s pre-normalization calls=%v, want %s", name, got, expected)
		}
	}
	openNativePreconditionCalls := 0
	ast.Inspect(functions["Open"].Body, func(node ast.Node) bool {
		if call, ok := node.(*ast.CallExpr); ok && callName(call) == "validateOpenNativePreconditions" {
			openNativePreconditionCalls++
		}
		return true
	})
	require(openNativePreconditionCalls == 1, "Open native precondition calls=%d, want 1", openNativePreconditionCalls)
	stageCalls := map[string]int{}
	ast.Inspect(functions["validateOpenNativePreconditions"].Body, func(node ast.Node) bool {
		if call, ok := node.(*ast.CallExpr); ok {
			stageCalls[callName(call)]++
		}
		return true
	})
	for _, name := range []string{"normalizeMDBXModule", "validatePreopenSnapshot", "validateLimits", "limitsForPage"} {
		require(stageCalls[name] == 1, "Open native precondition %s calls=%d, want 1", name, stageCalls[name])
	}
	for name, sequence := range map[string][]string{
		"Create":                          {"validateCreateStatic", "normalizeMDBXModule", "limitsForPage", "configureCreateEnvironment", "createDirectory", "acquireWriter", "createEnvironment", "runLocked"},
		"Open":                            {"validatePath", "validateOpenArtifacts", "validateOpenStatic", "validateOpenNativePreconditions", "acquireWriter", "openEnvironment", "runLocked"},
		"configureCreateEnvironment":      {"allocateEnvironment", "C.mdbx_env_set_maxdbs", "C.mdbx_env_set_maxreaders", "C.mdbx_env_set_geometry", "validateCreateGeometry"},
		"validateCreateGeometry":          {"C.mdbx_env_info_ex", "nativeError", `"PageSize"`, `"Lower"`, `"Now"`, `"Upper"`, `"Growth"`, `"Shrink"`, "adapterError"},
		"createEnvironment":               {"openNativeEnvironment", "normalizeOwnedFile", "readEffective", "validateEffective"},
		"validateOpenNativePreconditions": {"normalizeMDBXModule", "validatePreopenSnapshot", "validateLimits", "limitsForPage", "adapterError"},
		"validateOpenStatic":              {"cfg.Encode", "adapterError"},
		"validatePreopenSnapshot":         {"append([]byte(path), 0)", "var info C.MDBX_envinfo", "C.mdbx_preopen_snapinfo", "unsafe.Sizeof(info)", "runtime.KeepAlive(pathBytes)", "C.MDBX_ENODATA", "integrityError", "nativeError"},
		"validateCreateStatic":            {"validatePath", "requireCreateTargetAbsent", "cfg.Encode", "adapterError"},
		"openEnvironment":                 {"C.mdbx_env_set_maxdbs(s.env, C.MDBX_dbi(len(formatDBIs(uint8(s.format.Load())))))", "C.mdbx_env_set_maxreaders(s.env, C.uint(cfg.MaxReaders))", "openNativeEnvironment(s.env, path, C.MDBX_NOSTICKYTHREADS, 0, operationOpen)", "readOwnedFile(filepath.Join(path, name)"},
		"inspectSchema":                   {"verifyMainCardinality", "openSchemaDBIs", "readRequiredMeta", "validateStoredConfig", "readEffective", "validateEffective"},
		"openNativeEnvironment":           {"append([]byte(path), 0)", "C.mdbx_env_open", "runtime.KeepAlive(pathBytes)"},
		"openSchemaDBIs":                  {"C.MDBX_DB_ACCEDE", "C.MDBX_DB_DEFAULTS | C.MDBX_CREATE", "append([]byte(dbi.Name), 0)", "C.mdbx_dbi_open", "runtime.KeepAlive(name)", "C.mdbx_dbi_flags_ex", "persistent != 0"},
		"getSizedValue":                   {"C.rubin_mdbx_get", "runtime.KeepAlive(key)", "requiredValueResult", "C.GoBytes"},
		"consume":                         {"nativeOutcome := primary", "nativeOutcome = orderedErrors(operationClose, decision.order, primary, closeErr)", "releaseErr := releaseError(s.writer)", "s.terminal = joinErrors(nativeOutcome, releaseErr)", "return false, s.terminal"},
	} {
		position := -1
		for _, call := range sequence {
			next := strings.Index(body(name), call)
			if next <= position {
				t.Errorf("%s call order failed at %s", name, call)
			}
			position = next
		}
	}
	// Pin the complete new recognition read closure, including helpers: a
	// dormant Open may not gain an ignored role/evidence read through indirection.
	for name, want := range map[string]string{
		"treeNativeGet":             "C.rubin_mdbx_get|unsafe.Pointer|C.size_t|len|runtime.KeepAlive|copiedGetResultFor|int|unsafe.Pointer",
		"treeRequired":              "treeNativeGet|treeIntegrity",
		"treeControlRows":           "treeRequired|bytes.Equal|TreeSchemaVersionValue|treeIntegrity|treeRequired|DecodeConfigV1|treeIntegrity|treeIntegrity|treeRequired|bytes.Equal|treeIntegrity",
		"treeEmptyCensus":           "int|C.mdbx_dbi_stat|C.size_t|unsafe.Sizeof|nativeError|uint64|uint64|treeIntegrity|treeControlRows|imageCatalogMatchesV1|treeIntegrity",
		"imageCatalogMatchesV1":     "imageCatalogObservationV1|treeMainCount|uint64|len|imageCatalogMainV1|imageNamedFamiliesMatchV1",
		"imageCatalogObservationV1": "directEngineError|validTreeIntegrityTerminal",
		"imageCatalogMainV1":        "int|C.mdbx_dbi_open|nativeError",
		"imageNamedFamiliesMatchV1": "TreeSchemaV1DBIs|imageNamedFamilyMatchesV1",
		"imageNamedFamilyMatchesV1": "nativeImageForV1|[]byte|treeOpenFamily|imageCatalogObservationV1",
		"nativeImageForV1":          "updateOwnedImage|C.rubin_mdbx_get|runtime.KeepAlive|int|unsafe.Pointer|validUpdateImage|adapterError|adapterError|nativeError",
		"updateOwnedImage":          "uint64|len|uint64|C.size_t|updateNativeInvariant|C.size_t|len|len|unsafe.Pointer",
		"validUpdateImage":          "",
		"treeOpenFamily":            "treeFamilyHandleV1|int|C.mdbx_dbi_flags_ex|nativeError|treeIntegrity",
		"treeFamilyHandleV1":        "append|[]byte|C.MDBX_db_flags_t|int|C.mdbx_dbi_open|(*C.char)|unsafe.Pointer|runtime.KeepAlive|treeIntegrity|nativeError",
		"treeOpenFamilies":          "formatDBIs|treeOpenFamily",
		"treeMainCount":             "int|C.mdbx_dbi_open|nativeError|int|C.mdbx_dbi_stat|C.size_t|unsafe.Sizeof|nativeError|uint64|treeIntegrity",
		"treeRecognizedFormat":      "treeOpenFamily|treeRequired|len|bytes.Equal|treeIntegrity",
		"inspectTreeSchema":         "treeRecognizedFormat|treeMainCount|uint64|len|formatDBIs|treeOpenFamilies|treeOpenConfig|adapterError|treeOpenAuthority",
		"treeOpenAuthority":         "treeRequired|bytes.Equal|treeIntegrity|treeAuthorityRead",
		"treeAuthorityRead":         "treeNativeGet|treeEmptyCensus|DecodeTreeAuthorityV1|treeIntegrity",
		"treeOpenConfig":            "treeRequired|DecodeConfigV1|treeIntegrity|validateStoredConfig|treeIntegrity|readEffective|validateEffective|treeIntegrity",
	} {
		var observed []string
		ast.Inspect(functions[name].Body, func(node ast.Node) bool {
			if call, ok := node.(*ast.CallExpr); ok {
				observed = append(observed, callName(call))
			}
			return true
		})
		require(strings.Join(observed, "|") == want, "tree recognition helper closure %s: %v", name, observed)
	}
	production := string(source)
	preambleStart, preambleEnd := strings.Index(production, "/*"), strings.Index(production, "*/")
	require(preambleStart >= 0 && preambleEnd > preambleStart, "cgo preamble framing drifted")
	// The ordinary cursor wrappers are pinned together with the existing preamble.
	// Both exact fixture blocks preprocess away in ordinary builds.
	preamble := production[preambleStart : preambleEnd+2]
	const fixtureOpen, fixtureClose = "#ifdef RUBIN_SELECTED_DAMAGE_FIXTURE\n", "#endif // RUBIN_SELECTED_DAMAGE_FIXTURE\n"
	const pairFixtureBlock = fixtureOpen + "\trubin_pair_note(2, left == right);\n\tif (rubin_li.mode == 35 && length == SIZE_MAX) return 0;\n#endif\n"
	fixtureStart, fixtureEnd := strings.Index(preamble, fixtureOpen), strings.Index(preamble, fixtureClose)
	require(strings.Count(production, "RUBIN_SELECTED_DAMAGE_FIXTURE") == 3 && fixtureStart > 0 && fixtureEnd > fixtureStart && strings.Count(preamble, fixtureClose) == 1, "fixture-only preamble block framing drifted")
	require(strings.Count(preamble, pairFixtureBlock) == 1 && strings.Contains(preamble, "static int rubin_mdbx_pair_equal(const void *left, const void *right, size_t length) {\n"+pairFixtureBlock), "fixture-only pair comparator block drifted")
	fixtureBlock := preamble[fixtureStart : fixtureEnd+len(fixtureClose)]
	require(strings.Count(fixtureBlock, "#define ") == 11 && strings.Count(fixtureBlock, "#if") == 1 && !strings.Contains(fixtureBlock, "#include") && strings.Count(production, "rubinSelectedDamageProbe(") == 5, "fixture-only preamble block content drifted")
	for _, alias := range []string{"#define mdbx_txn_begin rubin_sd_txn_begin\n", "#define mdbx_get rubin_sd_get\n", "#define mdbx_del rubin_sd_del\n", "#define mdbx_txn_commit rubin_sd_txn_commit\n", "#define mdbx_txn_abort rubin_sd_txn_abort\n", "#define mdbx_put rubin_sd_put\n", "#define mdbx_env_close_ex rubin_li_env_close\n", "#define mdbx_get_equal_or_great rubin_sd_prefix\n", "#define mdbx_cursor_open rubin_tip_open\n", "#define mdbx_cursor_get rubin_tip_get\n", "#define mdbx_cursor_close rubin_tip_close\n"} {
		require(strings.Count(fixtureBlock, alias) == 1 && strings.Index(fixtureBlock, alias) > strings.LastIndex(fixtureBlock, "static int rubin_sd_"), "fixture-only alias %q drifted", alias)
	}
	ordinaryPreamble := preamble[:fixtureStart] + preamble[fixtureEnd+len(fixtureClose):]
	ordinaryPreamble = strings.Replace(ordinaryPreamble, pairFixtureBlock, "", 1)
	preambleDigest := fmt.Sprintf("%x", sha256.Sum256([]byte(ordinaryPreamble)))
	require(preambleDigest == "3835444005e53135f97c5ea9d4223a6e6be4f6fc887396c9e33c524c58cfd2d4", "cgo preamble digest=%s", preambleDigest)
	require(strings.Count(ordinarySource.String(), "mdbx_setup_debug") == 2 && strings.Count(ordinarySource.String(), "sync.OnceValue(") == 1 && strings.Count(ordinarySource.String(), "C.rubin_mdbx_normalize_debug()") == 1 && strings.Count(ordinarySource.String(), "normalizeMDBXModule()") == 3, "single-owner debug normalization drifted")
	require(strings.Count(ordinarySource.String(), "C.mdbx_preopen_snapinfo(") == 1 && strings.Count(body("validatePreopenSnapshot"), "cfg.PageSize") == 0, "preopen snapshot ownership drifted")
	require(strings.Count(body("Create"), "&Store{") == 1 && strings.Count(body("Create"), "store := &Store{}\n\tstore.self = store") == 1 && strings.Count(body("Create"), "store.writer = writer") == 1 && strings.Count(body("Create"), "return store.consumeFailure(err)") == 4, "Create Store ownership or cleanup drifted")
	require(strings.Count(body("Open"), "&Store{") == 1 && strings.Count(body("Open"), "store := &Store{writer: writer}\n\tstore.self = store") == 1, "Open Store ownership drifted")
	require(strings.Count(production, "C.rubin_mdbx_env_create()") == 1 && strings.Count(body("configureCreateEnvironment"), "s.allocateEnvironment(operationCreate)") == 1 && strings.Count(body("configureCreateEnvironment"), "validateCreateGeometry(s.env, cfg)") == 1 && strings.Count(body("createEnvironment"), "openNativeEnvironment(s.env, path, C.MDBX_NOSTICKYTHREADS, 0o600, operationCreate)") == 1 && !strings.Contains(body("createEnvironment"), "allocateEnvironment"), "single Create env ownership drifted")
	nativeFiles := "for _, name := range [...]string{\"mdbx.dat\", \"mdbx.lck\"} {\n\t\terr = normalizeOwnedFile(filepath.Join(path, name), name, false, operationCreate, \"normalize \"+name+\" mode\", \"read back \"+name)\n\t\tif err != nil {\n\t\t\treturn err\n\t\t}\n\t}"
	require(strings.Count(body("createEnvironment"), nativeFiles) == 1, "native-created file normalization/readback loop drifted")
	normalizeBody := `{ info, err := os.Lstat(path) if err != nil { return ioError(operation, readDiagnostic, err) } if !validFileInfo(info, empty, false) { return integrityError(operation, name+" is unsafe", nil) } err = os.Chmod(path, 0o600) if err != nil { return ioError(operation, normalizeDiagnostic, err) } return readOwnedFile(path, name, empty, operation, readDiagnostic) }`
	require(compact(functions["normalizeOwnedFile"].Body) == normalizeBody, "owned-file normalization helper drifted")
	for literal, count := range map[string]int{"C.MDBX_NOSTICKYTHREADS, 0o600, operationCreate": 1, "C.MDBX_NOSTICKYTHREADS, 0, operationOpen": 1, "C.MDBX_DB_ACCEDE": 2, "C.MDBX_DB_DEFAULTS | C.MDBX_CREATE": 2} {
		if strings.Count(production, literal) != count {
			t.Errorf("native literal/call-site %q drifted", literal)
		}
	}
	var maxDBsAssignments, maxDBsCalls, fixtureBranches []string
	ast.Inspect(functions["configureCreateEnvironment"].Body, func(node ast.Node) bool {
		switch n := node.(type) {
		case *ast.AssignStmt:
			if len(n.Lhs) == 1 && compact(n.Lhs[0]) == "maxDBs" {
				maxDBsAssignments = append(maxDBsAssignments, compact(n))
			}
		case *ast.IncDecStmt:
			if compact(n.X) == "maxDBs" {
				maxDBsAssignments = append(maxDBsAssignments, compact(n))
			}
		case *ast.CallExpr:
			if callName(n) == "C.mdbx_env_set_maxdbs" {
				maxDBsCalls = append(maxDBsCalls, compact(n))
			}
		case *ast.IfStmt:
			if strings.Contains(compact(n.Cond), "fixtureCreateExtraDBI") {
				fixtureBranches = append(fixtureBranches, compact(n))
			}
		}
		return true
	})
	require(strings.Join(maxDBsAssignments, "|") == "maxDBs := C.MDBX_dbi(len(formatDBIs(uint8(s.format.Load()))))|maxDBs = 9" && strings.Join(maxDBsCalls, "|") == "C.mdbx_env_set_maxdbs(s.env, maxDBs)" && strings.Join(fixtureBranches, "|") == "if fixtureCreateExtraDBI != nil && fixtureCreateExtraDBI(path) { maxDBs = 9 }", "Create maxdbs ownership drifted: %v / %v / %v", maxDBsAssignments, fixtureBranches, maxDBsCalls)
	var nativeLimitCalls, limitWrapperCalls, ordinaryMaxDBCalls, effectCalls []string
	for _, declaration := range file.Decls {
		fn, ok := declaration.(*ast.FuncDecl)
		if !ok {
			continue
		}
		ast.Inspect(fn.Body, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			name := callName(call)
			if strings.HasPrefix(name, "C.mdbx_limits_") {
				nativeLimitCalls = append(nativeLimitCalls, fn.Name.Name+":"+name)
			}
			if name == "limitsForPage" {
				limitWrapperCalls = append(limitWrapperCalls, fn.Name.Name+":"+compact(call))
			}
			if name == "C.mdbx_env_set_maxdbs" {
				ordinaryMaxDBCalls = append(ordinaryMaxDBCalls, fn.Name.Name+":"+compact(call))
			}
			if name == "os.Mkdir" || name == "os.Chmod" || name == "os.OpenFile" || name == "filelock.AcquireDirectory" {
				effectCalls = append(effectCalls, fn.Name.Name+":"+compact(call))
			}
			return true
		})
	}
	if strings.Join(nativeLimitCalls, "|") != "limitsForPage:C.mdbx_limits_dbsize_min|limitsForPage:C.mdbx_limits_dbsize_max|limitsForPage:C.mdbx_limits_keysize_max|limitsForPage:C.mdbx_limits_valsize_max" ||
		strings.Join(limitWrapperCalls, "|") != "newUpdateReaderV1:limitsForPage(s.config.PageSize)|viewWithStartupCompletion:limitsForPage(s.config.PageSize)|Create:limitsForPage(cfg.PageSize)|validateOpenNativePreconditions:limitsForPage(cfg.PageSize)|readEffective:limitsForPage(pageSize)|CreateTreeV1:limitsForPage(cfg.PageSize)" {
		t.Fatalf("native-limit ownership drifted: %v / %v", nativeLimitCalls, limitWrapperCalls)
	}
	require(strings.Join(ordinaryMaxDBCalls, "|") == "configureCreateEnvironment:C.mdbx_env_set_maxdbs(s.env, maxDBs)|openEnvironment:C.mdbx_env_set_maxdbs(s.env, C.MDBX_dbi(len(formatDBIs(uint8(s.format.Load())))))", "ordinary maxdbs ownership drifted: %v", ordinaryMaxDBCalls)
	require(strings.Join(effectCalls, "|") == "createDirectory:os.Mkdir(path, 0o700)|createDirectory:os.Chmod(path, 0o700)|acquireWriter:filelock.AcquireDirectory(path)|createWriterMarker:os.OpenFile(lockPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)|normalizeOwnedFile:os.Chmod(path, 0o600)", "pre-normalization filesystem-effect ownership drifted: %v", effectCalls)
	var packageNativeLimits, packageMaxDBs, packageEffects []string
	packageRefs, fileRefs := map[string][]string{}, map[string]int{}
	for _, filename := range names {
		ast.Inspect(files[filename], func(node ast.Node) bool {
			if ident, ok := node.(*ast.Ident); ok && (ident.Name == "validatePreopenSnapshot" || ident.Name == "validateOpenNativePreconditions") {
				fileRefs[ident.Name]++
			}
			return true
		})
		for _, declaration := range files[filename].Decls {
			fn, ok := declaration.(*ast.FuncDecl)
			if !ok {
				continue
			}
			ast.Inspect(fn.Body, func(node ast.Node) bool {
				if ident, ok := node.(*ast.Ident); ok && (ident.Name == "validatePreopenSnapshot" || ident.Name == "validateOpenNativePreconditions") {
					packageRefs[ident.Name] = append(packageRefs[ident.Name], filename+":"+fn.Name.Name)
				}
				call, ok := node.(*ast.CallExpr)
				if !ok {
					return true
				}
				name := callName(call)
				owner := filename + ":" + fn.Name.Name + ":" + name
				if strings.HasPrefix(name, "C.mdbx_limits_") || name == "limitsForPage" {
					packageNativeLimits = append(packageNativeLimits, owner)
				}
				if name == "C.mdbx_env_set_maxdbs" {
					packageMaxDBs = append(packageMaxDBs, owner)
				}
				if name == "os.Mkdir" || name == "os.Chmod" || name == "os.OpenFile" || name == "filelock.AcquireDirectory" {
					packageEffects = append(packageEffects, owner)
				}
				return true
			})
		}
	}
	if strings.Join(packageNativeLimits, "|") != "mdbx_cgo.go:newUpdateReaderV1:limitsForPage|mdbx_cgo.go:viewWithStartupCompletion:limitsForPage|mdbx_cgo.go:Create:limitsForPage|mdbx_cgo.go:validateOpenNativePreconditions:limitsForPage|mdbx_cgo.go:limitsForPage:C.mdbx_limits_dbsize_min|mdbx_cgo.go:limitsForPage:C.mdbx_limits_dbsize_max|mdbx_cgo.go:limitsForPage:C.mdbx_limits_keysize_max|mdbx_cgo.go:limitsForPage:C.mdbx_limits_valsize_max|mdbx_cgo.go:readEffective:limitsForPage|mdbx_cgo.go:CreateTreeV1:limitsForPage" ||
		strings.Join(packageMaxDBs, "|") != "mdbx_cgo.go:configureCreateEnvironment:C.mdbx_env_set_maxdbs|mdbx_cgo.go:openEnvironment:C.mdbx_env_set_maxdbs" ||
		strings.Join(packageRefs["validatePreopenSnapshot"], "|") != "mdbx_cgo.go:validateOpenNativePreconditions" ||
		strings.Join(packageRefs["validateOpenNativePreconditions"], "|") != "mdbx_cgo.go:Open|mdbx_cgo.go:OpenTreeV1" ||
		fileRefs["validatePreopenSnapshot"] != 2 || fileRefs["validateOpenNativePreconditions"] != 3 ||
		strings.Join(packageEffects, "|") != "mdbx_cgo.go:createDirectory:os.Mkdir|mdbx_cgo.go:createDirectory:os.Chmod|mdbx_cgo.go:acquireWriter:filelock.AcquireDirectory|mdbx_cgo.go:createWriterMarker:os.OpenFile|mdbx_cgo.go:normalizeOwnedFile:os.Chmod" {
		t.Fatalf("package-wide native/effect ownership drifted: %v / %v / %v / %v / %v", packageNativeLimits, packageMaxDBs, packageRefs, fileRefs, packageEffects)
	}
	var effectiveFields, effectiveSetup []string
	ast.Inspect(functions["readEffective"].Body, func(node ast.Node) bool {
		switch n := node.(type) {
		case *ast.AssignStmt:
			for _, lhs := range n.Lhs {
				if text := compact(lhs); text == "flags" || text == "info" || text == "pageSize" || strings.HasPrefix(text, "info.") {
					effectiveSetup = append(effectiveSetup, compact(n))
					break
				}
			}
		case *ast.IncDecStmt:
			if text := compact(n.X); text == "flags" || text == "pageSize" || strings.HasPrefix(text, "info.") {
				effectiveSetup = append(effectiveSetup, compact(n))
			}
		case *ast.CallExpr:
			if name := callName(n); name == "C.mdbx_env_get_flags" || name == "C.mdbx_env_info_ex" {
				effectiveSetup = append(effectiveSetup, compact(n))
			}
		case *ast.CompositeLit:
			if compact(n.Type) == "effectiveConfig" {
				for _, elt := range n.Elts {
					effectiveFields = append(effectiveFields, compact(elt))
				}
			}
		}
		return true
	})
	effectiveWant := "flags: uint32(flags)|mode: uint32(info.mi_mode)|pageSize: pageSize|systemPageSize: uint32(info.mi_sys_pagesize)|maxReaders: uint32(info.mi_maxreaders)|lower: uint64(info.mi_geo.lower)|current: uint64(info.mi_geo.current)|upper: uint64(info.mi_geo.upper)|growth: uint64(info.mi_geo.grow)|shrink: uint64(info.mi_geo.shrink)|maxKey: int64(C.mdbx_env_get_maxkeysize_ex(env, C.MDBX_DB_DEFAULTS))|maxValue: int64(C.mdbx_env_get_maxvalsize_ex(env, C.MDBX_DB_DEFAULTS))|limits: limitsForPage(pageSize)"
	require(strings.Join(effectiveFields, "|") == effectiveWant && strings.Join(effectiveSetup, "|") == "C.mdbx_env_get_flags(env, &flags)|C.mdbx_env_info_ex(env, txn, &info, C.size_t(unsafe.Sizeof(info)))|pageSize := uint32(info.mi_dxb_pagesize)", "effective provenance drifted: %v / %v", effectiveSetup, effectiveFields)
	var effectiveCalls []string
	ast.Inspect(functions["readEffective"].Body, func(node ast.Node) bool {
		if call, ok := node.(*ast.CallExpr); ok {
			effectiveCalls = append(effectiveCalls, callName(call))
		}
		return true
	})
	require(strings.Join(effectiveCalls, "|") == "int|C.mdbx_env_get_flags|nativeError|int|C.mdbx_env_info_ex|C.size_t|unsafe.Sizeof|nativeError|uint32|uint32|uint32|uint32|uint32|uint64|uint64|uint64|uint64|uint64|int64|C.mdbx_env_get_maxkeysize_ex|int64|C.mdbx_env_get_maxvalsize_ex|limitsForPage", "effective native-call ownership drifted: %v", effectiveCalls)
	storedOrder := `{"Lower", stored.Lower, caller.Lower},
		{"Now", stored.Now, caller.Now},
		{"Upper", stored.Upper, caller.Upper},
		{"Growth", stored.Growth, caller.Growth},
		{"Shrink", stored.Shrink, caller.Shrink},
		{"PageSize", uint64(stored.PageSize), uint64(caller.PageSize)},
		{"MaxReaders", uint64(stored.MaxReaders), uint64(caller.MaxReaders)}`
	require(strings.Count(body("validateStoredConfig"), storedOrder) == 1, "stored/caller ConfigV1 comparison order drifted")
	consumeTail := "releaseErr := releaseError(s.writer)\n\ts.writer, s.txn = nil, nil\n\ts.config, s.dbis = ConfigV1{}, [9]C.MDBX_dbi{}\n\ts.format.Store(0)\n\ts.databaseID = [32]byte{}\n\ts.state = storeCLOSED\n\ts.terminal = joinErrors(nativeOutcome, releaseErr)\n\treturn false, s.terminal"
	require(strings.Count(body("consume"), "nativeOutcome = orderedErrors(operationClose, decision.order, primary, closeErr)") == 1 && strings.Count(body("consume"), consumeTail) == 1, "consume terminal ordering drifted")
	errorCalls := map[string]int{}
	ast.Inspect(file, func(node ast.Node) bool {
		if call, ok := node.(*ast.CallExpr); ok && (call.Pos() >= functions["Create"].Pos() || call.Pos() >= functions["View"].Pos() && call.Pos() < functions["Get"].Pos()) {
			name := callName(call)
			if name == "adapterError" || name == "integrityError" || name == "ioError" || name == "writerLockError" {
				errorCalls[compact(call)]++
			}
		}
		return true
	})
	wantErrorCalls := map[string]int{
		`adapterError(operationUpdate, EngineStateMismatch, codeProblem, "tree store requires typed tree operation", nil)`:   1,
		`adapterError(operationUpdate, EngineStateMismatch, codeProblem, "typed tree operation requires tree store", nil)`:   1,
		`adapterError(op, EngineIntegrity, codeCorrupted, "invalid tree native representation", cause)`:                      1,
		`adapterError(operationCreate, EngineInvalidInput, codeEINVAL, "invalid tree database identity", nil)`:               1,
		`adapterError(operationOpen, EngineInvalidInput, codeEINVAL, "invalid tree database identity", nil)`:                 1,
		`adapterError(operationOpen, EngineStateMismatch, codeProblem, "tree schema unavailable: recognized SchemaV2", nil)`: 1,
		`adapterError(operationGet, EngineInvalidInput, codeEINVAL, "Reader is not active", nil)`:                            1,
		`adapterError(operationGet, EngineInvalidInput, codeEINVAL, "tree Reader required", nil)`:                            1,
		`adapterError(operationGet, EngineInvalidInput, codeEINVAL, "invalid tree generation", nil)`:                         1,
		`adapterError(operationGet, EngineInvalidInput, codeEINVAL, "invalid tree evidence reference", nil)`:                 1,
		`adapterError(operationCreate, EngineInvalidInput, codeEINVAL, "invalid ConfigV1", err)`:                             1, `adapterError(operationCreate, EngineInvalidInput, codeTooLarge, "ConfigV1 exceeds pinned native limits", err)`: 2,
		`adapterError(operationOpen, EngineInvalidInput, codeEINVAL, "invalid ConfigV1", err)`: 1, `adapterError(operationOpen, EngineInvalidInput, codeTooLarge, "ConfigV1 exceeds pinned native limits", err)`: 1,
		`adapterError(operationCreate, EngineInvalidInput, codeEINVAL, "ConfigV1 geometry is not natively representable", err)`: 1,
		`adapterError(operationClose, EngineInvalidInput, codeEINVAL, "nil Store", nil)`:                                        1, `adapterError(operationClose, EngineConcurrency, codeBusy, "store operation in progress", nil)`: 1,
		`adapterError(operationView, EngineInvalidInput, codeEINVAL, "nil startup canonical callback", nil)`:                     1,
		`adapterError(operationView, EngineInvalidInput, codeEINVAL, "canonical owner index is already verified", nil)`:          1,
		`adapterError(operationView, EngineLocalInvariant, codeProblem, "startup canonical verification did not complete", err)`: 1,
		`adapterError(operationView, EngineInvalidInput, codeEINVAL, "nil Store", nil)`:                                          2,
		`adapterError(operationView, EngineInvalidInput, codeEINVAL, "nil View callback", nil)`:                                  1,
		`adapterError(operationView, EngineConcurrency, codeBusy, "store operation in progress", nil)`:                           1,
		`adapterError(operationClose, EngineLocalInvariant, codeProblem, "invalid Store state", nil)`:                            1, `adapterError(operationClose, EngineLocalInvariant, codeProblem, "invalid Store resource shape", nil)`: 1,
		`adapterError(operation, EngineInvalidInput, codeEINVAL, "path must be nonempty, NUL-free, absolute and clean", nil)`: 1, `adapterError(operationCreate, EngineInvalidInput, codeEExist, "Create path already exists", nil)`: 1,
		`ioError(operationCreate, "inspect Create path", err)`: 1, `ioError(operationCreate, "create environment directory", err)`: 1, `ioError(operationCreate, "read back environment directory", err)`: 2,
		`integrityError(operationCreate, "environment directory is unsafe", nil)`: 2, `ioError(operationCreate, "normalize environment directory mode", err)`: 1,
		`adapterError(operationOpen, EngineInvalidInput, codeENOFile, "Open path is absent", nil)`: 1, `ioError(operationOpen, "inspect environment directory", err)`: 1, `integrityError(operationOpen, "environment directory is unsafe", nil)`: 1,
		`adapterError(operationOpen, EngineInvalidInput, codeENOFile, name+" is absent", nil)`: 1, `ioError(operationOpen, "inspect "+name, err)`: 1, `integrityError(operationOpen, name+" is unsafe", nil)`: 1,
		`integrityError(operationOpen, "mdbx.dat is undersized", nil)`:                                           1,
		`adapterError(operationInit, EngineLocalInvariant, codeProblem, "MDBX debug normalization failed", nil)`: 1, `adapterError(operationInit, EngineLocalInvariant, codeProblem, "MDBX debug normalization did not stabilize", nil)`: 1,
		`writerLockError(operation, result, err)`: 1, `writerLockError(operation, filelock.ResultInvalidOrUnopenable, err)`: 1, `writerLockError(operation, filelock.ResultInvalidOrUnopenable, closeErr)`: 1, `ioError(operation, readDiagnostic, err)`: 1, `integrityError(operation, name+" is unsafe", nil)`: 2,
		`ioError(operation, normalizeDiagnostic, err)`: 1, `ioError(operation, diagnostic, err)`: 1, `integrityError(operationCreate, "effective environment mismatch", err)`: 1,
		`adapterError(operation, EngineLocalInvariant, codeProblem, diagnostic, nil)`: 2, `adapterError(operation, EngineLocalInvariant, codeProblem, diagnostic, native)`: 1,
		`integrityError(operationOpen, "effective environment mismatch", err)`: 2, `integrityError(operation, "SchemaV2 DBI flags mismatch", nil)`: 1, `integrityError(operation, "SchemaV2 main cardinality mismatch", nil)`: 1,
		`integrityError(operationInit, "SchemaV2 metadata cardinality mismatch", nil)`: 1, `integrityError(operationOpen, "invalid SchemaV2 version row", err)`: 1, `integrityError(operationOpen, "invalid ConfigV1 row", err)`: 1,
		`integrityError(operation, "required metadata value mismatch", nil)`: 1, `ioError(operationClose, "release Rubin writer lock", err)`: 1,
	}
	if len(errorCalls) != len(wantErrorCalls) {
		t.Fatalf("adapter/io call-site count=%d, want %d: %v", len(errorCalls), len(wantErrorCalls), errorCalls)
	}
	for call, count := range wantErrorCalls {
		if errorCalls[call] != count {
			t.Errorf("adapter/io call-site %q count=%d, want %d", call, errorCalls[call], count)
		}
	}
	for name, marker := range map[string]string{"initializeLocked": "C.mdbx_txn_commit", "inspectOpenLocked": "s.abortLocked"} {
		var writes []string
		var writeAt []token.Pos
		markerAt := token.NoPos
		ast.Inspect(functions[name].Body, func(node ast.Node) bool {
			switch n := node.(type) {
			case *ast.CallExpr:
				if callName(n) == marker {
					markerAt = n.Pos()
				}
			case *ast.AssignStmt:
				for _, lhs := range n.Lhs {
					if text := compact(lhs); text == "*s" || text == "s.state" || text == "s.config" || text == "s.dbis" || strings.HasPrefix(text, "s.config.") {
						writes, writeAt = append(writes, compact(n)), append(writeAt, n.Pos())
						break
					}
				}
			case *ast.UnaryExpr:
				if n.Op == token.AND && (compact(n.X) == "s.state" || compact(n.X) == "s.config" || compact(n.X) == "s.dbis") {
					writes, writeAt = append(writes, compact(n)), append(writeAt, n.Pos())
				}
			case *ast.IncDecStmt:
				if text := compact(n.X); text == "s.state" || text == "s.config" || text == "s.dbis" {
					writes, writeAt = append(writes, compact(n)), append(writeAt, n.Pos())
				}
			}
			return true
		})
		want := map[string]string{"initializeLocked": "s.state, s.config, s.dbis, s.canonicalOwnerVerified = storeOPEN, cfg, dbis, s.format.Load() != 3", "inspectOpenLocked": "s.state, s.config, s.dbis = storeOPEN, cfg, dbis"}[name]
		if len(writes) != 1 || markerAt == token.NoPos || writes[0] != want || writeAt[0] <= markerAt {
			t.Errorf("%s publication writes=%v marker=%d", name, writes, markerAt)
		}
	}
	if functions["initializeSchema"].Recv != nil || functions["inspectSchema"].Recv != nil {
		t.Fatal("transaction schema helpers gained Store ownership")
	}
	for _, name := range []string{"initializeSchema", "inspectSchema"} {
		ast.Inspect(functions[name].Type.Params, func(node ast.Node) bool {
			if ident, ok := node.(*ast.Ident); ok && ident.Name == "Store" {
				t.Errorf("%s gained a Store parameter", name)
			}
			return true
		})
	}
	for name, want := range map[string]string{
		"initializeLocked":  "C.rubin_mdbx_txn_begin|nativePointerResultError|int|s.poison|initializeSchema|uint8|s.format.Load|s.abortLocked|int|C.mdbx_txn_commit|commitTransition|nativeError|orderedErrors|s.poison|s.format.Load",
		"inspectOpenLocked": "C.rubin_mdbx_txn_begin|nativePointerResultError|int|s.poison|s.format.Load|inspectTreeSchema|inspectSchema|s.abortLocked",
	} {
		var calls []string
		ast.Inspect(functions[name].Body, func(node ast.Node) bool {
			if call, ok := node.(*ast.CallExpr); ok {
				calls = append(calls, callName(call))
			}
			return true
		})
		if strings.Join(calls, "|") != want {
			t.Errorf("%s helper ownership drifted: %v", name, calls)
		}
	}
	var formatCalls, formatMethods []string
	for _, filename := range names {
		visitDeclarations(files[filename], func(fn *ast.FuncDecl, node ast.Node) {
			if formatMutator(node) {
				formatMethods = append(formatMethods, filename+":"+fn.Name.Name)
			}
			if call, ok := node.(*ast.CallExpr); ok && formatMutator(ast.Unparen(call.Fun)) {
				formatCalls = append(formatCalls, filename+":"+fn.Name.Name+":"+compact(call))
			}
		})
	}
	wantFormatCalls := "mdbx_cgo.go:Create:store.format.Store(2)|mdbx_cgo.go:Open:store.format.Store(2)|mdbx_cgo.go:poison:s.format.Store(0)|mdbx_cgo.go:consumeFailure:s.format.Store(0)|mdbx_cgo.go:consume:s.format.Store(0)|mdbx_cgo.go:CreateTreeV1:store.format.Store(3)|mdbx_cgo.go:OpenTreeV1:store.format.Store(3)"
	wantFormatMethods := "mdbx_cgo.go:Create|mdbx_cgo.go:Open|mdbx_cgo.go:poison|mdbx_cgo.go:consumeFailure|mdbx_cgo.go:consume|mdbx_cgo.go:CreateTreeV1|mdbx_cgo.go:OpenTreeV1"
	require(strings.Join(formatCalls, "|") == wantFormatCalls && strings.Join(formatMethods, "|") == wantFormatMethods, "atomic format ownership drifted: %v / %v", formatCalls, formatMethods)
	var storeWrites, packageStoreWriteOwners []string
	for _, filename := range names {
		ast.Inspect(files[filename], func(node ast.Node) bool {
			if protectedAddress(node) {
				packageStoreWriteOwners = append(packageStoreWriteOwners, filename+":permission-address")
			}
			return true
		})
		for _, name := range protectedComposites(typeProofs, files[filename]) {
			packageStoreWriteOwners = append(packageStoreWriteOwners, filename+":"+name+"-composite")
		}
		visitDeclarations(files[filename], func(fn *ast.FuncDecl, node ast.Node) {
			if pointerEscape(typeProofs, unsafeNames, fn, node) {
				packageStoreWriteOwners = append(packageStoreWriteOwners, filename+":Store-unsafe-escape")
			}
			if !protectedStoreWrite(assignmentProofs, fn, node) {
				return
			}
			owner := filename + ":" + fn.Name.Name
			if filename == "mdbx_cgo.go" {
				storeWrites = append(storeWrites, fn.Name.Name+":"+compact(node))
			} else {
				text := sources[filename][fset.Position(node.Pos()).Offset:fset.Position(node.End()).Offset]
				owner += ":" + strings.Join(strings.Fields(string(text)), " ")
			}
			packageStoreWriteOwners = append(packageStoreWriteOwners, owner)
		})
	}
	wantStoreWrites := []string{
		"updateNativeLargeEqual:before.format, before.databaseID, before.treeConfig = 3, scopes[0].databaseID, scopes[0].config",
		"updateNativeLargeEqual:after.format, after.databaseID, after.treeConfig = 3, scopes[0].databaseID, scopes[0].config",
		"applyUpdateOutcome:s.terminalTruth = truth",
		"applyUpdateOutcome:s.terminalTruth = truth",
		"latchUpdateTerminalTruth:s.terminalTruth = CommitTruthOld",
		"newUpdateReaderV1:reader.format, reader.databaseID, reader.treeConfig = uint8(s.format.Load()), s.databaseID, s.config",
		"newUpdateReaderV1:reader.ownerVerified = s.canonicalOwnerVerified",
		"viewWithStartupCompletion:reader.format, reader.databaseID, reader.treeConfig = uint8(s.format.Load()), s.databaseID, s.config",
		"viewWithStartupCompletion:reader.ownerVerified = s.canonicalOwnerVerified",
		"viewWithStartupCompletion:s.canonicalOwnerVerified = true",
		"initializeLocked:s.state, s.config, s.dbis, s.canonicalOwnerVerified = storeOPEN, cfg, dbis, s.format.Load() != 3",
		"inspectOpenLocked:s.state, s.config, s.dbis = storeOPEN, cfg, dbis",
		"poison:s.state, s.txn, s.config, s.dbis, s.terminal = storePOISONEDTHREAD, txn, ConfigV1{}, [9]C.MDBX_dbi{}, err",
		"poison:s.databaseID = [32]byte{}",
		"consumeFailure:s.databaseID = [32]byte{}",
		"consume:s.state, s.terminal = decision.next, nativeOutcome",
		"consume:s.config, s.dbis = ConfigV1{}, [9]C.MDBX_dbi{}",
		"consume:s.databaseID = [32]byte{}",
		"consume:s.state = storeCLOSED",
	}
	wantStoreOwners := []string{
		"bootstrap_cgo.go:bootstrapBatch:s.canonicalOwnerVerified = true",
		"entry_inventory_equal_cgo.go:equalV1:r.format, r.databaseID, r.maxKey = original.format, original.databaseID, s.maxKey",
		"entry_inventory_equal_cgo.go:equalV1:r.ownerVerified = original.ownerVerified",
		"entry_inventory_equal_cgo.go:equalV1:*right = entryStreamV1{}",
		"entry_inventory_visit_cgo.go:ownerV1:*row = EntryInventoryRowV1{Source: 28, Artifact: 5, Role: sourceRole, Generation: g, Hash: primary.Hash}",
		"entry_inventory_visit_cgo.go:priorOwnerV1:*row = EntryInventoryRowV1{Source: 17, Artifact: 5, Generation: g, Hash: primary.Hash}",
		"entry_inventory_visit_cgo.go:reverseV1:*row = EntryInventoryRowV1{Source: 17, Artifact: 5, Generation: primary.Generation, Height: primary.Height, Hash: primary.Hash}",
		"mdbx_cgo.go:Reader-composite",
		"mdbx_cgo.go:Store-composite",
		"mdbx_cgo.go:Store-composite",
		"mdbx_cgo.go:Store-composite",
		"mdbx_cgo.go:updateNativeLargeEqual",
		"mdbx_cgo.go:updateNativeLargeEqual",
		"mdbx_cgo.go:applyUpdateOutcome",
		"mdbx_cgo.go:applyUpdateOutcome",
		"mdbx_cgo.go:latchUpdateTerminalTruth",
		"mdbx_cgo.go:newUpdateReaderV1",
		"mdbx_cgo.go:newUpdateReaderV1",
		"mdbx_cgo.go:viewWithStartupCompletion",
		"mdbx_cgo.go:viewWithStartupCompletion",
		"mdbx_cgo.go:viewWithStartupCompletion",
		"mdbx_cgo.go:initializeLocked",
		"mdbx_cgo.go:inspectOpenLocked",
		"mdbx_cgo.go:poison",
		"mdbx_cgo.go:poison",
		"mdbx_cgo.go:consumeFailure",
		"mdbx_cgo.go:consume",
		"mdbx_cgo.go:consume",
		"mdbx_cgo.go:consume",
		"mdbx_cgo.go:consume",
		"obsolete_raw_cgo.go:Store-unsafe-escape",
		"tree_initialization_cgo.go:initializeTreePairLockedV1:s.canonicalOwnerVerified = true",
		"tree_stream_cgo.go:scopeCompileV1:scope.databaseID, scope.config = e.reader.databaseID, e.reader.treeConfig",
	}
	if strings.Join(storeWrites, "|") != strings.Join(wantStoreWrites, "|") || strings.Join(packageStoreWriteOwners, "|") != strings.Join(wantStoreOwners, "|") {
		t.Fatalf("Store publication/clear ownership drifted: %v / %v", storeWrites, packageStoreWriteOwners)
	}
	var entryUses, fieldSlices []string
	declared := packageNames(files)
	for _, filename := range names {
		fieldSlices = append(fieldSlices, protectedSlices(typeProofs, fset, filename, files[filename], sources[filename], declared)...)
		entryUses = append(entryUses, treeEntryUses(filename, files[filename])...)
	}
	wantFieldSlices := []string{}
	require(slices.Equal(fieldSlices, wantFieldSlices), "slices of protected fields drifted: %v", fieldSlices)
	wantEntryUses := []string{
		"entry_inventory_visit_cgo.go:pointV1:operationV1", "entry_inventory_visit_cgo.go:fetchV1:operationV1",
		"tree_compose_cgo.go:package:exactEmpty", "tree_compose_cgo.go:snapshotMatchV1:exactEmpty", "tree_compose_cgo.go:pairVerdictV1:exactEmpty",
		"tree_image_cgo.go:UpdateImageV1:treeEntryGateV1",
		"tree_initialization_cgo.go:package:treeInitialCallV1", "tree_initialization_cgo.go:InitializeTreePairV1:treeInitialCallV1",
		"tree_initialization_cgo.go:InitializeTreePairV1:treeEntryGateV1", "tree_initialization_cgo.go:InitializeTreePairV1:initializeTreePairLockedV1",
		"tree_initialization_cgo.go:initializeTreePairLockedV1:treeInitialCallV1", "tree_initialization_cgo.go:initializeTreePairLockedV1:treeInitialFundedV1",
		"tree_initialization_cgo.go:admitV1:treeInitialCallV1",
		"tree_initialization_cgo.go:treeInitialFundedV1:treeInitialCallV1", "tree_initialization_cgo.go:treeInitialFundedV1:treeEntryLockedV1",
		"tree_initialization_cgo.go:treeInitialFundedV1:planV1", "tree_initialization_cgo.go:treeInitialFundedV1:treeEntryLockedV1",
		"tree_initialization_cgo.go:planV1:treeInitialCallV1", "tree_initialization_cgo.go:planV1:operationV1",
		"tree_initialization_cgo.go:operationV1:treeInitialCallV1", "tree_initialization_cgo.go:operationV1:exactEmpty",
		"tree_initialization_cgo.go:rootV1:treeInitialCallV1", "tree_stream_cgo.go:package:exactEmpty",
		"tree_stream_cgo.go:UpdateTreeV1:treeEntryGateV1", "tree_stream_cgo.go:UpdateTreeV1:treeEntryLockedV1",
		"tree_stream_cgo.go:treeOwnPlanV1:exactEmpty", "tree_stream_cgo.go:treeOwnPlanV1:exactEmpty",
	}
	require(slices.Equal(entryUses, wantEntryUses), "tree entry, publisher and plan binding uses drifted: %v", entryUses)
	require(planHandovers(files["tree_initialization_cgo.go"]) == 1, "the funded entry no longer hands over the plan of planV1 unchanged")
	if !strings.HasPrefix(production, "//go:build cgo && (darwin || linux) && (amd64 || arm64)\n") || strings.Count(production, "os.OpenFile(") != 1 || strings.Contains(production, "os.WriteFile(") || strings.Contains(production, "os.Create(") {
		t.Fatal("production build expression or native-file ownership drifted")
	}
}

type initWriteCase struct {
	name, source string
	protected    bool
}

// initWriteCases are complete targets, aliases, whole objects and reads.
func initWriteCases() []initWriteCase {
	in := func(body string) string { return "func f(x *Store) { " + body + " }" }
	return []initWriteCase{
		{"plain field", in(`x.canonicalOwnerVerified = true`), true},
		{"parenthesized field", in(`(x.canonicalOwnerVerified) = true`), true},
		{"parenthesized field through local pointer alias", in(`y := x; (y.canonicalOwnerVerified) = true`), true},
		{"nested parentheses and receiver", in(`(((x)).canonicalOwnerVerified) = true`), true},
		{"second tuple target", in(`_, (x.canonicalOwnerVerified) = 0, true`), true},
		{"captured closure", in(`func() { (x.canonicalOwnerVerified) = true }()`), true},
		{"range clause", in(`for _, (x.canonicalOwnerVerified) = range []bool{true} {}`), true},
		{"field pointer alias", in(`p := &x.canonicalOwnerVerified; *p = true`), true},
		{"parenthesized whole object", in(`(*x) = Store{}`), true},
		{"inert read through local pointer alias", in(`y := x; value := (y.canonicalOwnerVerified); _ = value`), false},
		{"dead local value", in(`value := x.canonicalOwnerVerified; value = true; _ = value`), false},
		{"package function value", `var publish = func(x *Store) { x.canonicalOwnerVerified = true }`, true},
		{"grouped package function value", `var ( other = 1; publish = func(x *Store) { y := x; (y.canonicalOwnerVerified) = true } )`, true},
		{"package function read", `var read = func(x *Store) bool { return x.canonicalOwnerVerified }`, false},
		{"read into another field", in(`x.other = (x.canonicalOwnerVerified)`), false},
	}
}

// initPartialWriteCases are the Reader permission, increments, targets inside a field and parameters of package function literals.
func initPartialWriteCases() []initWriteCase {
	in := func(body string) string { return "func f(x *Store) { " + body + " }" }
	return []initWriteCase{
		{"Reader permission copy", `func f(r *Reader) { r.ownerVerified = true }`, true},
		{"Reader permission read", `func f(r *Reader) bool { return r.ownerVerified }`, false},
		{"increment", in(`x.format++`), true},
		{"parenthesized decrement", in(`(x.terminalTruth)--`), true},
		{"increment inside a field", in(`x.config.Flags++`), true},
		{"increment of another field", in(`x.count++`), false},
		{"increment through a local pointer", in(`n := new(int); *n++`), false},
		{"selector inside a field", in(`x.config.Flags = 1`), true},
		{"index inside a field", in(`x.dbis[0] = 1`), true},
		{"slice index inside a parenthesized field", in(`(x.databaseID)[1:][0] = 1`), true},
		{"range clause inside a field", in(`for x.dbis[0] = range 3 {}`), true},
		{"index by a protected field", in(`y := []int{0}; y[x.format] = 1`), false},
		{"same field name in another struct", `type Copy struct { databaseID [32]byte }; func f(c *Copy) { c.databaseID = [32]byte{} }`, true},
		{"scalar helper beside a field address", `var set = func(n *uint32) { *n = 1 }; func f(x *Store) { set(&x.config.PageSize) }`, false},
		{"package literal scalar parameter", `var set = func(n *uint64) { *n = 1 }`, false},
		{"nested package literal scalar parameters", `var set = func(n *uint64) { func(m *uint64) { *n, *m = 1, 2 }(n) }`, false},
		{"package literal whole Store", `var set = func(x *Store) { *x = Store{} }`, true},
		{"local alias of Store behind a parameter", `var set = func() { type R = Store; func(x *R) { *x = R{} }(nil) }`, true},
		{"local type hiding a package scalar", `type count uint64; var set = func() { type count = Store; func(x *count) { *x = count{} }(nil) }`, true},
		{"local type hiding a builtin", `var set = func() { type byte = Store; func(x *byte) { *x = byte{} }(nil) }`, true},
		{"local type hiding a copied aggregate", `type Row struct { n uint64 }; var set = func() { type Row = Store; func(x *Row) { *x = Row{} }(nil) }`, true},
		{"package literal shadowed parameter", `var set = func(n *uint64) { func(n *Store) { *n = Store{} }(nil) }`, true},
	}
}

func TestTreeInitialPairV1WriterCensus(t *testing.T) {
	for _, row := range append(initWriteCases(), initPartialWriteCases()...) {
		t.Run(row.name, func(t *testing.T) {
			file, got := initCensusSource(t, row.source), false
			proof := assignmentTypes(map[string]*ast.File{"guard.go": file})
			visitDeclarations(file, func(fn *ast.FuncDecl, node ast.Node) { got = got || protectedStoreWrite(proof, fn, node) })
			if got != row.protected {
				t.Fatalf("protected=%v, want %v", got, row.protected)
			}
		})
	}
}

type initReachCase struct {
	name, source string // files of one package, separated by a line of three dashes
	want         []string
	reach        string // address, slice, escape or format change of a protected field or object
}

// initCompositeCases are composite literals under declared, omitted and local type names.
func initCompositeCases() []initReachCase {
	return []initReachCase{
		{"named type", `var x = Store{canonicalOwnerVerified: true}`, []string{"Store"}, ""},
		{"alias", `type Alias = Store; var x = &Alias{canonicalOwnerVerified: true}`, []string{"Store"}, ""},
		{"omitted pointer element", `var x = []*Store{{canonicalOwnerVerified: true}}`, []string{"Store"}, ""},
		{"omitted array element", `var x = [...]Reader{1: {ownerVerified: true}}`, []string{"Reader"}, ""},
		{"omitted map key and value", `var x = map[Reader]Store{{ownerVerified: true}: {canonicalOwnerVerified: true}}`, []string{"Reader", "Store"}, ""},
		{"omitted nested element of a named type", `type Rows [][]*Store; var x = Rows{{{canonicalOwnerVerified: true}}}`, []string{"Store"}, ""},
		{"omitted element without members", `var x = []Store{{}}`, nil, ""},
		{"omitted element of another type", `type Row struct { store *Store }; var x = []Row{{store: nil}}`, nil, ""},
		{"local alias", `func f() { type R = Reader; x := &R{ownerVerified: true}; _ = x }`, []string{"Reader"}, ""},
		{"local defined type", `func f() { type S Store; _ = S{canonicalOwnerVerified: true} }`, []string{"Store"}, ""},
		{"local type name for omitted elements", `func f() { type R []*Reader; _ = R{{ownerVerified: true}} }`, []string{"Reader"}, ""},
		{"local alias hiding a package type", `type Row struct{ ownerVerified bool }; func f() { type Row = Reader; _ = Row{ownerVerified: true} }`, []string{"Reader"}, ""},
		{"local type hiding Reader", `func f() { type Reader struct{ ownerVerified bool }; _ = Reader{ownerVerified: true} }`, nil, ""},
		{"local alias of Store named Reader", `func f() { type Reader = Store; _ = Reader{canonicalOwnerVerified: true} }`, []string{"Store"}, ""},
		{"instance of a generic alias", `type R[T any] = Reader; var x = R[int]{ownerVerified: true}`, []string{"Reader"}, ""},
		{"local name for an instance of two arguments", `type S[K, V any] = Store; func f() { type L = S[int, bool]; _ = &L{canonicalOwnerVerified: true} }`, []string{"Store"}, ""},
		{"argument of a generic element", `type L[K, T any] []T; var x = L[int, *Reader]{{ownerVerified: true}}`, []string{"Reader"}, ""},
		{"argument beside a generic element", `type L[K, T any] []K; var x = L[int, Reader]{{ownerVerified: true}}`, nil, ""},
		{"argument beside an inner instance", `type M[K comparable, V any] map[K]V; type Key struct{ f any }; var x = M[Key, *Reader]{{f: M[int, int]{1: 2}}: {ownerVerified: true}}`, []string{"Reader"}, ""},
		{"other argument beside an inner instance", `type M[K comparable, V any] map[K]V; type Key struct{ f any }; type Row struct{ ownerVerified bool }; var x = M[Key, Row]{{f: M[int, *Reader]{1: nil}}: {ownerVerified: true}}`, nil, ""},
		{"argument through two generic types", `type L[T any] []T; type N[T any] []L[T]; var x = N[Reader]{{{ownerVerified: true}}}`, []string{"Reader"}, ""},
		{"instance of another generic type", `type Row[T any] struct{ ownerVerified bool; next *T }; var x = Row[Reader]{ownerVerified: true}`, nil, ""},
		{"cyclic type names", `type A = B; type B = A; var x = A{ownerVerified: true}`, nil, ""},
		{"local type outside its block", `func f() { { type Reader struct{}; _ = Reader{} }; _ = Reader{ownerVerified: true} }`, []string{"Reader"}, ""},
	}
}

// initReachCases are addresses and conversions of protected fields and objects.
func initReachCases() []initReachCase {
	return []initReachCase{
		{"Store permission address", `func f(x *Store) *bool { return &x.canonicalOwnerVerified }`, nil, "address"},
		{"Reader permission address", `func f(r *Reader) *bool { return &(r.ownerVerified) }`, nil, "address"},
		{"address of an identity byte", `func f(x *Store) *byte { return &x.databaseID[0] }`, nil, "address"},
		{"address of a configuration part", `func f(r *Reader) *uint32 { return &(r.treeConfig).PageSize }`, nil, "address"},
		{"address of a configuration field", `var set = func(n *uint32) { *n = 1 }; func f(x *Store) { set(&x.config.PageSize) }`, nil, "address"},
		{"address indexed by the format", `func f(x *Store, y []byte) *byte { return &y[x.format] }`, nil, ""},
		{"address of another field", `func f(x *Store) *bool { return &x.other }`, nil, ""},
		{"conversion of a Store", `func f(x *Store) { _ = unsafe.Pointer(x) }`, nil, "escape"},
		{"conversion through a local type name", `func f(x *Store) { type P = unsafe.Pointer; _ = P(x) }`, nil, "escape"},
		{"conversion through a package type name", `type P unsafe.Pointer; func f(x *Store) { _ = P(x) }`, nil, "escape"},
		{"conversion through an instance of a generic alias", `type P[T any] = unsafe.Pointer; func f(x *Store) { _ = P[int](x) }`, nil, "escape"},
		{"conversion of a scalar", `func f(x *uint32) { type P = unsafe.Pointer; _ = P(x) }`, nil, ""},
		{"conversion of a local scalar name", `var f = func() { type byte = Store; func(x *byte) { _ = unsafe.Pointer(x) }(nil) }`, nil, "escape"},
		{"parameter of a pointer alias", `type ref = *Store; func f(x ref) { _ = unsafe.Pointer(x) }`, nil, "escape"},
		{"parameter of a defined pointer type", `type ref *Store; type again ref; func f(x again) { _ = unsafe.Pointer(x) }`, nil, "escape"},
		{"parameter of a local pointer type", `type ref = *uint32; var f = func() { type ref = *Store; func(x ref) { _ = unsafe.Pointer(x) }(nil) }`, nil, "escape"},
		{"parameter of a scalar pointer type", `type count uint32; type ref *count; func f(x ref) { _ = unsafe.Pointer(x) }`, nil, ""},
		{"parameter of a local scalar pointer type", `type ref = *Store; var f = func() { type ref = *uint32; func(x ref) { _ = unsafe.Pointer(x) }(nil) }`, nil, ""},
		{"parameter of a type parameter", `func f[P ~*Store](x P) { _ = unsafe.Pointer(x) }`, nil, "escape"},
		{"parameter of a generic pointer type", `type ref[T any] *T; func f(x ref[Store]) { _ = unsafe.Pointer(x) }`, nil, "escape"},
		{"parameter of an integer", `func f(x uintptr) { _ = unsafe.Pointer(x) }`, nil, ""},
		{"renamed import", `package p; import u "unsafe"; type Store struct{}; func f(x *Store) { _ = u.Pointer(x) }`, nil, "escape"},
		{"type name behind a renamed import", "func f(x *Store) { _ = P(x) }\n---\npackage p; import u \"unsafe\"; type P = u.Pointer", nil, "escape"},
		{"import in back quotes", "package p; import `unsafe`; type Store struct{}; func f(x *Store) { _ = unsafe.Pointer(x) }", nil, "escape"},
		{"scalar behind an import in back quotes", "package p; import `unsafe`; func f(x *uint32) { _ = unsafe.Pointer(x) }", nil, ""},
		{"unsafe of another path", `package p; import "example/unsafe"; type Store struct{}; func f(x *Store) { _ = unsafe.Pointer(x) }`, nil, ""},
	}
}

// initFormatCases are uses of the atomic format field.
func initFormatCases() []initReachCase {
	return []initReachCase{
		{"format store", `func f(x *Store) { x.format.Store(3) }`, nil, "format"},
		{"format swap", `func f(x *Store) { _ = (x.format).Swap(3) }`, nil, "format"},
		{"format compare and swap", `func f(x *Store) { x.format.CompareAndSwap(2, 3) }`, nil, "format"},
		{"format add", `func f(x *Store) { x.format.Add(1) }`, nil, "format"},
		{"format and", `func f(x *Store) { x.format.And(1) }`, nil, "format"},
		{"format or", `func f(x *Store) { x.format.Or(1) }`, nil, "format"},
		{"format method value", `var set = func(x *Store) func(uint32) uint32 { return x.format.Swap }`, nil, "format"},
		{"format load", `func f(x *Store) uint32 { load := x.format.Load; return load() + x.format.Load() }`, nil, ""},
		{"swap of another field", `func f(x *Store) { x.count.Swap(3) }`, nil, ""},
	}
}

// initSliceCases are slices of protected fields by use.
func initSliceCases() []initReachCase {
	return []initReachCase{
		{"slice of the identity", `func f(x *Store) { id := x.databaseID[:]; id[0] = 1 }`, nil, "slice"},
		{"slice of another field", `func f(x *Store) []byte { return x.rows[:] }`, nil, ""},
		{"length", `func f(x *Store) int { return len(x.databaseID[:]) }`, nil, ""},
		{"capacity", `func f(x *Store) int { return cap((x.databaseID[:])) }`, nil, ""},
		{"equality", `func f(x *Store, y []byte) bool { return bytes.Equal(y, x.databaseID[:]) }`, nil, ""},
		{"order", `func f(x *Store, y []byte) int { return bytes.Compare(x.databaseID[:], y) }`, nil, ""},
		{"copy source", `func f(x *Store, y []byte) { copy(y, x.databaseID[:]) }`, nil, ""},
		{"append source", `func f(x *Store, y []byte) []byte { return append(y, x.databaseID[:]...) }`, nil, ""},
		{"length of a second slice", `func f(x *Store) int { return len(x.databaseID[:][1:]) }`, nil, ""},
		{"range operand", `func f(x *Store) { for _, b := range x.databaseID[:] { _ = b } }`, nil, ""},
		{"range operand beside a protected target", `func f(x *Store) { for _, x.databaseID[0] = range x.databaseID[:] {} }`, nil, "slice"},
		{"string conversion", `func f(x *Store) string { return string(x.databaseID[:]) }`, nil, ""},
		{"hidden string", `type string []byte; func f(x *Store) string { return string(x.databaseID[:]) }`, nil, "slice"},
		{"element value", `func f(x *Store) byte { b := x.databaseID[:][0]; return b + (x.databaseID[1:])[1] }`, nil, ""},
		{"assigned element", `func f(x *Store) { x.databaseID[:][0] = 1 }`, nil, "slice"},
		{"assigned element in a tuple", `func f(x *Store, y []byte) { y[0], (x.databaseID[:][0]) = 1, 2 }`, nil, "slice"},
		{"incremented element", `func f(x *Store) { x.databaseID[:][0]++ }`, nil, "slice"},
		{"addressed element", `func f(x *Store) *byte { return &x.databaseID[:][0] }`, nil, "addressslice"},
		{"ranged element", `func f(x *Store) { for x.databaseID[:][0] = range 3 {} }`, nil, "slice"},
		{"assigned part of an element", `func f(x *Store) { x.dbis[:][0].Rank = 1 }`, nil, "slice"},
		{"method of an element", `func f(x *Store) { x.dbis[:][0].set() }`, nil, "slice"},
		{"array conversion", `func f(x *Store) [32]byte { return [32]byte(x.databaseID[:]) }`, nil, ""},
		{"named array conversion", `type id [32]byte; func f(x *Store) id { return id(x.databaseID[:]) }`, nil, ""},
		{"array pointer conversion", `func f(x *Store) *[32]byte { return (*[32]byte)(x.databaseID[:]) }`, nil, "slice"},
		{"named array pointer conversion", `type ref *[32]byte; func f(x *Store) ref { return ref(x.databaseID[:]) }`, nil, "slice"},
		{"slice conversion", `func f(x *Store) []byte { return []byte(x.databaseID[:]) }`, nil, "slice"},
		{"clone source", `func f(x *Store) []byte { return bytes.Clone(x.databaseID[:]) }`, nil, ""},
		{"blank assignment", `func f(x *Store) { _ = x.databaseID[:] }`, nil, ""},
		{"blank declaration", `func f(x *Store) { var _ = (x.databaseID[:]) }`, nil, ""},
		{"named assignment beside a blank one", `func f(x *Store, y []byte) { _, id := y, x.databaseID[:]; id[0] = 1 }`, nil, "slice"},
		{"named declaration", `func f(x *Store) { var id = x.databaseID[:]; id[0] = 1 }`, nil, "slice"},
		{"blank result of a call", `func f(x *Store) { _ = set(x.databaseID[:]) }`, nil, "slice"},
		{"copy destination", `func f(x *Store, y []byte) { copy(x.databaseID[:], y) }`, nil, "slice"},
		{"append destination", `func f(x *Store, y []byte) { _ = append(x.databaseID[:0], y...) }`, nil, "slice"},
		{"append element", `func f(x *Store, y [][]byte) { _ = append(y, x.databaseID[:]) }`, nil, "slice"},
		{"returned slice", `func f(x *Store) []byte { return x.databaseID[:] }`, nil, "slice"},
		{"argument of another call", `func f(x *Store) { clear(x.databaseID[:]) }`, nil, "slice"},
		{"argument of another bytes function", `func f(x *Store) []byte { return bytes.TrimSpace(x.databaseID[:]) }`, nil, "slice"},
		{"element of a literal", `func f(x *Store) { _ = [][]byte{x.databaseID[:]} }`, nil, "slice"},
		{"hidden len parameter", `func f(x *Store, len func([]byte) int) int { return len(x.databaseID[:]) }`, nil, "slice"},
		{"len of another package file", "func f(x *Store) int { return len(x.databaseID[:]) }\n---\npackage p; func len(b []byte) int { b[0] = 1; return 0 }", nil, "slice"},
		{"method named len", "func f(x *Store) int { return len(x.databaseID[:]) }\n---\npackage p; type row struct{}; func (row) len() {}", nil, ""},
		{"hidden bytes parameter", `func f(x *Store, bytes helper) bool { return bytes.Equal(x.databaseID[:], nil) }`, nil, "slice"},
		{"bytes of another path", `package p; import "example/bytes"; func f(x *Store) bool { return bytes.Equal(x.databaseID[:], nil) }`, nil, "slice"},
	}
}

func TestTreeInitialPairV1CompositeCensus(t *testing.T) {
	for _, row := range slices.Concat(initCompositeCases(), initReachCases(), initFormatCases(), initSliceCases()) {
		t.Run(row.name, func(t *testing.T) {
			first, second, _ := strings.Cut(row.source, "\n---\n")
			file, reach := initCensusSource(t, first), ""
			files := map[string]*ast.File{"guard.go": file}
			if second != "" {
				files["other.go"] = initCensusSource(t, second)
			}
			types := packageTypeProofs(files)
			reads := readSlices(types, file, packageNames(files))
			got, pointers := protectedComposites(types, file), unsafePointers(files)
			visitDeclarations(file, func(fn *ast.FuncDecl, node ast.Node) {
				if protectedAddress(node) {
					reach += "address"
				}
				if protectedSlice(reads, node) {
					reach += "slice"
				}
				if pointerEscape(types, pointers, fn, node) {
					reach += "escape"
				}
				if formatMutator(node) {
					reach += "format"
				}
			})
			if !slices.Equal(got, row.want) || reach != row.reach {
				t.Fatalf("composites=%v reach=%q, want %v/%q", got, reach, row.want, row.reach)
			}
		})
	}
}

func TestTreeInitialPairV1PlanHandover(t *testing.T) {
	in := func(body string) string {
		return "func (s *Store) treeInitialFundedV1(call *treeInitialCallV1, other *Store) { " + body + " }"
	}
	for _, row := range []struct {
		name, source string
		want         int
	}{
		{"method value", in(`e := s.treeEntryLockedV1(call.account, call.planV1); _ = e`), 1},
		{"other names", `func (x *Store) treeInitialFundedV1(c *treeInitialCallV1) { func() { x.treeEntryLockedV1(c.account, (c.planV1)) }() }`, 1},
		{"wrapped plan", in(`s.treeEntryLockedV1(call.account, func(r *Reader) (TreeOperationV1, error) { return call.planV1(r) })`), 0},
		{"plan of a local call", in(`{ call := &treeInitialCallV1{}; s.treeEntryLockedV1(call.account, call.planV1) }`), 0},
		{"plan of another parameter", in(`s.treeEntryLockedV1(call.account, other.planV1)`), 0},
		{"another entry", in(`s.treeEntryGateV1(call.account, call.planV1)`), 0},
		{"another method", in(`s.treeEntryLockedV1(call.account, call.operationV1)`), 0},
		{"two handovers", in(`s.treeEntryLockedV1(call.account, call.planV1); s.treeEntryLockedV1(call.account, call.planV1)`), 2},
		{"another function", `func f(s *Store, call *treeInitialCallV1) { s.treeEntryLockedV1(call.account, call.planV1) }`, 0},
	} {
		t.Run(row.name, func(t *testing.T) {
			if got := planHandovers(initCensusSource(t, row.source)); got != row.want {
				t.Fatalf("plan handovers=%d, want %d", got, row.want)
			}
		})
	}
}

// initCensusSource parses declaration beside a Store type, or as it stands when it has its own package clause.
func initCensusSource(t *testing.T, declaration string) *ast.File {
	t.Helper()
	if !strings.HasPrefix(declaration, "package ") {
		declaration = `package p; import "bytes"; import "unsafe"; type Store struct { canonicalOwnerVerified, other bool }; ` + declaration
	}
	file, err := parser.ParseFile(token.NewFileSet(), "guard.go", declaration, 0)
	if err != nil {
		t.Fatal(err)
	}
	return file
}

func TestTreeInitialPairV1EntryUses(t *testing.T) {
	for _, row := range []struct {
		name, source string
		want         []string
	}{
		{"generic entry call", `func (s *Store) UpdateTreeV1() { s.initializeTreePairLockedV1() }`, []string{"guard.go:UpdateTreeV1:initializeTreePairLockedV1"}},
		{"method value", `func f(s *Store) { run := s.InitializeTreePairV1; run() }`, []string{"guard.go:f:InitializeTreePairV1"}},
		{"package method expression", `var run = (*Store).initializeTreePairLockedV1`, []string{"guard.go:package:initializeTreePairLockedV1"}},
		{"plan binding", `var pair = TreePairV1{exactEmpty: true}`, []string{"guard.go:package:exactEmpty"}},
		{"plan method value", `func f(c any) { _ = c.(interface{ planV1() }).planV1 }`, []string{"guard.go:f:planV1", "guard.go:f:planV1"}},
		{"plan of a new call", `func f(id [32]byte) { c := treeInitialCallV1{}; c.operationV1(id) }`, []string{"guard.go:f:treeInitialCallV1", "guard.go:f:operationV1"}},
		{"plan method expression", `var plan = (*treeInitialCallV1).planV1`, []string{"guard.go:package:treeInitialCallV1", "guard.go:package:planV1"}},
		{"alias of the call type", `type call = treeInitialCallV1`, []string{"guard.go:package:treeInitialCallV1"}},
		{"embedded call type", `type wrapper struct { *treeInitialCallV1 }`, []string{"guard.go:package:treeInitialCallV1"}},
		{"funded entry value", `func f(s *Store) { run := s.treeInitialFundedV1; _ = run }`, []string{"guard.go:f:treeInitialFundedV1"}},
		{"declaration and string", `func (s *Store) InitializeTreePairV1() { _ = "InitializeTreePairV1" }`, nil},
	} {
		t.Run(row.name, func(t *testing.T) {
			if got := treeEntryUses("guard.go", initCensusSource(t, row.source)); !slices.Equal(got, row.want) {
				t.Fatalf("entry uses=%v, want %v", got, row.want)
			}
		})
	}
}

func TestStorageAuthorityV1CodecStoreWriteGuard(t *testing.T) {
	for _, row := range []struct {
		name, source string
		protected    bool
	}{
		{"byte slice", `package p; func f(out *[]byte) { *out = nil }`, false},
		{"named scalar", `package p; type count uint64; func f(n *count) { *n = 1 }`, false},
		{"renamed Store", `package p; type Store struct{}; func f(x *Store) { *x = Store{} }`, true},
		{"parenthesized Store", `package p; type Store struct{}; func f(x *Store) { (*x) = Store{} }`, true},
		{"Store alias", `package p; type Store struct{}; type Alias = Store; func f(x *Alias) { *x = Alias{} }`, true},
		{"Store pointer alias", `package p; type Store struct{}; type Pointer = *Store; func f(x Pointer) { *x = Store{} }`, true},
		{"unresolved", `package p; func f(x *Missing) { *x = Missing{} }`, true},
		{"unsupported pointer", `package p; func f(x **byte) { *x = nil }`, true},
		{"builtin shadow", `package p; type Store struct{}; type byte = Store; func f(x *[]byte) { *x = nil }`, true},
		{"local alias", `package p; type Store struct{}; func f(x *Store) { y := x; *y = Store{} }`, true},
		{"nested block shadow", `package p; type Store struct{}; func f(out *[]byte) { { out := &Store{}; *out = Store{} } }`, true},
		{"inner function shadow", `package p; type Store struct{}; func f(out *[]byte) { func(out *Store) { *out = Store{} }(&Store{}) }`, true},
		{"generic builtin shadow", `package p; func f[byte any](out *byte, value byte) { *out = value }`, true},
		{"generic package type shadow", `package p; type count uint64; func f[count any](out *count, value count) { *out = value }`, true},
		{"generic pointer type shadow", `package p; type Ptr = *uint64; func f[Ptr ~*T, T any](out Ptr, value T) { *out = value }`, true},
		{"generic receiver shadow", `package p; type Count uint64; type Box[Count any] struct{}; func (b Box[Count]) f(out *Count, value Count) { *out = value }`, true},
		{"copied aggregate", `package p; type Store struct{}; type Image struct { data *Store; n uint64 }; type Row struct { image Image; bytes []byte }; func f(x *Row) { *x = Row{} }`, false},
		{"copied aggregate renamed", `package p; type Store struct{}; type Image struct { data *Store; n uint64 }; type Row struct { image Image; bytes []byte }; func f(unrelated *Row) { *unrelated = Row{} }`, false},
		{"copied alias renamed", `package p; type Image struct { n uint64 }; type Row struct { image Image; data *Image }; type Alias = Row; func f(renamed *Alias) { (*(renamed)) = Alias{} }`, false},
		{"copied embedded value", `package p; type Value struct { n uint64 }; type Row struct { Value; words [2]Value }; func f(x *Row) { *x = Row{} }`, false},
		{"explicit field alias", `package p; type Image struct { n uint64 }; type Alias = Image; type Owner struct { image *Alias }; type Receiver = Owner; func (r *Receiver) f() { *((r).image) = Alias{} }`, false},
		{"Reader field", `package p; type Reader struct{}; type Alias = Reader; type Owner struct { reader *Alias }; func (r *Owner) f() { *r.reader = Alias{} }`, true},
		{"Store field", `package p; type Store struct{}; type Owner struct { store *Store }; func (r *Owner) f() { *r.store = Store{} }`, true},
		{"pointer field copied", `package p; type Reader struct{}; type Owner struct { reader *Reader }; func f(r *Owner) { *r = Owner{} }`, false},
		{"direct Reader", `package p; type Reader struct{}; func f(x *Reader) { *x = Reader{} }`, true},
		{"Reader alias", `package p; type Reader struct{}; type Alias = Reader; func f(x *Alias) { *x = Alias{} }`, true},
		{"Reader pointer alias", `package p; type Reader struct{}; type Pointer = *Reader; func f(x Pointer) { *x = Reader{} }`, true},
		{"named Store value", `package p; type Store struct{}; type Row struct { value Store }; func f(x *Row) { *x = Row{} }`, true},
		{"named Reader value", `package p; type Reader struct{}; type Row struct { value Reader }; func f(x *Row) { *x = Row{} }`, true},
		{"embedded Reader", `package p; type Reader struct{}; type Row struct { Reader }; func f(x *Row) { *x = Row{} }`, true},
		{"embedded Store", `package p; type Store struct{}; type Row struct { Store }; func f(x *Row) { *x = Row{} }`, true},
		{"nested alias value", `package p; type Store struct{}; type Alias = Store; type Row struct { nested struct { value Alias } }; func f(x *Row) { *x = Row{} }`, true},
		{"nested Reader value", `package p; type Reader struct{}; type Row struct { nested struct { value Reader } }; func f(x *Row) { *x = Row{} }`, true},
		{"fixed protected array", `package p; type Reader struct{}; type Alias = Reader; type Row struct { values [2]Alias }; func f(x *Row) { *x = Row{} }`, true},
		{"fixed Store array", `package p; type Store struct{}; type Row struct { values [2]Store }; func f(x *Row) { *x = Row{} }`, true},
		{"unknown field type", `package p; type Row struct { value Missing }; func f(x *Row) { *x = Row{} }`, true},
		{"unknown pointer endpoint", `package p; type Row struct { value *Missing }; func f(x *Row) { *x = Row{} }`, true},
		{"unknown target field", `package p; type Row struct { n uint64 }; func f(x *Row) { *x.missing = 0 }`, true},
		{"ambiguous type", `package p; type Row struct { n uint64 }; type Row struct { other uint64 }; func f(x *Row) { *x = Row{} }`, true},
		{"ambiguous field", `package p; type Value struct{}; type Row struct { value *Value; value *Value }; func f(x *Row) { *x.value = Value{} }`, true},
		{"ambiguous copied field", `package p; type Row struct { n uint64; n uint64 }; func f(x *Row) { *x = Row{} }`, true},
		{"cyclic aliases", `package p; type Row = Other; type Other = Row; func f(x *Row) { *x = Row{} }`, true},
		{"cyclic field owner", `package p; type Row = Other; type Other = Row; func f(x *Row) { *x.value = 0 }`, true},
		{"cyclic values", `package p; type Row struct { next [1]Row }; func f(x *Row) { *x = Row{} }`, true},
		{"pointer alias field", `package p; type Value struct{}; type Pointer = *Value; type Row struct { value Pointer }; func f(x *Row) { *x = Row{} }`, true},
		{"local pointer alias", `package p; type Value struct{}; type Pointer = *Value; func f(x Pointer) { *x = Value{} }`, true},
		{"local declaration binding", `package p; type Row struct { n uint64 }; func f(x *Row) { type Row struct{}; func(x *Row) { *x = Row{} }(nil) }`, true},
		{"generic field type", `package p; type Box[T any] struct { value T }; type Row struct { box Box[uint64] }; func f(x *Row) { *x = Row{} }`, true},
		{"promoted field unsupported", `package p; type Value struct{}; type Base struct { value *Value }; type Row struct { Base }; func f(x *Row) { *x.value = Value{} }`, true},
		{"bound grouped import", `package p; import "unsafe"; type Row struct { key, value unsafe.Pointer }; func f(x *Row) { *x = Row{} }`, false},
		{"bound import in back quotes", "package p; import `unsafe`; type Row struct { key, value unsafe.Pointer }; func f(x *Row) { *x = Row{} }", false},
		{"bound import alias", `package p; import native "unsafe"; type Row struct { value native.Pointer }; func f(x *Row) { *x = Row{} }`, false},
		{"unbound import", `package p; type Row struct { value native.Pointer }; func f(x *Row) { *x = Row{} }`, true},
		{"blank import unbound", `package p; import _ "unsafe"; type Row struct { value _.Pointer }; func f(x *Row) { *x = Row{} }`, true},
		{"shadowed import", `package p; import "unsafe"; type unsafe struct{}; type Row struct { value unsafe.Pointer }; func f(x *Row) { *x = Row{} }`, true},
		{"ambiguous import", `package p; import native "unsafe"; import native "reflect"; type Row struct { value native.Pointer }; func f(x *Row) { *x = Row{} }`, true},
		{"declaring file import", "package p; import \"unsafe\"; type Image struct { data unsafe.Pointer }\n---\npackage p; type Row struct { image Image }; func f(x *Row) { *x = Row{} }", false},
		{"wrong file import", "package p; type Image struct { data unsafe.Pointer }\n---\npackage p; import \"unsafe\"; type Row struct { image Image }; func f(x *Row) { *x = Row{} }", true},
	} {
		t.Run(row.name, func(t *testing.T) {
			fset := token.NewFileSet()
			files := map[string]*ast.File{}
			var file *ast.File
			for i, source := range strings.Split(row.source, "\n---\n") {
				name := fmt.Sprintf("guard%d.go", i)
				parsed, err := parser.ParseFile(fset, name, source, 0)
				if err != nil {
					t.Fatal(err)
				}
				files[name], file = parsed, parsed
			}
			proof := assignmentTypes(files)
			var fn *ast.FuncDecl
			for _, declaration := range file.Decls {
				if candidate, ok := declaration.(*ast.FuncDecl); ok && candidate.Name.Name == "f" {
					fn = candidate
				}
			}
			if fn == nil {
				t.Fatal("missing fixture function")
			}
			var got bool
			ast.Inspect(fn.Body, func(node ast.Node) bool {
				assignment, ok := node.(*ast.AssignStmt)
				if !ok {
					return true
				}
				for _, lhs := range assignment.Lhs {
					got = got || protectedWholePointerWrite(proof, fn, lhs)
				}
				return true
			})
			if got != row.protected {
				t.Fatalf("protected=%v, want %v", got, row.protected)
			}
		})
	}
}

func updateNativePlan(t *testing.T, mutations ...Mutation) []ownedMutation {
	t.Helper()
	plan, err := updateOwnedBatch(Batch{Mutations: mutations})
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

func runNativeUpdate(t *testing.T, store *Store, plan []ownedMutation) updateNativeOutcome {
	t.Helper()
	var outcome updateNativeOutcome
	err := store.View(func(reader *Reader) error {
		outcome = store.updateNative(plan, nil, reader.txn)
		return outcome.valid()
	})
	if err != nil {
		t.Fatal(err)
	}
	return outcome
}

func requireUpdateValue(t *testing.T, store *Store, dbi DBI, key, want []byte, present bool) {
	t.Helper()
	mustEnvironment(t, store.View(func(reader *Reader) error {
		got, found, err := reader.Get(dbi, key)
		if err != nil || found != present || !bytes.Equal(got, want) {
			return fmt.Errorf("update image=%x/%v/%w", got, found, err)
		}
		return nil
	}))
}

func requireUpdateTruth(t *testing.T, outcome updateNativeOutcome, truth CommitTruth, commitAttempted bool, primary, secondary error) {
	t.Helper()
	if err := outcome.valid(); err != nil || outcome.truth != truth || outcome.commitAttempted != commitAttempted || !sameError(outcome.primary, primary) || !sameError(outcome.secondary, secondary) || outcome.retainedWrite != nil || outcome.retainedRead != nil {
		t.Fatalf("update outcome=%+v/%v", outcome, err)
	}
}

func TestNativeUpdateImages(t *testing.T) {
	t.Run("complete point bytes and OLD-first both", func(t *testing.T) {
		for _, row := range []struct {
			name                    string
			old, candidate, planned []byte
			oldPresent              bool
			truth                   CommitTruth
		}{
			{"absent both", nil, nil, nil, false, 1},
			{"absent versus present-empty", nil, []byte{}, nil, false, 3},
			{"present-empty both", []byte{}, []byte{}, []byte{}, true, 1},
			{"empty versus absent", []byte{}, nil, []byte{}, true, 3},
			{"length one both", []byte{0x31}, []byte{0x31}, []byte{0x31}, true, 1},
			{"different length neither", []byte{0x31}, []byte{0x31, 0x32}, []byte{0x31}, true, 3},
			{"equal length first byte", []byte{1, 2, 3}, []byte{9, 2, 3}, []byte{1, 2, 3}, true, 3},
			{"equal length middle byte", []byte{1, 2, 3}, []byte{1, 9, 3}, []byte{1, 2, 3}, true, 3},
			{"equal length last byte", []byte{1, 2, 3}, []byte{1, 2, 9}, []byte{1, 2, 3}, true, 3},
			{"planned NEW", []byte{1, 2, 3}, []byte{1, 2, 9}, []byte{1, 2, 9}, true, 2},
		} {
			t.Run(row.name, func(t *testing.T) {
				store := newUpdateStore(t)
				defer func() { mustEnvironment(t, store.Close()) }()
				dbi, key := readDBIsLiteral()[0], []byte{2}
				if row.oldPresent {
					requireUpdateTruth(t, runNativeUpdate(t, store, []ownedMutation{{dbi: dbi, key: key, after: AfterKind(2), literal: row.old}}), 2, true, nil, nil)
				}
				runtime.LockOSThread()
				defer runtime.UnlockOSThread()
				mustEnvironment(t, store.View(func(reader *Reader) error {
					change := ownedMutation{dbi: dbi, key: key, beforePresent: row.oldPresent, after: AfterKind(2), literal: row.candidate}
					if row.candidate == nil {
						change.after = AfterKind(1)
					}
					if row.oldPresent || row.candidate != nil {
						requireUpdateTruth(t, store.updateNative([]ownedMutation{change}, nil, reader.txn), 2, true, nil, nil)
					}
					plan := []ownedMutation{{dbi: dbi, key: key, after: AfterKind(2), literal: row.planned}}
					if row.planned == nil {
						plan[0].after = AfterKind(1)
					}
					primary := nativeError(operationUpdate, 28)
					outcome := updateNativeReadback(store.env, store.dbis, plan, nil, reader.txn, primary, nil)
					requireUpdateTruth(t, outcome, row.truth, true, primary, nil)
					if outcome.stage != 3 {
						t.Fatal("point readback stage drifted")
					}
					return nil
				}))
				requireUpdateValue(t, store, dbi, key, row.candidate, row.candidate != nil)
			})
		}
	})
	t.Run("full unchanged reference and consulted bytes", func(t *testing.T) {
		for _, domain := range []string{"reference", "consulted"} {
			for _, position := range []int{0, 10, 19} {
				t.Run(fmt.Sprintf("%s byte%d", domain, position), func(t *testing.T) {
					store := newUpdateStore(t)
					defer func() { mustEnvironment(t, store.Close()) }()
					dbi, key := readDBIsLiteral()[0], []byte{2}
					plan := updateNativePlan(t, consultedCounter(t, 1))
					consulted := []ownedConsulted{{dbi: dbi, key: key}}
					if domain == "reference" {
						target, source := reverseKeys(t, 9, 1)
						ref := forwardRefRow(source, target)
						dbi, key = ref.RefDBI, ref.RefKey
						plan, consulted = updateNativePlan(t, ref), nil
					}
					before := make([]byte, 20)
					before[0], before[10], before[19] = 0x31, 0x41, 0x51
					changed := append([]byte(nil), before...)
					changed[position] ^= 0x7f
					requireUpdateTruth(t, runNativeUpdate(t, store, []ownedMutation{{dbi: dbi, key: key, after: AfterKind(2), literal: before}}), 2, true, nil, nil)
					runtime.LockOSThread()
					defer runtime.UnlockOSThread()
					mustEnvironment(t, store.View(func(reader *Reader) error {
						requireUpdateTruth(t, store.updateNative(plan, consulted, reader.txn), 2, true, nil, nil)
						change := []ownedMutation{{dbi: dbi, key: key, beforePresent: true, after: AfterKind(2), literal: changed}}
						requireUpdateTruth(t, store.updateNative(change, nil, reader.txn), 2, true, nil, nil)
						primary := nativeError(operationUpdate, 28)
						outcome := updateNativeReadback(store.env, store.dbis, plan, consulted, reader.txn, primary, nil)
						requireUpdateTruth(t, outcome, 3, true, primary, nil)
						if outcome.stage != 3 {
							t.Fatal("unchanged-domain readback stage drifted")
						}
						return nil
					}))
					requireUpdateValue(t, store, dbi, key, changed, true)
					wantTarget := plan[0].literal
					if domain == "reference" {
						wantTarget = before
					}
					requireUpdateValue(t, store, plan[0].dbi, plan[0].key, wantTarget, true)
				})
			}
		}
	})
	for _, row := range []struct {
		name, diagnostic string
		before, seed     bool
		stage            UpdateStage
		code             int
	}{
		{"stage_success", "successful commit stage drifted", false, false, 3, 0},
		{"stage_missing_delete", "native mutation start drifted", true, false, 2, -30798},
		{"stage_duplicate_put", "native mutation start drifted", false, true, 2, -30799},
	} {
		t.Run(row.name, func(t *testing.T) {
			path, cfg := filepath.Join(t.TempDir(), "db"), environmentConfig()
			store, err := Create(path, cfg)
			mustEnvironment(t, err)
			mutation := updateLifecycleBatch().Mutations[0]
			if row.seed {
				truth, _, err := store.Update(func(*Reader) (Batch, error) { return updateLifecycleBatch(), nil })
				if truth != 2 || err != nil {
					t.Fatalf("seed: %v/%v", truth, err)
				}
			}
			mutation.BeforePresent = row.before
			var outcome updateNativeOutcome
			viewErr := store.View(func(reader *Reader) error {
				outcome = store.updateNative(updateNativePlan(t, mutation), nil, reader.txn)
				return nil
			})
			if outcome.stage != row.stage {
				t.Fatal(row.diagnostic)
			}
			mustEnvironment(t, viewErr)
			if row.code == 0 {
				requireUpdateTruth(t, outcome, CommitTruthNew, true, nil, nil)
				mutation.BeforePresent = true
				truth, stage, err := store.Update(func(*Reader) (Batch, error) { return Batch{Mutations: []Mutation{mutation}}, nil })
				if stage != 3 {
					t.Fatal("successful commit stage drifted")
				}
				if truth != 2 || err != nil || store.state != storeOPEN || store.terminalTruth != 0 {
					t.Fatal("Store projection drifted")
				}
			} else {
				engine := requireEngineError(t, outcome.primary, EngineStateMismatch, operationUpdate, row.code)
				if engine.Diagnostic != expectedNativeDiagnostic(row.code) {
					t.Fatal("native mutation diagnostic drifted")
				}
				requireUpdateTruth(t, outcome, CommitTruthOld, false, outcome.primary, nil)
			}
			mustEnvironment(t, store.Close())
			reopened, err := Open(path, cfg)
			mustEnvironment(t, err)
			want := mutation.Literal
			if row.before {
				want = nil
			}
			requireUpdateValue(t, reopened, mutation.DBI, mutation.Key, want, row.code == 0 || row.seed)
			mustEnvironment(t, reopened.Close())
		})
	}
	t.Run("stage_before_native", func(t *testing.T) {
		for _, initial := range []UpdateStage{1, 2} {
			stage := initial
			for _, err := range []error{
				updateNativePut(nil, 0, nil, updateImage{}, nil, &stage),
				updateNativePuts(nil, nil, (Store{}).dbis, []ownedMutation{{after: AfterKind(4)}}, nil, &stage),
				updateNativePuts(nil, nil, (Store{}).dbis, []ownedMutation{{after: AfterOldValueRef}}, nil, &stage),
				updateNativePuts(nil, nil, (Store{}).dbis, nil, []updateReference{{}}, &stage),
			} {
				if stage != initial {
					t.Fatal("prewrite stage drifted")
				}
				if err == nil {
					t.Fatal("invalid native update guard accepted")
				}
			}
			for _, err := range []error{updateNativeDeletes(nil, (Store{}).dbis, nil, &stage), updateNativeDeletes(nil, (Store{}).dbis, []ownedMutation{{}}, &stage), updateNativePuts(nil, nil, (Store{}).dbis, []ownedMutation{{after: AfterAbsent}}, nil, &stage)} {
				if stage != initial {
					t.Fatal("prewrite stage drifted")
				}
				mustEnvironment(t, err)
			}
		}
	})
	t.Run("stage_preflight", func(t *testing.T) {
		store := newUpdateStore(t)
		defer func() { mustEnvironment(t, store.Close()) }()
		plan := updateNativePlan(t, updatePlanBatch(t).Mutations[8])
		var outcome updateNativeOutcome
		viewErr := store.View(func(reader *Reader) error { outcome = store.updateNative(plan, nil, reader.txn); return nil })
		if outcome.stage != 1 {
			t.Fatal("prewrite stage drifted")
		}
		mustEnvironment(t, viewErr)
		engine := requireEngineError(t, outcome.primary, EngineStateMismatch, operationUpdate, codeProblem)
		if engine.Diagnostic != "OLD_VALUE_REF is absent from OLD" {
			t.Fatal("absent OLD_VALUE_REF mutated")
		}
		requireUpdateTruth(t, outcome, CommitTruthOld, false, outcome.primary, nil)
	})
	t.Run("legacy", func(t *testing.T) {
		dbi, key := readDBIsLiteral()[0], []byte{2}
		create := Mutation{DBI: dbi, Key: key, AfterKind: planAfterLiteral, Literal: admissionNone()}
		path, cfg := filepath.Join(t.TempDir(), "db"), environmentConfig()
		store, err := Create(path, cfg)
		mustEnvironment(t, err)
		created := runNativeUpdate(t, store, updateNativePlan(t, create))
		requireUpdateTruth(t, created, CommitTruthNew, true, nil, nil)
		requireUpdateValue(t, store, dbi, key, admissionNone(), true)
		var finalErr error
		mustEnvironment(t, store.View(func(reader *Reader) error {
			finalErr = updateNativeMatch(reader.txn, store.dbis[dbi.Rank], key, updateImage{}, "final update image mismatch")
			return nil
		}))
		primary := requireEngineError(t, finalErr, EngineStateMismatch, operationUpdate, codeProblem)
		if primary.Diagnostic != "final update image mismatch" {
			t.Fatalf("final comparison=%+v", primary)
		}
		mustEnvironment(t, store.Close())

		store, err = Open(path, cfg)
		mustEnvironment(t, err)
		replace := create
		replace.BeforePresent = true
		replaced := runNativeUpdate(t, store, updateNativePlan(t, replace))
		requireUpdateTruth(t, replaced, CommitTruthNew, true, nil, nil)
		requireUpdateValue(t, store, dbi, key, admissionNone(), true)
		mustEnvironment(t, store.Close())

		store, err = Create(filepath.Join(t.TempDir(), "abort"), cfg)
		mustEnvironment(t, err)
		aborted := runNativeUpdate(t, store, updateNativePlan(t, replace))
		primary = requireEngineError(t, aborted.primary, EngineStateMismatch, operationUpdate, codeNotFound)
		if primary.Diagnostic != expectedNativeDiagnostic(codeNotFound) {
			t.Fatalf("precommit error=%+v", primary)
		}
		requireUpdateTruth(t, aborted, CommitTruthOld, false, aborted.primary, nil)
		requireUpdateValue(t, store, dbi, key, nil, false)
		_ = runNativeUpdate(t, store, updateNativePlan(t, create))
		keyExists := runNativeUpdate(t, store, updateNativePlan(t, create))
		primary = requireEngineError(t, keyExists.primary, EngineStateMismatch, operationUpdate, codeKeyExist)
		if primary.Diagnostic != expectedNativeDiagnostic(codeKeyExist) {
			t.Fatalf("strict put mismatch=%+v", primary)
		}
		requireUpdateTruth(t, keyExists, CommitTruthOld, false, keyExists.primary, nil)
		mustEnvironment(t, store.Close())

		path = filepath.Join(t.TempDir(), "drift")
		store, err = Create(path, cfg)
		mustEnvironment(t, err)
		meta, err := MetaKey(0x10, 1)
		mustEnvironment(t, err)
		oldPlan := updateNativePlan(t, Mutation{DBI: dbi, Key: meta, AfterKind: planAfterLiteral, Literal: LogicalCounterValue(0, 0)})
		newPlan := updateNativePlan(t, Mutation{DBI: dbi, Key: meta, AfterKind: planAfterLiteral, Literal: LogicalCounterValue(0, 1)})
		createPlan := updateNativePlan(t, create)
		var drift updateNativeOutcome
		func() {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			mustEnvironment(t, store.View(func(reader *Reader) error {
				concurrent := store.updateNative(newPlan, nil, reader.txn)
				if err := concurrent.valid(); err != nil || concurrent.truth != CommitTruthNew || !concurrent.commitAttempted {
					return fmt.Errorf("concurrent update=%+v/%w", concurrent, err)
				}
				readbackPrimary := nativeError(operationUpdate, codeENOSPC)
				failedBegin := updateNativeReadback(nil, store.dbis, createPlan, nil, reader.txn, readbackPrimary, nil)
				if failedBegin.stage != 3 {
					t.Fatal("readback stage drifted")
				}
				requireEngineError(t, failedBegin.secondary, EngineInvalidInput, operationUpdate, codeEINVAL)
				requireUpdateTruth(t, failedBegin, CommitTruthUnknown, true, readbackPrimary, failedBegin.secondary)
				old := updateNativeReadback(store.env, store.dbis, createPlan, nil, reader.txn, readbackPrimary, nil)
				newReadback := updateNativeReadback(store.env, store.dbis, newPlan, nil, reader.txn, readbackPrimary, nil)
				unknown := updateNativeReadback(store.env, store.dbis, oldPlan, nil, reader.txn, readbackPrimary, nil)
				requireUpdateTruth(t, old, CommitTruthOld, true, readbackPrimary, nil)
				requireUpdateTruth(t, newReadback, CommitTruthNew, true, readbackPrimary, nil)
				requireUpdateTruth(t, unknown, CommitTruthUnknown, true, readbackPrimary, nil)
				retainedWrite := updateNativeRetainedWrite(false, readbackPrimary, nativeError(operationAbort, codeThreadMismatch), reader.txn, 1)
				retainedRead := updateNativeRetainedRead(readbackPrimary, errors.New("cleanup"), reader.txn)
				invalid := retainedWrite
				invalid.retainedRead = reader.txn
				if retainedWrite.valid() != nil || retainedRead.valid() != nil || invalid.valid() == nil || !retainedWrite.lockedOutcome().poisoned || !retainedRead.lockedOutcome().poisoned {
					return fmt.Errorf("retained update outcome shape drifted: %+v/%+v", retainedWrite, retainedRead)
				}
				if _, err := updateNativeEqual(reader.txn, store.dbis[dbi.Rank], key, updateImage{present: true, length: 1}); err == nil {
					return errors.New("invalid update image accepted")
				}
				if err := updateNativePut(reader.txn, store.dbis[dbi.Rank], key, updateImage{}, nil, new(UpdateStage)); err == nil {
					return errors.New("invalid update value accepted")
				}
				malformed := ownedMutation{after: AfterOldValueRef}
				if _, err := updateNativeFinalImage(reader.txn, store.dbis, malformed, nil, new(int), 0); err == nil {
					return errors.New("invalid update reference accepted")
				}
				if _, err := updateNativeFinalImage(reader.txn, store.dbis, ownedMutation{after: AfterKind(4)}, nil, new(int), 0); err == nil {
					return errors.New("invalid update final image accepted")
				}
				if err := updateNativePuts(reader.txn, reader.txn, store.dbis, []ownedMutation{{after: AfterAbsent}}, []updateReference{{}}, new(UpdateStage)); err == nil {
					return errors.New("invalid update reference count accepted")
				}
				if err := updateNativeVerify(reader.txn, reader.txn, store.dbis, []ownedMutation{malformed}, nil); err == nil {
					return errors.New("invalid update verify reference accepted")
				}
				invalidDBIs := store.dbis
				invalidDBIs[dbi.Rank] = ^invalidDBIs[dbi.Rank]
				if _, err := updateNativeImage(reader.txn, invalidDBIs[dbi.Rank], key); err == nil {
					return errors.New("invalid update DBI accepted")
				}
				if _, err := updateNativeEqual(reader.txn, invalidDBIs[dbi.Rank], key, updateImage{}); err == nil {
					return errors.New("invalid update comparison DBI accepted")
				}
				badReadback := updateNativeReadback(store.env, invalidDBIs, createPlan, nil, reader.txn, readbackPrimary, nil)
				if badReadback.truth != CommitTruthUnknown || !sameError(badReadback.primary, readbackPrimary) || badReadback.secondary == nil || badReadback.valid() != nil {
					return fmt.Errorf("invalid update readback=%+v", badReadback)
				}
				if err := updateNativeVerifyReferences(reader.txn, reader.txn, invalidDBIs, []ownedMutation{{refDBI: dbi, refKey: key}}, []updateReference{{index: 0, target: -1}}); err == nil {
					return errors.New("invalid update reference DBI accepted")
				}
				badPlan := []ownedMutation{{dbi: dbi, key: key, after: AfterOldValueRef}}
				badReferences := []updateReference{{index: 0, target: -1}}
				badFinal := []ownedMutation{{dbi: dbi, key: key, after: AfterKind(4)}}
				_, _, targetOldErr := updateNativeReadbackTargets(reader.txn, reader.txn, invalidDBIs, createPlan, nil)
				_, _, targetFinalErr := updateNativeReadbackTargets(reader.txn, reader.txn, store.dbis, badFinal, nil)
				_, _, targetNewErr := updateNativeReadbackTargets(reader.txn, reader.txn, store.dbis, badPlan, badReferences)
				_, _, targetCountErr := updateNativeReadbackTargets(reader.txn, reader.txn, store.dbis, []ownedMutation{{dbi: dbi, key: key, after: AfterAbsent}}, []updateReference{{}})
				_, truthErr := updateNativeReadbackTruth(reader.txn, reader.txn, store.dbis, badFinal, nil)
				guardErrors := []error{
					updateNativePuts(reader.txn, reader.txn, store.dbis, badPlan, badReferences, new(UpdateStage)),
					updateNativeVerify(reader.txn, reader.txn, store.dbis, badPlan, badReferences),
					updateNativeVerify(reader.txn, reader.txn, store.dbis, nil, []updateReference{{}}),
					targetOldErr, targetFinalErr, targetNewErr, targetCountErr, truthErr,
				}
				for _, guardErr := range guardErrors {
					if guardErr == nil {
						return errors.New("invalid native update guard accepted")
					}
				}
				drift = store.updateNative(oldPlan, nil, reader.txn)
				return nil
			}))
		}()
		if drift.stage != 1 {
			t.Fatal("prewrite stage drifted")
		}
		engine, engineOK := directTestEngineError(drift.primary)
		if !engineOK || engine.Class != EngineStateMismatch || engine.Operation != string(operationUpdate) || engine.Code != codeProblem || engine.Diagnostic != "OLD/write snapshot mismatch" || drift.truth != CommitTruthOld || drift.commitAttempted || drift.secondary != nil || drift.retainedWrite != nil || drift.retainedRead != nil || drift.valid() != nil {
			t.Fatalf("compare-before-write drifted: %+v", drift)
		}
		requireUpdateValue(t, store, dbi, meta, LogicalCounterValue(0, 1), true)
		mustEnvironment(t, store.Close())

		batch := updatePlanBatch(t)
		target, reference := batch.Mutations[3], batch.Mutations[8]
		nonTargetReference := reference
		nonTargetReference.Key = append([]byte(nil), reference.Key...)
		nonTargetReference.RefKey = append([]byte(nil), reference.RefKey...)
		target.BeforePresent = true
		reference.RefKey = append([]byte(nil), target.Key...)
		copy(reference.Key[41:77], target.Key[8:44])
		oldValue, err := (UTXOValue{Value: 1}).Encode()
		mustEnvironment(t, err)
		store, err = Create(filepath.Join(t.TempDir(), "alias"), cfg)
		mustEnvironment(t, err)
		source := Mutation{DBI: nonTargetReference.RefDBI, Key: nonTargetReference.RefKey, AfterKind: planAfterLiteral, Literal: oldValue}
		requireUpdateTruth(t, runNativeUpdate(t, store, updateNativePlan(t, source)), CommitTruthNew, true, nil, nil)
		nonTargetPlan := updateNativePlan(t, nonTargetReference)
		func() {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			mustEnvironment(t, store.View(func(reader *Reader) error {
				readbackPrimary := nativeError(operationUpdate, codeENOSPC)
				old := updateNativeReadback(store.env, store.dbis, nonTargetPlan, nil, reader.txn, readbackPrimary, nil)
				requireUpdateTruth(t, old, CommitTruthOld, true, readbackPrimary, nil)
				committed := store.updateNative(nonTargetPlan, nil, reader.txn)
				requireUpdateTruth(t, committed, CommitTruthNew, true, nil, nil)
				new := updateNativeReadback(store.env, store.dbis, nonTargetPlan, nil, reader.txn, readbackPrimary, nil)
				requireUpdateTruth(t, new, CommitTruthNew, true, readbackPrimary, nil)
				return nil
			}))
		}()
		seed := target
		seed.BeforePresent, seed.Literal = false, oldValue
		_ = runNativeUpdate(t, store, updateNativePlan(t, seed))
		aliased := runNativeUpdate(t, store, updateNativePlan(t, target, reference))
		requireUpdateTruth(t, aliased, CommitTruthNew, true, nil, nil)
		var got []byte
		mustEnvironment(t, store.View(func(reader *Reader) error {
			var readErr error
			got, _, readErr = reader.Get(reference.DBI, reference.Key)
			return readErr
		}))
		if !bytes.Equal(got, oldValue) {
			t.Fatal("OLD_VALUE_REF source drifted")
		}
		mustEnvironment(t, store.Close())

		target.BeforePresent = false
		store, err = Create(filepath.Join(t.TempDir(), "absent-ref"), cfg)
		mustEnvironment(t, err)
		absent := runNativeUpdate(t, store, updateNativePlan(t, target, reference))
		engine, engineOK = directTestEngineError(absent.primary)
		if !engineOK || engine.Class != EngineStateMismatch || engine.Operation != string(operationUpdate) || engine.Code != codeProblem || engine.Diagnostic != "OLD_VALUE_REF is absent from OLD" || absent.truth != CommitTruthOld || absent.commitAttempted || absent.secondary != nil || absent.retainedWrite != nil || absent.retainedRead != nil || absent.valid() != nil {
			t.Fatal("absent OLD_VALUE_REF mutated")
		}
		var targetPresent, referencePresent bool
		if err := store.View(func(reader *Reader) error {
			_, targetPresent, err = reader.Get(target.DBI, target.Key)
			if err != nil {
				return err
			}
			_, referencePresent, err = reader.Get(reference.DBI, reference.Key)
			return err
		}); err != nil || targetPresent || referencePresent {
			t.Fatal("absent OLD_VALUE_REF mutated")
		}
		mustEnvironment(t, store.Close())
	})
}

func TestNativeUpdateOutcomeShapes(t *testing.T) {
	t.Run("stage_values", func(t *testing.T) {
		if reflect.TypeFor[UpdateStage]().Kind() != reflect.Uint8 || [4]UpdateStage{UpdateStageInvalid, UpdateStagePrewrite, UpdateStageWriteStartedDefinitelyPrecommit, UpdateStageCommitMayHaveCrossed} != [4]UpdateStage{0, 1, 2, 3} || reflect.TypeFor[UpdateStage]().NumMethod() != 0 {
			t.Fatal("UpdateStage values drifted")
		}
	})
	t.Run("stage_shape_domain", func(t *testing.T) {
		store := newUpdateStore(t)
		defer func() { mustEnvironment(t, store.Close()) }()
		mustEnvironment(t, store.View(func(reader *Reader) error {
			var typedNil *CommitError
			for _, primary := range []error{errors.New("primary"), typedNil} {
				for _, stage := range []UpdateStage{0, 1, 2, 3, 4, 255} {
					for _, attempted := range []bool{false, true} {
						for _, truth := range []CommitTruth{0, 1, 2, 3, 4} {
							for _, owner := range []string{"none", "write", "read", "both"} {
								for _, p := range []error{nil, primary} {
									for _, secondary := range []error{nil, errors.New("secondary"), typedNil} {
										outcome := updateNativeOutcome{stage: stage, truth: truth, commitAttempted: attempted, primary: p, secondary: secondary}
										if owner == "write" || owner == "both" {
											outcome.retainedWrite = reader.txn
										}
										if owner == "read" || owner == "both" {
											outcome.retainedRead = reader.txn
										}
										want := false
										switch owner {
										case "none":
											want = stage < 3 && truth == 1 && p != nil || stage == 3 && attempted && (truth == 2 || p != nil) && (secondary == nil || p != nil)
										case "write":
											want = stage < 3 && truth == 1 && p != nil && (!attempted || secondary == nil)
										case "read":
											want = stage == 3 && attempted && p != nil && secondary != nil
										}
										want = want && stage >= 1 && stage <= 3 && truth >= 1 && truth <= 3
										if (outcome.valid() == nil) != want {
											t.Fatalf("stage shape guard drifted: %d/%t/%d/%s/%t/%t", stage, attempted, truth, owner, p != nil, secondary != nil)
										}
									}
								}
							}
						}
					}
				}
			}
			return nil
		}))
	})
	t.Run("legacy", func(t *testing.T) {
		primary, secondary := errors.New("primary"), errors.New("secondary")
		for _, outcome := range []updateNativeOutcome{
			{stage: 3, truth: CommitTruthNew, commitAttempted: true},
			{stage: 1, truth: CommitTruthOld, primary: primary},
			{stage: 1, truth: CommitTruthOld, commitAttempted: true, primary: primary},
			{stage: 3, truth: CommitTruthNew, commitAttempted: true, primary: primary, secondary: secondary},
			{stage: 3, truth: CommitTruthUnknown, commitAttempted: true, primary: primary},
		} {
			if err := outcome.valid(); err != nil {
				t.Fatalf("valid outcome rejected: %+v / %v", outcome, err)
			}
		}
		for _, outcome := range []updateNativeOutcome{
			{},
			{stage: 1, truth: CommitTruth(4), primary: primary},
			{stage: 1, truth: CommitTruthOld},
			{stage: 3, truth: CommitTruthUnknown, commitAttempted: true},
			{stage: 3, truth: CommitTruthNew, commitAttempted: true, secondary: secondary},
			{stage: 3, truth: CommitTruthUnknown, commitAttempted: true, secondary: secondary},
		} {
			err := outcome.valid()
			engine := requireEngineError(t, err, EngineLocalInvariant, operationUpdate, codeProblem)
			if engine.Diagnostic != "invalid update native outcome shape" {
				t.Fatalf("outcome shape guard drifted: %+v / %v", outcome, err)
			}
		}
		precommit, commit := updateNativeConsumed(CommitTruthOld, false, primary, nil, 1), updateNativeConsumed(CommitTruthOld, true, primary, nil, 1)
		if precommit.commitAttempted || !commit.commitAttempted || precommit == commit {
			t.Fatal("commit stage drifted")
		}
		for _, outcome := range []updateNativeOutcome{{stage: 3, truth: CommitTruthNew}, {stage: 3, truth: CommitTruthUnknown, primary: primary}} {
			if outcome.valid() == nil {
				t.Fatal("commit stage drifted")
			}
		}
		if got, want := [...]CommitTruth{CommitTruthOld, CommitTruthNew, CommitTruthUnknown}, [...]CommitTruth{1, 2, 3}; got != want {
			t.Fatalf("CommitTruth values=%v", got)
		}
		if got, want := [...]string{CommitTruthOld.String(), CommitTruthNew.String(), CommitTruthUnknown.String(), CommitTruth(0).String(), CommitTruth(4).String()}, [...]string{"OLD", "NEW", "UNKNOWN", "", ""}; got != want {
			t.Fatalf("CommitTruth strings=%v", got)
		}
	})
}

func TestNativeUpdateOwnershipCodePartitions(t *testing.T) {
	t.Run("stage_commit_partition", func(t *testing.T) {
		source, err := os.ReadFile("mdbx_cgo.go")
		mustEnvironment(t, err)
		abort, commit, readback := updateNativeBody(t, source, "updateNativeAbort"), updateNativeBody(t, source, "updateNativeCommit"), updateNativeBody(t, source, "updateNativeReadback")
		file, parseErr := parser.ParseFile(token.NewFileSet(), "mdbx_cgo.go", source, 0)
		mustEnvironment(t, parseErr)
		for _, declaration := range file.Decls {
			if fn, ok := declaration.(*ast.FuncDecl); ok && fn.Name.Name == "updateNativeCommit" {
				ast.Inspect(fn.Body, func(node ast.Node) bool {
					if _, literal := node.(*ast.FuncLit); literal {
						t.Fatal("commit ownership code set drifted")
					}
					return true
				})
			}
		}
		if !strings.Contains(abort, "if rc == codeThreadMismatch {") || !strings.Contains(abort, "updateNativeRetainedWrite(false") || strings.Count(abort, "updateNativeRetainedWrite") != 1 {
			t.Fatal("abort ownership code set drifted")
		}
		if strings.Contains(commit, "updateNativeRetainedCommit") || !strings.Contains(commit, "case codeThreadMismatch:") || !strings.Contains(commit, "updateNativeRetainedWrite(true") || strings.Count(commit, "updateNativeRetainedWrite") != 1 || !strings.Contains(commit, "case codePanic, codeEPerm, codeBadSignature, codeEINVAL, codeBadTxn, codeProblem:\n\t\treturn updateNativeConsumed(CommitTruthOld, true, commitErr, nil, stage)") {
			t.Fatal("commit ownership code set drifted")
		}
		if !strings.Contains(readback, "if rc == codeThreadMismatch") || strings.Count(readback, "updateNativeRetainedRead") != 2 {
			t.Fatal("fresh-read abort ownership set drifted")
		}
	})
}

func requireNativeUpdateInput(t *testing.T, outcome updateNativeOutcome) {
	t.Helper()
	engine := requireEngineError(t, outcome.primary, EngineLocalInvariant, operationUpdate, codeProblem)
	if engine.Diagnostic != "invalid native update input" || engine.Cause != nil {
		t.Fatalf("input outcome primary=%+v", engine)
	}
	requireUpdateTruth(t, outcome, CommitTruthOld, false, outcome.primary, nil)
}

func TestNativeUpdateInputGuards(t *testing.T) {
	var nilStore *Store
	requireNativeUpdateInput(t, nilStore.updateNative(nil, nil, nil))
	requireNativeUpdateInput(t, (&Store{}).updateNative(nil, nil, nil))
	cfg := environmentConfig()
	store, err := Create(filepath.Join(t.TempDir(), "db"), cfg)
	mustEnvironment(t, err)
	defer func() { mustEnvironment(t, store.Close()) }()
	mutation := Mutation{DBI: readDBIsLiteral()[0], Key: []byte{2}, AfterKind: planAfterLiteral, Literal: admissionNone()}
	plan := updateNativePlan(t, mutation)
	mustEnvironment(t, store.View(func(reader *Reader) error {
		requireNativeUpdateInput(t, (&Store{}).updateNative(plan, nil, reader.txn))
		requireNativeUpdateInput(t, store.updateNative(plan, nil, nil))
		requireNativeUpdateInput(t, store.updateNative(nil, nil, reader.txn))
		dbis := store.dbis
		store.dbis[0] = 0
		requireNativeUpdateInput(t, store.updateNative(plan, nil, reader.txn))
		store.dbis = dbis
		value, present, readErr := reader.Get(readDBIsLiteral()[0], []byte{0})
		if readErr != nil || !present || len(value) != 4 {
			return fmt.Errorf("input guard reached native update: %x/%v/%w", value, present, readErr)
		}
		return nil
	}))
	requireEnvironmentStore(t, store, cfg)
}

func updateNativeBody(t *testing.T, source []byte, name string) string {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "mdbx_cgo.go", source, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, declaration := range file.Decls {
		fn, ok := declaration.(*ast.FuncDecl)
		if ok && fn.Name.Name == name {
			start, end := fset.Position(fn.Body.Lbrace).Offset, fset.Position(fn.Body.Rbrace).Offset
			return string(source[start:end])
		}
	}
	t.Fatalf("missing %s", name)
	return ""
}

func updateReaderExpireBody(t *testing.T, source []byte) string {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "mdbx_cgo.go", source, 0)
	mustEnvironment(t, err)
	body := ""
	for _, declaration := range file.Decls {
		fn, ok := declaration.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "expire" || fn.Recv == nil || len(fn.Recv.List) != 1 {
			continue
		}
		pointer, ok := fn.Recv.List[0].Type.(*ast.StarExpr)
		if !ok {
			continue
		}
		reader, exact := pointer.X.(*ast.Ident)
		if !exact || reader.Name != "Reader" {
			continue
		}
		if body != "" {
			t.Fatal("Reader lifetime drifted")
		}
		start, end := fset.Position(fn.Body.Lbrace).Offset, fset.Position(fn.Body.Rbrace).Offset
		body = string(source[start:end])
	}
	if body == "" {
		t.Fatal("Reader lifetime drifted")
	}
	return body
}

func updateNativeCallName(expression ast.Expr) string {
	switch expression := expression.(type) {
	case *ast.Ident:
		return expression.Name
	case *ast.SelectorExpr:
		return updateNativeCallName(expression.X) + "." + expression.Sel.Name
	case *ast.FuncLit:
		return "<func>"
	default:
		return "<other>"
	}
}

func updateNativeCalls(t *testing.T, source []byte, name string) map[string]int {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "mdbx_cgo.go", source, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, declaration := range file.Decls {
		fn, ok := declaration.(*ast.FuncDecl)
		if !ok || fn.Name.Name != name {
			continue
		}
		calls := map[string]int{}
		ast.Inspect(fn.Body, func(node ast.Node) bool {
			if call, ok := node.(*ast.CallExpr); ok {
				calls[updateNativeCallName(call.Fun)]++
			}
			return true
		})
		return calls
	}
	t.Fatalf("missing %s", name)
	return nil
}

func TestNativeUpdateSourceOwnership(t *testing.T) {
	t.Run("stage_observation", func(t *testing.T) {
		source, err := os.ReadFile("mdbx_cgo.go")
		mustEnvironment(t, err)
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, "mdbx_cgo.go", source, 0)
		mustEnvironment(t, err)
		for _, row := range []struct{ owner, boundary string }{
			{"updateNativePut", "\tif err != nil {\n\t\treturn err\n\t}\n\t*stage = UpdateStageWriteStartedDefinitelyPrecommit\n\trc := int(C.rubin_mdbx_put_nooverwrite("},
			{"updateNativeDeletes", "\t\t\tif keyErr != nil {\n\t\t\t\treturn keyErr\n\t\t\t}\n\t\t\t*stage = UpdateStageWriteStartedDefinitelyPrecommit\n\t\t\trc := int(C.rubin_mdbx_del_exact("},
		} {
			body := updateNativeBody(t, source, row.owner)
			if !strings.Contains(body, row.boundary) || strings.Count(body, "*stage =") != 1 {
				t.Fatal("native stage observation ownership drifted")
			}
			for _, declaration := range file.Decls {
				if fn, ok := declaration.(*ast.FuncDecl); ok && fn.Name.Name == row.owner {
					ast.Inspect(fn.Body, func(node ast.Node) bool {
						if _, literal := node.(*ast.FuncLit); literal {
							t.Fatal("native stage observation ownership drifted")
						}
						return true
					})
				}
			}
		}
		execute, puts := updateNativeBody(t, source, "updateNativeExecute"), updateNativeBody(t, source, "updateNativePuts")
		for _, token := range []string{"stage := UpdateStagePrewrite", "updateNativeDeletes(begun.txn, dbis, plan, &stage)", "updateNativePuts(old, begun.txn, dbis, plan, references, &stage)"} {
			if !strings.Contains(execute, token) {
				t.Fatal("native stage observation ownership drifted")
			}
		}
		if !strings.Contains(puts, "updateNativePut(txn, dbis[mutation.dbi.Rank], mutation.key, image, mutation.literal, stage)") {
			t.Fatal("native stage observation ownership drifted")
		}
		if !reflect.DeepEqual(updateNativeCalls(t, source, "updateNativeCommit"), map[string]int{"int": 1, "C.mdbx_txn_commit": 1, "nativeError": 1, "updateNativeConsumed": 3, "updateNativeRetainedWrite": 1, "updateNativeReadback": 1}) {
			t.Fatal("native stage observation ownership drifted")
		}
	})
	t.Run("legacy", func(t *testing.T) {
		source, err := os.ReadFile("mdbx_cgo.go")
		mustEnvironment(t, err)
		require := func(ok bool, marker string) {
			t.Helper()
			if !ok {
				t.Fatal(marker)
			}
		}
		execute, abort, commit := updateNativeBody(t, source, "updateNativeExecute"), updateNativeBody(t, source, "updateNativeAbort"), updateNativeBody(t, source, "updateNativeCommit")
		preflight, deleteAt, putAt, verifyAt := strings.Index(execute, "updateNativePreflight"), strings.Index(execute, "updateNativeDeletes"), strings.Index(execute, "updateNativePuts"), strings.Index(execute, "updateNativeVerify")
		require(preflight >= 0 && preflight < deleteAt && deleteAt < putAt, "compare-before-write drifted")
		deletes, puts := updateNativeBody(t, source, "updateNativeDeletes"), updateNativeBody(t, source, "updateNativePuts")
		require(strings.Contains(string(source), "return mdbx_del(txn, dbi, &key, NULL);") && strings.Contains(deletes, "for _, mutation := range plan") && strings.Contains(deletes, "mutation.beforePresent"), "strict delete order drifted")
		putStart := strings.Index(string(source), "static int rubin_mdbx_put_nooverwrite")
		putEnd := putStart + strings.Index(string(source)[putStart:], "\n")
		require(putStart >= 0 && putEnd > putStart && strings.Contains(string(source)[putStart:putEnd], "return mdbx_put(txn, dbi, &key, &value, MDBX_NOOVERWRITE);") && strings.Contains(puts, "for i, mutation := range plan") && strings.Contains(puts, "updateNativePut"), "strict put order drifted")
		commitAt := strings.Index(execute, "return updateNativeCommit")
		require(strings.Count(commit, "C.mdbx_txn_commit(write)") == 1 && strings.Contains(execute, "if verifyErr") && putAt < verifyAt && verifyAt < commitAt && strings.Count(execute, "updateNativeCommit") == 1, "verify-once-commit-once drifted")
		require(reflect.DeepEqual(updateNativeCalls(t, source, "updateNativeAbort"), map[string]int{"int": 1, "C.mdbx_txn_abort": 1, "updateNativeRetainedWrite": 1, "nativeError": 2, "updateNativeConsumed": 1}), "abort ownership drifted")
		require(strings.Contains(abort, "if rc == codeThreadMismatch {") && strings.Contains(abort, "updateNativeRetainedWrite(false") && !strings.Contains(abort, "updateNativeReadback"), "abort ownership drifted")
		require(strings.Contains(commit, "case codeThreadMismatch:") && strings.Count(commit, "updateNativeRetainedWrite") == 1 && strings.Contains(commit, "updateNativeRetainedWrite(true") && strings.Contains(commit, "case codePanic, codeEPerm, codeBadSignature, codeEINVAL, codeBadTxn, codeProblem:\n\t\treturn updateNativeConsumed(CommitTruthOld, true, commitErr, nil, stage)") && strings.Index(commit, "updateNativeRetainedWrite") < strings.Index(commit, "updateNativeReadback"), "commit ownership drifted")
		require(strings.Contains(commit, "case codeResultTrue:") && strings.Contains(commit, "updateNativeConsumed(CommitTruthOld, true, commitErr, nil, stage)") && strings.Index(commit, "codeResultTrue") < strings.Index(commit, "updateNativeReadback"), "RESULT_TRUE disposition drifted")
		readback := updateNativeBody(t, source, "updateNativeReadback")
		require(strings.Count(readback, "C.rubin_mdbx_txn_begin(env, C.MDBX_TXN_RDONLY)") == 1 && strings.Count(readback, "updateNativeReadbackTruth") == 1, "readback truth drifted")
		alias := updateNativeBody(t, source, "updateNativeImages") + updateNativeBody(t, source, "updateNativePreflight") + updateNativeBody(t, source, "updateNativeVerifyReferences")
		require(strings.Count(alias, "if reference.target >= 0") == 2 && !strings.Contains(alias, "reference.image") && strings.Contains(alias, "canonicalTargetIndex(plan, mutation.refDBI.Rank, mutation.refKey)"), "payload-free reference ownership drifted")
		native := string(source[strings.Index(string(source), "type CommitTruth"):strings.Index(string(source), "func invokeUpdate")])
		for _, forbidden := range []string{"Store.Update", "commitTransition", "abortTransition", "consume(", "s.state = ", "s.terminal = ", "s.config = ", "s.dbis = ", "s.env = ", "s.writer = ", "s.operations"} {
			require(!strings.Contains(native, forbidden), "native owner boundary drifted")
		}
	})
}

func updateLifecycleBatch() Batch {
	return Batch{Mutations: []Mutation{{DBI: readDBIsLiteral()[0], Key: []byte{2}, AfterKind: AfterLiteral, Literal: admissionNone()}}}
}

func newUpdateStore(t *testing.T) *Store {
	t.Helper()
	store, err := Create(filepath.Join(t.TempDir(), "db"), environmentConfig())
	mustEnvironment(t, err)
	return store
}

func TestUpdateCallbackLifecycle(t *testing.T) {
	t.Run("stage_callback", func(t *testing.T) {
		infrastructure := nativeError(operationGet, codeEIO)
		prior := &CommitError{Truth: CommitTruthUnknown, Cause: errors.New("prior")}
		var typedNil *CommitError
		for _, application := range []error{errors.New("application"), prior, &CommitError{Truth: CommitTruthNew, Cause: prior.Cause}, fmt.Errorf("wrapped: %w", prior), errors.Join(prior, errors.New("joined")), typedNil, infrastructure, nil} {
			for _, recorded := range []error{nil, infrastructure} {
				if application == nil && recorded == nil {
					continue
				}
				store := newUpdateStore(t)
				calls := 0
				truth, stage, err := store.Update(func(reader *Reader) (Batch, error) {
					calls++
					reader.failure = recorded
					return updateLifecycleBatch(), application
				})
				if stage != 1 {
					t.Fatal("callback stage drifted")
				}
				if truth != 1 || calls != 1 {
					t.Fatal("callback precedence drifted")
				}
				if recorded == nil {
					if !sameError(err, application) || store.state != storeOPEN || store.terminalTruth != 0 {
						t.Fatal("callback precedence drifted")
					}
					mustEnvironment(t, store.Close())
				} else {
					if application == nil || sameError(application, infrastructure) {
						if !sameError(err, infrastructure) {
							t.Fatal("callback precedence drifted")
						}
					} else if parts := err.(interface{ Unwrap() []error }).Unwrap(); len(parts) != 2 || !sameError(parts[0], application) || !sameError(parts[1], infrastructure) {
						t.Fatal("callback precedence drifted")
					}
					if store.state != storeCLOSED || store.terminalTruth != 1 || !sameError(store.terminal, err) || !validStoreShape(store) {
						t.Fatal("Store projection drifted")
					}
				}
			}
		}
	})
	t.Run("legacy", func(t *testing.T) {
		source, sourceErr := os.ReadFile("mdbx_cgo.go")
		mustEnvironment(t, sourceErr)
		invoker, plan := updateNativeBody(t, source, "invokeUpdate"), updateNativeBody(t, source, "updatePlan")
		if strings.Count(invoker, "callback(reader)") != 1 || !strings.Contains(plan, "invokeUpdate(") || strings.Index(plan, "invokeUpdate(") > strings.LastIndex(plan, "readPrimary(") {
			t.Fatal("callback invocation drifted")
		}
		if strings.LastIndex(plan, "readPrimary(") > strings.Index(plan, "if panicked") || strings.Index(plan, "if panicked") > strings.LastIndex(plan, "abortReadLocked") {
			t.Fatal("callback precedence drifted")
		}
		goexitCleanup := "defer func() {\n\t\tif returned {\n\t\t\treturn\n\t\t}\n\t\treader.expire().retire()\n\t\tprimary, infrastructure := readPrimary(nil, reader.failure)\n\t\t_ = s.abortReadLocked(old, primary, infrastructure)\n\t}()"
		if strings.Count(plan, "reader.expire()") != 2 || !strings.Contains(plan, goexitCleanup) || strings.Index(plan, "returned = true") < strings.Index(plan, "invokeUpdate(") {
			t.Fatal("callback precedence drifted")
		}
		var nilStore *Store
		truth, stage, err := nilStore.Update(func(*Reader) (Batch, error) { t.Fatal("callback invocation drifted"); return Batch{}, nil })
		if truth != CommitTruthOld || stage != 1 {
			t.Fatal("callback precedence drifted")
		}
		requireEnvironmentError(t, err, EngineInvalidInput, operationUpdate, codeEINVAL, "nil Store")
		store := newUpdateStore(t)
		store.operations.Lock()
		truth, stage, err = store.Update(nil)
		store.operations.Unlock()
		engine, ok := directTestEngineError(err)
		if truth != CommitTruthOld || stage != 1 || !ok || engine.Class != EngineInvalidInput || engine.Operation != string(operationUpdate) || engine.Code != codeEINVAL || engine.Diagnostic != "nil Update callback" {
			t.Fatal("callback precedence drifted")
		}
		mustEnvironment(t, store.Close())
		callbackErr := errors.New("callback")
		store = newUpdateStore(t)
		calls := 0
		truth, stage, err = store.Update(func(*Reader) (Batch, error) { calls++; return Batch{}, callbackErr })
		if calls != 1 || truth != CommitTruthOld || stage != 1 || !sameError(err, callbackErr) || store.state != storeOPEN || store.terminalTruth != 0 {
			t.Fatalf("callback invocation drifted: %d/%s/%v", calls, truth, err)
		}
		mustEnvironment(t, store.Close())
		store = newUpdateStore(t)
		truth, stage, err = store.Update(func(*Reader) (Batch, error) { return Batch{}, nil })
		if truth != CommitTruthOld || stage != 1 || store.state != storeOPEN || store.terminalTruth != 0 {
			t.Fatal("callback precedence drifted")
		}
		requireEnvironmentError(t, err, EngineInvalidInput, operationUpdate, codeEINVAL, "invalid Update Batch")
		mustEnvironment(t, store.Close())
		store = newUpdateStore(t)
		callbackErr, infrastructure := errors.New("callback"), nativeError(operationGet, codeEIO)
		truth, stage, err = store.Update(func(reader *Reader) (Batch, error) {
			reader.failure = infrastructure
			reader.active.Store(false)
			return Batch{}, callbackErr
		})
		parts, joined := err.(interface{ Unwrap() []error })
		if truth != CommitTruthOld || stage != 1 || !joined || len(parts.Unwrap()) != 2 || !sameError(parts.Unwrap()[0], callbackErr) || !sameError(parts.Unwrap()[1], infrastructure) || store.state != storeCLOSED || store.terminalTruth != CommitTruthOld || !validStoreShape(store) {
			t.Fatal("callback precedence drifted")
		}
		if again, _, cached := store.Update(func(*Reader) (Batch, error) { t.Fatal("callback invocation drifted"); return Batch{}, nil }); again != CommitTruthOld || !sameError(cached, err) {
			t.Fatal("callback precedence drifted")
		}

		store = newUpdateStore(t)
		infrastructure = nativeError(operationGet, codeEIO)
		truth, stage, err = store.Update(func(reader *Reader) (Batch, error) {
			reader.failure = infrastructure
			reader.active.Store(false)
			return Batch{}, infrastructure
		})
		if truth != CommitTruthOld || stage != 1 || !sameError(err, infrastructure) || store.state != storeCLOSED || store.terminalTruth != CommitTruthOld || !sameError(store.terminal, infrastructure) || !validStoreShape(store) {
			t.Fatal("callback precedence drifted")
		}
		if again, _, cached := store.Update(func(*Reader) (Batch, error) { t.Fatal("callback precedence drifted"); return Batch{}, nil }); again != CommitTruthOld || !sameError(cached, infrastructure) {
			t.Fatal("callback precedence drifted")
		}

		store = newUpdateStore(t)
		infrastructure = nativeError(operationGet, codeEIO)
		wrapper := fmt.Errorf("callback: %w", infrastructure)
		truth, stage, err = store.Update(func(reader *Reader) (Batch, error) {
			reader.failure = infrastructure
			reader.active.Store(false)
			return Batch{}, wrapper
		})
		parts, joined = err.(interface{ Unwrap() []error })
		if truth != CommitTruthOld || stage != 1 || !joined || len(parts.Unwrap()) != 2 || !sameError(parts.Unwrap()[0], wrapper) || !sameError(parts.Unwrap()[1], infrastructure) || store.state != storeCLOSED || store.terminalTruth != CommitTruthOld || !sameError(store.terminal, err) || !validStoreShape(store) {
			t.Fatal("callback precedence drifted")
		}
		if again, _, cached := store.Update(func(*Reader) (Batch, error) { t.Fatal("callback precedence drifted"); return Batch{}, nil }); again != CommitTruthOld || !sameError(cached, err) {
			t.Fatal("callback precedence drifted")
		}

		store = newUpdateStore(t)
		infrastructure = nativeError(operationGet, codeEIO)
		truth, stage, err = store.Update(func(reader *Reader) (Batch, error) {
			reader.failure = infrastructure
			reader.active.Store(false)
			return updateLifecycleBatch(), nil
		})
		if truth != CommitTruthOld || stage != 1 || !sameError(err, infrastructure) || store.state != storeCLOSED || store.terminalTruth != CommitTruthOld || !validStoreShape(store) {
			t.Fatal("callback precedence drifted")
		}

		store = newUpdateStore(t)
		calls = 0
		store.state = "UNKNOWN"
		truth, stage, err = store.Update(func(*Reader) (Batch, error) { calls++; return Batch{}, nil })
		if truth != CommitTruthOld || stage != 1 || calls != 0 {
			t.Fatal("callback invocation drifted")
		}
		requireEnvironmentError(t, err, EngineLocalInvariant, operationUpdate, codeProblem, "invalid Store state")
		store.state, store.terminalTruth = storeOPEN, CommitTruth(4)
		self, env, writer, txn, cfg, dbis, state, terminal := store.self, store.env, store.writer, store.txn, store.config, store.dbis, store.state, store.terminal
		truth, stage, err = store.Update(func(*Reader) (Batch, error) { calls++; return Batch{}, nil })
		if truth != CommitTruthOld || stage != 1 || calls != 0 || store.self != self || store.env != env || store.writer != writer || store.txn != txn || store.config != cfg || store.dbis != dbis || store.state != state || !sameError(store.terminal, terminal) || store.terminalTruth != CommitTruth(4) {
			t.Fatal("callback invocation drifted")
		}
		requireEnvironmentError(t, err, EngineLocalInvariant, operationUpdate, codeProblem, "invalid Store resource shape")
		store.terminalTruth = 0
		mustEnvironment(t, store.Close())
		store = newUpdateStore(t)
		store.state, store.self = storeOPEN, nil
		truth, stage, err = store.Update(func(*Reader) (Batch, error) { calls++; return Batch{}, nil })
		if truth != CommitTruthOld || stage != 1 || calls != 0 {
			t.Fatal("callback invocation drifted")
		}
		requireEnvironmentError(t, err, EngineLocalInvariant, operationUpdate, codeProblem, "invalid Store resource shape")
		store.self = store
		mustEnvironment(t, store.Close())

		for _, withInfrastructure := range []bool{false, true} {
			store = newUpdateStore(t)
			panicValue := &struct{ row bool }{withInfrastructure}
			var recovered any
			func() {
				defer func() { recovered = recover() }()
				_, _, _ = store.Update(func(reader *Reader) (Batch, error) {
					if withInfrastructure {
						reader.failure = nativeError(operationGet, codeEIO)
						reader.active.Store(false)
					}
					panic(panicValue)
				})
			}()
			if recovered != panicValue || (withInfrastructure && (store.state != storeCLOSED || store.terminalTruth != CommitTruthOld || !validStoreShape(store))) || (!withInfrastructure && (store.state != storeOPEN || store.terminalTruth != 0)) {
				t.Fatal("callback precedence drifted")
			}
			if !withInfrastructure {
				mustEnvironment(t, store.Close())
			}
		}

		for _, withInfrastructure := range []bool{false, true} {
			store = newUpdateStore(t)
			var escaped *Reader
			infrastructure := error(nil)
			if withInfrastructure {
				infrastructure = nativeError(operationGet, codeEIO)
			}
			resumed, done := make(chan struct{}, 2), make(chan struct{})
			go func() {
				defer close(done)
				_, _, _ = store.Update(func(reader *Reader) (Batch, error) {
					escaped = reader
					if infrastructure != nil {
						reader.failure = infrastructure
					}
					runtime.Goexit()
					resumed <- struct{}{}
					return Batch{}, nil
				})
				resumed <- struct{}{}
			}()
			<-done
			select {
			case <-resumed:
				t.Fatal("callback precedence drifted")
			default:
			}
			if escaped == nil || escaped.usable() {
				t.Fatal("callback precedence drifted")
			}
			if !withInfrastructure {
				truth, stage, err = store.Update(func(*Reader) (Batch, error) { return updateLifecycleBatch(), nil })
				if truth != CommitTruthNew || stage != 3 || err != nil || store.state != storeOPEN {
					t.Fatal("callback precedence drifted")
				}
				mustEnvironment(t, store.Close())
				continue
			}
			if store.state != storeCLOSED || store.terminalTruth != CommitTruthOld || !sameError(store.terminal, infrastructure) || !validStoreShape(store) {
				t.Fatal("callback precedence drifted")
			}
			if nextTruth, _, cached := store.Update(func(*Reader) (Batch, error) { t.Fatal("callback precedence drifted"); return Batch{}, nil }); nextTruth != CommitTruthOld || !sameError(cached, infrastructure) {
				t.Fatal("callback precedence drifted")
			}
		}
	})
}

func TestUpdateReaderLifetime(t *testing.T) {
	failurePath, failureConfig := filepath.Join(t.TempDir(), "db"), environmentConfig()
	failureStore, createErr := Create(failurePath, failureConfig)
	mustEnvironment(t, createErr)
	inFlightFailure := nativeError(operationGet, codeEIO)
	failureValue := []byte("in-flight failure must prevent this write")
	truth, _, err := failureStore.Update(func(reader *Reader) (Batch, error) {
		reader.getMu.Lock()
		ready := make(chan struct{})
		go func() {
			close(ready)
			for reader.active.Load() {
				runtime.Gosched()
			}
			reader.failure = inFlightFailure
			reader.getMu.Unlock()
		}()
		<-ready
		return Batch{Mutations: []Mutation{{DBI: readDBIsLiteral()[0], Key: []byte{2}, AfterKind: AfterLiteral, Literal: failureValue}}}, nil
	})
	if truth != CommitTruthOld || !sameError(err, inFlightFailure) || failureStore.state != storeCLOSED || failureStore.terminalTruth != CommitTruthOld || !sameError(failureStore.terminal, inFlightFailure) || !validStoreShape(failureStore) {
		t.Fatal("Reader drain did not surface in-flight failure")
	}
	reopened, openErr := Open(failurePath, failureConfig)
	mustEnvironment(t, openErr)
	var got []byte
	var present bool
	viewErr := reopened.View(func(reader *Reader) error {
		got, present, err = reader.Get(readDBIsLiteral()[0], []byte{2})
		return err
	})
	if viewErr != nil || present || got != nil {
		t.Fatal("Reader drain did not surface in-flight failure")
	}
	mustEnvironment(t, reopened.Close())

	source, sourceErr := os.ReadFile("mdbx_cgo.go")
	mustEnvironment(t, sourceErr)
	plan, update := updateNativeBody(t, source, "updatePlan"), updateNativeBody(t, source, "Update")
	expire := updateReaderExpireBody(t, source)
	invokedAt, returnedAt, expiredAt := strings.Index(plan, "invokeUpdate("), strings.Index(plan, "returned = true"), strings.LastIndex(plan, "reader.expire()")
	readAt, preparedAt := strings.LastIndex(plan, "readPrimary("), strings.Index(plan, "updateOwnedBatch(")
	if strings.Count(plan, "reader.expire()") != 2 || invokedAt < 0 || invokedAt >= returnedAt || returnedAt >= expiredAt || expiredAt >= readAt || readAt >= preparedAt || strings.Contains(update, "reader.expire()") || strings.Index(update, "s.updatePlan(") >= strings.Index(update, "s.updateNative(") {
		t.Fatal("Reader lifetime drifted")
	}
	const expireBody = "{\n\tr.active.Store(false)\n\tr.getMu.Lock()\n\ttip := r.tip\n\tr.tip = nil\n\tr.getMu.Unlock()\n\treturn tip\n"
	if expire != expireBody {
		t.Fatal("Reader lifetime drifted")
	}

	store := newUpdateStore(t)
	var escaped *Reader
	truth, _, err = store.Update(func(reader *Reader) (Batch, error) {
		escaped = reader
		return updateLifecycleBatch(), nil
	})
	if truth != CommitTruthNew || err != nil {
		t.Fatal("Reader lifetime drifted")
	}
	if _, _, getErr := escaped.Get(readDBIsLiteral()[0], []byte{0}); getErr == nil {
		t.Fatal("Reader lifetime drifted")
	}

	waiterReady, waiter := make(chan struct{}), make(chan error, 1)
	drained := errors.New("drained")
	truth, _, err = store.Update(func(reader *Reader) (Batch, error) {
		reader.getMu.Lock()
		go func() {
			if !reader.usable() {
				waiter <- errors.New("Reader lifetime drifted")
				return
			}
			close(waiterReady)
			_, _, getErr := reader.Get(readDBIsLiteral()[0], []byte{0})
			waiter <- getErr
		}()
		<-waiterReady
		for range 100 {
			runtime.Gosched()
		}
		go func() {
			for reader.active.Load() {
				runtime.Gosched()
			}
			reader.getMu.Unlock()
		}()
		return Batch{}, drained
	})
	if truth != CommitTruthOld || !sameError(err, drained) {
		t.Fatal("Reader lifetime drifted")
	}
	requireEnvironmentError(t, <-waiter, EngineInvalidInput, operationGet, codeEINVAL, "Reader is not active")
	mustEnvironment(t, store.Close())
}

func TestUpdateConcurrency(t *testing.T) {
	source, sourceErr := os.ReadFile("mdbx_cgo.go")
	mustEnvironment(t, sourceErr)
	body := updateNativeBody(t, source, "Update")
	lockedAt, deferredAt := strings.Index(body, "s.operations.TryLock()"), strings.Index(body, "defer s.operations.Unlock()")
	if strings.Count(body, "s.operations.TryLock()") != 1 || strings.Count(body, "s.operations.Unlock()") != 1 || lockedAt < 0 || lockedAt >= deferredAt || deferredAt >= strings.Index(body, "s.updatePlan(") || deferredAt >= strings.Index(body, "s.applyUpdateOutcome(") {
		t.Fatal("exclusive Update ownership drifted")
	}

	store := newUpdateStore(t)
	truth, _, err := store.Update(func(*Reader) (Batch, error) {
		invoked := false
		nestedTruth, nestedStage, nestedErr := store.Update(func(*Reader) (Batch, error) { invoked = true; return Batch{}, nil })
		viewErr := store.View(func(*Reader) error { invoked = true; return nil })
		inspection, inspectErr := store.Inspect()
		closeErr := store.Close()
		if invoked || nestedTruth != CommitTruthOld || nestedStage != 1 || inspection != (Inspection{}) {
			t.Fatal("exclusive Update ownership drifted")
		}
		for i, result := range []error{nestedErr, viewErr, inspectErr, closeErr} {
			operation := []engineOperation{operationUpdate, operationView, operationInspect, operationClose}[i]
			requireEnvironmentError(t, result, EngineConcurrency, operation, codeBusy, "store operation in progress")
		}
		return updateLifecycleBatch(), nil
	})
	if truth != CommitTruthNew || err != nil || store.state != storeOPEN {
		t.Fatal("exclusive Update ownership drifted")
	}
	mustEnvironment(t, store.Close())
}

func TestUpdateOutcomeProjection(t *testing.T) {
	t.Run("stage_public_precommit", func(t *testing.T) {
		for _, present := range []bool{false, true} {
			path, cfg := filepath.Join(t.TempDir(), "db"), environmentConfig()
			store, err := Create(path, cfg)
			mustEnvironment(t, err)
			if present {
				_, _, err = store.Update(func(*Reader) (Batch, error) { return updateLifecycleBatch(), nil })
				mustEnvironment(t, err)
			}
			batch := updateLifecycleBatch()
			batch.Mutations[0].BeforePresent = !present
			truth, stage, err := store.Update(func(*Reader) (Batch, error) { return batch, nil })
			if stage != 2 {
				t.Fatal("native mutation start drifted")
			}
			code := codeNotFound
			if present {
				code = codeKeyExist
			}
			requireEngineError(t, err, EngineStateMismatch, operationUpdate, code)
			if truth != 1 || store.state != storeCLOSED || store.terminalTruth != 1 || !sameError(store.terminal, err) || !validStoreShape(store) {
				t.Fatal("Store projection drifted")
			}
			reopened, openErr := Open(path, cfg)
			mustEnvironment(t, openErr)
			var want []byte
			if present {
				want = admissionNone()
			}
			requireUpdateValue(t, reopened, batch.Mutations[0].DBI, []byte{2}, want, present)
			mustEnvironment(t, reopened.Close())
		}
	})
	for _, name := range []string{"stage_invalid", "stage_invalid_retained", "stage_invalid_old", "stage_retained_old", "stage_retained_read"} {
		t.Run(name, func(t *testing.T) {
			store := newUpdateStore(t)
			cfg, dbis, env, writer := store.config, store.dbis, store.env, store.writer
			format, identity := store.format.Load(), store.databaseID
			txn := store.txn
			mustEnvironment(t, store.View(func(reader *Reader) error { txn = reader.txn; return nil }))
			primary, cleanup := nativeError(operationUpdate, codeENOSPC), nativeError(operationAbort, codeThreadMismatch)
			outcome := updateNativeOutcome{truth: 2, stage: 4, commitAttempted: true, primary: primary}
			wantStage, diagnostic := UpdateStage(0), "invalid outcome stage drifted"
			switch name {
			case "stage_invalid_retained":
				outcome.retainedWrite = txn
			case "stage_retained_old":
				outcome = updateNativeConsumed(CommitTruthNew, true, nil, nil, 3)
				wantStage, diagnostic = 3, "cleanup stage forwarding drifted"
			case "stage_retained_read":
				outcome = updateNativeRetainedRead(primary, cleanup, txn)
				if outcome.stage != 3 {
					t.Fatal("retained read stage drifted")
				}
				wantStage, diagnostic = 3, "retained read stage drifted"
			}
			truth, stage, err := store.applyUpdateOutcome(outcome, txn, cleanup, name == "stage_retained_old" || name == "stage_invalid_old")
			if stage != wantStage {
				t.Fatal(diagnostic)
			}
			if wantStage == 0 {
				if truth != 1 || err == nil {
					t.Fatal("Store projection drifted")
				}
				parts := err.(interface{ Unwrap() []error }).Unwrap()
				requireEnvironmentError(t, parts[0], EngineLocalInvariant, operationUpdate, codeProblem, "invalid update native outcome shape")
				if len(parts) != 2 || !sameError(parts[1], cleanup) {
					t.Fatal("native outcome field dropped")
				}
			}
			if name == "stage_invalid" {
				if store.state != storeCLOSED || store.terminalTruth != 1 || !sameError(store.terminal, err) || !validStoreShape(store) {
					t.Fatal("Store projection drifted")
				}
				return
			}
			if name == "stage_invalid_retained" {
				if store.state != storeOPEN || store.env != env || store.writer != writer || store.txn != nil || store.config != cfg || store.dbis != dbis || store.terminal != nil || store.terminalTruth != 0 {
					t.Fatal("Store projection drifted")
				}
			} else if store.state != storePOISONEDTHREAD || store.txn != txn || store.env != env || store.writer != writer || store.config != (ConfigV1{}) || store.dbis != (Store{}).dbis || store.terminalTruth != truth || !sameError(store.terminal, err) || !validStoreShape(store) {
				t.Fatal("retained OLD owner dropped")
			}
			store.state, store.txn, store.config, store.dbis, store.terminal, store.terminalTruth = storeOPEN, nil, cfg, dbis, nil, 0
			store.format.Store(format)
			store.databaseID = identity
			mustEnvironment(t, store.Close())
		})
	}
	primary := nativeError(operationUpdate, codeENOSPC)
	secondary, cleanup := nativeError(operationAbort, codeEIO), nativeError(operationAbort, codeBadTxn)
	readback := nativeError(operationUpdate, codeEIO)
	t.Run("source_ownership", func(t *testing.T) {
		source, sourceErr := os.ReadFile("mdbx_cgo.go")
		mustEnvironment(t, sourceErr)
		projection := updateNativeBody(t, source, "updateResult") + updateNativeBody(t, source, "applyUpdateOutcome")
		for _, field := range []string{"outcome.truth", "outcome.stage", "outcome.commitAttempted", "outcome.primary", "outcome.secondary", "outcome.retainedWrite", "outcome.retainedRead"} {
			if !strings.Contains(projection, field) {
				t.Fatal("native outcome field dropped")
			}
		}
	})
	t.Run("stage_cleanup", func(t *testing.T) {
		for _, row := range []struct {
			outcome updateNativeOutcome
			cleanup error
			truth   CommitTruth
			commit  bool
		}{
			{updateNativeConsumed(CommitTruthNew, true, nil, nil, 3), nil, CommitTruthNew, false},
			{updateNativeConsumed(CommitTruthOld, false, primary, secondary, 1), cleanup, CommitTruthOld, false},
			{updateNativeConsumed(CommitTruthOld, true, primary, readback, 1), cleanup, CommitTruthOld, true},
			{updateNativeConsumed(CommitTruthOld, false, primary, secondary, 2), cleanup, CommitTruthOld, false},
			{updateNativeConsumed(CommitTruthOld, true, primary, readback, 2), cleanup, CommitTruthOld, true},
			{updateNativeConsumed(CommitTruthOld, true, primary, readback, 3), cleanup, CommitTruthOld, true},
			{updateNativeConsumed(CommitTruthNew, true, primary, readback, 3), cleanup, CommitTruthNew, true},
			{updateNativeConsumed(CommitTruthUnknown, true, primary, readback, 3), cleanup, CommitTruthUnknown, true},
			{updateNativeConsumed(CommitTruthNew, true, nil, nil, 3), cleanup, CommitTruthNew, true},
		} {
			truth, stage, terminal := updateResult(row.outcome, row.cleanup)
			if stage != row.outcome.stage {
				t.Fatal("cleanup stage forwarding drifted")
			}
			var commit *CommitError
			isCommit := reflect.TypeOf(terminal) == reflect.TypeFor[*CommitError]() && errors.As(terminal, &commit)
			if truth != row.truth || isCommit != row.commit {
				t.Fatal("native outcome field dropped")
			}
			if !row.outcome.commitAttempted && row.outcome.secondary != nil {
				parts := terminal.(interface{ Unwrap() []error }).Unwrap()
				if len(parts) != 3 || !sameError(parts[0], primary) || !sameError(parts[1], row.outcome.secondary) || !sameError(parts[2], cleanup) {
					t.Fatal("native outcome field dropped")
				}
			}
			if isCommit {
				wantCause := row.outcome.primary
				if wantCause == nil {
					wantCause = row.cleanup
				}
				if !sameError(commit.Cause, wantCause) || commit.Truth != row.truth || !errors.Is(commit, wantCause) || !strings.HasPrefix(commit.Error(), "mdbx update "+row.truth.String()+": ") {
					t.Fatal("native outcome field dropped")
				}
				wantMessage := fmt.Sprintf("mdbx update %s: %v", row.truth, wantCause)
				if commit.ReadbackCause != nil {
					wantMessage += "; readback/cleanup: " + commit.ReadbackCause.Error()
				}
				if commit.Error() != wantMessage {
					t.Fatal("native outcome field dropped")
				}
				if row.outcome.primary != nil {
					joined, ok := commit.ReadbackCause.(interface{ Unwrap() []error })
					if !ok {
						t.Fatal("native outcome field dropped")
					}
					parts := joined.Unwrap()
					if len(parts) != 2 || !sameError(parts[0], row.outcome.secondary) || !sameError(parts[1], cleanup) {
						t.Fatal("native outcome field dropped")
					}
				}
			}
		}
	})
	t.Run("legacy", func(t *testing.T) {
		if truth, _, terminal := updateResult(updateNativeOutcome{}, cleanup); truth != CommitTruthOld || terminal == nil {
			t.Fatal("native outcome field dropped")
		}
		if abortErr, retained := updateAbortOldResult(codeSuccess); abortErr != nil || retained {
			t.Fatal("native outcome field dropped")
		}
		abortErr, retained := updateAbortOldResult(codeEIO)
		engine, direct := directTestEngineError(abortErr)
		if retained || !direct || engine.Operation != string(operationAbort) || engine.Class != EngineIO || engine.Code != codeEIO || engine.Diagnostic != expectedNativeDiagnostic(codeEIO) || engine.Cause != nil || engine.ReopenRequired {
			t.Fatal("OLD cleanup provenance drifted")
		}
		if abortErr, retained := updateAbortOldResult(codeThreadMismatch); abortErr == nil || !retained {
			t.Fatal("native outcome field dropped")
		}

		store := newUpdateStore(t)
		cfg, dbis := store.config, store.dbis
		format, identity := store.format.Load(), store.databaseID
		opaqueOld := store.txn
		mustEnvironment(t, store.View(func(reader *Reader) error { opaqueOld = reader.txn; return nil }))
		oldCleanup := nativeError(operationAbort, codeThreadMismatch)
		truth, _, terminal := store.applyUpdateOutcome(updateNativeConsumed(CommitTruthNew, true, nil, nil, 3), opaqueOld, oldCleanup, true)
		//nolint:errorlint // The retained-owner contract requires a direct CommitError, not a wrapper.
		commit, direct := terminal.(*CommitError)
		if truth != CommitTruthNew || !direct || commit.Truth != CommitTruthNew || !sameError(commit.Cause, oldCleanup) || commit.ReadbackCause != nil || store.state != storePOISONEDTHREAD || store.txn != opaqueOld || store.terminalTruth != CommitTruthNew || !sameError(store.terminal, terminal) || store.env == nil || store.writer == nil || store.config != (ConfigV1{}) || store.dbis != (Store{}).dbis || !validStoreShape(store) {
			t.Fatal("retained OLD owner dropped")
		}
		store.state, store.txn, store.config, store.dbis, store.terminal, store.terminalTruth = storeOPEN, nil, cfg, dbis, nil, 0
		store.format.Store(format)
		store.databaseID = identity
		mustEnvironment(t, store.Close())

		store = newUpdateStore(t)
		truth, _, err := store.Update(func(*Reader) (Batch, error) { return updateLifecycleBatch(), nil })
		if truth != CommitTruthNew || err != nil || store.state != storeOPEN {
			t.Fatal("Store projection drifted")
		}
		mustEnvironment(t, store.Close())

		store = newUpdateStore(t)
		truth, _, terminal = store.applyUpdateOutcome(updateNativeConsumed(CommitTruthUnknown, true, primary, readback, 3), nil, nil, false)
		if truth != CommitTruthUnknown || terminal == nil || store.state != storeCLOSED || store.terminalTruth != CommitTruthUnknown || !validStoreShape(store) {
			t.Fatal("Store projection drifted")
		}
		if nextTruth, _, nextErr := store.Update(func(*Reader) (Batch, error) { t.Fatal("Store projection drifted"); return Batch{}, nil }); nextTruth != CommitTruthUnknown || !sameError(nextErr, terminal) {
			t.Fatal("Store projection drifted")
		}
		if viewErr := store.View(func(*Reader) error { t.Fatal("Store projection drifted"); return nil }); !sameError(viewErr, terminal) {
			t.Fatal("Store projection drifted")
		}
		if inspection, inspectErr := store.Inspect(); inspection != (Inspection{}) || !sameError(inspectErr, terminal) || !sameError(store.Close(), terminal) {
			t.Fatal("Store projection drifted")
		}

		store = newUpdateStore(t)
		truth, _, terminal = store.applyUpdateOutcome(updateNativeConsumed(CommitTruthOld, false, primary, secondary, 1), nil, cleanup, false)
		parts, joined := terminal.(interface{ Unwrap() []error })
		if truth != CommitTruthOld || !joined || len(parts.Unwrap()) != 3 || !sameError(parts.Unwrap()[0], primary) || !sameError(parts.Unwrap()[1], secondary) || !sameError(parts.Unwrap()[2], cleanup) || store.state != storeCLOSED || store.terminalTruth != CommitTruthOld || !sameError(store.terminal, terminal) || !validStoreShape(store) {
			t.Fatal("Store projection drifted")
		}
		if nextTruth, _, nextErr := store.Update(func(*Reader) (Batch, error) { t.Fatal("Store projection drifted"); return Batch{}, nil }); nextTruth != CommitTruthOld || !sameError(nextErr, terminal) {
			t.Fatal("Store projection drifted")
		}

		store = newUpdateStore(t)
		truth, _, terminal = store.applyUpdateOutcome(updateNativeOutcome{}, nil, nil, false)
		if truth != CommitTruthOld || terminal == nil || store.state != storeCLOSED || store.terminalTruth != CommitTruthOld || !sameError(store.terminal, terminal) || !validStoreShape(store) {
			t.Fatal("Store projection drifted")
		}
		if nextTruth, _, nextErr := store.Update(func(*Reader) (Batch, error) { t.Fatal("Store projection drifted"); return Batch{}, nil }); nextTruth != CommitTruthOld || !sameError(nextErr, terminal) {
			t.Fatal("Store projection drifted")
		}

		for _, kind := range []string{"write-before-commit", "write-after-commit", "readback", "old-abort"} {
			store = newUpdateStore(t)
			cfg, dbis := store.config, store.dbis
			format, identity := store.format.Load(), store.databaseID
			retainedTxn := store.txn
			mustEnvironment(t, store.View(func(reader *Reader) error { retainedTxn = reader.txn; return nil }))
			if kind == "write-before-commit" {
				for _, invalid := range []updateNativeOutcome{
					{stage: 1, truth: CommitTruthOld, primary: primary, retainedWrite: retainedTxn, retainedRead: retainedTxn},
					{stage: 1, truth: CommitTruthOld, commitAttempted: true, primary: primary, secondary: secondary, retainedWrite: retainedTxn},
					{stage: 3, truth: CommitTruthUnknown, commitAttempted: true, primary: primary, retainedRead: retainedTxn},
					{stage: 1, truth: CommitTruthOld, commitAttempted: true, primary: primary, secondary: secondary, retainedRead: retainedTxn},
				} {
					if invalid.valid() == nil {
						t.Fatal("native outcome field dropped")
					}
				}
			}
			var outcome updateNativeOutcome
			switch kind {
			case "write-before-commit":
				outcome = updateNativeRetainedWrite(false, primary, nativeError(operationAbort, codeThreadMismatch), retainedTxn, 1)
			case "write-after-commit":
				outcome = updateNativeRetainedWrite(true, nativeError(operationUpdate, codeThreadMismatch), nil, retainedTxn, 1)
			case "readback":
				outcome = updateNativeRetainedRead(primary, nativeError(operationAbort, codeThreadMismatch), retainedTxn)
			case "old-abort":
				outcome = updateNativeConsumed(CommitTruthOld, false, primary, nil, 1)
			}
			old, oldCleanup, oldRetained := retainedTxn, error(nil), false
			if kind != "old-abort" {
				old = nil
			} else {
				oldCleanup, oldRetained = nativeError(operationAbort, codeThreadMismatch), true
			}
			truth, _, terminal = store.applyUpdateOutcome(outcome, old, oldCleanup, oldRetained)
			if (outcome.retainedWrite != nil || outcome.retainedRead != nil) && updateRetained(outcome) != retainedTxn {
				t.Fatal("native outcome field dropped")
			}
			if truth != outcome.truth || terminal == nil || store.state != storePOISONEDTHREAD || store.txn != retainedTxn || store.terminalTruth != outcome.truth || !validStoreShape(store) {
				t.Fatal("Store projection drifted")
			}
			store.state, store.txn, store.config, store.dbis, store.terminal, store.terminalTruth = storeOPEN, nil, cfg, dbis, nil, 0
			store.format.Store(format)
			store.databaseID = identity
			mustEnvironment(t, store.Close())
		}

		store = newUpdateStore(t)
		cfg, dbis = store.config, store.dbis
		retainedTxn := store.txn
		mustEnvironment(t, store.View(func(reader *Reader) error { retainedTxn = reader.txn; return nil }))
		for _, invalid := range []updateNativeOutcome{
			{stage: 1, truth: CommitTruthOld, commitAttempted: true, primary: primary, secondary: secondary, retainedWrite: retainedTxn},
			{stage: 1, truth: CommitTruthOld, primary: primary, retainedWrite: retainedTxn, retainedRead: retainedTxn},
		} {
			truth, _, terminal = store.applyUpdateOutcome(invalid, nil, nil, false)
			if truth != CommitTruthOld || terminal == nil || store.state != storeOPEN || store.txn != nil || store.config != cfg || store.dbis != dbis || store.terminal != nil || store.terminalTruth != 0 {
				t.Fatal("native outcome field dropped")
			}
		}
		mustEnvironment(t, store.Close())
	})
}

func TestUpdateSourceOwnership(t *testing.T) {
	path, cfg := filepath.Join(t.TempDir(), "db"), environmentConfig()
	persistent, createErr := Create(path, cfg)
	mustEnvironment(t, createErr)
	key, keyErr := MetaKey(0x10, 1279)
	mustEnvironment(t, keyErr)
	want := LogicalCounterValue(1279, 1)
	truth, stage, terminal := persistent.Update(func(*Reader) (Batch, error) {
		return Batch{Mutations: []Mutation{{DBI: readDBIsLiteral()[0], Key: key, AfterKind: AfterLiteral, Literal: want}}}, nil
	})
	if stage != 3 {
		t.Fatal("successful commit stage drifted")
	}
	if truth != CommitTruthNew || terminal != nil || persistent.state != storeOPEN || persistent.terminalTruth != 0 {
		t.Fatal("reopen final image drifted")
	}
	mustEnvironment(t, persistent.Close())
	reopened, openErr := Open(path, cfg)
	mustEnvironment(t, openErr)
	var got []byte
	var present bool
	viewErr := reopened.View(func(reader *Reader) error {
		got, present, terminal = reader.Get(readDBIsLiteral()[0], key)
		return terminal
	})
	if viewErr != nil || !present || !bytes.Equal(got, want) {
		t.Fatal("reopen final image drifted")
	}
	mustEnvironment(t, reopened.Close())

	source, err := os.ReadFile("mdbx_cgo.go")
	mustEnvironment(t, err)
	body := updateNativeBody(t, source, "Update")
	ordered := []string{"nil Store", "nil Update callback", "s.operations.TryLock()", "s.observationStateError", "C.rubin_mdbx_txn_begin", "s.updatePlan", "s.updateNative", "updateAbortOld", "s.applyUpdateOutcome"}
	previous := -1
	for _, token := range ordered {
		at := strings.Index(body, token)
		if at <= previous {
			t.Fatal("predecessor owner changed")
		}
		previous = at
	}
	plan := updateNativeBody(t, source, "updatePlan")
	invokeAt, expireAt := strings.Index(plan, "invokeUpdate"), strings.LastIndex(plan, "reader.expire")
	readAt, prepareAt := strings.LastIndex(plan, "readPrimary"), strings.Index(plan, "updateOwnedBatch")
	if invokeAt < 0 || invokeAt >= expireAt || expireAt >= readAt || readAt >= prepareAt {
		t.Fatal("predecessor owner changed")
	}
	if strings.Count(body, "C.rubin_mdbx_txn_begin(") != 1 || strings.Count(body, "s.updatePlan(") != 1 || strings.Count(body, "s.updateNative(") != 1 || strings.Count(plan, "invokeUpdate(") != 1 || strings.Count(plan, "updateOwnedBatch(") != 1 || strings.Contains(body, "mdbx_txn_commit") || strings.Contains(body, "updateNativeExecute") {
		t.Fatal("predecessor owner changed")
	}
	applyCalls := updateNativeCalls(t, source, "applyUpdateOutcome")
	if !reflect.DeepEqual(applyCalls, map[string]int{"s.advanceLineageV1": 1, "outcome.valid": 1, "joinErrors": 1, "updateResult": 1, "updateRetained": 1, "s.poison": 1, "s.consume": 1}) || strings.Contains(body, "s.consume(") {
		t.Fatal("predecessor owner changed")
	}
	apply := updateNativeBody(t, source, "applyUpdateOutcome")
	if strings.Index(apply, "if retained != nil") > strings.Index(apply, "if terminal == nil") || strings.Index(apply, "if terminal == nil") > strings.Index(apply, "s.consume(terminal)") {
		t.Fatal("predecessor owner changed")
	}
	consume := updateNativeBody(t, source, "consume")
	consumeEffects := []string{"C.mdbx_env_close_ex", "s.env = nil", "releaseError(s.writer)", "s.writer, s.txn = nil, nil", "s.config, s.dbis = ConfigV1{}, [9]C.MDBX_dbi{}", "s.state = storeCLOSED", "s.terminal = joinErrors(nativeOutcome, releaseErr)"}
	previous = -1
	for _, effect := range consumeEffects {
		at := strings.Index(consume, effect)
		if at <= previous {
			t.Fatal("predecessor owner changed")
		}
		previous = at
	}
	if commitTransition(codeSuccess) != (nativeTransition{true, storeOPEN, orderNone}) || commitTransition(codeThreadMismatch) != (nativeTransition{false, storePOISONEDTHREAD, orderResult}) || commitTransition(codeEIO) != (nativeTransition{true, storeCLOSED, orderResult}) {
		t.Fatal("predecessor owner changed")
	}
	if abortTransition(codeSuccess, false) != (nativeTransition{true, storeOPEN, orderNone}) || abortTransition(codeSuccess, true) != (nativeTransition{true, storeCLOSED, orderPrimary}) || abortTransition(codeThreadMismatch, true) != (nativeTransition{false, storePOISONEDTHREAD, orderResultCausesPrimary}) || abortTransition(codeEIO, true) != (nativeTransition{true, storeCLOSED, orderPrimaryResult}) {
		t.Fatal("predecessor owner changed")
	}
	store := newUpdateStore(t)
	if truth, _, terminal := store.applyUpdateOutcome(updateNativeConsumed(CommitTruthNew, true, nil, nil, 3), nil, nil, false); truth != CommitTruthNew || terminal != nil || store.state != storeOPEN {
		t.Fatal("predecessor owner changed")
	}
	mustEnvironment(t, store.Close())
	store = newUpdateStore(t)
	primary := nativeError(operationUpdate, codeEIO)
	if truth, _, terminal := store.applyUpdateOutcome(updateNativeConsumed(CommitTruthOld, false, primary, nil, 1), nil, nil, false); truth != CommitTruthOld || !sameError(terminal, primary) || store.state != storeCLOSED || !sameError(store.terminal, primary) {
		t.Fatal("predecessor owner changed")
	}
}

func TestUpdateTerminalLegality(t *testing.T) {
	t.Run("stage_cached", func(t *testing.T) {
		for _, truth := range []CommitTruth{1, 2, 3} {
			store := newUpdateStore(t)
			_, _, terminal := store.applyUpdateOutcome(updateNativeConsumed(truth, true, nativeError(operationUpdate, codeENOSPC), nil, 3), nil, nil, false)
			commit, direct := terminal.(*CommitError) //nolint:errorlint // Reporting object mutation is the contract.
			if !direct {
				t.Fatal("Store projection drifted")
			}
			commit.Truth, commit.Cause, commit.ReadbackCause = 4, errors.New("changed"), errors.New("changed")
			got, stage, err := store.Update(func(*Reader) (Batch, error) { t.Fatal("terminal legality drifted"); return Batch{}, nil })
			if stage != 1 {
				t.Fatal("cached invocation stage drifted")
			}
			if got != truth || store.terminalTruth != truth || !sameError(err, terminal) || !validStoreShape(store) || !sameError(store.Close(), terminal) {
				t.Fatal("terminal legality drifted")
			}
		}
	})
	t.Run("legacy", func(t *testing.T) {
		consumedCommit := &CommitError{Cause: nativeError(operationUpdate, codeENOSPC), Truth: CommitTruthUnknown, ReadbackCause: nativeError(operationAbort, codeEIO)}
		closeFailure := nativeError(operationClose, codeEIO)
		releaseFailure := ioError(operationClose, "release Rubin writer lock", errors.New("release"))
		readNested := joinErrors(joinErrors(joinErrors(errors.New("callback"), nativeError(operationAbort, codeEIO)), closeFailure), releaseFailure)
		if !validClosedTerminal(readNested) || validPoisonTerminal(readNested) {
			t.Fatal("terminal legality drifted")
		}
		if !validStoreTerminalTruth(&Store{state: storeOPEN}) || validStoreTerminalTruth(&Store{state: storeOPEN, terminalTruth: CommitTruthOld}) || !validStoreTerminalTruth(&Store{state: storeCLOSED}) || !validStoreTerminalTruth(&Store{state: storeCLOSED, terminalTruth: CommitTruthOld}) || !validStoreTerminalTruth(&Store{state: storePOISONEDTHREAD, terminalTruth: CommitTruthUnknown}) || validStoreTerminalTruth(&Store{state: storeCLOSED, terminalTruth: CommitTruth(4)}) {
			t.Fatal("terminal legality drifted")
		}
		store := newUpdateStore(t)
		mustEnvironment(t, store.Close())
		invoked := false
		truth, stage, closedErr := store.Update(func(*Reader) (Batch, error) { invoked = true; return Batch{}, nil })
		closedEngine, direct := directTestEngineError(closedErr)
		if truth != CommitTruthOld || stage != 1 || invoked || !direct || closedEngine.Class != EngineInvalidInput || closedEngine.Operation != string(operationUpdate) || closedEngine.Code != codeEINVAL || closedEngine.Diagnostic != "Store is closed" || closedEngine.Cause != nil || closedEngine.ReopenRequired || store.state != storeCLOSED || store.terminal != nil || store.terminalTruth != 0 || !validStoreShape(store) {
			t.Fatal("non-Update terminal truth fabricated")
		}
		var nilCommit *CommitError
		if nilCommit.Error() != "<nil>" || nilCommit.Unwrap() != nil {
			t.Fatal("terminal legality drifted")
		}

		source, sourceErr := os.ReadFile("mdbx_cgo.go")
		mustEnvironment(t, sourceErr)
		for _, method := range []string{"Update", "viewWithStartupCompletion", "Inspect"} {
			body := updateNativeBody(t, source, method)
			if stateAt, nativeAt := strings.Index(body, "observationStateError"), strings.Index(body, "C."); stateAt < 0 || nativeAt < 0 || stateAt > nativeAt {
				t.Fatal("terminal legality drifted")
			}
		}
		closeBody := updateNativeBody(t, source, "Close")
		if strings.Index(closeBody, "s.state == storeCLOSED || s.state == storePOISONEDTHREAD") > strings.Index(closeBody, "s.consume(") {
			t.Fatal("terminal legality drifted")
		}

		store = newUpdateStore(t)
		forgedCommit := &CommitError{Cause: nativeError(operationUpdate, codeENOSPC), Truth: CommitTruthNew}
		wrappedCommit, infrastructure := fmt.Errorf("callback: %w", forgedCommit), nativeError(operationGet, codeEIO)
		truth, _, terminal := store.Update(func(reader *Reader) (Batch, error) {
			reader.failure = infrastructure
			reader.active.Store(false)
			return Batch{}, wrappedCommit
		})
		if truth != CommitTruthOld || terminal == nil || store.state != storeCLOSED || store.terminalTruth != CommitTruthOld || !sameError(store.terminal, terminal) || !validStoreShape(store) {
			t.Fatal("terminal legality drifted")
		}
		forgedCommit.Truth, forgedCommit.Cause, forgedCommit.ReadbackCause = CommitTruth(4), errors.New("mutated cause"), errors.New("mutated readback")
		infrastructure.Class, infrastructure.Operation, infrastructure.Code, infrastructure.Diagnostic, infrastructure.Cause, infrastructure.ReopenRequired = EngineInvalidInput, "mutated", codeSuccess, "mutated", errors.New("mutated cause"), true
		if nextTruth, _, nextErr := store.Update(func(*Reader) (Batch, error) { t.Fatal("terminal legality drifted"); return Batch{}, nil }); nextTruth != CommitTruthOld || !sameError(nextErr, terminal) || !validStoreShape(store) || !sameError(store.View(func(*Reader) error { t.Fatal("terminal legality drifted"); return nil }), terminal) || !sameError(store.Close(), terminal) {
			t.Fatal("terminal legality drifted")
		}

		store = newUpdateStore(t)
		truth, _, terminal = store.applyUpdateOutcome(updateNativeConsumed(CommitTruthUnknown, true, consumedCommit.Cause, consumedCommit.ReadbackCause, 3), nil, nil, false)
		var returned *CommitError
		if reflect.TypeOf(terminal) != reflect.TypeFor[*CommitError]() || !errors.As(terminal, &returned) || truth != CommitTruthUnknown || terminal == nil || store.state != storeCLOSED || store.terminalTruth != CommitTruthUnknown || !validStoreShape(store) {
			t.Fatal("terminal legality drifted")
		}
		returned.Truth, returned.Cause, returned.ReadbackCause = CommitTruth(4), errors.New("mutated cause"), errors.New("mutated readback")
		if store.terminalTruth != CommitTruthUnknown || !validStoreShape(store) {
			t.Fatal("terminal legality drifted")
		}
		if nextTruth, _, nextErr := store.Update(func(*Reader) (Batch, error) { t.Fatal("terminal legality drifted"); return Batch{}, nil }); nextTruth != CommitTruthUnknown || !sameError(nextErr, terminal) {
			t.Fatal("terminal legality drifted")
		}
		if !sameError(store.View(func(*Reader) error { t.Fatal("terminal legality drifted"); return nil }), terminal) {
			t.Fatal("terminal legality drifted")
		}
		if inspection, inspectErr := store.Inspect(); inspection != (Inspection{}) || !sameError(inspectErr, terminal) || !sameError(store.Close(), terminal) {
			t.Fatal("terminal legality drifted")
		}

		store = newUpdateStore(t)
		cfg, dbis := store.config, store.dbis
		format, identity := store.format.Load(), store.databaseID
		retainedTxn := store.txn
		mustEnvironment(t, store.View(func(reader *Reader) error { retainedTxn = reader.txn; return nil }))
		truth, _, terminal = store.applyUpdateOutcome(updateNativeRetainedWrite(true, nativeError(operationUpdate, codeThreadMismatch), nil, retainedTxn, 1), nil, nil, false)
		returned = nil
		if reflect.TypeOf(terminal) != reflect.TypeFor[*CommitError]() || !errors.As(terminal, &returned) || truth != CommitTruthOld || store.state != storePOISONEDTHREAD || store.terminalTruth != CommitTruthOld {
			t.Fatal("terminal legality drifted")
		}
		returned.Truth, returned.Cause, returned.ReadbackCause = CommitTruth(4), errors.New("mutated cause"), errors.New("mutated readback")
		if !validStoreShape(store) {
			t.Fatal("terminal legality drifted")
		}
		if nextTruth, _, nextErr := store.Update(func(*Reader) (Batch, error) { t.Fatal("terminal legality drifted"); return Batch{}, nil }); nextTruth != CommitTruthOld || !sameError(nextErr, terminal) || !sameError(store.View(func(*Reader) error { return nil }), terminal) || !sameError(store.Close(), terminal) {
			t.Fatal("terminal legality drifted")
		}
		store.state, store.txn, store.config, store.dbis, store.terminal, store.terminalTruth = storeOPEN, nil, cfg, dbis, nil, 0
		store.format.Store(format)
		store.databaseID = identity
		mustEnvironment(t, store.Close())

		store = newUpdateStore(t)
		busyCommit := &CommitError{Cause: nativeError(operationUpdate, codeENOSPC), Truth: CommitTruthUnknown, ReadbackCause: nativeError(operationAbort, codeEIO)}
		busyTerminal := orderedErrors(operationClose, orderResultCausesPrimary, busyCommit, nativeError(operationClose, codeBusy))
		store.state, store.terminal, store.terminalTruth = storeCLOSEBLOCKED, busyTerminal, CommitTruthUnknown
		busyEngine, direct := directTestEngineError(busyTerminal)
		if !direct {
			t.Fatal("terminal legality drifted")
		}
		busyEngine.Operation, busyEngine.Class, busyEngine.Code, busyEngine.Diagnostic, busyEngine.Cause = "mutated", EngineInvalidInput, codeSuccess, "mutated", errors.New("mutated cause")
		if !validStoreShape(store) {
			t.Fatal("terminal legality drifted")
		}
		if !sameError(store.Close(), busyTerminal) || store.state != storeCLOSED || store.terminalTruth != CommitTruthUnknown || !sameError(store.terminal, busyTerminal) || !validStoreShape(store) {
			t.Fatal("terminal legality drifted")
		}
		invoked = false
		nextTruth, _, nextErr := store.Update(func(*Reader) (Batch, error) { invoked = true; return Batch{}, nil })
		viewErr := store.View(func(*Reader) error { invoked = true; return nil })
		inspection, inspectErr := store.Inspect()
		if nextTruth != CommitTruthUnknown || invoked || !sameError(nextErr, busyTerminal) || !sameError(viewErr, busyTerminal) || inspection != (Inspection{}) || !sameError(inspectErr, busyTerminal) || !sameError(store.Close(), busyTerminal) || store.state != storeCLOSED || store.terminalTruth != CommitTruthUnknown || !sameError(store.terminal, busyTerminal) || !validStoreShape(store) {
			t.Fatal("terminal legality drifted")
		}
	})
}

var selectedSideAccessorConfig = ConfigV1{1 << 20, 2 << 20, 256 << 20, 1 << 20, 2 << 20, 4096, 492}

// selectedSideAccessorStore is a created (verified) store holding one legal header/body pair, one legal SideLink at
// (2,5) and one SideLink with zero chainwork at (2,6); meta-v1 key 02 is absent because nothing bootstrapped it.
func selectedSideAccessorStore(t *testing.T) (*Store, string, []byte, [32]byte, []byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "db")
	store, err := Create(path, selectedSideAccessorConfig)
	mustEnvironment(t, err)
	header := make([]byte, 116)
	header[0] = 7
	hash := sha3.Sum256(header)
	link := make([]byte, 104)
	copy(link, hash[:])
	link[103] = 1
	undecodable := make([]byte, 104)
	copy(undecodable, hash[:])
	legalKey, _ := HeightKey(2, 5)
	zeroKey, _ := HeightKey(2, 6)
	truth, _, err := store.Update(func(*Reader) (Batch, error) {
		return Batch{Mutations: []Mutation{
			{DBI: schemaDBIs[3], Key: hash[:], AfterKind: AfterLiteral, Literal: header},
			{DBI: schemaDBIs[4], Key: hash[:], AfterKind: AfterLiteral, Literal: header},
			{DBI: schemaDBIs[6], Key: legalKey, AfterKind: AfterLiteral, Literal: link},
			{DBI: schemaDBIs[6], Key: zeroKey, AfterKind: AfterLiteral, Literal: undecodable},
		}}, nil
	})
	if err != nil || truth != CommitTruthNew {
		t.Fatalf("seed selected-side rows: %v/%v", truth, err)
	}
	return store, path, header, hash, link
}

func TestReaderSelectedSideAccessors(t *testing.T) {
	store, path, header, hash, link := selectedSideAccessorStore(t)
	absent := hash
	absent[0] ^= 0xff
	mustEnvironment(t, store.View(func(reader *Reader) error {
		for _, rank := range []uint8{3, 4} {
			got, err := reader.GetOptionalSide(schemaDBIs[rank], hash[:])
			if err != nil || !got.Present || got.InvalidWidth || got.Length != 116 || !bytes.Equal(got.Value, header) {
				t.Fatalf("rank %d legal row = %+v, %v", rank, got, err)
			}
			got.Value[0] ^= 0xff
			again, err := reader.GetOptionalSide(schemaDBIs[rank], hash[:])
			if err != nil || !bytes.Equal(again.Value, header) {
				t.Fatalf("rank %d optional copy aliases native bytes", rank)
			}
			missing, err := reader.GetOptionalSide(schemaDBIs[rank], absent[:])
			if err != nil || missing.Present || missing.InvalidWidth || missing.Length != 0 || missing.Value != nil || reader.failure != nil || !reader.usable() {
				t.Fatalf("rank %d absence = %+v, %v", rank, missing, err)
			}
		}
		for _, request := range []struct {
			dbi DBI
			key []byte
		}{{schemaDBIs[2], hash[:]}, {schemaDBIs[6], hash[:]}, {schemaDBIs[3], hash[:31]}, {schemaDBIs[4], append(bytes.Clone(hash[:]), 0)}} {
			_, err := reader.GetOptionalSide(request.dbi, request.key)
			requireEnvironmentError(t, err, EngineInvalidInput, operationGet, codeEINVAL, "invalid optional-side DBI or key")
			if reader.failure != nil || !reader.usable() {
				t.Fatal("optional-side input refusal was recorded")
			}
		}
		got, err := reader.ReadRequiredSideLink(2, 5)
		if err != nil || !bytes.Equal(got, link) {
			t.Fatalf("legal SideLink = %x, %v", got, err)
		}
		_, err = reader.ReadRequiredSideLink(0, 5)
		requireEnvironmentError(t, err, EngineInvalidInput, operationGet, codeEINVAL, "invalid SchemaV2 key")
		if reader.failure != nil || !reader.usable() {
			t.Fatal("SideLink key refusal was recorded")
		}
		return nil
	}))
	for _, row := range []struct {
		height     uint64
		diagnostic string
	}{{6, "selected side link identity is undecodable"}, {7, "selected side link is absent"}} {
		var recorded error
		viewErr := store.View(func(reader *Reader) error {
			_, err := reader.ReadRequiredSideLink(2, row.height)
			requireEnvironmentError(t, err, EngineIntegrity, operationGet, codeInvalid, row.diagnostic)
			if !sameError(reader.failure, err) || reader.usable() {
				t.Fatalf("SideLink %d failure was not recorded as the same object", row.height)
			}
			recorded = err
			return err
		})
		if !sameError(viewErr, recorded) || store.View(func(*Reader) error { t.Fatal("consumed Store reran a callback"); return nil }) == nil {
			t.Fatalf("SideLink %d raw disposition drifted: %v", row.height, viewErr)
		}
		_ = store.Close()
		var err error
		store, err = Open(path, selectedSideAccessorConfig)
		mustEnvironment(t, err)
	}
	var recorded error
	viewErr := store.View(func(reader *Reader) error {
		_, err := reader.ReadStorageAuthorityV1()
		requireEnvironmentError(t, err, EngineIntegrity, operationGet, codeInvalid, "invalid storage authority")
		if !sameError(reader.failure, err) || reader.usable() {
			t.Fatal("absent authority was not recorded as the same object")
		}
		recorded = err
		return err
	})
	if !sameError(viewErr, recorded) {
		t.Fatalf("absent authority raw disposition drifted: %v", viewErr)
	}
	_ = store.Close()
}

func TestReaderStorageAuthorityV1(t *testing.T) {
	store, err := Create(filepath.Join(t.TempDir(), "db"), selectedSideAccessorConfig)
	mustEnvironment(t, err)
	defer func() { _ = store.Close() }()
	owner := reservationFilled(t, MaxOperationDataBytes)
	if truth, _, err := store.BootstrapStorageV1(StorageProfileArchiveV1, owner); err != nil || truth != CommitTruthNew {
		t.Fatalf("bootstrap: %v/%v", truth, err)
	}
	mustEnvironment(t, store.View(func(reader *Reader) error {
		a, err := reader.ReadStorageAuthorityV1()
		want := StorageAuthorityV1{Version: 1, ActiveProfile: StorageProfileArchiveV1, ActiveGenerationID: 1, NextGenerationID: 2, Phase: StoragePhaseNoneV1, Lifecycle: StorageLifecycleStableV1}
		if err != nil || !reflect.DeepEqual(a, want) || !reader.usable() {
			t.Fatalf("authority = %+v, %v", a, err)
		}
		return nil
	}))
}
