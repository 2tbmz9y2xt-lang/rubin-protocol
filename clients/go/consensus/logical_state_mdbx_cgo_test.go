//go:build cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"bytes"
	"cmp"
	"crypto/sha3"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/build/constraint"
	"go/format"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

const (
	logicalMDBXImage      = 7
	logicalMDBXConstraint = "cgo && (darwin || linux) && (amd64 || arm64)"
	logicalMDBXBytesA     = 56
	logicalMDBXBytesB     = 311
	logicalMDBXBytesC     = 65_596
	logicalMDBXTotal      = logicalMDBXBytesA + logicalMDBXBytesB + logicalMDBXBytesC
)

var (
	logicalMDBXDBIs = mdbx.SchemaV2DBIs()
	logicalMDBXOpA  = Outpoint{Txid: filled32(0x11)}
	logicalMDBXOpB  = Outpoint{Txid: filled32(0x22), Vout: 1}
	logicalMDBXOpC  = Outpoint{Txid: filled32(0x33), Vout: 2}
	logicalMDBXOpD  = Outpoint{Txid: filled32(0x44), Vout: 3}
	logicalMDBXBase = logicalStateCounters{bytes: logicalMDBXTotal, entries: 3}
)

// reservationRemaining returns an owner of limit R_MIN=805306368 that holds 805306368-remaining filler bytes, in legacy charges of
// at most LANE_MAX=154611183 from goroutines released at t's cleanup, so its free remainder is exactly remaining for
// t's lifetime. The error is always nil, matching NewOperationReservationOwner's signature.
func reservationRemaining(t testing.TB, remaining uint64) (*mdbx.OperationReservationOwner, error) {
	t.Helper()
	owner, _ := mdbx.NewOperationReservationOwner(805306368)
	hold, entered := make(chan struct{}), make(chan error)
	var wg sync.WaitGroup
	t.Cleanup(func() { close(hold); wg.Wait() })
	for fill := 805306368 - remaining; fill > 0; {
		chunk := min(fill, 154611183)
		fill -= chunk
		wg.Go(func() {
			if err := owner.WithReservation(chunk, func() error { entered <- nil; <-hold; return nil }); err != nil {
				entered <- err
			}
		})
		if err := <-entered; err != nil {
			t.Fatalf("%s: reservation filler %d: %v", t.Name(), chunk, err)
		}
	}
	return owner, nil
}

// logicalMDBXMust unwraps a SchemaV2 constructor over constant test inputs.
func logicalMDBXMust(value []byte, err error) []byte {
	if err != nil {
		panic("SchemaV2 test helper: " + err.Error())
	}
	return value
}

func logicalMDBXAssert(t testing.TB, ok bool, format string, args ...any) {
	t.Helper()
	if !ok {
		t.Fatalf(format, args...)
	}
}

func logicalMDBXEntry(dataLen int, marker byte) UtxoEntry {
	// append over an empty repeat yields nil, exactly as mdbx.DecodeUTXOValue does.
	return UtxoEntry{CovenantData: append([]byte(nil), bytes.Repeat([]byte{marker}, dataLen)...), Value: uint64(marker) + 1, CreationHeight: uint64(marker) + 2, CovenantType: uint16(marker), CreatedByCoinbase: marker&1 == 1}
}

// logicalMDBXValue is the independent oracle for the projected utxo-v1 value.
func logicalMDBXValue(e UtxoEntry) []byte {
	return logicalMDBXMust(mdbx.UTXOValue{Value: e.Value, CovenantType: e.CovenantType, CovenantData: e.CovenantData, CreationHeight: e.CreationHeight, Coinbase: e.CreatedByCoinbase}.Encode())
}

func logicalMDBXKey(op Outpoint) []byte {
	return logicalMDBXMust(mdbx.UTXOKey(logicalMDBXImage, op.Txid, op.Vout))
}

func logicalMDBXCounterKey() []byte { return logicalMDBXMust(mdbx.MetaKey(0x10, logicalMDBXImage)) }

func logicalMDBXCounterRow(before bool, total, entries uint64) mdbx.Mutation {
	return mdbx.Mutation{DBI: logicalMDBXDBIs[0], Key: logicalMDBXCounterKey(), BeforePresent: before, AfterKind: mdbx.AfterLiteral, Literal: mdbx.LogicalCounterValue(total, entries)}
}

func logicalMDBXUTXORow(op Outpoint, e UtxoEntry) mdbx.Mutation {
	return mdbx.Mutation{DBI: logicalMDBXDBIs[1], Key: logicalMDBXKey(op), AfterKind: mdbx.AfterLiteral, Literal: logicalMDBXValue(e)}
}

func logicalMDBXHashRow(marker byte) ([]byte, []byte) {
	value := bytes.Repeat([]byte{marker}, 116)
	key := sha3.Sum256(value)
	return key[:], value
}

func logicalMDBXStore(t *testing.T) *mdbx.Store {
	t.Helper()
	store, err := mdbx.Create(filepath.Join(t.TempDir(), "db"), mdbx.ConfigV1{Lower: 1 << 20, Now: 2 << 20, Upper: 256 << 20, Growth: 1 << 20, Shrink: 2 << 20, PageSize: 4096, MaxReaders: 492})
	logicalMDBXAssert(t, err == nil, "create store: %v", err)
	t.Cleanup(func() { _ = store.Close() })
	return store
}

// logicalMDBXSeed writes rows using an ordering independent of the converter.
func logicalMDBXSeed(t *testing.T, store *mdbx.Store, mutations ...mdbx.Mutation) {
	t.Helper()
	slices.SortFunc(mutations, func(a, b mdbx.Mutation) int {
		return cmp.Or(cmp.Compare(a.DBI.Rank, b.DBI.Rank), bytes.Compare(a.Key, b.Key))
	})
	truth, _, err := store.Update(func(*mdbx.Reader) (mdbx.Batch, error) { return mdbx.Batch{Mutations: mutations}, nil })
	logicalMDBXAssert(t, err == nil && truth == mdbx.CommitTruthNew, "seed: truth=%v err=%v", truth, err)
}

func logicalMDBXSeeded(t *testing.T) *mdbx.Store {
	t.Helper()
	store := logicalMDBXStore(t)
	logicalMDBXSeed(t, store, logicalMDBXCounterRow(false, logicalMDBXTotal, 3), logicalMDBXUTXORow(logicalMDBXOpA, logicalMDBXEntry(0, 0xa1)), logicalMDBXUTXORow(logicalMDBXOpB, logicalMDBXEntry(253, 0xb2)), logicalMDBXUTXORow(logicalMDBXOpC, logicalMDBXEntry(65_536, 0xc3)))
	return store
}

func logicalMDBXView(t *testing.T, store *mdbx.Store, height uint64, body func(*logicalMDBXStateView)) {
	t.Helper()
	err := store.View(func(r *mdbx.Reader) error { body(newLogicalMDBXStateView(r, logicalMDBXImage, height)); return nil })
	logicalMDBXAssert(t, err == nil, "view: %v", err)
}

// logicalMDBXConvert reproduces the required composition: one snapshot, one view,
// the declared observations and the conversion, all inside a single callback.
func logicalMDBXConvert(t *testing.T, store *mdbx.Store, height uint64, lookups []Outpoint, build func(*logicalMDBXStateView) logicalStatePlan[logicalMDBXMetadata]) (batch mdbx.Batch, failure *logicalStateFailure) {
	t.Helper()
	logicalMDBXView(t, store, height, func(view *logicalMDBXStateView) {
		if height > 0 {
			view.Counters()
		}
		for _, op := range lookups {
			view.Lookup(op)
		}
		batch, failure = logicalMDBXPlanToBatch(build(view))
	})
	return batch, failure
}

func logicalMDBXBuild(view *logicalMDBXStateView, parent, result logicalStateCounters, deletes []logicalStateDelete, puts []logicalStatePut, extras ...mdbx.Mutation) logicalStatePlan[logicalMDBXMetadata] {
	return logicalStatePlan[logicalMDBXMetadata]{Deletes: deletes, Puts: puts, Parent: parent, Result: result, Metadata: newLogicalMDBXMetadata(view, extras)}
}

func logicalMDBXWantFailure(t *testing.T, label string, batch mdbx.Batch, failure *logicalStateFailure, kind logicalStateFailureKind, cause ...string) {
	t.Helper()
	logicalMDBXAssert(t, failure != nil && failure.kind == kind && failure.cause != nil && batch.Mutations == nil, "%s: failure=%+v mutations=%d", label, failure, len(batch.Mutations))
	logicalMDBXAssert(t, len(cause) == 0 || cause[0] == "" || strings.Contains(failure.cause.Error(), cause[0]), "%s: cause %v does not name %q", label, failure.cause, cause)
}

func logicalMDBXWantBatch(t *testing.T, label string, batch mdbx.Batch, failure *logicalStateFailure, want ...mdbx.Mutation) {
	t.Helper()
	logicalMDBXAssert(t, failure == nil, "%s: unexpected failure %+v", label, failure)
	logicalMDBXAssert(t, reflect.DeepEqual(batch.Mutations, want), "%s: got %d mutations %+v, want %d %+v", label, len(batch.Mutations), batch.Mutations, len(want), want)
}

func TestLogicalMDBXViewReads(t *testing.T) {
	store := logicalMDBXSeeded(t)
	logicalMDBXView(t, store, 1, func(view *logicalMDBXStateView) {
		read := view.Counters()
		logicalMDBXAssert(t, read.kind == logicalStateCountersPresent && read.counters == logicalMDBXBase && read.cause == nil, "counter read drifted: %+v", read)
		for _, tc := range []struct {
			op         Outpoint
			data       int
			mark       byte
			entryBytes uint64
		}{{logicalMDBXOpA, 0, 0xa1, logicalMDBXBytesA}, {logicalMDBXOpB, 253, 0xb2, logicalMDBXBytesB}, {logicalMDBXOpC, 65_536, 0xc3, logicalMDBXBytesC}} {
			row, want := view.Lookup(tc.op), logicalMDBXEntry(tc.data, tc.mark)
			logicalMDBXAssert(t, row.kind == logicalStateRowPresent && row.cause == nil && reflect.DeepEqual(row.entry, want), "row read drifted at %x: %+v", tc.op.Txid[0], row.kind)
			got := view.rows[tc.op]
			logicalMDBXAssert(t, got.present && got.entryBytes == tc.entryBytes && got.entryBytes == uint64(len(logicalStateEntryBytes(tc.op, want))), "row observation drifted at %x: %+v", tc.op.Txid[0], got)
			row.entry.CovenantData = bytes.Repeat([]byte{0xff}, tc.data)
		}
		second := view.Lookup(logicalMDBXOpB)
		logicalMDBXAssert(t, reflect.DeepEqual(second.entry, logicalMDBXEntry(253, 0xb2)), "bridge retained caller bytes: a decoded entry aliased the snapshot")
		absent := view.Lookup(logicalMDBXOpD)
		got, recorded := view.rows[logicalMDBXOpD]
		logicalMDBXAssert(t, absent.kind == logicalStateRowAbsent && absent.cause == nil && recorded && !got.present && got.entryBytes == 0, "absent row drifted: %+v %+v", absent, got)
	})
	for i := range reflect.TypeOf(logicalMDBXRowObservation{}).NumField() {
		logicalMDBXAssert(t, reflect.TypeOf(logicalMDBXRowObservation{}).Field(i).Type.Kind() != reflect.Slice, "bridge retained caller bytes: observation field %d holds bytes", i)
	}
	// Malformed persisted bytes are decoder/validator-owned: the decode arms of Counters and Lookup, plus the
	// create-once ValidateRow arm, are reachable only through these three calls, not a Store.Update-written row.
	badKey, badValue := logicalMDBXHashRow(0x71)
	_, _, counterErr := mdbx.DecodeLogicalCounterValue(make([]byte, 15))
	_, utxoErr := mdbx.DecodeUTXOValue(make([]byte, 19))
	logicalMDBXAssert(t, counterErr != nil && utxoErr != nil && mdbx.ValidateRow(logicalMDBXDBIs[3], badKey, badValue[:115]) != nil, "malformed persisted bytes accepted: %v %v", counterErr, utxoErr)
	t.Run("absent counter above genesis", func(t *testing.T) {
		fresh := logicalMDBXStore(t)
		logicalMDBXSeed(t, fresh, logicalMDBXUTXORow(logicalMDBXOpA, logicalMDBXEntry(0, 0xa1)))
		logicalMDBXView(t, fresh, 1, func(view *logicalMDBXStateView) {
			read := view.Counters()
			logicalMDBXAssert(t, read.kind == logicalStateCountersStoreIntegrity && read.cause != nil && read.cause.Error() == "logical counter absent above genesis" && !view.counterPresent, "absent counter accepted: %+v", read)
			counters, failure := readLogicalStateCounters(1, view)
			logicalMDBXAssert(t, failure != nil && failure.kind == logicalStateFailureStoreIntegrity && counters == logicalStateCounters{}, "absent counter accepted: plan failure %+v", failure)
		})
	})
	t.Run("inconsistent counter envelope", func(t *testing.T) {
		odd := logicalMDBXStore(t)
		logicalMDBXSeed(t, odd, logicalMDBXCounterRow(false, 0, 1))
		logicalMDBXView(t, odd, 1, func(view *logicalMDBXStateView) {
			read := view.Counters()
			logicalMDBXAssert(t, read.kind == logicalStateCountersPresent && read.counters == logicalStateCounters{bytes: 0, entries: 1}, "counter read drifted: %+v", read)
			_, failure := readLogicalStateCounters(1, view)
			logicalMDBXAssert(t, failure != nil && failure.kind == logicalStateFailureStoreIntegrity, "counter read drifted: envelope failure %+v", failure)
		})
	})
	t.Run("expired reader records nothing", func(t *testing.T) {
		var escaped *mdbx.Reader
		logicalMDBXAssert(t, store.View(func(reader *mdbx.Reader) error { escaped = reader; return nil }) == nil, "view: escaped reader")
		view := newLogicalMDBXStateView(escaped, logicalMDBXImage, 1)
		counter := view.Counters()
		logicalMDBXAssert(t, counter.kind == logicalStateCountersLocalInvariant && counter.cause != nil && !view.counterPresent, "expired counter read drifted: %+v", counter)
		row := view.Lookup(logicalMDBXOpA)
		logicalMDBXAssert(t, row.kind == logicalStateRowLocalInvariant && row.cause != nil && len(view.rows) == 0, "expired row read drifted: %+v", row)
		zero := newLogicalMDBXStateView(escaped, 0, 1)
		logicalMDBXAssert(t, zero.Counters().kind == logicalStateCountersLocalInvariant && zero.Lookup(logicalMDBXOpA).kind == logicalStateRowLocalInvariant, "unbuildable key read drifted")
	})
}

func TestLogicalMDBXErrorClassifier(t *testing.T) {
	integrity := &mdbx.EngineError{Class: mdbx.EngineIntegrity, Operation: "get", Code: 1, Diagnostic: "integrity"}
	plain, wrapped := errors.New("plain"), fmt.Errorf("wrapped: %w", integrity)
	for _, tc := range []struct {
		name  string
		err   error
		kind  logicalStateFailureKind
		cause error
	}{
		{"integrity", integrity, logicalStateFailureStoreIntegrity, integrity},
		{"capacity", &mdbx.EngineError{Class: mdbx.EngineCapacity}, logicalStateFailureUnavailable, nil},
		{"concurrency", &mdbx.EngineError{Class: mdbx.EngineConcurrency}, logicalStateFailureUnavailable, nil},
		{"io", &mdbx.EngineError{Class: mdbx.EngineIO}, logicalStateFailureUnavailable, nil},
		{"invalid input", &mdbx.EngineError{Class: mdbx.EngineInvalidInput}, logicalStateFailureLocalInvariant, nil},
		{"transaction", &mdbx.EngineError{Class: mdbx.EngineTransaction}, logicalStateFailureLocalInvariant, nil},
		{"state mismatch", &mdbx.EngineError{Class: mdbx.EngineStateMismatch}, logicalStateFailureLocalInvariant, nil},
		{"local invariant", &mdbx.EngineError{Class: mdbx.EngineLocalInvariant}, logicalStateFailureLocalInvariant, nil},
		{"unknown class", &mdbx.EngineError{Class: mdbx.EngineClass("Nonesuch")}, logicalStateFailureLocalInvariant, nil},
		{"typed nil", (*mdbx.EngineError)(nil), logicalStateFailureLocalInvariant, errLogicalMDBXUnclassifiedRead},
		{"wrapped", wrapped, logicalStateFailureLocalInvariant, wrapped},
		{"foreign", plain, logicalStateFailureLocalInvariant, plain},
		{"nil", nil, logicalStateFailureLocalInvariant, errLogicalMDBXUnclassifiedRead},
	} {
		kind, cause := classifyLogicalMDBXReadError(tc.err)
		counterKind, rowKind := logicalMDBXReadKinds(kind)
		logicalMDBXAssert(t, kind == tc.kind && cause == cmp.Or(tc.cause, tc.err), "logical read class drifted: %s kind=%d want=%d cause=%v", tc.name, kind, tc.kind, cause) //nolint:errorlint // The contract pins the exact cause pointer, not an errors.Is relation.
		logicalMDBXAssert(t, counterKind == logicalStateCounterReadKind(tc.kind)+1 && rowKind == logicalStateRowReadKind(tc.kind)+2, "logical read class drifted: %s names counter %d row %d", tc.name, counterKind, rowKind)
	}
}

func TestLogicalMDBXPlanToBatch(t *testing.T) {
	store := logicalMDBXSeeded(t)
	entryD, entryE, entryX := logicalMDBXEntry(7, 0xd4), logicalMDBXEntry(9, 0xe5), logicalMDBXEntry(MAX_COVENANT_DATA_PER_OUTPUT+1, 0x5b)
	bytesD, bytesE, bytesX := uint64(len(logicalStateEntryBytes(logicalMDBXOpD, entryD))), uint64(len(logicalStateEntryBytes(logicalMDBXOpB, entryE))), uint64(len(logicalStateEntryBytes(logicalMDBXOpD, entryX)))
	delA, delB := []logicalStateDelete{{Outpoint: logicalMDBXOpA, EntryBytes: logicalMDBXBytesA}}, []logicalStateDelete{{Outpoint: logicalMDBXOpB, EntryBytes: logicalMDBXBytesB}}
	putD, counterOnly := []logicalStatePut{{Outpoint: logicalMDBXOpD, Entry: entryD}}, []mdbx.Mutation{logicalMDBXCounterRow(true, logicalMDBXTotal, 3)}
	deleteRowA, opE := mdbx.Mutation{DBI: logicalMDBXDBIs[1], Key: logicalMDBXKey(logicalMDBXOpA), BeforePresent: true, AfterKind: mdbx.AfterAbsent}, Outpoint{Txid: filled32(0x22), Vout: 9}
	replaceRowB := logicalMDBXUTXORow(logicalMDBXOpB, entryE)
	replaceRowB.BeforePresent = true
	afterA, afterE, afterD := logicalStateCounters{bytes: logicalMDBXTotal - logicalMDBXBytesA, entries: 2}, logicalStateCounters{bytes: logicalMDBXTotal - logicalMDBXBytesB + bytesE, entries: 3}, logicalStateCounters{bytes: logicalMDBXTotal + bytesD, entries: 4}
	for _, tc := range []struct {
		name, label    string
		counters       bool
		height         uint64
		lookups        []Outpoint
		parent, result logicalStateCounters
		cause          string
		deletes        []logicalStateDelete
		puts           []logicalStatePut
		extras         []mdbx.Mutation
		kind           logicalStateFailureKind
		want           []mdbx.Mutation
	}{
		{name: "counter only no-op", label: "counter mutation missing", height: 1, parent: logicalMDBXBase, result: logicalMDBXBase, want: counterOnly},
		{name: "unused observation emits nothing", label: "counter mutation missing", height: 1, lookups: []Outpoint{logicalMDBXOpA, logicalMDBXOpD}, parent: logicalMDBXBase, result: logicalMDBXBase, want: counterOnly},
		{name: "delete only", label: "DELETE observation drifted", height: 1, lookups: []Outpoint{logicalMDBXOpA}, parent: logicalMDBXBase, result: afterA, deletes: delA, want: []mdbx.Mutation{logicalMDBXCounterRow(true, afterA.bytes, 2), deleteRowA}},
		{name: "put only", label: "StateEntryBytes projection drifted", height: 1, lookups: []Outpoint{logicalMDBXOpD}, parent: logicalMDBXBase, result: afterD, puts: putD, want: []mdbx.Mutation{logicalMDBXCounterRow(true, afterD.bytes, 4), logicalMDBXUTXORow(logicalMDBXOpD, entryD)}},
		{name: "replacement coalesces", label: "replacement coalescing drifted", height: 1, lookups: []Outpoint{logicalMDBXOpB}, parent: logicalMDBXBase, result: afterE, deletes: delB, puts: []logicalStatePut{{Outpoint: logicalMDBXOpB, Entry: entryE}}, want: []mdbx.Mutation{logicalMDBXCounterRow(true, afterE.bytes, 3), replaceRowB}},
		{name: "put sorts before a delete", label: "replacement coalescing drifted", height: 1, lookups: []Outpoint{opE, logicalMDBXOpC}, parent: logicalMDBXBase, result: logicalStateCounters{bytes: logicalMDBXTotal - logicalMDBXBytesC + bytesD, entries: 3}, deletes: []logicalStateDelete{{Outpoint: logicalMDBXOpC, EntryBytes: logicalMDBXBytesC}}, puts: []logicalStatePut{{Outpoint: opE, Entry: entryD}}, want: []mdbx.Mutation{logicalMDBXCounterRow(true, logicalMDBXTotal-logicalMDBXBytesC+bytesD, 3), logicalMDBXUTXORow(opE, entryD), {DBI: logicalMDBXDBIs[1], Key: logicalMDBXKey(logicalMDBXOpC), BeforePresent: true, AfterKind: mdbx.AfterAbsent}}},
		{name: "counter observation mismatch", label: "DELETE observation drifted", height: 1, lookups: []Outpoint{logicalMDBXOpA}, parent: logicalStateCounters{bytes: logicalMDBXTotal + 100, entries: 3}, result: logicalStateCounters{bytes: logicalMDBXTotal + 100 - logicalMDBXBytesA, entries: 2}, deletes: delA, kind: logicalStateFailureLocalInvariant},
		{name: "genesis put", label: "counter mutation missing", height: 0, result: logicalStateCounters{bytes: bytesD, entries: 1}, puts: putD, want: []mdbx.Mutation{logicalMDBXCounterRow(false, bytesD, 1), logicalMDBXUTXORow(logicalMDBXOpD, entryD)}},
		{name: "genesis with parent counters", label: "genesis form accepted", height: 0, parent: logicalStateCounters{bytes: 56, entries: 1}, result: logicalStateCounters{bytes: 56 + bytesD, entries: 2}, puts: putD, kind: logicalStateFailureLocalInvariant, cause: "genesis"},
		{name: "genesis with delete", label: "genesis form accepted", height: 0, deletes: delA, kind: logicalStateFailureLocalInvariant, cause: "genesis"},
		{name: "genesis with delete precedes a cross-image extra", label: "genesis form accepted", height: 0, parent: logicalStateCounters{bytes: 56, entries: 1}, deletes: delA, extras: []mdbx.Mutation{{DBI: logicalMDBXDBIs[2], Key: logicalMDBXMust(mdbx.HeightKey(logicalMDBXImage+1, 5)), AfterKind: mdbx.AfterLiteral, Literal: mdbx.ChainValue(filled32(1), filled32(2), [40]byte{3})}}, kind: logicalStateFailureLocalInvariant, cause: "genesis"},
		{name: "genesis with parent counters precedes an arithmetic contradiction", label: "genesis form accepted", height: 0, parent: logicalStateCounters{bytes: 56, entries: 1}, result: logicalStateCounters{bytes: 56 + bytesD, entries: 5}, puts: putD, kind: logicalStateFailureLocalInvariant, cause: "genesis"},
		{name: "genesis with a counter observation", label: "genesis form accepted", height: 0, counters: true, result: logicalStateCounters{bytes: bytesD, entries: 1}, puts: putD, kind: logicalStateFailureLocalInvariant, cause: "genesis"},
		{name: "genesis with observation", label: "genesis form accepted", height: 0, lookups: []Outpoint{logicalMDBXOpA}, result: logicalStateCounters{bytes: bytesD, entries: 1}, puts: putD, kind: logicalStateFailureLocalInvariant, cause: "genesis"},
		{name: "put over the covenant data bound", label: "covenant bound accepted", height: 0, result: logicalStateCounters{bytes: bytesX, entries: 1}, puts: []logicalStatePut{{Outpoint: logicalMDBXOpD, Entry: entryX}}, kind: logicalStateFailureLocalInvariant, cause: "covenant"},
		{name: "non-genesis without observations", label: "DELETE observation drifted", height: 1, parent: logicalMDBXBase, result: afterA, deletes: delA, kind: logicalStateFailureLocalInvariant},
		{name: "delete length mismatch", label: "DELETE observation drifted", height: 1, lookups: []Outpoint{logicalMDBXOpA}, parent: logicalMDBXBase, result: logicalStateCounters{bytes: afterA.bytes + 1, entries: 2}, deletes: []logicalStateDelete{{Outpoint: logicalMDBXOpA, EntryBytes: logicalMDBXBytesA - 1}}, kind: logicalStateFailureLocalInvariant},
		{name: "put over a present row", label: "DELETE observation drifted", height: 1, lookups: []Outpoint{logicalMDBXOpA}, parent: logicalMDBXBase, result: logicalStateCounters{bytes: logicalMDBXTotal + logicalMDBXBytesA, entries: 4}, puts: []logicalStatePut{{Outpoint: logicalMDBXOpA, Entry: logicalMDBXEntry(0, 0xa1)}}, kind: logicalStateFailureLocalInvariant},
		{name: "delete over an absent row", label: "DELETE observation drifted", height: 1, lookups: []Outpoint{logicalMDBXOpD}, parent: logicalMDBXBase, result: afterA, deletes: []logicalStateDelete{{Outpoint: logicalMDBXOpD, EntryBytes: logicalMDBXBytesA}}, kind: logicalStateFailureLocalInvariant},
		{name: "unsorted plan rows without observations", label: "unsorted rows accepted", height: 1, parent: logicalMDBXBase, result: logicalStateCounters{bytes: afterA.bytes - logicalMDBXBytesB, entries: 1}, deletes: []logicalStateDelete{delB[0], delA[0]}, kind: logicalStateFailureLocalInvariant, cause: "unordered"},
		{name: "unsorted plan rows", label: "unsorted rows accepted", height: 1, lookups: []Outpoint{logicalMDBXOpA, logicalMDBXOpB}, parent: logicalMDBXBase, result: logicalStateCounters{bytes: afterA.bytes - logicalMDBXBytesB, entries: 1}, deletes: []logicalStateDelete{delB[0], delA[0]}, kind: logicalStateFailureLocalInvariant},
		{name: "duplicate plan rows", label: "duplicate rows accepted", height: 1, lookups: []Outpoint{logicalMDBXOpA}, parent: logicalMDBXBase, result: logicalStateCounters{bytes: logicalMDBXTotal - 2*logicalMDBXBytesA, entries: 1}, deletes: []logicalStateDelete{delA[0], delA[0]}, kind: logicalStateFailureLocalInvariant},
		{name: "entry count mismatch", label: "counter arithmetic accepted", height: 1, lookups: []Outpoint{logicalMDBXOpA}, parent: logicalMDBXBase, result: logicalStateCounters{bytes: afterA.bytes, entries: 3}, deletes: delA, kind: logicalStateFailureLocalInvariant},
		{name: "byte total mismatch", label: "counter arithmetic accepted", height: 1, lookups: []Outpoint{logicalMDBXOpD}, parent: logicalMDBXBase, result: logicalStateCounters{bytes: afterD.bytes - 1, entries: 4}, puts: putD, kind: logicalStateFailureLocalInvariant},
		{name: "parent underflow", label: "counter arithmetic accepted", height: 1, lookups: []Outpoint{logicalMDBXOpA}, parent: logicalStateCounters{bytes: 1, entries: 1}, deletes: delA, kind: logicalStateFailureLocalInvariant, cause: "underflow"},
		{name: "delete past the parent with a wrap-consistent result", label: "counter arithmetic accepted", height: 1, lookups: []Outpoint{logicalMDBXOpA}, parent: logicalStateCounters{bytes: 1, entries: 1}, result: logicalStateCounters{bytes: ^uint64(0) - 54}, deletes: delA, kind: logicalStateFailureLocalInvariant, cause: "underflow"},
		{name: "entry count carries past uint64", label: "counter arithmetic accepted", height: 1, lookups: []Outpoint{logicalMDBXOpD}, parent: logicalStateCounters{bytes: 0, entries: ^uint64(0)}, result: logicalStateCounters{bytes: bytesD, entries: 0}, puts: putD, kind: logicalStateFailureLocalInvariant, cause: "match the plan rows"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			batch, failure := logicalMDBXConvert(t, store, tc.height, tc.lookups, func(view *logicalMDBXStateView) logicalStatePlan[logicalMDBXMetadata] {
				if tc.counters {
					view.Counters()
				}
				return logicalMDBXBuild(view, tc.parent, tc.result, tc.deletes, tc.puts, tc.extras...)
			})
			if tc.kind != 0 {
				logicalMDBXWantFailure(t, tc.label, batch, failure, tc.kind, tc.cause)
				return
			}
			logicalMDBXWantBatch(t, tc.label, batch, failure, tc.want...)
		})
	}
	t.Run("view preconditions precede plan shape", func(t *testing.T) {
		unsorted := []logicalStateDelete{{Outpoint: logicalMDBXOpB}, {Outpoint: logicalMDBXOpA}}
		for _, plan := range []logicalStatePlan[logicalMDBXMetadata]{{}, {Deletes: unsorted}, logicalMDBXBuild(newLogicalMDBXStateView(nil, 0, 0), logicalStateCounters{}, logicalStateCounters{}, unsorted, nil)} {
			batch, failure := logicalMDBXPlanToBatch(plan)
			logicalMDBXWantFailure(t, "view precondition accepted", batch, failure, logicalStateFailureLocalInvariant)
			logicalMDBXAssert(t, strings.Contains(failure.cause.Error(), "view") || strings.Contains(failure.cause.Error(), "image"), "view precondition accepted: reported %v", failure.cause)
		}
	})
	t.Run("StateEntryBytes projection", func(t *testing.T) {
		for _, size := range []int{0, 1, 252, 253, 65_535, 65_536} {
			entry := logicalMDBXEntry(size, 0x5a)
			total := uint64(len(logicalStateEntryBytes(logicalMDBXOpD, entry)))
			batch, failure := logicalMDBXConvert(t, store, 0, nil, func(view *logicalMDBXStateView) logicalStatePlan[logicalMDBXMetadata] {
				return logicalMDBXBuild(view, logicalStateCounters{}, logicalStateCounters{bytes: total, entries: 1}, nil, []logicalStatePut{{Outpoint: logicalMDBXOpD, Entry: entry}})
			})
			logicalMDBXWantBatch(t, "StateEntryBytes projection drifted", batch, failure, logicalMDBXCounterRow(false, total, 1), logicalMDBXUTXORow(logicalMDBXOpD, entry))
			logicalMDBXAssert(t, uint64(len(batch.Mutations[1].Literal))+logicalMDBXEntryPrefix == total, "StateEntryBytes projection drifted: literal %d, entry %d", len(batch.Mutations[1].Literal), total)
		}
	})
}

// logicalMDBXExtraOutcome enumerates every classification an extra can receive.
type logicalMDBXExtraOutcome uint8

const logicalMDBXEmit, logicalMDBXOmit, logicalMDBXLocal, logicalMDBXIntegrity, logicalMDBXAdapterInvalid logicalMDBXExtraOutcome = 0, 1, 2, 3, 4

func TestLogicalMDBXExtraMatrix(t *testing.T) {
	store := logicalMDBXSeeded(t)
	headerKey, headerValue := logicalMDBXHashRow(0x71)
	blockKey, blockValue := logicalMDBXHashRow(0x72)
	manifestKey, manifestValue := mdbx.UndoManifestKey(filled32(0x73)), mdbx.UndoManifestValue(1, [16]byte{1}, 1, 1)
	freshKey, freshValue := logicalMDBXHashRow(0x81)
	blockDiffering := append(slices.Clone(blockValue), 0x82)
	chain := mdbx.ChainValue(filled32(1), filled32(2), [40]byte{3})
	sameImage, seededImage := logicalMDBXMust(mdbx.HeightKey(logicalMDBXImage, 5)), logicalMDBXMust(mdbx.HeightKey(logicalMDBXImage, 4))
	crossImage := logicalMDBXMust(mdbx.HeightKey(logicalMDBXImage+1, 5))
	// Owner rows pair the seeded (image, 4) forward entry naming filled32(1) and the same-image (image, 5) extra naming filled32(5).
	ownerKey := func(hash [32]byte) []byte {
		return append(binary.BigEndian.AppendUint64(nil, logicalMDBXImage), hash[:]...)
	}
	sameChain := mdbx.ChainValue(filled32(5), filled32(2), [40]byte{3})
	metaKey, counterKey := logicalMDBXMust(mdbx.MetaKey(0x02, 0)), logicalMDBXCounterKey()
	literal := func(rank uint8, key, value []byte) mdbx.Mutation {
		return mdbx.Mutation{DBI: logicalMDBXDBIs[rank], Key: key, AfterKind: mdbx.AfterLiteral, Literal: value}
	}
	absent := func(rank uint8, key []byte) mdbx.Mutation {
		return mdbx.Mutation{DBI: logicalMDBXDBIs[rank], Key: key, BeforePresent: true, AfterKind: mdbx.AfterAbsent}
	}
	ref := func(op Outpoint, image uint64) mdbx.Mutation {
		return mdbx.Mutation{DBI: logicalMDBXDBIs[5], Key: mdbx.UndoEntryKey(filled32(0x74), op.Txid, 0, 0, op.Vout), AfterKind: mdbx.AfterOldValueRef, RefDBI: logicalMDBXDBIs[1], RefKey: logicalMDBXMust(mdbx.UTXOKey(image, op.Txid, op.Vout))}
	}
	entryKey := ref(logicalMDBXOpB, logicalMDBXImage).Key
	// One present row per extra family, so every deletion row targets a row the adapter can delete; an undo entry exists only through a reference.
	image := []mdbx.Mutation{literal(3, headerKey, headerValue), literal(4, blockKey, blockValue), literal(5, manifestKey, manifestValue), literal(2, seededImage, chain), literal(6, seededImage, chain), ref(logicalMDBXOpB, logicalMDBXImage), literal(7, ownerKey(filled32(1)), binary.BigEndian.AppendUint64(nil, 4))}
	logicalMDBXSeed(t, store, image...)
	logicalMDBXAssert(t, mdbx.ValidateRow(logicalMDBXDBIs[4], blockKey, blockDiffering) == nil, "differing create-once literal is adapter-invalid")
	for _, tc := range []struct {
		name, label, cause string
		extras             []mdbx.Mutation
		outcome            logicalMDBXExtraOutcome
	}{
		{"rank0 metadata literal", "extra target policy drifted", "", []mdbx.Mutation{literal(0, metaKey, logicalMDBXAuthorityLiteral())}, logicalMDBXEmit},
		{"rank0 counter literal", "extra target policy drifted", "", []mdbx.Mutation{literal(0, counterKey, mdbx.LogicalCounterValue(1, 1))}, logicalMDBXLocal},
		{"rank0 counter deletion", "extra target policy drifted", "", []mdbx.Mutation{absent(0, counterKey)}, logicalMDBXLocal},
		{"rank0 metadata deletion", "extra target policy drifted", "", []mdbx.Mutation{absent(0, metaKey)}, logicalMDBXAdapterInvalid},
		{"rank0 reference", "extra target policy drifted", "", []mdbx.Mutation{{DBI: logicalMDBXDBIs[0], Key: metaKey, AfterKind: mdbx.AfterOldValueRef}}, logicalMDBXAdapterInvalid},
		{"rank1 literal", "extra target policy drifted", "", []mdbx.Mutation{literal(1, logicalMDBXKey(logicalMDBXOpD), logicalMDBXValue(logicalMDBXEntry(1, 0x91)))}, logicalMDBXLocal},
		{"rank1 deletion", "extra target policy drifted", "", []mdbx.Mutation{absent(1, logicalMDBXKey(logicalMDBXOpC))}, logicalMDBXLocal},
		{"rank1 reference", "extra target policy drifted", "", []mdbx.Mutation{{DBI: logicalMDBXDBIs[1], Key: logicalMDBXKey(logicalMDBXOpD), AfterKind: mdbx.AfterOldValueRef}}, logicalMDBXLocal},
		{"rank2 literal same image", "extra target policy drifted", "", []mdbx.Mutation{literal(2, sameImage, sameChain), literal(7, ownerKey(filled32(5)), binary.BigEndian.AppendUint64(nil, 5))}, logicalMDBXEmit},
		{"rank2 literal cross image", "extra target policy drifted", "", []mdbx.Mutation{literal(2, crossImage, chain)}, logicalMDBXLocal},
		{"rank2 deletion", "extra target policy drifted", "", []mdbx.Mutation{absent(2, seededImage), absent(7, ownerKey(filled32(1)))}, logicalMDBXEmit},
		{"rank2 deletion cross image", "extra target policy drifted", "", []mdbx.Mutation{absent(2, crossImage)}, logicalMDBXLocal},
		{"rank2 reference", "extra target policy drifted", "", []mdbx.Mutation{{DBI: logicalMDBXDBIs[2], Key: sameImage, AfterKind: mdbx.AfterOldValueRef}}, logicalMDBXAdapterInvalid},
		{"rank6 literal same image", "extra target policy drifted", "", []mdbx.Mutation{literal(6, sameImage, chain)}, logicalMDBXEmit},
		{"rank6 literal cross image", "extra target policy drifted", "", []mdbx.Mutation{literal(6, crossImage, chain)}, logicalMDBXLocal},
		{"rank6 deletion", "extra target policy drifted", "", []mdbx.Mutation{absent(6, seededImage)}, logicalMDBXEmit},
		{"rank6 reference", "extra target policy drifted", "", []mdbx.Mutation{{DBI: logicalMDBXDBIs[6], Key: sameImage, AfterKind: mdbx.AfterOldValueRef}}, logicalMDBXAdapterInvalid},
		{"rank3 create absent", "create-once policy drifted", "", []mdbx.Mutation{literal(3, freshKey, freshValue)}, logicalMDBXEmit},
		{"rank3 create identical", "create-once policy drifted", "", []mdbx.Mutation{literal(3, headerKey, headerValue)}, logicalMDBXOmit},
		{"rank3 deletion", "create-once policy drifted", "", []mdbx.Mutation{absent(3, headerKey)}, logicalMDBXEmit},
		{"rank3 reference", "create-once policy drifted", "", []mdbx.Mutation{{DBI: logicalMDBXDBIs[3], Key: headerKey, AfterKind: mdbx.AfterOldValueRef}}, logicalMDBXAdapterInvalid},
		{"rank4 create identical", "create-once policy drifted", "", []mdbx.Mutation{literal(4, blockKey, blockValue)}, logicalMDBXOmit},
		{"rank4 create absent", "create-once policy drifted", "", []mdbx.Mutation{literal(4, freshKey, freshValue)}, logicalMDBXEmit},
		{"rank4 create differing", "create-once policy drifted", "", []mdbx.Mutation{literal(4, blockKey, blockDiffering)}, logicalMDBXIntegrity},
		{"rank4 deletion", "create-once policy drifted", "", []mdbx.Mutation{absent(4, blockKey)}, logicalMDBXEmit},
		{"rank4 reference", "create-once policy drifted", "", []mdbx.Mutation{{DBI: logicalMDBXDBIs[4], Key: blockKey, AfterKind: mdbx.AfterOldValueRef}}, logicalMDBXAdapterInvalid},
		{"rank5 manifest identical", "create-once policy drifted", "", []mdbx.Mutation{literal(5, manifestKey, manifestValue)}, logicalMDBXOmit},
		{"rank5 manifest differing", "create-once policy drifted", "", []mdbx.Mutation{literal(5, manifestKey, mdbx.UndoManifestValue(2, [16]byte{2}, 2, 2))}, logicalMDBXIntegrity},
		{"rank5 manifest deletion", "create-once policy drifted", "", []mdbx.Mutation{absent(5, manifestKey)}, logicalMDBXEmit},
		{"rank5 entry deletion", "undo provenance drifted", "", []mdbx.Mutation{absent(5, entryKey)}, logicalMDBXEmit},
		{"rank5 entry reference to the plan target", "undo provenance drifted", "", []mdbx.Mutation{ref(logicalMDBXOpA, logicalMDBXImage)}, logicalMDBXEmit},
		{"rank5 entry reference off plan", "undo provenance drifted", "", []mdbx.Mutation{ref(logicalMDBXOpC, logicalMDBXImage)}, logicalMDBXLocal},
		{"rank5 entry reference cross image", "undo provenance drifted", "", []mdbx.Mutation{ref(logicalMDBXOpA, logicalMDBXImage+1)}, logicalMDBXLocal},
		{"rank5 entry literal", "undo provenance drifted", "", []mdbx.Mutation{literal(5, entryKey, logicalMDBXValue(logicalMDBXEntry(1, 0x92)))}, logicalMDBXAdapterInvalid},
		{"forbidden extra precedes a differing create-once read", "extra target policy drifted", "", []mdbx.Mutation{literal(1, logicalMDBXKey(logicalMDBXOpD), logicalMDBXValue(logicalMDBXEntry(1, 0x93))), literal(4, blockKey, blockDiffering)}, logicalMDBXLocal},
		{"duplicate extra target", "duplicate extra accepted", "", []mdbx.Mutation{literal(2, sameImage, chain), literal(2, sameImage, chain)}, logicalMDBXLocal},
		{"create-once reads stop at the lowest target", "create-once policy drifted", "rank 4", []mdbx.Mutation{literal(5, manifestKey, mdbx.UndoManifestValue(2, [16]byte{2}, 2, 2)), literal(4, blockKey, blockDiffering)}, logicalMDBXIntegrity},
		{"shuffled extras sort", "final Batch order drifted", "", []mdbx.Mutation{literal(6, sameImage, chain), literal(0, metaKey, logicalMDBXAuthorityLiteral()), literal(3, freshKey, freshValue)}, logicalMDBXEmit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.outcome == logicalMDBXAdapterInvalid {
				// A cell the bridge never classifies: the adapter itself refuses it.
				truth, _, updateErr := store.Update(func(*mdbx.Reader) (mdbx.Batch, error) { return mdbx.Batch{Mutations: tc.extras}, nil })
				var engine *mdbx.EngineError
				logicalMDBXAssert(t, errors.As(updateErr, &engine) && engine.Class == mdbx.EngineInvalidInput && truth == mdbx.CommitTruthOld, "%s: adapter accepted a precondition-invalid extra: truth=%v err=%v", tc.label, truth, updateErr)
				return
			}
			batch, failure := logicalMDBXConvert(t, store, 1, []Outpoint{logicalMDBXOpA}, func(view *logicalMDBXStateView) logicalStatePlan[logicalMDBXMetadata] {
				return logicalMDBXBuild(view, logicalMDBXBase, logicalStateCounters{bytes: logicalMDBXTotal - logicalMDBXBytesA, entries: 2}, []logicalStateDelete{{Outpoint: logicalMDBXOpA, EntryBytes: logicalMDBXBytesA}}, nil, tc.extras...)
			})
			logicalMDBXCheckExtra(t, tc.label, tc.cause, tc.outcome, tc.extras, image, batch, failure)
		})
	}
	t.Run("rank5 entry reference to the counter row", func(t *testing.T) {
		// Image 0x1010101010101010 makes the counter key's leading bytes equal the image, so only the RefDBI clause can refuse it.
		view := &logicalMDBXStateView{imageID: 0x1010101010101010, height: 1, counterPresent: true, counters: logicalMDBXBase}
		batch, failure := logicalMDBXPlanToBatch(logicalMDBXBuild(view, logicalMDBXBase, logicalMDBXBase, nil, nil, mdbx.Mutation{DBI: logicalMDBXDBIs[5], Key: entryKey, AfterKind: mdbx.AfterOldValueRef, RefDBI: logicalMDBXDBIs[0], RefKey: logicalMDBXMust(mdbx.MetaKey(0x10, view.imageID))}))
		logicalMDBXWantFailure(t, "undo provenance drifted", batch, failure, logicalStateFailureLocalInvariant, "utxo-v1")
	})
	t.Run("rank5 entry reference to a replacement target", func(t *testing.T) {
		entry, extras := logicalMDBXEntry(3, 0xa9), []mdbx.Mutation{ref(logicalMDBXOpA, logicalMDBXImage)}
		batch, failure := logicalMDBXConvert(t, store, 1, []Outpoint{logicalMDBXOpA}, func(view *logicalMDBXStateView) logicalStatePlan[logicalMDBXMetadata] {
			return logicalMDBXBuild(view, logicalMDBXBase, logicalStateCounters{bytes: logicalMDBXTotal - logicalMDBXBytesA + uint64(len(logicalStateEntryBytes(logicalMDBXOpA, entry))), entries: 3}, []logicalStateDelete{{Outpoint: logicalMDBXOpA, EntryBytes: logicalMDBXBytesA}}, []logicalStatePut{{Outpoint: logicalMDBXOpA, Entry: entry}}, extras...)
		})
		logicalMDBXCheckExtra(t, "undo provenance drifted", "", logicalMDBXEmit, extras, image, batch, failure)
		logicalMDBXAssert(t, batch.Mutations[1].BeforePresent && batch.Mutations[1].AfterKind == mdbx.AfterLiteral && bytes.Equal(batch.Mutations[1].Key, logicalMDBXKey(logicalMDBXOpA)) && bytes.Equal(batch.Mutations[1].Literal, logicalMDBXValue(entry)), "undo provenance drifted: replacement row %+v", batch.Mutations[1])
	})
	t.Run("create-once read failure routes through the classifier", func(t *testing.T) {
		var escaped *mdbx.Reader
		logicalMDBXAssert(t, store.View(func(reader *mdbx.Reader) error { escaped = reader; return nil }) == nil, "view: escaped reader")
		view := newLogicalMDBXStateView(escaped, logicalMDBXImage, 0)
		batch, failure := logicalMDBXPlanToBatch(logicalMDBXBuild(view, logicalStateCounters{}, logicalStateCounters{}, nil, nil, literal(3, freshKey, freshValue)))
		logicalMDBXWantFailure(t, "create-once policy drifted", batch, failure, logicalStateFailureLocalInvariant)
		var engine *mdbx.EngineError
		logicalMDBXAssert(t, errors.As(failure.cause, &engine) && engine.Class == mdbx.EngineInvalidInput, "create-once policy drifted: cause %v is not the direct engine error", failure.cause)
	})
	t.Run("observation check preempts create-once reads", func(t *testing.T) {
		batch, failure := logicalMDBXConvert(t, store, 1, nil, func(view *logicalMDBXStateView) logicalStatePlan[logicalMDBXMetadata] {
			return logicalMDBXBuild(view, logicalMDBXBase, logicalStateCounters{bytes: logicalMDBXTotal - logicalMDBXBytesA, entries: 2}, []logicalStateDelete{{Outpoint: logicalMDBXOpA, EntryBytes: logicalMDBXBytesA}}, nil, literal(4, blockKey, blockDiffering))
		})
		logicalMDBXWantFailure(t, "create-once policy drifted", batch, failure, logicalStateFailureLocalInvariant, "observation")
	})
}

// logicalMDBXCheckExtra checks one matrix row; an accepted Batch is also applied through Store.Update on a fresh copy of the matrix image.
func logicalMDBXCheckExtra(t *testing.T, label, cause string, outcome logicalMDBXExtraOutcome, extras, image []mdbx.Mutation, batch mdbx.Batch, failure *logicalStateFailure) {
	t.Helper()
	if kind, rejected := map[logicalMDBXExtraOutcome]logicalStateFailureKind{logicalMDBXLocal: logicalStateFailureLocalInvariant, logicalMDBXIntegrity: logicalStateFailureStoreIntegrity}[outcome]; rejected {
		logicalMDBXWantFailure(t, label, batch, failure, kind, cause)
		return
	}
	logicalMDBXAssert(t, failure == nil, "%s: unexpected failure %+v", label, failure)
	fresh := logicalMDBXSeeded(t)
	logicalMDBXSeed(t, fresh, image...)
	truth, _, err := fresh.Update(func(*mdbx.Reader) (mdbx.Batch, error) { return batch, nil })
	logicalMDBXAssert(t, truth == mdbx.CommitTruthNew && err == nil, "%s: adapter refused the bridge Batch: truth=%v err=%v", label, truth, err)
	want := map[bool]int{false: 2 + len(extras), true: 2}[outcome == logicalMDBXOmit]
	logicalMDBXAssert(t, len(batch.Mutations) == want, "%s: got %d mutations, want %d", label, len(batch.Mutations), want)
	for i := 1; i < len(batch.Mutations); i++ {
		logicalMDBXAssert(t, cmp.Or(cmp.Compare(batch.Mutations[i-1].DBI.Rank, batch.Mutations[i].DBI.Rank), bytes.Compare(batch.Mutations[i-1].Key, batch.Mutations[i].Key)) < 0, "final Batch order drifted: rank %d key %x then rank %d key %x", batch.Mutations[i-1].DBI.Rank, batch.Mutations[i-1].Key, batch.Mutations[i].DBI.Rank, batch.Mutations[i].Key)
	}
	for _, extra := range extras {
		present := slices.ContainsFunc(batch.Mutations, func(m mdbx.Mutation) bool { return reflect.DeepEqual(m, extra) })
		logicalMDBXAssert(t, present == (outcome == logicalMDBXEmit), "%s: extra present=%v in the Batch", label, present)
	}
}

func TestLogicalMDBXStoreUpdateComposition(t *testing.T) {
	store := logicalMDBXStore(t)
	entryA, entryD := logicalMDBXEntry(0, 0xa1), logicalMDBXEntry(7, 0xd4)
	headerKey, headerValue := logicalMDBXHashRow(0x61)
	header := mdbx.Mutation{DBI: logicalMDBXDBIs[3], Key: headerKey, AfterKind: mdbx.AfterLiteral, Literal: headerValue}
	bytesD := uint64(len(logicalStateEntryBytes(logicalMDBXOpD, entryD)))
	// One Reader, one view, one declared height, Batch returned in-callback.
	run := func(height uint64, touched []logicalTouchedState, extras ...mdbx.Mutation) (mdbx.CommitTruth, error) {
		truth, _, err := store.Update(func(reader *mdbx.Reader) (mdbx.Batch, error) {
			view := newLogicalMDBXStateView(reader, logicalMDBXImage, height)
			plan, failure := buildLogicalStatePlan(height, view, touched, newLogicalMDBXMetadata(view, extras))
			if failure != nil {
				return mdbx.Batch{}, failure
			}
			batch, convertFailure := logicalMDBXPlanToBatch(plan)
			if convertFailure != nil {
				return mdbx.Batch{}, convertFailure
			}
			return batch, nil
		})
		return truth, err
	}
	truth, err := run(0, []logicalTouchedState{{Outpoint: logicalMDBXOpA, FinalPresent: true, Final: entryA}}, header)
	logicalMDBXAssert(t, truth == mdbx.CommitTruthNew && err == nil, "genesis composition failed: truth=%v err=%v", truth, err)
	logicalMDBXWantImage(t, store, [3][]byte{{0}, logicalMDBXCounterKey(), mdbx.LogicalCounterValue(logicalMDBXBytesA, 1)}, [3][]byte{{1}, logicalMDBXKey(logicalMDBXOpA), logicalMDBXValue(entryA)}, [3][]byte{{3}, headerKey, headerValue})
	truth, err = run(1, []logicalTouchedState{{Outpoint: logicalMDBXOpA}, {Outpoint: logicalMDBXOpD, FinalPresent: true, Final: entryD}}, header)
	logicalMDBXAssert(t, truth == mdbx.CommitTruthNew && err == nil, "height-1 composition failed: truth=%v err=%v", truth, err)
	logicalMDBXWantImage(t, store, [3][]byte{{0}, logicalMDBXCounterKey(), mdbx.LogicalCounterValue(bytesD, 1)}, [3][]byte{{1}, logicalMDBXKey(logicalMDBXOpD), logicalMDBXValue(entryD)}, [3][]byte{{1}, logicalMDBXKey(logicalMDBXOpA), nil}, [3][]byte{{3}, headerKey, headerValue})
	t.Run("converter rejection keeps the old image", func(t *testing.T) {
		var inner *logicalStateFailure
		truth, _, err := store.Update(func(reader *mdbx.Reader) (mdbx.Batch, error) {
			view := newLogicalMDBXStateView(reader, logicalMDBXImage, 1)
			view.Counters()
			batch, failure := logicalMDBXPlanToBatch(logicalMDBXBuild(view, logicalStateCounters{bytes: bytesD, entries: 1}, logicalStateCounters{bytes: bytesD, entries: 9}, nil, nil))
			if failure != nil {
				inner = failure
				return mdbx.Batch{}, failure
			}
			return batch, nil
		})
		var rejected *logicalStateFailure
		logicalMDBXAssert(t, truth == mdbx.CommitTruthOld && errors.As(err, &rejected) && rejected == inner && rejected.kind == logicalStateFailureLocalInvariant, "converter rejection drifted: truth=%v err=%v identity=%v", truth, err, rejected == inner)
		logicalMDBXWantImage(t, store, [3][]byte{{0}, logicalMDBXCounterKey(), mdbx.LogicalCounterValue(bytesD, 1)})
	})
	t.Run("adapter-invalid extra reaches the adapter", func(t *testing.T) {
		truth, err := run(1, nil, mdbx.Mutation{DBI: logicalMDBXDBIs[0], Key: []byte{0x00}, AfterKind: mdbx.AfterLiteral, Literal: mdbx.SchemaVersionValue()})
		var engine *mdbx.EngineError
		logicalMDBXAssert(t, truth == mdbx.CommitTruthOld && errors.As(err, &engine) && engine.Class == mdbx.EngineInvalidInput, "adapter precondition drifted: truth=%v err=%v", truth, err)
	})
	t.Run("repeated genesis is a targeted Store mismatch", func(t *testing.T) {
		truth, err := run(0, []logicalTouchedState{{Outpoint: logicalMDBXOpB, FinalPresent: true, Final: entryA}})
		var engine *mdbx.EngineError
		logicalMDBXAssert(t, truth == mdbx.CommitTruthOld && errors.As(err, &engine) && engine.Class == mdbx.EngineStateMismatch, "repeated genesis drifted: truth=%v err=%v", truth, err)
	})
}

func TestLogicalMDBXGenesisCounterAdmission(t *testing.T) {
	const genesisCause = "genesis logical state form contradicts the view"
	for _, tc := range []struct {
		name, label string
		counter     logicalStateCounters
		parent      logicalStateCounters
		result      logicalStateCounters
		deletes     []logicalStateDelete
		lookup      *Outpoint
		extras      []mdbx.Mutation
	}{
		{name: "bytes only", label: "nonzero genesis counter accepted", counter: logicalStateCounters{bytes: 1}},
		{name: "entries only", label: "nonzero genesis counter accepted", counter: logicalStateCounters{entries: 1}},
		{name: "both nonzero", label: "nonzero genesis counter accepted", counter: logicalStateCounters{bytes: 56, entries: 1}},
		{name: "maximum bytes", label: "nonzero genesis counter accepted", counter: logicalStateCounters{bytes: ^uint64(0)}},
		{name: "maximum entries", label: "nonzero genesis counter accepted", counter: logicalStateCounters{entries: ^uint64(0)}},
		{name: "parent bytes", label: "genesis parent admitted", parent: logicalStateCounters{bytes: 1}, result: logicalStateCounters{bytes: 1}},
		{name: "parent entries", label: "genesis parent admitted", parent: logicalStateCounters{entries: 1}, result: logicalStateCounters{entries: 1}},
		{name: "delete", label: "genesis delete diagnostic drifted", deletes: []logicalStateDelete{{Outpoint: logicalMDBXOpA, EntryBytes: 56}}},
		{name: "present row", label: "genesis row observation admitted", lookup: &logicalMDBXOpA},
		{name: "absent row", label: "genesis row observation admitted", lookup: &logicalMDBXOpD},
		{name: "arithmetic precedence", label: "genesis arithmetic precedence drifted", counter: logicalStateCounters{bytes: 56, entries: 1}, result: logicalStateCounters{entries: 1}},
		{name: "extra precedence", label: "genesis extra precedence drifted", counter: logicalStateCounters{bytes: 56, entries: 1}, extras: []mdbx.Mutation{{DBI: logicalMDBXDBIs[2], Key: logicalMDBXMust(mdbx.HeightKey(8, 5)), AfterKind: mdbx.AfterLiteral, Literal: mdbx.ChainValue(filled32(1), filled32(2), [40]byte{3})}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := logicalMDBXStore(t)
			counter, row := logicalMDBXCounterRow(false, tc.counter.bytes, tc.counter.entries), logicalMDBXUTXORow(logicalMDBXOpA, logicalMDBXEntry(0, 0xa1))
			logicalMDBXSeed(t, store, counter, row)
			old := [][3][]byte{{{0}, slices.Clone(counter.Key), slices.Clone(counter.Literal)}, {{1}, slices.Clone(row.Key), slices.Clone(row.Literal)}, {{1}, logicalMDBXKey(logicalMDBXOpD), nil}}
			for _, extra := range tc.extras {
				old = append(old, [3][]byte{{extra.DBI.Rank}, slices.Clone(extra.Key), nil})
			}
			var inner *logicalStateFailure
			truth, _, err := store.Update(func(reader *mdbx.Reader) (mdbx.Batch, error) {
				view := newLogicalMDBXStateView(reader, 7, 0)
				read := view.Counters()
				logicalMDBXAssert(t, read.kind == logicalStateCountersPresent && read.counters == tc.counter && read.cause == nil && view.counterPresent, "counter observation failed: %+v", read)
				if tc.lookup != nil {
					got := view.Lookup(*tc.lookup)
					want := logicalStateRowAbsent
					if *tc.lookup == logicalMDBXOpA {
						want = logicalStateRowPresent
					}
					logicalMDBXAssert(t, got.kind == want && got.cause == nil && len(view.rows) == 1, "row observation failed: %+v", got)
				}
				batch, failure := logicalMDBXPlanToBatch(logicalMDBXBuild(view, tc.parent, tc.result, tc.deletes, nil, tc.extras...))
				logicalMDBXWantFailure(t, tc.label, batch, failure, logicalStateFailureLocalInvariant)
				logicalMDBXAssert(t, failure.cause.Error() == genesisCause && reflect.DeepEqual(batch, mdbx.Batch{}), "%s: cause=%v batch=%+v", tc.label, failure.cause, batch)
				inner = failure
				return batch, failure
			})
			var rejected *logicalStateFailure
			logicalMDBXAssert(t, truth == mdbx.CommitTruthOld && errors.As(err, &rejected) && rejected == inner && rejected.kind == logicalStateFailureLocalInvariant && rejected.cause.Error() == genesisCause, "genesis rejection identity drifted: truth=%v err=%v", truth, err)
			logicalMDBXWantImage(t, store, old...)
		})
	}
	for _, tc := range []struct {
		name string
		view *logicalMDBXStateView
	}{{"nil view", nil}, {"zero image", newLogicalMDBXStateView(nil, 0, 0)}} {
		t.Run(tc.name, func(t *testing.T) {
			batch, failure := logicalMDBXPlanToBatch(logicalMDBXBuild(tc.view, logicalStateCounters{bytes: 1}, logicalStateCounters{bytes: 1}, nil, nil))
			logicalMDBXWantFailure(t, "view precedence drifted", batch, failure, logicalStateFailureLocalInvariant)
			logicalMDBXAssert(t, failure.cause.Error() == "nil logical MDBX metadata view or zero image identifier" && reflect.DeepEqual(batch, mdbx.Batch{}), "view precedence drifted: %v", failure)
		})
	}
	for _, height := range []uint64{0, 1} {
		t.Run(fmt.Sprintf("absent counter height %d", height), func(t *testing.T) {
			logicalMDBXView(t, logicalMDBXStore(t), height, func(view *logicalMDBXStateView) {
				read := view.Counters()
				logicalMDBXAssert(t, read.kind == logicalStateCountersStoreIntegrity && read.cause != nil && read.cause.Error() == "logical counter absent above genesis" && !view.counterPresent, "absent counter accepted: %+v", read)
				// A failed explicit read never continues to planning or conversion.
			})
		})
	}
}

func TestLogicalMDBXGenesisCounterBootstrapComposition(t *testing.T) {
	for _, tc := range []struct {
		name    string
		profile mdbx.StorageProfileV1
		image   uint64
		put     bool
	}{
		{"PRUNED", mdbx.StorageProfilePrunedV1, 1, true},
		{"ARCHIVE", mdbx.StorageProfileArchiveV1, 1, true},
		{"generation 7 empty", 0, 7, false},
		{"generation 7 put", 0, 7, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := logicalMDBXStore(t)
			counterKey := []byte{0x10, 0, 0, 0, 0, 0, 0, 0, byte(tc.image)}
			var authority []byte
			if tc.profile != 0 {
				owner, err := reservationRemaining(t, mdbx.MaxOperationDataBytes)
				logicalMDBXAssert(t, err == nil, "reservation owner: %v", err)
				truth, _, err := store.BootstrapStorageV1(tc.profile, owner)
				logicalMDBXAssert(t, truth == mdbx.CommitTruthNew && err == nil, "bootstrap producer: truth=%v err=%v", truth, err)
				authority = logicalMDBXAuthorityLiteral()
				authority[1] = byte(tc.profile)
				logicalMDBXWantImage(t, store, [3][]byte{{0}, {2}, authority}, [3][]byte{{0}, counterKey, make([]byte, 16)})
			} else {
				logicalMDBXSeed(t, store, logicalMDBXCounterRow(false, 0, 0))
			}
			entry := logicalMDBXEntry(0, 0xa1)
			// Independent SchemaV2 literals: BE generation, txid, BE vout; value/type/length/height/coinbase.
			utxoKey := append([]byte{0, 0, 0, 0, 0, 0, 0, byte(tc.image)}, bytes.Repeat([]byte{0x11}, 32)...)
			utxoKey = append(utxoKey, 0, 0, 0, 0)
			utxoValue := []byte{0xa2, 0, 0, 0, 0, 0, 0, 0, 0xa1, 0, 0, 0xa3, 0, 0, 0, 0, 0, 0, 0, 1}
			counterValue, result := make([]byte, 16), logicalStateCounters{}
			var touched []logicalTouchedState
			if tc.put {
				counterValue[7], counterValue[15] = 56, 1
				result = logicalStateCounters{bytes: 56, entries: 1}
				touched = []logicalTouchedState{{Outpoint: logicalMDBXOpA, FinalPresent: true, Final: entry}}
			}
			truth, _, err := store.Update(func(reader *mdbx.Reader) (mdbx.Batch, error) {
				view := newLogicalMDBXStateView(reader, tc.image, 0)
				read := view.Counters()
				logicalMDBXAssert(t, read.kind == logicalStateCountersPresent && read.counters == (logicalStateCounters{}) && read.cause == nil && view.counterPresent, "zero counter observation failed: %+v", read)
				plan, failure := buildLogicalStatePlan(0, view, touched, newLogicalMDBXMetadata(view, nil))
				logicalMDBXAssert(t, failure == nil && plan.Parent == (logicalStateCounters{}) && len(plan.Deletes) == 0 && plan.Result == result && len(view.rows) == 0, "zero-parent plan drifted: plan=%+v failure=%v", plan, failure)
				batch, failure := logicalMDBXPlanToBatch(plan)
				logicalMDBXAssert(t, failure == nil, "bootstrap zero counter rejected: %v", failure)
				logicalMDBXAssert(t, len(batch.Mutations) == 1+len(touched), "genesis mutation count drifted: %+v", batch)
				logicalMDBXAssert(t, batch.Mutations[0].BeforePresent, "counter before-presence drifted")
				want := []mdbx.Mutation{{DBI: logicalMDBXDBIs[0], Key: counterKey, BeforePresent: true, AfterKind: mdbx.AfterLiteral, Literal: counterValue}}
				if tc.put {
					want = append(want, mdbx.Mutation{DBI: logicalMDBXDBIs[1], Key: utxoKey, AfterKind: mdbx.AfterLiteral, Literal: utxoValue})
				}
				logicalMDBXWantBatch(t, "genesis exact batch drifted", batch, failure, want...)
				return batch, nil
			})
			logicalMDBXAssert(t, truth == mdbx.CommitTruthNew && err == nil, "observed-zero composition failed: truth=%v err=%v", truth, err)
			if !tc.put {
				utxoValue = nil
			}
			// This partial adapter composition leaves P04 authority unchanged; it is not canonical genesis.
			logicalMDBXWantImage(t, store, [3][]byte{{0}, counterKey, counterValue}, [3][]byte{{1}, utxoKey, utxoValue}, [3][]byte{{0}, {2}, authority})
		})
	}
}

func logicalMDBXAuthorityLiteral() []byte {
	// Independent NONE/STABLE authority: pruned, active generation 1, next 2.
	return []byte{1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2, 1, 1, 0, 0, 0, 0}
}

func TestLogicalMDBXAuthorityAdmissionBoundary(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db")
	cfg := mdbx.ConfigV1{Lower: 1 << 20, Now: 2 << 20, Upper: 256 << 20, Growth: 1 << 20, Shrink: 2 << 20, PageSize: 4096, MaxReaders: 492}
	store, err := mdbx.Create(path, cfg)
	logicalMDBXAssert(t, err == nil, "authority bridge store: %v", err)
	authority := logicalMDBXAuthorityLiteral()
	entry := logicalMDBXEntry(0, 0xa1)
	logicalMDBXSeed(t, store, mdbx.Mutation{DBI: logicalMDBXDBIs[0], Key: []byte{2}, AfterKind: mdbx.AfterLiteral, Literal: authority}, logicalMDBXCounterRow(false, logicalMDBXBytesA, 1), logicalMDBXUTXORow(logicalMDBXOpA, entry))
	old := [][3][]byte{{{0}, {2}, slices.Clone(authority)}, {{0}, logicalMDBXCounterKey(), mdbx.LogicalCounterValue(logicalMDBXBytesA, 1)}, {{1}, logicalMDBXKey(logicalMDBXOpA), logicalMDBXValue(entry)}}
	logicalMDBXWantImage(t, store, old...)
	run := func(value []byte) (mdbx.CommitTruth, error) {
		truth, _, err := store.Update(func(reader *mdbx.Reader) (mdbx.Batch, error) {
			view := newLogicalMDBXStateView(reader, logicalMDBXImage, 1)
			extra := mdbx.Mutation{DBI: logicalMDBXDBIs[0], Key: []byte{2}, BeforePresent: true, AfterKind: mdbx.AfterLiteral, Literal: value}
			plan, failure := buildLogicalStatePlan(1, view, []logicalTouchedState{{Outpoint: logicalMDBXOpA}}, newLogicalMDBXMetadata(view, []mdbx.Mutation{extra}))
			logicalMDBXAssert(t, failure == nil, "authority bridge plan: %v", failure)
			batch, failure := logicalMDBXPlanToBatch(plan)
			logicalMDBXAssert(t, failure == nil && len(batch.Mutations) == 3, "authority bridge domain narrowed: failure=%v rows=%d", failure, len(batch.Mutations))
			logicalMDBXAssert(t, reflect.DeepEqual(batch.Mutations[0], extra), "authority bridge domain narrowed: extra changed")
			return batch, nil
		})
		return truth, err
	}
	truth, err := run([]byte{9})
	var engine *mdbx.EngineError
	direct := reflect.TypeOf(err) == reflect.TypeFor[*mdbx.EngineError]() && errors.As(err, &engine)
	logicalMDBXAssert(t, truth.String() == "OLD" && direct && engine != nil && string(engine.Class) == "InvalidInput" && engine.Operation == "update" && engine.Code == 22 && engine.Diagnostic == "invalid Update Batch" && engine.Cause == nil && !engine.ReopenRequired, "authority bridge schema rejection tuple: truth=%v err=%v", truth, err)
	logicalMDBXWantImage(t, store, old...)
	logicalMDBXAssert(t, store.Close() == nil, "authority bridge close")
	store, err = mdbx.Open(path, cfg)
	logicalMDBXAssert(t, err == nil, "authority bridge reopen: %v", err)
	logicalMDBXWantImage(t, store, old...)
	authority[1] = 2
	truth, err = run(authority)
	logicalMDBXAssert(t, truth.String() == "NEW" && err == nil, "authority bridge valid composition: truth=%v err=%v", truth, err)
	current := [][3][]byte{{{0}, {2}, authority}, {{0}, logicalMDBXCounterKey(), mdbx.LogicalCounterValue(0, 0)}, {{1}, logicalMDBXKey(logicalMDBXOpA), nil}}
	logicalMDBXWantImage(t, store, current...)
	logicalMDBXAssert(t, store.Close() == nil, "authority bridge close")
	store, err = mdbx.Open(path, cfg)
	logicalMDBXAssert(t, err == nil, "authority bridge reopen: %v", err)
	logicalMDBXWantImage(t, store, current...)
	logicalMDBXAssert(t, store.Close() == nil, "authority bridge close")
}

// logicalMDBXWantImage checks {rank, key, value} rows; a nil value means absent.
func logicalMDBXWantImage(t *testing.T, store *mdbx.Store, rows ...[3][]byte) {
	t.Helper()
	err := store.View(func(reader *mdbx.Reader) error {
		for _, row := range rows {
			value, present, readErr := reader.Get(logicalMDBXDBIs[row[0][0]], row[1])
			logicalMDBXAssert(t, readErr == nil, "database image read failed at %x: %v", row[1], readErr)
			logicalMDBXAssert(t, present == (row[2] != nil) && (!present || bytes.Equal(value, row[2])), "database image drifted at %x: present=%v value=%x", row[1], present, value)
		}
		return nil
	})
	logicalMDBXAssert(t, err == nil, "view: %v", err)
}

func TestLogicalMDBXOwnership(t *testing.T) {
	store := logicalMDBXSeeded(t)
	extra := mdbx.Mutation{DBI: logicalMDBXDBIs[2], Key: logicalMDBXMust(mdbx.HeightKey(logicalMDBXImage, 5)), AfterKind: mdbx.AfterLiteral, Literal: mdbx.ChainValue(filled32(1), filled32(2), [40]byte{3})}
	undo := mdbx.Mutation{DBI: logicalMDBXDBIs[5], Key: mdbx.UndoEntryKey(filled32(0x74), logicalMDBXOpA.Txid, 0, 0, logicalMDBXOpA.Vout), AfterKind: mdbx.AfterOldValueRef, RefDBI: logicalMDBXDBIs[1], RefKey: logicalMDBXKey(logicalMDBXOpA)}
	put := logicalStatePut{Outpoint: logicalMDBXOpD, Entry: logicalMDBXEntry(9, 0xd4)}
	bytesD := uint64(len(logicalStateEntryBytes(put.Outpoint, put.Entry)))
	extras := []mdbx.Mutation{extra, undo}
	var metadata logicalMDBXMetadata
	batch, failure := logicalMDBXConvert(t, store, 1, []Outpoint{logicalMDBXOpA, logicalMDBXOpD}, func(view *logicalMDBXStateView) logicalStatePlan[logicalMDBXMetadata] {
		metadata = newLogicalMDBXMetadata(view, extras)
		return logicalStatePlan[logicalMDBXMetadata]{Deletes: []logicalStateDelete{{Outpoint: logicalMDBXOpA, EntryBytes: logicalMDBXBytesA}}, Puts: []logicalStatePut{put}, Parent: logicalMDBXBase, Result: logicalStateCounters{bytes: logicalMDBXTotal - logicalMDBXBytesA + bytesD, entries: 3}, Metadata: metadata}
	})
	logicalMDBXAssert(t, failure == nil && metadata.view != nil, "bridge retained caller bytes: conversion failed %+v", failure)
	before, metadataBefore := logicalMDBXSnapshot(batch.Mutations), logicalMDBXSnapshot(metadata.extras)
	logicalMDBXFlip(extra.Key, extra.Literal, undo.Key, undo.RefKey, put.Entry.CovenantData)
	extras[0] = mdbx.Mutation{}
	logicalMDBXAssert(t, reflect.DeepEqual(logicalMDBXSnapshot(batch.Mutations), before), "bridge retained caller bytes: caller mutation changed the Batch")
	for i := range batch.Mutations {
		logicalMDBXFlip(batch.Mutations[i].Key, batch.Mutations[i].Literal, batch.Mutations[i].RefKey)
	}
	logicalMDBXAssert(t, reflect.DeepEqual(logicalMDBXSnapshot(metadata.extras), metadataBefore), "bridge retained caller bytes: Batch mutation changed the owned metadata")
}

func logicalMDBXFlip(targets ...[]byte) {
	for _, target := range targets {
		for i := range target {
			target[i] ^= 0xff
		}
	}
}

func logicalMDBXSnapshot(mutations []mdbx.Mutation) [][]byte {
	snapshot := make([][]byte, 0, 3*len(mutations))
	for _, mutation := range mutations {
		snapshot = append(snapshot, bytes.Clone(mutation.Key), bytes.Clone(mutation.Literal), bytes.Clone(mutation.RefKey))
	}
	return snapshot
}

const logicalMDBXImport = "github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"

// logicalMDBXImportPath compares the decoded import, independent of its Go literal spelling.
func logicalMDBXImportPath(t *testing.T, name string, spec *ast.ImportSpec) string {
	t.Helper()
	path, err := strconv.Unquote(spec.Path.Value)
	logicalMDBXAssert(t, err == nil, "invalid import in %s: %v", name, err)
	logicalMDBXAssert(t, path == logicalMDBXImport || !strings.HasSuffix(path, "/internal/mdbx"), "foreign MDBX import %s in %s", path, name)
	return path
}

// logicalMDBXImportCount checks ENTRY restrictions and counts canonical import declarations.
func logicalMDBXImportCount(t *testing.T, name string, file *ast.File, entry bool) int {
	t.Helper()
	count := 0
	for _, spec := range file.Imports {
		path := logicalMDBXImportPath(t, name, spec)
		if entry {
			logicalMDBXAssert(t, path != "C" && path != "unsafe", "ENTRY reducer forbidden import %s in %s", path, name)
			logicalMDBXAssert(t, !strings.Contains(path, "rubin-protocol") || path == logicalMDBXImport, "ENTRY reducer forbidden repo import %s in %s", path, name)
		}
		if path != logicalMDBXImport {
			continue
		}
		if entry {
			logicalMDBXAssert(t, spec.Name == nil || spec.Name.Name == "mdbx", "ENTRY reducer aliased mdbx import in %s", name)
		}
		count++
	}
	return count
}

// TestLogicalMDBXBridgeDormantCensus is a type-aware structural census: it proves
// only the dormancy and build rows, never a behavioral assertion.
func TestLogicalMDBXBridgeDormantCensus(t *testing.T) {
	var listed struct {
		GoFiles, CgoFiles, IgnoredGoFiles, TestGoFiles, InvalidGoFiles []string
		Error                                                          *struct{ Err string }
	}
	out, err := exec.CommandContext(t.Context(), "go", "list", "-e", "-json", ".").Output()
	logicalMDBXAssert(t, err == nil, "go list: %v", err)
	err = json.Unmarshal(out, &listed)
	logicalMDBXAssert(t, err == nil, "go list output: %v", err)
	logicalMDBXAssert(t, listed.Error == nil && len(listed.InvalidGoFiles) == 0, "consensus build selection: %v, invalid files %v", listed.Error, listed.InvalidGoFiles)
	candidateBuildCensus(t, listed.GoFiles, listed.TestGoFiles, listed.IgnoredGoFiles)
	ordinaryInstallationBuildCensus(t, listed.GoFiles, listed.TestGoFiles)
	const (
		entrySource        = "entry_retained_reducer_mdbx_cgo.go"
		entryOrderSource   = "entry_retained_order_mdbx_cgo.go"
		entryFailureSource = "entry_retained_failure_mdbx_cgo.go"
		entryTest          = "entry_retained_reducer_mdbx_cgo_test.go"
	)
	entrySources := map[string]bool{entrySource: true, entryOrderSource: true, entryFailureSource: true}
	for name := range entrySources {
		logicalMDBXAssert(t, slices.Contains(listed.GoFiles, name), "ENTRY reducer ordinary build membership %s", name)
	}
	logicalMDBXAssert(t, slices.Contains(listed.TestGoFiles, entryTest), "ENTRY reducer ordinary test build membership")
	for _, name := range []string{entrySource, entryOrderSource, entryFailureSource, entryTest} {
		source, readErr := os.ReadFile(name)
		logicalMDBXAssert(t, readErr == nil, "ENTRY reducer read %s: %v", name, readErr)
		expression, parseErr := constraint.Parse(strings.SplitN(string(source), "\n", 2)[0])
		logicalMDBXAssert(t, parseErr == nil && expression.String() == logicalMDBXConstraint, "ENTRY reducer build constraint %s: %v", name, parseErr)
	}
	logicalMDBXAssert(t, slices.Contains(listed.GoFiles, "journal_source_export_mdbx_cgo.go") && slices.Contains(listed.TestGoFiles, "journal_source_export_mdbx_cgo_test.go"), "journal source ordinary build membership")
	for _, name := range []string{"journal_source_export_mdbx_cgo.go", "journal_source_export_mdbx_cgo_test.go"} {
		source, readErr := os.ReadFile(name)
		logicalMDBXAssert(t, readErr == nil, "read %s: %v", name, readErr)
		expression, parseErr := constraint.Parse(strings.SplitN(string(source), "\n", 2)[0])
		logicalMDBXAssert(t, parseErr == nil && expression.String() == logicalMDBXConstraint, "journal source build constraint: %s/%v/%v", name, expression, parseErr)
	}
	logicalMDBXAssert(t, slices.Contains(listed.GoFiles, "replay_pair_mdbx_cgo.go") && slices.Contains(listed.TestGoFiles, "replay_pair_mdbx_cgo_test.go"), "replay pair ordinary build membership")
	replayFixture, replayReadErr := os.ReadFile("replay_pair_mdbx_fixture_cgo_test.go")
	logicalMDBXAssert(t, replayReadErr == nil, "replay pair fixture read: %v", replayReadErr)
	replayExpression, replayParseErr := constraint.Parse(strings.SplitN(string(replayFixture), "\n", 2)[0])
	logicalMDBXAssert(t, replayParseErr == nil && replayExpression.String() == "rubin_mdbx_fixture && "+logicalMDBXConstraint, "replay pair fixture constraint: %v/%v", replayExpression, replayParseErr)
	logicalMDBXAssert(t, slices.Contains(listed.GoFiles, "block_tree_source_mdbx_cgo.go") && slices.Contains(listed.TestGoFiles, "block_tree_source_mdbx_cgo_test.go"), "block source ordinary build membership")
	logicalMDBXAssert(t, slices.Contains(listed.GoFiles, "initial148_required_state_mdbx_cgo.go") && slices.Contains(listed.TestGoFiles, "initial148_required_state_mdbx_cgo_test.go"), "required state ordinary build membership")
	fixture, fixtureReadErr := os.ReadFile("block_tree_source_mdbx_fixture_cgo_test.go")
	logicalMDBXAssert(t, fixtureReadErr == nil, "block source fixture read: %v", fixtureReadErr)
	fixtureExpression, fixtureParseErr := constraint.Parse(strings.SplitN(string(fixture), "\n", 2)[0])
	logicalMDBXAssert(t, fixtureParseErr == nil && fixtureExpression.String() == "rubin_mdbx_fixture && "+logicalMDBXConstraint, "block source fixture constraint: %v/%v", fixtureExpression, fixtureParseErr)
	requiredFixture, requiredReadErr := os.ReadFile("initial148_required_state_mdbx_fixture_cgo_test.go")
	logicalMDBXAssert(t, requiredReadErr == nil, "required state fixture read: %v", requiredReadErr)
	requiredExpression, requiredParseErr := constraint.Parse(strings.SplitN(string(requiredFixture), "\n", 2)[0])
	logicalMDBXAssert(t, requiredParseErr == nil && requiredExpression.String() == "rubin_mdbx_fixture && "+logicalMDBXConstraint, "required state fixture constraint: %v/%v", requiredExpression, requiredParseErr)
	chunkFixture := "image_chunk_mdbx_fixture_cgo_test.go"
	walkFixture := "image_seed_walk_mdbx_fixture_cgo_test.go"
	historyFixture := "image_complete_history_mdbx_fixture_cgo_test.go"
	descriptorFixture := "image_complete_mdbx_fixture_cgo_test.go"
	outcomeFixture := "image_complete_outcome_mdbx_fixture_cgo_test.go"
	refusalFixture := "image_complete_refusal_mdbx_fixture_cgo_test.go"
	publishFixture := "image_complete_publish_mdbx_fixture_cgo_test.go"
	for _, name := range []string{chunkFixture, walkFixture, historyFixture, descriptorFixture, outcomeFixture, refusalFixture, publishFixture, "retained_image_mdbx_cgo.go", "retained_artifact_mdbx_cgo.go", "retained_capacity_mdbx_cgo.go", "retained_capacity_mdbx_cgo_test.go", "retained_capacity_mdbx_fixture_cgo_test.go", "retained_image_mdbx_cgo_test.go", "retained_image_mdbx_fixture_cgo_test.go"} {
		source, readErr := os.ReadFile(name)
		logicalMDBXAssert(t, readErr == nil, "retained source read: %v", readErr)
		expression, parseErr := constraint.Parse(strings.SplitN(string(source), "\n", 2)[0])
		want := logicalMDBXConstraint
		if strings.Contains(name, "fixture") {
			want = "rubin_mdbx_fixture && " + want
		}
		logicalMDBXAssert(t, parseErr == nil && expression.String() == want, "retained build domain: %s/%v/%v", name, expression, parseErr)
	}
	completeFixture, completeReadErr := os.ReadFile("initial148_complete_block_mdbx_fixture_cgo_test.go")
	logicalMDBXAssert(t, completeReadErr == nil, "complete block fixture read: %v", completeReadErr)
	completeExpression, completeParseErr := constraint.Parse(strings.SplitN(string(completeFixture), "\n", 2)[0])
	logicalMDBXAssert(t, completeParseErr == nil && completeExpression.String() == "rubin_mdbx_fixture && "+logicalMDBXConstraint, "complete block fixture constraint: %v/%v", completeExpression, completeParseErr)
	logicalMDBXAssert(t, slices.Contains(listed.GoFiles, "initial148_complete_block_mdbx_cgo.go") && slices.Contains(listed.TestGoFiles, "initial148_complete_block_mdbx_cgo_test.go"), "complete block ordinary build membership")
	imageEntryFixture, imageEntryReadErr := os.ReadFile("image_entry_mdbx_fixture_cgo_test.go")
	logicalMDBXAssert(t, imageEntryReadErr == nil, "image entry fixture read: %v", imageEntryReadErr)
	imageEntryExpression, imageEntryParseErr := constraint.Parse(strings.SplitN(string(imageEntryFixture), "\n", 2)[0])
	logicalMDBXAssert(t, imageEntryParseErr == nil && imageEntryExpression.String() == "rubin_mdbx_fixture && "+logicalMDBXConstraint, "image entry fixture constraint: %v/%v", imageEntryExpression, imageEntryParseErr)
	logicalMDBXAssert(t, slices.Contains(listed.GoFiles, "image_entry_mdbx_cgo.go") && slices.Contains(listed.TestGoFiles, "image_entry_mdbx_cgo_test.go"), "image entry ordinary build membership")
	logicalMDBXAssert(t, slices.Contains(listed.GoFiles, "image_chunk_mdbx_cgo.go") && slices.Contains(listed.TestGoFiles, "image_chunk_mdbx_cgo_test.go"), "image chunk ordinary membership")
	logicalMDBXAssert(t, slices.Contains(listed.GoFiles, "image_seed_walk_mdbx_cgo.go") && slices.Contains(listed.TestGoFiles, "image_seed_walk_mdbx_cgo_test.go"), "image seed walk ordinary membership")
	logicalMDBXAssert(t, slices.Contains(listed.GoFiles, "image_complete_law.go") && slices.Contains(listed.TestGoFiles, "image_complete_law_test.go"), "image complete law ordinary membership")
	logicalMDBXAssert(t, slices.Contains(listed.GoFiles, "image_complete_history_mdbx_cgo.go") && slices.Contains(listed.TestGoFiles, "image_complete_history_mdbx_cgo_test.go") && slices.Contains(listed.IgnoredGoFiles, historyFixture) != slices.Contains(listed.TestGoFiles, historyFixture), "image complete history ordinary and fixture membership")
	logicalMDBXAssert(t, slices.Contains(listed.GoFiles, "image_complete_mdbx_cgo.go") && slices.Contains(listed.TestGoFiles, "image_complete_mdbx_cgo_test.go") && slices.Contains(listed.IgnoredGoFiles, descriptorFixture) != slices.Contains(listed.TestGoFiles, descriptorFixture), "image complete descriptor ordinary and fixture membership")
	logicalMDBXAssert(t, slices.Contains(listed.GoFiles, "image_complete_target_mdbx_cgo.go") && slices.Contains(listed.TestGoFiles, "image_complete_target_mdbx_cgo_test.go"), "image complete target ordinary membership")
	logicalMDBXAssert(t, slices.Contains(listed.GoFiles, "image_complete_outcome_mdbx_cgo.go") && slices.Contains(listed.TestGoFiles, "image_complete_outcome_mdbx_cgo_test.go") && slices.Contains(listed.IgnoredGoFiles, outcomeFixture) != slices.Contains(listed.TestGoFiles, outcomeFixture), "image complete outcome ordinary and fixture membership")
	logicalMDBXAssert(t, slices.Contains(listed.GoFiles, "image_complete_admission_mdbx_cgo.go") && slices.Contains(listed.TestGoFiles, "image_complete_admission_mdbx_cgo_test.go"), "image complete admission ordinary membership")
	logicalMDBXAssert(t, slices.Contains(listed.GoFiles, "image_complete_refusal_mdbx_cgo.go") && slices.Contains(listed.TestGoFiles, "image_complete_refusal_mdbx_cgo_test.go") && slices.Contains(listed.IgnoredGoFiles, refusalFixture) != slices.Contains(listed.TestGoFiles, refusalFixture), "image complete refusal ordinary and fixture membership")
	logicalMDBXAssert(t, slices.Contains(listed.GoFiles, "image_complete_publish_mdbx_cgo.go") && slices.Contains(listed.TestGoFiles, "image_complete_publish_mdbx_cgo_test.go") && slices.Contains(listed.IgnoredGoFiles, publishFixture) != slices.Contains(listed.TestGoFiles, publishFixture), "image complete publisher ordinary and fixture membership")
	for _, name := range []string{"image_complete_publish_mdbx_cgo.go", "image_complete_publish_mdbx_cgo_test.go", publishFixture, "image_complete_refusal_mdbx_cgo.go", "image_complete_refusal_mdbx_cgo_test.go", refusalFixture, "image_complete_admission_mdbx_cgo.go", "image_complete_admission_mdbx_cgo_test.go", "image_complete_outcome_mdbx_cgo.go", "image_complete_outcome_mdbx_cgo_test.go", outcomeFixture, "image_complete_target_mdbx_cgo.go", "image_complete_target_mdbx_cgo_test.go", "image_complete_mdbx_cgo.go", "image_complete_mdbx_cgo_test.go", descriptorFixture, "image_complete_history_mdbx_cgo.go", "image_complete_history_mdbx_cgo_test.go", historyFixture} {
		parsed, parseErr := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
		logicalMDBXAssert(t, parseErr == nil, "parse imports %s: %v", name, parseErr)
		for _, spec := range parsed.Imports {
			path := logicalMDBXImportPath(t, name, spec)
			logicalMDBXAssert(t, path != "C" && path != "unsafe", "forbidden import %s in %s", path, name)
		}
	}
	for _, name := range []string{
		"image_complete_publish_mdbx_cgo.go",
		"image_complete_publish_mdbx_cgo_test.go",
		"image_complete_refusal_mdbx_cgo.go",
		"image_complete_refusal_mdbx_cgo_test.go",
		"image_complete_admission_mdbx_cgo.go",
		"image_complete_admission_mdbx_cgo_test.go",
		"image_complete_outcome_mdbx_cgo.go",
		"image_complete_outcome_mdbx_cgo_test.go",
		"image_complete_target_mdbx_cgo.go",
		"image_complete_target_mdbx_cgo_test.go",
		"image_complete_mdbx_cgo.go",
		"image_complete_mdbx_cgo_test.go",
		"image_complete_history_mdbx_cgo.go",
		"image_complete_history_mdbx_cgo_test.go",
		"image_complete_law.go",
		"image_complete_law_test.go",
		"image_seed_walk_mdbx_cgo.go",
		"image_seed_walk_mdbx_cgo_test.go",
		"image_chunk_mdbx_cgo.go",
		"image_chunk_mdbx_cgo_test.go",
		"image_entry_mdbx_cgo.go",
		"image_entry_mdbx_cgo_test.go",
		"replay_pair_mdbx_cgo.go",
		"replay_pair_mdbx_cgo_test.go",
		"initial148_complete_block_mdbx_cgo.go",
		"initial148_complete_block_mdbx_cgo_test.go",
		"initial148_required_state_mdbx_cgo.go",
		"initial148_required_state_mdbx_cgo_test.go",
		"block_tree_source_mdbx_cgo.go",
		"block_tree_source_mdbx_cgo_test.go",
		"logical_state_mdbx_cgo.go",
		"logical_state_mdbx_cgo_test.go",
		"genesis_mdbx_cgo_external_test.go",
		"selected_side_damage_mdbx_cgo.go",
		"selected_side_damage_mdbx_cgo_test.go",
		"archive_profile_mdbx_cgo.go",
		"archive_profile_mdbx_cgo_test.go",
		"stored_block_commitments_stream_test.go",
		"cleanup_generation_mdbx_cgo.go",
		"cleanup_generation_mdbx_cgo_test.go",
		"detached_drain_mdbx_cgo.go",
		"detached_drain_mdbx_cgo_test.go",
		"replay_entry_mdbx_cgo.go",
		"replay_entry_mdbx_cgo_test.go",
		"replay_recovery_mdbx_cgo.go",
		"replay_recovery_mdbx_cgo_test.go",
		"replay_path_mdbx_cgo.go",
		"replay_path_mdbx_cgo_test.go",
		"canonical_undo_mdbx_cgo.go",
		"canonical_undo_mdbx_cgo_test.go",
		"startup_mdbx_cgo.go",
		"startup_mdbx_cgo_test.go",
		"replay_step_mdbx_cgo.go",
		"replay_step_mdbx_cgo_test.go",
		"replay_header148_mdbx_cgo.go",
		"replay_header148_mdbx_cgo_test.go",
		"replay_qualifier148_mdbx_cgo.go",
		"replay_qualifier148_mdbx_cgo_test.go",
		"replay_tree_route_mdbx_cgo.go",
		"replay_tree_route_mdbx_cgo_test.go",
		"ordinary_installation_mdbx_cgo.go",
		"ordinary_installation_mdbx_cgo_test.go",
	} {
		source, readErr := os.ReadFile(name)
		logicalMDBXAssert(t, readErr == nil, "read %s: %v", name, readErr)
		expression, parseErr := constraint.Parse(strings.SplitN(string(source), "\n", 2)[0])
		logicalMDBXAssert(t, parseErr == nil && expression.String() == logicalMDBXConstraint, "bridge entered unsupported build: %s declares %v (%v)", name, expression, parseErr)
	}
	// The ordinary commitment stream is shared with the untagged steps 1-12 entry: it must be a GoFiles member and carry
	// no build constraint of either syntax before its package clause.
	stream, readErr := os.ReadFile("stored_block_commitments_stream.go")
	logicalMDBXAssert(t, readErr == nil && slices.Contains(listed.GoFiles, "stored_block_commitments_stream.go"), "ordinary stream left GoFiles: %v", readErr)
	preamble, _, _ := strings.Cut(string(stream), "package consensus")
	for _, line := range strings.Split(preamble, "\n") {
		logicalMDBXAssert(t, !constraint.IsGoBuild(line) && !constraint.IsPlusBuild(line), "ordinary stream declares a build constraint: %q", line)
	}
	// go list's non-test source set is GoFiles+CgoFiles+IgnoredGoFiles: a file ignored on this platform may still compile, and call the bridge, elsewhere.
	sources := slices.Concat(listed.GoFiles, listed.CgoFiles, listed.IgnoredGoFiles)
	fixtureTests := []string{
		chunkFixture,
		walkFixture,
		historyFixture,
		descriptorFixture,
		outcomeFixture,
		refusalFixture,
		publishFixture,
		"candidate_root_mdbx_fixture_cgo_test.go",
		"retained_image_mdbx_fixture_cgo_test.go",
		"retained_capacity_mdbx_fixture_cgo_test.go",
		"image_entry_mdbx_fixture_cgo_test.go",
		"replay_pair_mdbx_fixture_cgo_test.go",
		"initial148_first_genesis_mdbx_fixture_cgo_test.go",
		"initial148_complete_block_mdbx_fixture_cgo_test.go",
		"initial148_required_state_mdbx_fixture_cgo_test.go",
		"block_tree_source_mdbx_fixture_cgo_test.go",
		"selected_side_damage_mdbx_fixture_cgo_test.go",
		"archive_profile_mdbx_fixture_cgo_test.go",
		"cleanup_drains_mdbx_fixture_cgo_test.go",
		"replay_entry_mdbx_fixture_cgo_test.go",
		"replay_recovery_mdbx_fixture_cgo_test.go",
		"replay_path_mdbx_fixture_cgo_test.go",
		"canonical_undo_mdbx_fixture_cgo_test.go",
		"startup_mdbx_fixture_cgo_test.go",
		"replay_step_mdbx_fixture_cgo_test.go",
		"replay_qualifier148_mdbx_fixture_cgo_test.go",
	}
	sources = slices.DeleteFunc(sources, func(name string) bool {
		return slices.Contains(fixtureTests, name)
	})
	// A listed ENTRY reducer or ordinary importer declares one canonical import.
	pendingImports := maps.Clone(entrySources)
	for _, name := range []string{
		// Image assembly and retained artifacts.
		"image_complete_publish_mdbx_cgo.go",
		"image_complete_refusal_mdbx_cgo.go",
		"image_complete_admission_mdbx_cgo.go",
		"image_complete_outcome_mdbx_cgo.go",
		"image_complete_mdbx_cgo.go",
		"image_complete_history_mdbx_cgo.go",
		"image_complete_law.go",
		"image_seed_walk_mdbx_cgo.go",
		"image_seed_compare.go",
		"image_chunk_mdbx_cgo.go",
		"image_checkpoint.go",
		"image_frontier.go",
		"image_entry_mdbx_cgo.go",
		"retained_image_mdbx_cgo.go",
		"retained_artifact_mdbx_cgo.go",
		"retained_charge.go",
		"retained_capacity_mdbx_cgo.go",
		// Block and state access.
		"candidate_root_mdbx_cgo.go",
		"initial148_first_genesis_mdbx_cgo.go",
		"initial148_complete_block_mdbx_cgo.go",
		"initial148_required_state_mdbx_cgo.go",
		"block_tree_source_mdbx_cgo.go",
		"logical_state_mdbx_cgo.go",
		"selected_side_damage_mdbx_cgo.go",
		"archive_profile_mdbx_cgo.go",
		"cleanup_generation_mdbx_cgo.go",
		"detached_drain_mdbx_cgo.go",
		// Replay and startup.
		"replay_pair_mdbx_cgo.go",
		"replay_entry_mdbx_cgo.go",
		"replay_recovery_mdbx_cgo.go",
		"replay_path_mdbx_cgo.go",
		"canonical_undo_mdbx_cgo.go",
		"startup_mdbx_cgo.go",
		"replay_step_mdbx_cgo.go",
		"replay_header148_mdbx_cgo.go",
		"replay_qualifier148_mdbx_cgo.go",
		"replay_tree_route_mdbx_cgo.go",
		"ordinary_installation_mdbx_cgo.go",
	} {
		logicalMDBXAssert(t, !pendingImports[name], "duplicate MDBX importer permission for %s", name)
		pendingImports[name] = true
	}
	fset, files := token.NewFileSet(), make([]*ast.File, 0, len(sources))
	for _, name := range sources {
		parsed, parseErr := parser.ParseFile(fset, name, nil, 0)
		logicalMDBXAssert(t, parseErr == nil, "parse %s: %v", name, parseErr)
		if count := logicalMDBXImportCount(t, name, parsed, entrySources[name]); count != 0 {
			logicalMDBXAssert(t, pendingImports[name], "unexpected internal/mdbx importer %s", name)
			logicalMDBXAssert(t, count == 1, "%s has %d internal/mdbx imports, want 1", name, count)
			delete(pendingImports, name)
		}
		files = append(files, parsed)
	}
	logicalMDBXAssert(t, len(pendingImports) == 0, "missing internal/mdbx import in %v", slices.Sorted(maps.Keys(pendingImports)))
	native := startupCensusNative(t)
	scanner := blockTreeCensusPackageV1(t, fset)
	info, consensusPackage := imageEntryTypes(fset, "consensus", logicalMDBXStubImporter{native: native, scanner: scanner}, true, files...)
	entryTypes, entryAll, entryExported := entryRetainedCensusDefs(t, fset, files, info, consensusPackage, entrySources, entrySource)
	entryRetainedNativeCensus(t, fset, files, info, entrySources, native)
	names, declared, resolved := map[string]bool{"newLogicalMDBXStateView": true, "newLogicalMDBXMetadata": true, "logicalMDBXPlanToBatch": true, "genesisMDBXBatch": true, "Counters": true, "Lookup": true}, map[types.Object]bool{}, map[string]bool{}
	for ident, object := range info.Defs {
		if names[ident.Name] && object != nil && strings.HasSuffix(fset.Position(ident.Pos()).Filename, "logical_state_mdbx_cgo.go") {
			declared[object] = true
		}
	}
	logicalMDBXAssert(t, len(declared) == len(names), "bridge lost dormancy: resolved %d of %d bridge entrypoints", len(declared), len(names))
	parents := map[ast.Node]ast.Node{}
	for _, file := range files {
		var stack []ast.Node
		ast.Inspect(file, func(n ast.Node) bool {
			if n == nil {
				stack = stack[:len(stack)-1]
				return true
			}
			if len(stack) != 0 {
				parents[n] = stack[len(stack)-1]
			}
			stack = append(stack, n)
			return true
		})
	}
	approved := map[string]int{}
	imageBridge, bridgeFound := consensusPackage.Scope().Lookup("readCanonicalImageCounters").(*types.Func)
	logicalMDBXAssert(t, bridgeFound && filepath.Base(fset.PositionFor(imageBridge.Pos(), false).Filename) == "logical_state_mdbx_cgo.go", "canonical image counter reader missing or misplaced")
	imageReads := map[string]int{}
	recheck := 0
	enclosing := func(n ast.Node) *ast.FuncDecl {
		for n = parents[n]; n != nil; n = parents[n] {
			if fn, ok := n.(*ast.FuncDecl); ok {
				return fn
			}
		}
		return nil
	}
	entryRetainedCensusUses(t, fset, info, entryAll, entryTypes, entrySources, enclosing, parents)
	for _, file := range files {
		if entrySources[filepath.Base(fset.Position(file.Pos()).Filename)] {
			continue
		}
		ast.Inspect(file, func(node ast.Node) bool {
			if id, ok := node.(*ast.Ident); ok && (entryExported[id.Name] || id.Name == "newEntryRetainedReducerV1" || id.Name == "classifyEntryReservationFailureV1") {
				t.Fatalf("ENTRY reducer cross-file identifier %s at %s", id.Name, fset.Position(id.Pos()))
			}
			return true
		})
	}
	for ident, object := range info.Uses {
		if declared[object] {
			var owner string
			var literal bool
			var imageRead bool
			for n := parents[ident]; n != nil; n = parents[n] {
				if _, ok := n.(*ast.FuncLit); ok {
					literal = true
				}
				if fn, ok := n.(*ast.FuncDecl); ok {
					owner = fn.Name.Name
					imageRead = !literal && fn.Recv == nil && info.Defs[fn.Name] == imageBridge
					break
				}
			}
			var callee ast.Node = ident
			if selector, ok := parents[ident].(*ast.SelectorExpr); ok {
				callee = selector
			}
			call, direct := parents[callee].(*ast.CallExpr)
			step := strings.HasSuffix(fset.Position(ident.Pos()).Filename, "replay_step_mdbx_cgo.go") && !literal && (owner == "stateBatch" || owner == "Counters" && ident.Name == "Counters" || owner == "Lookup" && ident.Name == "Lookup")
			if imageRead {
				imageReads[ident.Name]++
			}
			logicalMDBXAssert(t, (owner == "genesisMDBXBatch" && !literal && ident.Name != "Lookup" || owner == "ConnectPublishedGenesisMDBX" && ident.Name == "genesisMDBXBatch" || step || imageRead) && direct && call.Fun == callee, "bridge lost dormancy: non-test use of %s at %s", ident.Name, fset.Position(ident.Pos()))
			approved[ident.Name]++
		}
		logicalMDBXAssert(t, ident.Name != "ConnectPublishedGenesisMDBX", "bridge lost dormancy: genesis production consumer at %s", fset.Position(ident.Pos()))
		if ident.Name == "selectedSideDamageMDBX" {
			// The sole non-test reference is the direct same-file call inside the exported recheck adapter.
			call, direct := parents[ident].(*ast.CallExpr)
			recheck++
			fn := enclosing(ident)
			logicalMDBXAssert(t, direct && call.Fun == ident && fn != nil && fn.Name.Name == "RecheckSelectedSideMDBX" && strings.HasSuffix(fset.Position(ident.Pos()).Filename, "selected_side_damage_mdbx_cgo.go"), "selected side damage lost dormancy: production consumer at %s", fset.Position(ident.Pos()))
		}
		resolved[fset.Position(ident.Pos()).Filename] = true
	}
	logicalMDBXAssert(t, recheck == 1, "selected side damage lost dormancy: %d recheck adapter references, want 1", recheck)
	logicalMDBXAssert(t, reflect.DeepEqual(imageReads, map[string]int{"newLogicalMDBXStateView": 1, "Counters": 1}), "canonical image direct reads %v", imageReads)
	logicalMDBXAssert(t, reflect.DeepEqual(approved, map[string]int{"newLogicalMDBXStateView": 3, "Counters": 3, "Lookup": 1, "newLogicalMDBXMetadata": 2, "logicalMDBXPlanToBatch": 2, "genesisMDBXBatch": 1}), "bridge lost dormancy: exact owner census %v", approved)
	// The checker swallows its errors, so a vacuous Uses graph would pass the loop above: every parsed file must have resolved a use, and every entrypoint-named identifier outside a declaration must carry a type object.
	logicalMDBXAssert(t, len(resolved) == len(sources), "bridge census resolved no uses: %d of %d files resolved, unresolved %v", len(resolved), len(sources), slices.DeleteFunc(slices.Clone(sources), func(name string) bool { return resolved[name] }))
	for _, file := range files {
		ast.Inspect(file, func(node ast.Node) bool {
			if ident, ok := node.(*ast.Ident); ok && names[ident.Name] && info.Defs[ident] == nil {
				logicalMDBXAssert(t, info.Uses[ident] != nil, "bridge census resolved no uses: %s at %s lacks a type object", ident.Name, fset.Position(ident.Pos()))
			}
			return true
		})
	}
	startupCensusUses(t, fset, files, info, parents, native)
	blockTreeCensusUsesV1(t, fset, files, info, native, scanner)
	candidateRootCensusUses(t, fset, info, native, consensusPackage)
	installation := ordinaryInstallationObjects(t, native, consensusPackage)
	installationUses := ordinaryInstallationUses(t, fset, files, info, installation)
	logicalMDBXAssert(t, slices.Equal(installationUses, []string{"ordinary_installation_mdbx_cgo.go:(*consensus.OrdinaryPairV1).InitializeV1:InitializeTreePairV1:call"}), "first pair uses in consensus: %q", installationUses)
	ordinaryInstallationPlanted(t, native, consensusPackage, installation)
	// Resolve dormant ENTRY uses in the other Go packages.
	// The existing incomplete-import checker remains deliberately tolerant of
	// unrelated types, while every protected spelling must resolve nonvacuously.
	logicalMDBXAssert(t, consensusPackage != nil, "startup consumer census source")
	imageImports := logicalMDBXStubImporter{native: native, scanner: scanner, local: map[string]*types.Package{}}
	var scans [][]*ast.File
	var dirs []string
	for _, root := range []string{"..", "../../../conformance"} {
		err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
			if err == nil && entry.IsDir() {
				if entry.Name() == "testdata" {
					return filepath.SkipDir
				}
				if path != "../consensus" {
					dirs = append(dirs, path)
				}
			}
			return err
		})
		logicalMDBXAssert(t, err == nil, "ENTRY consumer census walk %s: %v", root, err)
	}
	for _, dir := range dirs {
		scope, _, _ := strings.Cut(strings.TrimPrefix(filepath.ToSlash(dir), "../"), "/")
		entries, readErr := os.ReadDir(dir)
		logicalMDBXAssert(t, readErr == nil, "ENTRY consumer census read %s: %v", dir, readErr)
		packages := map[string][]*ast.File{}
		for _, entry := range entries {
			if !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
				continue
			}
			file, parseErr := parser.ParseFile(fset, filepath.Join(dir, entry.Name()), nil, 0)
			logicalMDBXAssert(t, parseErr == nil, "ENTRY consumer census parse %s: %v", entry.Name(), parseErr)
			packages[file.Name.Name] = append(packages[file.Name.Name], file)
		}
		for name, parsed := range packages {
			uses, pkg := imageEntryTypes(fset, name, logicalMDBXStubImporter{native: native, consensus: consensusPackage}, true, parsed...)
			entryRetainedCensusUses(t, fset, uses, entryAll, entryTypes, entrySources, nil, nil)
			if len(packages) == 1 {
				imageImports.local[filepath.ToSlash(filepath.Join("github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/consensus", dir))] = pkg
			}
			scans = append(scans, parsed)
			for _, file := range parsed {
				ast.Inspect(file, func(node ast.Node) bool {
					if id, ok := node.(*ast.Ident); ok && entryExported[id.Name] {
						t.Fatalf("ENTRY reducer cross-package reference %s at %s", id.Name, fset.Position(id.Pos()))
					}
					return true
				})
			}
			if scope != "node" && scope != "cmd" {
				continue
			}
			public := consensusPackage.Scope().Lookup("VerifyPersistedReplayStartupMDBX")
			candidate := consensusPackage.Scope().Lookup("DeriveCandidateUTXORootV1")
			step := consensusPackage.Scope().Lookup("NewReplayStepOwner148V1")
			stepOwner := consensusPackage.Scope().Lookup("ReplayStepOwnerV1")
			logicalMDBXAssert(t, step != nil && stepOwner != nil, "STEP consumer census unresolved producer")
			stepMethod := types.NewMethodSet(types.NewPointer(stepOwner.Type())).Lookup(consensusPackage, "StepReplayMDBX").Obj()
			logicalMDBXAssert(t, stepMethod != nil, "STEP consumer census unresolved entry")
			nativeMethod := types.NewMethodSet(types.NewPointer(native.Scope().Lookup("Store").Type())).Lookup(native, "StartupVerifyCanonicalV1").Obj()
			logicalMDBXAssert(t, public != nil, "startup consumer census unresolved producer")
			for _, file := range parsed {
				ast.Inspect(file, func(node ast.Node) bool {
					id, ok := node.(*ast.Ident)
					if !ok {
						return true
					}
					if uses.Uses[id] == public {
						t.Fatalf("startup lost dormancy: node/cmd public consumer at %s", fset.Position(id.Pos()))
					}
					logicalMDBXAssert(t, uses.Uses[id] != candidate && id.Name != "DeriveCandidateUTXORootV1", "candidate root production consumer at %s", fset.Position(id.Pos()))
					logicalMDBXAssert(t, uses.Uses[id] != step && uses.Uses[id] != stepMethod, "STEP lost dormancy: node/cmd consumer at %s", fset.Position(id.Pos()))
					if id.Name == "NewReplayStepOwner148V1" || id.Name == "StepReplayMDBX" {
						logicalMDBXAssert(t, uses.Defs[id] != nil || uses.Uses[id] != nil, "STEP census unresolved use at %s", fset.Position(id.Pos()))
					}
					logicalMDBXAssert(t, uses.Uses[id] != nativeMethod && uses.Uses[id] != native.Scope().Lookup("StartupCanonicalActiveAndReplayCompleteV1"), "unapproved external startup owner at %s", fset.Position(id.Pos()))
					if id.Name == "VerifyPersistedReplayStartupMDBX" || id.Name == "StartupVerifyCanonicalV1" || id.Name == "StartupCanonicalActiveAndReplayCompleteV1" {
						logicalMDBXAssert(t, uses.Defs[id] != nil || uses.Uses[id] != nil, "startup census resolved no uses: external %s at %s", id.Name, fset.Position(id.Pos()))
					}
					return true
				})
			}
		}
	}
	ordinaryInstallationExternal(t, fset, scans, native, consensusPackage, installation)
	info, imageImports.consensus = imageEntryTypes(fset, "github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/consensus", imageImports, true, files...)
	var entries []types.Object
	for _, name := range slices.Sorted(maps.Keys(imageDormantFiles)) {
		if imageCallers[name].name != "" {
			entries = append(entries, imageCompleteLawCallerCensus(t, fset, files, info, imageImports.consensus, native, name))
			continue
		}
		entries = append(entries, imageEntryDormantCensus(t, fset, files, info, imageImports.consensus, name))
	}
	for _, parsed := range scans {
		uses, _ := imageEntryTypes(fset, parsed[0].Name.Name, imageImports, true, parsed...)
		for _, obj := range entries {
			imageEntryExternalCensus(t, fset, parsed, uses, obj)
		}
	}
	const history = "consensus/image_complete_history_mdbx_cgo.go: func (in *ImageCompletePlanInputV1) CheckHistoryMDBX(ctx context.Context) (ImageCompleteHistoryCoverageV1, *ImageCompleteHistoryFailureV1, error) {"
	const checked = "consensus/image_complete_publish_mdbx_cgo.go: imageCompletePublisher.checkHistory: call/1 CheckHistoryMDBX"
	for root, want := range map[string][]string{"..": {history, checked}, "../../../conformance": nil} {
		found, files, err := imageSelectorNames(os.DirFS(root), "CheckHistoryMDBX", "")
		logicalMDBXAssert(t, err == nil && files > 0 && slices.Equal(found, want), "history check in %d files of %s: %q, %v", files, root, found, err)
	}
	found, _, err := imageSelectorNames(fstest.MapFS{
		"node/consume.go":                {Data: []byte("package node; const text = \"p.CheckHistoryMDBX()\"; type view interface{ CheckHistoryMDBX() }; func consume(p view) { p.CheckHistoryMDBX(); _ = slot.Load().CheckHistoryMDBX }")},
		"node/testdata/input_windows.go": {Data: []byte("//go:build windows\n\npackage node; var keep = (*other). // not CheckHistoryMDBX here\nCheckHistoryMDBX; func (*other) CheckHistoryMDBX() {}")},
	}, "CheckHistoryMDBX", "")
	logicalMDBXAssert(t, err == nil && slices.Equal(found, []string{"node/consume.go: consume: call/0 CheckHistoryMDBX", "node/consume.go: consume: value CheckHistoryMDBX", "node/testdata/input_windows.go: package: value CheckHistoryMDBX", "node/testdata/input_windows.go: func (*other) CheckHistoryMDBX() {}"}), "planted history checks: %q, %v", found, err)
	for _, root := range []fs.FS{os.DirFS("missing"), fstest.MapFS{"bad.go": {Data: []byte("package")}}, fstest.MapFS{"link": {Data: []byte("."), Mode: fs.ModeSymlink}}} {
		_, _, err = imageSelectorNames(root, "CheckHistoryMDBX", "")
		logicalMDBXAssert(t, err != nil, "%v is read without an error", root)
	}
	checkImageHistoryPlants(t, checked)
	checkImageUpdateCensus(t)
	checkImageAccountCensus(t, fset, files, info, native)
}

// checkImageHistoryPlants compares the entry of the one direct call in its method, under other names of its variables too, with those of other uses of the
// name.
func checkImageHistoryPlants(t *testing.T, checked string) {
	t.Helper()
	const method = "package consensus\ntype imageCompletePublisher struct{}\nfunc (p *imageCompletePublisher) checkHistory() { "
	for _, plant := range []struct{ name, file, src, want string }{
		{"direct", "image_complete_publish_mdbx_cgo.go", method + "p.facts.input.CheckHistoryMDBX(p.ctx) }", ""},
		{"renamed_receiver", "image_complete_publish_mdbx_cgo.go", "package consensus\nfunc (q *imageCompletePublisher) checkHistory() { q.facts.input.CheckHistoryMDBX(q.ctx) }", ""},
		{"named_input", "image_complete_publish_mdbx_cgo.go", method + "in := p.facts.input; in.CheckHistoryMDBX(p.ctx) }", ""},
		{"method_value", "image_complete_publish_mdbx_cgo.go", method + "f := p.facts.input.CheckHistoryMDBX; f(p.ctx) }", "imageCompletePublisher.checkHistory: value CheckHistoryMDBX"},
		{"method_expression", "image_complete_publish_mdbx_cgo.go", method + "(*ImageCompletePlanInputV1).CheckHistoryMDBX(p.facts.input, p.ctx) }", "imageCompletePublisher.checkHistory: call/2 CheckHistoryMDBX"},
		{"go", "image_complete_publish_mdbx_cgo.go", method + "go p.facts.input.CheckHistoryMDBX(p.ctx) }", "imageCompletePublisher.checkHistory: value CheckHistoryMDBX"},
		{"defer", "image_complete_publish_mdbx_cgo.go", method + "defer p.facts.input.CheckHistoryMDBX(p.ctx) }", "imageCompletePublisher.checkHistory: value CheckHistoryMDBX"},
		{"stored_literal", "image_complete_publish_mdbx_cgo.go", method + "f := func() { p.facts.input.CheckHistoryMDBX(p.ctx) }; f() }", "imageCompletePublisher.checkHistory: value CheckHistoryMDBX"},
		{"called_literal", "image_complete_publish_mdbx_cgo.go", method + "func() { p.facts.input.CheckHistoryMDBX(p.ctx) }() }", "imageCompletePublisher.checkHistory: value CheckHistoryMDBX"},
		{"parenthesized", "image_complete_publish_mdbx_cgo.go", method + "(p.facts.input.CheckHistoryMDBX)(p.ctx) }", "imageCompletePublisher.checkHistory: value CheckHistoryMDBX"},
		{"for_loop", "image_complete_publish_mdbx_cgo.go", method + "for { p.facts.input.CheckHistoryMDBX(p.ctx) } }", "imageCompletePublisher.checkHistory: value CheckHistoryMDBX"},
		{"range_loop", "image_complete_publish_mdbx_cgo.go", method + "for range 2 { p.facts.input.CheckHistoryMDBX(p.ctx) } }", "imageCompletePublisher.checkHistory: value CheckHistoryMDBX"},
		{"range_operand", "image_complete_publish_mdbx_cgo.go", method + "for range p.facts.input.CheckHistoryMDBX(p.ctx) {} }", "imageCompletePublisher.checkHistory: value CheckHistoryMDBX"},
		{"loop_start", "image_complete_publish_mdbx_cgo.go", method + "for p.facts.input.CheckHistoryMDBX(p.ctx); ; {} }", "imageCompletePublisher.checkHistory: value CheckHistoryMDBX"},
		{"backward_goto", "image_complete_publish_mdbx_cgo.go", method + "again: p.facts.input.CheckHistoryMDBX(p.ctx); goto again }", "imageCompletePublisher.checkHistory: value CheckHistoryMDBX"},
		{"goto_beside", "image_complete_publish_mdbx_cgo.go", method + "p.facts.input.CheckHistoryMDBX(p.ctx); goto done; done: }", "imageCompletePublisher.checkHistory: value CheckHistoryMDBX"},
		{"in_steps", "image_complete_publish_mdbx_cgo.go", method + "imageHistorySteps(func() error { p.facts.input.CheckHistoryMDBX(p.ctx); return nil }) }", ""},
		{"in_reservation", "image_complete_publish_mdbx_cgo.go", method + "p.account.WithReservation(1, func() error { p.facts.input.CheckHistoryMDBX(p.ctx); return nil }) }", ""},
		{"in_growing_reservation", "image_complete_publish_mdbx_cgo.go", method + "p.account.WithGrowingReservationV1(func(func(uint64) error) error { p.facts.input.CheckHistoryMDBX(p.ctx); return nil }) }", ""},
		{"in_update", "image_complete_publish_mdbx_cgo.go", method + "p.store.UpdateImageV1(p.account, func(*mdbx.Reader) (int, error) { p.facts.input.CheckHistoryMDBX(p.ctx); return 0, nil }) }", ""},
		{"in_other_call", "image_complete_publish_mdbx_cgo.go", method + "keep(func() error { p.facts.input.CheckHistoryMDBX(p.ctx); return nil }) }", "imageCompletePublisher.checkHistory: value CheckHistoryMDBX"},
		{"in_method_named_steps", "image_complete_publish_mdbx_cgo.go", method + "p.imageHistorySteps(func() error { p.facts.input.CheckHistoryMDBX(p.ctx); return nil }) }", "imageCompletePublisher.checkHistory: value CheckHistoryMDBX"},
		{"go_reservation", "image_complete_publish_mdbx_cgo.go", method + "go p.account.WithReservation(1, func() error { p.facts.input.CheckHistoryMDBX(p.ctx); return nil }) }", "imageCompletePublisher.checkHistory: value CheckHistoryMDBX"},
		{"reservation_in_a_loop", "image_complete_publish_mdbx_cgo.go", method + "for { p.account.WithReservation(1, func() error { p.facts.input.CheckHistoryMDBX(p.ctx); return nil }) } }", "imageCompletePublisher.checkHistory: value CheckHistoryMDBX"},
		{"other_method", "image_complete_publish_mdbx_cgo.go", "package consensus\nfunc (p *imageCompletePublisher) plan() { p.facts.input.CheckHistoryMDBX(p.ctx) }", "imageCompletePublisher.plan: call/1 CheckHistoryMDBX"},
		{"function", "image_complete_publish_mdbx_cgo.go", "package consensus\nfunc checkHistory(p *imageCompletePublisher) { p.facts.input.CheckHistoryMDBX(p.ctx) }", "checkHistory: call/1 CheckHistoryMDBX"},
		{"other_file", "other.go", method + "p.facts.input.CheckHistoryMDBX(p.ctx) }", "imageCompletePublisher.checkHistory: call/1 CheckHistoryMDBX"},
	} {
		want := "consensus/" + plant.file + ": " + plant.want
		if plant.want == "" {
			want = checked
		}
		found, _, err := imageSelectorNames(fstest.MapFS{"consensus/" + plant.file: {Data: []byte(plant.src)}}, "CheckHistoryMDBX", "")
		logicalMDBXAssert(t, err == nil && slices.Equal(found, []string{want}) && (plant.want == "") == (want == checked), "planted %s: %q, %v, want %q", plant.name, found, err, want)
	}
	found, _, err := imageSelectorNames(fstest.MapFS{"consensus/image_complete_publish_mdbx_cgo.go": {Data: []byte(method + "p.facts.input.CheckHistoryMDBX(p.ctx); p.other.CheckHistoryMDBX(p.ctx) }")}}, "CheckHistoryMDBX", "")
	logicalMDBXAssert(t, err == nil && slices.Equal(found, []string{checked, checked}), "planted second selector: %q, %v", found, err)
}

// checkImageUpdateCensus requires that the publisher names UpdateImageV1 once, as a call that the callback of its one WithGrowingReservationV1 makes directly
// and at most once, and compares that entry with those of other uses.
func checkImageUpdateCensus(t *testing.T) {
	t.Helper()
	const file, scope, update = "consensus/image_complete_publish_mdbx_cgo.go", "PublishImageCompleteV1: call/1 WithGrowingReservationV1", "PublishImageCompleteV1: in WithGrowingReservationV1: call/2 UpdateImageV1"
	const open, call = "account.WithGrowingReservationV1(func(grow func(uint64) error) error { ", "store.UpdateImageV1(account, plan); "
	const looped = "PublishImageCompleteV1: in WithGrowingReservationV1: value UpdateImageV1"
	source, err := os.ReadFile("../" + file)
	logicalMDBXAssert(t, err == nil, "read the publisher: %v", err)
	entry := func(body string) string { return "package consensus\nfunc PublishImageCompleteV1() { " + body + " }" }
	for _, tc := range []struct {
		name, src, scope string
		updates          []string
	}{
		{"source", string(source), scope, []string{update}},
		{"other_names", entry("lane.WithGrowingReservationV1(func(more func(uint64) error) error { tree.UpdateImageV1(lane, plan); return nil })"), scope, []string{update}},
		{"second_selector", entry(open + call + "other.UpdateImageV1(account, plan); return nil })"), scope, []string{update, update}},
		{"method_expression", entry(open + "(*mdbx.Store).UpdateImageV1(store, account, plan); return nil })"), scope, []string{"PublishImageCompleteV1: in WithGrowingReservationV1: call/3 UpdateImageV1"}},
		{"second_call", entry(open + call + call + "return nil })"), scope, []string{update, update}},
		{"loop", entry(open + "for { " + call + "} })"), scope, []string{looped}},
		{"range", entry(open + "for range 2 { " + call + "}; return nil })"), scope, []string{looped}},
		{"scope_in_a_loop", entry("for { " + open + call + "return nil }) }"), "PublishImageCompleteV1: value WithGrowingReservationV1", []string{looped}},
		{"goto", entry(open + "again: grow(0); " + call + "goto again })"), "PublishImageCompleteV1: value WithGrowingReservationV1", []string{looped}},
		{"method_value", entry(open + "update := store.UpdateImageV1; update(account, plan); return nil })"), scope, []string{looped}},
		{"go", entry(open + "go " + call + "return nil })"), scope, []string{looped}},
		{"defer", entry(open + "defer " + call + "return nil })"), scope, []string{looped}},
		{"stored_literal", entry(open + "again := func() { " + call + "}; again(); return nil })"), scope, []string{looped}},
		{"steps_in_the_scope", entry(open + "return imageHistorySteps(func() error { " + call + "return nil }) })"), scope, []string{looped}},
		{"scope_in_steps", entry("imageHistorySteps(func() error { " + open + call + "return nil }); return nil })"), scope, []string{looped}},
		{"outside", entry(open + "return nil }); " + call), scope, []string{"PublishImageCompleteV1: call/2 UpdateImageV1"}},
		{"other_function", entry(open+"return nil })") + "\nfunc publish() { " + call + "}", scope, []string{"publish: call/2 UpdateImageV1"}},
	} {
		root := fstest.MapFS{file: {Data: []byte(tc.src)}}
		scopes, _, scopeErr := imageSelectorNames(root, "WithGrowingReservationV1", "")
		updates, _, updateErr := imageSelectorNames(root, "UpdateImageV1", "WithGrowingReservationV1")
		for i := range tc.updates {
			tc.updates[i] = file + ": " + tc.updates[i]
		}
		logicalMDBXAssert(t, scopeErr == nil && slices.Equal(scopes, []string{file + ": " + tc.scope}), "%s: scopes of the native update: %q, %v", tc.name, scopes, scopeErr)
		logicalMDBXAssert(t, updateErr == nil && slices.Equal(updates, tc.updates), "%s: native updates: %q, %v, want %q", tc.name, updates, updateErr, tc.updates)
	}
}

// checkImageAccountCensus requires that the publisher reaches operation accounts by names and fields of the pointer type alone. It plants
// methods of a value and of a copy, addresses, a new pointer, and calls that return one alone or in a result list.
func checkImageAccountCensus(t *testing.T, fset *token.FileSet, files []*ast.File, info *types.Info, native *types.Package) {
	t.Helper()
	const publisher = "image_complete_publish_mdbx_cgo.go"
	at := slices.IndexFunc(files, func(file *ast.File) bool { return filepath.Base(fset.Position(file.Pos()).Filename) == publisher })
	logicalMDBXAssert(t, at >= 0, "%s is not scanned", publisher)
	copies, held := imageAccountCopies(files[at], info, native)
	logicalMDBXAssert(t, len(copies) == 0 && held > 0, "account copies of the publisher: %q beside %d pointers", copies, held)
	const head = "package consensus\nimport \"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx\"\ntype input struct{ Account *mdbx.OperationAccount }\n" +
		"type publisher struct{ start mdbx.OperationAccount; in *input; store *mdbx.Store }\nfunc clone[T any](value *T) *T { return new(*value) }\n" +
		"func cloned[T any](value *T) (*T, bool) { return new(*value), true }\n" +
		"func check(account *mdbx.OperationAccount, start mdbx.OperationAccount) bool { return *account == start }\nfunc walk(*mdbx.OperationAccount) {}\n" +
		"func (p *publisher) run(in *input) { "
	for _, plant := range []struct{ name, body, want string }{
		{"pointer", "start, account := *in.Account, in.Account; if in.Account != nil && check(account, start) { _ = account.WithGrowingReservationV1(func(func(uint64) error) error { " +
			"_, _, _, _ = p.store.UpdateImageV1(account, nil); return p.in.Account.WithReservation(1, nil) }) }; walk(p.in.Account)", ""},
		{"method_of_a_value", "_ = p.start.WithReservation(1, nil)", "p.start.WithReservation"},
		{"method_without_a_type", "_ = p.start.WithPhaseReservationV1(1, 1, nil)", "p.start.WithPhaseReservationV1"},
		{"method_value_of_a_copy", "copied := *in.Account; hold := copied.WithGrowingReservationV1; _ = hold(nil)", "copied.WithGrowingReservationV1"},
		{"promoted_method", "copied := struct{ mdbx.OperationAccount }{p.start}; _ = copied.WithReservation(1, nil)", "copied.WithReservation"},
		{"promoted_method_without_a_type", "copied := struct{ mdbx.OperationAccount }{p.start}; _ = copied.WithPhaseReservationV1(1, 1, nil)", "copied.WithPhaseReservationV1"},
		{"address_of_a_field", "walk(&p.start)", "&p.start"},
		{"address_of_a_copy", "copied := *in.Account; _, _, _, _ = p.store.UpdateImageV1(&copied, nil)", "&copied"},
		{"new_pointer", "walk(new(*in.Account))", "new(*in.Account)"},
		{"cloned_pointer", "in.Account = clone(in.Account)", "clone(in.Account)"},
		{"result_list", "account, _ := cloned(in.Account); walk(account)", "cloned(in.Account)"},
	} {
		file, err := parser.ParseFile(fset, "planted_"+plant.name+".go", head+plant.body+" }", 0)
		logicalMDBXAssert(t, err == nil, "%s parse: %v", plant.name, err)
		planted, _ := imageEntryTypes(fset, "consensus", logicalMDBXStubImporter{native: native}, true, file)
		copies, held = imageAccountCopies(file, planted, native)
		logicalMDBXAssert(t, strings.Join(copies, "|") == plant.want && (plant.want != "" || held > 0), "planted %s: %q beside %d pointers, want %q", plant.name, copies, held, plant.want)
	}
}

// imageAccountCopies returns the expressions of file that give the pointer of an operation account other than by a name or a field, such as an address or a
// call, also in a result list, and the selectors of its methods on anything but that pointer. held counts the names and fields of the pointer type. It does
// not see what a function of another file does with an account value, a pointer inside another type or under a type parameter, which account a name or a field
// points to, or reflection.
func imageAccountCopies(file *ast.File, info *types.Info, native *types.Package) (copies []string, held int) {
	account := native.Scope().Lookup("OperationAccount").Type()
	gives := func(result *types.Var) bool { return types.Identical(result.Type(), types.NewPointer(account)) }
	for node := range ast.Preorder(file) {
		expr, _ := node.(ast.Expr)
		selector, selects := expr.(*ast.SelectorExpr)
		_, names := expr.(*ast.Ident)
		value := info.Types[expr]
		results, listed := value.Type.(*types.Tuple)
		if !listed {
			results = types.NewTuple(types.NewVar(token.NoPos, nil, "", value.Type))
		}
		switch pointer := value.IsValue() && slices.ContainsFunc(slices.Collect(results.Variables()), gives); {
		case selects && imageAccountMethodOfCopy(selector, info, account), pointer && !selects && !names:
			copies = append(copies, types.ExprString(expr))
		case pointer:
			held++
		}
	}
	return copies, held
}

// imageAccountMethodOfCopy reports whether selector selects a method of the account on another type than its pointer. A name that info does not know counts
// as one where that type carries WithReservation of the account, so a type that hides this method hides an unknown one too.
func imageAccountMethodOfCopy(selector *ast.SelectorExpr, info *types.Info, account types.Type) bool {
	on, name, pointer := info.TypeOf(selector.X), selector.Sel.Name, types.NewPointer(account)
	if info.Uses[selector.Sel] == nil {
		name = "WithReservation"
	}
	if on == nil || types.Identical(on, pointer) {
		return false
	}
	selected, _, _ := types.LookupFieldOrMethod(on, true, nil, name)
	method, ok := selected.(*types.Func)
	return ok && types.Identical(method.Signature().Recv().Type(), pointer)
}

// imageSelectorNames lists every selector name, whatever its type, and the first line of every function of that name in the Go files of root that are no
// tests, for all platforms. A selector lists with its enclosing declaration and as a call only when that declaration makes it directly and counts as running
// it once, also in the callback of a call named scope or, without a scope, in one of a call of imageSyncCalls. A call lists with the number of its arguments,
// which a method expression raises by its receiver, and no entry names the receiver of a selector. It cannot see reflection, go:linkname, or an
// outside package that calls through an interface of its own.
func imageSelectorNames(root fs.FS, name, scope string) (names []string, files int, err error) {
	err = fs.WalkDir(root, ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || entry.Type().IsRegular() && (!strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go")) {
			return err
		}
		text, readErr := fs.ReadFile(root, path) // fails for a link to a directory, which the walk does not follow
		file, parseErr := parser.ParseFile(token.NewFileSet(), path, text, parser.SkipObjectResolution)
		parents := imageCompleteLawParents(file)
		for node := range ast.Preorder(file) {
			if use, ok := node.(*ast.SelectorExpr); ok && use.Sel.Name == name {
				names = append(names, path+": "+imageSelectorUse(use, parents, scope)+" "+name)
			}
			if decl, ok := node.(*ast.FuncDecl); ok && decl.Name.Name == name {
				line, _, _ := strings.Cut(string(text[decl.Pos()-file.FileStart:]), "\n")
				names = append(names, path+": "+line)
			}
		}
		files++
		return errors.Join(readErr, parseErr)
	})
	return names, files, err
}

// imageSelectorUse names the declaration around use, the call named scope whose callback holds it, if there is one, and its form.
func imageSelectorUse(use *ast.SelectorExpr, parents map[ast.Node]ast.Node, scope string) string {
	form, within := "value", ""
	if call, ok := parents[use].(*ast.CallExpr); ok && call.Fun == use {
		form = fmt.Sprintf("call/%d", len(call.Args))
	}
	for n := parents[use]; n != nil; n = parents[n] {
		if outer := imageScopeCall(n, parents, scope); outer != "" {
			within = "in " + outer + ": "
		} else if !imageRunsOnce(n, parents, scope) {
			form = "value"
		}
		if fn, ok := n.(*ast.FuncDecl); ok {
			return strings.TrimPrefix(imageReceiver(fn)+"."+fn.Name.Name, ".") + ": " + within + form
		}
	}
	return "package: " + within + form
}

// imageScopeCall returns scope when the function literal n is passed to a selector of that name, or nothing.
func imageScopeCall(n ast.Node, parents map[ast.Node]ast.Node, scope string) string {
	call, ok := parents[n].(*ast.CallExpr)
	if _, literal := n.(*ast.FuncLit); !ok || !literal {
		return ""
	}
	if callee, ok := call.Fun.(*ast.SelectorExpr); ok && callee.Sel.Name == scope {
		return scope
	}
	return ""
}

// imageRunsOnce reports whether n counts as running what it encloses synchronously and at most once. A go or defer statement does not, nor does what
// imageRepeats names, nor a function literal, except one that a call of imageSyncCalls takes where no scope is named.
func imageRunsOnce(n ast.Node, parents map[ast.Node]ast.Node, scope string) bool {
	return !imageRepeats(n) && (scope == "" && imageSyncLiteral(n, parents) || imageCompleteLawSyncNode(n, parents, nil, nil))
}

// imageSyncCalls names the merged calls that run the function literal passed to them once and before they return, each method with its receiver.
var imageSyncCalls = map[string]string{
	"imageHistorySteps": "", "WithReservation": "OperationAccount", "WithGrowingReservationV1": "OperationAccount", "UpdateImageV1": "Store",
}

// imageSyncLiteral reports whether n is a function literal passed to a callee that has the name and the form of one of imageSyncCalls.
func imageSyncLiteral(n ast.Node, parents map[ast.Node]ast.Node) bool {
	call, ok := parents[n].(*ast.CallExpr)
	if _, literal := n.(*ast.FuncLit); !ok || !literal {
		return false
	}
	switch callee := call.Fun.(type) {
	case *ast.Ident:
		receiver, named := imageSyncCalls[callee.Name]
		return named && receiver == ""
	case *ast.SelectorExpr:
		return imageSyncCalls[callee.Sel.Name] != ""
	}
	return false
}

// imageSyncObjects returns the objects of imageSyncCalls that pkg and native declare.
func imageSyncObjects(pkg, native *types.Package) map[types.Object]bool {
	objects := map[types.Object]bool{}
	for name, receiver := range imageSyncCalls {
		if receiver != "" {
			owner := types.NewPointer(native.Scope().Lookup(receiver).Type())
			if method := types.NewMethodSet(owner).Lookup(native, name); method != nil {
				objects[method.Obj()] = true
			}
		} else if fn, ok := pkg.Scope().Lookup(name).(*types.Func); ok {
			objects[fn] = true
		}
	}
	return objects
}

// imageRepeats reports whether n counts as repeating what it encloses: a loop, its head included, or a declaration with a goto, wherever that leads.
func imageRepeats(n ast.Node) bool {
	switch n := n.(type) {
	case *ast.ForStmt, *ast.RangeStmt:
		return true
	case *ast.FuncDecl:
		for node := range ast.Preorder(n) {
			if jump, ok := node.(*ast.BranchStmt); ok && jump.Tok == token.GOTO {
				return true
			}
		}
	}
	return false
}

// imageReceiver returns the type name of the receiver of fn, or nothing for a function.
func imageReceiver(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) != 1 {
		return ""
	}
	return strings.TrimPrefix(types.ExprString(fn.Recv.List[0].Type), "*")
}

func imageEntryIntraCensusScan(fset *token.FileSet, files []*ast.File, info *types.Info, obj types.Object) (token.Pos, int, bool) {
	defs := 0
	for _, file := range files {
		skip := map[*ast.Ident]bool{}
		for node := range ast.Preorder(file) {
			imageEntryMarkNonDotRef(node, skip, info)
			id, ok := node.(*ast.Ident)
			if !ok {
				continue
			}
			if obj != nil && info.Defs[id] == obj {
				defs++
				if filepath.Base(fset.Position(file.Pos()).Filename) != imageDormantFiles[obj.Name()] {
					return id.Pos(), defs, true
				}
			} else if (obj != nil && info.Uses[id] == obj) || (!skip[id] && imageEntryUnresolvedIdent(id, info) && !imageEntryLocal(file, id, info)) {
				return id.Pos(), defs, true
			}
		}
	}
	return token.NoPos, defs, false
}

var imageDormantFiles = map[string]string{
	"EnterImageMDBX":               "image_entry_mdbx_cgo.go",
	"AppendImageChunkMDBX":         "image_chunk_mdbx_cgo.go",
	"AppendVerifiedImageChunkMDBX": "image_chunk_mdbx_cgo.go",
	"WalkImageSeedsMDBX":           "image_seed_walk_mdbx_cgo.go",
	"DeriveImageCompleteV1":        "image_complete_law.go",
	"PlanImageCompleteMDBX":        "image_complete_mdbx_cgo.go",
	"PublishImageCompleteV1":       "image_complete_publish_mdbx_cgo.go",
}

// imageCaller is the function, or the method of recv, that makes the only direct call. It counts as making it once, see imageRepeats.
type imageCaller struct{ file, recv, name string }

var imageCallers = map[string]imageCaller{
	"DeriveImageCompleteV1": {"image_complete_mdbx_cgo.go", "", "PlanImageCompleteMDBX"},
	"PlanImageCompleteMDBX": {"image_complete_publish_mdbx_cgo.go", "imageCompletePublisher", "plan"},
	"WalkImageSeedsMDBX":    {"image_complete_publish_mdbx_cgo.go", "imageCompletePublisher", "walkSeeds"},
}

func imageCompleteLawParents(file *ast.File) map[ast.Node]ast.Node {
	parents := map[ast.Node]ast.Node{}
	var stack []ast.Node
	ast.Inspect(file, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		if len(stack) != 0 {
			parents[n] = stack[len(stack)-1]
		}
		stack = append(stack, n)
		return true
	})
	return parents
}

type imageCompleteLawScan struct {
	fset         *token.FileSet
	info         *types.Info
	obj          types.Object
	name         string // of obj
	syncWrappers map[types.Object]bool
}

func imageCompleteLawCallObj(fun ast.Expr, info *types.Info) types.Object {
	if info == nil {
		return nil
	}
	switch expr := fun.(type) {
	case *ast.Ident:
		return info.Uses[expr]
	case *ast.SelectorExpr:
		return info.Uses[expr.Sel]
	}
	return nil
}

func imageCompleteLawSyncLit(fnLit *ast.FuncLit, parents map[ast.Node]ast.Node, info *types.Info, syncWrappers map[types.Object]bool) bool {
	outer, ok := parents[fnLit].(*ast.CallExpr)
	if !ok || info == nil || info.Types[outer.Fun].IsType() {
		return false
	}
	if outer.Fun != fnLit && !syncWrappers[imageCompleteLawCallObj(outer.Fun, info)] {
		return false
	}
	_, isGo := parents[outer].(*ast.GoStmt)
	_, isDefer := parents[outer].(*ast.DeferStmt)
	return !isGo && !isDefer
}

func imageCompleteLawSyncNode(n ast.Node, parents map[ast.Node]ast.Node, info *types.Info, syncWrappers map[types.Object]bool) bool {
	if fnLit, ok := n.(*ast.FuncLit); ok {
		return imageCompleteLawSyncLit(fnLit, parents, info, syncWrappers)
	}
	_, isGo := n.(*ast.GoStmt)
	_, isDefer := n.(*ast.DeferStmt)
	return !isGo && !isDefer
}

// insideCaller reports whether node lies in the registered caller, and whether its declaration counts as running it synchronously and at most once. What
// imageRepeats names counts as repeated.
func (s imageCompleteLawScan) insideCaller(file *ast.File, node ast.Node, parents map[ast.Node]ast.Node) (bool, bool) {
	caller := imageCallers[s.name]
	if filepath.Base(s.fset.Position(file.Pos()).Filename) != caller.file {
		return false, false
	}
	once := true
	for n := parents[node]; n != nil; n = parents[n] {
		once = once && !imageRepeats(n) && imageCompleteLawSyncNode(n, parents, s.info, s.syncWrappers)
		if fn, ok := n.(*ast.FuncDecl); ok {
			return fn.Name.Name == caller.name && imageReceiver(fn) == caller.recv, once
		}
	}
	return false, false
}

func (s imageCompleteLawScan) permittedCall(file *ast.File, id *ast.Ident, parents map[ast.Node]ast.Node) bool {
	call, ok := parents[id].(*ast.CallExpr)
	if !ok || call.Fun != id {
		return false
	}
	inCaller, once := s.insideCaller(file, call, parents)
	return inCaller && once
}

func imageCompleteLawField(obj types.Object) bool {
	v, ok := obj.(*types.Var)
	return ok && v.IsField()
}

func (s imageCompleteLawScan) shadowOrUnresolved(file *ast.File, id *ast.Ident, skip map[*ast.Ident]bool, parents map[ast.Node]ast.Node) bool {
	if def := s.info.Defs[id]; def != nil {
		inCaller, _ := s.insideCaller(file, id, parents)
		return inCaller && !imageCompleteLawField(def)
	}
	if use := s.info.Uses[id]; use != nil {
		inCaller, _ := s.insideCaller(file, id, parents)
		_, isVar := use.(*types.Var)
		return inCaller && isVar && !imageCompleteLawField(use)
	}
	return !skip[id] && !imageEntryLocal(file, id, s.info)
}

func (s imageCompleteLawScan) checkIdent(file *ast.File, id *ast.Ident, skip map[*ast.Ident]bool, parents map[ast.Node]ast.Node, defs, calls *int) bool {
	if s.obj != nil {
		if s.info.Defs[id] == s.obj {
			*defs++
			return filepath.Base(s.fset.Position(file.Pos()).Filename) != imageDormantFiles[s.obj.Name()]
		}
		if s.info.Uses[id] == s.obj {
			*calls++
			return !s.permittedCall(file, id, parents)
		}
	}
	return id.Name == s.name && s.shadowOrUnresolved(file, id, skip, parents)
}

func imageCompleteLawIntraScan(fset *token.FileSet, files []*ast.File, info *types.Info, obj types.Object, name string, syncWrappers map[types.Object]bool) (token.Pos, int, int, bool) {
	scan, defs, calls := imageCompleteLawScan{fset, info, obj, name, syncWrappers}, 0, 0
	for _, file := range files {
		skip, parents := map[*ast.Ident]bool{}, imageCompleteLawParents(file)
		for node := range ast.Preorder(file) {
			imageEntryMarkNonDotRef(node, skip, info)
			if id, ok := node.(*ast.Ident); ok && scan.checkIdent(file, id, skip, parents, &defs, &calls) {
				return id.Pos(), defs, calls, true
			}
		}
	}
	return token.NoPos, defs, calls, false
}

func imageCompleteLawSyncWrappers(t *testing.T, pkg, native *types.Package) map[types.Object]bool {
	t.Helper()
	wrappers, scope := imageSyncObjects(pkg, native), pkg.Scope().Lookup("imageHistoryScope")
	logicalMDBXAssert(t, len(wrappers) == len(imageSyncCalls) && scope != nil, "missing sync wrapper declarations")
	hold := types.NewMethodSet(types.NewPointer(scope.Type())).Lookup(pkg, "hold")
	logicalMDBXAssert(t, hold != nil, "missing (*imageHistoryScope).hold method")
	wrappers[hold.Obj()] = true
	return wrappers
}

func imageCompleteLawCallerCensus(t *testing.T, fset *token.FileSet, files []*ast.File, info *types.Info, pkg, native *types.Package, name string) types.Object {
	t.Helper()
	obj, fn := pkg.Scope().Lookup(name).(*types.Func)
	logicalMDBXAssert(t, fn && filepath.Base(fset.Position(obj.Pos()).Filename) == imageDormantFiles[name], "missing image declaration %s", name)
	pos, defs, calls, hit := imageCompleteLawIntraScan(fset, files, info, obj, name, imageCompleteLawSyncWrappers(t, pkg, native))
	logicalMDBXAssert(t, !hit, "%s disallowed non-test reference at %s", name, fset.Position(pos))
	logicalMDBXAssert(t, defs == 1 && calls == 1, "%s census defs=%d calls=%d, want 1 and 1", name, defs, calls)
	return obj
}

func imageEntryDormantCensus(t *testing.T, fset *token.FileSet, files []*ast.File, info *types.Info, pkg *types.Package, name string) types.Object {
	t.Helper()
	obj, fn := pkg.Scope().Lookup(name).(*types.Func)
	logicalMDBXAssert(t, fn && filepath.Base(fset.Position(obj.Pos()).Filename) == imageDormantFiles[name], "missing image declaration %s", name)
	pos, defs, hit := imageEntryIntraCensusScan(fset, files, info, obj)
	logicalMDBXAssert(t, !hit, "image entry non-test reference at %s", fset.Position(pos))
	logicalMDBXAssert(t, defs == 1, "image entry declaration count %d, want 1", defs)
	return obj
}

func imageEntryConsensusImports(file *ast.File) (map[string]bool, bool) {
	aliases, dot := map[string]bool{}, false
	for _, imp := range file.Imports {
		if strings.Trim(imp.Path.Value, "\"`") != "github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/consensus" {
			continue
		}
		switch {
		case imp.Name == nil:
			aliases["consensus"] = true
		case imp.Name.Name == ".":
			dot = true
		case imp.Name.Name != "_":
			aliases[imp.Name.Name] = true
		}
	}
	return aliases, dot
}

func imageEntryMarkIdents(skip map[*ast.Ident]bool, ids ...*ast.Ident) {
	for _, id := range ids {
		skip[id] = true
	}
}

func imageEntryMarkNonDotRef(node ast.Node, skip map[*ast.Ident]bool, info *types.Info) {
	switch n := node.(type) {
	case *ast.TypeSwitchStmt:
		if guard, ok := n.Assign.(*ast.AssignStmt); ok && guard.Tok == token.DEFINE && len(guard.Lhs) == 1 {
			if id, ok := guard.Lhs[0].(*ast.Ident); ok {
				skip[id] = true
			}
		}
	case *ast.SelectorExpr:
		skip[n.Sel] = true
	case *ast.Field:
		imageEntryMarkIdents(skip, n.Names...)
	case *ast.ValueSpec:
		imageEntryMarkIdents(skip, n.Names...)
	case *ast.TypeSpec:
		skip[n.Name] = true
	case *ast.FuncDecl:
		skip[n.Name] = true
	case *ast.CompositeLit:
		for _, elem := range n.Elts {
			if pair, ok := elem.(*ast.KeyValueExpr); ok {
				if id, bare := pair.Key.(*ast.Ident); bare && imageEntryUnresolvedIdent(id, info) {
					field, index, _ := types.LookupFieldOrMethod(cmp.Or(info.TypeOf(n), types.Type(types.Typ[types.Invalid])), false, nil, id.Name)
					v, ok := field.(*types.Var)
					skip[id] = ok && v.IsField() && len(index) == 1
				}
			}
		}
	}
}

func imageEntryLocal(file *ast.File, id *ast.Ident, info *types.Info) bool {
	scope := info.Scopes[file]
	if scope == nil || info.Uses[id] != nil {
		return false
	}
	found, _ := scope.Innermost(id.Pos()).LookupParent(id.Name, id.Pos())
	return found != nil && found != scope && found != scope.Parent() && found != types.Universe
}

func imageEntryUnresolvedIdent(id *ast.Ident, uses *types.Info) bool {
	return imageDormantFiles[id.Name] != "" && uses.Uses[id] == nil && uses.Defs[id] == nil
}

func imageEntryIsConsensusPkgUse(obj types.Object) bool {
	if obj == nil {
		return true
	}
	pkgName, ok := obj.(*types.PkgName)
	return ok && pkgName.Imported() != nil && pkgName.Imported().Path() == "github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/consensus"
}

func imageEntryExternalFileRef(file *ast.File, uses *types.Info, entryObj types.Object) (token.Pos, bool) {
	aliases, dot := imageEntryConsensusImports(file)
	skip := map[*ast.Ident]bool{}
	for node := range ast.Preorder(file) {
		imageEntryMarkNonDotRef(node, skip, uses)
		switch n := node.(type) {
		case *ast.Ident:
			if uses.Uses[n] == entryObj || (dot && !skip[n] && imageEntryUnresolvedIdent(n, uses) && !imageEntryLocal(file, n, uses)) {
				return n.Pos(), true
			}
		case *ast.SelectorExpr:
			id, ok := n.X.(*ast.Ident)
			if ok && aliases[id.Name] && imageEntryUnresolvedIdent(n.Sel, uses) && imageEntryIsConsensusPkgUse(uses.Uses[id]) && !imageEntryLocal(file, id, uses) {
				return n.Sel.Pos(), true
			}
		}
	}
	return token.NoPos, false
}

func imageEntryExternalCensus(t *testing.T, fset *token.FileSet, parsed []*ast.File, uses *types.Info, entryObj types.Object) {
	t.Helper()
	for _, file := range parsed {
		if pos, hit := imageEntryExternalFileRef(file, uses, entryObj); hit {
			t.Fatalf("image external reference at %s", fset.Position(pos))
		}
	}
}

func imageEntryTypes(fset *token.FileSet, name string, importer logicalMDBXStubImporter, resolve bool, files ...*ast.File) (*types.Info, *types.Package) {
	info := &types.Info{Scopes: map[ast.Node]*types.Scope{}, Types: map[ast.Expr]types.TypeAndValue{}}
	if resolve {
		info.Uses, info.Defs = map[*ast.Ident]types.Object{}, map[*ast.Ident]types.Object{}
	}
	checker := &types.Config{FakeImportC: true, DisableUnusedImportCheck: true, Error: func(error) {}, Importer: importer}
	pkg, _ := checker.Check(name, fset, files, info)
	return info, pkg
}

func imageEntryTestImports(t *testing.T, name string) logicalMDBXStubImporter {
	fset := token.NewFileSet()
	source, err := parser.ParseFile(fset, "other.go", "package other; type Metadata struct{ "+name+" int }; type Values map[any]int", 0)
	logicalMDBXAssert(t, err == nil, "import parse %v", err)
	_, pkg := imageEntryTypes(fset, "example.com/other", logicalMDBXStubImporter{}, true, source)
	return logicalMDBXStubImporter{local: map[string]*types.Package{pkg.Path(): pkg}}
}

func TestImageEntryExternalCensusFiltersUnrelatedNames(t *testing.T) {
	for _, name := range slices.Sorted(maps.Keys(imageDormantFiles)) {
		t.Run(name, func(t *testing.T) { checkImageExternalCensus(t, name) })
	}
}

func checkImageExternalCensus(t *testing.T, name string) {
	const cons = `"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/consensus"`
	imports, sentinelObj := imageEntryTestImports(t, name), types.NewVar(token.NoPos, nil, name, nil)
	cases := []struct {
		name      string
		src       string
		typeCheck bool
		resolve   bool
		wantHit   bool
	}{
		{"unrelated_struct_no_import", "package p\ntype reviewLocalNames struct{ EnterImageMDBX string }\n", false, false, false},
		{"unrelated_struct_with_import", "package p\nimport " + cons + "\ntype reviewLocalNames struct{ EnterImageMDBX string }\nvar _ = reviewLocalNames{EnterImageMDBX: \"ok\"}.EnterImageMDBX\n", false, false, false},
		{"unrelated_struct_with_dot_import", "package p\nimport . " + cons + "\ntype reviewLocalNames struct{ EnterImageMDBX string }\nvar _ = reviewLocalNames{EnterImageMDBX: \"ok\"}.EnterImageMDBX\n", false, false, false},
		{"direct_selector_unresolved", "package p\nimport " + cons + "\nvar _ = consensus.EnterImageMDBX\n", false, false, true},
		{"direct_selector_resolved", "package p\nimport " + cons + "\nvar _ = consensus.EnterImageMDBX\n", false, true, true},
		{"aliased_selector_unresolved", "package p\nimport c " + cons + "\nvar _ = c.EnterImageMDBX\n", false, false, true},
		{"aliased_selector_typechecked", "package p\nimport c " + cons + "\nvar _ = c.EnterImageMDBX\n", true, false, true},
		{"shadowed_alias_typechecked", "package p\nimport (\n\tc " + cons + "\n\t\"example.com/otherpkg\"\n)\nfunc f() { c := otherpkg.New(); _ = c.EnterImageMDBX }\n", true, false, false},
		{"dot_import_value_unresolved", "package p\nimport . " + cons + "\nvar _ = EnterImageMDBX\n", false, false, true},
		{"dot_map_key", "package p\nimport . " + cons + "\nfunc f(){ _ = map[any]int{EnterImageMDBX:1} }", false, false, true},
		{"dot_named_map_key", "package p\nimport . " + cons + "\ntype values map[any]int\nfunc f(){ _ = values{EnterImageMDBX:1} }", true, false, true},
		{"dot_local_map_key", "package p\nimport . " + cons + "\ntype values struct{ EnterImageMDBX int }\nfunc f(){ type values map[any]int; _ = values{EnterImageMDBX:1} }", false, false, true},
		{"dot_map_shadow", "package p\nimport . " + cons + "\nfunc f(){ EnterImageMDBX := 1; _ = map[any]int{EnterImageMDBX:1} }", true, false, false},
		{"dot_header_shadow", "package p\nimport . " + cons + "\nimport \"net/http\"\nfunc f(){ EnterImageMDBX := \"X-Key\"; _ = http.Header{EnterImageMDBX: []string{\"v\"}} }", true, false, false},
		{"dot_Metadata", "package p\nimport . " + cons + "\nimport \"example.com/other\"\nvar _=other.Metadata{EnterImageMDBX:1}", true, false, false},
		{"dot_Values", "package p\nimport . " + cons + "\nimport \"example.com/other\"\nvar _=other.Values{EnterImageMDBX:1}", true, false, true},
		{"dot_Missing", "package p\nimport . " + cons + "\nimport \"example.com/other\"\nvar _=other.Missing{EnterImageMDBX:1}", true, false, true},
		{"dot_nested_Metadata", "package p\nimport . " + cons + "\nimport \"example.com/other\"\nvar _=[]other.Metadata{{EnterImageMDBX:1}}", true, false, false},
		{"dot_nested_Values", "package p\nimport . " + cons + "\nimport \"example.com/other\"\nvar _=[]other.Values{{EnterImageMDBX:1}}", true, false, true},
		{"dot_nested_Missing", "package p\nimport . " + cons + "\nimport \"example.com/other\"\nvar _=[]other.Missing{{EnterImageMDBX:1}}", true, false, true},
		{"dot_alias_Metadata", "package p\nimport . " + cons + "\nimport \"example.com/other\"\ntype Local = other.Metadata\nvar _=Local{EnterImageMDBX:1}", true, false, false},
		{"dot_alias_Values", "package p\nimport . " + cons + "\nimport \"example.com/other\"\ntype Local = other.Values\nvar _=Local{EnterImageMDBX:1}", true, false, true},
		{"dot_alias_Missing", "package p\nimport . " + cons + "\nimport \"example.com/other\"\ntype Local = other.Missing\nvar _=Local{EnterImageMDBX:1}", true, false, true},
		{"dot_header", "package p\nimport . " + cons + "\nimport \"net/http\"\nfunc f(){ _ = http.Header{EnterImageMDBX: []string{\"v\"}} }", true, false, true},
		{"alias_header_shadow", "package p\nimport c " + cons + "\nimport \"net/http\"\nfunc f(){ c := struct{ EnterImageMDBX string }{}; _ = http.Header{c.EnterImageMDBX: []string{\"v\"}} }", true, false, false},
		{"alias_header", "package p\nimport c " + cons + "\nimport \"net/http\"\nfunc f(){ _ = http.Header{c.EnterImageMDBX: []string{\"v\"}} }", true, false, true},
		{"dot_local", "package p\nimport . " + cons + "\nfunc f(x any){ switch EnterImageMDBX := x.(type) {} }", false, false, false},
		{"dot_rhs", "package p\nimport . " + cons + "\nfunc f(){ switch EnterImageMDBX := any(EnterImageMDBX).(type) {} }", false, false, true},
		{"dot_rhs_call", "package p\nimport . " + cons + "\nfunc f(){ switch x := any(EnterImageMDBX()).(type) {} }", false, false, true},
		{"dot_case", "package p\nimport . " + cons + "\nfunc f(x any){ switch x.(type) {case int: _ = EnterImageMDBX} }", false, false, true},
		{"dot_case_call", "package p\nimport . " + cons + "\nfunc f(x any){ switch v := x.(type) {case int: EnterImageMDBX()} }", false, false, true},
	}
	for _, tc := range cases {
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, tc.name+".go", strings.ReplaceAll(tc.src, "EnterImageMDBX", name), 0)
		logicalMDBXAssert(t, err == nil, "%s parse: %v", tc.name, err)
		uses, _ := imageEntryTypes(fset, "p", imports, tc.typeCheck, file)
		if tc.resolve {
			uses.Uses = map[*ast.Ident]types.Object{}
			ast.Inspect(file, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok && id.Name == name {
					uses.Uses[id] = sentinelObj
				}
				return true
			})
		}
		_, hit := imageEntryExternalFileRef(file, uses, sentinelObj)
		logicalMDBXAssert(t, hit == tc.wantHit, "%s hit=%v want=%v", tc.name, hit, tc.wantHit)
	}
}

func TestImageEntryIntraCensusFiltersUnrelatedNames(t *testing.T) {
	for _, name := range slices.Sorted(maps.Keys(imageDormantFiles)) {
		t.Run(name, func(t *testing.T) { checkImageIntraCensus(t, name) })
	}
	t.Run("DeriveImageCompleteV1_planner_caller", func(t *testing.T) {
		checkImageCompleteLawCallerCensusCases(t, "DeriveImageCompleteV1", imageCompleteLawCensusCases)
	})
	for _, name := range []string{"PlanImageCompleteMDBX", "WalkImageSeedsMDBX"} {
		t.Run(name+"_publisher_caller", func(t *testing.T) { checkImageCompleteLawCallerCensusCases(t, name, imagePublisherCensusCases(name)) })
	}
}

type imageCompleteLawCensusCase struct {
	name, file, src string
	check, wantHit  bool
	wantCalls       int
}

var imageCompleteLawCensusCases = []imageCompleteLawCensusCase{
	{"direct_in_plan", "image_complete_mdbx_cgo.go", "package consensus\nfunc PlanImageCompleteMDBX() { DeriveImageCompleteV1() }\n", true, false, 1},
	{"sync_closure_in_plan", "image_complete_mdbx_cgo.go", "package consensus\nfunc hold(fn func()) { fn() }\nfunc PlanImageCompleteMDBX() { hold(func() { DeriveImageCompleteV1() }) }\n", true, false, 1},
	{"nested_sync_closure_in_plan", "image_complete_mdbx_cgo.go", "package consensus\nfunc hold(fn func()) { fn() }\nfunc PlanImageCompleteMDBX() { hold(func() { hold(func() { DeriveImageCompleteV1() }) }) }\n", true, false, 1},
	{"method_sync_closure_in_plan", "image_complete_mdbx_cgo.go", "package consensus\ntype scope struct{}\nfunc (*scope) hold(fn func() error) error { return fn() }\ntype planner struct{ *scope }\nfunc PlanImageCompleteMDBX() { p := &planner{}; _ = p.hold(func() error { DeriveImageCompleteV1(); return nil }) }\n", true, false, 1},
	{"unrelated_field_with_plan_call", "image_complete_mdbx_cgo.go", "package consensus\ntype local struct{ DeriveImageCompleteV1 int }\nfunc PlanImageCompleteMDBX() { _ = local{DeriveImageCompleteV1: 1}.DeriveImageCompleteV1; DeriveImageCompleteV1() }\n", true, false, 1},
	{"local_struct_field_in_plan", "image_complete_mdbx_cgo.go", "package consensus\nfunc PlanImageCompleteMDBX() { type local struct{ DeriveImageCompleteV1 int }; _ = local{DeriveImageCompleteV1: 1}.DeriveImageCompleteV1; DeriveImageCompleteV1() }\n", true, false, 1},
	{"wrong_file", "other.go", "package consensus\nfunc PlanImageCompleteMDBX() { DeriveImageCompleteV1() }\n", true, true, 0},
	{"helper_in_plan_file", "image_complete_mdbx_cgo.go", "package consensus\nfunc helper() { DeriveImageCompleteV1() }\n", true, true, 0},
	{"method_named_plan", "image_complete_mdbx_cgo.go", "package consensus\ntype box struct{}\nfunc (box) PlanImageCompleteMDBX() { DeriveImageCompleteV1() }\n", true, true, 0},
	{"two_calls_in_plan", "image_complete_mdbx_cgo.go", "package consensus\nfunc PlanImageCompleteMDBX() { DeriveImageCompleteV1(); DeriveImageCompleteV1() }\n", true, false, 2},
	{"zero_calls_in_plan", "image_complete_mdbx_cgo.go", "package consensus\nfunc PlanImageCompleteMDBX() {}\n", true, false, 0},
	{"alias_in_plan", "image_complete_mdbx_cgo.go", "package consensus\nfunc PlanImageCompleteMDBX() { fn := DeriveImageCompleteV1; fn() }\n", true, true, 0},
	{"func_value_in_plan", "image_complete_mdbx_cgo.go", "package consensus\nfunc use(func()) {}\nfunc PlanImageCompleteMDBX() { use(DeriveImageCompleteV1) }\n", true, true, 0},
	{"paren_call_in_plan", "image_complete_mdbx_cgo.go", "package consensus\nfunc PlanImageCompleteMDBX() { (DeriveImageCompleteV1)() }\n", true, true, 0},
	{"go_direct_in_plan", "image_complete_mdbx_cgo.go", "package consensus\nfunc PlanImageCompleteMDBX() { go DeriveImageCompleteV1() }\n", true, true, 0},
	{"defer_direct_in_plan", "image_complete_mdbx_cgo.go", "package consensus\nfunc PlanImageCompleteMDBX() { defer DeriveImageCompleteV1() }\n", true, true, 0},
	{"go_closure_in_plan", "image_complete_mdbx_cgo.go", "package consensus\nfunc PlanImageCompleteMDBX() { go func() { DeriveImageCompleteV1() }() }\n", true, true, 0},
	{"go_nested_closure_in_plan", "image_complete_mdbx_cgo.go", "package consensus\nfunc hold(fn func()) { fn() }\nfunc PlanImageCompleteMDBX() { go hold(func() { DeriveImageCompleteV1() }) }\n", true, true, 0},
	{"defer_closure_in_plan", "image_complete_mdbx_cgo.go", "package consensus\nfunc PlanImageCompleteMDBX() { defer func() { DeriveImageCompleteV1() }() }\n", true, true, 0},
	{"stored_closure_in_plan", "image_complete_mdbx_cgo.go", "package consensus\nfunc PlanImageCompleteMDBX() { cb := func() { DeriveImageCompleteV1() }; cb() }\n", true, true, 0},
	{"type_conversion_named_in_plan", "image_complete_mdbx_cgo.go", "package consensus\ntype lawFn func() error\nfunc PlanImageCompleteMDBX() { _ = lawFn(func() error { DeriveImageCompleteV1(); return nil }) }\n", true, true, 0},
	{"type_conversion_called_in_plan", "image_complete_mdbx_cgo.go", "package consensus\ntype lawFn func() error\nfunc PlanImageCompleteMDBX() { _ = lawFn(func() error { DeriveImageCompleteV1(); return nil })() }\n", true, true, 0},
	{"type_conversion_iface_in_plan", "image_complete_mdbx_cgo.go", "package consensus\nfunc PlanImageCompleteMDBX() { _ = any(func() error { DeriveImageCompleteV1(); return nil }) }\n", true, true, 0},
	{"arbitrary_wrapper_store_in_plan", "image_complete_mdbx_cgo.go", "package consensus\nvar saved func() error\nfunc store(fn func() error) { saved = fn }\nfunc PlanImageCompleteMDBX() { store(func() error { DeriveImageCompleteV1(); return nil }) }\n", true, true, 0},
	{"arbitrary_wrapper_async_in_plan", "image_complete_mdbx_cgo.go", "package consensus\nfunc runAsync(fn func() error) { go func() { _ = fn() }() }\nfunc PlanImageCompleteMDBX() { runAsync(func() error { DeriveImageCompleteV1(); return nil }) }\n", true, true, 0},
	{"arbitrary_method_wrapper_in_plan", "image_complete_mdbx_cgo.go", "package consensus\ntype scope struct{}\nfunc (*scope) store(fn func() error) {}\nfunc PlanImageCompleteMDBX() { var p scope; p.store(func() error { DeriveImageCompleteV1(); return nil }) }\n", true, true, 0},
	{"shadowed_wrapper_in_plan", "image_complete_mdbx_cgo.go", "package consensus\nfunc hold(fn func()) { fn() }\nfunc PlanImageCompleteMDBX() { hold := func(fn func()) {}; hold(func() { DeriveImageCompleteV1() }) }\n", true, true, 0},
	{"paren_wrapper_in_plan", "image_complete_mdbx_cgo.go", "package consensus\nfunc hold(fn func()) { fn() }\nfunc PlanImageCompleteMDBX() { (hold)(func() { DeriveImageCompleteV1() }) }\n", true, true, 0},
	{"unresolved_in_plan", "image_complete_mdbx_cgo.go", "package consensus\nfunc PlanImageCompleteMDBX() { DeriveImageCompleteV1() }\n", false, true, 0},
	{"unresolved_map_key_in_plan", "image_complete_mdbx_cgo.go", "package consensus\nfunc PlanImageCompleteMDBX() { _ = map[int]int{DeriveImageCompleteV1: 1} }\n", false, true, 0},
	{"shadow_in_plan", "image_complete_mdbx_cgo.go", "package consensus\nfunc PlanImageCompleteMDBX() { DeriveImageCompleteV1 := func() {}; DeriveImageCompleteV1() }\n", true, true, 0},
	{"partial_shadow_in_plan", "image_complete_mdbx_cgo.go", "package consensus\nfunc PlanImageCompleteMDBX() { DeriveImageCompleteV1(); { DeriveImageCompleteV1 := func() {}; DeriveImageCompleteV1() } }\n", true, true, 0},
	{"type_switch_shadow_in_plan", "image_complete_mdbx_cgo.go", "package consensus\nfunc PlanImageCompleteMDBX(x any) { DeriveImageCompleteV1(); switch DeriveImageCompleteV1 := x.(type) { case int: _ = DeriveImageCompleteV1 } }\n", true, true, 0},
}

func imageCompleteLawTestWrappers(pkg, native *types.Package) map[types.Object]bool {
	wrappers := imageSyncObjects(pkg, native)
	if fn, ok := pkg.Scope().Lookup("hold").(*types.Func); ok {
		wrappers[fn] = true
	}
	if sc := pkg.Scope().Lookup("scope"); sc != nil {
		if m := types.NewMethodSet(types.NewPointer(sc.Type())).Lookup(pkg, "hold"); m != nil {
			wrappers[m.Obj()] = true
		}
	}
	return wrappers
}

// imagePublisherCensusCases plants uses of name around the method that calls it.
func imagePublisherCensusCases(name string) (cases []imageCompleteLawCensusCase) {
	const file = "image_complete_publish_mdbx_cgo.go"
	head := "package consensus\ntype imageCompletePublisher struct{}\nfunc hold(fn func()) { fn() }\n"
	method := head + "func (p *imageCompletePublisher) CALLER() { "
	const bound = "package consensus\nimport \"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx\"\ntype imageCompletePublisher struct{ account *mdbx.OperationAccount; store *mdbx.Store; other other }\n" +
		"type other struct{}\nfunc (other) WithReservation(uint64, func() error) error { return nil }\nfunc imageHistorySteps(...func() error) error { return nil }\nfunc keep(func() error) error { return nil }\n" +
		"func (p *imageCompletePublisher) CALLER() { "
	const literal = "func() error { TARGET(); return nil }"
	for _, tc := range []imageCompleteLawCensusCase{
		{"direct", file, method + "TARGET() }", true, false, 1},
		{"sync_closure", file, method + "hold(func() { TARGET() }) }", true, false, 1},
		{"second_call", file, method + "TARGET(); TARGET() }", true, false, 2},
		{"no_call", file, method + "}", true, false, 0},
		{"alias", file, method + "fn := TARGET; fn() }", true, true, 0},
		{"value", file, method + "hold(TARGET) }", true, true, 0},
		{"go", file, method + "go TARGET() }", true, true, 0},
		{"defer", file, method + "defer TARGET() }", true, true, 0},
		{"stored_closure", file, method + "fn := func() { TARGET() }; fn() }", true, true, 0},
		{"for_loop", file, method + "for { TARGET() } }", true, true, 0},
		{"range_loop", file, method + "for range 2 { TARGET() } }", true, true, 0},
		{"backward_goto", file, method + "again: TARGET(); goto again }", true, true, 0},
		{"range_operand", file, method + "for range TARGET() {} }", true, true, 0},
		{"loop_start", file, method + "for TARGET(); ; {} }", true, true, 0},
		{"goto_beside", file, method + "TARGET(); goto done; done: }", true, true, 0},
		{"in_steps", file, bound + "_ = imageHistorySteps(" + literal + ") }", true, false, 1},
		{"in_reservation", file, bound + "_ = p.account.WithReservation(1, " + literal + ") }", true, false, 1},
		{"in_growing_reservation", file, bound + "_ = p.account.WithGrowingReservationV1(func(func(uint64) error) error { TARGET(); return nil }) }", true, false, 1},
		{"in_update", file, bound + "_, _, _, _ = p.store.UpdateImageV1(p.account, func(*mdbx.Reader) (int, error) { TARGET(); return 0, nil }) }", true, false, 1},
		{"in_other_call", file, bound + "_ = keep(" + literal + ") }", true, true, 0},
		{"in_reservation_of_other_type", file, bound + "_ = p.other.WithReservation(1, " + literal + ") }", true, true, 0},
		{"go_reservation", file, bound + "go p.account.WithReservation(1, " + literal + ") }", true, true, 0},
		{"reservation_in_a_loop", file, bound + "for { _ = p.account.WithReservation(1, " + literal + ") } }", true, true, 0},
		{"unresolved", file, method + "TARGET() }", false, true, 0},
		{"other_file", "other.go", method + "TARGET() }", true, true, 0},
		{"other_method", file, head + "func (p *imageCompletePublisher) other() { TARGET() }", true, true, 0},
		{"function_of_the_name", file, head + "func CALLER() { TARGET() }", true, true, 0},
		{"method_of_other_type", file, head + "type other struct{}\nfunc (other) CALLER() { TARGET() }", true, true, 0},
	} {
		tc.src = strings.NewReplacer("TARGET", name, "CALLER", imageCallers[name].name).Replace(tc.src)
		cases = append(cases, tc)
	}
	return cases
}

func checkImageCompleteLawCallerCensusCases(t *testing.T, name string, cases []imageCompleteLawCensusCase) {
	decl, native := "package consensus\nfunc "+name+"() {}\n", startupCensusNative(t)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			fDecl, err1 := parser.ParseFile(fset, imageDormantFiles[name], decl, 0)
			fUse, err2 := parser.ParseFile(fset, tc.file, tc.src, 0)
			logicalMDBXAssert(t, err1 == nil && err2 == nil, "%s parse: %v %v", tc.name, err1, err2)
			info, pkg := imageEntryTypes(fset, "consensus", logicalMDBXStubImporter{native: native}, tc.check, fDecl, fUse)
			_, defs, calls, hit := imageCompleteLawIntraScan(fset, []*ast.File{fDecl, fUse}, info, pkg.Scope().Lookup(name), name, imageCompleteLawTestWrappers(pkg, native))
			logicalMDBXAssert(t, hit == tc.wantHit && (tc.wantHit || defs == 1 && calls == tc.wantCalls), "%s hit=%v wantHit=%v defs=%d calls=%d wantCalls=%d", tc.name, hit, tc.wantHit, defs, calls, tc.wantCalls)
		})
	}
}

func checkImageIntraCensus(t *testing.T, name string) {
	imports := imageEntryTestImports(t, name)
	const decl = "package consensus\nfunc EnterImageMDBX() {}\n"
	const local = "package consensus\ntype localNames struct{ EnterImageMDBX string }\nvar _ = localNames{EnterImageMDBX: \"ok\"}.EnterImageMDBX\n"
	for _, tc := range []struct {
		name, src      string
		check, wantHit bool
	}{
		{"unrelated_resolved", local, true, false},
		{"unrelated_unresolved", local, false, false},
		{"direct_call_resolved", "package consensus\nfunc f() { EnterImageMDBX() }\n", true, true},
		{"func_value_resolved", "package consensus\nvar _ = EnterImageMDBX\n", true, true},
		{"direct_call_unresolved", "package consensus\nfunc f() { EnterImageMDBX() }\n", false, true},
		{"func_value_unresolved", "package consensus\nvar _ = EnterImageMDBX\n", false, true},
		{"map_key_unresolved", "package consensus\nfunc f(){ _ = map[any]int{EnterImageMDBX:1} }", false, true},
		{"named_map_key", "package consensus\ntype values map[any]int\nfunc f(){ _ = values{EnterImageMDBX:1} }", false, true},
		{"named_map_key_unresolved", "package consensus\ntype values struct{ EnterImageMDBX int }\nfunc f(){ type values map[any]int; _ = values{EnterImageMDBX:1} }", false, true},
		{"map_key_shadow", "package consensus\nfunc f(){ EnterImageMDBX := 1; _ = map[any]int{EnterImageMDBX:1} }", true, false},
		{"header_shadow", "package consensus\nimport \"net/http\"\nfunc f(){ EnterImageMDBX := \"X-Key\"; _ = http.Header{EnterImageMDBX: []string{\"v\"}} }", true, false},
		{"import_Metadata", "package consensus\nimport \"example.com/other\"\nvar _=other.Metadata{EnterImageMDBX:1}", true, false},
		{"import_Values", "package consensus\nimport \"example.com/other\"\nvar _=other.Values{EnterImageMDBX:1}", true, true},
		{"import_Missing", "package consensus\nimport \"example.com/other\"\nvar _=other.Missing{EnterImageMDBX:1}", true, true},
		{"import_nested_Metadata", "package consensus\nimport \"example.com/other\"\nvar _=[]other.Metadata{{EnterImageMDBX:1}}", true, false},
		{"import_nested_Values", "package consensus\nimport \"example.com/other\"\nvar _=[]other.Values{{EnterImageMDBX:1}}", true, true},
		{"import_nested_Missing", "package consensus\nimport \"example.com/other\"\nvar _=[]other.Missing{{EnterImageMDBX:1}}", true, true},
		{"import_alias_Metadata", "package consensus\nimport \"example.com/other\"\ntype Local = other.Metadata\nvar _=Local{EnterImageMDBX:1}", true, false},
		{"import_alias_Values", "package consensus\nimport \"example.com/other\"\ntype Local = other.Values\nvar _=Local{EnterImageMDBX:1}", true, true},
		{"import_alias_Missing", "package consensus\nimport \"example.com/other\"\ntype Local = other.Missing\nvar _=Local{EnterImageMDBX:1}", true, true},
		{"header_key", "package consensus\nimport \"net/http\"\nfunc f(){ _ = http.Header{EnterImageMDBX: []string{\"v\"}} }", true, true},
		{"header_later", "package consensus\nimport \"net/http\"\nfunc f(){ _ = http.Header{EnterImageMDBX: []string{\"v\"}}; EnterImageMDBX := \"X-Key\"; _ = EnterImageMDBX }", true, true},
		{"header_sibling", "package consensus\nimport \"net/http\"\nfunc f(){ { EnterImageMDBX := \"X-Key\"; _ = EnterImageMDBX }; _ = http.Header{EnterImageMDBX: []string{\"v\"}} }", true, true},
		{"switch_local", "package consensus\nfunc f(x any){ switch EnterImageMDBX := x.(type) {case int: _ = EnterImageMDBX} }", true, false},
		{"switch_local_unresolved", "package consensus\nfunc f(x any){ switch EnterImageMDBX := x.(type) {} }", false, false},
		{"switch_rhs", "package consensus\nfunc f(){ switch EnterImageMDBX := any(EnterImageMDBX).(type) {} }", false, true},
		{"switch_rhs_call", "package consensus\nfunc f(){ switch v := any(EnterImageMDBX()).(type) {} }", false, true},
		{"switch_case", "package consensus\nfunc f(x any){ switch x.(type) {case int: _ = EnterImageMDBX} }", false, true},
		{"switch_case_call", "package consensus\nfunc f(x any){ switch v := x.(type) {case int: _ = v; EnterImageMDBX()} }", true, true},
	} {
		fset := token.NewFileSet()
		fDecl, err1 := parser.ParseFile(fset, imageDormantFiles[name], strings.ReplaceAll(decl, "EnterImageMDBX", name), 0)
		fUse, err2 := parser.ParseFile(fset, tc.name+".go", strings.ReplaceAll(tc.src, "EnterImageMDBX", name), 0)
		logicalMDBXAssert(t, err1 == nil && err2 == nil, "%s parse: %v %v", tc.name, err1, err2)
		info, pkg := imageEntryTypes(fset, "consensus", imports, tc.check, fDecl, fUse)
		_, defs, hit := imageEntryIntraCensusScan(fset, []*ast.File{fDecl, fUse}, info, pkg.Scope().Lookup(name))
		logicalMDBXAssert(t, hit == tc.wantHit && (!tc.check || defs == 1), "%s hit=%v want=%v defs=%d", tc.name, hit, tc.wantHit, defs)
	}
}

func entryRetainedCensusDefs(t *testing.T, fset *token.FileSet, files []*ast.File, info *types.Info, pkg *types.Package, sources map[string]bool, entrySource string) (map[types.Object]bool, map[types.Object]bool, map[string]bool) {
	t.Helper()
	exportedAllow := map[string]bool{"EntryRetainedRoleMetricsV1": true, "EntryRetainedMetricsValuesV1": true, "EntryRetainedMetricsV1": true, "ValuesV1": true, "EntryRetainedMetricsDamageV1": true, "EntryRetainedMetricsFailureV1": true}
	varsAllow := map[string]bool{"entryRetainedRequestsV1": true, "entryRetainedAlternateRequestsV1": true}
	boundary := map[types.Object]bool{}
	for _, name := range []string{"EntryRetainedRoleMetricsV1", "EntryRetainedMetricsValuesV1", "EntryRetainedMetricsV1", "EntryRetainedMetricsDamageV1", "EntryRetainedMetricsFailureV1", "newEntryRetainedReducerV1", "classifyEntryReservationFailureV1"} {
		obj := pkg.Scope().Lookup(name)
		logicalMDBXAssert(t, obj != nil && sources[filepath.Base(fset.Position(obj.Pos()).Filename)], "ENTRY reducer declaration %s", name)
		boundary[obj] = true
	}
	entryValues := types.NewMethodSet(pkg.Scope().Lookup("EntryRetainedMetricsV1").Type()).Lookup(pkg, "ValuesV1")
	reducer := pkg.Scope().Lookup("entryRetainedReducerV1")
	logicalMDBXAssert(t, entryValues != nil && reducer != nil, "ENTRY reducer boundary types")
	boundary[entryValues.Obj()], boundary[reducer] = true, true
	entryMethods := types.NewMethodSet(types.NewPointer(reducer.Type()))
	for _, name := range []string{"stepV1", "finalizeV1", "releaseV1"} {
		method := entryMethods.Lookup(pkg, name)
		logicalMDBXAssert(t, method != nil && filepath.Base(fset.Position(method.Obj().Pos()).Filename) == entrySource, "ENTRY reducer method %s", name)
		boundary[method.Obj()] = true
	}
	allDefs := map[types.Object]bool{}
	for _, file := range files {
		fileName := filepath.Base(fset.Position(file.Pos()).Filename)
		if !sources[fileName] {
			continue
		}
		for _, decl := range file.Decls {
			if d, ok := decl.(*ast.FuncDecl); ok {
				logicalMDBXAssert(t, d.Recv != nil || d.Name.Name != "init", "ENTRY reducer init in %s", fileName)
				if d.Name.IsExported() {
					recvID, ok := (*ast.Ident)(nil), false
					if d.Recv != nil && len(d.Recv.List) == 1 {
						recvID, ok = d.Recv.List[0].Type.(*ast.Ident)
					}
					logicalMDBXAssert(t, d.Name.Name == "ValuesV1" && ok && recvID.Name == "EntryRetainedMetricsV1", "ENTRY reducer exported func %s in %s", d.Name.Name, fileName)
				}
				allDefs[info.Defs[d.Name]] = true
			} else if g, ok := decl.(*ast.GenDecl); ok {
				for _, spec := range g.Specs {
					if s, ok := spec.(*ast.TypeSpec); ok {
						logicalMDBXAssert(t, !s.Name.IsExported() || exportedAllow[s.Name.Name] && s.Name.Name != "ValuesV1", "ENTRY reducer exported type %s in %s", s.Name.Name, fileName)
						allDefs[info.Defs[s.Name]] = true
					} else if s, ok := spec.(*ast.ValueSpec); ok {
						for _, nm := range s.Names {
							logicalMDBXAssert(t, !nm.IsExported() && (g.Tok != token.VAR || varsAllow[nm.Name]), "ENTRY reducer value %s in %s", nm.Name, fileName)
							if g.Tok == token.VAR {
								for _, val := range s.Values {
									ast.Inspect(val, func(n ast.Node) bool {
										_, isCall := n.(*ast.CallExpr)
										_, isLit := n.(*ast.FuncLit)
										logicalMDBXAssert(t, !isCall && !isLit, "ENTRY reducer var call in %s", fileName)
										return true
									})
								}
							}
							allDefs[info.Defs[nm]] = true
						}
					}
				}
			}
		}
	}
	for id, obj := range info.Defs {
		if obj != nil && sources[filepath.Base(fset.Position(id.Pos()).Filename)] && obj.Parent() == pkg.Scope() {
			logicalMDBXAssert(t, allDefs[obj], "ENTRY reducer untracked declaration %s", id.Name)
		}
	}
	logicalMDBXAssert(t, !allDefs[nil], "ENTRY reducer unresolved def")
	return boundary, allDefs, exportedAllow
}

func entryRetainedNativeCensus(t *testing.T, fset *token.FileSet, files []*ast.File, info *types.Info, sources map[string]bool, native *types.Package) {
	t.Helper()
	allow := map[string]bool{
		"TreeOriginalRoleV1": true, "EntryInventoryRowV1": true, "EntryInventoryFailureV1": true, "DecodeLogicalCounterValue": true,
		"DecodeRootBindingV1": true, "RootBindingV1": true, "TreeEndpointPreGenesisV1": true, "TreeTopEmptyV1": true,
		"TreeTopLeafV1": true, "TreeTopBranchV1": true, "TreeImportReferenceV1": true, "TreeAssuranceFullHistoryV1": true,
		"TreeNodeIDV1": true, "TreeNodeLeafV1": true, "TreeNodeBranchV1": true, "DecodeTreeNodeKey": true,
		"IsOperationReservationCapacity": true, "EngineError": true, "EngineIntegrity": true,
	}
	for _, file := range files {
		if !sources[filepath.Base(fset.Position(file.Pos()).Filename)] {
			continue
		}
		ast.Inspect(file, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if x, ok := sel.X.(*ast.Ident); ok {
				if pkg, ok := info.Uses[x].(*types.PkgName); ok && pkg.Imported() == native {
					logicalMDBXAssert(t, info.Uses[sel.Sel] != nil && allow[sel.Sel.Name], "ENTRY reducer forbidden mdbx symbol %s at %s", sel.Sel.Name, fset.Position(sel.Pos()))
				}
			}
			recv := types.Unalias(info.TypeOf(sel.X))
			for ptr, ok := recv.(*types.Pointer); ok; ptr, ok = recv.(*types.Pointer) {
				recv = types.Unalias(ptr.Elem())
			}
			if named, ok := recv.(*types.Named); ok && named.Obj().Pkg() == native {
				obj := info.Uses[sel.Sel]
				_, isFunc := obj.(*types.Func)
				logicalMDBXAssert(t, obj != nil && !isFunc, "ENTRY reducer forbidden mdbx selector %s at %s", sel.Sel.Name, fset.Position(sel.Pos()))
			}
			return true
		})
	}
	for id, obj := range info.Uses {
		if obj.Pkg() == native && sources[filepath.Base(fset.Position(id.Pos()).Filename)] {
			if v, isVar := obj.(*types.Var); !isVar || !v.IsField() {
				logicalMDBXAssert(t, allow[obj.Name()], "ENTRY reducer forbidden mdbx use %s at %s", obj.Name(), fset.Position(id.Pos()))
			}
		}
	}
}

func entryRetainedCensusUses(t *testing.T, fset *token.FileSet, info *types.Info, objects, boundary map[types.Object]bool, sources map[string]bool, enclosing func(ast.Node) *ast.FuncDecl, parents map[ast.Node]ast.Node) {
	t.Helper()
	releases := 0
	for id, obj := range info.Uses {
		if !objects[obj] {
			continue
		}
		position := fset.Position(id.Pos())
		logicalMDBXAssert(t, sources[position.Filename] && enclosing != nil, "ENTRY reducer consumer at %s", position)
		fn := enclosing(id)
		if fn != nil {
			logicalMDBXAssert(t, fn.Name.Name != "init", "ENTRY reducer init use at %s", position)
		} else {
			_, isType := obj.(*types.TypeName)
			_, isConst := obj.(*types.Const)
			logicalMDBXAssert(t, isType || isConst, "ENTRY reducer package-scope value use of %s at %s", obj.Name(), position)
			for p := parents[id]; p != nil; p = parents[p] {
				if gd, ok := p.(*ast.GenDecl); ok && gd.Tok == token.VAR {
					logicalMDBXAssert(t, !boundary[obj], "ENTRY reducer boundary var use of %s at %s", obj.Name(), position)
				}
			}
		}
		if !boundary[obj] {
			continue
		}
		if obj.Name() == "entryRetainedReducerV1" {
			logicalMDBXAssert(t, fn != nil && fn.Name.Name != "init", "ENTRY reducer initialization at %s", position)
		}
		if _, callable := obj.(*types.Func); callable {
			sel, okSel := parents[id].(*ast.SelectorExpr)
			call, okCall := parents[sel].(*ast.CallExpr)
			deferStmt, okDefer := parents[call].(*ast.DeferStmt)
			logicalMDBXAssert(t, obj.Name() == "releaseV1" && fn != nil && fn.Name.Name == "finalizeV1" && objects[info.Defs[fn.Name]] && okSel && sel.Sel == id && okCall && call.Fun == sel && okDefer && deferStmt.Call == call, "ENTRY reducer call at %s", position)
			releases++
		}
	}
	if enclosing != nil {
		logicalMDBXAssert(t, releases == 1, "ENTRY reducer finalizeV1 deferred releaseV1 calls %d, want 1", releases)
	}
}

func candidateBuildCensus(t *testing.T, goFiles, tests, ignored []string) {
	t.Helper()
	const source, test, fixture = "candidate_root_mdbx_cgo.go", "candidate_root_mdbx_cgo_test.go", "candidate_root_mdbx_fixture_cgo_test.go"
	logicalMDBXAssert(t, slices.Contains(goFiles, source) && slices.Contains(tests, test), "candidate ordinary build membership")
	for _, name := range []string{source, test, fixture} {
		content, err := os.ReadFile(name)
		logicalMDBXAssert(t, err == nil, "candidate build constraint read %s: %v", name, err)
		expression, err := constraint.Parse(strings.SplitN(string(content), "\n", 2)[0])
		want := logicalMDBXConstraint
		if name == fixture {
			want = "rubin_mdbx_fixture && " + want
		}
		logicalMDBXAssert(t, err == nil && expression.String() == want, "candidate build constraint %s: %v/%v", name, expression, err)
	}
	logicalMDBXAssert(t, slices.Contains(ignored, fixture) != slices.Contains(tests, fixture), "candidate fixture build membership")
	tagged, err := exec.CommandContext(t.Context(), "go", "list", "-e", "-json", "-tags=rubin_mdbx_fixture", ".").Output()
	var selected struct{ TestGoFiles []string }
	logicalMDBXAssert(t, err == nil && json.Unmarshal(tagged, &selected) == nil && slices.Contains(selected.TestGoFiles, fixture), "candidate tagged fixture build: %v", err)
	for _, flags := range [][]string{nil, {"-tags=rubin_mdbx_fixture"}} {
		args := append([]string{"list", "-e", "-json"}, flags...)
		cmd := exec.CommandContext(t.Context(), "go", append(args, ".")...)
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		output, err := cmd.Output()
		var listed struct{ GoFiles, IgnoredGoFiles, TestGoFiles []string }
		logicalMDBXAssert(t, err == nil && json.Unmarshal(output, &listed) == nil && slices.Contains(listed.GoFiles, "initial148_block.go"), "no-cgo frame selection %v: %v", flags, err)
		for _, name := range []string{source, test, fixture, "entry_retained_reducer_mdbx_cgo.go", "entry_retained_order_mdbx_cgo.go", "entry_retained_failure_mdbx_cgo.go", "entry_retained_reducer_mdbx_cgo_test.go"} {
			logicalMDBXAssert(t, slices.Contains(listed.IgnoredGoFiles, name) && !slices.Contains(listed.TestGoFiles, name), "candidate no-cgo membership %s/%v", name, flags)
		}
		candidateNoFallback(t, listed.GoFiles)
	}
}

func candidateNoFallback(t *testing.T, files []string) {
	t.Helper()
	for _, name := range files {
		parsed, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.SkipObjectResolution)
		logicalMDBXAssert(t, err == nil, "candidate no-cgo source %s: %v", name, err)
		ast.Inspect(parsed, func(node ast.Node) bool {
			if id, ok := node.(*ast.Ident); ok {
				logicalMDBXAssert(t, id.Name != "DeriveCandidateUTXORootV1" && id.Name != "CandidateRootInput", "candidate no-cgo surface in %s", name)
			}
			return true
		})
	}
}

func candidateRootCensusUses(t *testing.T, fset *token.FileSet, info *types.Info, native, consensusPackage *types.Package) {
	t.Helper()
	const producer = "candidate_root_mdbx_cgo.go"
	entry := consensusPackage.Scope().Lookup("DeriveCandidateUTXORootV1")
	logicalMDBXAssert(t, entry != nil && fset.Position(entry.Pos()).Filename == producer, "candidate public definition")
	owners := map[types.Object]string{}
	for _, spec := range [][3]string{
		{"OperationReservationOwner", "WithCandidateRootV1", producer},
		{"CandidateRootScopeV1", "WithCandidateValidationV1", producer},
		{"CandidateRootScopeV1", "QualifyCurrentV1", producer},
		{"CandidateRootScopeV1", "CandidateCensusV1", producer},
		{"CandidateRootScopeV1", "WithCandidateFactsV1", "initial148_required_state_mdbx_cgo.go"},
		{"CandidateRootScopeV1", "DeriveCandidateRootV1", "initial148_required_state_mdbx_cgo.go"},
	} {
		method, _, _ := types.LookupFieldOrMethod(types.NewPointer(native.Scope().Lookup(spec[0]).Type()), true, native, spec[1])
		logicalMDBXAssert(t, method != nil, "candidate native method %s.%s", spec[0], spec[1])
		owners[method] = spec[2]
	}
	uses := map[types.Object]int{}
	for id, object := range info.Uses {
		logicalMDBXAssert(t, object != entry && id.Name != entry.Name(), "candidate public consumer at %s", fset.Position(id.Pos()))
		if file, ok := owners[object]; ok {
			logicalMDBXAssert(t, fset.Position(id.Pos()).Filename == file, "candidate native method %s used at %s", id.Name, fset.Position(id.Pos()))
			uses[object]++
		}
	}
	for method := range owners {
		logicalMDBXAssert(t, uses[method] == 1, "candidate native use %s count %d", method.Name(), uses[method])
	}
}

// initial148CompleteCensusDefinitionsV1 resolves every top-level declaration of
// the dormant composer, including both entrypoints, as type evidence only.
func initial148CompleteCensusDefinitionsV1(t *testing.T, fset *token.FileSet, files []*ast.File, info *types.Info, composer string) map[types.Object]bool {
	t.Helper()
	definitions := map[types.Object]bool{}
	entries := 0
	for _, file := range files {
		if fset.Position(file.Pos()).Filename != composer {
			continue
		}
		for _, declaration := range file.Decls {
			d, ok := declaration.(*ast.FuncDecl)
			if !ok || d.Recv != nil {
				continue
			}
			logicalMDBXAssert(t, info.Defs[d.Name] != nil, "complete block unresolved helper %s", d.Name.Name)
			definitions[info.Defs[d.Name]] = true
			if d.Name.Name == "withInitial148CompleteBlockV1" || d.Name.Name == "withInitial148CompleteBlockParallelV1" || d.Name.Name == "withInitial148ReplayCompleteBlockV1" {
				entries++
			}
		}
	}
	logicalMDBXAssert(t, entries == 3, "complete block entrypoints resolved %d of 3", entries)
	return definitions
}

// ordinaryInstallationBuildCensus requires the build constraint and the selection of the installation files in both packages.
func ordinaryInstallationBuildCensus(t *testing.T, goFiles, tests []string) {
	t.Helper()
	const source, test, fixture = "ordinary_installation_mdbx_cgo.go", "ordinary_installation_mdbx_cgo_test.go", "ordinary_installation_mdbx_fixture_cgo_test.go"
	logicalMDBXAssert(t, slices.Contains(goFiles, source) && slices.Contains(tests, test), "installation adapter build membership")
	for name, want := range map[string]string{source: logicalMDBXConstraint, test: logicalMDBXConstraint, fixture: "rubin_mdbx_fixture && " + logicalMDBXConstraint} {
		content, err := os.ReadFile("../node/" + name)
		logicalMDBXAssert(t, err == nil, "installation read %s: %v", name, err)
		expression, err := constraint.Parse(strings.SplitN(string(content), "\n", 2)[0])
		logicalMDBXAssert(t, err == nil && expression.String() == want, "installation build constraint %s: %v/%v", name, expression, err)
	}
	for tags, tagged := range map[string]bool{"": false, "rubin_mdbx_fixture": true} {
		output, err := exec.CommandContext(t.Context(), "go", "list", "-e", "-json", "-tags="+tags, "../node").Output()
		var listed struct{ GoFiles, IgnoredGoFiles, TestGoFiles []string }
		logicalMDBXAssert(t, err == nil && json.Unmarshal(output, &listed) == nil, "node build selection %q: %v", tags, err)
		logicalMDBXAssert(t, slices.Contains(listed.GoFiles, source) && slices.Contains(listed.TestGoFiles, test), "node installation membership %q", tags)
		logicalMDBXAssert(t, slices.Contains(listed.TestGoFiles, fixture) == tagged && slices.Contains(listed.IgnoredGoFiles, fixture) != tagged, "node installation fixture membership %q", tags)
	}
}

// ordinaryInstallationObjects resolves the native initializer and the two adapter methods by their owners.
func ordinaryInstallationObjects(t *testing.T, native, consensusPackage *types.Package) map[string]types.Object {
	t.Helper()
	objects := map[string]types.Object{}
	for _, spec := range []struct {
		owner *types.Package
		names [2]string
	}{
		{native, [2]string{"Store", "InitializeTreePairV1"}},
		{consensusPackage, [2]string{"OrdinaryPairV1", "InitializeV1"}},
		{consensusPackage, [2]string{"OrdinaryPairV1", "AdmitV1"}},
	} {
		typ := spec.owner.Scope().Lookup(spec.names[0])
		logicalMDBXAssert(t, typ != nil, "installation owner %s", spec.names[0])
		method, _, _ := types.LookupFieldOrMethod(types.NewPointer(typ.Type()), true, spec.owner, spec.names[1])
		logicalMDBXAssert(t, method != nil, "installation method %s", spec.names[1])
		objects[spec.names[1]] = method
	}
	return objects
}

// ordinaryInstallationUses lists the uses of the objects and the names of the installation as file, full function name, name and form.
// A method of an interface with the name and signature of an object counts as a use of it. An object name without a type object fails.
func ordinaryInstallationUses(t *testing.T, fset *token.FileSet, files []*ast.File, info *types.Info, objects map[string]types.Object) []string {
	t.Helper()
	var uses []string
	for _, file := range files {
		parents := imageCompleteLawParents(file)
		for node := range ast.Preorder(file) {
			id, ok := node.(*ast.Ident)
			named := ok && ordinaryInstallationNamed(id, info)
			if !named && (!ok || objects[id.Name] == nil || info.Defs[id] != nil) {
				continue
			}
			logicalMDBXAssert(t, named || info.Uses[id] != nil, "installation census resolved no use at %s", fset.Position(id.Pos()))
			form, owner, via, receiver := "value", "", "", false
			if ordinaryInstallationSatisfies(objects[id.Name], info.Uses[id]) {
				via = "interface "
			} else if !named && info.Uses[id] != objects[id.Name] {
				continue
			}
			selector, _ := parents[id].(*ast.SelectorExpr)
			if call, ok := parents[selector].(*ast.CallExpr); ok && selector != nil && call.Fun == selector {
				form = "call"
			}
			for child, up := ast.Node(id), parents[id]; up != nil; child, up = up, parents[up] {
				if fn, ok := up.(*ast.FuncDecl); ok {
					function, known := info.Defs[fn.Name].(*types.Func)
					logicalMDBXAssert(t, known, "installation census resolved no function at %s", fset.Position(fn.Pos()))
					owner = function.FullName()
					receiver = fn.Recv == child
				}
			}
			name := strings.TrimPrefix(filepath.ToSlash(fset.Position(id.Pos()).Filename), "../")
			if !receiver { // The declaration of a method opens no path.
				uses = append(uses, strings.Join([]string{name, owner, id.Name, via + form}, ":"))
			}
		}
	}
	return uses
}

// ordinaryInstallationSatisfies reports whether used is a method of an interface with the signature of method.
func ordinaryInstallationSatisfies(method, used types.Object) bool {
	fn, ok := used.(*types.Func)
	owner, known := method.(*types.Func)
	if !ok || !known || fn.Signature().Recv() == nil {
		return false
	}
	return types.IsInterface(fn.Signature().Recv().Type()) && types.Identical(owner.Signature(), fn.Signature())
}

// ordinaryInstallationNamed reports whether id names the installation or its running state. An unresolved name counts, a field, a method or a local does not.
func ordinaryInstallationNamed(id *ast.Ident, info *types.Info) bool {
	object := cmp.Or(info.Uses[id], info.Defs[id])
	return (id.Name == "InstallOrdinaryMDBX" || id.Name == "ordinaryInstaller") && (object == nil || object.Parent() == object.Pkg().Scope())
}

// ordinaryInstallationExternal requires the one path from the node installation to the adapter, no caller of it and one running state.
func ordinaryInstallationExternal(t *testing.T, fset *token.FileSet, scans [][]*ast.File, native, consensusPackage *types.Package, objects map[string]types.Object) {
	t.Helper()
	var uses []string
	for _, parsed := range scans {
		info, _ := imageEntryTypes(fset, parsed[0].Name.Name, logicalMDBXStubImporter{native: native, consensus: consensusPackage}, true, parsed...)
		uses = append(uses, ordinaryInstallationUses(t, fset, parsed, info, objects)...)
	}
	slices.Sort(uses)
	const file = "node/ordinary_installation_mdbx_cgo.go:"
	logicalMDBXAssert(t, slices.Equal(uses, []string{
		file + "(*node.ordinaryInstaller).run:InitializeV1:call",
		file + "(*node.ordinaryInstaller).valid:AdmitV1:call",
		file + ":ordinaryInstaller:value",
		file + "node.InstallOrdinaryMDBX:InstallOrdinaryMDBX:value",
		file + "node.InstallOrdinaryMDBX:ordinaryInstaller:value",
	}), "uses of the first pair and names of the installation outside consensus: %q", uses)
}

// ordinaryInstallationPlanted requires the exact uses of planted sources: a method value, an alias, a method expression in a free function
// of the same name, interfaces with that signature and a foreign caller, and none for a receiver, another method, field or signature.
func ordinaryInstallationPlanted(t *testing.T, native, consensusPackage *types.Package, objects map[string]types.Object) {
	t.Helper()
	const module = "\"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/"
	const head = "package node\nimport " + module + "internal/mdbx\"\nimport " + module + "consensus\"\n"
	for _, c := range []struct{ source, want string }{
		{"func f(s *mdbx.Store) { run := s.InitializeTreePairV1; _ = run }", "planted.go:node.f:InitializeTreePairV1:value"},
		{"type alias = mdbx.Store\nfunc g(s *alias) { s.InitializeTreePairV1(nil, 1, [32]byte{}, [32]byte{}, nil) }", "planted.go:node.g:InitializeTreePairV1:call"},
		{"func InitializeTreePairV1() { _ = (*mdbx.Store).InitializeTreePairV1 }", "planted.go:node.InitializeTreePairV1:InitializeTreePairV1:value"},
		{"type other struct{ s *mdbx.Store }\nfunc (other) InitializeTreePairV1() {}\nfunc h(o other) { o.InitializeTreePairV1() }", ""},
		{"type store interface{ InitializeTreePairV1(*mdbx.OperationAccount, mdbx.StorageProfileV1, [32]byte, [32]byte, func(*mdbx.Reader, uint64) error) (mdbx.CommitTruth, mdbx.UpdateStage, int, bool, error) }\nfunc i(s store) { s.InitializeTreePairV1(nil, 1, [32]byte{}, [32]byte{}, nil) }\nvar _ store = (*mdbx.Store)(nil)", "planted.go:node.i:InitializeTreePairV1:interface call"},
		{"type pair interface{ InitializeV1(*mdbx.Store, *mdbx.OperationAccount) }\nfunc j(p pair) { _ = p.InitializeV1 }\nvar _ pair = (*consensus.OrdinaryPairV1)(nil)", "planted.go:node.j:InitializeV1:interface value"},
		{"type closing interface{ InitializeV1(*mdbx.Store, *mdbx.OperationAccount); Close() error }\nfunc l(p closing) { p.InitializeV1(nil, nil) }", "planted.go:node.l:InitializeV1:interface call"},
		{"import " + module + "node\"\nfunc m() { _, _ = node.InstallOrdinaryMDBX(nil, node.OrdinaryInstallationRequestV1{}) }", "planted.go:node.m:InstallOrdinaryMDBX:call"},
		{"type ordinaryInstaller struct{}\nfunc (*ordinaryInstaller) o() { _ = new(ordinaryInstaller) }", "planted.go::ordinaryInstaller:value planted.go:(*node.ordinaryInstaller).o:ordinaryInstaller:value"},
		{"type field struct{ InstallOrdinaryMDBX int }\ntype method struct{}\nfunc (method) InstallOrdinaryMDBX() {}\nfunc n(f field, m method) { _ = f.InstallOrdinaryMDBX; m.InstallOrdinaryMDBX() }", ""},
		{"type pair interface{ InitializeV1(error) }\nfunc k(p pair) { p.InitializeV1(nil) }", ""},
	} {
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, "planted.go", head+c.source, 0)
		logicalMDBXAssert(t, err == nil, "planted source: %v", err)
		info, _ := imageEntryTypes(fset, "node", logicalMDBXStubImporter{native: native, consensus: consensusPackage}, true, file)
		got := strings.Join(ordinaryInstallationUses(t, fset, []*ast.File{file}, info, objects), " ")
		logicalMDBXAssert(t, got == c.want, "planted %q: uses %q, want %q", c.source, got, c.want)
	}
}

func blockTreeCensusPackageV1(t *testing.T, fset *token.FileSet) *types.Package {
	t.Helper()
	file, err := parser.ParseFile(fset, "../internal/treebody/cursor.go", nil, 0)
	logicalMDBXAssert(t, err == nil, "block scanner census parse: %v", err)
	ast.FileExports(file)
	file.Decls = slices.DeleteFunc(file.Decls, func(d ast.Decl) bool {
		fn, ok := d.(*ast.FuncDecl)
		return ok && fn.Recv != nil
	})
	config := &types.Config{IgnoreFuncBodies: true, DisableUnusedImportCheck: true, Importer: logicalMDBXStubImporter{}}
	pkg, err := config.Check("github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/treebody", fset, []*ast.File{file}, nil)
	logicalMDBXAssert(t, err == nil, "block scanner census types: %v", err)
	return pkg
}

// The exact declarations supply object identity despite the existing deliberate
// incomplete-import checker. They are type evidence only, never an executable seam.
func blockTreeCensusUsesV1(t *testing.T, fset *token.FileSet, files []*ast.File, info *types.Info, native, scanner *types.Package) {
	t.Helper()
	owned := "block_tree_source_mdbx_cgo.go"
	required := "initial148_required_state_mdbx_cgo.go"
	// The complete initial148 composer and dormant first-genesis operation are
	// the approved consumers of the protected source and required-state owners.
	composer := "initial148_complete_block_mdbx_cgo.go"
	composed := initial148CompleteCensusDefinitionsV1(t, fset, files, info, composer)
	replayComposer := "replay_pair_mdbx_cgo.go"
	candidate := "candidate_root_mdbx_cgo.go"
	replayComposed := map[types.Object]bool{}
	for id, object := range info.Defs {
		if object != nil && fset.Position(id.Pos()).Filename == replayComposer {
			replayComposed[object] = true
		}
	}
	definitions := map[types.Object]bool{}
	var sourcePackage *types.Package
	protected := map[string]bool{"prepareBlockTreeEffectV1": true, "blockTreeSourceV1": true, "TreeDeltaV1": true, "withInitial148RequiredStateV1": true, "initial148RequiredRequestV1": true, "initial148RootReadOutcomeV1": true}
	resolved := map[string]int{}
	for _, file := range files {
		if name := fset.Position(file.Pos()).Filename; name != owned && name != required {
			continue
		}
		for _, declaration := range file.Decls {
			switch d := declaration.(type) {
			case *ast.FuncDecl:
				logicalMDBXAssert(t, info.Defs[d.Name] != nil, "block source unresolved helper %s", d.Name.Name)
				definitions[info.Defs[d.Name]] = true
				sourcePackage = info.Defs[d.Name].Pkg()
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					if typ, ok := spec.(*ast.TypeSpec); ok {
						logicalMDBXAssert(t, info.Defs[typ.Name] != nil, "block source unresolved type %s", typ.Name.Name)
						definitions[info.Defs[typ.Name]] = true
					}
				}
			}
		}
	}
	for id, object := range info.Defs {
		filename := fset.Position(id.Pos()).Filename
		if protected[id.Name] && (filename == owned || filename == required) {
			logicalMDBXAssert(t, object != nil, "block source unresolved definition %s", id.Name)
			definitions[object] = true
			resolved[id.Name]++
		}
	}
	for name := range protected {
		logicalMDBXAssert(t, resolved[name] == 1, "block source definition %s: %d", name, resolved[name])
	}
	for object := range definitions {
		if object.Name() == "blockTreeSourceV1" {
			iface, ok := native.Scope().Lookup("TreeSourceV1").Type().Underlying().(*types.Interface)
			logicalMDBXAssert(t, ok && types.Implements(types.NewPointer(object.Type()), iface), "block source does not implement exact native interface")
		}
	}
	nativeUses, scannerUses := map[string]int{}, map[string]int{}
	for id, object := range info.Uses {
		filename := fset.Position(id.Pos()).Filename
		if definitions[object] {
			candidateUse := filename == candidate && (id.Name == "withCandidateRequiredV1" || id.Name == "initial148RootReadOutcomeV1")
			logicalMDBXAssert(t, candidateUse || filename == owned || filename == required || filename == composer || filename == "replay_pair_mdbx_cgo.go" || filename == "initial148_first_genesis_mdbx_cgo.go" || filename == "replay_step_mdbx_cgo.go", "block source lost dormancy: %s at %s", id.Name, fset.Position(id.Pos()))
		}
		if composed[object] {
			candidateUse := filename == candidate && slices.Contains([]string{"initial148FrozenRotationV1", "initial148ValidationTariffV1", "initial148ConnectFrameV1", "initial148ExpectedGeneratedV1", "initial148CheckCapV1"}, id.Name)
			candidateUse = candidateUse || filename == required && id.Name == "initial148SelectedReadV1"
			logicalMDBXAssert(t, candidateUse || filename == composer || filename == "replay_pair_mdbx_cgo.go" || filename == "initial148_first_genesis_mdbx_cgo.go" || filename == "replay_step_mdbx_cgo.go", "complete block lost dormancy: %s at %s", id.Name, fset.Position(id.Pos()))
		}
		if replayComposed[object] {
			logicalMDBXAssert(t, filename == replayComposer || filename == "replay_step_mdbx_cgo.go", "replay pair lost dormancy: %s at %s", id.Name, fset.Position(id.Pos()))
		}
		if (filename == owned || filename == required) && object.Pkg() == native {
			nativeUses[id.Name]++
		}
		if object.Pkg() == scanner {
			_, constant := object.(*types.Const)
			logicalMDBXAssert(t, filename == owned || filename == "constants.go" && constant, "block scanner lost dormancy: %s at %s", id.Name, fset.Position(id.Pos()))
			scannerUses[id.Name]++
		}
	}
	logicalMDBXAssert(t, scannerUses["Scan"] == 1, "block scanner uses: Scan=%d", scannerUses["Scan"])
	for _, name := range []string{"Source", "Raw", "ReadAt", "Window", "Length", "Event", "Kind", "Outpoint", "TxIndex", "InputIndex", "FrameOffset", "FrameLength", "Census", "Parent", "TxCount", "EventCount", "Malformed"} {
		logicalMDBXAssert(t, scannerUses[name] != 0, "block scanner resolved no uses: %s", name)
	}
	for _, name := range []string{"TreePrimitiveV1", "TreeSourceCoverageV1", "TreeEventV1", "TreeOutpointV1", "BeginV1", "EventV1", "WindowV1", "WithReservation", "VisitLargeImageV1", "ReadAt", "Present", "Length", "HeightKey", "CanonicalOwnerKey", "ChainValue", "CanonicalOwnerValue", "TreeSchemaV1DBIs", "BlockMeta", "CurrentBody", "Generated", "FrameOffset", "FrameLength"} {
		logicalMDBXAssert(t, nativeUses[name] != 0, "block source resolved no native uses: %s", name)
	}
	for _, name := range []string{"TreeRootReadV1", "CheckTreeRootReadV1", "DeriveTreeRootV1"} {
		logicalMDBXAssert(t, nativeUses[name] != 0, "required state resolved no native uses: %s", name)
	}
	for _, file := range files {
		if name := fset.Position(file.Pos()).Filename; name != owned && name != required {
			continue
		}
		ast.Inspect(file, func(n ast.Node) bool {
			id, ok := n.(*ast.Ident)
			if ok && protected[id.Name] && info.Defs[id] == nil {
				logicalMDBXAssert(t, info.Uses[id] != nil, "block source unresolved protected use %s", id.Name)
			}
			selector, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			// Standard-library imports remain deliberately incomplete. Require
			// every producer/native selector, using type identity through aliases.
			ownedReceiver := false
			if root, ok := selector.X.(*ast.Ident); ok {
				if pkg, ok := info.Uses[root].(*types.PkgName); ok {
					ownedReceiver = pkg.Imported() == native || pkg.Imported() == scanner
				}
			}
			receiver := types.Unalias(info.TypeOf(selector.X))
			for {
				pointer, ok := receiver.(*types.Pointer)
				if !ok {
					break
				}
				receiver = types.Unalias(pointer.Elem())
			}
			if named, ok := receiver.(*types.Named); ok {
				ownedReceiver = ownedReceiver || named.Obj().Pkg() == native || named.Obj().Pkg() == scanner || named.Obj().Pkg() == sourcePackage
			}
			if ownedReceiver {
				logicalMDBXAssert(t, info.Uses[selector.Sel] != nil, "block source unresolved selector %s at %s", selector.Sel.Name, fset.Position(selector.Pos()))
			}
			return true
		})
	}
}

func startupCensusNative(t *testing.T) *types.Package {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "native-startup-type-evidence.go", `package mdbx
type Reader struct{}
type Store struct{}
type CommitTruth uint8
type UpdateStage uint8
func (*Store) InitializeTreePairV1(*OperationAccount,StorageProfileV1,[32]byte,[32]byte,func(*Reader,uint64)error)(CommitTruth,UpdateStage,int,bool,error){return 0,0,0,false,nil}
type OperationReservationOwner struct{}
type OperationAccount struct{}
func (*OperationAccount) WithReservation(uint64,func()error)error{return nil}
func (*OperationAccount) WithGrowingReservationV1(func(func(uint64)error)error)error{return nil}
func (*Store) UpdateImageV1(*OperationAccount,any)(uint8,uint8,int,error){return 0,0,0,nil}
type CandidateRootParentV1 struct{DatabaseID [32]byte; Generation,Height uint64; Parent TreeEndpointV1}
type CandidateRootBodyV1 struct{Raw []byte; HeaderBytes uint16; BlockMeta TreeBlockV1}
type CandidateRootScopeV1 struct{}
func (*OperationReservationOwner) WithCandidateRootV1(*Reader,CandidateRootParentV1,[]byte,func(*CandidateRootScopeV1)error)error{return nil}
func (*CandidateRootScopeV1) WithCandidateValidationV1(uint64,func(func()error)error)error{return nil}
func (*CandidateRootScopeV1) CandidateCensusV1([]byte)(TreeBlockV1,error){return TreeBlockV1{},nil}
func (*CandidateRootScopeV1) WithCandidateFactsV1(uint32,func(func()error,func()error,func()error)error)error{return nil}
func (*CandidateRootScopeV1) QualifyCurrentV1()error{return nil}
func (*CandidateRootScopeV1) DeriveCandidateRootV1(CandidateRootBodyV1,[]TreeOutpointV1)([32]byte,error){return [32]byte{},nil}
func IsOperationReservationCapacity(error)bool{return false}
type DBI struct{Name string; Rank uint8; Flags uint32}
type AfterKind uint8
const(AfterAbsent AfterKind=1; AfterLiteral AfterKind=2)
type Mutation struct{DBI DBI; Key []byte; BeforePresent bool; AfterKind AfterKind; Literal []byte; RefDBI DBI; RefKey []byte}
func TreeSchemaV1DBIs()[9]DBI{return [9]DBI{}}
func HeightKey(uint64,uint64)([]byte,error){return nil,nil}
func CanonicalOwnerKey(uint64,[32]byte)([]byte,error){return nil,nil}
func ChainValue([32]byte,[32]byte,[40]byte)[]byte{return nil}
func CanonicalOwnerValue(uint64)[]byte{return nil}
type TreePositionV1 uint8
const(TreeWriterV1 TreePositionV1=1; TreeReadbackV1 TreePositionV1=2)
type TreeDirectionV1 uint8
const TreeForwardV1 TreeDirectionV1=1
type TreePrimitiveKindV1 uint8
const TreeKindDirectApplyV1 TreePrimitiveKindV1=1
type TreeUndoEffectV1 uint8
const UndoTransientV1 TreeUndoEffectV1=2
type TreeEndpointKindV1 uint8
const(TreeEndpointPreGenesisV1 TreeEndpointKindV1=0; TreeEndpointAppliedV1 TreeEndpointKindV1=1)
type TreeEndpointV1 struct{Kind TreeEndpointKindV1; Height uint64; BlockHash [32]byte; CumulativeChainwork [40]byte}
type TreeBlockV1 struct{EventCount,TxCount uint32; Generated [16]byte}
type TreeSourceCoverageV1 struct{DatabaseID [32]byte; Generation uint64; Block [32]byte; Height uint64; HeaderBytes uint16; BodyKind uint8; BlockMeta TreeBlockV1; CurrentBody []byte}
type TreeSourceV1 interface{TreeDeltaV1(TreePositionV1,*Reader,*TreeDeltaSinkV1)error}
type TreePrimitiveV1 struct{Direction TreeDirectionV1; Kind TreePrimitiveKindV1; Generation uint64; Block [32]byte; Height uint64; Source TreeSourceV1; Undo TreeUndoEffectV1; Endpoint TreeEndpointV1; Coverage *TreeSourceCoverageV1}
type TreeDeltaSinkV1 struct{}
func (*TreeDeltaSinkV1) BeginV1(TreeBlockV1)error{return nil}
func (*TreeDeltaSinkV1) EventV1(TreeEventV1)error{return nil}
func (*TreeDeltaSinkV1) WindowV1()[]byte{return nil}
type TreeOutpointV1 struct{Txid [32]byte; Vout uint32}
type TreeRootReadV1 struct{Primitive TreePrimitiveV1; Parent TreeEndpointV1; Inputs []TreeOutpointV1}
func (*Reader) CheckTreeRootReadV1(*OperationAccount,TreeRootReadV1)error{return nil}
func (*Reader) DeriveTreeRootV1(*OperationAccount,TreeRootReadV1)([32]byte,error){return [32]byte{},nil}
type TreeObservationKindV1 uint8
type TreeObservationV1 struct{DatabaseID [32]byte; Generation uint64; Block [32]byte; Height uint64; Key [46]byte; Primitive int; Rank,KeyLength uint8; Position TreePositionV1; Kind TreeObservationKindV1; OriginalImage,OriginalReference bool}
type EngineClass string
const EngineIntegrity EngineClass="Integrity"
type EngineError struct{TreeObservation *TreeObservationV1; Class EngineClass}
func (*EngineError) Error()string{return ""}
type UTXOValue struct{Value uint64; CovenantType uint16; CovenantData []byte; CreationHeight uint64; Coinbase bool}
func DecodeUTXOValue([]byte)(UTXOValue,error){return UTXOValue{},nil}
func (*Reader) Get(DBI,[]byte)([]byte,bool,error){return nil,false,nil}
func UTXOKey(uint64,[32]byte,uint32)([]byte,error){return nil,nil}
func MetaKey(byte,uint64)([]byte,error){return nil,nil}
type TreeEventKindV1 uint8
const(TreeEventSpendV1 TreeEventKindV1=1; TreeEventCreateV1 TreeEventKindV1=2)
type TreeEventV1 struct{Kind TreeEventKindV1; Outpoint TreeOutpointV1; TxIndex,InputIndex uint32; FrameOffset uint64; FrameLength uint32}
type LargeImageKindV1 uint8
const LargeImageBlockBodyV1 LargeImageKindV1=1
type LargeImageSelectorV1 struct{Kind LargeImageKindV1; Hash [32]byte}
type LargeImageRowV1 struct{}
func (LargeImageRowV1) Present()bool{return false}
func (LargeImageRowV1) Length()uint64{return 0}
func (LargeImageRowV1) ReadAt([]byte,uint64)(int,error){return 0,nil}
func (*Reader) VisitLargeImageV1(LargeImageSelectorV1,func(LargeImageRowV1)error)error{return nil}
func (LargeImageRowV1) Key()[]byte{return nil}
const LargeImageUndoFamilyV1 LargeImageKindV1=2
type MutationBindingV1 struct{}
func (*Reader) MutationBindingV1()(MutationBindingV1,error){return MutationBindingV1{},nil}
type CleanupSpanKindV1 uint8
const(CleanupSpanGenerationV1 CleanupSpanKindV1=1; CleanupSpanBlocksV1 CleanupSpanKindV1=2; CleanupSpanUndoV1 CleanupSpanKindV1=3; CleanupSpanSideV1 CleanupSpanKindV1=4)
type CleanupSpanV1 struct{Kind CleanupSpanKindV1; GenerationID,FirstHeight,LastHeight,NextHeight uint64}
type CleanupV1 struct{Spans []CleanupSpanV1}
type SelectedSideV1 struct{GenerationID,F,TipHeight uint64; TipHash [32]byte; CumulativeChainwork [40]byte; RowCount uint16; LogicalBytes uint64}
type AuthorityPointV1 struct{Height uint64; BlockHash [32]byte}
type DetachedSuffixEntryV1 struct{Height uint64; Hash [32]byte; BlockBytesLen uint64}
type DetachedSuffixV1 struct{Entries []DetachedSuffixEntryV1; Cursor AuthorityPointV1; EntryCount uint16; LogicalBytes uint64}
type StorageProfileV1 uint8
type StoragePhaseV1 uint8
type StorageLifecycleV1 uint8
const(MaxMetadataBytes=1_048_576; StorageProfileArchiveV1 StorageProfileV1=2; StorageLifecycleStableV1 StorageLifecycleV1=1; StorageLifecycleRecoveryRequiredV1 StorageLifecycleV1=2; StoragePhaseNoneV1 StoragePhaseV1=1; StoragePhasePruneGCV1 StoragePhaseV1=2; StoragePhaseReplayV1 StoragePhaseV1=3)
type ReplayCursorKindV1 uint8
type ReplayCursorV1 struct{Kind ReplayCursorKindV1; Height uint64; BlockHash [32]byte}
type RecoveryTargetV1 struct{ChainID,GenesisHash,TipHash [32]byte; TipHeight uint64; CumulativeChainwork [40]byte}
type ReplayV1 struct{TargetProfile StorageProfileV1; TargetGenerationID uint64; Target RecoveryTargetV1; Cursor ReplayCursorV1}
type TreeSourceKindV1 uint8
const TreeSourceImageV1 TreeSourceKindV1=2
type TreeProgressKindV1 uint8
const(TreeProgressPartialV1 TreeProgressKindV1=1; TreeProgressCompleteV1 TreeProgressKindV1=2)
type TreeProgressV1 struct{Kind TreeProgressKindV1; Payload []byte}
type TreeSourceIntentKindV1 uint8
const TreeSourceIntentImageV1 TreeSourceIntentKindV1=1
type TreeSourceIntentV1 struct{Kind TreeSourceIntentKindV1; Payload []byte}
type StorageAuthorityV1 struct{Version uint8; ActiveProfile StorageProfileV1; B,U,ActiveGenerationID,NextGenerationID uint64; Phase StoragePhaseV1; Lifecycle StorageLifecycleV1; Cleanup *CleanupV1; Replay *ReplayV1; SelectedSide *SelectedSideV1; DetachedSuffix *DetachedSuffixV1}
type TreeAuthorityV1 struct{Authority StorageAuthorityV1; LagGenerationID,TargetLagGenerationID uint64; SourceKind TreeSourceKindV1; Progress TreeProgressV1; SourceIntent *TreeSourceIntentV1}
func (TreeAuthorityV1) Encode()([]byte,error){return nil,nil}
func (*Reader) ReadTreeAuthorityV1()(TreeAuthorityV1,bool,error){return TreeAuthorityV1{},false,nil}
type TreeTopKindV1 uint8
const(TreeTopEmptyV1 TreeTopKindV1=iota; TreeTopLeafV1; TreeTopBranchV1)
type TreeTopV1 struct{Kind TreeTopKindV1; Node *TreeNodeIDV1}
type RootBindingV1 struct{DatabaseID [32]byte; CommitmentVersion uint8; ChainID,GenesisHash,RootDigest [32]byte; Endpoint TreeEndpointV1; Assurance TreeAssuranceV1; Top TreeTopV1}
func (RootBindingV1) Encode()([]byte,error){return nil,nil}
type TreeEvidenceV1 struct{OriginalDatabaseID [32]byte; OriginalCurrentID,OriginalLagID uint64; Payload []byte}
func (TreeEvidenceV1) Encode()([]byte,error){return nil,nil}
type TreeAssuranceKindV1 uint8
const(TreeAssuranceFullHistoryV1 TreeAssuranceKindV1=1; TreeAssuranceImportedBaseV1 TreeAssuranceKindV1=2)
type TreeOriginalRoleV1 uint8
const(TreeOriginalCurrentV1 TreeOriginalRoleV1=1; TreeOriginalLagV1 TreeOriginalRoleV1=2)
type TreeImportReferenceV1 struct{OriginalDatabaseID [32]byte; OriginalCurrentID,OriginalLagID uint64; OriginalRole TreeOriginalRoleV1; EvidenceID [32]byte}
type TreeAssuranceV1 struct{Kind TreeAssuranceKindV1; Import *TreeImportReferenceV1}
type TreeRoleSelectorV1 uint8
const(TreeRoleCurrentV1 TreeRoleSelectorV1=1; TreeRoleLagV1 TreeRoleSelectorV1=2)
type TreeRoleCountersV1 struct{LogicalStateBytes,UTXOCount uint64}
type TreeRoleObservationV1 struct{Role TreeRoleSelectorV1; Generation uint64; Binding RootBindingV1; Counters TreeRoleCountersV1}
type TreePairQualificationV1 struct{Current,Lag TreeRoleObservationV1}
func (TreePairQualificationV1) HealthyOn(*Reader)bool{return false}
func (*Reader) MatchesTreeDatabaseIDV1([32]byte)(bool,error){return false,nil}
func DecodeRootBindingV1([]byte)(RootBindingV1,error){return RootBindingV1{},nil}
func (*Reader) ReadTreeRootBindingV1(uint64)(RootBindingV1,bool,error){return RootBindingV1{},false,nil}
func DecodeLogicalCounterValue([]byte)(uint64,uint64,error){return 0,0,nil}
type ConsultedRow struct{DBI DBI; Key []byte}
type CanonicalOwnerResultV1 struct{Height uint64; Owned bool; Entry []byte; Rows []ConsultedRow}
func (*Reader) CanonicalOwnerV1(uint64,[32]byte)(CanonicalOwnerResultV1,error){return CanonicalOwnerResultV1{},nil}
func (*Reader) RequireCanonicalOwnerVerificationV1()error{return nil}
func (*Reader) ReadRequiredSideLink(uint64,uint64)([]byte,error){return nil,nil}
type OptionalSideValueV1 struct{Value []byte; Present bool}
func (*Reader) GetOptionalSide(DBI,[]byte)(OptionalSideValueV1,error){return OptionalSideValueV1{},nil}
func (*Reader) GetInitial148OptionalSide(DBI,[]byte)(OptionalSideValueV1,error){return OptionalSideValueV1{},nil}
type ObsoleteClassV1 uint8
const(ObsoleteUTXOV1 ObsoleteClassV1=1; ObsoleteIndexV1 ObsoleteClassV1=2; ObsoleteCounterV1 ObsoleteClassV1=3; ObsoleteDerivedV1 ObsoleteClassV1=4; ObsoleteNodeV1 ObsoleteClassV1=5; ObsoleteRootV1 ObsoleteClassV1=6)
type ObsoleteRowV1 struct{}
func (ObsoleteRowV1) Key()[]byte{return nil}
func (ObsoleteRowV1) Length()uint64{return 0}
func (ObsoleteRowV1) ReadAt([]byte,uint64)(int,error){return 0,nil}
type ObsoletePageV1 struct{Rows []ObsoleteRowV1; Next []byte; Stop uint8}
const PrefixPageExhausted uint8=1
type PrefixRow struct{Key,Value []byte}
type PrefixPage struct{Rows []PrefixRow; Stop uint8}
type ConfigV1 struct{}
const(MaxPrefixPageRows uint32=1_440; Initial148HeaderBytes=148; Initial148MaxBlockBytes=68_000_157)
func (*OperationAccount) IsLaneOperationV1()bool{return false}
func (*Reader) ObsoleteGenerationPageV1(uint64,ObsoleteClassV1,[]byte,uint32)(ObsoletePageV1,error){return ObsoletePageV1{},nil}
type TreeNodeKindV1 uint8
const(TreeNodeLeafV1 TreeNodeKindV1=1; TreeNodeBranchV1 TreeNodeKindV1=2)
type TreeNodeIDV1 struct{Kind TreeNodeKindV1; RoutingKey [36]byte; Depth uint16; Prefix [36]byte}
type EntryInventoryRowV1 struct{Source,Artifact,Role,Projection uint8; Generation,Height,Count,IndexCount,Length uint64; Hash [32]byte; Node TreeNodeIDV1; Key []byte; Present bool}
type EntryInventoryFailureV1 struct{Source,Artifact,Role,Access,Observation uint8; ProjectedHeaderCanonical bool; Generation,Height uint64; Hash [32]byte; Key,Prefix []byte; SourceError error}
func DecodeTreeNodeKey([]byte)(uint64,TreeNodeIDV1,error){return 0,TreeNodeIDV1{},nil}
func ValidateRow(DBI,[]byte,[]byte)error{return nil}
type StartupCanonicalCompletionV1 uint8
const StartupCanonicalNotCompleteV1 StartupCanonicalCompletionV1 = 0
const StartupCanonicalActiveAndReplayCompleteV1 StartupCanonicalCompletionV1 = 1
func (*Store) StartupVerifyCanonicalV1(func(*Reader) (StartupCanonicalCompletionV1,error)) (error,bool) { return nil,false }
`, 0)
	logicalMDBXAssert(t, err == nil, "startup type evidence: %v", err)
	pkg, err := (&types.Config{}).Check("github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx", fset, []*ast.File{file}, nil)
	logicalMDBXAssert(t, err == nil, "startup type evidence check: %v", err)
	return pkg
}

func startupCensusUses(t *testing.T, fset *token.FileSet, files []*ast.File, info *types.Info, parents map[ast.Node]ast.Node, native *types.Package) {
	t.Helper()
	storeType := native.Scope().Lookup("Store").Type()
	nativeMethod := types.NewMethodSet(types.NewPointer(storeType)).Lookup(native, "StartupVerifyCanonicalV1").Obj()
	completionType := native.Scope().Lookup("StartupCanonicalCompletionV1").Type()
	completion := native.Scope().Lookup("StartupCanonicalActiveAndReplayCompleteV1")
	var verify, public types.Object
	var finalVerifyReturn *ast.ReturnStmt
	for _, file := range files {
		if !strings.HasSuffix(fset.Position(file.Pos()).Filename, "startup_mdbx_cgo.go") {
			continue
		}
		for _, declaration := range file.Decls {
			if fn, ok := declaration.(*ast.FuncDecl); ok && fn.Name.Name == "verify" && len(fn.Body.List) != 0 {
				finalVerifyReturn, _ = fn.Body.List[len(fn.Body.List)-1].(*ast.ReturnStmt)
			}
		}
	}
	for id, object := range info.Defs {
		if !strings.HasSuffix(fset.Position(id.Pos()).Filename, "startup_mdbx_cgo.go") {
			continue
		}
		if id.Name == "verify" {
			verify = object
		}
		if id.Name == "VerifyPersistedReplayStartupMDBX" {
			public = object
		}
	}
	logicalMDBXAssert(t, verify != nil && public != nil && finalVerifyReturn != nil, "startup census resolved no uses: producer definitions")
	owner := func(node ast.Node) string {
		for node = parents[node]; node != nil; node = parents[node] {
			if fn, ok := node.(*ast.FuncDecl); ok {
				return fn.Name.Name
			}
		}
		return ""
	}
	uses, producers := 0, 0
	for id, object := range info.Uses {
		if object == public {
			t.Fatalf("startup lost dormancy: public consumer at %s", fset.Position(id.Pos()))
		}
		if object == nativeMethod {
			selector, selected := parents[id].(*ast.SelectorExpr)
			call, direct := parents[selector].(*ast.CallExpr)
			logicalMDBXAssert(t, selected && direct && call.Fun == selector && len(call.Args) == 1 && owner(id) == "VerifyPersistedReplayStartupMDBX", "unapproved startup caller at %s", fset.Position(id.Pos()))
			callback, ok := call.Args[0].(*ast.SelectorExpr)
			logicalMDBXAssert(t, ok && info.Uses[callback.Sel] == verify, "unapproved startup checker at %s", fset.Position(id.Pos()))
			uses++
		}
		if object == completion {
			producers++
		}
	}
	logicalMDBXAssert(t, uses == 1 && producers == 1, "startup census resolved no uses: callers%d/completion%d", uses, producers)
	for _, file := range files {
		ast.Inspect(file, func(node ast.Node) bool {
			if id, ok := node.(*ast.Ident); ok && (id.Name == "StartupVerifyCanonicalV1" || id.Name == "StartupCanonicalActiveAndReplayCompleteV1" || id.Name == "VerifyPersistedReplayStartupMDBX") && info.Defs[id] == nil {
				logicalMDBXAssert(t, info.Uses[id] != nil, "startup census resolved no uses: %s at %s", id.Name, fset.Position(id.Pos()))
			}
			if expr, ok := node.(ast.Expr); ok {
				value := info.Types[expr]
				// A helper/conversion with a nonconstant typed outcome must not
				// bypass the sole final producer by hiding its numeric literal.
				if value.IsValue() && types.Identical(value.Type, completionType) && (value.Value == nil || value.Value.ExactString() != "0") {
					ret, returning := parents[expr].(*ast.ReturnStmt)
					logicalMDBXAssert(t, returning && ret == finalVerifyReturn && len(ret.Results) == 2 && ret.Results[0] == expr && owner(expr) == "verify", "unapproved completion producer at %s", fset.Position(expr.Pos()))
				}
			}
			return true
		})
	}
}

type logicalMDBXStubImporter struct {
	native, consensus, scanner *types.Package
	local                      map[string]*types.Package
}

func (i logicalMDBXStubImporter) Import(path string) (*types.Package, error) {
	if i.consensus != nil && path == "github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/consensus" {
		return i.consensus, nil
	}
	if i.native != nil && path == i.native.Path() {
		return i.native, nil
	}
	if i.scanner != nil && path == i.scanner.Path() {
		return i.scanner, nil
	}
	if pkg := i.local[path]; pkg != nil {
		return pkg, nil
	}
	pkg := types.NewPackage(path, path[strings.LastIndex(path, "/")+1:])
	pkg.MarkComplete()
	return pkg, nil
}

const genesisMDBXPublishedHex = "0100000000000000000000000000000000000000000000000000000000000000000000006f732e615e2f43337a53e9884adba7da32257d5bb5701adc7ed0bd406f2df91340e49e6900000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff00000000000000000101000000000000000000000000010000000000000000000000000000000000000000000000000000000000000000ffffffff00ffffffff0200407a10f35a0000000021018448b91b88d1a6fbb65e872b72c381b2a9f3ce286a232f56309667f639dd72790000000000000000020020b716a4b7f4c0fab665298ab9b8199b601ab9fa7e0a27f0713383f34cf37071a8000000000000"

func genesisMDBXHex(text string) []byte { return logicalMDBXMust(hex.DecodeString(text)) }

func genesisMDBXFixture() ([]byte, [32]byte, [32]byte) {
	return genesisMDBXHex(genesisMDBXPublishedHex), [32]byte(genesisMDBXHex("88f8a9acdeeb902e27aa2fdcb8c46ecf818bf68dec5273ec1bcc5084e2333103")), [32]byte(genesisMDBXHex("8d48b863805b96e5fcb79ee9652cd6257ae352b2f52088af921212039f9e8aff"))
}

func genesisMDBXBoot(t *testing.T, profile mdbx.StorageProfileV1) (*mdbx.Store, *mdbx.OperationReservationOwner, func() *mdbx.Store) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "db")
	cfg := mdbx.ConfigV1{Lower: 1 << 20, Now: 2 << 20, Upper: 256 << 20, Growth: 1 << 20, Shrink: 2 << 20, PageSize: 4096, MaxReaders: 492}
	store, err := mdbx.Create(path, cfg)
	logicalMDBXAssert(t, err == nil, "genesis store: %v", err)
	t.Cleanup(func() { _ = store.Close() })
	owner, err := reservationRemaining(t, 154_611_151)
	logicalMDBXAssert(t, err == nil, "genesis owner: %v", err)
	truth, stage, err := store.BootstrapStorageV1(profile, owner)
	logicalMDBXAssert(t, err == nil && truth == 2 && stage == 3, "genesis bootstrap: %v/%v/%v", truth, stage, err)
	return store, owner, func() *mdbx.Store {
		logicalMDBXAssert(t, store.Close() == nil, "genesis close")
		store, err = mdbx.Open(path, cfg)
		logicalMDBXAssert(t, err == nil, "genesis reopen: %v", err)
		return store
	}
}

func genesisMDBXRun(store *mdbx.Store, owner *mdbx.OperationReservationOwner) GenesisMDBXOutcome {
	block, chain, hash := genesisMDBXFixture()
	return ConnectPublishedGenesisMDBX(store, owner, block, block, chain, hash)
}

func genesisMDBXReturned(t testing.TB, out GenesisMDBXOutcome, result string, truth, stage uint8, label string) {
	t.Helper()
	logicalMDBXAssert(t, out.Result == result && uint8(out.Truth) == truth && uint8(out.Stage) == stage, "%s: %+v", label, out)
	if result == "ACCEPTED" {
		logicalMDBXAssert(t, out.Err == nil && out.State != nil && out.Summary != nil, "%s: missing validated payload: %+v", label, out)
	} else {
		logicalMDBXAssert(t, out.Err != nil && out.State == nil && out.Summary == nil, "%s: refusal payload: %+v", label, out)
	}
}

// Each snapshot owns independent bytes of the complete active image, including undo and staged rows.
func genesisMDBXSnapshot(t *testing.T, store *mdbx.Store, g uint64) (rows []mdbx.PrefixRow) {
	t.Helper()
	_, _, hash := genesisMDBXFixture()
	err := store.View(func(reader *mdbx.Reader) error {
		for _, item := range []struct {
			rank uint8
			key  []byte
		}{{0, []byte{0}}, {0, []byte{1}}, {0, []byte{2}}, {0, binary.BigEndian.AppendUint64([]byte{0x10}, g)}, {3, hash[:]}, {4, hash[:]}} {
			value, present, err := reader.Get(logicalMDBXDBIs[item.rank], item.key)
			if err != nil {
				return err
			}
			if present {
				rows = append(rows, mdbx.PrefixRow{Key: append([]byte{item.rank}, item.key...), Value: value})
			}
		}
		for _, rank := range []uint8{1, 2, 5, 6} {
			prefix := binary.BigEndian.AppendUint64(nil, g)
			if rank == 5 {
				prefix = hash[:]
			}
			page, err := reader.PrefixPage(logicalMDBXDBIs[rank], prefix, nil, 1440, 154_611_151)
			if err != nil {
				return err
			}
			logicalMDBXAssert(t, page.Stop == 1, "genesis snapshot incomplete: %d", page.Stop)
			for _, row := range page.Rows {
				rows = append(rows, mdbx.PrefixRow{Key: append([]byte{rank}, row.Key...), Value: row.Value})
			}
		}
		return nil
	})
	logicalMDBXAssert(t, err == nil, "genesis snapshot: %v", err)
	return rows
}

func genesisMDBXExpected(t *testing.T, store *mdbx.Store, g uint64, authority []byte, label string) {
	t.Helper()
	block, _, hash := genesisMDBXFixture()
	key := binary.BigEndian.AppendUint64(nil, g)
	utxoKey := append(append(bytes.Clone(key), genesisMDBXHex("f726016007c9e0c47c2ed35f66dcace4e5a2b6fd39a97bec14e8e1967850854f")...), 0, 0, 0, 0)
	utxo := genesisMDBXHex("00407a10f35a0000000021018448b91b88d1a6fbb65e872b72c381b2a9f3ce286a232f56309667f639dd7279000000000000000001")
	index := append(hash[:32:32], make([]byte, 72)...)
	index[103] = 1
	manifest := make([]byte, 33)
	manifest[0], manifest[28] = 1, 1
	rows := genesisMDBXSnapshot(t, store, g)
	logicalMDBXAssert(t, len(rows) == 9, "%s: got %d finite rows", label, len(rows))
	logicalMDBXWantImage(t, store, [3][]byte{{0}, {2}, authority}, [3][]byte{{0}, append([]byte{0x10}, key...), genesisMDBXHex("00000000000000590000000000000001")}, [3][]byte{{1}, utxoKey, utxo}, [3][]byte{{2}, append(bytes.Clone(key), make([]byte, 8)...), index}, [3][]byte{{3}, hash[:], block[:116]}, [3][]byte{{4}, hash[:], block}, [3][]byte{{5}, append(hash[:32:32], 0), manifest})
	// The genesis owner row: BE64(g) || genesis hash holding height zero.
	logicalMDBXWantImage(t, store, [3][]byte{{7}, append(bytes.Clone(key), hash[:]...), make([]byte, 8)})
}

func genesisMDBXReadmission(t *testing.T, owner *mdbx.OperationReservationOwner) {
	t.Helper()
	entered := false
	err := owner.WithReservation(154_611_151, func() error { entered = true; return nil })
	logicalMDBXAssert(t, entered && err == nil, "genesis reservation boundary drifted: released=%v err=%v", entered, err)
}

func TestGenesisMDBX(t *testing.T) {
	for _, profile := range []mdbx.StorageProfileV1{1, 2} {
		name := map[mdbx.StorageProfileV1]string{1: "fresh_pruned", 2: "fresh_archive"}[profile]
		t.Run(name, func(t *testing.T) {
			store, owner, _ := genesisMDBXBoot(t, profile)
			out := genesisMDBXRun(store, owner)
			genesisMDBXReturned(t, out, "ACCEPTED", 2, 3, "genesis complete image drifted")
			authority := logicalMDBXAuthorityLiteral()
			authority[1] = byte(profile)
			genesisMDBXExpected(t, store, 1, authority, "genesis complete image drifted")
			logicalMDBXAssert(t, len(out.State.Utxos) == 1 && out.State.AlreadyGenerated.Sign() == 0 && out.Summary.UtxoCount == 1 && out.Summary.AlreadyGenerated == (Uint128{}) && out.Summary.AlreadyGeneratedN1 == (Uint128{}), "genesis complete image drifted: %+v", out.Summary)
			genesisMDBXReadmission(t, owner)
		})
	}
	t.Run("context", genesisMDBXTestContext)
	t.Run("identity", genesisMDBXTestIdentity)
	t.Run("validation_context", func(t *testing.T) {
		store, owner, _ := genesisMDBXBoot(t, 1)
		out := genesisMDBXRun(store, owner)
		genesisMDBXReturned(t, out, "ACCEPTED", 2, 3, "genesis validation context drifted")
		logicalMDBXAssert(t, out.Summary.SumFees == (Uint128{}) && out.Summary.SigTaskCount == 0 && out.Summary.WorkerPanics == 0 && out.State.AlreadyGenerated.Sign() == 0 && len(out.State.Utxos) == 1, "genesis validation context drifted: %+v", out.Summary)
	})
	t.Run("prestate", genesisMDBXTestPrestate)
	t.Run("nondefault", genesisMDBXTestNondefault)
	t.Run("reuse_mask", genesisMDBXTestReuse)
	t.Run("artifact_order", genesisMDBXTestArtifacts)
	t.Run("budget", genesisMDBXTestBudget)
	t.Run("image_payload", genesisMDBXTestProjection)
	t.Run("reopen", func(t *testing.T) {
		for _, reuse := range []bool{false, true} {
			store, owner, reopen := genesisMDBXBoot(t, 1)
			if reuse {
				logicalMDBXSeed(t, store, genesisMDBXTestArtifactsRows()...)
			}
			genesisMDBXReturned(t, genesisMDBXRun(store, owner), "ACCEPTED", 2, 3, "genesis reopen image drifted")
			old := genesisMDBXSnapshot(t, store, 1)
			store = reopen()
			genesisMDBXExpected(t, store, 1, logicalMDBXAuthorityLiteral(), "genesis reopen image drifted")
			genesisMDBXReturned(t, genesisMDBXRun(store, owner), "STALE_LOCAL_PLAN", 1, 1, "genesis reopen image drifted")
			logicalMDBXAssert(t, reflect.DeepEqual(old, genesisMDBXSnapshot(t, store, 1)), "genesis reopen image drifted: second call changed OLD")
			genesisMDBXReadmission(t, owner)
		}
	})
	t.Run("isolation", func(t *testing.T) {
		store, owner, reopen := genesisMDBXBoot(t, 1)
		block, chain, hash := genesisMDBXFixture()
		published := bytes.Clone(block)
		out := ConnectPublishedGenesisMDBX(store, owner, block, published, chain, hash)
		genesisMDBXReturned(t, out, "ACCEPTED", 2, 3, "genesis output alias drifted")
		logicalMDBXFlip(block, published)
		for _, entry := range out.State.Utxos {
			logicalMDBXAssert(t, bytes.Equal(entry.CovenantData, genesisMDBXHex("018448b91b88d1a6fbb65e872b72c381b2a9f3ce286a232f56309667f639dd7279")), "genesis output alias drifted")
			logicalMDBXFlip(entry.CovenantData)
		}
		genesisMDBXExpected(t, reopen(), 1, logicalMDBXAuthorityLiteral(), "genesis output alias drifted")
	})
	t.Run("cached_terminal", genesisMDBXTestCached)
}

func genesisMDBXTestContext(t *testing.T) {
	block, chain, hash := genesisMDBXFixture()
	wrongChain, wrongHash := chain, hash
	wrongChain[0], wrongHash[0] = wrongChain[0]^1, wrongHash[0]^1
	for _, row := range []struct {
		name        string
		published   []byte
		chain, hash [32]byte
	}{
		{"chain-zero", block, [32]byte{}, hash},
		{"chain-wrong", block, wrongChain, hash},
		{"hash-zero", block, chain, [32]byte{}},
		{"hash-wrong", block, chain, wrongHash},
		{"length-short", block[:265], chain, hash},
		{"length-long", append(bytes.Clone(block), 0), chain, hash},
	} {
		t.Run(row.name, func(t *testing.T) {
			store, owner, _ := genesisMDBXBoot(t, 1)
			old := genesisMDBXSnapshot(t, store, 1)
			out := ConnectPublishedGenesisMDBX(store, owner, block, row.published, row.chain, row.hash)
			genesisMDBXReturned(t, out, "TERMINAL_LOCAL_INVARIANT(evidence)", 1, 1, "genesis context binding drifted")
			logicalMDBXAssert(t, reflect.DeepEqual(old, genesisMDBXSnapshot(t, store, 1)), "genesis context binding drifted: OLD changed")
			genesisMDBXReadmission(t, owner)
		})
	}
}

func genesisMDBXTestIdentity(t *testing.T) {
	block, chain, hash := genesisMDBXFixture()
	changed, nonGenesis := bytes.Clone(block), bytes.Clone(block)
	changed[190] ^= 1
	nonGenesis[4] = 1
	for i, candidate := range [][]byte{nil, {}, block[:116], block[:265], append(bytes.Clone(block), 0), changed, nonGenesis} {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			store, owner, _ := genesisMDBXBoot(t, 1)
			old := genesisMDBXSnapshot(t, store, 1)
			out := ConnectPublishedGenesisMDBX(store, owner, candidate, block, chain, hash)
			genesisMDBXReturned(t, out, "CONSENSUS_INVALID", 1, 1, "genesis identity refusal drifted")
			e, ok := out.Err.(*TxError) //nolint:errorlint // Identity refusal must retain the direct consensus error.
			logicalMDBXAssert(t, ok && e.Code == "BLOCK_ERR_LINKAGE_INVALID" && e.Error() == "BLOCK_ERR_LINKAGE_INVALID: block does not match published genesis", "genesis identity refusal drifted: %v", out.Err)
			logicalMDBXAssert(t, reflect.DeepEqual(old, genesisMDBXSnapshot(t, store, 1)), "genesis identity refusal drifted: OLD changed")
			genesisMDBXReadmission(t, owner)
		})
	}
}

func genesisMDBXTestPrestate(t *testing.T) {
	for _, variant := range []string{"authority-absent", "phase", "canonical-zero", "canonical-one", "counter-absent", "counter-bytes", "counter-entries", "ghost-utxo"} {
		t.Run(variant, func(t *testing.T) {
			store, owner, _ := genesisMDBXBoot(t, 1)
			_, _, hash := genesisMDBXFixture()
			row := mdbx.Mutation{DBI: logicalMDBXDBIs[0], Key: []byte{2}, BeforePresent: true, AfterKind: mdbx.AfterAbsent}
			result := "TERMINAL_STORE_INTEGRITY(canonical)"
			var pair []mdbx.Mutation
			switch variant {
			case "authority-absent":
				store, row = logicalMDBXStore(t), mdbx.Mutation{DBI: logicalMDBXDBIs[0], Key: []byte{0x10, 0, 0, 0, 0, 0, 0, 0, 1}, AfterKind: mdbx.AfterLiteral, Literal: make([]byte, 16)}
			case "phase":
				a := mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: 1, ActiveGenerationID: 1, NextGenerationID: 3, Phase: 2, Lifecycle: 1, Cleanup: &mdbx.CleanupV1{Spans: []mdbx.CleanupSpanV1{{Kind: 1, GenerationID: 2}}}}
				row.AfterKind, row.Literal, result = mdbx.AfterLiteral, logicalMDBXMust(a.Encode()), "STALE_LOCAL_PLAN"
			case "canonical-zero", "canonical-one":
				height := uint64(0)
				if variant == "canonical-one" {
					height = 1
				}
				row = mdbx.Mutation{DBI: logicalMDBXDBIs[2], Key: logicalMDBXMust(mdbx.HeightKey(1, height)), AfterKind: mdbx.AfterLiteral, Literal: mdbx.ChainValue(hash, [32]byte{}, [40]byte{39: 1})}
				pair = []mdbx.Mutation{{DBI: logicalMDBXDBIs[7], Key: append([]byte{0, 0, 0, 0, 0, 0, 0, 1}, hash[:]...), AfterKind: mdbx.AfterLiteral, Literal: binary.BigEndian.AppendUint64(nil, height)}}
				result = "STALE_LOCAL_PLAN"
			case "counter-absent", "counter-bytes", "counter-entries":
				row.Key = []byte{0x10, 0, 0, 0, 0, 0, 0, 0, 1}
				if variant != "counter-absent" {
					row.AfterKind, row.Literal = mdbx.AfterLiteral, make([]byte, 16)
					if variant == "counter-bytes" {
						row.Literal[7] = 1
					} else {
						row.Literal[15] = 1
					}
				}
			case "ghost-utxo":
				row = mdbx.Mutation{DBI: logicalMDBXDBIs[1], Key: logicalMDBXMust(mdbx.UTXOKey(1, [32]byte{1}, 2)), AfterKind: mdbx.AfterLiteral, Literal: logicalMDBXValue(UtxoEntry{Value: 1})}
			}
			logicalMDBXSeed(t, store, append(pair, row)...)
			old := genesisMDBXSnapshot(t, store, 1)
			genesisMDBXReturned(t, genesisMDBXRun(store, owner), result, 1, 1, "genesis prestate admission drifted")
			logicalMDBXAssert(t, reflect.DeepEqual(old, genesisMDBXSnapshot(t, store, 1)), "genesis prestate admission drifted: OLD changed")
			genesisMDBXReadmission(t, owner)
		})
	}
}

func genesisMDBXNondefault(t *testing.T, store *mdbx.Store, profile mdbx.StorageProfileV1, options bool) []byte {
	t.Helper()
	a := mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: profile, ActiveGenerationID: 7, NextGenerationID: 9, Phase: 1, Lifecycle: 1}
	if options {
		a.ExcludedInvalidBranch = &mdbx.InvalidBranchV1{FirstInvalidHeight: 1, FirstInvalidBlockHash: [32]byte{2}, ExactConsensusError: []byte("BLOCK_ERR_PARSE")}
		a.SelectedSide = &mdbx.SelectedSideV1{GenerationID: 8, F: 0, TipHeight: 1, TipHash: [32]byte{3}, CumulativeChainwork: [40]byte{39: 1}, RowCount: 1, LogicalBytes: 1}
	}
	authority := logicalMDBXMust(a.Encode())
	logicalMDBXSeed(t, store, mdbx.Mutation{DBI: logicalMDBXDBIs[0], Key: []byte{2}, BeforePresent: true, AfterKind: mdbx.AfterLiteral, Literal: authority}, logicalMDBXCounterRow(false, 0, 0), mdbx.Mutation{DBI: logicalMDBXDBIs[2], Key: logicalMDBXMust(mdbx.HeightKey(6, 3)), AfterKind: mdbx.AfterLiteral, Literal: mdbx.ChainValue([32]byte{3}, [32]byte{2}, [40]byte{39: 4})},
		mdbx.Mutation{DBI: logicalMDBXDBIs[7], Key: append([]byte{0, 0, 0, 0, 0, 0, 0, 6, 3}, make([]byte, 31)...), AfterKind: mdbx.AfterLiteral, Literal: []byte{0, 0, 0, 0, 0, 0, 0, 3}})
	return authority
}

func genesisMDBXTestNondefault(t *testing.T) {
	for _, profile := range []mdbx.StorageProfileV1{1, 2} {
		for _, options := range []bool{false, true} {
			store, owner, reopen := genesisMDBXBoot(t, profile)
			authority := genesisMDBXNondefault(t, store, profile, options)
			other := genesisMDBXSnapshot(t, store, 6)
			genesisMDBXReturned(t, genesisMDBXRun(store, owner), "ACCEPTED", 2, 3, "genesis preserved authority drifted")
			genesisMDBXExpected(t, store, 7, authority, "genesis preserved authority drifted")
			logicalMDBXWantImage(t, store, [3][]byte{{0}, {0x10, 0, 0, 0, 0, 0, 0, 0, 1}, make([]byte, 16)}, [3][]byte{{2}, other[len(other)-1].Key[1:], other[len(other)-1].Value})
			genesisMDBXExpected(t, reopen(), 7, authority, "genesis preserved authority drifted")
		}
	}
}

func genesisMDBXTestArtifactsRows() []mdbx.Mutation {
	block, _, hash := genesisMDBXFixture()
	manifest := make([]byte, 33)
	manifest[0], manifest[28] = 1, 1
	return []mdbx.Mutation{{DBI: logicalMDBXDBIs[3], Key: hash[:], AfterKind: mdbx.AfterLiteral, Literal: block[:116]}, {DBI: logicalMDBXDBIs[4], Key: hash[:], AfterKind: mdbx.AfterLiteral, Literal: block}, {DBI: logicalMDBXDBIs[5], Key: append(hash[:32:32], 0), AfterKind: mdbx.AfterLiteral, Literal: manifest}}
}

func genesisMDBXTestReuse(t *testing.T) {
	for mask := 0; mask < 8; mask++ {
		t.Run(fmt.Sprint(mask), func(t *testing.T) {
			store, owner, _ := genesisMDBXBoot(t, 1)
			var seeds []mdbx.Mutation
			for i, row := range genesisMDBXTestArtifactsRows() {
				if mask&(1<<i) != 0 {
					seeds = append(seeds, row)
				}
			}
			if len(seeds) != 0 {
				logicalMDBXSeed(t, store, seeds...)
			}
			block, chain, hash := genesisMDBXFixture()
			var out GenesisMDBXOutcome
			old, inspected := genesisMDBXSnapshot(t, store, 1), errors.New("genesis Batch inspected")
			truth, stage, err := store.Update(func(reader *mdbx.Reader) (mdbx.Batch, error) {
				batch, err := genesisMDBXBatch(reader, block, chain, hash, &out)
				logicalMDBXAssert(t, err == nil && len(batch.Consulted) == 3+len(seeds) && len(batch.Mutations) == 7-len(seeds), "genesis consulted image incomplete: %+v/%v", batch, err)
				seen := make(map[string]bool)
				for _, row := range batch.Mutations {
					id := fmt.Sprintf("%d/%x", row.DBI.Rank, row.Key)
					logicalMDBXAssert(t, !seen[id], "genesis consulted image incomplete: duplicate mutation")
					seen[id] = true
				}
				for i, row := range batch.Consulted {
					id := fmt.Sprintf("%d/%x", row.DBI.Rank, row.Key)
					logicalMDBXAssert(t, !seen[id] && (i == 0 || batch.Consulted[i-1].DBI.Rank < row.DBI.Rank || batch.Consulted[i-1].DBI == row.DBI && bytes.Compare(batch.Consulted[i-1].Key, row.Key) < 0), "genesis consulted image incomplete: duplicate/unordered consulted")
					seen[id] = true
				}
				logicalMDBXAssert(t, len(seen) == 10, "genesis consulted image incomplete: union=%d", len(seen))
				return mdbx.Batch{}, inspected
			})
			logicalMDBXAssert(t, truth == 1 && stage == 1 && err == inspected && reflect.DeepEqual(old, genesisMDBXSnapshot(t, store, 1)), "genesis consulted image incomplete: inspection changed OLD") //nolint:errorlint // Preserve the exact callback sentinel.
			genesisMDBXReturned(t, genesisMDBXRun(store, owner), "ACCEPTED", 2, 3, "genesis consulted image incomplete")
			genesisMDBXExpected(t, store, 1, logicalMDBXAuthorityLiteral(), "genesis consulted image incomplete")
			genesisMDBXReadmission(t, owner)
		})
	}
}

func genesisMDBXTestArtifacts(t *testing.T) {
	for name, length := range map[string]int{"116": 116, "265": 265, "266": 266, "267": 267, "68000125": 68_000_125, "manifest": 33} {
		t.Run(name, func(t *testing.T) {
			store, owner, _ := genesisMDBXBoot(t, 1)
			rows := genesisMDBXTestArtifactsRows()
			artifact := "undo-v1"
			rows[2].Literal[28] = 2
			if name != "manifest" {
				bad := make([]byte, length)
				copy(bad, rows[1].Literal)
				if length == 266 {
					bad[190] ^= 1
				}
				rows[1].Literal, artifact = bad, "blocks-v1"
			}
			logicalMDBXSeed(t, store, rows...)
			old := genesisMDBXSnapshot(t, store, 1)
			out := genesisMDBXRun(store, owner)
			genesisMDBXReturned(t, out, "TERMINAL_STORE_INTEGRITY(canonical)", 1, 1, "genesis first artifact drifted")
			logicalMDBXAssert(t, out.Err.Error() == "genesis "+artifact+" differs from published artifact", "genesis first artifact drifted: %v", out.Err)
			logicalMDBXAssert(t, reflect.DeepEqual(old, genesisMDBXSnapshot(t, store, 1)), "genesis first artifact drifted: OLD changed")
			genesisMDBXReadmission(t, owner)
		})
	}
}

func genesisMDBXTestBudget(t *testing.T) {
	for _, outer := range []uint64{86_540_275, 86_540_276, 85_611_151} {
		for _, options := range []bool{false, true} {
			store, owner, _ := genesisMDBXBoot(t, 1)
			g := uint64(1)
			if options {
				genesisMDBXNondefault(t, store, 1, true)
				g = 7
			}
			old := genesisMDBXSnapshot(t, store, g)
			err := owner.WithReservation(outer, func() error {
				out := genesisMDBXRun(store, owner)
				if outer == 86_540_276 {
					genesisMDBXReturned(t, out, "LOCAL_RESOURCE_UNAVAILABLE(storage_capacity)", 1, 1, "genesis reservation boundary drifted")
					logicalMDBXAssert(t, reflect.DeepEqual(old, genesisMDBXSnapshot(t, store, g)), "genesis reservation boundary drifted: OLD changed")
				} else {
					genesisMDBXReturned(t, out, "ACCEPTED", 2, 3, "genesis reservation boundary drifted")
				}
				return nil
			})
			logicalMDBXAssert(t, err == nil, "genesis reservation boundary drifted: %v", err)
			genesisMDBXReadmission(t, owner)
		}
	}
	store, _, _ := genesisMDBXBoot(t, 1)
	for _, owner := range []*mdbx.OperationReservationOwner{nil, {}} {
		old := genesisMDBXSnapshot(t, store, 1)
		genesisMDBXReturned(t, genesisMDBXRun(store, owner), "TERMINAL_LOCAL_INVARIANT(evidence)", 1, 1, "genesis reservation boundary drifted")
		logicalMDBXAssert(t, reflect.DeepEqual(old, genesisMDBXSnapshot(t, store, 1)), "genesis reservation boundary drifted: OLD changed")
	}
	block, chain, hash := genesisMDBXFixture()
	genesisMDBXReturned(t, ConnectPublishedGenesisMDBX(nil, nil, nil, nil, chain, hash), "TERMINAL_LOCAL_INVARIANT(evidence)", 1, 1, "genesis reservation boundary drifted")
	// Identity wins over owner validity and context shape wins over identity.
	genesisMDBXReturned(t, ConnectPublishedGenesisMDBX(store, nil, nil, block, chain, hash), "CONSENSUS_INVALID", 1, 1, "genesis reservation boundary drifted")
	genesisMDBXReturned(t, ConnectPublishedGenesisMDBX(store, nil, nil, block, [32]byte{}, hash), "TERMINAL_LOCAL_INVARIANT(evidence)", 1, 1, "genesis reservation boundary drifted")
}

func genesisMDBXTestProjection(t *testing.T) {
	store, owner, _ := genesisMDBXBoot(t, 1)
	validated := genesisMDBXRun(store, owner)
	genesisMDBXReturned(t, validated, "ACCEPTED", 2, 3, "genesis image handoff drifted")
	engine := func(class string) *mdbx.EngineError {
		return &mdbx.EngineError{Class: mdbx.EngineClass(class), Operation: "update", Code: 28, Diagnostic: "pinned input"}
	}
	capacity, invariant, integrity := engine("Capacity"), engine("LocalInvariant"), engine("Integrity")
	committed := &mdbx.CommitError{Truth: 1, Cause: capacity}
	invalid := txerr(BLOCK_ERR_LINKAGE_INVALID, "block does not match published genesis")
	check := func(raw GenesisMDBXOutcome, entered, complete bool, result, label string, payload bool) {
		t.Helper()
		out := genesisMDBXProject(raw, entered, complete)
		logicalMDBXAssert(t, out.Result == result && out.Truth == raw.Truth && out.Stage == raw.Stage && out.Err == raw.Err, "%s: got %+v raw %+v", label, out, raw) //nolint:errorlint // Projection must preserve the raw error object.
		logicalMDBXAssert(t, payload && out.State == validated.State && out.Summary == validated.Summary || !payload && out.State == nil && out.Summary == nil, "genesis image handoff drifted: %+v", out)
	}
	for _, class := range []string{"Capacity", "Concurrency", "Transaction", "IO"} {
		err := engine(class)
		suffix := map[string]string{"Capacity": "storage_capacity", "Concurrency": "storage_concurrency", "Transaction": "storage_transaction", "IO": "storage_io"}[class]
		for _, row := range []struct {
			stage  mdbx.UpdateStage
			result string
		}{{1, "LOCAL_RESOURCE_UNAVAILABLE(" + suffix + ")"}, {2, "LOCAL_PERSISTENCE_ERROR(precommit)"}, {3, "TERMINAL_PERSISTENCE(old)"}} {
			raw := GenesisMDBXOutcome{Truth: 1, Stage: row.stage, Err: err, State: validated.State, Summary: validated.Summary}
			check(raw, true, true, row.result, "genesis stage mapping drifted", false)
			if class == "Capacity" {
				check(GenesisMDBXOutcome{Truth: 1, Stage: row.stage, Err: committed, State: validated.State, Summary: validated.Summary}, true, true, row.result, "genesis stage mapping drifted", false)
			}
		}
		kind := logicalStateCountersUnavailable
		if class == "Transaction" {
			kind = logicalStateCountersLocalInvariant
		}
		observed := genesisMDBXZeroCounter(logicalStateCounterRead{kind: kind, cause: err})
		logicalMDBXAssert(t, observed == err, "genesis image handoff drifted: counter cause identity") //nolint:errorlint // The counter must retain the original required-read error.
		check(GenesisMDBXOutcome{Truth: 1, Stage: 1, Err: observed, Result: "LOCAL_RESOURCE_UNAVAILABLE(state_view_read)"}, true, false, "LOCAL_RESOURCE_UNAVAILABLE(state_view_read)", "genesis image handoff drifted", false)
		for _, step := range []string{"state_view_read", "canonical_artifact_read"} {
			result := "LOCAL_RESOURCE_UNAVAILABLE(" + step + ")"
			check(GenesisMDBXOutcome{Truth: 1, Stage: 1, Err: err, Result: result}, true, false, result, "genesis image handoff drifted", false)
		}
	}
	for _, class := range []string{"Integrity", "StateMismatch", "InvalidInput", "LocalInvariant"} {
		result := "TERMINAL_LOCAL_INVARIANT(evidence)"
		if class == "Integrity" {
			result = "TERMINAL_STORE_INTEGRITY(canonical)"
		}
		for _, stage := range []mdbx.UpdateStage{1, 2} {
			check(GenesisMDBXOutcome{Truth: 1, Stage: stage, Err: engine(class)}, true, true, result, "genesis stage mapping drifted", false)
		}
	}
	for _, read := range []logicalStateCounterRead{{kind: 0}, {kind: 5}, {kind: 1, cause: capacity}, {kind: 2}, {kind: 3}, {kind: 4}, {kind: 4, cause: (*mdbx.EngineError)(nil)}} {
		err := genesisMDBXZeroCounter(read)
		check(GenesisMDBXOutcome{Truth: 1, Stage: 1, Err: err, Result: "LOCAL_RESOURCE_UNAVAILABLE(state_view_read)"}, true, false, "TERMINAL_LOCAL_INVARIANT(evidence)", "genesis image handoff drifted", false)
	}
	for _, row := range []struct {
		truth   mdbx.CommitTruth
		err     error
		result  string
		payload bool
	}{
		{2, nil, "ACCEPTED", true},
		{1, capacity, "TERMINAL_PERSISTENCE(old)", false},
		{2, capacity, "TERMINAL_PERSISTENCE(new)", true},
		{3, capacity, "TERMINAL_PERSISTENCE(neither_or_unreadable)", false},
		{2, &mdbx.CommitError{Truth: 2, Cause: capacity, ReadbackCause: integrity}, "TERMINAL_PERSISTENCE(new)", true},
		{3, &mdbx.CommitError{Truth: 3, Cause: capacity, ReadbackCause: invariant}, "TERMINAL_PERSISTENCE(neither_or_unreadable)", false},
	} {
		check(GenesisMDBXOutcome{Truth: row.truth, Stage: 3, State: validated.State, Summary: validated.Summary, Err: row.err}, true, true, row.result, "genesis image handoff drifted", row.payload)
	}
	for _, row := range []struct {
		cause        error
		step, result string
	}{
		{engine("Transaction"), "LOCAL_RESOURCE_UNAVAILABLE(canonical_artifact_read)", "LOCAL_RESOURCE_UNAVAILABLE(canonical_artifact_read)"},
		{engine("Transaction"), "", "TERMINAL_LOCAL_INVARIANT(evidence)"},
		{invariant, "LOCAL_RESOURCE_UNAVAILABLE(canonical_artifact_read)", "TERMINAL_LOCAL_INVARIANT(evidence)"},
		{invariant, "", "TERMINAL_LOCAL_INVARIANT(evidence)"},
		{capacity, "LOCAL_RESOURCE_UNAVAILABLE(canonical_artifact_read)", "TERMINAL_LOCAL_INVARIANT(evidence)"},
		{capacity, "", "TERMINAL_LOCAL_INVARIANT(evidence)"},
		{fmt.Errorf("outer: %w", engine("Transaction")), "LOCAL_RESOURCE_UNAVAILABLE(canonical_artifact_read)", "TERMINAL_LOCAL_INVARIANT(evidence)"},
		{fmt.Errorf("outer: %w", engine("Transaction")), "", "TERMINAL_LOCAL_INVARIANT(evidence)"},
	} {
		wrapped := &logicalStateFailure{kind: logicalStateFailureLocalInvariant, cause: row.cause}
		check(GenesisMDBXOutcome{Truth: 1, Stage: 1, Err: wrapped, Result: row.step}, true, false, row.result, "genesis bridge read cause drifted", false)
	}
	for _, row := range []struct {
		err    error
		result string
	}{
		{invalid, "CONSENSUS_INVALID"},
		{fmt.Errorf("outer: %w", invalid), "CONSENSUS_INVALID"},
		{errors.Join(invalid, capacity), "CONSENSUS_INVALID"},
		{errors.Join(invalid, integrity), "TERMINAL_STORE_INTEGRITY(canonical)"},
		{errors.Join(capacity, invariant), "TERMINAL_LOCAL_INVARIANT(evidence)"},
		{errors.Join(integrity, invariant), "TERMINAL_STORE_INTEGRITY(canonical)"},
		{errors.Join(invariant, integrity), "TERMINAL_LOCAL_INVARIANT(evidence)"},
		{fmt.Errorf("outer: %w", capacity), "LOCAL_RESOURCE_UNAVAILABLE(storage_capacity)"},
		{&mdbx.CommitError{Truth: 1, Cause: capacity, ReadbackCause: integrity}, "TERMINAL_STORE_INTEGRITY(canonical)"},
		{engine("InvalidInput"), "TERMINAL_LOCAL_INVARIANT(evidence)"},
		{engine("StateMismatch"), "TERMINAL_LOCAL_INVARIANT(evidence)"},
		{engine("unknown"), "TERMINAL_LOCAL_INVARIANT(evidence)"},
		{(*mdbx.EngineError)(nil), "TERMINAL_LOCAL_INVARIANT(evidence)"},
		{(*mdbx.CommitError)(nil), "TERMINAL_LOCAL_INVARIANT(evidence)"},
		{(*logicalStateFailure)(nil), "TERMINAL_LOCAL_INVARIANT(evidence)"},
		{(*TxError)(nil), "TERMINAL_LOCAL_INVARIANT(evidence)"},
		{fmt.Errorf("outer: %w", (*mdbx.EngineError)(nil)), "TERMINAL_LOCAL_INVARIANT(evidence)"},
		{&logicalStateFailure{kind: logicalStateFailureStoreIntegrity}, "TERMINAL_LOCAL_INVARIANT(evidence)"},
		{&logicalStateFailure{kind: logicalStateFailureStoreIntegrity, cause: errors.New("schema")}, "TERMINAL_STORE_INTEGRITY(canonical)"},
		{&logicalStateFailure{kind: logicalStateFailureUnavailable, cause: capacity}, "LOCAL_RESOURCE_UNAVAILABLE(storage_capacity)"},
	} {
		check(GenesisMDBXOutcome{Truth: 1, Stage: 1, Err: row.err}, true, false, row.result, "genesis image handoff drifted", false)
	}
	for _, row := range []struct {
		truth             mdbx.CommitTruth
		stage             mdbx.UpdateStage
		entered, complete bool
		state             *InMemoryChainState
		summary           *ConnectBlockBasicSummary
		err               error
	}{
		{0, 1, true, true, validated.State, validated.Summary, capacity},
		{4, 1, true, true, validated.State, validated.Summary, capacity},
		{1, 0, true, true, validated.State, validated.Summary, capacity},
		{1, 4, true, true, validated.State, validated.Summary, capacity},
		{2, 2, true, true, validated.State, validated.Summary, capacity},
		{2, 3, false, true, validated.State, validated.Summary, capacity},
		{2, 3, true, false, validated.State, validated.Summary, capacity},
		{2, 3, true, true, nil, validated.Summary, capacity},
		{2, 3, true, true, validated.State, nil, capacity},
		{2, 3, true, true, validated.State, validated.Summary, (*mdbx.EngineError)(nil)},
		{1, 1, true, false, nil, nil, nil},
		{2, 3, true, true, validated.State, validated.Summary, fmt.Errorf("outer: %w", (*mdbx.EngineError)(nil))},
		{2, 3, true, true, validated.State, validated.Summary, &mdbx.CommitError{Truth: 2}},
		{2, 1, false, false, nil, nil, nil},
		{3, 1, false, false, nil, nil, nil},
		{2, 1, false, false, nil, nil, (*mdbx.EngineError)(nil)},
	} {
		check(GenesisMDBXOutcome{Truth: row.truth, Stage: row.stage, State: row.state, Summary: row.summary, Err: row.err}, row.entered, row.complete, "TERMINAL_LOCAL_INVARIANT(evidence)", "genesis image handoff drifted", false)
	}
}

func genesisMDBXTestCached(t *testing.T) {
	for _, truth := range []mdbx.CommitTruth{1, 2, 3} {
		for _, commit := range []bool{false, true} {
			var err error = &mdbx.EngineError{Class: mdbx.EngineCapacity, Operation: "update", Code: 28, Diagnostic: "cached"}
			if commit {
				err = &mdbx.CommitError{Truth: truth, Cause: err}
			}
			raw := GenesisMDBXOutcome{Truth: truth, Stage: 1, Err: err, State: &InMemoryChainState{}, Summary: &ConnectBlockBasicSummary{}}
			out := genesisMDBXProject(raw, false, false)
			want := ""
			if truth == 1 {
				want = "LOCAL_RESOURCE_UNAVAILABLE(storage_capacity)"
			}
			logicalMDBXAssert(t, out.Result == want && out.Truth == truth && out.Stage == 1 && out.Err == err && out.State == nil && out.Summary == nil, "genesis cached attempt drifted: %+v", out) //nolint:errorlint // A cached attempt returns the same error object.
		}
	}
	store, owner, _ := genesisMDBXBoot(t, 1)
	logicalMDBXAssert(t, store.Close() == nil, "close cached store")
	first, second := genesisMDBXRun(store, owner), genesisMDBXRun(store, owner)
	logicalMDBXAssert(t, first.Truth == 1 && first.Stage == 1 && first.Result == "TERMINAL_LOCAL_INVARIANT(evidence)" && first.State == nil && first.Summary == nil && first.Err != nil && second.Truth == first.Truth && second.Stage == first.Stage && second.Result == first.Result, "genesis cached attempt drifted: %+v/%+v", first, second)
	genesisMDBXReadmission(t, owner)
}

func TestGenesisMDBXSourceOwnership(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "logical_state_mdbx_cgo.go", nil, 0)
	logicalMDBXAssert(t, err == nil, "genesis source parse: %v", err)
	var nativeFiles []*ast.File
	for _, name := range []string{"mdbx_cgo.go", "operation_reservation.go"} {
		parsed, parseErr := parser.ParseFile(fset, filepath.Join("../internal/mdbx", name), nil, 0)
		logicalMDBXAssert(t, parseErr == nil, "genesis native owner parse: %v", parseErr)
		nativeFiles = append(nativeFiles, parsed)
	}
	nativeConfig := &types.Config{IgnoreFuncBodies: true, FakeImportC: true, Error: func(error) {}, Importer: logicalMDBXStubImporter{}}
	native, _ := nativeConfig.Check("github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx", fset, nativeFiles, nil)
	protected := map[types.Object]string{}
	for owner, method := range map[string]string{"OperationReservationOwner": "WithReservation", "Store": "Update"} {
		object, _, _ := types.LookupFieldOrMethod(types.NewPointer(native.Scope().Lookup(owner).Type()), true, native, method)
		logicalMDBXAssert(t, object != nil, "genesis reservation ownership drifted: unresolved %s.%s", owner, method)
		protected[object] = method
	}
	files := []*ast.File{file}
	for _, name := range []string{"connect_block_inmem.go", "block_parse.go", "block_basic.go", "hash.go", "errors.go", "logical_state.go"} {
		parsed, parseErr := parser.ParseFile(fset, name, nil, 0)
		logicalMDBXAssert(t, parseErr == nil, "genesis production parse: %v", parseErr)
		files = append(files, parsed)
	}
	info := &types.Info{Uses: map[*ast.Ident]types.Object{}, Defs: map[*ast.Ident]types.Object{}}
	config := &types.Config{FakeImportC: true, Error: func(error) {}, Importer: logicalMDBXStubImporter{native: native}}
	pkg, _ := config.Check("consensus", fset, files, info)
	dependencies := map[types.Object]string{}
	for name, owners := range map[string]string{"BlockHash": "ConnectPublishedGenesisMDBX", "sha3_256": "ConnectPublishedGenesisMDBX", "txerr": "genesisMDBXInput", "newLogicalMDBXStateView": "genesisMDBXBatch", "newLogicalMDBXMetadata": "genesisMDBXBatch", "logicalMDBXPlanToBatch": "genesisMDBXBatch", "logicalMDBXBefore": "genesisMDBXBatch", "buildLogicalStatePlan": "genesisMDBXBatch", "localLogicalStateFailure": "genesisMDBXZeroCounter genesisMDBXValidate", "ConnectBlockBasicInMemoryAtHeightAndSuiteContext": "genesisMDBXValidate", "ParseBlockBytes": "genesisMDBXValidate"} {
		object := pkg.Scope().Lookup(name)
		logicalMDBXAssert(t, object != nil, "genesis reservation ownership drifted: unresolved dependency %s", name)
		dependencies[object] = owners
	}
	counter, _, _ := types.LookupFieldOrMethod(types.NewPointer(pkg.Scope().Lookup("logicalMDBXStateView").Type()), true, pkg, "Counters")
	logicalMDBXAssert(t, counter != nil, "genesis reservation ownership drifted: unresolved Counters")
	dependencies[counter] = "genesisMDBXBatch"
	validatorObject := pkg.Scope().Lookup("ConnectBlockBasicInMemoryAtHeightAndSuiteContext")
	logicalMDBXAssert(t, validatorObject != nil && fset.Position(validatorObject.Pos()).Filename == "connect_block_inmem.go", "genesis full validator owner drifted: unresolved definition")
	text := func(n ast.Node) string {
		var b bytes.Buffer
		logicalMDBXAssert(t, format.Node(&b, fset, n) == nil, "genesis AST format")
		return b.String()
	}
	want := map[string][]string{
		"ConnectPublishedGenesisMDBX": {"genesisMDBXInput", "genesisMDBXBatch", "genesisMDBXProject"}, "genesisMDBXInput": nil,
		"genesisMDBXBatch": {"genesisMDBXPrestate", "genesisMDBXArtifacts", "genesisMDBXEmptyUTXO", "genesisMDBXZeroCounter", "genesisMDBXValidate"}, "genesisMDBXPrestate": {"genesisMDBXEligible", "genesisMDBXControl"},
		"genesisMDBXEligible": nil, "genesisMDBXControl": nil, "genesisMDBXArtifacts": nil, "genesisMDBXEmptyUTXO": nil, "genesisMDBXZeroCounter": nil, "genesisMDBXValidate": nil,
		"genesisMDBXProject": {"genesisMDBXTupleValid", "genesisMDBXCached", "genesisMDBXCrossed", "genesisMDBXUncrossed"}, "genesisMDBXCached": {"genesisMDBXNilError"}, "genesisMDBXTupleValid": {"genesisMDBXPlanValid"}, "genesisMDBXPlanValid": {"genesisMDBXNilError"}, "genesisMDBXCrossed": nil,
		"genesisMDBXUncrossed": {"genesisMDBXCauses", "genesisMDBXErrorResult"}, "genesisMDBXCauses": {"genesisMDBXCauses", "genesisMDBXCauses", "genesisMDBXCauses"}, "genesisMDBXNilError": {"genesisMDBXCauses", "genesisMDBXNilError"},
		"genesisMDBXErrorResult": {"genesisMDBXLogicalResult", "genesisMDBXEngineResult", "genesisMDBXUncrossed"}, "genesisMDBXLogicalResult": {"genesisMDBXUncrossed", "genesisMDBXNilError", "genesisMDBXBridgeReadResult"}, "genesisMDBXBridgeReadResult": nil, "genesisMDBXEngineResult": nil,
	}
	functions, objects, parents := map[string]*ast.FuncDecl{}, map[types.Object]string{}, map[ast.Node]ast.Node{}
	var stack []ast.Node
	ast.Inspect(file, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		if len(stack) != 0 {
			parents[n] = stack[len(stack)-1]
		}
		stack = append(stack, n)
		if fn, ok := n.(*ast.FuncDecl); ok && (strings.HasPrefix(fn.Name.Name, "genesisMDBX") || fn.Name.Name == "ConnectPublishedGenesisMDBX") {
			functions[fn.Name.Name] = fn
			logicalMDBXAssert(t, info.Defs[fn.Name] != nil, "genesis call closure unresolved: %s", fn.Name.Name)
			objects[info.Defs[fn.Name]] = fn.Name.Name
		}
		return true
	})
	logicalMDBXAssert(t, len(functions) == len(want), "genesis call closure drifted: %d declarations", len(functions))
	for name := range want {
		logicalMDBXAssert(t, functions[name] != nil, "genesis call closure missing %s", name)
	}
	edges, covered := map[string][]string{}, map[*ast.Ident]bool{}
	var reservation, update, clone, validator *ast.CallExpr
	inside := func(n, owner ast.Node) bool {
		for n != nil {
			if n == owner {
				return true
			}
			n = parents[n]
		}
		return false
	}
	for name, fn := range functions {
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			_, asynchronous := n.(*ast.GoStmt)
			logicalMDBXAssert(t, !asynchronous, "genesis reservation ownership drifted: asynchronous work")
			if id, ok := n.(*ast.Ident); ok && objects[info.Uses[id]] != "" {
				call, direct := parents[id].(*ast.CallExpr)
				logicalMDBXAssert(t, direct && call.Fun == id, "genesis call closure drifted: alias of %s", id.Name)
				edges[name] = append(edges[name], id.Name)
				covered[id] = true
			}
			if selector, ok := n.(*ast.SelectorExpr); ok {
				method := protected[info.Uses[selector.Sel]]
				if id, ok := selector.X.(*ast.Ident); ok {
					if imported, ok := info.Uses[id].(*types.PkgName); ok && imported.Imported().Path() == "bytes" && selector.Sel.Name == "Clone" {
						method = "Clone"
					}
				}
				if method != "" {
					call, direct := parents[selector].(*ast.CallExpr)
					logicalMDBXAssert(t, direct && call.Fun == selector, "genesis reservation ownership drifted: aliased %s", method)
					switch method {
					case "WithReservation":
						logicalMDBXAssert(t, reservation == nil && name == "ConnectPublishedGenesisMDBX" && text(call.Args[0]) == "genesisMDBXOperationBytes", "genesis reservation ownership drifted")
						reservation = call
					case "Update":
						logicalMDBXAssert(t, update == nil && name == "ConnectPublishedGenesisMDBX", "genesis reservation ownership drifted")
						update = call
					case "Clone":
						logicalMDBXAssert(t, clone == nil && name == "ConnectPublishedGenesisMDBX" && text(call.Args[0]) == "candidate", "genesis reservation ownership drifted")
						clone = call
					}
				}
				if object, ok := info.Uses[selector.Sel].(*types.Func); ok {
					logicalMDBXAssert(t, object.Pkg() != pkg || dependencies[object] == name || map[string]string{"genesisMDBXCauses": "e.Unwrap", "genesisMDBXNilError": "wrapped.Unwrap", "genesisMDBXErrorResult": "e.Unwrap"}[name] == text(selector), "genesis reservation ownership drifted: unowned method")
					logicalMDBXAssert(t, object.Pkg() != native || !slices.Contains([]string{"View", "Inspect", "Put", "Delete", "BootstrapStorageV1", "Lookup"}, selector.Sel.Name), "genesis call closure acquired another storage route")
				}
			}
			if call, ok := n.(*ast.CallExpr); ok {
				logicalMDBXAssert(t, slices.Contains([]reflect.Type{reflect.TypeFor[*ast.Ident](), reflect.TypeFor[*ast.SelectorExpr](), reflect.TypeFor[*ast.FuncLit]()}, reflect.TypeOf(ast.Unparen(call.Fun))), "genesis reservation ownership drifted: indirect call")
				if name == "genesisMDBXInput" {
					logicalMDBXAssert(t, slices.Contains([]string{"len", "bytes.Equal", "errors.New", "txerr"}, text(call.Fun)), "genesis reservation ownership drifted: allocating input owner")
				}
				if name == "ConnectPublishedGenesisMDBX" && text(call.Fun) != "genesisMDBXInput" && text(call.Fun) != "reservations.WithReservation" {
					logicalMDBXAssert(t, inside(call, reservation), "genesis reservation ownership drifted: entry work before acquisition")
				}
				if id, ok := ast.Unparen(call.Fun).(*ast.Ident); ok {
					object := info.Uses[id]
					_, builtin := object.(*types.Builtin)
					_, conversion := object.(*types.TypeName)
					logicalMDBXAssert(t, builtin || conversion || objects[object] != "" || slices.Contains(strings.Fields(dependencies[object]), name), "genesis reservation ownership drifted: unowned call %s", id.Name)
					if object == validatorObject {
						logicalMDBXAssert(t, validator == nil && name == "genesisMDBXValidate" && text(call) == "ConnectBlockBasicInMemoryAtHeightAndSuiteContext(owned, &previous, &target, 0, nil, out.State, chainID, nil, nil)", "genesis full validator owner drifted")
						validator = call
					}
				}
			}
			return true
		})
		logicalMDBXAssert(t, reflect.DeepEqual(edges[name], want[name]), "genesis reservation ownership drifted: helper edges %s/%v", name, edges[name])
	}
	for ident, object := range info.Uses {
		logicalMDBXAssert(t, objects[object] == "" || covered[ident], "genesis reservation ownership drifted: helper use outside owned closure")
	}
	logicalMDBXAssert(t, reservation != nil && update != nil && clone != nil, "genesis reservation ownership drifted")
	logicalMDBXAssert(t, validator != nil, "genesis full validator owner drifted")
	logicalMDBXAssert(t, inside(update, reservation) && inside(clone, reservation) && clone.Pos() < update.Pos(), "genesis reservation ownership drifted")
	logicalMDBXAssert(t, reflect.DeepEqual(edges["genesisMDBXBatch"], []string{"genesisMDBXPrestate", "genesisMDBXArtifacts", "genesisMDBXEmptyUTXO", "genesisMDBXZeroCounter", "genesisMDBXValidate"}), "genesis first artifact drifted: worklist %v", edges["genesisMDBXBatch"])
	visited := map[string]bool{}
	var visit func(string)
	visit = func(name string) {
		if visited[name] {
			return
		}
		visited[name] = true
		for _, child := range edges[name] {
			visit(child)
		}
	}
	visit("ConnectPublishedGenesisMDBX")
	logicalMDBXAssert(t, len(visited) == len(functions), "genesis call closure contains an unreachable owner: %v", visited)
	artifacts := functions["genesisMDBXArtifacts"]
	var order []string
	var reads int
	ast.Inspect(artifacts.Body, func(n ast.Node) bool {
		if guard, ok := n.(*ast.IfStmt); ok && strings.Contains(text(guard.Cond), "!bytes.Equal") {
			_, returns := guard.Body.List[0].(*ast.ReturnStmt)
			logicalMDBXAssert(t, returns && len(guard.Body.List) == 1, "genesis first artifact drifted: mismatching artifact continued")
		}
		if key, ok := n.(*ast.KeyValueExpr); ok && text(key.Key) == "DBI" {
			order = append(order, text(key.Value))
		}
		if call, ok := n.(*ast.CallExpr); ok && text(call.Fun) == "reader.Get" {
			reads++
			logicalMDBXAssert(t, text(call) == "reader.Get(row.DBI, row.Key)", "genesis first artifact drifted")
		}
		if loop, ok := n.(*ast.RangeStmt); ok {
			logicalMDBXAssert(t, text(loop.X) == "extras" && text(loop.Body.List[1]) == "if err != nil {\n\treturn nil, nil, err\n}", "genesis first artifact drifted: failure continuation")
		}
		return true
	})
	logicalMDBXAssert(t, reads == 1 && len(order) >= 3 && reflect.DeepEqual(order[:3], []string{"dbis[3]", "dbis[4]", "dbis[5]"}), "genesis first artifact drifted: %v", order)
	// Immediate worklist refusals compose with the native raw-byte witnesses.
	for _, owner := range []string{"genesisMDBXBatch", "genesisMDBXPrestate"} {
		body := functions[owner].Body.List
		for i, statement := range body {
			assign, ok := statement.(*ast.AssignStmt)
			if !ok || len(assign.Lhs) < 2 {
				continue
			}
			last := text(assign.Lhs[len(assign.Lhs)-1])
			if last != "err" && last != "failure" {
				continue
			}
			if returned, ok := body[i+1].(*ast.ReturnStmt); ok {
				logicalMDBXAssert(t, i+2 == len(body) && text(returned.Results[len(returned.Results)-1]) == last, "genesis first artifact drifted: %s terminal propagation", owner)
				continue
			}
			guard, ok := body[i+1].(*ast.IfStmt)
			logicalMDBXAssert(t, ok && text(guard.Cond) == last+" != nil" && len(guard.Body.List) == 1, "genesis first artifact drifted: %s immediate refusal", owner)
			_, returns := guard.Body.List[0].(*ast.ReturnStmt)
			logicalMDBXAssert(t, returns, "genesis first artifact drifted: %s falls through", owner)
		}
	}
	prestate := text(functions["genesisMDBXPrestate"])
	logicalMDBXAssert(t, strings.Contains(prestate, "reader.Get(dbis[0], key)") && strings.Contains(prestate, "mdbx.DecodeStorageAuthorityV1(value)"), "genesis first artifact drifted: authority owner")
	for _, statement := range functions["genesisMDBXBatch"].Body.List {
		if guard, ok := statement.(*ast.IfStmt); ok && guard.Init != nil {
			logicalMDBXAssert(t, text(guard.Cond) == "err != nil" && len(guard.Body.List) == 1 && text(guard.Body.List[0]) == "return mdbx.Batch{}, err", "genesis first artifact drifted: required state read continued")
		}
	}
	logicalMDBXAssert(t, strings.Contains(text(artifacts), "Literal: owned[:116]") && strings.Contains(text(artifacts), "Literal: owned}"), "genesis reservation ownership drifted: independent artifact copies")
}

// imageTestFacts fixes the two endpoints independently of the native adapter.
func imageTestFacts(t *testing.T, applied bool) CanonicalImageFacts {
	t.Helper()
	f := CanonicalImageFacts{
		Origin: 1, DatabaseID: [32]byte{7}, Generation: 1, CommitmentVersion: 1, Assurance: 1,
		GenesisHash: mustBytes32Hex(t, "f063746adc88e7f7b63edc754fc76ccc9db96f9e08f3a09697e125b453421f30"),
		ChainID:     mustBytes32Hex(t, "a0843219272b9068c0318fd1ba86c17ce1a119c69dbeb5d9f7d1a88dfeb4c039"),
		RootDigest:  sha3.Sum256([]byte("RUBIN_UTXO_TREE_V1\x00")),
	}
	if applied {
		f.Applied, f.BlockHash, f.CumulativeChainwork[39] = true, f.GenesisHash, 1
		f.RootDigest = mustBytes32Hex(t, "c53b167dd819e13c2442bde23729bfe6c09d899624ebaf7e98e0bb44466c694b")
		f.LogicalStateBytes, f.UTXOEntries = 89, 1
	}
	return f
}

// imageTestRegistry validates a supplied test registry through the block owner's constructor.
func imageTestRegistry(t *testing.T, rows ...CandidateRootCapRow) *CandidateRootCapRegistry {
	t.Helper()
	registry, err := NewCandidateRootCapRegistry(rows)
	if err != nil {
		t.Fatal(err)
	}
	return registry
}

func requireImagePresent(t *testing.T, got CanonicalImageResult, want CanonicalImageEvidence) {
	t.Helper()
	if got.Kind != "PRESENT" || got.Cause != nil || !reflect.DeepEqual(got.Value, &want) {
		t.Fatalf("image = %s/%v/%+v, want PRESENT with %+v", got.Kind, got.Cause, got.Value, want)
	}
}

func requireImageFailure(t *testing.T, got CanonicalImageResult, kind CanonicalImageKind, cause error) {
	t.Helper()
	if got.Kind != kind || got.Value != nil {
		t.Fatalf("image = %s/%+v, want %s without value", got.Kind, got.Value, kind)
	}
	if cause == nil || !errors.Is(got.Cause, cause) {
		t.Fatalf("image cause %v, want original %v", got.Cause, cause)
	}
	if !singleImageCause(got.Cause, cause) {
		t.Fatalf("image failure %v, want a single cause %v", got.Cause, cause)
	}
}

// singleImageCause requires the original error on an unbranched chain.
func singleImageCause(current, cause error) bool {
	matched := false
	for current != nil {
		matched = matched || stepSameError(current, cause)
		if group, ok := any(current).(interface{ Unwrap() []error }); ok {
			parts := group.Unwrap()
			if len(parts) != 1 {
				return false
			}
			current = parts[0]
		} else {
			current = errors.Unwrap(current)
		}
	}
	return matched
}

func TestCanonicalImageEvidenceActivation(t *testing.T) {
	t.Run("multipleRows", checkImageActivationRows)
	chain := imageTestFacts(t, false).ChainID
	cases := []struct {
		name               string
		chain              [32]byte
		start, next, limit uint64
	}{
		{"empty", [32]byte{}, 0, 0, 0},
		{"other", [32]byte{8}, 0, 1, 0},
		{"genesis", chain, 0, 0, 1649267441664},
		{"afterGenesis", chain, 0, 1, 1649267441664},
		{"beforeOne", chain, 1, 0, 0},
		{"atOne", chain, 1, 1, 1649267441664},
		{"afterOne", chain, 1, 2, 1649267441664},
		{"beforeLast", chain, 0xffffffff, 4294967294, 0},
		{"atLast", chain, 0xffffffff, 4294967295, 1649267441664},
		{"pastLast", chain, 0xffffffff, 4294967296, 1649267441664},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var rows []CandidateRootCapRow
			if tc.chain != ([32]byte{}) {
				rows = []CandidateRootCapRow{{ChainID: tc.chain, ActivationHeight: tc.start}}
			}
			registry := imageTestRegistry(t, rows...).ImageRegistry()
			f := imageTestFinal(t, tc.next)
			want := CanonicalImageEvidence{CanonicalImageFacts: f, NextHeight: tc.next, CapActive: tc.limit != 0, CapBytes: tc.limit}
			got := PreparedCanonicalImageEvidence(f, registry)
			requireImagePresent(t, got, want)
			if tc.name == "afterOne" {
				f.BlockHash = f.GenesisHash
				got = PreparedCanonicalImageEvidence(f, registry)
				requireImageFailure(t, got, "LOCAL_INVARIANT", CanonicalImageError("invalid canonical image carrier"))
			}
		})
	}
}

// checkImageActivationRows selects the matching chain and keeps the full counter width across the last threshold.
func checkImageActivationRows(t *testing.T) {
	registry := imageTestRegistry(t,
		CandidateRootCapRow{ChainID: [32]byte{8}, ActivationHeight: 0},
		CandidateRootCapRow{ChainID: imageTestFacts(t, true).ChainID, ActivationHeight: 0xffffffff},
	).ImageRegistry()
	for _, tc := range []struct {
		name                        string
		next, total, entries, limit uint64
	}{
		{"beforeLast", 4294967294, 89, 1, 0},
		{"atLast", 4294967295, 89, 1, 1649267441664},
		{"pastLast", 4294967296, 371709791468257280, 6637674387472384, 1649267441664},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := imageTestFinal(t, tc.next)
			f.LogicalStateBytes, f.UTXOEntries = tc.total, tc.entries
			want := CanonicalImageEvidence{CanonicalImageFacts: f, NextHeight: tc.next, CapActive: tc.limit != 0, CapBytes: tc.limit}
			requireImagePresent(t, PreparedCanonicalImageEvidence(f, registry), want)
			f.Origin, want.Origin = 1, 1
			read := logicalStateCounterRead{kind: logicalStateCountersPresent, counters: logicalStateCounters{bytes: tc.total, entries: tc.entries}}
			requireImagePresent(t, canonicalCounterResult(read, imageTestCounterOwner(f), registry), want)
		})
	}
}

// imageTestFinal varies the accepted height count independently of block feasibility.
func imageTestFinal(t *testing.T, next uint64) CanonicalImageFacts {
	t.Helper()
	f := imageTestFacts(t, next != 0)
	f.Origin = 2
	if next > 1 {
		f.Height, f.BlockHash = next-1, [32]byte{0xac}
		binary.BigEndian.PutUint64(f.CumulativeChainwork[32:], next)
	}
	return f
}

// imageTestCounterOwner binds the supplied totals for an isolated counter result.
func imageTestCounterOwner(f CanonicalImageFacts) CanonicalImageContext {
	var top mdbx.TreeTopV1
	if f.UTXOEntries == 1 {
		top = mdbx.TreeTopV1{Kind: 1, Node: &mdbx.TreeNodeIDV1{Kind: 1, Depth: 288}}
	} else if f.UTXOEntries > 1 {
		top = mdbx.TreeTopV1{Kind: 2, Node: &mdbx.TreeNodeIDV1{Kind: 2}}
	}
	return CanonicalImageContext{
		Authority: mdbx.TreeAuthorityV1{
			Authority:       mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: 1, ActiveGenerationID: 1, NextGenerationID: 3, Phase: 1, Lifecycle: 1},
			LagGenerationID: 2,
		},
		Binding: mdbx.RootBindingV1{
			DatabaseID: f.DatabaseID, ChainID: f.ChainID, GenesisHash: f.GenesisHash, CommitmentVersion: 1,
			RootDigest: f.RootDigest, Assurance: mdbx.TreeAssuranceV1{Kind: 1},
			Endpoint: mdbx.TreeEndpointV1{Kind: 1, Height: f.Height, BlockHash: f.BlockHash, CumulativeChainwork: f.CumulativeChainwork},
			Top:      top,
		},
		Totals: mdbx.TreeRoleCountersV1{LogicalStateBytes: f.LogicalStateBytes, UTXOCount: f.UTXOEntries},
	}
}

// checkAppliedImageBounds holds the counter read equal to its owner in the native cases.
func checkAppliedImageBounds(t *testing.T) {
	empty := mustBytes32Hex(t, "0a978e2cf0e03934b2ec7c369b301f8f3a687aed501227a7af76730a8e64f8bb")
	root := imageTestFacts(t, true).RootDigest
	for _, tc := range []struct {
		name                 string
		next, total, entries uint64
		root                 [32]byte
		work                 [40]byte
		valid                bool
	}{
		{"minimumWork", 2, 89, 1, root, [40]byte{39: 2}, true},
		{"shortWork", 2, 89, 1, root, [40]byte{39: 1}, false},
		{"maximumWork", 1, 89, 1, root, [40]byte{7: 1}, true},
		{"excessWork", 1, 89, 1, root, [40]byte{7: 1, 39: 1}, false},
		{"empty", 2, 0, 0, empty, [40]byte{39: 2}, true},
		{"emptyWithLeaf", 2, 0, 0, root, [40]byte{39: 2}, false},
		{"entryWithEmptyRoot", 2, 89, 1, empty, [40]byte{39: 2}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := imageTestFinal(t, tc.next)
			f.RootDigest, f.CumulativeChainwork = tc.root, tc.work
			f.LogicalStateBytes, f.UTXOEntries = tc.total, tc.entries
			registry := imageTestRegistry(t, CandidateRootCapRow{ChainID: f.ChainID, ActivationHeight: 1}).ImageRegistry()
			want := CanonicalImageEvidence{CanonicalImageFacts: f, NextHeight: tc.next, CapActive: true, CapBytes: 1649267441664}
			t.Run("prepared", func(t *testing.T) {
				got := PreparedCanonicalImageEvidence(f, registry)
				if tc.valid {
					requireImagePresent(t, got, want)
				} else {
					requireImageFailure(t, got, "LOCAL_INVARIANT", CanonicalImageError("invalid canonical image carrier"))
				}
			})
			t.Run("native", func(t *testing.T) {
				read := logicalStateCounterRead{kind: logicalStateCountersPresent, counters: logicalStateCounters{bytes: tc.total, entries: tc.entries}}
				got := canonicalCounterResult(read, imageTestCounterOwner(f), registry)
				if tc.valid {
					current := want
					current.Origin = 1
					requireImagePresent(t, got, current)
				} else {
					requireImageFailure(t, got, "STORE_INTEGRITY", CanonicalImageError("canonical image identity mismatch"))
				}
			})
		})
	}
}

func TestCanonicalImageEvidenceEnvelope(t *testing.T) {
	t.Run("applied", checkAppliedImageBounds)
	t.Run("repeatedGenesis", func(t *testing.T) {
		f := imageTestFinal(t, 2)
		f.Origin = 1
		owner := imageTestCounterOwner(f)
		registry := imageTestRegistry(t, CandidateRootCapRow{ChainID: f.ChainID, ActivationHeight: 1}).ImageRegistry()
		read := logicalStateCounterRead{kind: logicalStateCountersPresent, counters: logicalStateCounters{bytes: 89, entries: 1}}
		got := canonicalCounterResult(read, owner, registry)
		requireImagePresent(t, got, CanonicalImageEvidence{CanonicalImageFacts: f, NextHeight: 2, CapActive: true, CapBytes: 1649267441664})
		owner.Binding.Endpoint.BlockHash = f.GenesisHash
		got = canonicalCounterResult(read, owner, registry)
		requireImageFailure(t, got, "STORE_INTEGRITY", CanonicalImageError("canonical image identity mismatch"))
	})
	t.Run("matchingNativeTotals", func(t *testing.T) {
		f := imageTestFacts(t, true)
		f.LogicalStateBytes, f.UTXOEntries = 224, 4
		owner := imageTestCounterOwner(f)
		registry := imageTestRegistry(t).ImageRegistry()
		read := logicalStateCounterRead{kind: logicalStateCountersPresent, counters: logicalStateCounters{bytes: 224, entries: 4}}
		got := canonicalCounterResult(read, owner, registry)
		requireImagePresent(t, got, CanonicalImageEvidence{CanonicalImageFacts: f, NextHeight: 1})
		read.counters.entries = 3
		got = canonicalCounterResult(read, owner, registry)
		requireImageFailure(t, got, "STORE_INTEGRITY", CanonicalImageError("canonical image counter mismatch"))
		read.counters.entries = 4
		read.counters.bytes, owner.Totals.LogicalStateBytes = 223, 223
		got = canonicalCounterResult(read, owner, registry)
		requireImageFailure(t, got, "STORE_INTEGRITY", CanonicalImageError("canonical image counter mismatch"))
	})
	cases := []struct {
		name                 string
		next, total, entries uint64
		valid                bool
	}{
		{"empty", 0, 0, 0, true},
		{"emptyBytes", 0, 1, 0, false},
		{"emptyCount", 0, 0, 1, false},
		{"emptyEntry", 0, 56, 1, false},
		{"first", 1, 86545430, 1545454, true},
		{"firstBytes", 1, 86545431, 1545454, false},
		{"firstCount", 1, 86545430, 1545455, false},
		{"last", 4294967296, 371709791468257280, 6637674387472384, true},
		{"lastBytes", 4294967296, 371709791468257281, 6637674387472384, false},
		{"lastCount", 4294967296, 371709791468257280, 6637674387472385, false},
		{"small", 1, 55, 1, false},
		{"lower", 1, 56, 1, true},
		{"upper", 1, 65596, 1, true},
		{"large", 1, 65597, 1, false},
		{"maximum", 1, ^uint64(0), 1, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := imageTestFinal(t, tc.next)
			f.LogicalStateBytes, f.UTXOEntries = tc.total, tc.entries
			got := PreparedCanonicalImageEvidence(f, imageTestRegistry(t).ImageRegistry())
			if tc.valid {
				requireImagePresent(t, got, CanonicalImageEvidence{CanonicalImageFacts: f, NextHeight: tc.next})
			} else {
				requireImageFailure(t, got, "LOCAL_INVARIANT", CanonicalImageError("invalid canonical image carrier"))
			}
		})
	}
}

func TestCanonicalImageEvidenceReadFailure(t *testing.T) {
	for _, tc := range []struct {
		class      mdbx.EngineClass
		code       int
		diagnostic string
		reopen     bool
	}{
		{"Transaction", -30788, "MDBX_TXN_FULL: Transaction has too many dirty pages, i.e transaction is too big", false},
		{"InvalidInput", 22, "error 22", false},
		{"LocalInvariant", -30779, "MDBX_PROBLEM: Unexpected internal error, transaction should be aborted", false},
		{"Capacity", -30792, "MDBX_MAP_FULL: Environment mapsize limit reached", false},
		{"Concurrency", -30790, "MDBX_READERS_FULL: Too many readers (maxreaders reached)", false},
		{"IO", 5, "error 5", false},
		{"Integrity", -30796, "MDBX_CORRUPTED: Database is corrupted", true},
	} {
		t.Run(string(tc.class), func(t *testing.T) {
			t.Run("direct", func(t *testing.T) {
				checkImageReadFailure(t, &mdbx.EngineError{
					Class: tc.class, Operation: "get", Code: tc.code, Diagnostic: tc.diagnostic, ReopenRequired: tc.reopen,
				})
			})
			t.Run("nested", func(t *testing.T) {
				checkImageReadFailure(t, &mdbx.EngineError{
					Class: tc.class, Operation: "get", Diagnostic: "logical counter read", Cause: errors.New("counter read failed"),
				})
			})
		})
	}
}

// checkImageReadFailure observes the original engine error and its immediate cause.
func checkImageReadFailure(t *testing.T, cause *mdbx.EngineError) {
	t.Helper()
	before := *cause
	failure, actual := classifyLogicalMDBXReadError(cause)
	readKind, _ := logicalMDBXReadKinds(failure)
	read := logicalStateCounterRead{kind: readKind, cause: actual}
	got := canonicalCounterResult(read, CanonicalImageContext{}, imageTestRegistry(t).ImageRegistry())
	want := CanonicalImageKind("UNAVAILABLE")
	if before.Class == "Integrity" {
		want = "STORE_INTEGRITY"
	}
	requireImageFailure(t, got, want, cause)
	var original *mdbx.EngineError
	if !errors.As(got.Cause, &original) || original != cause {
		t.Fatalf("counter failure lost native cause %p", cause)
	}
	if *original != before {
		t.Fatalf("counter failure changed native fields: %+v", *original)
	}
	if !reflect.ValueOf(errors.Unwrap(original)).Equal(reflect.ValueOf(before.Cause)) {
		t.Fatal("counter failure changed the immediate read error")
	}
	if before.Cause != nil && !errors.Is(got.Cause, before.Cause) {
		t.Fatal("counter failure changed the underlying read error")
	}
}

// imageTestImported binds the original pair 7/8 of database 06 to an applied image.
func imageTestImported(t *testing.T, database byte, generation uint64) CanonicalImageFacts {
	t.Helper()
	f := imageTestFacts(t, true)
	f.DatabaseID, f.Generation, f.Assurance = [32]byte{database}, generation, 2
	f.Import = &CanonicalImageImport{
		OriginalDatabaseID: [32]byte{6}, OriginalCurrentID: 7, OriginalLagID: 8, OriginalRole: 1,
		EvidenceID: mustBytes32Hex(t, "9affa0c1517ebed2e777de92911124b072824cb0f5f526e8da042ece22cb87db"),
	}
	return f
}

// observeLocalImage offers the same facts as source and value, or as the final plan.
func observeLocalImage(f CanonicalImageFacts, registry *CanonicalImageRegistry) CanonicalImageResult {
	if f.Origin == CanonicalImageFinal {
		return PreparedCanonicalImageEvidence(f, registry)
	}
	return f.CheckedCurrentImage(&CanonicalImageEvidence{CanonicalImageFacts: f, NextHeight: 1}, registry)
}

func TestCanonicalImageEvidenceLocalImport(t *testing.T) {
	registry := imageTestRegistry(t).ImageRegistry()
	for i, path := range []string{"current", "prepared"} {
		origin := []CanonicalImageOrigin{1, 2}[i]
		t.Run(path+"/fullHistory", func(t *testing.T) {
			f := imageTestFacts(t, true)
			f.Origin = origin
			requireImagePresent(t, observeLocalImage(f, registry), CanonicalImageEvidence{CanonicalImageFacts: f, NextHeight: 1})
		})
		t.Run(path+"/activePair", func(t *testing.T) {
			f, want := imageTestImported(t, 6, 7), imageTestImported(t, 6, 7)
			f.Origin, want.Origin = origin, origin
			got := observeLocalImage(f, registry)
			f.Import.EvidenceID[0] ^= 1
			requireImagePresent(t, got, CanonicalImageEvidence{CanonicalImageFacts: want, NextHeight: 1})
		})
		for _, tc := range []struct {
			name       string
			database   byte
			generation uint64
		}{
			{"olderPair", 6, 9},
			{"overlapBelow", 6, 8},
			{"foreignSameIDs", 7, 7},
			{"newerPair", 6, 6},
		} {
			t.Run(path+"/"+tc.name, func(t *testing.T) {
				f, valid := imageTestImported(t, tc.database, tc.generation), imageTestImported(t, 6, 7)
				f.Origin, valid.Origin = origin, origin
				missing := observeLocalImage(f, nil)
				got := observeLocalImage(f, registry)
				next := observeLocalImage(valid, registry)
				requireImageFailure(t, got, "LOCAL_INVARIANT", CanonicalImageError("invalid canonical image carrier"))
				requireImagePresent(t, next, CanonicalImageEvidence{CanonicalImageFacts: valid, NextHeight: 1})
				requireImageFailure(t, missing, "UNAVAILABLE", CanonicalImageError("canonical image registry missing"))
			})
		}
	}
}
