//go:build cgo && (darwin || linux) && (amd64 || arm64)

package mdbx

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func tircAssertEngineErr(t *testing.T, err error, class EngineClass, code int) {
	t.Helper()
	var ee *EngineError
	if !errors.As(err, &ee) || ee.Class != class || ee.Operation != string(operationUpdate) || ee.Code != code {
		t.Fatalf("err = %T(%v), want EngineError(%s,%s,%d)", err, err, class, operationUpdate, code)
	}
	if (code == codeKeyExist || code == codeNotFound) && ee.Diagnostic != nativeDiagnostic(code) {
		t.Fatalf("diagnostic = %q, want %q", ee.Diagnostic, nativeDiagnostic(code))
	}
}

func tircAssertCommittedV1(t *testing.T, result tsResult) {
	t.Helper()
	result.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
	mustEnvironment(t, result.err)
}

func tircAssertPrewriteErrV1(t *testing.T, result tsResult, class EngineClass, code int) {
	t.Helper()
	tircAssertEngineErr(t, result.err, class, code)
	result.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
}

func tircRunPub(s *Store, o *OperationReservationOwner, hold uint64, tag uint8, auth []byte, limit uint64, recs []treeImageRecordLaw) tiOutcome {
	return tircCallPublicationV1(s, o, hold, tircPublicationV1(tag, auth, limit, recs, nil))
}

func tircCallPublicationV1(s *Store, o *OperationReservationOwner, hold uint64, pub TreeImagePublicationV1) tiOutcome {
	return tiCall(s, o, LaneOperation, hold, func(*Reader) (TreeImagePublicationV1, error) { return pub, nil })
}

func tircPublicationV1(tag uint8, auth []byte, limit uint64, recs []treeImageRecordLaw, replays *int) TreeImagePublicationV1 {
	return TreeImagePublicationV1{Tag: tag, Authority: auth, RecordLimit: limit, Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
		if replays != nil {
			*replays++
		}
		for _, rec := range recs {
			if err := yield(tiLawToCgoRecord(rec)); err != nil {
				return err
			}
		}
		return nil
	}}
}

type tircExpectedRow struct{ key, value []byte }

func tircAssertRowsV1(t *testing.T, r *Reader, dbi DBI, rows ...tircExpectedRow) {
	t.Helper()
	mustEnvironment(t, tircCheckRowsV1(r, dbi, rows...))
}

func tircCheckRowsV1(r *Reader, dbi DBI, rows ...tircExpectedRow) error {
	for _, row := range rows {
		value, present, err := r.Get(dbi, row.key)
		if err != nil || present != (row.value != nil) || !bytes.Equal(value, row.value) {
			return fmt.Errorf("read rank %d key %x: matched=%v present=%v err=%w, want matched=true present=%v", dbi.Rank, row.key, bytes.Equal(value, row.value), present, err, row.value != nil)
		}
	}
	return nil
}

func TestTreeImageRetryAndChunkCommitV1(t *testing.T) {
	s, _, o, nextRetry, retryAuth := tircSeedRetryOldV1(t)
	zero16, one16, two16 := make([]byte, 16), []byte{7: 1, 15: 1}, []byte{7: 2, 15: 2}
	utxoVal, nodeVal1, nodeVal2 := tircValidUTXOVal(), tircValidNodeVal(), tircValidNodeVal()
	nodeVal2[0] = 0x7b
	meta := TreeSchemaV1DBIs()[0]
	// Build the retained leaves, nodes, counters and bindings with the ordinary writer.
	var activeRows [5]Mutation
	for i := range 2 {
		gen := uint64(i + 1)
		height := [2]uint64{15840, 5}[i]
		tag := byte(0x41 + i)
		frame := tdFrame(uint64(71+i), 0, make([]byte, i))
		metaBlock := TreeBlockV1{TxCount: 1, EventCount: 1, Generated: [16]byte{0: 5}}
		op := tsCoveredDelta(t, height, tag, metaBlock, []TreeEventV1{tsCreate(tag, 0, 0, 148, uint32(len(frame)))}, frame)
		op.Primitives[0].Generation = gen
		op.Primitives[0].Endpoint.CumulativeChainwork = eisWork(height)
		tsCover(&op, metaBlock)
		tircAssertCommittedV1(t, tsRun(t, s, o, TreeOperation, op))
		key, value := tdUTXOKey(gen, tdTxid(tag), 0), tdFormed(frame, height, 1)
		top := testTreeBuild(gen, []testTreeEntry{{k: [36]byte(key[8:]), v: value}}, map[string][]byte{})
		root := testTreeOldBinding(&top, op.Primitives[0].Endpoint)
		root.DatabaseID, root.ChainID, root.GenesisHash = s.databaseID, [32]byte{1}, [32]byte{2}
		activeRows[i] = Mutation{DBI: meta, Key: tircCounterKey(gen), Literal: tsCounterLiteral(uint64(36+len(value)), 1)}
		activeRows[3+i] = Mutation{DBI: meta, Key: tiMetaKey9(0x11, gen), Literal: thcEncodeBinding(t, root)}
		if i == 0 {
			activeRows[2] = Mutation{DBI: TreeSchemaV1DBIs()[1], Key: key, Literal: value}
		}
	}

	tircAssertCommittedV1(t, tircRunPub(s, o, 0, 1, retryAuth, 1, []treeImageRecordLaw{tircCounterRec(5, 6, false, zero16)}).r)
	mustEnvironment(t, s.View(func(r *Reader) error {
		tircAssertRowsV1(t, r, meta, tircExpectedRow{[]byte{2}, retryAuth}, tircExpectedRow{tircCounterKey(5), zero16}, tircExpectedRow{tircCounterKey(6), zero16},
			tircExpectedRow{activeRows[0].Key, activeRows[0].Literal}, tircExpectedRow{activeRows[1].Key, activeRows[1].Literal})
		tircAssertRowsV1(t, r, meta, tircExpectedRow{activeRows[3].Key, activeRows[3].Literal}, tircExpectedRow{activeRows[4].Key, activeRows[4].Literal}, tircExpectedRow{tiMetaKey9(0x11, 5), nil}, tircExpectedRow{tiMetaKey9(0x11, 6), nil})
		return tircCheckRowsV1(r, activeRows[2].DBI, tircExpectedRow{activeRows[2].Key, activeRows[2].Literal})
	}))
	chunk1 := tircMut(nextRetry, func(a *TreeAuthorityV1) { a.Progress.Payload = []byte("c1") })
	tircAssertCommittedV1(t, tircRunPub(s, o, 0, 2, tircEncode(t, chunk1), 10, []treeImageRecordLaw{
		tircCounterRec(5, 6, true, one16), tircUTXORec(5, 6, 1, false, treeImageAfterLiteral, utxoVal), tircUTXORec(5, 6, 3, false, treeImageAfterLiteral, utxoVal), tircUTXORec(5, 6, 5, false, treeImageAfterLiteral, utxoVal),
		tircNodeRec(5, 6, 1, false, treeImageAfterLiteral, nodeVal1), tircNodeRec(5, 6, 2, false, treeImageAfterLiteral, nodeVal1), tircNodeRec(5, 6, 4, false, treeImageAfterLiteral, nodeVal1),
	}).r)
	chunk2Auth := tircEncode(t, tircMut(chunk1, func(a *TreeAuthorityV1) { a.Progress.Payload = []byte("c2") }))
	tircAssertCommittedV1(t, tircRunPub(s, o, 0, 2, chunk2Auth, 10, []treeImageRecordLaw{
		tircCounterRec(5, 6, true, two16), tircUTXORec(5, 6, 2, false, treeImageAfterLiteral, utxoVal), tircUTXORec(5, 6, 4, false, treeImageAfterLiteral, utxoVal),
		tircNodeRec(5, 6, 2, true, treeImageAfterLiteral, nodeVal2), tircNodeRec(5, 6, 4, true, treeImageAfterDelete, nil), tircNodeRec(5, 6, 5, false, treeImageAfterLiteral, nodeVal1),
	}).r)
	mustEnvironment(t, s.View(func(r *Reader) error {
		tircAssertRowsV1(t, r, meta, tircExpectedRow{activeRows[0].Key, activeRows[0].Literal}, tircExpectedRow{activeRows[1].Key, activeRows[1].Literal})
		tircAssertRowsV1(t, r, TreeSchemaV1DBIs()[1], tircExpectedRow{tircUTXOKey(5, 1), utxoVal})
		return tircCheckRowsV1(r, TreeSchemaV1DBIs()[8], tircExpectedRow{tircNodeKey(5, 2), nodeVal2}, tircExpectedRow{tircNodeKey(5, 4), nil})
	}))
	tircAssertCommittedV1(t, tircRunPub(s, o, 0, 2, chunk2Auth, 2, []treeImageRecordLaw{tircCounterRec(5, 6, true, two16)}).r)
}

func tircRetryUnchangedChunk(t *testing.T, s *Store, o *OperationReservationOwner, authority, counter []byte) {
	t.Helper()
	out := tiCall(s, o, LaneOperation, 0, func(r *Reader) (TreeImagePublicationV1, error) {
		err := tircCheckRowsV1(r, TreeSchemaV1DBIs()[0], tircExpectedRow{[]byte{2}, authority}, tircExpectedRow{tircCounterKey(5), counter}, tircExpectedRow{tircCounterKey(6), counter})
		return tircPublicationV1(2, authority, 1, []treeImageRecordLaw{tircCounterRec(5, 6, true, counter)}, nil), err
	})
	tircAssertCommittedV1(t, out.r)
}

func tircSeedEntryV1(t *testing.T, old TreeAuthorityV1) (*Store, string, *OperationReservationOwner) {
	t.Helper()
	s, path, o := prunedTreeSeed(t, old)
	var rows []Mutation
	for _, gen := range []uint64{old.Authority.ActiveGenerationID, old.LagGenerationID} {
		for _, kv := range []tircExpectedRow{{tircCounterKey(gen), make([]byte, 16)}, {tiMetaKey9(0x11, gen), tiPreGenesisBinding(t, s.databaseID, [32]byte{1}, [32]byte{2})}} {
			rows = append(rows, Mutation{DBI: TreeSchemaV1DBIs()[0], Key: kv.key, AfterKind: AfterLiteral, Literal: kv.value})
		}
	}
	tircAssertCommittedV1(t, tsRun(t, s, o, LaneOperation, TreeOperationV1{Pair: TreePairV1{Mutations: thcSortMuts(rows)}}))
	return s, path, o
}

func tircSeedRetryOldV1(t *testing.T) (*Store, string, *OperationReservationOwner, TreeAuthorityV1, []byte) {
	t.Helper()
	oldRetry := tircRetryOld(5)
	s, path, o := tircSeedEntryV1(t, oldRetry)
	next := tircRetryNext(oldRetry)
	return s, path, o, next, tircEncode(t, next)
}

func tircSeedRetryV1(t *testing.T) (*Store, string, *OperationReservationOwner, TreeAuthorityV1, []byte) {
	t.Helper()
	s, path, o, next, auth := tircSeedRetryOldV1(t)
	auth = auth[:len(auth):len(auth)]
	mustEnvironment(t, tircRunPub(s, o, 0, 1, auth, 1, []treeImageRecordLaw{tircCounterRec(5, 6, false, make([]byte, 16))}).r.err)
	return s, path, o, next, auth
}

func tircSeedRefusalChunkV1(t *testing.T) (*Store, *OperationReservationOwner, []byte, []byte) {
	t.Helper()
	s, _, o, nextRetry, _ := tircSeedRetryV1(t)
	chunk1Auth := tircEncode(t, tircMut(nextRetry, func(a *TreeAuthorityV1) { a.Progress.Payload = bytes.Repeat([]byte{'a'}, 70*1024) }))
	mustEnvironment(t, tircRunPub(s, o, 0, 2, chunk1Auth, 4, []treeImageRecordLaw{tircCounterRec(5, 6, true, []byte{7: 1, 15: 1}), tircUTXORec(5, 6, 1, false, treeImageAfterLiteral, tircValidUTXOVal()), tircNodeRec(5, 6, 1, false, treeImageAfterLiteral, tircValidNodeVal())}).r.err)
	chunk2Auth := tircEncode(t, tircMut(nextRetry, func(a *TreeAuthorityV1) { a.Progress.Payload = []byte("s") }))
	return s, o, chunk1Auth, chunk2Auth
}

func tircAssertPresenceRefusalsV1(t *testing.T, s *Store, o *OperationReservationOwner, old, next []byte, observe func(*testing.T, *Store, func())) {
	t.Helper()
	utxo, value := TreeSchemaV1DBIs()[1], tircValidUTXOVal()
	lagKey := tircUTXOKey(6, 3)
	tircAssertCommittedV1(t, tsRun(t, s, o, LaneOperation, TreeOperationV1{Pair: TreePairV1{Mutations: []Mutation{{DBI: utxo, Key: lagKey, AfterKind: AfterLiteral, Literal: value}}}}))
	mustEnvironment(t, s.View(func(r *Reader) error {
		return tircCheckRowsV1(r, utxo, tircExpectedRow{tircUTXOKey(5, 3), nil}, tircExpectedRow{lagKey, value})
	}))
	for _, tc := range []struct {
		name string
		code int
		row  treeImageRecordLaw
	}{
		{"duplicate CURRENT UTXO", codeKeyExist, tircUTXORec(5, 6, 1, false, treeImageAfterLiteral, value)},
		{"duplicate LAG-only UTXO", codeKeyExist, tircUTXORec(5, 6, 3, false, treeImageAfterLiteral, value)},
		{"missing node", codeNotFound, tircNodeRec(5, 6, 9, true, treeImageAfterLiteral, tircValidNodeVal())},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out tiOutcome
			observe(t, s, func() {
				out = tircRunPub(s, o, 0, 2, next, 4, []treeImageRecordLaw{tircCounterRec(5, 6, true, []byte{7: 2, 15: 2}), tc.row})
			})
			tircAssertPrewriteErrV1(t, out.r, EngineStateMismatch, tc.code)
			tircRetryUnchangedChunk(t, s, o, old, []byte{7: 1, 15: 1})
		})
	}
}

func TestTreeImageRetryChunkRefusalsAndRetryV1(t *testing.T) {
	s, o, chunk1Auth, chunk2Auth := tircSeedRefusalChunkV1(t)
	tircAssertPresenceRefusalsV1(t, s, o, chunk1Auth, chunk2Auth, func(_ *testing.T, _ *Store, run func()) { run() })
	one16, utxoVal := []byte{7: 1, 15: 1}, tircValidUTXOVal()
	retryUnchanged := func(out tiOutcome) {
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		tircRetryUnchangedChunk(t, s, o, chunk1Auth, one16)
	}
	out := tircRunPub(s, o, 0, 2, chunk2Auth, 1, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16), tircUTXORec(5, 6, 2, false, treeImageAfterLiteral, utxoVal)})
	tircAssertEngineErr(t, out.r.err, EngineCapacity, -30417)
	retryUnchanged(out)
	chunk2Decoded, err := DecodeTreeAuthorityV1(chunk2Auth)
	mustEnvironment(t, err)
	chunk2Decoded.Progress.Kind = TreeProgressCompleteV1
	tag3RefusedAuth := tircEncode(t, chunk2Decoded)
	for _, tc := range []struct {
		tag  uint8
		auth []byte
	}{{3, tag3RefusedAuth}, {4, chunk2Auth}} {
		replays := 0
		out = tircCallPublicationV1(s, o, 0, tircPublicationV1(tc.tag, tc.auth, 1, nil, &replays))
		tiInvalidBatch(t, out.r.err)
		if replays != 0 {
			t.Fatalf("tag %d replays = %d, want 0", tc.tag, replays)
		}
		retryUnchanged(out)
	}
	fixed, _ := imageFixedBytesV1(uint64(len(chunk2Auth)))
	need := fixed + 2*uint64(len(chunk1Auth))
	holdTooBig := LaneMaxBytes - (need - 1)
	out = tircRunPub(s, o, holdTooBig, 2, chunk2Auth, 2, nil)
	tiInvalidBatch(t, out.r.err)
	retryUnchanged(out)
	out = tircRunPub(s, o, holdTooBig, 2, chunk2Auth, 2, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16)})
	tircAssertPrewriteErrV1(t, out.r, EngineCapacity, -30417)
	tircAssertCommittedV1(t, tircRunPub(s, o, LaneMaxBytes-need, 2, chunk2Auth, 2, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16), tircUTXORec(5, 6, 2, false, treeImageAfterLiteral, utxoVal)}).r)
}

func tircTwoYields(s *Store, o *OperationReservationOwner, auth []byte, oldLen, rowBytes uint64, counter, second treeImageRecordLaw) (tiOutcome, [2]error) {
	var ye [2]error
	fixed := uint64(len(auth)) + 5280
	res := tiCallAccount(s, o, LaneOperation, LaneMaxBytes-(fixed+oldLen), func(a *OperationAccount) func(*Reader) (TreeImagePublicationV1, error) {
		return func(*Reader) (TreeImagePublicationV1, error) {
			return TreeImagePublicationV1{Tag: 2, Authority: auth, RecordLimit: 4, Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
				return a.WithReservation(oldLen-rowBytes, func() error {
					ye[0] = yield(tiLawToCgoRecord(counter))
					ye[1] = yield(tiLawToCgoRecord(second))
					return ye[1]
				})
			}}, nil
		}
	})
	return res, ye
}

func tircAssertRowFundingV1(t *testing.T, s *Store, o *OperationReservationOwner, old, next []byte, exact uint64, counter, row treeImageRecordLaw) {
	t.Helper()
	for _, free := range []uint64{exact - 1, exact} {
		result, yielded := tircTwoYields(s, o, next, uint64(len(old)), free, counter, row)
		mustEnvironment(t, yielded[0])
		if free < exact {
			tircAssertEngineErr(t, yielded[1], EngineCapacity, -30417)
			tircAssertPrewriteErrV1(t, result.r, EngineCapacity, -30417)
			tircRetryUnchangedChunk(t, s, o, old, counter.rows[0].literal)
			continue
		}
		mustEnvironment(t, yielded[1])
		tircAssertPrewriteErrV1(t, result.r, EngineCapacity, -30417)
	}
}

func TestTreeImageRetryChunkCapacityBoundariesV1(t *testing.T) {
	s, _, o, nextRetry, retryAuth := tircSeedRetryV1(t)
	zero16, one16 := make([]byte, 16), []byte{7: 1, 15: 1}
	smallAuth := tircEncode(t, tircMut(nextRetry, func(a *TreeAuthorityV1) { a.Progress.Payload = []byte("ok") }))
	fixed := uint64(len(smallAuth)) + 5280
	fixedAndOld := fixed + uint64(len(retryAuth))
	for _, tc := range []struct {
		free        uint64
		wantReplays int
	}{{fixedAndOld - 1, 0}, {fixedAndOld, 1}} {
		replays := 0
		pub := tircPublicationV1(2, smallAuth, 2, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16)}, &replays)
		out := tircCallPublicationV1(s, o, LaneMaxBytes-tc.free, pub)
		mustEnvironment(t, s.View(func(r *Reader) error {
			return tircCheckRowsV1(r, TreeSchemaV1DBIs()[0], tircExpectedRow{[]byte{2}, retryAuth}, tircExpectedRow{tircCounterKey(5), zero16}, tircExpectedRow{tircCounterKey(6), zero16})
		}))
		tircRetryUnchangedChunk(t, s, o, retryAuth, zero16)
		tircAssertPrewriteErrV1(t, out.r, EngineCapacity, -30417)
		if replays != tc.wantReplays {
			t.Fatalf("replays with %d bytes for fixed and OLD = %d, want %d", tc.free, replays, tc.wantReplays)
		}
	}
	winNeed := fixed + imageRangeWindowBytesV1
	out := tircRunPub(s, o, LaneMaxBytes-(winNeed-1), 2, smallAuth, 2, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16)})
	tircAssertPrewriteErrV1(t, out.r, EngineCapacity, -30417)
	tircAssertCommittedV1(t, tircRunPub(s, o, LaneMaxBytes-winNeed, 2, smallAuth, 2, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16)}).r)
	utxoVal, nodeVal, nodeVal2 := tircValidUTXOVal(), tircValidNodeVal(), tircValidNodeVal()
	nodeVal2[0] = 0x7d
	mustEnvironment(t, tircRunPub(s, o, 0, 2, smallAuth, 4, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16), tircNodeRec(5, 6, 1, false, treeImageAfterLiteral, nodeVal), tircNodeRec(5, 6, 2, false, treeImageAfterLiteral, nodeVal)}).r.err)
	for _, tc := range []struct {
		name string
		rec  treeImageRecordLaw
		need uint64
	}{
		{"insert_53B", tircUTXORec(5, 6, 3, false, treeImageAfterLiteral, utxoVal), uint64(len(utxoVal))},
		{"replace_64B", tircNodeRec(5, 6, 1, true, treeImageAfterLiteral, nodeVal2), 2 * uint64(len(nodeVal))},
		{"delete_64B", tircNodeRec(5, 6, 2, true, treeImageAfterDelete, nil), 2 * uint64(len(nodeVal))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			oldLen := uint64(len(smallAuth))
			if oldLen <= tc.need || oldLen >= 131208 {
				t.Fatalf("OLD width = %d, want above row %d and below range window", oldLen, tc.need)
			}
			counter := tircCounterRec(5, 6, true, one16)
			tircAssertRowFundingV1(t, s, o, smallAuth, smallAuth, tc.need, counter, tc.rec)
			tircAssertCommittedV1(t, tircRunPub(s, o, LaneMaxBytes-winNeed, 2, smallAuth, 4, []treeImageRecordLaw{counter, tc.rec}).r)
		})
	}
	bigNewAuth := tircEncode(t, tircMut(nextRetry, func(a *TreeAuthorityV1) { a.Progress.Payload = bytes.Repeat([]byte("n"), 150*1024) }))
	bigFixed, _ := imageFixedBytesV1(uint64(len(bigNewAuth)))
	bigNeed := bigFixed + uint64(len(bigNewAuth))
	out = tircRunPub(s, o, LaneMaxBytes-(bigNeed-1), 2, bigNewAuth, 2, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16)})
	tircAssertPrewriteErrV1(t, out.r, EngineCapacity, -30417)
	tircRetryUnchangedChunk(t, s, o, smallAuth, one16)
	tircAssertCommittedV1(t, tircRunPub(s, o, LaneMaxBytes-bigNeed, 2, bigNewAuth, 2, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16)}).r)
}

func TestTreeImageRetryGenerationOverflowV1(t *testing.T) {
	representable := tircEncode(t, tircRetryNext(tircRetryOld(math.MaxUint64-2)))
	for _, gen := range []uint64{math.MaxUint64 - 1, math.MaxUint64} {
		old := tircRetryOld(gen)
		if _, err := tircRetryNext(old).Encode(); !errors.Is(err, errSchema) {
			t.Fatalf("wrapped envelope for generation %d = %v, want schema refusal", gen, err)
		}
		s, _, o := prunedTreeSeed(t, old)
		replays := 0
		out := tircCallPublicationV1(s, o, 0, tircPublicationV1(1, representable, 1, nil, &replays))
		if got, ok := tiMeta02(t, s); !ok || !bytes.Equal(got, tircEncode(t, old)) {
			t.Fatalf("generation %d: next View changed authority", gen)
		}
		tiInvalidBatch(t, out.r.err)
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		if replays != 0 {
			t.Fatalf("generation %d: Replay called %d times", gen, replays)
		}
	}
}

func TestTreeImageAuthorityFirstObservationV1(t *testing.T) {
	const child, source = "RUBIN_TEST_IMAGE_AUTHORITY_OBSERVATION", "tree_image_cgo.go"
	if os.Getenv(child) != "1" {
		dir := t.TempDir()
		raw, err := os.ReadFile(source)
		mustEnvironment(t, err)
		const hash, decode = "sha3.Sum256(publication.Authority)", "admitImageDescriptorRawV1(publication.Tag, publication.Authority)"
		if bytes.Count(raw, []byte(hash)) != 1 || bytes.Count(raw, []byte(decode)) != 1 {
			t.Fatal("expected one fingerprint and one descriptor payload read")
		}
		// A capped view stays in place. A view with a second payload advances without editing bytes.
		const read = `func() []byte {
			view := publication.Authority
			publication.Authority = view[cap(view)-len(view):cap(view)]
			return view
		}()`
		rewritten := strings.NewReplacer(hash, "sha3.Sum256("+read+")", decode, "admitImageDescriptorRawV1(publication.Tag, "+read+")").Replace(string(raw))
		replacement, overlay := filepath.Join(dir, "tree_image_cgo.go"), filepath.Join(dir, "overlay.json")
		data, err := json.Marshal(map[string]map[string]string{"Replace": {source: replacement}})
		mustEnvironment(t, err)
		mustEnvironment(t, os.WriteFile(replacement, []byte(rewritten), 0o600))
		mustEnvironment(t, os.WriteFile(overlay, data, 0o600))
		cmd := exec.CommandContext(t.Context(), "go", "test", "-overlay="+overlay, "-run", "^"+t.Name()+"$", "-count=1", "-v", ".")
		cmd.Env = append(cmd.Environ(), child+"=1", "GOPROXY=off")
		if log, err := cmd.CombinedOutput(); err != nil || !bytes.Contains(log, []byte("--- PASS: "+t.Name()+" ")) {
			t.Fatalf("authority observation test = %v\n%s", err, log)
		}
		return
	}
	s, _, o, next, b := tircSeedRetryV1(t)
	a := tircEncode(t, tircMut(next, func(a *TreeAuthorityV1) { a.Progress.Payload = []byte("p1") }))
	if len(a) != len(b) || bytes.Equal(a, b) {
		t.Fatal("expected distinct equal-length authorities")
	}
	views := append(bytes.Clone(a), b...)
	replays := 0
	out := tircCallPublicationV1(s, o, 0, TreeImagePublicationV1{Tag: 2, RecordLimit: 1, Authority: views[:len(a):len(views)], Replay: func(*Reader, func(TreeImageRecordV1) error) error {
		replays++
		return errors.New("CHUNK reached Replay after the authority changed")
	}})
	if replays != 0 {
		t.Fatalf("CHUNK entered Replay %d times after authority changed", replays)
	}
	tiInvalidBatch(t, out.r.err)
	out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
	tircRetryUnchangedChunk(t, s, o, b, make([]byte, 16))
}

func tircInterleavedChunkV1(t *testing.T, count int) (*Store, *OperationReservationOwner, []byte, []treeImageRecordLaw) {
	t.Helper()
	s, _, o, nextRetry, _ := tircSeedRetryV1(t)
	one16, utxoVal, nodeVal1, nodeVal2 := []byte{7: 1, 15: 1}, tircValidUTXOVal(), tircValidNodeVal(), []byte{0x7c, 31: 0}
	seedRecs := append(make([]treeImageRecordLaw, 0, 1+2*count), tircCounterRec(5, 6, true, one16))
	pairRec := func(dbi DBI, width int, seq uint32, prior bool, after uint8, value []byte) treeImageRecordLaw {
		return treeImageRecordLaw{kind: 1, rows: [4]treeImageRowLaw{
			{dbi: dbi, key: tircSequenceKeyV1(width, 5, seq), beforePresent: prior, afterKind: after, literal: value},
			{dbi: dbi, key: tircSequenceKeyV1(width, 6, seq), beforePresent: prior, afterKind: after, literal: value},
		}}
	}
	utxoDBI, nodeDBI := TreeSchemaV1DBIs()[1], TreeSchemaV1DBIs()[8]
	for i := range count {
		seedRecs = append(seedRecs, pairRec(utxoDBI, 44, uint32(i*2), false, treeImageAfterLiteral, utxoVal))
	}
	for i := range count {
		seedRecs = append(seedRecs, pairRec(nodeDBI, 46, uint32(i*2), false, treeImageAfterLiteral, nodeVal1))
	}
	chunk1 := tircMut(nextRetry, func(a *TreeAuthorityV1) { a.Progress.Payload = []byte("bulk1") })
	mustEnvironment(t, tircRunPub(s, o, 0, 2, tircEncode(t, chunk1), uint64(len(seedRecs)), seedRecs).r.err)
	chunk2 := tircEncode(t, tircMut(chunk1, func(a *TreeAuthorityV1) { a.Progress.Payload = []byte("bulk2") }))
	return s, o, chunk2, []treeImageRecordLaw{
		tircCounterRec(5, 6, true, one16),
		pairRec(utxoDBI, 44, 21, false, treeImageAfterLiteral, utxoVal),
		pairRec(utxoDBI, 44, 401, false, treeImageAfterLiteral, utxoVal),
		pairRec(nodeDBI, 46, 100, true, treeImageAfterLiteral, nodeVal2),
		pairRec(nodeDBI, 46, 300, true, treeImageAfterDelete, nil),
	}
}

func TestTreeImageRetryChunkLargeInterleavedMergeV1(t *testing.T) {
	const count = 256
	s, o, authority, records := tircInterleavedChunkV1(t, count)
	tircAssertCommittedV1(t, tircRunPub(s, o, 0, 2, authority, 16, records).r)
	nodeVal := []byte{0x7c, 31: 0}
	mustEnvironment(t, s.View(func(r *Reader) error {
		for _, gen := range []uint64{5, 6} {
			tircAssertRowsV1(t, r, TreeSchemaV1DBIs()[1], tircExpectedRow{tircSequenceKeyV1(44, gen, 256), tircValidUTXOVal()})
			tircAssertRowsV1(t, r, TreeSchemaV1DBIs()[8], tircExpectedRow{tircSequenceKeyV1(46, gen, 100), nodeVal}, tircExpectedRow{tircSequenceKeyV1(46, gen, 300), nil})
		}
		return nil
	}))
	keys := make([][]byte, count)
	for i := range count {
		keys[i] = tircSequenceKeyV1(44, 5, uint32(i*2))
	}
	nextKey := tircMergeKeysV1(keys)
	ops := treeImageMergeOpsV1{nextKey, nextKey, func(DBI, []byte, uint64) (bool, error) { return true, nil }, math.MaxUint64}
	var m treeImageRangeMergeV1
	if allocs := testing.AllocsPerRun(20, func() {
		m = newImageRangeMergeV1(5, 6, 0)
		if ok, err := m.drainCursorV1(&m.cursors[0][0], nil, ops); !ok || err != nil {
			t.Fatalf("drain = (%v,%v)", ok, err)
		}
	}); allocs != 0 {
		t.Fatalf("bounded cursor merge allocs = %v, want 0", allocs)
	}
}

func TestTreeImageRetryChunkHostileV1(t *testing.T) {
	oldRetry := tircRetryOld(5)
	nextRetry := tircRetryNext(oldRetry)
	s, _, o := tircSeedEntryV1(t, oldRetry)
	zero16 := make([]byte, 16)
	retryAuth := tircEncode(t, nextRetry)
	oldRetryRaw := tircEncode(t, oldRetry)
	badAuth := tircEncode(t, tircMut(nextRetry, func(a *TreeAuthorityV1) {
		a.SourceIntent = &TreeSourceIntentV1{Kind: TreeSourceIntentImageV1, Payload: []byte("wrong")}
	}))
	badPub := TreeImagePublicationV1{Tag: 1, Authority: badAuth, RecordLimit: 1, Replay: func(*Reader, func(TreeImageRecordV1) error) error { return nil }}
	if allocs := testing.AllocsPerRun(50, func() {
		_, _, ok := publicationDescriptorV1(true, &badPub)
		_, _, _, admitted, oldErr := treeImageAdmitPresentRawPairV1(badPub.Tag, oldRetryRaw, badPub.Authority)
		if !ok || oldErr != nil || admitted {
			t.Fatal("expected pre-funding transition refusal")
		}
	}); allocs != 0 {
		t.Fatalf("pre-funding inspection allocs = %v, want 0", allocs)
	}
	bigOld := tircRetryNext(oldRetry)
	bigOld.Progress.Payload = bytes.Repeat([]byte("a"), len(bigOld.Progress.Payload)+(MaxMetadataBytes-len(tircEncode(t, bigOld))))
	bigNextRaw := tircEncode(t, tircMut(bigOld, func(a *TreeAuthorityV1) {
		p := bytes.Clone(a.Progress.Payload)
		p[len(p)-1] = 'b'
		a.Progress.Payload = p
	}))
	bigBadRaw := tircEncode(t, tircMut(bigOld, func(a *TreeAuthorityV1) {
		p := bytes.Clone(a.SourceIntent.Payload)
		p[0] = 'x'
		a.SourceIntent = &TreeSourceIntentV1{Kind: TreeSourceIntentImageV1, Payload: p}
	}))
	if len(bigNextRaw) != MaxMetadataBytes || len(bigBadRaw) != MaxMetadataBytes {
		t.Fatalf("big auth len = (%d,%d), want %d", len(bigNextRaw), len(bigBadRaw), MaxMetadataBytes)
	}
	sBig, _, oBig := prunedTreeSeed(t, bigOld)
	noopReplay := func(*Reader, func(TreeImageRecordV1) error) error { return nil }
	bigOldRaw := tircEncode(t, bigOld)
	pub := TreeImagePublicationV1{Tag: 2, Authority: bigNextRaw, RecordLimit: 1, Replay: noopReplay}
	mustEnvironment(t, oBig.WithOperation(LaneOperation, func(a *OperationAccount) error {
		return a.withHold(func(hold *operationHold) error {
			e := treePublicEntryV1{hold: hold}
			mustEnvironment(t, hold.grow(uint64(len(bigOldRaw))))
			if allocs := testing.AllocsPerRun(30, func() {
				mode, cur, lag, err, infra := e.admitPresentImageV1(bigOldRaw, &pub)
				if err != nil || infra || mode != treeImageModeChunk || cur != 5 || lag != 6 {
					t.Fatalf("present authority admission = (%d,%d,%d,%v,%v)", mode, cur, lag, err, infra)
				}
				mustEnvironment(t, hold.shrink(uint64(len(pub.Authority))+5280))
			}); allocs != 0 {
				t.Fatalf("present authority admission allocations = %v, want 0", allocs)
			}
			refused := pub
			refused.Authority = bigBadRaw
			var rejection error
			baseline := testing.AllocsPerRun(30, func() { rejection = updateInvalidBatch() })
			tiInvalidBatch(t, rejection)
			allocs := testing.AllocsPerRun(30, func() {
				_, _, _, rejection, _ = e.admitPresentImageV1(bigOldRaw, &refused)
			})
			tiInvalidBatch(t, rejection)
			if allocs != baseline || hold.amount != uint64(len(bigOldRaw)) {
				t.Fatalf("authority refusal allocations = %v, invalid error alone = %v, held bytes = %d, want %d", allocs, baseline, hold.amount, len(bigOldRaw))
			}
			return nil
		})
	}))
	for _, bc := range []struct {
		name string
		hold uint64
		auth []byte
	}{{"envelope_refusal", 0, bigBadRaw}, {"capacity_refusal", LaneMaxBytes - 100, bigNextRaw}} {
		var opErr, lastErr error
		called, wantClass, wantCode := 0, EngineInvalidInput, codeEINVAL
		if bc.hold != 0 {
			wantClass, wantCode = EngineCapacity, -30417
		}
		res := testing.Benchmark(func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if err := oBig.WithOperation(LaneOperation, func(a *OperationAccount) error {
					run := func() error {
						called++
						_, _, _, err := sBig.UpdateImageV1(a, func(*Reader) (TreeImagePublicationV1, error) {
							return TreeImagePublicationV1{Tag: 2, Authority: bc.auth, RecordLimit: 1, Replay: noopReplay}, nil
						})
						lastErr = err
						var ee *EngineError
						if !errors.As(err, &ee) || ee.Class != wantClass || ee.Operation != string(operationUpdate) || ee.Code != wantCode {
							return errors.New("unexpected update error")
						}
						return nil
					}
					if bc.hold == 0 {
						return run()
					}
					return a.WithReservation(bc.hold, run)
				}); err != nil {
					opErr = err
					b.Fatal(err)
				}
			}
		})
		if opErr != nil || called == 0 || res.N == 0 {
			t.Fatalf("public UpdateImageV1 %s benchmark = (opErr=%v, lastErr=%v, called=%d, N=%d)", bc.name, opErr, lastErr, called, res.N)
		}
		if bc.hold != 0 {
			tircAssertEngineErr(t, lastErr, EngineCapacity, -30417)
		} else {
			tiInvalidBatch(t, lastErr)
		}
		if bpo := res.AllocedBytesPerOp(); bpo >= 65536 {
			t.Fatalf("public UpdateImageV1 %s alloc = %d B/op, want < 65536 B/op", bc.name, bpo)
		}
	}
	var escapedYield func(TreeImageRecordV1) error
	var y1Err, y2Err error
	out := tircCallPublicationV1(s, o, 0, TreeImagePublicationV1{Tag: 1, Authority: retryAuth, RecordLimit: 1, Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
		escapedYield = yield
		y1Err = yield(TreeImageRecordV1{Kind: 2})
		y2Err = yield(tiLawToCgoRecord(tircCounterRec(5, 6, false, zero16)))
		return y1Err
	}})
	tiInvalidBatch(t, out.r.err)
	if y1Err == nil || !errors.Is(y2Err, y1Err) {
		t.Fatalf("second yield err = %v, want same refusal as first %v", y2Err, y1Err)
	}
	if err := escapedYield(tiLawToCgoRecord(tircCounterRec(5, 6, false, zero16))); err == nil {
		t.Fatal("escaped yield succeeded after Replay exit")
	}
	for _, targetPass := range []int{1, 2} {
		done := make(chan struct{})
		var reached bool
		var goOut tiOutcome
		go func() {
			defer close(done)
			passes := 0
			goOut = tircCallPublicationV1(s, o, 0, TreeImagePublicationV1{Tag: 1, Authority: retryAuth, RecordLimit: 1, Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
				passes++
				if passes == targetPass {
					reached = true
					runtime.Goexit()
				}
				return yield(tiLawToCgoRecord(tircCounterRec(5, 6, false, zero16)))
			}})
		}()
		<-done
		mustEnvironment(t, s.View(func(*Reader) error { return nil }))
		if !reached || goOut.returned || goOut.recovered != nil {
			t.Fatalf("pass %d Goexit probe reached=%v returned=%v recovered=%v, want (true,false,nil)", targetPass, reached, goOut.returned, goOut.recovered)
		}
	}
	out = tircRunPub(s, o, LaneMaxBytes-100, 1, retryAuth, 1, []treeImageRecordLaw{tircCounterRec(5, 6, false, zero16)})
	tircAssertEngineErr(t, out.r.err, EngineCapacity, -30417)
	tircAssertEngineErr(t, requireScaledReadV1(&treePairReadBudgetV1{}, math.MaxUint64, 0), EngineCapacity, -30417)
	merge, oversized, calls := newImageRangeMergeV1(5, 6, 0), append(tircUTXOKey(5, 1), 1, 2, 3), 0
	nextOversized := func(_ uint8, _, seek []byte, _ uint64) ([]byte, bool, error) {
		calls++
		if bytes.Compare(oversized, seek) >= 0 {
			return oversized, true, nil
		}
		return nil, false, nil
	}
	ok, err := merge.drainCursorV1(&merge.cursors[0][0], nil, treeImageMergeOpsV1{func(uint8, []byte, []byte, uint64) ([]byte, bool, error) { return nil, false, nil }, nextOversized, func(DBI, []byte, uint64) (bool, error) { return true, nil }, math.MaxUint64})
	if err != nil || ok || calls != 2 {
		t.Fatalf("oversized candidate drainCursorV1 = (%v,%v,calls=%d), want (false,nil,2)", ok, err, calls)
	}
	tircAssertCommittedV1(t, tircRunPub(s, o, 0, 1, retryAuth, 1, []treeImageRecordLaw{tircCounterRec(5, 6, false, zero16)}).r)
}

func TestTreeImageRetryChunkErrorPathsV1(t *testing.T) {
	tircAssertEngineErr(t, imageMergeErrV1(false, errTreeImageNativeKey, "d"), EngineIntegrity, codeProblem)
	sentinel := errors.New("readback callback error")
	okOld, okNew := func(DBI, []byte) (bool, error) { return true, nil }, func(DBI, []byte, []byte) (bool, error) { return true, nil }
	okAbs, okEmpty := func(DBI, []byte) (bool, error) { return true, nil }, func(uint8, []byte) (bool, error) { return true, nil }
	st, merge := &treeRetryChunkStateV1{mode: treeImageModeRetry, targetCur: 5, targetLag: 6, authorityBytes: []byte{1}}, newImageRangeMergeV1(5, 6, 0)
	for _, ops := range []treeImageReadOpsV1{
		{oldEqual: func(DBI, []byte) (bool, error) { return false, sentinel }, newEqual: okNew, keyRangeEmpty: okEmpty},
		{oldEqual: okOld, newEqual: func(DBI, []byte, []byte) (bool, error) { return false, sentinel }, keyRangeEmpty: okEmpty},
		{oldEqual: okOld, newEqual: okNew, keyRangeEmpty: func(uint8, []byte) (bool, error) { return false, sentinel }},
	} {
		if _, _, err := st.evalTailP5V1(ops, &merge, true, true); !errors.Is(err, sentinel) {
			t.Fatalf("evalTailP5V1 err = %v, want %v", err, sentinel)
		}
	}
	litRec, delRec := tiLawToCgoRecord(tircCounterRec(5, 6, true, make([]byte, 16))), tiLawToCgoRecord(tircNodeRec(5, 6, 1, true, treeImageAfterDelete, nil))
	for _, tc := range []struct {
		rec TreeImageRecordV1
		ops treeImageReadOpsV1
	}{
		{litRec, treeImageReadOpsV1{oldEqual: func(DBI, []byte) (bool, error) { return false, sentinel }, newEqual: okNew, newAbsentEqual: okAbs}},
		{litRec, treeImageReadOpsV1{oldEqual: okOld, newEqual: func(DBI, []byte, []byte) (bool, error) { return false, sentinel }, newAbsentEqual: okAbs}},
		{delRec, treeImageReadOpsV1{oldEqual: okOld, newEqual: okNew, newAbsentEqual: func(DBI, []byte) (bool, error) { return false, sentinel }}},
	} {
		if _, _, err := evalRetryChunkRecordP5V1(tc.rec, tc.ops, true, true); !errors.Is(err, sentinel) {
			t.Fatalf("evalRetryChunkRecordP5V1 err = %v, want %v", err, sentinel)
		}
	}
	for _, tc := range []struct {
		mode     uint8
		nonEmpty [2]uint64
	}{{treeImageModeRetry, [2]uint64{1, 5}}, {treeImageModeRetry, [2]uint64{8, 6}}, {treeImageModeChunk, [2]uint64{2, 5}}, {treeImageModeChunk, [2]uint64{7, 6}}} {
		if ok, err := targetRangesEmptyV1(tc.mode, 5, 6, func(rank uint8, p []byte) (bool, error) {
			return uint64(rank) != tc.nonEmpty[0] || binary.BigEndian.Uint64(p) != tc.nonEmpty[1], nil
		}); ok || err != nil {
			t.Fatalf("targetRangesEmptyV1 mode=%d nonEmpty=%v = (%v,%v), want (false,nil)", tc.mode, tc.nonEmpty, ok, err)
		}
	}
	oldRetry := tircRetryOld(5)
	s, _, o := tircSeedEntryV1(t, oldRetry)
	tsRun(t, s, o, LaneOperation, TreeOperationV1{Pair: TreePairV1{Mutations: []Mutation{{DBI: TreeSchemaV1DBIs()[1], Key: tircUTXOKey(5, 1), AfterKind: AfterLiteral, Literal: tircValidUTXOVal()}}}})
	out := tircRunPub(s, o, 0, 1, tircEncode(t, tircRetryNext(oldRetry)), 1, []treeImageRecordLaw{tircCounterRec(5, 6, false, make([]byte, 16))})
	tircAssertPrewriteErrV1(t, out.r, EngineStateMismatch, codeProblem)
}

func TestTreeImageSinkAdmissionBoundaryV1(t *testing.T) {
	oldRetry := tircRetryOld(5)
	retryAuth, zero16 := tircEncode(t, tircRetryNext(oldRetry)), make([]byte, 16)
	rec, admitErr := tiLawToCgoRecord(tircCounterRec(5, 6, false, zero16)), errors.New("admitted in-flight yield failure")
	for _, mode := range []string{"normal", "admit_err", "panic", "goexit"} {
		t.Run(mode, func(t *testing.T) {
			inAdmit, releaseAdmit := make(chan struct{}), make(chan struct{})
			release := sync.OnceFunc(func() { close(releaseAdmit) })
			defer release()
			reader := &Reader{tip: &canonicalTipCell{generation: 1}}
			reader.active.Store(true)
			sink := &treeImageSinkV1{stream: &treeImageRetryChunkStreamLaw{mode: treeImageModeRetry, targetCur: 5, targetLag: 6, limit: 1}, onAdmit: func(TreeImageRecordV1) (bool, error) {
				close(inAdmit)
				<-releaseAdmit
				if mode == "admit_err" {
					return false, admitErr
				}
				return false, nil
			}}
			sink.active.Store(true)
			var g1Err, waiterErr, lateErr, primary, goexitPrimary error
			goexitCalled, infra, g3Queued := false, false, false
			var unwind treeUnwindV1
			var escapedYield func(TreeImageRecordV1) error
			g1Done, waiterDone, passDone, lateDone := make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})
			pub := &TreeImagePublicationV1{Tag: 1, Authority: retryAuth, RecordLimit: 1, Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
				escapedYield = yield
				go func() { defer close(g1Done); g1Err = yield(rec) }()
				select {
				case <-inAdmit:
				case <-g1Done:
					return g1Err
				}
				go func() { defer close(waiterDone); waiterErr = yield(TreeImageRecordV1{Kind: 0}) }()
				g3Queued = waitImageCallLockedV1([]byte("(*treeImageSinkV1).yield("), waiterDone)
				switch mode {
				case "panic":
					panic("boundary panic")
				case "goexit":
					runtime.Goexit()
				}
				return nil
			}}
			go func() {
				defer close(passDone)
				unwind, primary, infra = runImageSinkPassV1(reader, sink, pub, func(p error, _ bool) { goexitCalled, goexitPrimary = true, p })
			}()
			deadline := time.After(500 * time.Millisecond)
			select {
			case <-inAdmit:
			case <-g1Done:
				t.Fatalf("yield returned before reaching admitted record work: %v", g1Err)
			case <-deadline:
				t.Fatal("yield did not reach admitted record work")
			}
			deadline = time.After(500 * time.Millisecond)
			for sink.active.Load() || reader.active.Load() {
				select {
				case <-deadline:
					t.Fatal("sink/reader closure was not published while admitted yield held sink.mu")
				default:
					runtime.Gosched()
				}
			}
			reader.getMu.Lock()
			hasTip := reader.tip != nil
			reader.getMu.Unlock()
			if !hasTip {
				t.Fatal("reader retired before in-flight yield finished")
			}
			lateDeadline := time.After(500 * time.Millisecond)
			go func() { defer close(lateDone); lateErr = escapedYield(TreeImageRecordV1{Kind: 0}) }()
			if !tircImageCallDoneV1(lateDone, lateDeadline) {
				t.Fatal("late yield blocked after closure publication")
			}
			treeNativeError(t, lateErr, operationUpdate, EngineInvalidInput, codeEINVAL, "image yield is not active", nil)
			release()
			<-g1Done
			<-waiterDone
			<-passDone
			if !g3Queued {
				t.Fatal("queued yield never blocked on sink.mu before Replay exit")
			}
			if reader.active.Load() || reader.tip != nil {
				t.Fatal("reader remained active or unretired after pass exit")
			}
			treeNativeError(t, waiterErr, operationUpdate, EngineInvalidInput, codeEINVAL, "image yield is not active", nil)
			if mode == "normal" && (unwind.kind != 0 || primary != nil || infra || g1Err != nil) {
				t.Fatalf("normal pass = (unwind=%+v, primary=%v, infra=%v, g1=%v)", unwind, primary, infra, g1Err)
			}
			if mode == "admit_err" && (unwind.kind != 0 || !errors.Is(primary, admitErr) || !errors.Is(g1Err, admitErr)) {
				t.Fatalf("admit_err pass = (unwind=%+v, primary=%v, g1=%v)", unwind, primary, g1Err)
			}
			if mode == "panic" && (unwind.kind != 1 || unwind.value != "boundary panic" || primary != nil) {
				t.Fatalf("panic pass = (unwind=%+v, primary=%v)", unwind, primary)
			}
			if mode == "goexit" && (!goexitCalled || goexitPrimary != nil) {
				t.Fatalf("goexit pass = (called=%v, primary=%v)", goexitCalled, goexitPrimary)
			}
		})
	}
	s, _, o := tircSeedEntryV1(t, oldRetry)
	t.Run("Reader excluded before admitted record work", func(t *testing.T) {
		mustEnvironment(t, s.View(func(view *Reader) error {
			reader := s.newUpdateReaderV1(view.txn)
			want, done := tircEncode(t, oldRetry), make(chan struct{})
			var value []byte
			var present bool
			var getErr error
			stream := &treeImageRetryChunkStreamLaw{mode: treeImageModeRetry, targetCur: 5, targetLag: 6, limit: 1}
			replay := &TreeImagePublicationV1{Tag: 1, Authority: retryAuth, RecordLimit: 1, Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
				if err := yield(rec); err != nil {
					return err
				}
				if !tircImageCallDoneV1(done, time.After(500*time.Millisecond)) {
					return errors.New("Reader.Get did not finish in Replay after record work")
				}
				if getErr != nil || !present || !bytes.Equal(value, want) {
					t.Errorf("Reader.Get after yield = (%x,%v,%v), want (%x,true,nil)", value, present, getErr, want)
				}
				return nil
			}}
			calls := 0
			unwind, err, infra := runImageStreamPassV1(stream, replay, reader, func(TreeImageRecordV1) (bool, error) {
				calls++
				go func() {
					defer close(done)
					value, present, getErr = reader.Get(TreeSchemaV1DBIs()[0], []byte{2})
				}()
				if !waitImageCallLockedV1([]byte("(*Reader).Get("), done) {
					t.Error("Reader.Get did not block at entry to admitted record work")
				}
				return false, nil
			}, func(error, bool) {})
			if calls != 1 || unwind.kind != 0 || err != nil || infra {
				t.Fatalf("record pass = (calls=%d, unwind=%+v, error=%v, infrastructure=%v), want (1, no unwind, nil, false)", calls, unwind, err, infra)
			}
			return nil
		}))
	})
	tircAssertCommittedV1(t, tircRunPub(s, o, 0, 1, retryAuth, 1, []treeImageRecordLaw{tircCounterRec(5, 6, false, zero16)}).r)
}

func tircImageCallDoneV1(done <-chan struct{}, deadline <-chan time.Time) bool {
	select {
	case <-done:
		return true
	case <-deadline:
		select {
		case <-done:
			return true
		default:
			return false
		}
	}
}

func waitImageCallLockedV1(frame []byte, returned <-chan struct{}) bool {
	deadline := time.After(500 * time.Millisecond)
	buf := make([]byte, 1<<17)
	for {
		n := runtime.Stack(buf, true)
		if n == len(buf) {
			buf = make([]byte, len(buf)*2)
			continue
		}
		for g := range bytes.SplitSeq(buf[:n], []byte("\ngoroutine ")) {
			prefix, _, found := bytes.Cut(g, frame)
			if !found {
				continue
			}
			lines := bytes.Split(prefix, []byte("\n"))
			if len(lines) < 3 {
				continue
			}
			caller := lines[len(lines)-3]
			if bytes.Contains(caller, []byte("sync.(*Mutex).Lock(")) || bytes.Contains(caller, []byte("sync.(*Mutex).lockSlow(")) {
				return true
			}
		}
		select {
		case <-deadline:
			return false
		case <-returned:
			return false
		default:
			runtime.Gosched()
		}
	}
}

// Arithmetic only: these counter boundaries do not stand in for tree rows.
// Arithmetic only: at maxAuthorityHeight the upper edge is 2^288,
// not a truncated uint256. The relative edge also borrows across four limbs.
func TestTreeImageEntryWorkStepV1(t *testing.T) {
	for _, n := range []uint64{1, 15835, 1 << 32} {
		var upper [40]byte
		binary.BigEndian.PutUint64(upper[:8], n)
		above := upper
		above[39] = 1
		for _, tc := range []struct {
			next, prev [40]byte
			ok         bool
		}{
			{thcWork(n - 1), [40]byte{}, false},
			{thcWork(n), [40]byte{}, true},
			{upper, [40]byte{}, true},
			{above, [40]byte{}, false},
			{above, thcWork(1), true},
			{upper, thcWork(1), true},
			{thcWork(1), upper, false},
		} {
			if retryWorkStepOKV1(tc.next, tc.prev, n) != tc.ok {
				t.Fatalf("n=%d next=%x prev=%x want %t", n, tc.next, tc.prev, tc.ok)
			}
		}
	}
}

// Independent arithmetic oracle, not a physical tree or a header path. Around
// each target's quotient, the integer target interval is (A/(q+1), A/q].
func TestTreeImageEntryQuotientIntervalV1(t *testing.T) {
	one := big.NewInt(1)
	a := new(big.Int).Lsh(one, 256)
	maxTarget := new(big.Int).Sub(a, one)
	for _, width := range []uint{0, 1, 63, 64, 65, 127, 128, 129, 191, 192, 193, 254, 255} {
		for _, delta := range []int64{-1, 0, 1} {
			target := new(big.Int).Lsh(one, width)
			target.Add(target, big.NewInt(delta))
			if target.Sign() == 0 {
				continue
			}
			at := new(big.Int).Quo(a, target)
			for i := int64(-1); i <= 1; i++ {
				q := new(big.Int).Add(at, big.NewInt(i))
				if q.Sign() == 0 {
					continue
				}
				upper := new(big.Int).Quo(a, q)
				if upper.Cmp(maxTarget) > 0 {
					upper.Set(maxTarget)
				}
				lower := new(big.Int).Add(q, one)
				lower.Quo(a, lower)
				want := upper.Cmp(lower) > 0
				ep := TreeEndpointV1{Height: 10079}
				new(big.Int).Mul(q, big.NewInt(10080)).FillBytes(ep.CumulativeChainwork[:])
				if retryEndpointWorkOKV1(ep) != want {
					t.Fatalf("target %x q %x want %t", target, q, want)
				}
			}
		}
	}
}

func TestTreeImageEntryNumericEdgesV1(t *testing.T) {
	for _, blocks := range []uint64{1, 10, 1 << 32} {
		s, n := blocks*86_545_430, blocks*1_545_454
		if !retryHeightCountersOKV1(blocks-1, s, n) || retryHeightCountersOKV1(blocks-1, s+1, n) || retryHeightCountersOKV1(blocks-1, s, n+1) {
			t.Fatalf("end-of-block envelope at height %d", blocks-1)
		}
	}
	for _, tc := range []struct {
		s, n uint64
		ok   bool
	}{
		{55, 1, false},
		{56, 1, true},
		{65596, 1, true},
		{65597, 1, false},
		{2*65596 - 3, 2, true},
		{2*65596 - 2, 2, false},
		{2*65596 - 1, 2, false},
		{2 * 65596, 2, true},
		{(60 << 48) - 1, 1 << 48, true}, // A wrapped N*65596 would report deficit one.
	} {
		if retryCounterSizeOKV1(tc.s, tc.n) != tc.ok {
			t.Fatalf("counter size: %+v", tc)
		}
	}
	for _, tc := range []struct {
		depth uint16
		n     uint64
		ok    bool
	}{
		{287, 2, true},
		{287, 3, false},
		{286, 4, true},
		{286, 5, false},
		{224, ^uint64(0), true},
		{225, 1 << 63, true},
		{225, 1<<63 + 1, false},
	} {
		if retryBranchCountOKV1(tc.depth, tc.n) != tc.ok {
			t.Fatalf("branch capacity: %+v", tc)
		}
	}
}

// Enumerate x,y directly, checking the *last* as well as the first reachable
// x and every gap. Includes singleton/empty intervals at either extreme.
func TestTreeImageEntryWindowProgressionsV1(t *testing.T) {
	for a := 1; a <= 5; a++ {
		for b := 1; b <= 5; b++ {
			for mx := 0; mx <= 5; mx++ {
				for my := 0; my <= 5; my++ {
					for total := 0; total <= a*mx+b*my+1; total++ {
						sol, ok := retryLinearCutV1(retryWorkWordsV1{uint64(total)}, uint64(a), retryWorkWordsV1{uint64(mx)}, uint64(b), retryWorkWordsV1{uint64(my)})
						var expect, got []uint64
						for x := 0; x <= mx; x++ {
							for y := 0; y <= my; y++ {
								if a*x+b*y == total {
									expect = append(expect, uint64(x))
								}
							}
						}
						if ok {
							if sol.span[0] > uint64(mx) {
								t.Fatalf("excess span: %+v", sol)
							}
							for i := uint64(0); i <= sol.span[0]; i++ {
								got = append(got, sol.first[0]+i*sol.step)
							}
						}
						if !slices.Equal(expect, got) {
							t.Fatalf("%d*x+%d*y=%d limits %d,%d: got %v want %v", a, b, total, mx, my, got, expect)
						}
					}
				}
			}
		}
	}
}

// Independent reduced-domain oracle: enumerate each whole sequence of
// per-window excesses and accumulate them block by block. No congruences,
// formula for a cut, or production range helper is used to form expectations.
func entryWindowPairsV1(w, cap, n, l int) map[[2]int]bool {
	pairs := make(map[[2]int]bool)
	var visit func(int, int, int)
	visit = func(at, total, lag int) {
		if at == n {
			pairs[[2]int{total, lag}] = true
			return
		}
		for x := 0; x <= cap; x++ {
			c, p := total, lag
			end := min(n, at+w)
			for i := at; i < end; i++ {
				c += x
				if i+1 == l {
					p = c
				}
			}
			visit(end, c, p)
		}
	}
	visit(0, 0, 0)
	return pairs
}

func TestTreeImageEntrySharedWindowOracleV1(t *testing.T) {
	for _, w := range []int{3, 4, 5} {
		t.Run(fmt.Sprintf("W%d", w), func(t *testing.T) {
			cap := w - 1 // smallest capacity for the continuous middle-window proof
			model := retryWindowModelV1{uint64(w), retryWorkWordsV1{uint64(cap)}}
			for n := w + 1; n <= 4*w+1; n++ {
				for l := 1; l <= n-w; l++ {
					pairs := entryWindowPairsV1(w, cap, n, l)
					for c := 0; c <= n*cap; c++ {
						for p := 0; p <= l*cap; p++ {
							cv, pv := retryWorkWordsV1{uint64(c)}, retryWorkWordsV1{uint64(p)}
							_, cOK := model.cut(uint64(n), cv)
							_, pOK := model.cut(uint64(l), pv)
							got := cOK && pOK && model.shared(uint64(n), uint64(l), cv, pv)
							if got != pairs[[2]int{c, p}] {
								t.Fatalf("n=%d l=%d C=%d P=%d got %t", n, l, c, p, got)
							}
						}
					}
				}
			}
		})
	}
}

// Arithmetic only: run the production-size model at the largest height.
// A uniform attainable summand A/2 accounts for every block, without a loop
// over those blocks or a per-window buffer. Exercise both ends around 2^288.
func TestTreeImageEntryWindowWidthV1(t *testing.T) {
	n := int64(1) << 32
	l := int64(ordinaryEnvelopeLag(uint64(n - 1)))
	a := new(big.Int).Lsh(big.NewInt(1), 256)
	ep := func(n int64, q *big.Int, offset int64) TreeEndpointV1 {
		e := TreeEndpointV1{Height: uint64(n - 1)}
		sum := new(big.Int).Mul(big.NewInt(n), q)
		sum.Add(sum, big.NewInt(offset)).FillBytes(e.CumulativeChainwork[:])
		return e
	}
	for _, q := range []*big.Int{big.NewInt(1), new(big.Int).Rsh(new(big.Int).Set(a), 1), a} {
		c, p := ep(n, q, 0), ep(l, q, 0)
		if !retryEndpointWorkOKV1(c) || !retryEndpointWorkOKV1(p) || !retrySharedWorkV1(c, p) {
			t.Fatal(n, l, q)
		}
		if alloc := testing.AllocsPerRun(25, func() {
			if !retrySharedWorkV1(c, p) {
				panic("lost prefix")
			}
		}); alloc != 0 {
			t.Fatalf("solver allocated %v", alloc)
		}
	}
	if retryEndpointWorkOKV1(ep(n, a, -1)) || retryEndpointWorkOKV1(ep(n, big.NewInt(1), 1)) {
		t.Fatal("one-unit gap at max height")
	}
}
