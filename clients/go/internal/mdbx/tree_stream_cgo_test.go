//go:build cgo && (darwin || linux) && (amd64 || arm64)

package mdbx

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"unsafe"
)

// These tests own public admission, accounting and lifetime observations. Engine
// tests cannot observe a refusal before the exported entry reaches the engine.
type tsSource func(TreePositionV1, *Reader, *TreeDeltaSinkV1) error

func (f tsSource) TreeDeltaV1(p TreePositionV1, r *Reader, s *TreeDeltaSinkV1) error {
	return f(p, r, s)
}

type tsResult struct {
	truth CommitTruth
	stage UpdateStage
	index int
	err   error
}

func tsInvoke(s *Store, a *OperationAccount, f func(*Reader) (TreeOperationV1, error)) tsResult {
	var r tsResult
	r.truth, r.stage, r.index, r.err = s.UpdateTreeV1(a, f)
	return r
}

func (r tsResult) tuple(t *testing.T, truth CommitTruth, stage UpdateStage, index int) {
	t.Helper()
	if r.truth != truth || r.stage != stage || r.index != index {
		t.Fatalf("public result = (%d,%d,%d,%v), want (%d,%d,%d)", r.truth, r.stage, r.index, r.err, truth, stage, index)
	}
}

func tsRun(t *testing.T, s *Store, o *OperationReservationOwner, kind OperationKind, op TreeOperationV1) tsResult {
	t.Helper()
	var r tsResult
	calls := 0
	before := reservationLive(o)
	mustEnvironment(t, o.WithOperation(kind, func(a *OperationAccount) error {
		r = tsInvoke(s, a, func(*Reader) (TreeOperationV1, error) { calls++; return op, nil })
		return nil
	}))
	if calls != 1 {
		t.Fatalf("public callback calls%d, want1", calls)
	}
	if got := reservationLive(o); got != before {
		t.Fatalf("owner live %d, want pre-call %d", got, before)
	}
	return r
}

func tsNew(t *testing.T) (*Store, string, *OperationReservationOwner) {
	t.Helper()
	s, path, _ := treeNativeStore(t)
	o := reservationOwner(t, 805_306_368)
	r := tsRun(t, s, o, TreeOperation, tsEntry(t))
	r.tuple(t, 2, 3, -1)
	mustEnvironment(t, r.err)
	return s, path, o
}

func tsEntry(t *testing.T) TreeOperationV1 {
	t.Helper()
	a := TreeAuthorityV1{Authority: StorageAuthorityV1{Version: 1, ActiveProfile: 1, ActiveGenerationID: 1, NextGenerationID: 5, Phase: 1, Lifecycle: 1}, LagGenerationID: 2}
	authority, err := a.Encode()
	mustEnvironment(t, err)
	header := initial148NativeLiteral(t)
	hash := sha3.Sum256(header)
	return TreeOperationV1{Pair: TreePairV1{Mutations: []Mutation{
		{DBI: TreeSchemaV1DBIs()[0], Key: []byte{2}, AfterKind: 2, Literal: authority},
		{DBI: TreeSchemaV1DBIs()[3], Key: hash[:], AfterKind: 2, Literal: header},
	}}}
}

func tsTarget(n uint64) Mutation {
	key := binary.BigEndian.AppendUint64(nil, 1)
	key = binary.BigEndian.AppendUint64(key, n)
	return Mutation{DBI: TreeSchemaV1DBIs()[6], Key: key, AfterKind: 2, Literal: make([]byte, 104)}
}

func tsPair(n uint64) TreeOperationV1 {
	return TreeOperationV1{Pair: TreePairV1{Mutations: []Mutation{tsTarget(n)}}}
}

func tsFollowing(t *testing.T, s *Store, o *OperationReservationOwner) {
	t.Helper()
	mustEnvironment(t, s.View(func(*Reader) error { return nil }))
	r := tsRun(t, s, o, TreeOperation, tsPair(900_000))
	r.tuple(t, 2, 3, -1)
	mustEnvironment(t, r.err)
}

func tsConsumed(t *testing.T, s *Store, o *OperationReservationOwner, truth CommitTruth, terminal error) {
	t.Helper()
	if s.state != storeCLOSED || any(s.terminal) != any(terminal) || s.terminalTruth != truth {
		t.Fatalf("consumed %s terminal%v truth%d", s.state, s.terminal, s.terminalTruth)
	}
	calls := 0
	mustEnvironment(t, o.WithOperation(TreeOperation, func(a *OperationAccount) error {
		r := tsInvoke(s, a, func(*Reader) (TreeOperationV1, error) { calls++; return tsPair(9), nil })
		r.tuple(t, truth, 1, -1)
		if any(r.err) != any(terminal) || calls != 0 {
			t.Fatal("consumed UpdateTreeV1 did not reuse terminal")
		}
		return nil
	}))
	if err := s.View(func(*Reader) error { calls++; return nil }); any(err) != any(terminal) || calls != 0 {
		t.Fatal("consumed View did not reuse terminal")
	}
}

func tsRead(t *testing.T, s *Store, dbi DBI, key, want []byte) {
	t.Helper()
	mustEnvironment(t, s.View(func(r *Reader) error {
		got, present, err := r.Get(dbi, key)
		if err != nil || present != (want != nil) || !bytes.Equal(got, want) {
			t.Errorf("durable rank%d key%x = (%x,%v,%v), want %x", dbi.Rank, key, got, present, err, want)
		}
		return nil
	}))
}

func tsReopen(t *testing.T, s *Store, path string) *Store {
	t.Helper()
	if s.state == storeOPEN {
		mustEnvironment(t, s.Close())
	}
	opened, err := OpenTreeV1(path, environmentConfig(), [32]byte{7})
	mustEnvironment(t, err)
	t.Cleanup(func() { _ = opened.Close() })
	return opened
}

func tsExpiredReader(t *testing.T, r *Reader) {
	t.Helper()
	if r == nil {
		t.Fatal("Reader was not captured")
	}
	value, present, err := r.Get(TreeSchemaV1DBIs()[0], []byte{2})
	if value != nil || present {
		t.Fatal("expired Reader returned a value")
	}
	treeNativeError(t, err, "get", "InvalidInput", 22, "Reader is not active", nil)
}

func tsPrimitive(t *testing.T, source TreeSourceV1) (TreePrimitiveV1, Mutation) {
	t.Helper()
	body := append(initial148NativeLiteral(t), tdFrame(1, 0, nil)...)
	body[140] ^= 0x20 // differs from S0's header, keeping the row hash-bound
	block := sha3.Sum256(body[:148])
	ep := TreeEndpointV1{Kind: 1, Height: 5, BlockHash: block, CumulativeChainwork: [40]byte{39: 37}}
	p := TreePrimitiveV1{Direction: 1, Kind: 2, Generation: 1, Block: block, Height: 5, Source: source, Undo: 1, Endpoint: ep}
	return p, Mutation{DBI: TreeSchemaV1DBIs()[4], Key: block[:], AfterKind: 2, Literal: body}
}

func tsOperation(t *testing.T, source TreeSourceV1) TreeOperationV1 {
	p, body := tsPrimitive(t, source)
	return TreeOperationV1{Primitives: []TreePrimitiveV1{p}, Pair: TreePairV1{Mutations: []Mutation{body}}}
}

func tsRefusal(t *testing.T, r tsResult, capacity bool) {
	t.Helper()
	r.tuple(t, 1, 1, -1)
	if capacity {
		treeNativeError(t, r.err, "update", "Capacity", -30417, "Update Batch exceeds bound", nil)
		return
	}
	treeNativeError(t, r.err, "update", "InvalidInput", 22, "invalid Update Batch", nil)
}

func tsRejected(t *testing.T, kind OperationKind, build func(*testing.T) TreeOperationV1, capacity bool) {
	t.Helper()
	s, path, o := tsNew(t)
	op := build(t)
	snapshot := fmt.Sprintf("%#v", op.Pair)
	oldValues := make([][]byte, len(op.Pair.Mutations))
	readable := make([]bool, len(op.Pair.Mutations))
	mustEnvironment(t, s.View(func(reader *Reader) error {
		for i, m := range op.Pair.Mutations {
			// Only malformed DBI/key addresses cannot be read by public Reader.Get.
			if readerDBI(3, m.DBI) != nil || !readerKey(3, m.DBI.Rank, m.Key) {
				continue
			}
			value, _, err := reader.Get(m.DBI, m.Key)
			if err != nil {
				return err
			}
			oldValues[i], readable[i] = bytes.Clone(value), true
		}
		return nil
	}))
	r := tsRun(t, s, o, kind, op)
	tsRefusal(t, r, capacity)
	if s.state != storeOPEN || s.terminal != nil || s.terminalTruth != 0 {
		t.Fatalf("admission lifecycle %s/%v/%d", s.state, s.terminal, s.terminalTruth)
	}
	if snapshot != fmt.Sprintf("%#v", op.Pair) {
		t.Fatal("admission changed caller Pair")
	}
	tsFollowing(t, s, o)
	s = tsReopen(t, s, path)
	for i, m := range op.Pair.Mutations {
		if readable[i] && (m.DBI != tsTarget(900_000).DBI || !bytes.Equal(m.Key, tsTarget(900_000).Key)) {
			tsRead(t, s, m.DBI, m.Key, oldValues[i])
		}
	}
}

func TestTreeStreamEntryRefusalsV1(t *testing.T) {
	for _, name := range []string{"nil Store", "nil UpdateTreeV1 callback", "nil operation account", "closed operation account", "zero account", "closed account-free", "zero account-free"} {
		t.Run(name, func(t *testing.T) {
			s, _, _ := treeNativeStore(t)
			o := reservationOwner(t, 805_306_368)
			var closed *OperationAccount
			mustEnvironment(t, o.WithOperation(TreeOperation, func(a *OperationAccount) error { closed = a; return nil }))
			mustEnvironment(t, o.WithOperation(TreeOperation, func(a *OperationAccount) error {
				calls := 0
				callback := func(*Reader) (TreeOperationV1, error) { calls++; return tsPair(1), nil }
				receiver, supplied, diagnostic := s, a, name
				switch name {
				case "nil Store":
					receiver = nil
				case "nil UpdateTreeV1 callback":
					callback = nil
				case "nil operation account":
					supplied = nil
				case "closed operation account":
					supplied = closed
				case "zero account":
					supplied, diagnostic = &OperationAccount{}, "closed operation account"
				case "closed account-free":
					supplied, diagnostic = closed, "closed operation account"
				case "zero account-free":
					supplied, diagnostic = &OperationAccount{}, "closed operation account"
				}
				if name == "closed operation account" || name == "zero account" {
					s.operations.Lock()
					defer s.operations.Unlock()
				}
				r := tsInvoke(receiver, supplied, callback)
				r.tuple(t, 1, 1, -1)
				treeNativeError(t, r.err, "update", "InvalidInput", 22, diagnostic, nil)
				if calls != 0 || reservationLive(o) != 0 || s.state != storeOPEN {
					t.Fatal("step-1 effect")
				}
				return nil
			}))
			tsFollowing(t, s, o)
		})
	}
}

func TestTreeStreamStoreRefusalsV1(t *testing.T) {
	for _, name := range []string{"busy", "consumed", "closed", "format2", "legacy3"} {
		t.Run(name, func(t *testing.T) {
			s, _, _ := treeNativeStore(t)
			o := reservationOwner(t, 805_306_368)
			if name == "format2" {
				s = newUpdateStore(t)
				t.Cleanup(func() { _ = s.Close() })
			}
			if name == "consumed" {
				_, _ = s.consume(nativeError(operationUpdate, 5))
				s.latchUpdateTerminalTruth()
			}
			if name == "closed" {
				mustEnvironment(t, s.Close())
			}
			calls := 0
			if name == "legacy3" {
				_, _, err := s.Update(func(*Reader) (Batch, error) { calls++; return Batch{}, nil })
				treeNativeError(t, err, "update", "StateMismatch", -30779, "tree store requires typed tree operation", nil)
				if calls != 0 {
					t.Fatal("legacy callback ran")
				}
				return
			}
			mustEnvironment(t, o.WithOperation(TreeOperation, func(a *OperationAccount) error {
				if name == "busy" {
					s.operations.Lock()
				}
				r := tsInvoke(s, a, func(*Reader) (TreeOperationV1, error) { calls++; return tsPair(1), nil })
				if name == "busy" {
					s.operations.Unlock()
				}
				r.tuple(t, 1, 1, -1)
				switch name {
				case "busy":
					treeNativeError(t, r.err, "update", "Concurrency", -30778, "store operation in progress", nil)
				case "format2":
					treeNativeError(t, r.err, "update", "StateMismatch", -30779, "typed tree operation requires tree store", nil)
				case "consumed":
					if any(r.err) != any(s.terminal) {
						t.Fatal("terminal identity")
					}
				case "closed":
					treeNativeError(t, r.err, "update", "InvalidInput", 22, "Store is closed", nil)
				}
				if calls != 0 || reservationLive(o) != 0 {
					t.Fatal("step-2 effect")
				}
				return nil
			}))
			if name == "busy" {
				tsFollowing(t, s, o)
			}
			if name == "format2" {
				truth, stage, err := s.Update(func(*Reader) (Batch, error) { return updateLifecycleBatch(), nil })
				if truth != 2 || stage != 3 || err != nil {
					t.Fatalf("legacy format2 recovery %d/%d/%v", truth, stage, err)
				}
			}
		})
	}
}

func TestTreeStreamPrimitiveDomainsV1(t *testing.T) {
	for _, direction := range []int{0, 1, 2, 3, 255} {
		for _, kind := range []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 255} {
			for _, undo := range []int{0, 1, 2, 3, 4, 5, 6, 7, 255} {
				t.Run(fmt.Sprintf("dir%d/kind%d/undo%d", direction, kind, undo), func(t *testing.T) {
					s, path, o := tsNew(t)
					calls := 0
					marker := errors.New("domain source reached")
					op := tsOperation(t, tsSource(func(TreePositionV1, *Reader, *TreeDeltaSinkV1) error { calls++; return marker }))
					p := &op.Primitives[0]
					p.Direction, p.Kind, p.Undo = TreeDirectionV1(direction), TreePrimitiveKindV1(kind), TreeUndoEffectV1(undo)
					if direction == 2 {
						p.Endpoint = TreeEndpointV1{Kind: 1, Height: 4, CumulativeChainwork: [40]byte{39: 19}}
					}
					// Closed table independently enumerates every (Kind, Undo) permission.
					allowed := [][]int{nil, {1, 2}, {1}, {1, 2, 3, 4}, {1}, {3}, {1, 2}, {5}, {5, 6}, {5, 6}}
					validKind := kind >= 1 && kind <= 9
					accepted := validKind && (direction == 1 && kind <= 6 || direction == 2 && kind >= 7)
					if validKind {
						accepted = accepted && slices.Contains(allowed[kind], undo)
					}
					accepted = accepted && kind != 6 && kind != 9 // CURRENT position
					r := tsRun(t, s, o, TreeOperation, op)
					if accepted {
						r.tuple(t, 1, 1, 0)
						if any(r.err) != any(marker) || calls != 1 {
							t.Fatalf("valid table row %v calls%d", r.err, calls)
						}
						tsConsumed(t, s, o, 1, marker)
					} else {
						tsRefusal(t, r, false)
						if calls != 0 {
							t.Fatal("rejected domain reached Source")
						}
						tsFollowing(t, s, o)
					}
					s = tsReopen(t, s, path)
					body := op.Pair.Mutations[0]
					tsRead(t, s, body.DBI, body.Key, nil)
					for _, m := range tsEntry(t).Pair.Mutations {
						tsRead(t, s, m.DBI, m.Key, m.Literal)
					}
				})
			}
		}
	}
}

func TestTreeStreamPrimitiveRefusalsV1(t *testing.T) {
	rows := []struct {
		name string
		edit func(*TreeOperationV1)
	}{
		{"nil-source", func(o *TreeOperationV1) { o.Primitives[0].Source = nil }},
		{"nonlag-at-one", func(o *TreeOperationV1) { o.Primitives = append(o.Primitives, o.Primitives[0]) }},
		{"forward-pregenesis", func(o *TreeOperationV1) { o.Primitives[0].Endpoint = TreeEndpointV1{} }},
		{"forward-height", func(o *TreeOperationV1) { o.Primitives[0].Endpoint.Height++ }},
		{"forward-hash", func(o *TreeOperationV1) { o.Primitives[0].Endpoint.BlockHash[0]++ }},
		{"zero-work", func(o *TreeOperationV1) { o.Primitives[0].Endpoint.CumulativeChainwork = [40]byte{} }},
		{"endpoint-kind", func(o *TreeOperationV1) { o.Primitives[0].Endpoint.Kind = 2 }},
		{"inverse-height0-applied", func(o *TreeOperationV1) { p := &o.Primitives[0]; p.Direction, p.Kind, p.Undo, p.Height = 2, 7, 5, 0 }},
		{"inverse-height5-applied5", func(o *TreeOperationV1) { p := &o.Primitives[0]; p.Direction, p.Kind, p.Undo = 2, 7, 5 }},
		{"pregenesis-height", func(o *TreeOperationV1) {
			p := &o.Primitives[0]
			p.Direction, p.Kind, p.Undo, p.Height = 2, 7, 5, 0
			p.Endpoint = TreeEndpointV1{Height: 1}
		}},
		{"pregenesis-hash", func(o *TreeOperationV1) {
			p := &o.Primitives[0]
			p.Direction, p.Kind, p.Undo, p.Height = 2, 7, 5, 0
			p.Endpoint = TreeEndpointV1{BlockHash: [32]byte{1}}
		}},
		{"pregenesis-work", func(o *TreeOperationV1) {
			p := &o.Primitives[0]
			p.Direction, p.Kind, p.Undo, p.Height = 2, 7, 5, 0
			p.Endpoint = TreeEndpointV1{CumulativeChainwork: [40]byte{39: 1}}
		}},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			calls := 0
			tsRejected(t, TreeOperation, func(t *testing.T) TreeOperationV1 {
				op := tsOperation(t, tsSource(func(TreePositionV1, *Reader, *TreeDeltaSinkV1) error { calls++; return nil }))
				row.edit(&op)
				return op
			}, false)
			if calls != 0 {
				t.Fatal("structural refusal called Source")
			}
		})
	}
	for _, kind := range []OperationKind{LaneOperation, TreeOperation} {
		t.Run(fmt.Sprintf("kind%d-empty", kind), func(t *testing.T) {
			tsRejected(t, kind, func(*testing.T) TreeOperationV1 { return TreeOperationV1{} }, false)
		})
		t.Run(fmt.Sprintf("kind%d-consult-only", kind), func(t *testing.T) {
			tsRejected(t, kind, func(*testing.T) TreeOperationV1 {
				return TreeOperationV1{Pair: TreePairV1{Consulted: []ConsultedRow{{DBI: TreeSchemaV1DBIs()[0], Key: []byte{3}}}}}
			}, false)
		})
	}
	t.Run("generation-zero", func(t *testing.T) {
		s, path, o := tsNew(t)
		tsRoots(t, s, o, 1)
		calls := 0
		op := tsOperation(t, tsSource(func(_ TreePositionV1, _ *Reader, sink *TreeDeltaSinkV1) error {
			calls++
			return sink.BeginV1(TreeBlockV1{TxCount: 1})
		}))
		op.Primitives[0].Generation = 0
		r := tsRun(t, s, o, TreeOperation, op)
		tsRefusal(t, r, false)
		if calls != 0 || s.state != storeOPEN || s.terminal != nil || s.terminalTruth != 0 {
			t.Fatal("generation-zero admission effects")
		}
		mustEnvironment(t, s.View(func(*Reader) error { return nil }))
		body := op.Pair.Mutations[0]
		tsRead(t, s, body.DBI, body.Key, nil)
		op.Primitives[0].Generation = 1
		r = tsRun(t, s, o, TreeOperation, op)
		r.tuple(t, 2, 3, -1)
		mustEnvironment(t, r.err)
		if calls != 1 {
			t.Fatalf("generation-one Source calls%d, want1", calls)
		}
		s = tsReopen(t, s, path)
		tsRead(t, s, body.DBI, body.Key, body.Literal)
		tsRead(t, s, TreeSchemaV1DBIs()[0], tsRootKey(1), tsRootBytes(t, op.Primitives[0].Endpoint))
	})
	tsRejected(t, LaneOperation, func(t *testing.T) TreeOperationV1 {
		return tsOperation(t, tsSource(func(TreePositionV1, *Reader, *TreeDeltaSinkV1) error { t.Fatal("Lane primitive Source"); return nil }))
	}, false)
}

func tsRootBytes(t *testing.T, endpoint TreeEndpointV1) []byte {
	t.Helper()
	b := testTreeOldBinding(nil, endpoint)
	b.DatabaseID = [32]byte{7}
	encoded, err := b.Encode()
	mustEnvironment(t, err)
	return encoded
}

func tsRootKey(g uint64) []byte { return binary.BigEndian.AppendUint64([]byte{0x11}, g) }

func tsRoots(t *testing.T, s *Store, o *OperationReservationOwner, generations ...uint64) {
	t.Helper()
	for _, g := range generations {
		op := TreeOperationV1{Pair: TreePairV1{Mutations: []Mutation{{DBI: TreeSchemaV1DBIs()[0], Key: tsRootKey(g), AfterKind: 2, Literal: tsRootBytes(t, TreeEndpointV1{})}}}}
		r := tsRun(t, s, o, TreeOperation, op)
		r.tuple(t, 2, 3, -1)
		mustEnvironment(t, r.err)
	}
}

func TestTreeStreamEndpointAndLagDomainsV1(t *testing.T) {
	for _, inverseHeight := range []int{-1, 0, 5} {
		t.Run(fmt.Sprint(inverseHeight), func(t *testing.T) {
			s, path, o := tsNew(t)
			calls, marker := 0, errors.New("endpoint accepted")
			op := tsOperation(t, tsSource(func(TreePositionV1, *Reader, *TreeDeltaSinkV1) error { calls++; return marker }))
			if inverseHeight >= 0 {
				p := &op.Primitives[0]
				p.Direction, p.Kind, p.Undo, p.Height = 2, 7, 5, uint64(inverseHeight)
				p.Endpoint = TreeEndpointV1{}
				if inverseHeight != 0 {
					p.Endpoint = TreeEndpointV1{Kind: 1, Height: uint64(inverseHeight - 1), CumulativeChainwork: [40]byte{39: 99}}
				}
			}
			r := tsRun(t, s, o, TreeOperation, op)
			r.tuple(t, 1, 1, 0)
			if any(r.err) != any(marker) || calls != 1 {
				t.Fatalf("endpoint source %v/%d", r.err, calls)
			}
			tsConsumed(t, s, o, 1, marker)
			s = tsReopen(t, s, path)
			body := op.Pair.Mutations[0]
			tsRead(t, s, body.DBI, body.Key, nil)
			for _, m := range tsEntry(t).Pair.Mutations {
				tsRead(t, s, m.DBI, m.Key, m.Literal)
			}
		})
	}
	var lagRows []struct{ kind, undo, direction byte }
	for _, kind := range []byte{6, 9} {
		for _, undo := range []byte{0, 1, 2, 3, 4, 5, 6, 7, 255} {
			direction := byte(1)
			if kind == 9 {
				direction = 2
			}
			lagRows = append(lagRows, struct{ kind, undo, direction byte }{kind, undo, direction})
		}
	}
	for _, row := range lagRows {
		t.Run(fmt.Sprintf("lag%d-%d", row.kind, row.undo), func(t *testing.T) {
			s, path, o := tsNew(t)
			tsRoots(t, s, o, 1)
			calls, currentCalls, marker := 0, 0, errors.New("LAG reached")
			first := tsSource(func(_ TreePositionV1, _ *Reader, sink *TreeDeltaSinkV1) error {
				currentCalls++
				return sink.BeginV1(TreeBlockV1{TxCount: 1})
			})
			op := tsOperation(t, first)
			currentBody := op.Pair.Mutations[0]
			lag := op.Primitives[0]
			lag.Direction, lag.Kind, lag.Undo = TreeDirectionV1(row.direction), TreePrimitiveKindV1(row.kind), TreeUndoEffectV1(row.undo)
			lag.Source = tsSource(func(TreePositionV1, *Reader, *TreeDeltaSinkV1) error { calls++; return marker })
			if row.direction == 2 {
				lag.Block[0] ^= 1
				lag.Endpoint.Height--
			}
			// A LAG's body must be in OLD; write it in a preceding pair-only call.
			body := op.Pair.Mutations[0]
			body.Key = lag.Block[:]
			if row.direction == 2 {
				seedCurrent := tsRun(t, s, o, TreeOperation, TreeOperationV1{Pair: op.Pair})
				mustEnvironment(t, seedCurrent.err)
			}
			if row.direction == 2 {
				body.Literal = append([]byte(nil), body.Literal...)
				body.Literal[140] ^= 1
				lag.Block = sha3.Sum256(body.Literal[:148])
				body.Key = lag.Block[:]
			}
			seed := tsRun(t, s, o, TreeOperation, TreeOperationV1{Pair: TreePairV1{Mutations: []Mutation{body}}})
			mustEnvironment(t, seed.err)
			// CURRENT reuses the stored body and has no Pair target.
			op.Pair = TreePairV1{}
			op.Primitives = append(op.Primitives, lag)
			r := tsRun(t, s, o, TreeOperation, op)
			accepted := row.kind == 6 && (row.undo == 1 || row.undo == 2) || row.kind == 9 && (row.undo == 5 || row.undo == 6)
			if accepted {
				r.tuple(t, 1, 2, 1)
				if any(r.err) != any(marker) || calls != 1 || currentCalls != 1 {
					t.Fatalf("LAG accepted %v calls%d/%d", r.err, calls, currentCalls)
				}
				tsConsumed(t, s, o, 1, marker)
			} else {
				tsRefusal(t, r, false)
				if calls != 0 || currentCalls != 0 {
					t.Fatal("LAG undo refusal reached Source")
				}
				tsFollowing(t, s, o)
			}
			s = tsReopen(t, s, path)
			tsRead(t, s, TreeSchemaV1DBIs()[0], tsRootKey(1), tsRootBytes(t, TreeEndpointV1{}))
			tsRead(t, s, TreeSchemaV1DBIs()[5], tdManifestKey(op.Primitives[0].Block), nil)
			tsRead(t, s, currentBody.DBI, currentBody.Key, currentBody.Literal)
			tsRead(t, s, body.DBI, body.Key, body.Literal)
			for _, m := range tsEntry(t).Pair.Mutations {
				tsRead(t, s, m.DBI, m.Key, m.Literal)
			}
		})
	}
}

func TestTreeStreamPairShapesV1(t *testing.T) {
	rows := []struct {
		name string
		edit func(*Mutation)
	}{
		{"after-zero", func(m *Mutation) { m.AfterKind = 0 }},
		{"after-unknown", func(m *Mutation) { m.AfterKind = 255 }},
		{"literal-nil", func(m *Mutation) { m.Literal = nil }},
		{"literal-empty-row", func(m *Mutation) { m.Literal = []byte{} }},
		{"literal-refdbi", func(m *Mutation) { m.RefDBI = TreeSchemaV1DBIs()[1] }},
		{"literal-refkey-empty", func(m *Mutation) { m.RefKey = []byte{} }},
		{"literal-refkey", func(m *Mutation) { m.RefKey = []byte{1} }},
		{"absent-not-present", func(m *Mutation) { m.AfterKind, m.Literal = 1, nil }},
		{"absent-literal-empty", func(m *Mutation) { m.AfterKind, m.BeforePresent, m.Literal = 1, true, []byte{} }},
		{"absent-literal", func(m *Mutation) { m.AfterKind, m.BeforePresent = 1, true }},
		{"absent-refdbi", func(m *Mutation) {
			m.AfterKind, m.BeforePresent, m.Literal, m.RefDBI = 1, true, nil, TreeSchemaV1DBIs()[1]
		}},
		{"absent-refkey-empty", func(m *Mutation) { m.AfterKind, m.BeforePresent, m.Literal, m.RefKey = 1, true, nil, []byte{} }},
		{"absent-refkey", func(m *Mutation) { m.AfterKind, m.BeforePresent, m.Literal, m.RefKey = 1, true, nil, []byte{1} }},
		{"key-nil", func(m *Mutation) { m.Key = nil }},
		{"key-empty", func(m *Mutation) { m.Key = []byte{} }},
		{"dbi-name", func(m *Mutation) { m.DBI.Name = "invented" }},
		{"dbi-unknown", func(m *Mutation) { m.DBI.Rank = 255 }},
		{"row-invalid", func(m *Mutation) { m.Literal = make([]byte, 103) }},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			tsRejected(t, TreeOperation, func(*testing.T) TreeOperationV1 { op := tsPair(42); row.edit(&op.Pair.Mutations[0]); return op }, false)
		})
	}
	for _, rank := range []uint8{3, 4, 5} {
		t.Run(fmt.Sprintf("immutable-literal-rank%d", rank), func(t *testing.T) {
			tsRejected(t, TreeOperation, func(t *testing.T) TreeOperationV1 {
				_, m := tsPrimitive(t, nil)
				m.DBI = TreeSchemaV1DBIs()[rank]
				m.BeforePresent = true
				if rank == 3 {
					m.Literal = m.Literal[:148]
				}
				if rank == 5 {
					m.Key = tdEntryKey(tdTxid(0xee), tdTxid(0x10), 1, 0, 0)
					m.Literal = tdFormed(tdFrame(1, 0, nil), 0, 0)
				}
				return TreeOperationV1{Pair: TreePairV1{Mutations: []Mutation{m}}}
			}, false)
		})
	}
	for _, mode := range []string{"mutation-order", "mutation-duplicate", "consulted-order", "consulted-duplicate", "consulted-key", "consulted-dbi", "mutation-rank8", "consulted-rank8"} {
		t.Run(mode, func(t *testing.T) {
			tsRejected(t, TreeOperation, func(*testing.T) TreeOperationV1 {
				op := tsPair(1)
				row := tsTarget(2)
				second := tsTarget(3)
				switch mode {
				case "mutation-order":
					op.Pair.Mutations = []Mutation{second, row}
				case "mutation-duplicate":
					op.Pair.Mutations = []Mutation{row, row}
				case "consulted-order":
					op.Pair.Consulted = []ConsultedRow{{row.DBI, second.Key}, {row.DBI, row.Key}}
				case "consulted-duplicate":
					op.Pair.Consulted = []ConsultedRow{{row.DBI, row.Key}, {row.DBI, row.Key}}
				case "consulted-key":
					op.Pair.Consulted = []ConsultedRow{{row.DBI, nil}}
				case "consulted-dbi":
					op.Pair.Consulted = []ConsultedRow{{DBI{Name: "bad", Rank: 6}, row.Key}}
				case "mutation-rank8":
					m := Mutation{DBI: TreeSchemaV1DBIs()[8], Key: testTreeNodeKey(1, 288, testKA), AfterKind: 2, Literal: make([]byte, 32)}
					op.Pair.Mutations = []Mutation{m}
				case "consulted-rank8":
					op.Pair.Consulted = []ConsultedRow{{TreeSchemaV1DBIs()[8], testTreeNodeKey(1, 288, testKA)}}
				}
				return op
			}, false)
		})
	}
}

func TestTreeStreamMetaRowsV1(t *testing.T) {
	for _, key := range [][]byte{{0}, {1}, {3}} {
		for _, after := range []AfterKind{1, 2} {
			t.Run(fmt.Sprintf("immutable-%x-%d", key, after), func(t *testing.T) {
				s, path, o := tsNew(t)
				var original []byte
				mustEnvironment(t, s.View(func(r *Reader) error { original, _, _ = r.Get(TreeSchemaV1DBIs()[0], key); return nil }))
				m := Mutation{DBI: TreeSchemaV1DBIs()[0], Key: bytes.Clone(key), BeforePresent: true, AfterKind: after}
				if after == 2 {
					m.Literal = bytes.Repeat([]byte{9}, 32)
					if len(key) == 1 && (key[0] == 0 || key[0] == 1) {
						m.Literal = bytes.Clone(original)
					}
				}
				r := tsRun(t, s, o, TreeOperation, TreeOperationV1{Pair: TreePairV1{Mutations: []Mutation{m}}})
				tsRefusal(t, r, false)
				tsFollowing(t, s, o)
				tsRead(t, tsReopen(t, s, path), m.DBI, key, original)
			})
		}
	}
	t.Run("key2-delete", func(t *testing.T) {
		tsRejected(t, TreeOperation, func(*testing.T) TreeOperationV1 {
			return TreeOperationV1{Pair: TreePairV1{Mutations: []Mutation{{DBI: TreeSchemaV1DBIs()[0], Key: []byte{2}, BeforePresent: true, AfterKind: 1}}}}
		}, false)
	})
	for _, tag := range []byte{0x10, 0x11} {
		t.Run(fmt.Sprintf("mutable-%x", tag), func(t *testing.T) {
			s, path, o := tsNew(t)
			suffix := uint64(7)
			if tag == 0x10 {
				suffix = 5
			}
			key := binary.BigEndian.AppendUint64([]byte{tag}, suffix)
			value := make([]byte, 16)
			if tag == 0x11 {
				value = tsRootBytes(t, TreeEndpointV1{})
			}
			m := Mutation{DBI: TreeSchemaV1DBIs()[0], Key: key, AfterKind: 2, Literal: value}
			r := tsRun(t, s, o, TreeOperation, TreeOperationV1{Pair: TreePairV1{Mutations: []Mutation{m}}})
			r.tuple(t, 2, 3, -1)
			mustEnvironment(t, r.err)
			s = tsReopen(t, s, path)
			tsRead(t, s, m.DBI, key, value)
			m.BeforePresent = true
			r = tsRun(t, s, o, TreeOperation, TreeOperationV1{Pair: TreePairV1{Mutations: []Mutation{m}}})
			r.tuple(t, 2, 3, -1)
			mustEnvironment(t, r.err)
			m.BeforePresent, m.AfterKind, m.Literal = true, 1, nil
			r = tsRun(t, s, o, TreeOperation, TreeOperationV1{Pair: TreePairV1{Mutations: []Mutation{m}}})
			r.tuple(t, 2, 3, -1)
			mustEnvironment(t, r.err)
			tsRead(t, tsReopen(t, s, path), m.DBI, key, nil)
		})
	}
	for _, key := range [][]byte{{0}, {1}, {2}, {3}, binary.BigEndian.AppendUint64([]byte{0x10}, 5), tsRootKey(7), append([]byte{0x12}, make([]byte, 32)...)} {
		t.Run(fmt.Sprintf("consult-%x", key), func(t *testing.T) {
			s, _, o := tsNew(t)
			op := tsPair(44)
			op.Pair.Consulted = []ConsultedRow{{TreeSchemaV1DBIs()[0], key}}
			r := tsRun(t, s, o, TreeOperation, op)
			r.tuple(t, 2, 3, -1)
			mustEnvironment(t, r.err)
		})
	}
}

func tsMany(n int) []Mutation {
	rows := make([]Mutation, n)
	for i := range rows {
		rows[i] = tsTarget(uint64(i + 1))
	}
	return rows
}

func tsConsulted(n int) []ConsultedRow {
	rows := make([]ConsultedRow, n)
	for i := range rows {
		m := tsTarget(uint64(i + 100_000))
		rows[i] = ConsultedRow{m.DBI, m.Key}
	}
	return rows
}

func TestTreeStreamPairCapsAndOrderV1(t *testing.T) {
	rows := []struct {
		name     string
		build    func() TreeOperationV1
		capacity bool
	}{
		{"R9-mutations-16385", func() TreeOperationV1 { return TreeOperationV1{Pair: TreePairV1{Mutations: tsMany(16385)}} }, true},
		{"R9-consulted-16385", func() TreeOperationV1 { op := tsPair(1); op.Pair.Consulted = tsConsulted(16385); return op }, true},
		{"R9-cap-before-later-shape", func() TreeOperationV1 {
			rows := tsMany(16386)
			rows[16385].AfterKind = 0
			return TreeOperationV1{Pair: TreePairV1{Mutations: rows}}
		}, true},
		{"R9-shape-before-cap", func() TreeOperationV1 {
			rows := tsMany(16385)
			rows[99].AfterKind = 0
			return TreeOperationV1{Pair: TreePairV1{Mutations: rows}}
		}, false},
		{"R9-M-before-C-cap", func() TreeOperationV1 {
			rows := tsMany(2)
			rows[1].AfterKind = 0
			return TreeOperationV1{Pair: TreePairV1{Mutations: rows, Consulted: tsConsulted(16385)}}
		}, false},
		{"R9-M-cap-before-C-shape", func() TreeOperationV1 {
			return TreeOperationV1{Pair: TreePairV1{Mutations: tsMany(16385), Consulted: []ConsultedRow{{DBI: TreeSchemaV1DBIs()[6]}}}}
		}, true},
		{"R10-G1", func() TreeOperationV1 { return TreeOperationV1{Pair: TreePairV1{Consulted: tsConsulted(16385)}} }, false},
		{"R10-C-rank8-at-cap", func() TreeOperationV1 {
			op := tsPair(1)
			op.Pair.Consulted = append(tsConsulted(16384), ConsultedRow{TreeSchemaV1DBIs()[8], testTreeNodeKey(1, 288, testKA)})
			return op
		}, false},
		{"R10-C-rank8-after-cap", func() TreeOperationV1 {
			op := tsPair(1)
			op.Pair.Consulted = append(tsConsulted(16385), ConsultedRow{TreeSchemaV1DBIs()[8], testTreeNodeKey(1, 288, testKA)})
			return op
		}, true},
		{"R10-C-shape-at-cap", func() TreeOperationV1 {
			op := tsPair(1)
			op.Pair.Consulted = append(tsConsulted(16384), ConsultedRow{DBI: TreeSchemaV1DBIs()[7], Key: []byte{1}})
			return op
		}, false},
		{"R11-overlap-after-cap", func() TreeOperationV1 {
			rows := tsConsulted(16385)
			m := tsTarget(100_000)
			return TreeOperationV1{Pair: TreePairV1{Mutations: []Mutation{m}, Consulted: rows}}
		}, true},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			tsRejected(t, TreeOperation, func(*testing.T) TreeOperationV1 { return row.build() }, row.capacity)
		})
	}
	for _, consulted := range []bool{false, true} {
		t.Run(fmt.Sprintf("R9-16384-accepted-%v", consulted), func(t *testing.T) {
			s, path, o := tsNew(t)
			op := TreeOperationV1{Pair: TreePairV1{Mutations: tsMany(16384)}}
			if consulted {
				op = tsPair(1)
				op.Pair.Consulted = tsConsulted(16384)
			}
			r := tsRun(t, s, o, TreeOperation, op)
			r.tuple(t, 2, 3, -1)
			mustEnvironment(t, r.err)
			s = tsReopen(t, s, path)
			for _, m := range []Mutation{op.Pair.Mutations[0], op.Pair.Mutations[len(op.Pair.Mutations)-1]} {
				tsRead(t, s, m.DBI, m.Key, m.Literal)
			}
		})
	}
	for _, variant := range []string{"kind", "source", "height", "generation-later", "lane"} {
		t.Run("R10-P-before-cap-"+variant, func(t *testing.T) {
			kind := TreeOperation
			if variant == "lane" {
				kind = LaneOperation
			}
			tsRejected(t, kind, func(t *testing.T) TreeOperationV1 {
				op := tsOperation(t, tsSource(func(TreePositionV1, *Reader, *TreeDeltaSinkV1) error { t.Fatal("late phase P"); return nil }))
				op.Pair.Mutations = tsMany(16385)
				switch variant {
				case "kind":
					op.Primitives[0].Kind = 0
				case "source":
					op.Primitives[0].Source = nil
				case "height":
					op.Primitives[0].Endpoint.Height++
				case "generation-later":
					p := op.Primitives[0]
					p.Kind, p.Generation = 6, 0
					op.Primitives = append(op.Primitives, p)
				}
				return op
			}, false)
		})
	}
}

func TestTreeStreamCrossRelationsV1(t *testing.T) {
	for _, relation := range []string{"own-target", "own-consulted", "root-target", "root-consulted", "disjoint"} {
		for _, over := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/over%v", relation, over), func(t *testing.T) {
				tsRejected(t, TreeOperation, func(t *testing.T) TreeOperationV1 {
					op := tsOperation(t, tsSource(func(TreePositionV1, *Reader, *TreeDeltaSinkV1) error { t.Fatal("cross refusal Source"); return nil }))
					p := op.Primitives[0]
					rows := tsMany(1)
					if over {
						rows = tsMany(16385)
					}
					op.Pair.Mutations = rows
					own := Mutation{DBI: TreeSchemaV1DBIs()[5], Key: tdManifestKey(p.Block), AfterKind: 2, Literal: tdManifest(p.Height, [16]byte{}, 1, 0)}
					root := Mutation{DBI: TreeSchemaV1DBIs()[0], Key: tsRootKey(1), AfterKind: 2, Literal: tsRootBytes(t, p.Endpoint)}
					switch relation {
					case "own-target":
						op.Pair.Mutations = append([]Mutation{own}, rows[:len(rows)-1]...)
					case "root-target":
						op.Pair.Mutations = append([]Mutation{root}, rows[:len(rows)-1]...)
					case "own-consulted":
						op.Pair.Consulted = []ConsultedRow{{own.DBI, own.Key}}
					case "root-consulted":
						op.Pair.Consulted = []ConsultedRow{{root.DBI, root.Key}}
					case "disjoint":
						op.Pair.Consulted = []ConsultedRow{{rows[0].DBI, rows[0].Key}}
					}
					return op
				}, over)
			})
		}
	}
	t.Run("R11-pair-only", func(t *testing.T) {
		tsRejected(t, TreeOperation, func(*testing.T) TreeOperationV1 {
			op := tsPair(1)
			m := op.Pair.Mutations[0]
			op.Pair.Consulted = []ConsultedRow{{m.DBI, m.Key}}
			return op
		}, false)
	})
}

func TestTreeStreamReferencesV1(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		t.Run(fmt.Sprint(reverse), func(t *testing.T) {
			calls := 0
			tsRejected(t, TreeOperation, func(t *testing.T) TreeOperationV1 {
				op := tsOperation(t, tsSource(func(TreePositionV1, *Reader, *TreeDeltaSinkV1) error { calls++; return nil }))
				key := tdUTXOKey(1, tdTxid(0x33), 2)
				undo := tdEntryKey(tdTxid(0xff), tdTxid(0x33), 1, 0, 2)
				m := Mutation{DBI: TreeSchemaV1DBIs()[5], Key: undo, AfterKind: 3, RefDBI: TreeSchemaV1DBIs()[1], RefKey: key}
				if reverse {
					m.DBI, m.Key, m.RefDBI, m.RefKey = m.RefDBI, m.RefKey, m.DBI, m.Key
				}
				op.Pair.Mutations = []Mutation{m}
				return op
			}, false)
			if calls != 0 {
				t.Fatal("Pair reference reached Source")
			}
		})
	}
}

func TestTreeStreamDirectionRelationV1(t *testing.T) {
	for _, variant := range []string{"forward-inverse", "inverse-forward", "over-cap", "same-direction", "distinct-block"} {
		t.Run(variant, func(t *testing.T) {
			s, path, o := tsNew(t)
			calls := 0
			marker := errors.New("direction admitted")
			op := tsOperation(t, tsSource(func(TreePositionV1, *Reader, *TreeDeltaSinkV1) error { calls++; return marker }))
			p := op.Primitives[0]
			q := p
			q.Kind = 6
			q.Generation = 2
			third := q
			third.Direction, third.Kind, third.Undo = 2, 9, 6
			third.Endpoint.Height--
			switch variant {
			case "forward-inverse", "over-cap":
				body := op.Pair.Mutations[0]
				seed := tsRun(t, s, o, TreeOperation, TreeOperationV1{Pair: TreePairV1{Mutations: []Mutation{body}}})
				mustEnvironment(t, seed.err)
				body.Literal = bytes.Clone(body.Literal)
				body.Literal[140] ^= 0x40
				b := sha3.Sum256(body.Literal[:148])
				body.Key = b[:]
				seed = tsRun(t, s, o, TreeOperation, TreeOperationV1{Pair: TreePairV1{Mutations: []Mutation{body}}})
				mustEnvironment(t, seed.err)
				q.Block, q.Endpoint.BlockHash = b, b
				third.Block = b
				op.Primitives = []TreePrimitiveV1{p, q, third}
			case "inverse-forward":
				p.Direction, p.Kind, p.Undo, p.Height = 2, 8, 5, 6
				p.Endpoint.Height = 5
				op.Primitives = []TreePrimitiveV1{p, q}
			case "same-direction":
				p.Kind = 3
				op.Primitives = []TreePrimitiveV1{p, q}
			case "distinct-block":
				third.Block, third.Undo = tdTxid(0xee), 5
				op.Primitives = []TreePrimitiveV1{p, third}
			}
			if variant == "over-cap" {
				op.Pair.Mutations = tsMany(16385)
			}
			if variant == "forward-inverse" || variant == "over-cap" {
				// The Pair body must remain outside every own-family; admission needs no body for p.
				op.Pair.Mutations = tsMany(1)
				if variant == "over-cap" {
					op.Pair.Mutations = tsMany(16385)
				}
			}
			r := tsRun(t, s, o, TreeOperation, op)
			if variant == "same-direction" || variant == "distinct-block" {
				r.tuple(t, 1, 1, 0)
				if any(r.err) != any(marker) || calls != 1 {
					t.Fatalf("accepted relation %v calls%d", r.err, calls)
				}
				tsConsumed(t, s, o, 1, marker)
			} else {
				tsRefusal(t, r, false)
				if calls != 0 || s.state != storeOPEN || s.terminalTruth != 0 {
					t.Fatal("D27 admission effects")
				}
				tsFollowing(t, s, o)
			}
			s = tsReopen(t, s, path)
			for _, m := range op.Pair.Mutations {
				tsRead(t, s, m.DBI, m.Key, nil)
			}
			for _, m := range tsEntry(t).Pair.Mutations {
				tsRead(t, s, m.DBI, m.Key, m.Literal)
			}
		})
	}
}

func TestTreeStreamResourceLayoutV1(t *testing.T) {
	// Derived 64-bit layouts of the ten listed types, observed before the census below.
	for _, row := range []struct{ got, want uintptr }{
		{unsafe.Sizeof(TreeOperationV1{}), 192},
		{unsafe.Sizeof(treePlanV1{}), 176},
		{unsafe.Sizeof(TreePairV1{}), 152},
		{unsafe.Sizeof(largeImageScope{}), 240},
		{unsafe.Sizeof(obsoleteDomain{}), 88},
		{unsafe.Sizeof(obsoletePoint{}), 32},
		{unsafe.Sizeof(ObsoleteRowV1{}), 8},
		{unsafe.Sizeof(ObsoletePageWitnessV1{}), 8},
		{unsafe.Sizeof(LargeImageSelectorV1{}), 33},
		{unsafe.Sizeof(ConfigV1{}), 48},
	} {
		if row.got != row.want {
			t.Fatalf("scope fixed control census differs: layout%d want%d", row.got, row.want)
		}
	}
	for _, row := range []struct{ got, want uintptr }{
		{unsafe.Sizeof(ownedMutation{}), 128},
		{unsafe.Sizeof(ownedConsulted{}), 48},
		{unsafe.Sizeof(treePrimitiveV1{}), 144},
		{unsafe.Sizeof(TreeDeltaSinkV1{}), 8},
		{unsafe.Sizeof(treeImageV1{}), 32},
		{unsafe.Sizeof(updateImage{}), 24},
		{unsafe.Sizeof(treeAmendedV1{}), 80},
		{unsafe.Sizeof(treeReadbackStateV1{}), 136},
		{unsafe.Sizeof(treeSectionV1{}), 168},
		{unsafe.Sizeof(treeScopeV1{}), 504},
		{unsafe.Sizeof(treeComposeV1{}), 112},
		{unsafe.Sizeof(Reader{}), 216},
		{unsafe.Sizeof(treePublicEntryV1{}), 48},
		{unsafe.Sizeof(operationHold{}), 24},
		{unsafe.Sizeof(treePairReadBudgetV1{}), 32},
		{unsafe.Sizeof(treeEntryV1{}), 80},
		{unsafe.Sizeof(TreeSourceCoverageV1{}), 136},
		{unsafe.Sizeof(TreeRoleDeltaV1{}), 64},
		{unsafe.Sizeof(TreeUndoChargeV1{}), 24},
		{unsafe.Sizeof(TreeDeltaReportV1{}), 152},
		{unsafe.Sizeof(TreeHeaderSlotV1{}), 180},
		{uintptr(treeReportBytesV1), unsafe.Sizeof(TreeDeltaReportV1{})},
		{uintptr(treeUndoRecordBytesV1), unsafe.Sizeof(TreeUndoChargeV1{})},
	} {
		if row.got != row.want {
			t.Fatalf("resource layout%d want%d", row.got, row.want)
		}
	}
	var leaves treeLeafIterV1
	total := uint64(unsafe.Sizeof(treeRecorderV1{})) + uint64(unsafe.Sizeof(treeDeltaV1{})) + uint64(unsafe.Sizeof(treeKeysV1{})) + 2*uint64(unsafe.Sizeof(leaves)) + 32
	control := total + 144 + 8 + 2*uint64(unsafe.Sizeof(treeScopeV1{})) + uint64(unsafe.Sizeof(TreeObservationV1{}))
	// Count logical constructed owners, conservatively including sequential
	// phases: budget32; six updateImage records (owned constructor, seek,
	// native key/value, expected key/value); C prefix40; two borrowed views;
	// and the from/expectedKey slice headers. Synchronous return/parameter
	// transport carries those owners, rather than creating independent logical
	// owners. This is not a stack/ABI, compiler-elision or physical-memory claim.
	// Scalar/error working cells156: amended t8; metadata err/rc24;
	// next ok/err/equal18; value scratch/err/equal25; comparator need/err24;
	// exposure ok/err/n25; cover available/err24; checked-size working n8.
	// Owners: treeNextImagesV1, treeReadNextBoundedV1, treeNextEqualV1,
	// treeNextValueEqualV1, updatePairImageEqualV1 and coverV1.
	helper := uint64(unsafe.Sizeof(treePairReadBudgetV1{})) + 6*uint64(unsafe.Sizeof(updateImage{})) + 40 +
		2*uint64(unsafe.Sizeof(treeImageV1{})) + 2*uint64(unsafe.Sizeof([]byte{})) + 156
	if control != 2257 || helper != 484 || helper > 512 {
		t.Fatal("fixed control/helper cell census", control, helper)
	}
	control += 168 + 112 + 136 + 16 + helper
	// Fixed selected owners: bounded emitter40, readback emitter8, prim144,
	// target80 and scalar/return transport128, with no per-node collection.
	control += 40 + 8 + 144 + 80 + 128
	if unsafe.Sizeof(treeBoundedEmitterV1{}) != 40 || unsafe.Sizeof(treeBoundedReadbackEmitterV1{}) != 8 || unsafe.Sizeof(treeTargetV1{}) != 80 {
		t.Fatal("selected fixed owner census")
	}
	// Selected U-loan control: one borrowed image, two error transports, one
	// ledger interface and fixed defer/size scalars. U itself is a separate hold.
	loan := uint64(unsafe.Sizeof(treeImageV1{})) + 2*uint64(unsafe.Sizeof(error(nil))) + uint64(unsafe.Sizeof(treeLedgerV1(nil))) + 16
	control += loan
	if loan != 96 || control != 3669 || control-2709 > 1024 {
		t.Fatal("selected fixed control increment", control)
	}
	// Two 72-byte Pair/operation transports and the 8-byte plan scope field: 80 and 120 are the TreePairV1 and
	// TreeOperationV1 sizes without Pair's three 24-byte physical-scope slices, 168 the treePlanV1 size without scope.
	control += uint64(unsafe.Sizeof(TreePairV1{})) - 80 + uint64(unsafe.Sizeof(TreeOperationV1{})) - 120 + uint64(unsafe.Sizeof(treePlanV1{})) - 168
	if control != 3821 {
		t.Fatal("scope fixed control census differs", control)
	}
	// Raw pair-only fixed grant: entry, operation, plan, three scope values, section, scope,
	// compose, two Readers, two streams, two rows, read budget, six image records (144), two C metadata
	// transports (80), admission budget, temporary Batch and fixed scalar/error transports (256).
	rawFixed := uint64(unsafe.Sizeof(treePublicEntryV1{})) + uint64(unsafe.Sizeof(TreeOperationV1{})) + uint64(unsafe.Sizeof(treePlanV1{})) +
		3*uint64(unsafe.Sizeof(largeImageScope{})) + uint64(unsafe.Sizeof(treeSectionV1{})) + uint64(unsafe.Sizeof(treeScopeV1{})) +
		uint64(unsafe.Sizeof(treeComposeV1{})) + 2*uint64(unsafe.Sizeof(Reader{})) + 2*uint64(unsafe.Sizeof(largeResidualStream{})) +
		2*uint64(unsafe.Sizeof(largeNativeRow{})) + uint64(unsafe.Sizeof(treePairReadBudgetV1{})) + 144 + 80 +
		uint64(unsafe.Sizeof(updateBudget{})) + uint64(unsafe.Sizeof(Batch{})) + 256
	if rawFixed != 3424 || rawFixed > 4096 {
		t.Fatal("scope fixed control census differs: raw pair-only", rawFixed)
	}
	// A replay pair retains a second recorder/delta/key/iterator set under its
	// second existing C hold; the fixed scope includes both observation slots.
	if pairControl := control + total; pairControl > 2*4096 {
		t.Fatal("two frozen control owners exceed their two step holds", pairControl)
	}
	if treeReaderBytesV1 != 1184 || treeStepBytesV1 != 74912 || control > 4096 {
		t.Fatalf("enlarged control objects%d exceed4096", control)
	}
}

func TestTreeStreamBorrowedPlanV1(t *testing.T) {
	source := tsSource(func(TreePositionV1, *Reader, *TreeDeltaSinkV1) error { return nil })
	op := tsOperation(t, &source)
	op.Primitives = append(op.Primitives, op.Primitives[0])[:1]
	op.Pair.Mutations = append(op.Pair.Mutations, tsTarget(17))
	row := tsTarget(18)
	op.Pair.Consulted = []ConsultedRow{{row.DBI, row.Key}}
	plan := treeOwnPlanV1(op)
	if &plan.primitives[0] != &op.Primitives[0] || len(plan.primitives) != len(op.Primitives) || cap(plan.primitives) != cap(op.Primitives) || plan.primitives[0] != op.Primitives[0] {
		t.Fatal("primitive backing/header/Source/Endpoint not borrowed intact")
	}
	if len(plan.pair) != 2 || cap(plan.pair) != 2 || len(plan.consulted) != 1 || cap(plan.consulted) != 1 {
		t.Fatal("owned Pair arrays are not exact")
	}
	var q uint64
	for i, m := range op.Pair.Mutations {
		q += uint64(len(m.Key) + len(m.Literal))
		if &plan.pair[i].key[0] == &m.Key[0] || &plan.pair[i].literal[0] == &m.Literal[0] || !bytes.Equal(plan.pair[i].key, m.Key) || !bytes.Equal(plan.pair[i].literal, m.Literal) {
			t.Fatal("owned Pair payload aliases or differs")
		}
	}
	if &plan.consulted[0].key[0] == &row.Key[0] || !bytes.Equal(plan.consulted[0].key, row.Key) || treePlanCopyBytesV1(op.Pair) != q+uint64(len(row.Key))+304 {
		t.Fatal("owned Consulted payload or complete PC")
	}
	entry := tsEntry(t).Pair
	q = 0
	for _, m := range entry.Mutations {
		q += uint64(len(m.Key) + len(m.Literal))
	}
	if treePlanCopyBytesV1(entry) != q+256 {
		t.Fatal("ENTRY complete PC")
	}
}

// Scalar admission is after Pair grammar/caps and before ENTRY/Proof/HeaderSlot.
func TestTreePairReadCompatibilityV1(t *testing.T) {
	for _, kind := range []OperationKind{LaneOperation, TreeOperation} {
		ceiling := uint64(154611183)
		if kind == TreeOperation {
			ceiling = 402653184
		}
		for _, credit := range []uint64{0, 1, 17, 64, ceiling} {
			op := tsPair(61)
			op.Pair.PrepaidReadBytes = credit
			mustEnvironment(t, reservationOwner(t, 805306368).WithOperation(kind, func(a *OperationAccount) error {
				return treeAdmitV1(op, a, [32]byte{7})
			}))
			owned := treeOwnPlanV1(op)
			op.Pair.PrepaidReadBytes = 0
			op.Pair.Mutations[0].Key[8] ^= 1
			if owned.prepaidReadBytes != credit || bytes.Equal(owned.pair[0].key, op.Pair.Mutations[0].Key) {
				t.Fatal("owned scalar/Pair freeze")
			}
		}
		for _, credit := range []uint64{ceiling + 1, 18446744073709551615} {
			s, _, o := tsNew(t)
			op := tsPair(62)
			op.Pair.PrepaidReadBytes = credit
			tsRefusal(t, tsRun(t, s, o, kind, op), false)
			if s.state != storeOPEN {
				t.Fatal("otherwise-valid scalar refusal consumed Store")
			}
			op.Pair.EntryInventory = &EntryInventoryV1{}
			tsRefusal(t, tsRun(t, s, o, kind, op), false)
			if s.state != storeOPEN {
				t.Fatal("scalar admission consumed Store")
			}
			tsFollowing(t, s, o)
			op.Pair.Mutations = tsMany(16385)
			tsRefusal(t, tsRun(t, s, o, kind, op), true)
			op.Pair.EntryInventory = nil
			op.Pair.Mutations = []Mutation{{DBI: TreeSchemaV1DBIs()[0], Key: []byte{2}, AfterKind: 99}}
			tsRefusal(t, tsRun(t, s, o, kind, op), false)
		}
	}
	s, _, o := tsNew(t)
	calls := 0
	op := tsOperation(t, tsSource(func(TreePositionV1, *Reader, *TreeDeltaSinkV1) error { calls++; return nil }))
	op.Pair.PrepaidReadBytes = 1
	tsRefusal(t, tsRun(t, s, o, TreeOperation, op), false)
	if calls != 0 || s.state != storeOPEN {
		t.Fatal("nonzero credit reached primitive source")
	}
	tsFollowing(t, s, o)
	if unsafe.Sizeof(TreePairV1{}) != 152 || unsafe.Sizeof(TreeOperationV1{}) != 192 || unsafe.Sizeof(treePlanV1{}) != 176 || unsafe.Sizeof(treeSectionV1{}) != 168 || unsafe.Sizeof(treePairReadBudgetV1{}) != 32 {
		t.Fatal("ordinary/ENTRY carrier qualification")
	}
}

func TestTreeStreamPrimitiveCountDomainV1(t *testing.T) {
	s, _, o := tsNew(t)
	tsRoots(t, s, o, 1)
	marker, calls := errors.New("first Source marker"), 0
	op := tsOperation(t, tsSource(func(TreePositionV1, *Reader, *TreeDeltaSinkV1) error { calls++; return marker }))
	for len(op.Primitives) < 722 {
		p := op.Primitives[0]
		p.Kind = 6
		op.Primitives = append(op.Primitives, p)
	}
	r := tsRun(t, s, o, TreeOperation, op)
	r.tuple(t, 1, 1, 0)
	if any(r.err) != any(marker) || calls != 1 {
		t.Fatalf("722 primitive first Source identity/count %v/%d", r.err, calls)
	}
}

func TestTreeStreamPlanChargeArithmeticV1(t *testing.T) {
	for _, row := range []struct{ total, count, size, want uint64 }{
		{0, 0, 128, 0},
		{0, 1, 128, 128},
		{0, 2, 48, 96},
		{402653056, 1, 128, 402653184},
		{402653057, 1, 128, 402653185},
		{402653183, 1, 1, 402653184},
		{402653184, 1, 1, 402653185},
		{402653185, 0, 1, 402653185},
		{0, 18446744073709551615, 128, 402653185},
		{0, 144115188075855872, 128, 402653185},
		{402653184, 18446744073709551615, 1, 402653185},
	} {
		if got := treePlanChargeAddV1(row.total, row.count, row.size); got != row.want {
			t.Fatalf("scaled add (%d,%d,%d)=%d want%d", row.total, row.count, row.size, got, row.want)
		}
	}
}

func TestTreeStreamCopyAfterReservationV1(t *testing.T) {
	s, path, _ := treeNativeStore(t)
	o := reservationOwner(t, 805_306_367)
	plans := []TreeOperationV1{{Pair: TreePairV1{Mutations: tsMany(1)}}, {Pair: TreePairV1{Mutations: tsMany(8)}}}
	var counts [2]float64
	for i, op := range plans {
		calls := 0
		callback := func(*Reader) (TreeOperationV1, error) { calls++; return op, nil }
		mustEnvironment(t, o.WithOperation(TreeOperation, func(a *OperationAccount) error {
			counts[i] = testing.AllocsPerRun(10, func() {
				r := tsInvoke(s, a, callback)
				r.tuple(t, 1, 1, -1)
				if any(r.err) != any(errOperationReservationCapacity) || s.state != storeOPEN || reservationLive(o) != 0 {
					t.Fatalf("public allocation refusal %v/%s/live%d", r.err, s.state, reservationLive(o))
				}
			})
			return nil
		}))
		if calls != 11 {
			t.Fatalf("allocation callbacks%d want11 including warmup", calls)
		}
	}
	if counts[0] != counts[1] {
		t.Fatalf("copy-before-grow allocations1=%g allocations8=%g", counts[0], counts[1])
	}
	mustEnvironment(t, s.View(func(*Reader) error { return nil }))
	s = tsReopen(t, s, path)
	for _, m := range plans[1].Pair.Mutations {
		tsRead(t, s, m.DBI, m.Key, nil)
	}
}

func TestTreeStreamPairOwnershipAndAccountingV1(t *testing.T) {
	for _, kind := range []OperationKind{LaneOperation, TreeOperation} {
		t.Run(fmt.Sprintf("pair-only-kind%d", kind), func(t *testing.T) {
			s, path, o := tsNew(t)
			op := tsPair(10)
			m := op.Pair.Mutations[0]
			// The caller's filler includes original input and the declared read
			// credit; exactly PC remains for the independently owned engine copy.
			ceiling := uint64(154_611_183)
			if kind == TreeOperation {
				ceiling = 402_653_184
			}
			for _, after := range []AfterKind{2, 1} {
				op.Pair.PrepaidReadBytes = 104
				if after == 1 {
					op.Pair.PrepaidReadBytes = 208
					m.AfterKind, m.BeforePresent, m.Literal = 1, true, nil
					op.Pair.Mutations[0] = m
				}
				for _, short := range []uint64{1, 0} {
					mustEnvironment(t, o.WithOperation(kind, func(a *OperationAccount) error {
						filler := ceiling - uint64(len(m.Key)+len(m.Literal)+128) + short
						return a.WithReservation(filler, func() error {
							callbacks := 0
							r := tsInvoke(s, a, func(*Reader) (TreeOperationV1, error) { callbacks++; return op, nil })
							if callbacks != 1 {
								t.Fatal("Pair callback count")
							}
							if short == 1 {
								r.tuple(t, 1, 1, -1)
								if any(r.err) != any(errOperationReservationCapacity) {
									t.Fatalf("PC refusal identity %v", r.err)
								}
								if s.state != storeOPEN {
									t.Fatal("PC refusal consumed Store")
								}
								var want []byte
								if after == 1 {
									want = tsTarget(10).Literal
								}
								tsRead(t, s, m.DBI, m.Key, want)
							} else {
								r.tuple(t, 2, 3, -1)
								mustEnvironment(t, r.err)
							}
							if reservationLive(o) != filler {
								t.Fatal("Pair hold not released")
							}
							return nil
						})
					}))
					if reservationLive(o) != 0 {
						t.Fatal("Pair account close leaked")
					}
				}
				s = tsReopen(t, s, path)
				tsRead(t, s, m.DBI, m.Key, m.Literal)
			}
			tsRead(t, s, m.DBI, m.Key, nil)
		})
	}
	t.Run("A7-caller-buffers-and-PC", func(t *testing.T) {
		s, path, o := tsNew(t)
		tsRoots(t, s, o, 1)
		var op TreeOperationV1
		originalTarget := tsTarget(10)
		consulted := tsTarget(11)
		var targetIdentity []byte
		var sample uint64
		provider := tsSource(func(_ TreePositionV1, _ *Reader, sink *TreeDeltaSinkV1) error {
			sample = reservationLive(o)
			for _, m := range op.Pair.Mutations {
				for i := range m.Key {
					m.Key[i] ^= 0xff
				}
				for i := range m.Literal {
					m.Literal[i] ^= 0xff
				}
			}
			for _, row := range op.Pair.Consulted {
				copy(row.Key, targetIdentity)
			}
			return sink.BeginV1(TreeBlockV1{TxCount: 1})
		})
		op = tsOperation(t, provider)
		body := op.Pair.Mutations[0]
		bodyKey, bodyValue := bytes.Clone(body.Key), bytes.Clone(body.Literal)
		op.Pair.Mutations = append(op.Pair.Mutations, originalTarget)
		op.Pair.Consulted = []ConsultedRow{{consulted.DBI, consulted.Key}}
		key, value := bytes.Clone(originalTarget.Key), bytes.Clone(originalTarget.Literal)
		targetIdentity = bytes.Clone(key)
		pc := uint64(len(body.Key) + len(body.Literal) + len(key) + len(value) + len(consulted.Key) + 304)
		r := tsRun(t, s, o, TreeOperation, op)
		r.tuple(t, 2, 3, -1)
		mustEnvironment(t, r.err)
		if sample != pc+74_912+159 {
			t.Fatalf("PC/native159 before primitive sample%d want%d", sample, pc+74_912+159)
		}
		s = tsReopen(t, s, path)
		tsRead(t, s, originalTarget.DBI, key, value)
		tsRead(t, s, body.DBI, bodyKey, bodyValue)
	})
}

// The public entry owns account/R admission, durable truth and consuming cleanup.
func TestTreePairReadAccountV1(t *testing.T) {
	for _, kind := range []OperationKind{LaneOperation, TreeOperation} {
		for _, c := range []uint64{0, 1, 17, 64} {
			for _, aggregate := range []bool{false, true} {
				for _, short := range []uint64{0, 1} {
					t.Run(fmt.Sprintf("kind%d/C%d/R%v/short%d", kind, c, aggregate, short), func(t *testing.T) {
						pairReadAccountCaseV1(t, kind, c, aggregate, short)
					})
				}
			}
		}
	}
}

// Primitive native windows share the real operation account and enclosing hold.
func TestTreePrimitiveReadAccountV1(t *testing.T) {
	t.Run("reserve-floor", primitiveReadReserveV1)
	t.Run("late-floor-shortfall", primitiveReadLateFloorV1)
	for _, aggregate := range []bool{false, true} {
		for _, short := range []uint64{0, 1} {
			t.Run(fmt.Sprintf("Pair-prefix/R%v/short%d", aggregate, short), func(t *testing.T) {
				primitiveReadPrefixV1(t, aggregate, short)
			})
		}
	}
	for _, covered := range []bool{false, true} {
		t.Run(fmt.Sprintf("complete-covered%v", covered), func(t *testing.T) {
			s, path, o := tsNew(t)
			tsRoots(t, s, o, 1)
			meta := TreeBlockV1{TxCount: 1}
			op := tsOperation(t, tsSource(func(_ TreePositionV1, _ *Reader, sink *TreeDeltaSinkV1) error { return sink.BeginV1(meta) }))
			if covered {
				tsSeedCounter(t, s, o, 1, false, make([]byte, 16))
				tsCover(&op, meta)
			}
			r := tsRun(t, s, o, TreeOperation, op)
			r.tuple(t, 2, 3, -1)
			mustEnvironment(t, r.err)
			tsFollowing(t, s, o)
			s = tsReopen(t, s, path)
			body := op.Pair.Mutations[0]
			tsRead(t, s, body.DBI, body.Key, body.Literal)
			tsRead(t, s, TreeSchemaV1DBIs()[0], tsRootKey(1), tsRootBytes(t, op.Primitives[0].Endpoint))
		})
	}
}

// This prefix admits Pair OLD64, then stops at the independently owned step;
// it establishes no committed-block claim at the deliberately exhausted account.
func primitiveReadPrefixV1(t *testing.T, aggregate bool, short uint64) {
	t.Helper()
	s, path, o := tsNew(t)
	op := tsOperation(t, tsSource(func(TreePositionV1, *Reader, *TreeDeltaSinkV1) error { t.Error("prefix reached Source"); return nil }))
	mustEnvironment(t, tsRun(t, s, o, TreeOperation, TreeOperationV1{Pair: op.Pair}).err)
	key, old := tsCounterKey(9), bytes.Repeat([]byte{0x63}, 32)
	requireUpdateTruth(t, runNativeUpdate(t, s, []ownedMutation{{dbi: TreeSchemaV1DBIs()[0], key: key, after: 2, literal: old}}), 2, true, nil, nil)
	op.Pair.Mutations = []Mutation{{DBI: TreeSchemaV1DBIs()[0], Key: key, BeforePresent: true, AfterKind: 1}}
	tsCover(&op, TreeBlockV1{TxCount: 1})
	filler := uint64(402653184 - 274 - 64 + short)
	if aggregate {
		reservationFill(t, o, 805306368-274-64+short)
		filler = 0
	}
	mustEnvironment(t, o.WithOperation(TreeOperation, func(a *OperationAccount) error {
		return a.WithReservation(137+filler, func() error {
			before := reservationLive(o)
			r := tsInvoke(s, a, func(*Reader) (TreeOperationV1, error) { return op, nil })
			index := 0
			if short != 0 {
				index = -1
			}
			r.tuple(t, 1, 1, index)
			if !treeSameErrorV1(r.err, errOperationReservationCapacity) || reservationLive(o) != before {
				t.Fatal("primitive Pair prefix/account cleanup", r, reservationLive(o), before)
			}
			tsConsumed(t, s, o, 1, r.err)
			return nil
		})
	}))
	s = tsReopen(t, s, path)
	mustEnvironment(t, s.View(func(r *Reader) error {
		got, err := treeReadPointV1(r.txn, s.dbis[0], key)
		if err != nil || !got.present || !bytes.Equal(got.value, old) {
			t.Errorf("primitive Pair prefix durable raw OLD = (%x,%v,%v), want %x", got.value, got.present, err, old)
		}
		return nil
	}))
}

func primitiveReadReserveV1(t *testing.T) {
	for _, h := range []uint64{0, 131191, 131192, 131193} {
		for _, short := range []uint64{0, 1} {
			t.Run(fmt.Sprintf("H%d/short%d", h, short), func(t *testing.T) {
				delta := uint64(289168)
				if h < 131192 {
					delta += 131192 - h
				}
				o := reservationOwner(t, 805306368)
				mustEnvironment(t, o.WithReservation(17, func() error {
					return o.WithOperation(TreeOperation, func(a *OperationAccount) error {
						filler := uint64(402653184) - h - 41 - delta + short
						return a.WithReservation(filler, func() error {
							return a.withHold(func(hold *operationHold) error {
								mustEnvironment(t, hold.grow(h+41))
								ledger := treeAccountLedgerV1{hold: hold}
								section := &treeSectionV1{ledger: ledger, heldP: 41, pairReadLimit: h}
								c := treeComposeV1{writer: &treeScopeV1{t: section, ledger: ledger, events: 7, plan: &treePlanV1{primitives: make([]TreePrimitiveV1, 1)}}}
								err := c.reserveV1()
								if short == 1 {
									if !treeSameErrorV1(err, errOperationReservationCapacity) || section.pairReadLimit != h || c.heldR != 0 || reservationLive(o) != 17+filler+h+41 {
										t.Fatal("refused reserve state unchanged", err)
									}
								} else if err != nil || section.pairReadLimit != max(h, uint64(131192)) || c.heldR != 420360 || reservationLive(o) != 402653201 {
									t.Fatal("exact reserve delta/floor/nominal heldR", err, section.pairReadLimit, c.heldR)
								}
								c.releaseV1()
								remainder := h
								if short == 0 {
									remainder = max(h, uint64(131192)) - 131192
								}
								if reservationLive(o) != 17+filler+remainder {
									t.Fatal("P/full heldR release leaves exact outer remainder")
								}
								return nil
							})
						})
					})
				}))
				if reservationLive(o) != 0 {
					t.Fatal("enclosing hold/foreign reservation release")
				}
			})
		}
	}
}

func primitiveReadLateFloorV1(t *testing.T) {
	for _, n := range []uint64{131191, 131192, 131193} {
		ledger := &pairReadTestLedgerV1{}
		section := &treeSectionV1{ledger: ledger}
		c := treeComposeV1{writer: &treeScopeV1{t: section, ledger: ledger, plan: &treePlanV1{primitives: make([]TreePrimitiveV1, 1)}}}
		mustEnvironment(t, c.reserveV1())
		mustEnvironment(t, section.requireReadV1(n))
		if ledger.held != 288440+max(n, uint64(131192)) || section.pairReadLimit != max(n, uint64(131192)) || c.heldR != 419632 {
			t.Fatal("late floor shortfall1", n, ledger.held, section.pairReadLimit, c.heldR)
		}
		c.releaseV1()
		if ledger.held != max(n, uint64(131192))-131192 {
			t.Fatal("late native remainder exact once")
		}
	}
}

func pairReadAccountCaseV1(t *testing.T, kind OperationKind, credit uint64, aggregate bool, short uint64) {
	t.Helper()
	s, path, o := tsNew(t)
	key := []byte{0x10, 0, 0, 0, 0, 0, 0, 0, 1}
	old := bytes.Repeat([]byte{0x63}, 32)
	requireUpdateTruth(t, runNativeUpdate(t, s, []ownedMutation{{dbi: TreeSchemaV1DBIs()[0], key: key, after: 2, literal: old}}), 2, true, nil, nil)
	op := TreeOperationV1{Pair: TreePairV1{Mutations: []Mutation{{DBI: TreeSchemaV1DBIs()[0], Key: key, BeforePresent: true, AfterKind: 1}}, PrepaidReadBytes: credit}}
	// Independent source + PC =137 each; ordinary future OLD window=64.
	ceiling := uint64(154611183)
	if kind == TreeOperation {
		ceiling = 402653184
	}
	if aggregate {
		reservationFill(t, o, 805306368-338+short)
	}
	mustEnvironment(t, o.WithOperation(kind, func(a *OperationAccount) error {
		return a.WithReservation(137+credit, func() error {
			filler := ceiling - 338 + short
			if aggregate {
				filler = 0
			}
			return a.WithReservation(filler, func() error {
				before := reservationLive(o)
				r := tsInvoke(s, a, func(*Reader) (TreeOperationV1, error) { return op, nil })
				if short == 0 {
					r.tuple(t, 2, 3, -1)
					mustEnvironment(t, r.err)
				} else if credit == 64 {
					r.tuple(t, 1, 1, -1)
					if !treeSameErrorV1(r.err, errOperationReservationCapacity) || s.state != storeOPEN {
						t.Fatal("fully prepaid short PC admission/lifecycle", r, s.state)
					}
					mustEnvironment(t, s.View(func(*Reader) error { return nil }))
				} else {
					r.tuple(t, 1, 1, -1)
					if !treeSameErrorV1(r.err, errOperationReservationCapacity) || s.state != storeCLOSED {
						t.Fatal("ordinary read one-byte-short tuple/lifecycle", r, s.state)
					}
					original := r.err
					if !treeSameErrorV1(s.terminal, original) {
						t.Fatal("capacity terminal identity", s.terminal)
					}
					next := tsInvoke(s, a, func(*Reader) (TreeOperationV1, error) {
						t.Fatal("closed callback")
						return op, nil
					})
					next.tuple(t, 1, 1, -1)
					if !treeSameErrorV1(next.err, original) {
						t.Fatal("closed operation retains original terminal identity", next.err)
					}
				}
				if reservationLive(o) != before {
					t.Fatal("caller held bytes preserved/engine remainder zero")
				}
				return nil
			})
		})
	}))
	s = tsReopen(t, s, path)
	mustEnvironment(t, s.View(func(r *Reader) error {
		image, err := updateNativeImage(r.txn, s.dbis[0], key)
		if err != nil || image.present != (short == 1) {
			t.Fatal("durable OLD/NEW", err, image.present)
		}
		if short == 1 {
			expected, err := updateOwnedImage(old)
			mustEnvironment(t, err)
			equal, err := updateNativeEqual(r.txn, s.dbis[0], key, expected)
			if err != nil || !equal {
				t.Fatal("durable OLD bytes", err)
			}
		}
		return nil
	}))
}

func TestTreeStreamCapacityAndClosingV1(t *testing.T) {
	for _, competitor := range []bool{false, true} {
		t.Run(fmt.Sprintf("R4-competitor%v", competitor), func(t *testing.T) {
			s, _, _ := treeNativeStore(t)
			limit := uint64(805_306_367)
			if competitor {
				limit++
			}
			o := reservationOwner(t, limit)
			if competitor {
				reservationFill(t, o, limit)
			}
			calls := 0
			op := tsOperation(t, tsSource(func(TreePositionV1, *Reader, *TreeDeltaSinkV1) error { calls++; return nil }))
			callbacks, before := 0, reservationLive(o)
			mustEnvironment(t, o.WithOperation(TreeOperation, func(a *OperationAccount) error {
				for attempt := range 2 {
					r := tsInvoke(s, a, func(*Reader) (TreeOperationV1, error) { callbacks++; return op, nil })
					r.tuple(t, 1, 1, -1)
					if any(r.err) != any(errOperationReservationCapacity) || !IsOperationReservationCapacity(r.err) || calls != 0 || callbacks != attempt+1 || s.state != storeOPEN || reservationLive(o) != before {
						t.Fatalf("R4 effects %v calls%d state%s", r.err, calls, s.state)
					}
				}
				return nil
			}))
			if callbacks != 2 || reservationLive(o) != before {
				t.Fatalf("H3 callbacks%d, want2", callbacks)
			}
			mustEnvironment(t, s.View(func(*Reader) error { return nil }))
		})
	}
	t.Run("closed-between-entry-and-hold", func(t *testing.T) {
		s, _, o := tsNew(t)
		ready, closeNow, closed := make(chan *OperationAccount), make(chan struct{}), make(chan struct{})
		go func() {
			defer close(closed)
			_ = o.WithOperation(TreeOperation, func(a *OperationAccount) error { ready <- a; <-closeNow; return nil })
		}()
		a := <-ready
		r := tsInvoke(s, a, func(*Reader) (TreeOperationV1, error) { close(closeNow); <-closed; return tsPair(51), nil })
		r.tuple(t, 1, 1, -1)
		if any(r.err) != any(errOperationReservationInput) || reservationLive(o) != 0 || s.state != storeOPEN {
			t.Fatalf("closed at hold %v/%s", r.err, s.state)
		}
		tsFollowing(t, s, o)
	})
}

func TestTreeStreamCallbackLifecycleV1(t *testing.T) {
	for _, mode := range []string{"nil", "error", "wrapped", "typed-nil", "panic", "panic-nil", "goexit"} {
		t.Run(mode, func(t *testing.T) {
			s, path, o := tsNew(t)
			value := new(int)
			marker := errors.New("callback error")
			var kept *Reader
			application := marker
			if mode == "wrapped" {
				application = fmt.Errorf("callback context: %w", marker)
			}
			if mode == "typed-nil" {
				var e *nilPointerError
				application = e
			}
			if mode == "panic-nil" {
				application = nil
			}
			calls, post := 0, false
			run := func() {
				_ = o.WithOperation(TreeOperation, func(a *OperationAccount) error {
					r := tsInvoke(s, a, func(reader *Reader) (TreeOperationV1, error) {
						calls++
						kept = reader
						switch mode {
						case "panic":
							panic(value)
						case "panic-nil":
							panic(application)
						case "goexit":
							runtime.Goexit()
						}
						if mode == "nil" {
							return tsPair(81), nil
						}
						return TreeOperationV1{}, application
					})
					if mode == "nil" {
						r.tuple(t, 2, 3, -1)
						mustEnvironment(t, r.err)
					} else {
						r.tuple(t, 1, 1, -1)
						if any(r.err) != any(application) {
							t.Fatalf("callback identity %v want%v", r.err, application)
						}
					}
					return nil
				})
				post = true
			}
			switch mode {
			case "goexit":
				done := make(chan struct{})
				go func() { defer close(done); run() }()
				<-done
			case "panic", "panic-nil":
				var recovered any
				func() { defer func() { recovered = recover() }(); run() }()
				if mode == "panic" && recovered != value {
					t.Fatalf("panic identity %v", recovered)
				}
				if mode == "panic-nil" {
					if _, ok := recovered.(*runtime.PanicNilError); !ok {
						t.Fatalf("nil panic %T", recovered)
					}
				}
			default:
				run()
			}
			if calls != 1 || kept == nil || kept.usable() || reservationLive(o) != 0 || s.state != storeOPEN || s.terminal != nil {
				t.Fatalf("callback lifecycle calls%d state%s", calls, s.state)
			}
			tsExpiredReader(t, kept)
			if (mode == "goexit" || mode == "panic" || mode == "panic-nil") && post {
				t.Fatal("post-call statement ran")
			}
			tsFollowing(t, s, o)
			s = tsReopen(t, s, path)
			m := tsTarget(81)
			want := []byte(nil)
			if mode == "nil" {
				want = m.Literal
			}
			tsRead(t, s, m.DBI, m.Key, want)
		})
	}
}

func TestTreeStreamUnboundSinkV1(t *testing.T) {
	for _, sink := range []*TreeDeltaSinkV1{nil, {}} {
		for _, err := range []error{sink.BeginV1(TreeBlockV1{TxCount: 1}), sink.EventV1(TreeEventV1{Kind: 2})} {
			treeNativeError(t, err, "update", "InvalidInput", 22, "tree delta sink is not active", nil)
		}
		if sink.WindowV1() != nil {
			t.Fatal("unbound sink lent window")
		}
	}
	s, _, o := tsNew(t)
	tsFollowing(t, s, o)
}

func TestTreeStreamSurfaceV1(t *testing.T) {
	want := []string{"TreePositionV1", "TreeWriterV1", "TreeReadbackV1", "TreeDeltaSinkV1", "TreeOutpointV1", "TreeEventKindV1", "TreeEventSpendV1", "TreeEventCreateV1", "TreeBlockV1", "TreeEventV1", "BeginV1", "EventV1", "WindowV1", "TreeUndoEffectV1", "UndoWriteOrReuseV1", "UndoTransientV1", "UndoCompareV1", "UndoCompareDeleteV1", "UndoSourceRetainV1", "UndoSourceDeleteV1", "TreeDirectionV1", "TreeForwardV1", "TreeInverseV1", "TreePrimitiveKindV1", "TreeKindDirectApplyV1", "TreeKindConnectV1", "TreeKindReplayNextV1", "TreeKindFirstGenesisV1", "TreeKindRestoreOldV1", "TreeKindLagForwardV1", "TreeKindDisconnectV1", "TreeKindRollbackNewV1", "TreeKindLagReverseV1", "TreePairV1", "TreeSourceV1", "TreePrimitiveV1", "TreeOperationV1", "UpdateTreeV1"}
	want = append(want, "TreeSourceCoverageV1", "TreeObservationV1", "TreeObservationKindV1", "TreeObservationAbsentV1", "TreeObservationMalformedV1", "TreeObservationIdentityMismatchV1", "TreeObservationDigestMismatchV1")
	want = append(want, "TreeRootReadV1", "CheckTreeRootReadV1", "DeriveTreeRootV1")
	want = append(want, "CandidateRootParentV1", "CandidateRootBodyV1", "CandidateRootScopeV1", "ErrCandidateParentNotCurrent", "ErrCandidateSourceUnavailable",
		"WithCandidateRootV1", "WithCandidateValidationV1", "CandidateCensusV1", "WithCandidateFactsV1", "QualifyCurrentV1", "DeriveCandidateRootV1")
	want = append(want, "TreeRoleDeltaV1", "TreeUndoFamilyEffectV1", "TreeUndoFamilyNoneV1", "TreeUndoFamilyWrittenV1", "TreeUndoFamilyKeptV1", "TreeUndoFamilyDeletedV1", "TreeUndoChargeV1", "TreeDeltaReportV1")
	want = append(want, "TreeHeaderSlotV1")
	want = append(want, "TreeImagePublicationV1", "TreeImageRecordV1", "UpdateImageV1")
	want = append(want, "TreeImageRetryCountersV1", "TreeImageRetryBindingV1", "TreeImageRetryPairV1")
	var got []string
	for _, path := range []string{"tree_stream.go", "tree_stream_cgo.go", "tree_read_cgo.go", "tree_image_cgo.go", "tree_image_law.go", "tree_image_retry_chunk_cgo.go", "tree_image_retry_chunk_law.go", "tree_image_history_complete_law.go", "tree_image_history_complete_cgo.go"} {
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		mustEnvironment(t, err)
		for _, decl := range f.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Name.IsExported() {
					got = append(got, d.Name.Name)
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch v := spec.(type) {
					case *ast.TypeSpec:
						if v.Name.IsExported() {
							got = append(got, v.Name.Name)
						}
					case *ast.ValueSpec:
						for _, n := range v.Names {
							if n.IsExported() {
								got = append(got, n.Name)
							}
						}
					}
				}
			}
		}
	}
	slices.Sort(got)
	slices.Sort(want)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("public surface %v want %v", got, want)
	}
	tsCandidateSurfaceV1(t)
	for i, v := range []TreeUndoEffectV1{UndoWriteOrReuseV1, UndoTransientV1, UndoCompareV1, UndoCompareDeleteV1, UndoSourceRetainV1, UndoSourceDeleteV1} {
		if int(v) != i+1 {
			t.Fatalf("Undo encoding %d=%d", i, v)
		}
	}
	for i, v := range []TreePrimitiveKindV1{TreeKindDirectApplyV1, TreeKindConnectV1, TreeKindReplayNextV1, TreeKindFirstGenesisV1, TreeKindRestoreOldV1, TreeKindLagForwardV1, TreeKindDisconnectV1, TreeKindRollbackNewV1, TreeKindLagReverseV1} {
		if int(v) != i+1 {
			t.Fatalf("Kind encoding %d=%d", i, v)
		}
	}
	if TreeForwardV1 != 1 || TreeInverseV1 != 2 || TreeWriterV1 != 1 || TreeReadbackV1 != 2 || TreeEventSpendV1 != 1 || TreeEventCreateV1 != 2 {
		t.Fatal("public identity conversion domain")
	}
	for i, kind := range []TreeObservationKindV1{TreeObservationAbsentV1, TreeObservationMalformedV1, TreeObservationIdentityMismatchV1, TreeObservationDigestMismatchV1} {
		if int(kind) != i+1 {
			t.Fatalf("observation encoding%d=%d", i, kind)
		}
	}
	for i, v := range []TreeUndoFamilyEffectV1{TreeUndoFamilyNoneV1, TreeUndoFamilyWrittenV1, TreeUndoFamilyKeptV1, TreeUndoFamilyDeletedV1} {
		if int(v) != i {
			t.Fatalf("undo family encoding %d=%d", i, v)
		}
	}
	if n := uint64(unsafe.Sizeof(treeDescV1{})); n != 104 || n > 128 {
		t.Fatalf("descriptor size%d", n)
	}
}

func tsCandidateSurfaceV1(t *testing.T) {
	t.Helper()
	tsCandidateFieldsV1(t, reflect.TypeFor[CandidateRootParentV1](), map[string]reflect.Type{
		"DatabaseID": reflect.TypeFor[[32]byte](), "Generation": reflect.TypeFor[uint64](),
		"Height": reflect.TypeFor[uint64](), "Parent": reflect.TypeFor[TreeEndpointV1](),
	})
	tsCandidateFieldsV1(t, reflect.TypeFor[CandidateRootBodyV1](), map[string]reflect.Type{
		"Raw": reflect.TypeFor[[]byte](), "HeaderBytes": reflect.TypeFor[uint16](),
		"BlockMeta": reflect.TypeFor[TreeBlockV1](),
	})
	scope := reflect.TypeFor[*CandidateRootScopeV1]()
	tsCandidateFieldsV1(t, scope.Elem(), nil)
	if got := reflect.TypeOf((*OperationReservationOwner).WithCandidateRootV1); got != reflect.TypeFor[func(*OperationReservationOwner, *Reader, CandidateRootParentV1, []byte, func(*CandidateRootScopeV1) error) error]() {
		t.Fatalf("candidate owner scope method: %v", got)
	}
	want := map[string]reflect.Type{
		"QualifyCurrentV1":          reflect.TypeFor[func(*CandidateRootScopeV1) error](),
		"WithCandidateValidationV1": reflect.TypeFor[func(*CandidateRootScopeV1, uint64, func(func() error) error) error](),
		"CandidateCensusV1":         reflect.TypeFor[func(*CandidateRootScopeV1, []byte) (TreeBlockV1, error)](),
		"WithCandidateFactsV1":      reflect.TypeFor[func(*CandidateRootScopeV1, uint32, func(func() error, func() error, func() error) error) error](),
		"DeriveCandidateRootV1":     reflect.TypeFor[func(*CandidateRootScopeV1, CandidateRootBodyV1, []TreeOutpointV1) ([32]byte, error)](),
	}
	if scope.Elem().NumMethod() != 0 || scope.NumMethod() != len(want) || scope.ConvertibleTo(reflect.TypeFor[*OperationAccount]()) {
		t.Fatalf("candidate scope public method sets: %v/%v", scope.Elem().NumMethod(), scope.NumMethod())
	}
	for i := 0; i < scope.NumMethod(); i++ {
		method := scope.Method(i)
		if method.Type != want[method.Name] {
			t.Fatalf("candidate scope public method %s: %v", method.Name, method.Type)
		}
	}
}

func tsCandidateFieldsV1(t *testing.T, shape reflect.Type, want map[string]reflect.Type) {
	t.Helper()
	got := make(map[string]reflect.Type)
	for _, field := range reflect.VisibleFields(shape) {
		if field.IsExported() {
			got[field.Name] = field.Type
		}
	}
	if len(got) != len(want) {
		t.Fatalf("%v public fields: %v, want %v", shape, got, want)
	}
	for name, typ := range want {
		if got[name] != typ {
			t.Fatalf("%v public field %s: %v, want %v", shape, name, got[name], typ)
		}
	}
}

func tsCounterKey(g uint64) []byte { return binary.BigEndian.AppendUint64([]byte{0x10}, g) }

func tsCover(op *TreeOperationV1, meta ...TreeBlockV1) {
	for i := range op.Primitives {
		p := &op.Primitives[i]
		p.Coverage = &TreeSourceCoverageV1{DatabaseID: [32]byte{7}, Generation: p.Generation, Block: p.Block, Height: p.Height, HeaderBytes: 148, BodyKind: 2, BlockMeta: meta[i]}
		for _, m := range op.Pair.Mutations {
			if m.DBI.Rank == 4 && m.AfterKind == 2 && bytes.Equal(m.Key, p.Block[:]) {
				p.Coverage.BodyKind, p.Coverage.CurrentBody = 1, m.Literal
			}
		}
	}
}

func tsSeedCounter(t *testing.T, s *Store, o *OperationReservationOwner, g uint64, present bool, value []byte) {
	t.Helper()
	op := TreeOperationV1{Pair: TreePairV1{Mutations: []Mutation{{DBI: TreeSchemaV1DBIs()[0], Key: tsCounterKey(g), BeforePresent: present, AfterKind: 2, Literal: value}}}}
	r := tsRun(t, s, o, TreeOperation, op)
	r.tuple(t, 2, 3, -1)
	mustEnvironment(t, r.err)
}

// Admission is observed at the public owner: none of these refusals may invoke
// Source or charge the operation, and both the body and next operation survive.
func TestTreeCoveredPreflightV1(t *testing.T) {
	rows := []struct {
		name string
		edit func(*TreeOperationV1)
	}{
		{"database", func(o *TreeOperationV1) { o.Primitives[0].Coverage.DatabaseID[0]++ }},
		{"generation", func(o *TreeOperationV1) { o.Primitives[0].Coverage.Generation++ }},
		{"block", func(o *TreeOperationV1) { o.Primitives[0].Coverage.Block[0]++ }},
		{"height", func(o *TreeOperationV1) { o.Primitives[0].Coverage.Height++ }},
		{"header0", func(o *TreeOperationV1) { o.Primitives[0].Coverage.HeaderBytes = 0 }},
		{"header116", func(o *TreeOperationV1) { o.Primitives[0].Coverage.HeaderBytes = 116 }},
		{"header149", func(o *TreeOperationV1) { o.Primitives[0].Coverage.HeaderBytes = 149 }},
		{"kind0", func(o *TreeOperationV1) { o.Primitives[0].Coverage.BodyKind = 0 }},
		{"kind3", func(o *TreeOperationV1) { o.Primitives[0].Coverage.BodyKind = 3 }},
		{"count0", func(o *TreeOperationV1) { o.Primitives[0].Coverage.BlockMeta.TxCount = 0 }},
		{"current-nil", func(o *TreeOperationV1) { o.Primitives[0].Coverage.CurrentBody = nil }},
		{"current-empty", func(o *TreeOperationV1) { o.Primitives[0].Coverage.CurrentBody = []byte{} }},
		{"current-short", func(o *TreeOperationV1) {
			c := o.Primitives[0].Coverage
			c.CurrentBody = c.CurrentBody[:len(c.CurrentBody)-1]
		}},
		{"current-other-backing", func(o *TreeOperationV1) { c := o.Primitives[0].Coverage; c.CurrentBody = bytes.Clone(c.CurrentBody) }},
		{"current-missing-literal", func(o *TreeOperationV1) { o.Pair.Mutations = nil }},
		{"current-before-present", func(o *TreeOperationV1) { o.Pair.Mutations[0].BeforePresent = true }},
		{"current-delete", func(o *TreeOperationV1) { m := &o.Pair.Mutations[0]; m.AfterKind, m.Literal = 1, nil }},
		{"stored-extra-body", func(o *TreeOperationV1) { o.Primitives[0].Coverage.BodyKind = 2; o.Pair.Mutations = nil }},
		{"stored-extra-empty", func(o *TreeOperationV1) {
			c := o.Primitives[0].Coverage
			c.BodyKind, c.CurrentBody = 2, []byte{}
			o.Pair.Mutations = nil
		}},
		{"stored-extra-literal", func(o *TreeOperationV1) { c := o.Primitives[0].Coverage; c.BodyKind, c.CurrentBody = 2, nil }},
		{"mixed-covered-first", func(o *TreeOperationV1) {
			p := o.Primitives[0]
			p.Kind, p.Coverage = 6, nil
			o.Primitives = append(o.Primitives, p)
		}},
		{"mixed-raw-first", func(o *TreeOperationV1) {
			p := o.Primitives[0]
			p.Kind = 6
			o.Primitives[0].Coverage = nil
			o.Primitives = append(o.Primitives, p)
		}},
		{"genesis-tx2", func(o *TreeOperationV1) {
			p := &o.Primitives[0]
			p.Height, p.Endpoint.Height, p.Coverage.Height = 0, 0, 0
			p.Coverage.BlockMeta.TxCount = 2
		}},
		{"genesis-generated", func(o *TreeOperationV1) {
			p := &o.Primitives[0]
			p.Height, p.Endpoint.Height, p.Coverage.Height = 0, 0, 0
			p.Coverage.BlockMeta.Generated[0] = 1
		}},
		{"untouched-utxo-target", func(o *TreeOperationV1) {
			m := Mutation{DBI: TreeSchemaV1DBIs()[1], Key: tdUTXOKey(1, tdTxid(0xdd), 0), AfterKind: 2, Literal: tdFormed(tdFrame(77, 0, nil), 5, 0)}
			o.Pair.Mutations = append([]Mutation{m}, o.Pair.Mutations...)
		}},
		{"cancellation-utxo-target", func(o *TreeOperationV1) {
			m := Mutation{DBI: TreeSchemaV1DBIs()[1], Key: tdUTXOKey(1, tdTxid(0x55), 0), AfterKind: 2, Literal: tdFormed(tdFrame(77, 0, nil), 5, 0)}
			o.Pair.Mutations = append([]Mutation{m}, o.Pair.Mutations...)
			o.Primitives[0].Coverage.BlockMeta = TreeBlockV1{TxCount: 2, EventCount: 2}
		}},
		{"counter-target", func(o *TreeOperationV1) {
			m := Mutation{DBI: TreeSchemaV1DBIs()[0], Key: tsCounterKey(1), AfterKind: 2, Literal: make([]byte, 16)}
			o.Pair.Mutations = append([]Mutation{m}, o.Pair.Mutations...)
		}},
		{"counter-consulted", func(o *TreeOperationV1) { o.Pair.Consulted = []ConsultedRow{{TreeSchemaV1DBIs()[0], tsCounterKey(1)}} }},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			s, path, o := tsNew(t)
			calls, marker := 0, errors.New("covered source reached")
			op := tsOperation(t, tsSource(func(TreePositionV1, *Reader, *TreeDeltaSinkV1) error { calls++; return marker }))
			tsCover(&op, TreeBlockV1{TxCount: 1})
			body := bytes.Clone(op.Pair.Mutations[0].Literal)
			key := bytes.Clone(op.Pair.Mutations[0].Key)
			row.edit(&op)
			if row.name == "cancellation-utxo-target" {
				tsRoots(t, s, o, 1)
				tsSeedCounter(t, s, o, 1, false, make([]byte, 16))
				op.Primitives[0].Source = tsSource(func(_ TreePositionV1, _ *Reader, sink *TreeDeltaSinkV1) error {
					calls++
					if err := sink.BeginV1(TreeBlockV1{TxCount: 2, EventCount: 2}); err != nil {
						return err
					}
					if err := sink.EventV1(tsCreate(0x55, 0, 0, 148, 11)); err != nil {
						return err
					}
					return sink.EventV1(tsSpend(0x55, 0, 1, 0))
				})
			}
			r := tsRun(t, s, o, TreeOperation, op)
			tsRefusal(t, r, false)
			if calls != 0 || reservationLive(o) != 0 || s.state != storeOPEN {
				t.Fatalf("pure admission calls%d live%d state%s", calls, reservationLive(o), s.state)
			}
			if len(body) != 159 {
				t.Fatal("body setup width")
			}
			tsFollowing(t, s, o)
			tsRead(t, tsReopen(t, s, path), TreeSchemaV1DBIs()[4], key, nil)
		})
	}
	t.Run("accepted-domains", tsCoveredAccepted)
	t.Run("begin-exact", tsCoveredBegin)
}

func tsCoveredAccepted(t *testing.T) {
	for _, mode := range []string{"raw", "current", "stored", "stored-delete", "genesis", "rank1-consulted"} {
		t.Run(mode, func(t *testing.T) {
			s, path, o := tsNew(t)
			tsRoots(t, s, o, 1)
			tsSeedCounter(t, s, o, 1, false, make([]byte, 16))
			calls := [3]int{}
			meta := TreeBlockV1{TxCount: 1, Generated: [16]byte{15: 9}}
			if mode == "genesis" {
				meta.Generated = [16]byte{}
			}
			op := tsOperation(t, tsSource(func(pos TreePositionV1, _ *Reader, sink *TreeDeltaSinkV1) error {
				calls[pos]++
				return sink.BeginV1(meta)
			}))
			if mode == "genesis" {
				op.Primitives[0].Height, op.Primitives[0].Endpoint.Height = 0, 0
			}
			body := op.Pair.Mutations[0]
			if mode == "stored" || mode == "stored-delete" {
				mustEnvironment(t, tsRun(t, s, o, TreeOperation, TreeOperationV1{Pair: op.Pair}).err)
				op.Pair.Mutations = nil
				if mode == "stored-delete" {
					op.Pair.Mutations = []Mutation{{DBI: body.DBI, Key: body.Key, BeforePresent: true, AfterKind: 1}}
				}
			}
			if mode != "raw" {
				tsCover(&op, meta)
			}
			if mode == "rank1-consulted" {
				op.Pair.Consulted = []ConsultedRow{{TreeSchemaV1DBIs()[1], tdUTXOKey(1, tdTxid(0xdd), 0)}}
			}
			r := tsRun(t, s, o, TreeOperation, op)
			r.tuple(t, 2, 3, -1)
			mustEnvironment(t, r.err)
			if calls != [3]int{0, 1, 0} {
				t.Fatalf("Source positions%v", calls)
			}
			s = tsReopen(t, s, path)
			tsRead(t, s, TreeSchemaV1DBIs()[0], tsCounterKey(1), make([]byte, 16))
			tsRead(t, s, TreeSchemaV1DBIs()[0], tsRootKey(1), tsRootBytes(t, op.Primitives[0].Endpoint))
			want := body.Literal
			if mode == "stored-delete" {
				want = nil
			}
			tsRead(t, s, body.DBI, body.Key, want)
			tsRead(t, s, TreeSchemaV1DBIs()[5], tdManifestKey(op.Primitives[0].Block), tdManifest(op.Primitives[0].Height, meta.Generated, 1, 0))
		})
	}
}

func tsCoveredBegin(t *testing.T) {
	for _, field := range []string{"tx", "events", "generated"} {
		t.Run(field, func(t *testing.T) {
			s, path, o := tsNew(t)
			calls := 0
			meta := TreeBlockV1{TxCount: 1}
			actual := meta
			switch field {
			case "tx":
				actual.TxCount = 2
			case "events":
				actual.EventCount = 1
			case "generated":
				actual.Generated[0] = 1
			}
			op := tsOperation(t, tsSource(func(TreePositionV1, *Reader, *TreeDeltaSinkV1) error { calls++; return nil }))
			op.Primitives[0].Source = tsSource(func(_ TreePositionV1, _ *Reader, sink *TreeDeltaSinkV1) error {
				calls++
				if err := sink.BeginV1(actual); err != nil {
					return err
				}
				return errors.New("mismatched covered Begin accepted")
			})
			tsCover(&op, meta)
			r := tsRun(t, s, o, TreeOperation, op)
			r.tuple(t, 1, 1, 0)
			treeNativeError(t, r.err, "update", "InvalidInput", 22, "invalid tree delta", nil)
			if calls != 1 {
				t.Fatalf("BEGIN calls%d", calls)
			}
			tsConsumed(t, s, o, 1, r.err)
			tsRead(t, tsReopen(t, s, path), TreeSchemaV1DBIs()[4], op.Primitives[0].Block[:], nil)
		})
	}
}

// tsCoveredDelta supplies only public input records; projection, counters,
// ordering and equality are produced by UpdateTreeV1 itself.
func tsCoveredDelta(t *testing.T, height uint64, tag byte, meta TreeBlockV1, events []TreeEventV1, frames []byte) TreeOperationV1 {
	t.Helper()
	op := tsOperation(t, nil)
	body := append(initial148NativeLiteral(t), frames...)
	body[140] ^= tag
	block := sha3.Sum256(body[:148])
	p := &op.Primitives[0]
	p.Block, p.Height = block, height
	p.Endpoint = TreeEndpointV1{Kind: 1, Height: height, BlockHash: block, CumulativeChainwork: [40]byte{39: 37}}
	p.Source = tsSource(func(_ TreePositionV1, _ *Reader, sink *TreeDeltaSinkV1) error {
		if err := sink.BeginV1(meta); err != nil {
			return err
		}
		for _, event := range events {
			if err := sink.EventV1(event); err != nil {
				return err
			}
		}
		return nil
	})
	op.Pair.Mutations = []Mutation{{DBI: TreeSchemaV1DBIs()[4], Key: block[:], AfterKind: 2, Literal: body}}
	tsCover(&op, meta)
	return op
}

// tsHeldV1 preserves the covered source and removes only its body target.
func tsHeldV1(op *TreeOperationV1) {
	for i := range op.Primitives {
		op.Primitives[i].Coverage.BodyKind = 3
	}
	op.Pair.Mutations = slices.DeleteFunc(op.Pair.Mutations, func(m Mutation) bool { return m.DBI.Rank == 4 })
}

// The literal input product pins admission independently of the classifier.
func TestTreeHeldBodyAdmissionV1(t *testing.T) {
	for _, kind := range []uint8{0, 1, 2, 3, 4, 255} {
		for body := 0; body < 3; body++ {
			for mutation := 0; mutation < 4; mutation++ {
				for old := 0; old < 3; old++ {
					t.Run(fmt.Sprintf("kind%d/body%d/mutation%d/OLD%d", kind, body, mutation, old), func(t *testing.T) {
						tsHeldAdmissionV1(t, kind, body, mutation, old)
					})
				}
			}
		}
	}
	for kind := 5; kind < 255; kind++ {
		t.Run(fmt.Sprintf("forbidden%d", kind), func(t *testing.T) { tsHeldAdmissionV1(t, uint8(kind), 2, 0, 0) })
	}
}

// body: nil/empty/nonempty; mutation: none/absent-literal/present-literal/delete;
// OLD: absent/identical/different. Non-target preconditions stay qualified.
func tsHeldAdmissionV1(t *testing.T, kind uint8, body, mutation, old int) {
	t.Helper()
	s, path, o := tsNew(t)
	calls, marker := 0, errors.New("admitted held corpus source")
	op := tsOperation(t, tsSource(func(TreePositionV1, *Reader, *TreeDeltaSinkV1) error { calls++; return marker }))
	tsCover(&op, TreeBlockV1{TxCount: 1})
	m := op.Pair.Mutations[0]
	held := m.Literal
	var before []byte
	if old != 0 {
		before = bytes.Clone(held)
		if old == 2 {
			before[148] ^= 1
		}
		seed := m
		seed.Literal = before
		mustEnvironment(t, tsRun(t, s, o, TreeOperation, TreeOperationV1{Pair: TreePairV1{Mutations: []Mutation{seed}}}).err)
	}
	c := op.Primitives[0].Coverage
	c.BodyKind = kind
	switch body {
	case 0:
		c.CurrentBody = nil
	case 1:
		c.CurrentBody = []byte{}
	}
	op.Pair.Mutations = nil
	if mutation != 0 {
		m.BeforePresent = mutation >= 2
		if mutation == 3 {
			m.AfterKind, m.Literal = 1, nil
		}
		op.Pair.Mutations = []Mutation{m}
	}
	admitted := kind == 1 && body == 2 && mutation == 1 || kind == 2 && body == 0 && (mutation == 0 || mutation == 3) || kind == 3 && body == 2 && mutation == 0
	r := tsRun(t, s, o, TreeOperation, op)
	if !admitted {
		tsRefusal(t, r, false)
		if calls != 0 || s.state != storeOPEN || reservationLive(o) != 0 {
			t.Fatal("admission invoked Source, charged or consumed Store", calls, s.state)
		}
		tsFollowing(t, s, o)
	} else {
		r.tuple(t, 1, 1, 0)
		switch {
		case kind == 3 && old != 0:
			tsHeldPresentV1(t, r.err)
		case kind == 2 && old == 0:
			treeNativeIntegrity(t, r.err, "update", nil)
		default:
			if any(r.err) != any(marker) || calls != 1 {
				t.Fatal("admitted source/error identity", r, calls)
			}
		}
		if (kind == 3 && old != 0 || kind == 2 && old == 0) && calls != 0 {
			t.Fatal("body refusal invoked Source")
		}
		tsConsumed(t, s, o, 1, r.err)
	}
	// Mutating the borrowed slice only after return cannot change either image.
	clear(held)
	tsRead(t, tsReopen(t, s, path), TreeSchemaV1DBIs()[4], m.Key, before)
}

func tsHeldPresentV1(t *testing.T, err error) {
	t.Helper()
	treeNativeError(t, err, "update", "StateMismatch", -30779, "tree held body row present", nil)
	engine, ok := directTestEngineError(err)
	if !ok || engine.Cause != nil || engine.ReopenRequired || engine.TreeObservation != nil {
		t.Fatal("held presence error has extra context", err)
	}
}

func TestTreeHeldBodyMixedCoverageV1(t *testing.T) {
	for _, first := range []bool{false, true} {
		t.Run(fmt.Sprint(first), func(t *testing.T) {
			tsRejected(t, TreeOperation, func(t *testing.T) TreeOperationV1 {
				op := tsOperation(t, tsSource(func(TreePositionV1, *Reader, *TreeDeltaSinkV1) error { t.Fatal("mixed Source"); return nil }))
				tsCover(&op, TreeBlockV1{TxCount: 1})
				tsHeldV1(&op)
				p := op.Primitives[0]
				p.Kind, p.Generation = 6, 2
				c := *p.Coverage
				c.Generation = 2
				p.Coverage = &c
				op.Primitives = append(op.Primitives, p)
				index := 0
				if first {
					index = 1
				}
				op.Primitives[index].Coverage = nil
				return op
			}, false)
		})
	}
}

// tsHeldDumpV1 snapshots every durable row, including nodes and auxiliary rows.
func tsHeldDumpV1(t *testing.T, s *Store) map[string]string {
	t.Helper()
	rows := map[string]string{}
	mustEnvironment(t, s.View(func(r *Reader) error {
		for rank := range r.dbis {
			for from := []byte{0}; ; {
				key, value, ok, err := treeReadNextV1(r.txn, r.dbis[rank], from)
				if err != nil {
					return err
				}
				if !ok {
					break
				}
				rows[fmt.Sprintf("%d/%x", rank, key)] = string(value.value)
				from = append(bytes.Clone(key), 0)
			}
		}
		return nil
	}))
	return rows
}

func TestTreeHeldBodyOracleV1(t *testing.T) {
	var reports [2]TreeDeltaReportV1
	var images [2]map[string]string
	for i := 0; i < 2; i++ {
		base := tsProofNew(t)
		op, _ := tsProofForward(t)
		held := op.Primitives[0].Coverage.CurrentBody
		if i == 1 {
			tsHeldV1(&op)
		}
		proofs := 0
		op.Proof = func(r *TreeDeltaReportV1) error {
			proofs++
			if len(r.Undo) != 0 {
				start := uintptr(unsafe.Pointer(&r.Undo[0]))
				end := start + uintptr(len(r.Undo))*unsafe.Sizeof(r.Undo[0])
				lo := uintptr(unsafe.Pointer(&held[0]))
				if start < lo+uintptr(len(held)) && lo < end {
					t.Fatal("report overlaps held body")
				}
			}
			reports[i] = *r
			reports[i].Undo = slices.Clone(r.Undo)
			return nil
		}
		r := tsRun(t, base.s, base.o, TreeOperation, op)
		r.tuple(t, 2, 3, -1)
		mustEnvironment(t, r.err)
		if proofs != 1 {
			t.Fatal("Proof calls", proofs)
		}
		block := op.Primitives[0].Block
		wantBody := bytes.Clone(held)
		if i == 1 {
			wantBody = nil
		}
		clear(held)
		s := tsReopen(t, base.s, base.path)
		tsRead(t, s, TreeSchemaV1DBIs()[4], block[:], wantBody)
		images[i] = tsHeldDumpV1(t, s)
		delete(images[i], fmt.Sprintf("4/%x", block))
	}
	if !reflect.DeepEqual(reports[0], reports[1]) || !reflect.DeepEqual(images[0], images[1]) {
		t.Fatal("held NEW differs from independent kind-1 oracle", reports)
	}
}

// Same immutable body backing drives two generations in one public operation.
func tsHeldPairV1(t *testing.T) TreeOperationV1 {
	t.Helper()
	op := tsCoveredDelta(t, 5, 0x67, TreeBlockV1{TxCount: 1, EventCount: 1}, []TreeEventV1{tsCreate(0x55, 0, 0, 148, 11)}, tdFrame(55, 0, nil))
	op.Primitives[0].Kind, op.Primitives[0].Undo = 3, 2
	tsHeldV1(&op)
	p := op.Primitives[0]
	p.Kind, p.Generation = 6, 2
	c := *p.Coverage
	c.Generation = 2
	p.Coverage = &c
	op.Primitives = append(op.Primitives, p)
	return op
}

func TestTreeHeldBodyPairV1(t *testing.T) {
	s, path, o := tsNew(t)
	tsRoots(t, s, o, 1, 2)
	for _, g := range []uint64{1, 2} {
		tsSeedCounter(t, s, o, g, false, make([]byte, 16))
	}
	op := tsHeldPairV1(t)
	a, b := op.Primitives[0].Coverage.CurrentBody, op.Primitives[1].Coverage.CurrentBody
	if &a[0] != &b[0] {
		t.Fatal("pair fixture does not share held backing")
	}
	r := tsRun(t, s, o, TreeOperation, op)
	r.tuple(t, 2, 3, -1)
	mustEnvironment(t, r.err)
	clear(a)
	s = tsReopen(t, s, path)
	for _, p := range op.Primitives {
		key := tdUTXOKey(p.Generation, tdTxid(0x55), 0)
		value := tdFormed(tdFrame(55, 0, nil), 5, 1)
		tsRead(t, s, TreeSchemaV1DBIs()[1], key, value)
		tsRead(t, s, TreeSchemaV1DBIs()[0], tsCounterKey(p.Generation), tsCounterLiteral(56, 1))
		var route [36]byte
		copy(route[:], key[8:])
		top := testTreeBuild(p.Generation, []testTreeEntry{{route, value}}, map[string][]byte{})
		binding := testTreeOldBinding(&top, p.Endpoint)
		binding.DatabaseID = [32]byte{7}
		root, err := binding.Encode()
		mustEnvironment(t, err)
		tsRead(t, s, TreeSchemaV1DBIs()[0], tsRootKey(p.Generation), root)
		tsRead(t, s, TreeSchemaV1DBIs()[4], p.Block[:], nil)
		tsRead(t, s, TreeSchemaV1DBIs()[5], tdManifestKey(p.Block), nil)
	}
}

func tsCreate(tx byte, vout, txIndex uint32, offset uint64, length uint32) TreeEventV1 {
	return TreeEventV1{Kind: 2, Outpoint: TreeOutpointV1{Txid: tdTxid(tx), Vout: vout}, TxIndex: txIndex, FrameOffset: offset, FrameLength: length}
}

func tsSpend(tx byte, vout, txIndex, input uint32) TreeEventV1 {
	return TreeEventV1{Kind: 1, Outpoint: TreeOutpointV1{Txid: tdTxid(tx), Vout: vout}, TxIndex: txIndex, InputIndex: input}
}

func tsCounterLiteral(total, count uint64) []byte {
	return binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, total), count)
}

func tsExpectedBinding(t *testing.T, endpoint TreeEndpointV1, entries ...testTreeEntry) []byte {
	t.Helper()
	top := testTreeBuild(1, entries, map[string][]byte{})
	binding := testTreeOldBinding(&top, endpoint)
	binding.DatabaseID = [32]byte{7}
	encoded, err := binding.Encode()
	mustEnvironment(t, err)
	return encoded
}

func TestTreeCoveredCountersV1(t *testing.T) {
	for _, row := range []struct {
		size    int
		total   uint64
		literal string
	}{
		{0, 56, "00000000000000380000000000000001"},
		{1, 57, "00000000000000390000000000000001"},
		{65536, 65596, "000000000001003c0000000000000001"},
	} {
		t.Run(fmt.Sprintf("entry%d", row.size), func(t *testing.T) {
			s, path, o := tsNew(t)
			tsRoots(t, s, o, 1)
			tsSeedCounter(t, s, o, 1, false, make([]byte, 16))
			frame := tdFrame(71, 0, bytes.Repeat([]byte{3}, row.size))
			event := tsCreate(0x11, 0, 0, 148, uint32(len(frame)))
			op := tsCoveredDelta(t, 5, 0x41, TreeBlockV1{TxCount: 1, EventCount: 1, Generated: [16]byte{0: 5}}, []TreeEventV1{event}, frame)
			r := tsRun(t, s, o, TreeOperation, op)
			r.tuple(t, 2, 3, -1)
			mustEnvironment(t, r.err)
			s = tsReopen(t, s, path)
			tsRead(t, s, TreeSchemaV1DBIs()[0], tsCounterKey(1), mustCodecHex(t, row.literal))
			value, key := tdFormed(frame, 5, 1), tdUTXOKey(1, tdTxid(0x11), 0)
			tsRead(t, s, TreeSchemaV1DBIs()[1], key, value)
			tsRead(t, s, TreeSchemaV1DBIs()[0], tsRootKey(1), tsExpectedBinding(t, op.Primitives[0].Endpoint, testTreeEntry{[36]byte(key[8:]), value}))
			if uint64(len(value))+36 != row.total {
				t.Fatal("independent entry envelope")
			}
		})
	}
	t.Run("all-groups-and-inverse", tsCounterGroups)
	t.Run("equal-replacement", tsCounterEqual)
	t.Run("inconsistent-inputs", tsCounterRefusals)
	t.Run("retained-generated", tsCounterGenerated)
	t.Run("subset-residual", tsCounterSubset)
}

func tsCounterGroups(t *testing.T) {
	s, path, o := tsNew(t)
	tsRoots(t, s, o, 1)
	tsSeedCounter(t, s, o, 1, false, make([]byte, 16))
	a, b, c := tdFrame(11, 0, nil), tdFrame(22, 0, []byte{1}), tdFrame(33, 0, []byte{2, 3})
	frames := append(append(bytes.Clone(a), b...), c...)
	initialEvents := []TreeEventV1{tsCreate(0x11, 0, 1, 148, 11), tsCreate(0x22, 1, 1, 159, 12), tsCreate(0x33, 2, 1, 171, 13)}
	initial := tsCoveredDelta(t, 5, 0x42, TreeBlockV1{TxCount: 2, EventCount: 3}, initialEvents, frames)
	mustEnvironment(t, tsRun(t, s, o, TreeOperation, initial).err)
	ka, kb, kc := tdUTXOKey(1, tdTxid(0x11), 0), tdUTXOKey(1, tdTxid(0x22), 1), tdUTXOKey(1, tdTxid(0x33), 2)
	va, vb, vc := tdFormed(a, 5, 0), tdFormed(b, 5, 0), tdFormed(c, 5, 0)
	tsRead(t, s, TreeSchemaV1DBIs()[0], tsCounterKey(1), mustCodecHex(t, "00000000000000ab0000000000000003"))
	replacement, created, canceled := tdFrame(44, 0, []byte{1, 2, 3, 4}), tdFrame(55, 0, nil), tdFrame(66, 0, []byte{7})
	nextFrames := append(append(bytes.Clone(created), replacement...), canceled...)
	events := []TreeEventV1{tsCreate(0x44, 0, 0, 148, 11), tsSpend(0x11, 0, 1, 0), tsCreate(0x11, 0, 1, 159, 15), tsSpend(0x22, 1, 2, 0), tsCreate(0x55, 0, 3, 174, 12), tsSpend(0x55, 0, 4, 0)}
	meta := TreeBlockV1{TxCount: 5, EventCount: 6, Generated: [16]byte{15: 8}}
	next := tsCoveredDelta(t, 6, 0x43, meta, events, nextFrames)
	r := tsRun(t, s, o, TreeOperation, next)
	r.tuple(t, 2, 3, -1)
	mustEnvironment(t, r.err)
	newA, newD, kd := tdFormed(replacement, 6, 0), tdFormed(created, 6, 1), tdUTXOKey(1, tdTxid(0x44), 0)
	tsRead(t, s, TreeSchemaV1DBIs()[0], tsCounterKey(1), mustCodecHex(t, "00000000000000ae0000000000000003"))
	tsRead(t, s, TreeSchemaV1DBIs()[0], tsRootKey(1), tsExpectedBinding(t, next.Primitives[0].Endpoint, testTreeEntry{[36]byte(ka[8:]), newA}, testTreeEntry{[36]byte(kc[8:]), vc}, testTreeEntry{[36]byte(kd[8:]), newD}))
	tsRead(t, s, TreeSchemaV1DBIs()[1], kb, nil)
	tsRead(t, s, TreeSchemaV1DBIs()[1], tdUTXOKey(1, tdTxid(0x55), 0), nil)
	tsRead(t, s, TreeSchemaV1DBIs()[5], tdEntryKey(next.Primitives[0].Block, tdTxid(0x11), 1, 0, 0), va)
	tsRead(t, s, TreeSchemaV1DBIs()[5], tdEntryKey(next.Primitives[0].Block, tdTxid(0x22), 2, 0, 1), vb)
	tsRead(t, s, TreeSchemaV1DBIs()[5], tdManifestKey(next.Primitives[0].Block), tdManifest(6, meta.Generated, 5, 2))
	inverse := next
	inverse.Pair = TreePairV1{}
	inverse.Primitives = slices.Clone(next.Primitives)
	p := &inverse.Primitives[0]
	p.Direction, p.Kind, p.Undo, p.Endpoint = 2, 7, 5, initial.Primitives[0].Endpoint
	tsCover(&inverse, meta)
	r = tsRun(t, s, o, TreeOperation, inverse)
	r.tuple(t, 2, 3, -1)
	mustEnvironment(t, r.err)
	s = tsReopen(t, s, path)
	tsRead(t, s, TreeSchemaV1DBIs()[0], tsCounterKey(1), mustCodecHex(t, "00000000000000ab0000000000000003"))
	tsRead(t, s, TreeSchemaV1DBIs()[0], tsRootKey(1), tsExpectedBinding(t, initial.Primitives[0].Endpoint, testTreeEntry{[36]byte(ka[8:]), va}, testTreeEntry{[36]byte(kb[8:]), vb}, testTreeEntry{[36]byte(kc[8:]), vc}))
	tsRead(t, s, TreeSchemaV1DBIs()[1], kd, nil)
	tsRead(t, s, TreeSchemaV1DBIs()[5], tdManifestKey(next.Primitives[0].Block), tdManifest(6, meta.Generated, 5, 2))
	tsRead(t, s, TreeSchemaV1DBIs()[5], tdEntryKey(next.Primitives[0].Block, tdTxid(0x11), 1, 0, 0), va)
}

func tsCounterEqual(t *testing.T) {
	for _, corrupt := range []bool{false, true} {
		t.Run(fmt.Sprintf("counter-corrupt%v", corrupt), func(t *testing.T) {
			s, path, o := tsNew(t)
			tsRoots(t, s, o, 1)
			tsSeedCounter(t, s, o, 1, false, make([]byte, 16))
			frame := tdFrame(77, 0, []byte{8})
			initial := tsCoveredDelta(t, 5, 0x44, TreeBlockV1{TxCount: 2, EventCount: 1}, []TreeEventV1{tsCreate(0x77, 0, 1, 148, 12)}, frame)
			mustEnvironment(t, tsRun(t, s, o, TreeOperation, initial).err)
			if corrupt {
				tsSeedCounter(t, s, o, 1, true, tsCounterLiteral(56, 1))
			}
			events := []TreeEventV1{tsSpend(0x77, 0, 1, 0), tsCreate(0x77, 0, 1, 148, 12)}
			op := tsCoveredDelta(t, 5, 0x45, TreeBlockV1{TxCount: 2, EventCount: 2}, events, frame)
			key := tdUTXOKey(1, tdTxid(0x77), 0)
			op.Pair.Consulted = []ConsultedRow{{TreeSchemaV1DBIs()[1], key}}
			r := tsRun(t, s, o, TreeOperation, op)
			counter, undo, manifest := tsCounterLiteral(57, 1), tdFormed(frame, 5, 0), tdManifest(5, [16]byte{}, 2, 1)
			if corrupt {
				r.tuple(t, 1, 1, 0)
				treeNativeIntegrity(t, r.err, "update", nil)
				engine := requireEngineError(t, r.err, EngineIntegrity, operationUpdate, -30796)
				if any(r.err) != any(engine) || engine.TreeObservation != nil {
					t.Fatal("equal subset localized")
				}
				tsConsumed(t, s, o, 1, r.err)
				counter, undo, manifest = tsCounterLiteral(56, 1), nil, nil
			} else {
				r.tuple(t, 2, 3, -1)
				mustEnvironment(t, r.err)
			}
			s = tsReopen(t, s, path)
			tsRead(t, s, TreeSchemaV1DBIs()[0], tsCounterKey(1), counter)
			tsRead(t, s, TreeSchemaV1DBIs()[1], key, tdFormed(frame, 5, 0))
			tsRead(t, s, TreeSchemaV1DBIs()[5], tdEntryKey(op.Primitives[0].Block, tdTxid(0x77), 1, 0, 0), undo)
			tsRead(t, s, TreeSchemaV1DBIs()[5], tdManifestKey(op.Primitives[0].Block), manifest)
		})
	}
}

func tsCounterRefusals(t *testing.T) {
	for _, row := range []struct {
		name     string
		value    []byte
		observed bool
	}{
		{"cross-zero-count", tsCounterLiteral(56, 0), false},
		{"cross-low", tsCounterLiteral(55, 1), false},
		{"cross-high", tsCounterLiteral(65597, 1), false},
		{"record-bound", tsCounterLiteral(1<<59, 1), true},
		{"record-count-overflow", tsCounterLiteral(56, ^uint64(0)), true},
		{"record-height-bytes", tsCounterLiteral(86_545_431, 1545), true},
		{"record-height-count", tsCounterLiteral(86_545_400, 1_545_455), true},
	} {
		t.Run(row.name, func(t *testing.T) {
			s, path, o := tsNew(t)
			tsRoots(t, s, o, 1)
			tsSeedCounter(t, s, o, 1, false, row.value)
			op := tsCoveredDelta(t, 1, 0x46, TreeBlockV1{TxCount: 1}, nil, nil)
			r := tsRun(t, s, o, TreeOperation, op)
			r.tuple(t, 1, 1, 0)
			treeNativeIntegrity(t, r.err, "update", nil)
			engine := requireEngineError(t, r.err, EngineIntegrity, operationUpdate, -30796)
			if any(r.err) != any(engine) {
				t.Fatal("counter refusal replaced raw primary")
			}
			if row.observed && (engine.TreeObservation == nil || engine.TreeObservation.Kind != 2 || engine.TreeObservation.Rank != 0 || engine.TreeObservation.KeyLength != 9) {
				t.Fatalf("counter record observation %+v", engine.TreeObservation)
			}
			if !row.observed && engine.TreeObservation != nil {
				t.Fatalf("cross-row contradiction localized: %+v", engine.TreeObservation)
			}
			tsConsumed(t, s, o, 1, r.err)
			tsRead(t, tsReopen(t, s, path), TreeSchemaV1DBIs()[0], tsCounterKey(1), row.value)
		})
	}
}

func tsCounterGenerated(t *testing.T) {
	for _, restore := range []bool{false, true} {
		for _, wrong := range []bool{false, true} {
			t.Run(fmt.Sprintf("restore%v/wrong%v", restore, wrong), func(t *testing.T) {
				s, path, o := tsNew(t)
				tsRoots(t, s, o, 1)
				tsSeedCounter(t, s, o, 1, false, make([]byte, 16))
				meta := TreeBlockV1{TxCount: 1, EventCount: 1, Generated: [16]byte{15: 8}}
				event, frame := tsCreate(0x66, 0, 0, 148, 11), tdFrame(7, 0, nil)
				initial := tsCoveredDelta(t, 5, 0x47, meta, []TreeEventV1{event}, frame)
				mustEnvironment(t, tsRun(t, s, o, TreeOperation, initial).err)
				op := initial
				op.Primitives, op.Pair = slices.Clone(initial.Primitives), TreePairV1{}
				p := &op.Primitives[0]
				p.Direction, p.Kind, p.Undo = 2, 7, 5
				p.Endpoint = TreeEndpointV1{Kind: 1, Height: 4, BlockHash: tdTxid(0xee), CumulativeChainwork: [40]byte{39: 4}}
				tsCover(&op, meta)
				if restore {
					mustEnvironment(t, tsRun(t, s, o, TreeOperation, op).err)
					p.Direction, p.Kind, p.Undo, p.Endpoint = 1, 5, 3, initial.Primitives[0].Endpoint
				}
				if wrong {
					meta.Generated[15] = 9
				}
				calls := [3]int{}
				p.Source = tsSource(func(pos TreePositionV1, _ *Reader, sink *TreeDeltaSinkV1) error {
					calls[pos]++
					if err := sink.BeginV1(meta); err != nil {
						return err
					}
					return sink.EventV1(event)
				})
				tsCover(&op, meta)
				r := tsRun(t, s, o, TreeOperation, op)
				if wrong {
					r.tuple(t, 1, 1, 0)
					treeNativeIntegrity(t, r.err, "update", nil)
					engine := requireEngineError(t, r.err, EngineIntegrity, operationUpdate, -30796)
					if any(r.err) != any(engine) || engine.TreeObservation != nil {
						t.Fatal("manifest contradiction localized")
					}
					tsConsumed(t, s, o, 1, r.err)
				} else {
					r.tuple(t, 2, 3, -1)
					mustEnvironment(t, r.err)
				}
				if calls != [3]int{0, 1, 0} {
					t.Fatalf("retained source positions%v", calls)
				}
				s = tsReopen(t, s, path)
				tsRead(t, s, TreeSchemaV1DBIs()[5], tdManifestKey(p.Block), tdManifest(5, [16]byte{15: 8}, 1, 0))
				present := restore != wrong
				counter, value := make([]byte, 16), []byte(nil)
				if present {
					counter, value = tsCounterLiteral(56, 1), tdFormed(frame, 5, 1)
				}
				tsRead(t, s, TreeSchemaV1DBIs()[0], tsCounterKey(1), counter)
				tsRead(t, s, TreeSchemaV1DBIs()[1], tdUTXOKey(1, tdTxid(0x66), 0), value)
			})
		}
	}
}

func tsCounterSubset(t *testing.T) {
	for _, row := range []struct {
		name         string
		total, count uint64
		valid        bool
	}{
		{"before-bytes", 112, 2, false},
		{"before-count", 113, 1, false},
		{"residual", 114, 3, false},
		{"exact", 113, 2, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			s, path, o := tsNew(t)
			tsRoots(t, s, o, 1)
			tsSeedCounter(t, s, o, 1, false, make([]byte, 16))
			a, b := tdFrame(3, 0, nil), tdFrame(4, 0, []byte{1})
			initial := tsCoveredDelta(t, 5, 0x48, TreeBlockV1{TxCount: 1, EventCount: 2}, []TreeEventV1{tsCreate(0x11, 0, 0, 148, 11), tsCreate(0x22, 1, 0, 159, 12)}, append(bytes.Clone(a), b...))
			mustEnvironment(t, tsRun(t, s, o, TreeOperation, initial).err)
			parent := tsCounterLiteral(row.total, row.count)
			tsSeedCounter(t, s, o, 1, true, parent)
			op := tsCoveredDelta(t, 6, 0x49, TreeBlockV1{TxCount: 2, EventCount: 2}, []TreeEventV1{tsSpend(0x11, 0, 1, 0), tsSpend(0x22, 1, 1, 1)}, nil)
			op.Primitives[0].Kind, op.Primitives[0].Undo = 1, 2
			r := tsRun(t, s, o, TreeOperation, op)
			if row.valid {
				r.tuple(t, 2, 3, -1)
				mustEnvironment(t, r.err)
			} else {
				r.tuple(t, 1, 1, 0)
				treeNativeIntegrity(t, r.err, "update", nil)
				engine := requireEngineError(t, r.err, EngineIntegrity, operationUpdate, -30796)
				if any(r.err) != any(engine) || engine.TreeObservation != nil {
					t.Fatal("subset/residual localized")
				}
				tsConsumed(t, s, o, 1, r.err)
			}
			s = tsReopen(t, s, path)
			want := parent
			va, vb := tdFormed(a, 5, 1), tdFormed(b, 5, 1)
			if row.valid {
				want, va, vb = make([]byte, 16), nil, nil
			}
			tsRead(t, s, TreeSchemaV1DBIs()[0], tsCounterKey(1), want)
			tsRead(t, s, TreeSchemaV1DBIs()[1], tdUTXOKey(1, tdTxid(0x11), 0), va)
			tsRead(t, s, TreeSchemaV1DBIs()[1], tdUTXOKey(1, tdTxid(0x22), 1), vb)
			tsRead(t, s, TreeSchemaV1DBIs()[5], tdManifestKey(op.Primitives[0].Block), nil)
		})
	}
}

func TestTreeStreamPairRankControlsV1(t *testing.T) {
	for _, rank := range []uint8{1, 5, 6} {
		t.Run(fmt.Sprintf("rank%d-literal-present-delete", rank), func(t *testing.T) {
			s, path, o := tsNew(t)
			m := tsTarget(56)
			switch rank {
			case 1:
				m = Mutation{DBI: TreeSchemaV1DBIs()[1], Key: tdUTXOKey(1, tdTxid(0x99), 2), AfterKind: 2, Literal: tdFormed(tdFrame(1, 0, nil), 5, 0)}
			case 5:
				m = Mutation{DBI: TreeSchemaV1DBIs()[5], Key: tdManifestKey(tdTxid(0xee)), AfterKind: 2, Literal: tdManifest(5, [16]byte{}, 1, 0)}
			}
			for _, present := range []bool{false, true} {
				if rank == 5 && present {
					continue
				}
				m.BeforePresent = present
				r := tsRun(t, s, o, TreeOperation, TreeOperationV1{Pair: TreePairV1{Mutations: []Mutation{m}}})
				r.tuple(t, 2, 3, -1)
				mustEnvironment(t, r.err)
			}
			s = tsReopen(t, s, path)
			tsRead(t, s, m.DBI, m.Key, m.Literal)
			m.BeforePresent, m.AfterKind, m.Literal = true, 1, nil
			r := tsRun(t, s, o, TreeOperation, TreeOperationV1{Pair: TreePairV1{Mutations: []Mutation{m}}})
			r.tuple(t, 2, 3, -1)
			mustEnvironment(t, r.err)
			tsRead(t, tsReopen(t, s, path), m.DBI, m.Key, nil)
		})
	}
	t.Run("canonical-ranks2-7", func(t *testing.T) {
		s, path, o := tsNew(t)
		hash := tdTxid(0x55)
		key := binary.BigEndian.AppendUint64(nil, 1)
		key = binary.BigEndian.AppendUint64(key, 23)
		value := make([]byte, 104)
		copy(value, hash[:])
		ownerKey := binary.BigEndian.AppendUint64(nil, 1)
		ownerKey = append(ownerKey, hash[:]...)
		pair := TreePairV1{Mutations: []Mutation{{DBI: TreeSchemaV1DBIs()[2], Key: key, AfterKind: 2, Literal: value}, {DBI: TreeSchemaV1DBIs()[7], Key: ownerKey, AfterKind: 2, Literal: binary.BigEndian.AppendUint64(nil, 23)}}}
		for _, present := range []bool{false, true} {
			for i := range pair.Mutations {
				pair.Mutations[i].BeforePresent = present
			}
			r := tsRun(t, s, o, TreeOperation, TreeOperationV1{Pair: pair})
			r.tuple(t, 2, 3, -1)
			mustEnvironment(t, r.err)
		}
		s = tsReopen(t, s, path)
		for _, m := range pair.Mutations {
			tsRead(t, s, m.DBI, m.Key, m.Literal)
		}
		for i := range pair.Mutations {
			pair.Mutations[i].BeforePresent, pair.Mutations[i].AfterKind, pair.Mutations[i].Literal = true, 1, nil
		}
		r := tsRun(t, s, o, TreeOperation, TreeOperationV1{Pair: pair})
		r.tuple(t, 2, 3, -1)
		mustEnvironment(t, r.err)
		s = tsReopen(t, s, path)
		for _, m := range pair.Mutations {
			tsRead(t, s, m.DBI, m.Key, nil)
		}
	})
}

func TestTreeStreamAdmissionBeforeAccountV1(t *testing.T) {
	s, _, o := tsNew(t)
	calls := 0
	op := tsOperation(t, tsSource(func(TreePositionV1, *Reader, *TreeDeltaSinkV1) error { calls++; return nil }))
	op.Primitives[0].Generation = 0
	mustEnvironment(t, o.WithOperation(TreeOperation, func(a *OperationAccount) error {
		return a.WithReservation(402_653_184, func() error {
			r := tsInvoke(s, a, func(*Reader) (TreeOperationV1, error) { return op, nil })
			tsRefusal(t, r, false)
			if reservationLive(o) != 402_653_184 || calls != 0 || s.state != storeOPEN {
				t.Fatal("admission attempted plan-copy charge")
			}
			return nil
		})
	}))
	tsFollowing(t, s, o)
}

func TestTreeStreamUndoLiteralPayloadsV1(t *testing.T) {
	for _, entry := range []bool{false, true} {
		for _, present := range []bool{false, true} {
			if !entry && !present {
				continue
			} // accepted manifest control is PairRankControls
			t.Run(fmt.Sprintf("entry%v-present%v", entry, present), func(t *testing.T) {
				tsRejected(t, TreeOperation, func(*testing.T) TreeOperationV1 {
					key, value := tdManifestKey(tdTxid(0xfd)), tdManifest(5, [16]byte{}, 1, 0)
					if entry {
						key = tdEntryKey(tdTxid(0xfd), tdTxid(1), 1, 0, 0)
						value = tdFormed(tdFrame(1, 0, nil), 0, 0)
					}
					return TreeOperationV1{Pair: TreePairV1{Mutations: []Mutation{{DBI: TreeSchemaV1DBIs()[5], Key: key, BeforePresent: present, AfterKind: 2, Literal: value}}}}
				}, false)
			})
		}
	}
}

func TestTreeStreamMetaKeyShapesV1(t *testing.T) {
	keys := [][]byte{nil, {}, {4}, {0x10}, make([]byte, 9), binary.BigEndian.AppendUint64([]byte{0x10}, 0), tsRootKey(0), append([]byte{0x12}, make([]byte, 31)...), append([]byte{0x13}, make([]byte, 32)...)}
	for i, key := range keys {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			tsRejected(t, TreeOperation, func(*testing.T) TreeOperationV1 {
				op := tsPair(91)
				op.Pair.Consulted = []ConsultedRow{{TreeSchemaV1DBIs()[0], key}}
				return op
			}, false)
		})
	}
	t.Run("key2-literal-present", func(t *testing.T) {
		s, _, o := tsNew(t)
		m := tsEntry(t).Pair.Mutations[0]
		m.BeforePresent = true
		r := tsRun(t, s, o, TreeOperation, TreeOperationV1{Pair: TreePairV1{Mutations: []Mutation{m}}})
		r.tuple(t, 2, 3, -1)
		mustEnvironment(t, r.err)
	})
}

func tsProofNil(*TreeDeltaReportV1) error { return nil }

// tsProofShape builds a covered CURRENT plus the given LAG generations; the
// CURRENT Source returns marker, so a passing admission reaches primitive 0.
func tsProofShape(t *testing.T, calls *int, marker error, lags ...uint64) TreeOperationV1 {
	op := tsOperation(t, tsSource(func(TreePositionV1, *Reader, *TreeDeltaSinkV1) error { *calls++; return marker }))
	for _, g := range lags {
		lag := op.Primitives[0]
		lag.Kind, lag.Generation = TreeKindLagForwardV1, g
		op.Primitives = append(op.Primitives, lag)
	}
	meta := make([]TreeBlockV1, len(op.Primitives))
	for i := range meta {
		meta[i] = TreeBlockV1{TxCount: 1}
	}
	tsCover(&op, meta...)
	return op
}

// N2: the Proof admission row refuses before Source and charge; with Proof nil
// the same shapes keep their pre-change result.
func TestTreeProofAdmissionV1(t *testing.T) {
	rows := []struct {
		name  string
		build func(*testing.T, *int, error) TreeOperationV1
	}{
		{"zero-primitives", func(*testing.T, *int, error) TreeOperationV1 { return tsPair(51) }},
		{"uncovered", func(t *testing.T, calls *int, marker error) TreeOperationV1 {
			return tsOperation(t, tsSource(func(TreePositionV1, *Reader, *TreeDeltaSinkV1) error { *calls++; return marker }))
		}},
		{"lag-two-generations", func(t *testing.T, calls *int, marker error) TreeOperationV1 {
			return tsProofShape(t, calls, marker, 2, 3)
		}},
		{"lag-equals-current", func(t *testing.T, calls *int, marker error) TreeOperationV1 { return tsProofShape(t, calls, marker, 1) }},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			calls, proofs, marker := 0, 0, errors.New("source reached")
			tsRejected(t, TreeOperation, func(t *testing.T) TreeOperationV1 {
				op := row.build(t, &calls, marker)
				op.Proof = func(*TreeDeltaReportV1) error { proofs++; return nil }
				return op
			}, false)
			if calls != 0 || proofs != 0 {
				t.Fatalf("Proof admission reached Source%d Proof%d", calls, proofs)
			}
			s, _, o := tsNew(t)
			r := tsRun(t, s, o, TreeOperation, row.build(t, &calls, marker))
			if row.name == "zero-primitives" {
				r.tuple(t, 2, 3, -1)
				mustEnvironment(t, r.err)
				return
			}
			r.tuple(t, 1, 1, 0)
			if any(r.err) != any(marker) || calls != 1 {
				t.Fatalf("Proof-nil shape changed %v calls%d", r.err, calls)
			}
		})
	}
	t.Run("valid-lag-shape", func(t *testing.T) {
		s, _, o := tsNew(t)
		calls, marker := 0, errors.New("source reached")
		op := tsProofShape(t, &calls, marker, 2, 2)
		op.Proof = tsProofNil
		r := tsRun(t, s, o, TreeOperation, op)
		r.tuple(t, 1, 1, 0)
		if any(r.err) != any(marker) || calls != 1 {
			t.Fatalf("valid Proof shape refused %v calls%d", r.err, calls)
		}
	})
}

// P5/N4: the step-5 charge is unchanged with Proof nil and adds the report
// backing (152 + 24 per primitive) with Proof; one byte short refuses at step 5.
func TestTreeProofChargeV1(t *testing.T) {
	calls := 0
	op := tsProofShape(t, &calls, nil, 2)
	body := op.Pair.Mutations[0]
	plan := uint64(len(body.Key) + len(body.Literal) + 128)
	if treeStepFiveBytesV1(op) != plan || treePlanCopyBytesV1(op.Pair) != plan {
		t.Fatal("Proof-nil step-5 charge changed")
	}
	op.Proof = tsProofNil
	want := plan + 152 + 2*24
	if got := treeStepFiveBytesV1(op); got != want {
		t.Fatalf("Proof step-5 charge%d want%d", got, want)
	}
	op.Primitives = op.Primitives[:1]
	want -= 24
	for _, short := range []uint64{1, 0} {
		t.Run(fmt.Sprint(short), func(t *testing.T) {
			s, _, o := tsNew(t)
			sources, marker := 0, errors.New("source reached")
			op := tsProofShape(t, &sources, marker)
			op.Proof = tsProofNil
			filler := TreeLaneMaxBytes - want + short
			var r tsResult
			mustEnvironment(t, o.WithOperation(TreeOperation, func(a *OperationAccount) error {
				return a.WithReservation(filler, func() error {
					r = tsInvoke(s, a, func(*Reader) (TreeOperationV1, error) { return op, nil })
					return nil
				})
			}))
			if any(r.err) != any(errOperationReservationCapacity) || sources != 0 || reservationLive(o) != 0 {
				t.Fatalf("charge refusal %v sources%d live%d", r.err, sources, reservationLive(o))
			}
			if short == 1 {
				r.tuple(t, 1, 1, -1)
				if s.state != storeOPEN {
					t.Fatal("step-5 refusal consumed Store")
				}
				tsFollowing(t, s, o)
				return
			}
			// Passing step 5 leaves no headroom for the native Pair preflight window.
			r.tuple(t, 1, 1, -1)
			tsConsumed(t, s, o, 1, r.err)
		})
	}
}

// tsProofLog copies each report it receives; the report is valid only during
// the call.
type tsProofLog struct {
	calls  int
	err    error
	report TreeDeltaReportV1
}

func (l *tsProofLog) proof(r *TreeDeltaReportV1) error {
	l.calls++
	l.report = *r
	l.report.Undo = slices.Clone(r.Undo)
	return l.err
}

func tsEnvelope(values ...[]byte) uint64 {
	var n uint64
	for _, v := range values {
		n += 36 + uint64(len(v))
	}
	return n
}

// tsProofBase commits two outputs at height 5 and seeds their counter literal.
type tsProofBase struct {
	s      *Store
	path   string
	o      *OperationReservationOwner
	va, vb []byte
	parent []byte
}

func tsProofNew(t *testing.T) *tsProofBase {
	t.Helper()
	s, path, o := tsNew(t)
	tsRoots(t, s, o, 1)
	tsSeedCounter(t, s, o, 1, false, make([]byte, 16))
	a, b := tdFrame(11, 0, nil), tdFrame(22, 0, []byte{1})
	initial := tsCoveredDelta(t, 5, 0x50, TreeBlockV1{TxCount: 1, EventCount: 2}, []TreeEventV1{tsCreate(0x11, 0, 0, 148, 11), tsCreate(0x22, 1, 0, 159, 12)}, append(bytes.Clone(a), b...))
	mustEnvironment(t, tsRun(t, s, o, TreeOperation, initial).err)
	base := &tsProofBase{s: s, path: path, o: o, va: tdFormed(a, 5, 1), vb: tdFormed(b, 5, 1)}
	base.parent = tsCounterLiteral(tsEnvelope(base.va, base.vb), 2)
	tsSeedCounter(t, s, o, 1, true, base.parent)
	return base
}

func tsIndexRows(block [32]byte, height uint64) (Mutation, Mutation) {
	value := make([]byte, 104)
	copy(value, block[:])
	key := binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, 1), height)
	owner := append(binary.BigEndian.AppendUint64(nil, 1), block[:]...)
	return Mutation{DBI: TreeSchemaV1DBIs()[2], Key: key, AfterKind: 2, Literal: value}, Mutation{DBI: TreeSchemaV1DBIs()[7], Key: owner, AfterKind: 2, Literal: binary.BigEndian.AppendUint64(nil, height)}
}

// tsProofForward spends both base outputs and creates three, with the
// canonical (rank 2) and owner (rank 7) rows of its block.
func tsProofForward(t *testing.T) (TreeOperationV1, [3][]byte) {
	t.Helper()
	c, d, e := tdFrame(33, 0, []byte{1, 2, 3}), tdFrame(44, 0, nil), tdFrame(45, 0, []byte{9})
	frames := append(append(bytes.Clone(c), d...), e...)
	events := []TreeEventV1{tsCreate(0x33, 0, 0, 148, 14), tsSpend(0x11, 0, 1, 0), tsSpend(0x22, 1, 1, 1), tsCreate(0x44, 0, 1, 162, 11), tsCreate(0x44, 1, 1, 173, 12)}
	op := tsCoveredDelta(t, 6, 0x51, TreeBlockV1{TxCount: 2, EventCount: 5}, events, frames)
	op.Primitives[0].Kind = TreeKindDirectApplyV1
	canonical, owner := tsIndexRows(op.Primitives[0].Block, 6)
	op.Pair.Mutations = []Mutation{canonical, op.Pair.Mutations[0], owner} // rank order
	tsCover(&op, TreeBlockV1{TxCount: 2, EventCount: 5})
	return op, [3][]byte{tdFormed(c, 6, 1), tdFormed(d, 6, 0), tdFormed(e, 6, 0)}
}

func tsProofRows(op TreeOperationV1) [][2][]byte {
	block := op.Primitives[0].Block
	canonical, owner := tsIndexRows(block, 6)
	rows := [][2][]byte{{{0}, tsCounterKey(1)}, {{0}, tsRootKey(1)}, {{2}, canonical.Key}, {{7}, owner.Key}, {{4}, block[:]}, {{5}, tdManifestKey(block)}}
	rows = append(rows, [2][]byte{{5}, tdEntryKey(block, tdTxid(0x11), 1, 0, 0)}, [2][]byte{{5}, tdEntryKey(block, tdTxid(0x22), 1, 1, 1)})
	for _, k := range [][]byte{tdUTXOKey(1, tdTxid(0x11), 0), tdUTXOKey(1, tdTxid(0x22), 1), tdUTXOKey(1, tdTxid(0x33), 0), tdUTXOKey(1, tdTxid(0x44), 0), tdUTXOKey(1, tdTxid(0x44), 1)} {
		rows = append(rows, [2][]byte{{1}, k})
	}
	return rows
}

func tsRowValues(t *testing.T, s *Store, rows [][2][]byte) [][]byte {
	t.Helper()
	values := make([][]byte, len(rows))
	mustEnvironment(t, s.View(func(r *Reader) error {
		for i, row := range rows {
			v, present, err := r.Get(TreeSchemaV1DBIs()[row[0][0]], row[1])
			if err != nil {
				return err
			}
			if present {
				values[i] = bytes.Clone(v)
			}
		}
		return nil
	}))
	return values
}

// P1/P7: one call; every field equals an independent literal and the committed
// rows; a nil Proof commits the same rows.
func TestTreeProofCurrentReportV1(t *testing.T) {
	base := tsProofNew(t)
	op, created := tsProofForward(t)
	var log tsProofLog
	op.Proof = log.proof
	r := tsRun(t, base.s, base.o, TreeOperation, op)
	r.tuple(t, 2, 3, -1)
	mustEnvironment(t, r.err)
	after := tsEnvelope(created[:]...)
	want := TreeDeltaReportV1{
		Current: TreeRoleDeltaV1{Present: true, Generation: 1, BytesBefore: tsEnvelope(base.va, base.vb), CountBefore: 2, BytesAfter: after, CountAfter: 3, IndexAdded: 1},
		Undo:    []TreeUndoChargeV1{{Effect: TreeUndoFamilyWrittenV1, Entries: 2, Bytes: tsEnvelope(base.va, base.vb)}},
	}
	if log.calls != 1 || !reflect.DeepEqual(log.report, want) {
		t.Fatalf("Proof calls%d report %+v want %+v", log.calls, log.report, want)
	}
	if !bytes.Equal(base.parent, tsCounterLiteral(want.Current.BytesBefore, want.Current.CountBefore)) {
		t.Fatal("Before differs from the seeded counter")
	}
	s := tsReopen(t, base.s, base.path)
	tsRead(t, s, TreeSchemaV1DBIs()[0], tsCounterKey(1), tsCounterLiteral(log.report.Current.BytesAfter, log.report.Current.CountAfter))
	block := op.Primitives[0].Block
	tsRead(t, s, TreeSchemaV1DBIs()[5], tdEntryKey(block, tdTxid(0x11), 1, 0, 0), base.va)
	tsRead(t, s, TreeSchemaV1DBIs()[5], tdEntryKey(block, tdTxid(0x22), 1, 1, 1), base.vb)
	withProof := tsRowValues(t, s, tsProofRows(op))
	plain := tsProofNew(t)
	op, _ = tsProofForward(t)
	r = tsRun(t, plain.s, plain.o, TreeOperation, op)
	r.tuple(t, 2, 3, -1)
	mustEnvironment(t, r.err)
	if got := tsRowValues(t, plain.s, tsProofRows(op)); !reflect.DeepEqual(got, withProof) {
		t.Fatal("nil-Proof NEW differs from Proof NEW")
	}
}

// P4: equal events and index, different covenant_data length.
func TestTreeProofBytesAfterV1(t *testing.T) {
	var seen []uint64
	for _, size := range []int{1, 2} {
		s, path, o := tsNew(t)
		tsRoots(t, s, o, 1)
		tsSeedCounter(t, s, o, 1, false, make([]byte, 16))
		frame := tdFrame(71, 0, bytes.Repeat([]byte{3}, size))
		op := tsCoveredDelta(t, 5, 0x52, TreeBlockV1{TxCount: 1, EventCount: 1}, []TreeEventV1{tsCreate(0x11, 0, 0, 148, uint32(len(frame)))}, frame)
		var log tsProofLog
		op.Proof = log.proof
		mustEnvironment(t, tsRun(t, s, o, TreeOperation, op).err)
		got := log.report.Current
		if got.BytesAfter != tsEnvelope(tdFormed(frame, 5, 1)) || got.CountAfter != 1 {
			t.Fatalf("size%d After %d/%d", size, got.BytesAfter, got.CountAfter)
		}
		tsRead(t, tsReopen(t, s, path), TreeSchemaV1DBIs()[0], tsCounterKey(1), tsCounterLiteral(got.BytesAfter, got.CountAfter))
		seen = append(seen, got.BytesAfter)
	}
	if seen[0] == seen[1] {
		t.Fatal("covenant_data length not reported")
	}
}

// P6: an inverse RollbackNew reports the removed index and the family it
// deletes (SourceDelete) or keeps (SourceRetain), sized from ORIGINAL.
func TestTreeProofInverseReportV1(t *testing.T) {
	for _, undo := range []TreeUndoEffectV1{UndoSourceDeleteV1, UndoSourceRetainV1} {
		t.Run(fmt.Sprint(undo), func(t *testing.T) {
			base := tsProofNew(t)
			op, created := tsProofForward(t)
			initialEndpoint := TreeEndpointV1{Kind: 1, Height: 5, BlockHash: tdTxid(0xa5), CumulativeChainwork: [40]byte{39: 5}}
			mustEnvironment(t, tsRun(t, base.s, base.o, TreeOperation, op).err)
			inverse := op
			inverse.Primitives = slices.Clone(op.Primitives)
			p := &inverse.Primitives[0]
			p.Direction, p.Kind, p.Undo, p.Endpoint = TreeInverseV1, TreeKindRollbackNewV1, undo, initialEndpoint
			canonical, owner := tsIndexRows(p.Block, 6)
			canonical.BeforePresent, canonical.AfterKind, canonical.Literal = true, 1, nil
			owner.BeforePresent, owner.AfterKind, owner.Literal = true, 1, nil
			inverse.Pair = TreePairV1{Mutations: []Mutation{canonical, owner}}
			tsCover(&inverse, TreeBlockV1{TxCount: 2, EventCount: 5})
			var log tsProofLog
			inverse.Proof = log.proof
			r := tsRun(t, base.s, base.o, TreeOperation, inverse)
			r.tuple(t, 2, 3, -1)
			mustEnvironment(t, r.err)
			effect := TreeUndoFamilyDeletedV1
			manifest := []byte(nil)
			if undo == UndoSourceRetainV1 {
				effect, manifest = TreeUndoFamilyKeptV1, tdManifest(6, [16]byte{}, 2, 2)
			}
			want := TreeDeltaReportV1{
				Current: TreeRoleDeltaV1{Present: true, Generation: 1, BytesBefore: tsEnvelope(created[:]...), CountBefore: 3, BytesAfter: tsEnvelope(base.va, base.vb), CountAfter: 2, IndexRemoved: 1},
				Undo:    []TreeUndoChargeV1{{Effect: effect, Entries: 2, Bytes: tsEnvelope(base.va, base.vb)}},
			}
			if log.calls != 1 || !reflect.DeepEqual(log.report, want) {
				t.Fatalf("inverse report %+v want %+v", log.report, want)
			}
			s := tsReopen(t, base.s, base.path)
			tsRead(t, s, TreeSchemaV1DBIs()[5], tdManifestKey(p.Block), manifest)
			tsRead(t, s, canonical.DBI, canonical.Key, nil)
		})
	}
}

// P9: a Transient primitive over an ORIGINAL family reports None 0/0 and
// leaves the family unchanged.
func TestTreeProofTransientFamilyV1(t *testing.T) {
	s, path, o := tsNew(t)
	tsRoots(t, s, o, 1)
	tsSeedCounter(t, s, o, 1, false, make([]byte, 16))
	frame := tdFrame(5, 0, nil)
	op := tsCoveredDelta(t, 5, 0x53, TreeBlockV1{TxCount: 1, EventCount: 1}, []TreeEventV1{tsCreate(0x11, 0, 0, 148, 11)}, frame)
	op.Primitives[0].Kind, op.Primitives[0].Undo = TreeKindDirectApplyV1, UndoTransientV1
	block := op.Primitives[0].Block
	manifest := tdManifest(5, [16]byte{}, 1, 0)
	seed := TreeOperationV1{Pair: TreePairV1{Mutations: []Mutation{{DBI: TreeSchemaV1DBIs()[5], Key: tdManifestKey(block), AfterKind: 2, Literal: manifest}}}}
	mustEnvironment(t, tsRun(t, s, o, TreeOperation, seed).err)
	var log tsProofLog
	op.Proof = log.proof
	r := tsRun(t, s, o, TreeOperation, op)
	r.tuple(t, 2, 3, -1)
	mustEnvironment(t, r.err)
	if log.calls != 1 || len(log.report.Undo) != 1 || log.report.Undo[0] != (TreeUndoChargeV1{}) {
		t.Fatalf("Transient undo record %+v", log.report.Undo)
	}
	tsRead(t, tsReopen(t, s, path), TreeSchemaV1DBIs()[5], tdManifestKey(block), manifest)
}

// N1: the Proof error is returned unchanged, consumes the Store and writes nothing.
func TestTreeProofRefusalV1(t *testing.T) {
	base := tsProofNew(t)
	op, _ := tsProofForward(t)
	rows := tsProofRows(op)
	original := tsRowValues(t, base.s, rows)
	sentinel := errors.New("proof refused")
	log := tsProofLog{err: sentinel}
	op.Proof = log.proof
	r := tsRun(t, base.s, base.o, TreeOperation, op)
	r.tuple(t, 1, 1, -1)
	if any(r.err) != any(sentinel) || log.calls != 1 {
		t.Fatalf("Proof error %v calls%d", r.err, log.calls)
	}
	tsConsumed(t, base.s, base.o, 1, sentinel)
	if got := tsRowValues(t, tsReopen(t, base.s, base.path), rows); !reflect.DeepEqual(got, original) {
		t.Fatal("Proof refusal wrote")
	}
}

// H2: a malformed counter refuses before Proof.
func TestTreeProofCounterIntegrityV1(t *testing.T) {
	s, _, o := tsNew(t)
	tsRoots(t, s, o, 1)
	tsSeedCounter(t, s, o, 1, false, tsCounterLiteral(1<<59, 1))
	op := tsCoveredDelta(t, 1, 0x54, TreeBlockV1{TxCount: 1}, nil, nil)
	var log tsProofLog
	op.Proof = log.proof
	r := tsRun(t, s, o, TreeOperation, op)
	r.tuple(t, 1, 1, 0)
	treeNativeIntegrity(t, r.err, "update", nil)
	if log.calls != 0 {
		t.Fatal("Proof called after counter refusal")
	}
}

// tsSlot is a representation-valid header slot distinct from tsEntry's header.
func tsSlot(t *testing.T) *TreeHeaderSlotV1 {
	slot := &TreeHeaderSlotV1{}
	copy(slot.Header[:], initial148NativeLiteral(t))
	slot.Header[141] ^= 0x40
	slot.Hash = sha3.Sum256(slot.Header[:])
	return slot
}

// tsSlotShape is a covered CURRENT whose Source returns marker, a counting
// Proof and a valid slot, with aux extra staged targets after the body.
func tsSlotShape(t *testing.T, calls, proofs *int, marker error, aux int) TreeOperationV1 {
	op := tsProofShape(t, calls, marker)
	op.Proof = func(*TreeDeltaReportV1) error { *proofs++; return nil }
	op.HeaderSlot = tsSlot(t)
	for n := 1; n <= aux; n++ {
		op.Pair.Mutations = append(op.Pair.Mutations, tsTarget(uint64(n)))
	}
	return op
}

func tsSlotConsulted(op *TreeOperationV1, rows int) {
	for n := 1; n <= rows; n++ {
		target := tsTarget(uint64(n))
		op.Pair.Consulted = append(op.Pair.Consulted, ConsultedRow{target.DBI, target.Key})
	}
}

func tsSlotBadHash(_ *testing.T, op *TreeOperationV1)   { op.HeaderSlot.Hash[0] ^= 1 }
func tsSlotBadHeader(_ *testing.T, op *TreeOperationV1) { op.HeaderSlot.Header[0] ^= 1 }

// tsSlotAtCap requires a Pair of exactly 16,384 mutations, the aux cap the slot would exceed.
func tsSlotAtCap(t *testing.T, op *TreeOperationV1) {
	if len(op.Pair.Mutations) != 16_384 {
		t.Fatalf("aux mutations%d", len(op.Pair.Mutations))
	}
}

// tsSlotNeighbors are two valid headers-v1 rows whose keys sort below and above the slot hash.
func tsSlotNeighbors(t *testing.T, slot *TreeHeaderSlotV1) (lo, hi Mutation) {
	for v := 0; v < 256 && (lo.Key == nil || hi.Key == nil); v++ {
		header := slot.Header
		header[143] = byte(v)
		hash := sha3.Sum256(header[:])
		m := Mutation{DBI: TreeSchemaV1DBIs()[3], Key: hash[:], AfterKind: 2, Literal: header[:]}
		switch c := bytes.Compare(hash[:], slot.Hash[:]); {
		case c < 0 && lo.Key == nil:
			lo = m
		case c > 0 && hi.Key == nil:
			hi = m
		}
	}
	if lo.Key == nil || hi.Key == nil {
		t.Fatal("no neighbor headers")
	}
	return lo, hi
}

// tsSlotPairOverlap places the slot's row between two other headers-v1 targets.
func tsSlotPairOverlap(t *testing.T, op *TreeOperationV1) {
	lo, hi := tsSlotNeighbors(t, op.HeaderSlot)
	m := Mutation{DBI: TreeSchemaV1DBIs()[3], Key: bytes.Clone(op.HeaderSlot.Hash[:]), AfterKind: 2, Literal: bytes.Clone(op.HeaderSlot.Header[:])}
	op.Pair.Mutations = append([]Mutation{lo, m, hi}, op.Pair.Mutations...)
}

// tsSlotConsultedOverlap places the slot's row between two other Consulted rows.
func tsSlotConsultedOverlap(t *testing.T, op *TreeOperationV1) {
	lo, hi := tsSlotNeighbors(t, op.HeaderSlot)
	dbi := TreeSchemaV1DBIs()[3]
	op.Pair.Consulted = []ConsultedRow{{dbi, lo.Key}, {dbi, bytes.Clone(op.HeaderSlot.Hash[:])}, {dbi, hi.Key}}
}

// N3: each slot admission refusal returns "invalid Update Batch" with zero
// Proof and zero Source calls; with HeaderSlot nil the same Pair and Consulted
// rows keep their pre-change result.
func TestTreeHeaderSlotAdmissionV1(t *testing.T) {
	rows := []struct {
		name string
		aux  int
		edit func(*testing.T, *TreeOperationV1)
	}{
		{"proof-nil", 0, func(_ *testing.T, op *TreeOperationV1) { op.Proof = nil }},
		{"hash", 0, tsSlotBadHash},
		{"header", 0, tsSlotBadHeader},
		{"pair-overlap", 0, tsSlotPairOverlap},
		{"consulted-overlap", 0, tsSlotConsultedOverlap},
		{"proof-nil-aux-cap", 16_383, func(t *testing.T, op *TreeOperationV1) {
			op.Proof = nil
			tsSlotAtCap(t, op)
		}},
		// Each later check precedes the slot caps: the slot would also exceed the aux cap.
		{"hash-aux-cap", 16_383, func(t *testing.T, op *TreeOperationV1) { tsSlotBadHash(t, op); tsSlotAtCap(t, op) }},
		{"header-aux-cap", 16_383, func(t *testing.T, op *TreeOperationV1) { tsSlotBadHeader(t, op); tsSlotAtCap(t, op) }},
		{"pair-overlap-aux-cap", 16_380, func(t *testing.T, op *TreeOperationV1) { tsSlotPairOverlap(t, op); tsSlotAtCap(t, op) }},
		{"consulted-overlap-aux-cap", 16_383, func(t *testing.T, op *TreeOperationV1) { tsSlotConsultedOverlap(t, op); tsSlotAtCap(t, op) }},
	}
	for _, row := range rows {
		aux := row.aux
		t.Run(row.name, func(t *testing.T) {
			calls, proofs, marker := 0, 0, errors.New("source reached")
			tsRejected(t, TreeOperation, func(t *testing.T) TreeOperationV1 {
				op := tsSlotShape(t, &calls, &proofs, marker, aux)
				row.edit(t, &op)
				return op
			}, false)
			if calls != 0 || proofs != 0 {
				t.Fatalf("slot admission reached Source%d Proof%d", calls, proofs)
			}
			s, _, o := tsNew(t)
			op := tsSlotShape(t, &calls, &proofs, marker, aux)
			row.edit(t, &op)
			op.HeaderSlot = nil
			r := tsRun(t, s, o, TreeOperation, op)
			r.tuple(t, 1, 1, 0)
			if any(r.err) != any(marker) || calls != 1 || proofs != 0 {
				t.Fatalf("HeaderSlot-nil shape changed %v calls%d proofs%d", r.err, calls, proofs)
			}
		})
	}
}

// L2/O1: the ENTRY inventory row precedes an invalid slot, an existing
// Consulted-row or Pair cap overflow precedes a Proof-nil slot, and the
// account-ceiling, primitive, Proof-shape and Pair-relation rows precede a
// slot over the aux cap.
func TestTreeHeaderSlotAdmitOrderV1(t *testing.T) {
	t.Run("entry-inventory", func(t *testing.T) {
		s, _, o := tsNew(t)
		calls, proofs := 0, 0
		op := tsSlotShape(t, &calls, &proofs, nil, 0)
		op.Pair.EntryInventory = &EntryInventoryV1{}
		tsSlotBadHash(t, &op)
		r := tsRun(t, s, o, TreeOperation, op)
		r.tuple(t, 1, 1, -1)
		eiInput(t, r.err)
		if calls != 0 || proofs != 0 {
			t.Fatalf("reached Source%d Proof%d", calls, proofs)
		}
	})
	// The Proof-shape row and the Pair-relation row each precede a slot that
	// would exceed the aux cap.
	t.Run("proof-shape", func(t *testing.T) {
		s, _, o := tsNew(t)
		calls, proofs := 0, 0
		op := tsSlotShape(t, &calls, &proofs, nil, 16_383)
		op.Primitives[0].Coverage = nil
		r := tsRun(t, s, o, TreeOperation, op)
		tsRefusal(t, r, false)
		if calls != 0 || proofs != 0 {
			t.Fatalf("reached Source%d Proof%d", calls, proofs)
		}
	})
	// The account-ceiling and primitive admission rows precede the same slot.
	for _, row := range []struct {
		name string
		kind OperationKind
		edit func(*TreeOperationV1)
	}{
		{"ceiling", LaneOperation, func(*TreeOperationV1) {}},
		{"primitive", TreeOperation, func(op *TreeOperationV1) { op.Primitives[0].Source = nil }},
	} {
		t.Run(row.name, func(t *testing.T) {
			s, _, o := tsNew(t)
			calls, proofs := 0, 0
			op := tsSlotShape(t, &calls, &proofs, nil, 16_383)
			row.edit(&op)
			r := tsRun(t, s, o, row.kind, op)
			tsRefusal(t, r, false)
			if calls != 0 || proofs != 0 {
				t.Fatalf("reached Source%d Proof%d", calls, proofs)
			}
		})
	}
	t.Run("relations", func(t *testing.T) {
		s, _, o := tsNew(t)
		calls, proofs := 0, 0
		op := tsSlotShape(t, &calls, &proofs, nil, 16_383)
		target := tsTarget(1)
		op.Pair.Consulted = []ConsultedRow{{target.DBI, target.Key}}
		r := tsRun(t, s, o, TreeOperation, op)
		tsRefusal(t, r, false)
		if calls != 0 || proofs != 0 {
			t.Fatalf("reached Source%d Proof%d", calls, proofs)
		}
	})
	t.Run("consulted-cap", func(t *testing.T) {
		s, _, o := tsNew(t)
		calls, proofs := 0, 0
		op := tsSlotShape(t, &calls, &proofs, nil, 0)
		tsSlotConsulted(&op, 16_385)
		op.Proof = nil
		r := tsRun(t, s, o, TreeOperation, op)
		tsRefusal(t, r, true)
		if calls != 0 || proofs != 0 {
			t.Fatalf("reached Source%d Proof%d", calls, proofs)
		}
	})
	t.Run("pair-cap", func(t *testing.T) {
		s, _, o := tsNew(t)
		calls, proofs := 0, 0
		op := tsSlotShape(t, &calls, &proofs, nil, 16_384)
		op.Proof = nil
		r := tsRun(t, s, o, TreeOperation, op)
		tsRefusal(t, r, true)
		if calls != 0 || proofs != 0 {
			t.Fatalf("reached Source%d Proof%d", calls, proofs)
		}
	})
}

// N5: the slot counts as one more aux mutation and one more Consulted row.
func TestTreeHeaderSlotCapsV1(t *testing.T) {
	for _, row := range []struct {
		name           string
		aux, consulted int
		bound          bool
	}{
		{"aux-16384", 16_383, 0, true},
		{"aux-16383", 16_382, 0, false},
		{"consulted-16384", 0, 16_384, true},
		{"consulted-16383", 0, 16_383, false},
		{"literal-155659728", -1, 0, true},
		{"literal-155659727", -2, 0, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			s, _, o := tsNew(t)
			calls, proofs, marker := 0, 0, errors.New("source reached")
			op := tsSlotShape(t, &calls, &proofs, marker, max(row.aux, 0))
			tsSlotConsulted(&op, row.consulted)
			if row.aux < 0 {
				// -1: the slot's 148 literal bytes exceed maxUpdateLiterals by one;
				// -2: they reach it exactly.
				tsSlotLiterals(t, &op, maxUpdateLiterals-148+uint64(2+row.aux))
			}
			r := tsRun(t, s, o, TreeOperation, op)
			if row.bound {
				tsRefusal(t, r, true)
				if calls != 0 || proofs != 0 || s.state != storeOPEN {
					t.Fatalf("slot cap reached Source%d Proof%d state %s", calls, proofs, s.state)
				}
				tsFollowing(t, s, o)
				return
			}
			r.tuple(t, 1, 1, 0)
			if any(r.err) != any(marker) || calls != 1 || proofs != 0 {
				t.Fatalf("slot under cap refused %v calls%d proofs%d", r.err, calls, proofs)
			}
		})
	}
}

// tsSlotLiterals raises op's Pair literal bytes to exactly total with
// rank-4 block rows of at most Initial148MaxBlockBytes, kept in (rank, key)
// order; a handful of rows leaves the aux count far below its cap.
func tsSlotLiterals(t *testing.T, op *TreeOperationV1, total uint64) {
	t.Helper()
	var have uint64
	for _, m := range op.Pair.Mutations {
		have += uint64(len(m.Literal))
	}
	for n := byte(0); have < total; n++ {
		size := min(total-have, Initial148MaxBlockBytes)
		if size < Initial148HeaderBytes {
			t.Fatal("literal remainder below one header")
		}
		value := make([]byte, size)
		value[0] = n
		hash := sha3.Sum256(value[:Initial148HeaderBytes])
		op.Pair.Mutations = append(op.Pair.Mutations, Mutation{DBI: TreeSchemaV1DBIs()[4], Key: hash[:], AfterKind: AfterLiteral, Literal: value})
		have += size
	}
	slices.SortStableFunc(op.Pair.Mutations, func(a, b Mutation) int {
		return treeRowCmpV1(a.DBI.Rank, a.Key, treeRowKeyV1{rank: b.DBI.Rank, key: b.Key})
	})
}

// P3/N4: HeaderSlot nil keeps the step-5 amount; a slot adds one owned
// mutation (128) with its 32-byte key and 148-byte literal and one owned
// Consulted row (48) with its 32-byte key; one byte short refuses at step 5.
func TestTreeHeaderSlotChargeV1(t *testing.T) {
	calls, proofs := 0, 0
	op := tsSlotShape(t, &calls, &proofs, nil, 0)
	body := op.Pair.Mutations[0]
	want := uint64(len(body.Key)+len(body.Literal)+128) + 152 + 24
	op.HeaderSlot = nil
	if got := treeStepFiveBytesV1(op); got != want {
		t.Fatalf("HeaderSlot-nil step-5 charge%d want%d", got, want)
	}
	op.HeaderSlot = tsSlot(t)
	want += 128 + 32 + 148 + 48 + 32
	if got := treeStepFiveBytesV1(op); got != want {
		t.Fatalf("slot step-5 charge%d want%d", got, want)
	}
	for _, short := range []uint64{1, 0} {
		t.Run(fmt.Sprint(short), func(t *testing.T) {
			s, _, o := tsNew(t)
			sources, proofs, marker := 0, 0, errors.New("source reached")
			op := tsSlotShape(t, &sources, &proofs, marker, 0)
			filler := TreeLaneMaxBytes - want + short
			var r tsResult
			mustEnvironment(t, o.WithOperation(TreeOperation, func(a *OperationAccount) error {
				return a.WithReservation(filler, func() error {
					r = tsInvoke(s, a, func(*Reader) (TreeOperationV1, error) { return op, nil })
					return nil
				})
			}))
			if any(r.err) != any(errOperationReservationCapacity) || sources != 0 || proofs != 0 || reservationLive(o) != 0 {
				t.Fatalf("charge refusal %v sources%d proofs%d live%d", r.err, sources, proofs, reservationLive(o))
			}
			if short == 1 {
				r.tuple(t, 1, 1, -1)
				if s.state != storeOPEN {
					t.Fatal("step-5 refusal consumed Store")
				}
				tsFollowing(t, s, o)
				return
			}
			// Passing step 5 leaves no headroom for the native Pair preflight window.
			r.tuple(t, 1, 1, -1)
			tsConsumed(t, s, o, 1, r.err)
		})
	}
}

// The step-5 copy owns the slot and spare Pair/Consulted capacity for it; a
// later change to the caller's slot does not reach the owned copy.
func TestTreeHeaderSlotOwnedCopyV1(t *testing.T) {
	calls, proofs := 0, 0
	op := tsSlotShape(t, &calls, &proofs, nil, 1)
	tsSlotConsulted(&op, 1)
	op.Pair.Consulted[0].Key = tsTarget(2).Key
	want := append(bytes.Clone(op.HeaderSlot.Hash[:]), op.HeaderSlot.Header[:]...)
	plan := treeOwnPlanV1(op)
	op.HeaderSlot.Hash[0] ^= 1
	op.HeaderSlot.Header[0] ^= 1
	if !bytes.Equal(plan.slot, want) || len(plan.slot) != 180 || cap(plan.slot) != 180 {
		t.Fatal("owned slot differs from the step-5 copy")
	}
	if len(plan.pair) != 2 || cap(plan.pair) != 3 || len(plan.consulted) != 1 || cap(plan.consulted) != 2 {
		t.Fatal("owned Pair arrays lack exactly one slot entry of capacity")
	}
	op.HeaderSlot = nil
	plan = treeOwnPlanV1(op)
	if plan.slot != nil || cap(plan.pair) != 2 || cap(plan.consulted) != 1 {
		t.Fatal("HeaderSlot-nil plan changed")
	}
}

// The resolved slot joins the owned Pair and Consulted arrays in (rank, key)
// order inside the spare capacity.
func TestTreeHeaderSlotJoinOrderV1(t *testing.T) {
	m := func(rank uint8, key byte) ownedMutation {
		return ownedMutation{dbi: TreeSchemaV1DBIs()[rank], key: []byte{key}}
	}
	pair := append(make([]ownedMutation, 0, 4), m(1, 1), m(5, 2), m(5, 3))
	backing := &pair[0]
	pair = treeSlotInsertV1(pair, m(3, 9))
	got := []uint8{pair[0].dbi.Rank, pair[1].dbi.Rank, pair[2].dbi.Rank, pair[3].dbi.Rank}
	if !slices.Equal(got, []uint8{1, 3, 5, 5}) || pair[2].key[0] != 2 || &pair[0] != backing {
		t.Fatalf("slot Pair position %v", got)
	}
	c := func(rank uint8, key byte) ownedConsulted {
		return ownedConsulted{dbi: TreeSchemaV1DBIs()[rank], key: []byte{key}}
	}
	// Rank-3 neighbors below and above the slot key: the position is decided by
	// key, not by rank alone.
	ranked := append(make([]ownedMutation, 0, 5), m(1, 1), m(3, 5), m(3, 12), m(5, 2))
	ranked = treeSlotInsertV1(ranked, m(3, 9))
	keys := []byte{ranked[0].key[0], ranked[1].key[0], ranked[2].key[0], ranked[3].key[0], ranked[4].key[0]}
	if !slices.Equal(keys, []byte{1, 5, 9, 12, 2}) || ranked[2].dbi.Rank != 3 {
		t.Fatalf("slot Pair position among rank-3 neighbors %v", keys)
	}
	// Rank-3 Consulted neighbors below and above the slot key.
	consulted := append(make([]ownedConsulted, 0, 4), c(0, 1), c(3, 5), c(3, 10))
	consulted = treeSlotConsultedV1(consulted, c(3, 9))
	if consulted[1].key[0] != 5 || consulted[2].key[0] != 9 || consulted[3].key[0] != 10 || cap(consulted) != 4 {
		t.Fatal("slot Consulted position")
	}
}

// Both joins stay inside the spare capacity of the step-5 owned plan: zero
// allocations for the absent insert into Pair and for the identical-row
// insert into Consulted.
func TestTreeHeaderSlotJoinAllocsV1(t *testing.T) {
	calls, proofs := 0, 0
	op := tsSlotShape(t, &calls, &proofs, nil, 1)
	tsSlotConsulted(&op, 1)
	plan := treeOwnPlanV1(op)
	pairs, rows := len(plan.pair), len(plan.consulted)
	m := ownedMutation{dbi: TreeSchemaV1DBIs()[3], key: plan.slot[:32:32], after: AfterLiteral, literal: plan.slot[32:]}
	row := ownedConsulted{dbi: TreeSchemaV1DBIs()[3], key: plan.slot[:32:32]}
	// Each join appends into the spare capacity of plan's backing array and
	// shifts elements inside it, so that backing's contents change; the grown
	// slice is never assigned back to plan.pair or plan.consulted, so their
	// lengths stay fixed and every run appends within the same spare capacity.
	// The test reads only the allocation count and the result length.
	var pairOut []ownedMutation
	var rowsOut []ownedConsulted
	if n := testing.AllocsPerRun(10, func() { pairOut = treeSlotInsertV1(plan.pair, m) }); n != 0 || len(pairOut) != pairs+1 {
		t.Fatalf("Pair join allocations %v", n)
	}
	if n := testing.AllocsPerRun(10, func() { rowsOut = treeSlotConsultedV1(plan.consulted, row) }); n != 0 || len(rowsOut) != rows+1 {
		t.Fatalf("Consulted join allocations %v", n)
	}
}

// tbOperationV1 supplies the exact admitted ordinary shape, independently of
// the classifier. The small body is a codec fixture, not a valid-chain proof.
func tbOperationV1(t *testing.T, source TreeSourceV1) TreeOperationV1 {
	t.Helper()
	op := tsOperation(t, source)
	p := &op.Primitives[0]
	p.Kind, p.Undo = TreeKindDirectApplyV1, UndoTransientV1
	k, err := HeightKey(p.Generation, p.Height)
	mustEnvironment(t, err)
	owner, err := CanonicalOwnerKey(p.Generation, p.Block)
	mustEnvironment(t, err)
	op.Pair.Mutations = append(op.Pair.Mutations,
		Mutation{DBI: schemaDBIs[2], Key: k, AfterKind: AfterLiteral, Literal: ChainValue(p.Block, [32]byte{}, p.Endpoint.CumulativeChainwork)},
		Mutation{DBI: schemaDBIs[7], Key: owner, AfterKind: AfterLiteral, Literal: CanonicalOwnerValue(p.Height)})
	slices.SortFunc(op.Pair.Mutations, func(a, b Mutation) int { return treeMutationCmpV1(a, treeRowKeyV1{rank: b.DBI.Rank, key: b.Key}) })
	tsCover(&op, TreeBlockV1{TxCount: 1, EventCount: 1})
	return op
}

// TestTreeBoundedProfileV1 pins the selector's finite boundaries after public
// admission. Its distinct risk is accidentally selecting a legal P fallback.
func TestTreeBoundedProfileV1(t *testing.T) {
	source := tsSource(func(TreePositionV1, *Reader, *TreeDeltaSinkV1) error { return nil })
	rows := []struct {
		name     string
		edit     func(*TreeOperationV1)
		selected bool
	}{
		{"ordinary", func(*TreeOperationV1) {}, true},
		{"index-before-present", func(o *TreeOperationV1) {
			o.Pair.Mutations[0].BeforePresent = true
			o.Pair.Mutations[2].BeforePresent = true
		}, true},
		{"optional-header", func(o *TreeOperationV1) {
			p := &o.Primitives[0]
			o.Pair.Mutations = append(o.Pair.Mutations, Mutation{DBI: schemaDBIs[3], Key: p.Block[:], AfterKind: AfterLiteral, Literal: o.Pair.Mutations[1].Literal[:148]})
		}, true},
		{"optional-header-other-block", func(o *TreeOperationV1) {
			header := bytes.Clone(o.Pair.Mutations[1].Literal[:148])
			header[143] ^= 1
			key := sha3.Sum256(header)
			if key == o.Primitives[0].Block {
				t.Error("independent header key matches primitive block")
			}
			o.Pair.Mutations = append(o.Pair.Mutations, Mutation{DBI: schemaDBIs[3], Key: key[:], AfterKind: AfterLiteral, Literal: header})
			slices.SortFunc(o.Pair.Mutations, func(a, b Mutation) int { return treeMutationCmpV1(a, treeRowKeyV1{rank: b.DBI.Rank, key: b.Key}) })
		}, false},
		{"zero-primitives", func(o *TreeOperationV1) { o.Primitives = nil }, false},
		{"two-primitives", func(o *TreeOperationV1) { o.Primitives = append(o.Primitives, o.Primitives[0]) }, false},
		{"connect", func(o *TreeOperationV1) { o.Primitives[0].Kind = TreeKindConnectV1 }, false},
		{"first-genesis", func(o *TreeOperationV1) { o.Primitives[0].Kind = TreeKindFirstGenesisV1 }, false},
		{"inverse", func(o *TreeOperationV1) {
			o.Primitives[0].Direction = TreeInverseV1
			o.Primitives[0].Kind = TreeKindDisconnectV1
		}, false},
		{"undo-write", func(o *TreeOperationV1) { o.Primitives[0].Undo = UndoWriteOrReuseV1 }, false},
		{"nil-coverage", func(o *TreeOperationV1) { o.Primitives[0].Coverage = nil }, false},
		{"header116", func(o *TreeOperationV1) { o.Primitives[0].Coverage.HeaderBytes = 116 }, false},
		{"body2", func(o *TreeOperationV1) { o.Primitives[0].Coverage.BodyKind = 2 }, false},
		{"body3", func(o *TreeOperationV1) { tsHeldV1(o) }, false},
		{"proof", func(o *TreeOperationV1) { o.Proof = func(*TreeDeltaReportV1) error { return nil } }, false},
		{"slot", func(o *TreeOperationV1) { o.HeaderSlot = &TreeHeaderSlotV1{} }, false},
		{"context", func(o *TreeOperationV1) { o.Pair.ContextConsulted = &CanonicalContextWindowV1{Count: 1} }, false},
		{"consulted", func(o *TreeOperationV1) { o.Pair.Consulted = []ConsultedRow{{DBI: schemaDBIs[0], Key: []byte{2}}} }, false},
		{"prepaid", func(o *TreeOperationV1) { o.Pair.PrepaidReadBytes = 1 }, false},
		{"missing-index", func(o *TreeOperationV1) { o.Pair.Mutations = o.Pair.Mutations[1:] }, false},
		{"missing-owner", func(o *TreeOperationV1) { o.Pair.Mutations = o.Pair.Mutations[:2] }, false},
		{"missing-body", func(o *TreeOperationV1) { o.Pair.Mutations = append(o.Pair.Mutations[:1], o.Pair.Mutations[2]) }, false},
		{"extra-row", func(o *TreeOperationV1) { o.Pair.Mutations = append(o.Pair.Mutations, tsTarget(91)) }, false},
		{"index-generation", func(o *TreeOperationV1) { o.Pair.Mutations[0].Key[7]++ }, false},
		{"index-height", func(o *TreeOperationV1) { o.Pair.Mutations[0].Key[15]++ }, false},
		{"index-block", func(o *TreeOperationV1) { o.Pair.Mutations[0].Literal[0]++ }, false},
		{"index-chainwork", func(o *TreeOperationV1) { o.Pair.Mutations[0].Literal[103]++ }, false},
		{"owner-generation", func(o *TreeOperationV1) { o.Pair.Mutations[2].Key[7]++ }, false},
		{"owner-block", func(o *TreeOperationV1) { o.Pair.Mutations[2].Key[8]++ }, false},
		{"owner-height", func(o *TreeOperationV1) { o.Pair.Mutations[2].Literal[7]++ }, false},
		{"body-block", func(o *TreeOperationV1) { o.Pair.Mutations[1].Key = bytes.Repeat([]byte{0x31}, 32) }, false},
		{"body-length", func(o *TreeOperationV1) {
			o.Pair.Mutations[1].Literal = append(bytes.Clone(o.Pair.Mutations[1].Literal), 0)
		}, false},
		{"index-key-width", func(o *TreeOperationV1) { o.Pair.Mutations[0].Key = o.Pair.Mutations[0].Key[:15] }, false},
		{"index-value-width", func(o *TreeOperationV1) { o.Pair.Mutations[0].Literal = o.Pair.Mutations[0].Literal[:103] }, false},
		{"owner-key-width", func(o *TreeOperationV1) { o.Pair.Mutations[2].Key = o.Pair.Mutations[2].Key[:39] }, false},
		{"owner-value-width", func(o *TreeOperationV1) { o.Pair.Mutations[2].Literal = o.Pair.Mutations[2].Literal[:7] }, false},
		{"after-absent", func(o *TreeOperationV1) {
			o.Pair.Mutations[0].AfterKind = AfterAbsent
			o.Pair.Mutations[0].Literal = nil
		}, false},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			op := tbOperationV1(t, source)
			row.edit(&op)
			plan := treeOwnPlanV1(op)
			if selected := treeBoundedPlanV1(&plan); selected != row.selected {
				t.Fatalf("selected=%v want=%v", selected, row.selected)
			}
		})
	}
	for kind := TreePrimitiveKindV1(0); kind <= 10; kind++ {
		op := tbOperationV1(t, source)
		op.Primitives[0].Kind = kind
		plan := treeOwnPlanV1(op)
		if treeBoundedPlanV1(&plan) != (kind == 1 || kind == 3) {
			t.Fatal("selected Kind closed domain", kind)
		}
	}
	for undo := TreeUndoEffectV1(0); undo <= 7; undo++ {
		op := tbOperationV1(t, source)
		op.Primitives[0].Undo = undo
		plan := treeOwnPlanV1(op)
		if treeBoundedPlanV1(&plan) != (undo == 2) {
			t.Fatal("selected Undo closed domain", undo)
		}
	}
	for direction := TreeDirectionV1(0); direction <= 3; direction++ {
		op := tbOperationV1(t, source)
		op.Primitives[0].Direction = direction
		plan := treeOwnPlanV1(op)
		if treeBoundedPlanV1(&plan) != (direction == 1) {
			t.Fatal("selected Direction closed domain", direction)
		}
	}
	op := tbOperationV1(t, source)
	plan := treeOwnPlanV1(op)
	plan.inventory = &entryInventoryStateV1{}
	if treeBoundedPlanV1(&plan) {
		t.Fatal("ENTRY ownership selected")
	}
}

// TestTreeBoundedFundingV1 connects the zero-P owner to an actual classified
// public operation. Literal peak is Q743+Sr131192+2*Br288544 = 709023.
func TestTreeBoundedFundingV1(t *testing.T) {
	for _, short := range []uint64{0, 1} {
		s, path, owner := tsNew(t)
		tsRoots(t, s, owner, 1)
		tsSeedCounter(t, s, owner, 1, false, make([]byte, 16))
		calls := [3]int{}
		meta := TreeBlockV1{TxCount: 1, EventCount: 1}
		source := tsSource(func(pos TreePositionV1, _ *Reader, sink *TreeDeltaSinkV1) error {
			calls[pos]++
			if err := sink.BeginV1(meta); err != nil {
				return err
			}
			return sink.EventV1(tsCreate(0x31, 0, 0, 148, 11))
		})
		op := tbOperationV1(t, source)
		var result tsResult
		accountRun(t, "selected exact peak", owner, TreeOperation, func(a *OperationAccount) {
			mustEnvironment(t, a.WithReservation(402653184-709023+short, func() error {
				before := reservationLive(owner)
				result = tsInvoke(s, a, func(*Reader) (TreeOperationV1, error) { return op, nil })
				if reservationLive(owner) != before {
					t.Fatal("selected public engine cleanup")
				}
				return nil
			}))
		})
		if short == 0 {
			result.tuple(t, 2, 3, -1)
			mustEnvironment(t, result.err)
		} else {
			result.tuple(t, 1, 2, -1)
			if any(result.err) != any(errOperationReservationCapacity) {
				t.Fatal("selected writer one byte short", result.err)
			}
			tsConsumed(t, s, owner, 1, result.err)
		}
		if calls != [3]int{0, 1, 0} || reservationLive(owner) != 0 {
			t.Fatal("selected Source/account", calls)
		}
		s = tsReopen(t, s, path)
		want := []byte(nil)
		if short == 0 {
			want = tdFormed(op.Pair.Mutations[1].Literal[148:], 5, 1)
		}
		tsRead(t, s, schemaDBIs[1], tdUTXOKey(1, tdTxid(0x31), 0), want)
		tsFollowing(t, s, owner)
	}
}

// trOperationV1 extends the existing independent native codec fixture with a
// same-block LAG role; both coverages borrow exactly one original body backing.
func trOperationV1(t *testing.T, source TreeSourceV1, roles int) TreeOperationV1 {
	t.Helper()
	op := tbOperationV1(t, source)
	op.Primitives[0].Kind = TreeKindReplayNextV1
	if roles == 1 {
		return op
	}
	p := op.Primitives[0]
	p.Kind, p.Generation = TreeKindLagForwardV1, 2
	c := *p.Coverage
	c.Generation = 2
	p.Coverage = &c
	op.Primitives = append(op.Primitives, p)
	k, err := HeightKey(2, p.Height)
	mustEnvironment(t, err)
	owner, err := CanonicalOwnerKey(2, p.Block)
	mustEnvironment(t, err)
	op.Pair.Mutations = append(op.Pair.Mutations,
		Mutation{DBI: schemaDBIs[2], Key: k, AfterKind: AfterLiteral, Literal: ChainValue(p.Block, [32]byte{}, p.Endpoint.CumulativeChainwork)},
		Mutation{DBI: schemaDBIs[7], Key: owner, AfterKind: AfterLiteral, Literal: CanonicalOwnerValue(p.Height)})
	slices.SortFunc(op.Pair.Mutations, func(a, b Mutation) int { return treeMutationCmpV1(a, treeRowKeyV1{rank: b.DBI.Rank, key: b.Key}) })
	return op
}

// trBodyV1 changes only the codec fixture's admitted body ownership recipe.
func trBodyV1(op *TreeOperationV1, kind uint8, deleteBody bool) []byte {
	var body []byte
	rows := op.Pair.Mutations[:0]
	for _, m := range op.Pair.Mutations {
		if m.DBI.Rank != 4 {
			rows = append(rows, m)
			continue
		}
		body = m.Literal
		if kind == 1 {
			rows = append(rows, m)
		}
		if kind == 2 && deleteBody {
			m.BeforePresent, m.AfterKind, m.Literal = true, AfterAbsent, nil
			rows = append(rows, m)
		}
	}
	op.Pair.Mutations = rows
	for i := range op.Primitives {
		op.Primitives[i].Coverage.BodyKind = kind
		op.Primitives[i].Coverage.CurrentBody = body
		if kind == 2 {
			op.Primitives[i].Coverage.CurrentBody = nil
		}
	}
	return body
}

// The private selector is an independent resource capability contract: these
// legal excluded profiles must keep their existing full-projection fallback.
func TestTreeReplayBoundedProfileV1(t *testing.T) {
	source := tsSource(func(TreePositionV1, *Reader, *TreeDeltaSinkV1) error { return nil })
	t.Run("inventory", func(t *testing.T) {
		op := trOperationV1(t, source, 2)
		plan := treeOwnPlanV1(op)
		plan.inventory = &entryInventoryStateV1{}
		if treeBoundedPlanV1(&plan) {
			t.Fatal("replay inventory ownership selected")
		}
	})
	for _, roles := range []int{1, 2} {
		for _, kind := range []uint8{1, 2, 3} {
			for _, undo := range []TreeUndoEffectV1{1, 2, 3, 4} {
				op := trOperationV1(t, source, roles)
				trBodyV1(&op, kind, false)
				op.Primitives[0].Undo = undo
				plan := treeOwnPlanV1(op)
				if !treeBoundedPlanV1(&plan) {
					t.Fatalf("excluded admitted replay roles%d/body%d/undo%d", roles, kind, undo)
				}
			}
		}
	}
	rows := []struct {
		name string
		edit func(*TreeOperationV1)
	}{
		{"proof", func(o *TreeOperationV1) { o.Proof = func(*TreeDeltaReportV1) error { return nil } }},
		{"slot", func(o *TreeOperationV1) { o.HeaderSlot = &TreeHeaderSlotV1{} }},
		{"prepaid", func(o *TreeOperationV1) { o.Pair.PrepaidReadBytes = 1 }},
		{"rank8-consulted", func(o *TreeOperationV1) {
			o.Pair.Consulted = []ConsultedRow{{DBI: TreeSchemaV1DBIs()[8], Key: make([]byte, 46)}}
		}},
		{"undo-consulted", func(o *TreeOperationV1) {
			o.Pair.Consulted = []ConsultedRow{{DBI: schemaDBIs[5], Key: make([]byte, 33)}}
		}},
		{"pending-consulted", func(o *TreeOperationV1) {
			o.Pair.Consulted = []ConsultedRow{{DBI: schemaDBIs[6], Key: make([]byte, 32)}}
		}},
		{"other-body-consulted", func(o *TreeOperationV1) {
			o.Pair.Consulted = []ConsultedRow{{DBI: schemaDBIs[4], Key: bytes.Repeat([]byte{0x99}, 32)}}
		}},
		{"current-direction", func(o *TreeOperationV1) { o.Primitives[0].Direction = 2 }},
		{"current-kind0", func(o *TreeOperationV1) { o.Primitives[0].Kind = 0 }},
		{"current-undo0", func(o *TreeOperationV1) { o.Primitives[0].Undo = 0 }},
		{"current-undo5", func(o *TreeOperationV1) { o.Primitives[0].Undo = 5 }},
		{"current-header116", func(o *TreeOperationV1) { o.Primitives[0].Coverage.HeaderBytes = 116 }},
		{"current-header0", func(o *TreeOperationV1) { o.Primitives[0].Coverage.HeaderBytes = 0 }},
		{"current-header149", func(o *TreeOperationV1) { o.Primitives[0].Coverage.HeaderBytes = 149 }},
		{"current-coverage-generation", func(o *TreeOperationV1) { o.Primitives[0].Coverage.Generation++ }},
		{"current-coverage-block", func(o *TreeOperationV1) { o.Primitives[0].Coverage.Block[0]++ }},
		{"current-coverage-height", func(o *TreeOperationV1) { o.Primitives[0].Coverage.Height++ }},
		{"current-nil-coverage", func(o *TreeOperationV1) { o.Primitives[0].Coverage = nil }},
		{"current-body0", func(o *TreeOperationV1) { o.Primitives[0].Coverage.BodyKind = 0 }},
		{"current-body4", func(o *TreeOperationV1) { o.Primitives[0].Coverage.BodyKind = 4 }},
		{"current-body1-nil", func(o *TreeOperationV1) { o.Primitives[0].Coverage.CurrentBody = nil }},
		{"current-body2-extra-Raw", func(o *TreeOperationV1) { o.Primitives[0].Coverage.BodyKind = 2 }},
		{"current-body3-empty", func(o *TreeOperationV1) { trBodyV1(o, 3, false); o.Primitives[0].Coverage.CurrentBody = []byte{} }},
		{"different-generation-required", func(o *TreeOperationV1) { o.Primitives[1].Generation = 1 }},
		{"lag-kind", func(o *TreeOperationV1) { o.Primitives[1].Kind = TreeKindReplayNextV1 }},
		{"lag-undo", func(o *TreeOperationV1) { o.Primitives[1].Undo = UndoWriteOrReuseV1 }},
		{"lag-direction", func(o *TreeOperationV1) { o.Primitives[1].Direction = TreeInverseV1 }},
		{"lag-block", func(o *TreeOperationV1) { o.Primitives[1].Block[0]++ }},
		{"lag-height", func(o *TreeOperationV1) { o.Primitives[1].Height++ }},
		{"lag-endpoint", func(o *TreeOperationV1) { o.Primitives[1].Endpoint.CumulativeChainwork[0]++ }},
		{"lag-database", func(o *TreeOperationV1) { o.Primitives[1].Coverage.DatabaseID[0]++ }},
		{"lag-meta", func(o *TreeOperationV1) { o.Primitives[1].Coverage.BlockMeta.EventCount++ }},
		{"lag-body-kind", func(o *TreeOperationV1) {
			o.Primitives[1].Coverage.BodyKind = 2
			o.Primitives[1].Coverage.CurrentBody = nil
		}},
		{"lag-header", func(o *TreeOperationV1) { o.Primitives[1].Coverage.HeaderBytes = 116 }},
		{"lag-header0", func(o *TreeOperationV1) { o.Primitives[1].Coverage.HeaderBytes = 0 }},
		{"lag-header149", func(o *TreeOperationV1) { o.Primitives[1].Coverage.HeaderBytes = 149 }},
		{"lag-body0", func(o *TreeOperationV1) { o.Primitives[1].Coverage.BodyKind = 0 }},
		{"lag-body4", func(o *TreeOperationV1) { o.Primitives[1].Coverage.BodyKind = 4 }},
		{"lag-coverage-generation", func(o *TreeOperationV1) { o.Primitives[1].Coverage.Generation++ }},
		{"lag-coverage-block", func(o *TreeOperationV1) { o.Primitives[1].Coverage.Block[0]++ }},
		{"lag-coverage-height", func(o *TreeOperationV1) { o.Primitives[1].Coverage.Height++ }},
		{"lag-nil-coverage", func(o *TreeOperationV1) { o.Primitives[1].Coverage = nil }},
		{"missing-current-index", func(o *TreeOperationV1) { o.Pair.Mutations = o.Pair.Mutations[1:] }},
		{"missing-current-owner", func(o *TreeOperationV1) { o.Pair.Mutations = append(o.Pair.Mutations[:3], o.Pair.Mutations[4:]...) }},
		{"missing-lag-index", func(o *TreeOperationV1) { o.Pair.Mutations = append(o.Pair.Mutations[:1], o.Pair.Mutations[2:]...) }},
		{"missing-lag-owner", func(o *TreeOperationV1) { o.Pair.Mutations = o.Pair.Mutations[:len(o.Pair.Mutations)-1] }},
		{"missing-body1-target", func(o *TreeOperationV1) { o.Pair.Mutations = append(o.Pair.Mutations[:2], o.Pair.Mutations[3:]...) }},
		{"body3-extra-target", func(o *TreeOperationV1) {
			for j := range o.Primitives {
				o.Primitives[j].Coverage.BodyKind = 3
			}
		}},
		{"body2-literal-conflict", func(o *TreeOperationV1) {
			for j := range o.Primitives {
				o.Primitives[j].Coverage.BodyKind = 2
				o.Primitives[j].Coverage.CurrentBody = nil
			}
		}},
		{"extra-target", func(o *TreeOperationV1) { o.Pair.Mutations = append(o.Pair.Mutations, tsTarget(99)) }},
		{"held-independent-copy", func(o *TreeOperationV1) {
			trBodyV1(o, 3, false)
			o.Primitives[1].Coverage.CurrentBody = bytes.Clone(o.Primitives[0].Coverage.CurrentBody)
		}},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			op := trOperationV1(t, source, 2)
			row.edit(&op)
			plan := treeOwnPlanV1(op)
			if treeBoundedPlanV1(&plan) {
				t.Fatal("excluded shape selected")
			}
		})
	}
	for _, role := range []int{0, 1} {
		for undo := TreeUndoEffectV1(0); undo <= 7; undo++ {
			op := trOperationV1(t, source, 2)
			op.Primitives[role].Undo = undo
			plan := treeOwnPlanV1(op)
			want := undo >= 1 && undo <= 4
			if role == 1 {
				want = undo == 2
			}
			if treeBoundedPlanV1(&plan) != want {
				t.Fatal("role-specific undo capability domain", role, undo, want)
			}
		}
		for kind := TreePrimitiveKindV1(0); kind <= 10; kind++ {
			op := trOperationV1(t, source, 2)
			op.Primitives[role].Kind = kind
			plan := treeOwnPlanV1(op)
			want := kind == 3
			if role == 1 {
				want = kind == 6
			}
			if treeBoundedPlanV1(&plan) != want {
				t.Fatal("role-specific kind capability domain", role, kind, want)
			}
		}
	}
	for _, rank := range []uint8{0, 1, 2, 3, 4, 7} {
		op := trOperationV1(t, source, 2)
		trBodyV1(&op, 3, false)
		key := []byte{2}
		switch rank {
		case 1:
			key = tdUTXOKey(7, tdTxid(0x77), 0)
		case 2:
			key = binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, 7), 1)
		case 3:
			key = bytes.Repeat([]byte{0x77}, 32)
		case 4:
			key = op.Primitives[0].Block[:]
		case 7:
			key = append(binary.BigEndian.AppendUint64(nil, 7), op.Primitives[0].Block[:]...)
		}
		op.Pair.Consulted = []ConsultedRow{{DBI: schemaDBIs[rank], Key: key}}
		plan := treeOwnPlanV1(op)
		if !treeBoundedPlanV1(&plan) {
			t.Fatal("finite consulted family excluded", rank)
		}
	}
}

// Pair results are checked from independent tree rows/binding construction,
// including the empty root callback and complete same-block body effects.
func TestTreeReplayBoundedPairV1(t *testing.T) {
	for _, roles := range []int{1, 2} {
		for _, body := range []uint8{1, 2, 3} {
			for _, events := range []uint32{0, 1} {
				for _, deleteBody := range []bool{false, true} {
					if deleteBody && body != 2 {
						continue
					}
					t.Run(fmt.Sprintf("roles%d/body%d/events%d/delete%v", roles, body, events, deleteBody), func(t *testing.T) {
						trPairResultV1(t, roles, body, events, deleteBody)
					})
				}
			}
		}
	}
}

// tpRunV1 acquires the real callback endpoint and checks retirement and account restoration.
func tpRunV1(t *testing.T, s *Store, o *OperationReservationOwner, op TreeOperationV1, generation uint64) tsResult {
	t.Helper()
	var result tsResult
	var reader *Reader
	var cell *canonicalTipCell
	baseline := reservationLive(o)
	mustEnvironment(t, o.WithOperation(TreeOperation, func(a *OperationAccount) error {
		result = tsInvoke(s, a, func(r *Reader) (TreeOperationV1, error) {
			reader = r
			if generation != 0 {
				point, err := r.CanonicalTipV1(generation)
				if err != nil {
					return TreeOperationV1{}, err
				}
				cell = r.tip
				if point != nil {
					point.Height, point.BlockHash = 99, [32]byte{0xff}
				}
			}
			return op, nil
		})
		return nil
	}))
	tipRetired(t, reader, cell)
	if reservationLive(o) != baseline {
		t.Fatal("preserved replay account did not return to baseline")
	}
	return result
}

func TestTreeReplayPreservedV1(t *testing.T) {
	t.Run("complete-images", func(t *testing.T) {
		for _, roles := range []int{1, 2} {
			for _, body := range []uint8{1, 2, 3} {
				for _, events := range []uint32{0, 1} {
					for _, deletion := range []bool{false, true} {
						if deletion && body != 2 {
							continue
						}
						t.Run(fmt.Sprintf("roles%d/body%d/events%d/delete%v", roles, body, events, deletion), func(t *testing.T) {
							trPairResultV1(t, roles, body, events, deletion, true)
						})
					}
				}
			}
		}
	})
	t.Run("profile", tpProfileV1)
	t.Run("no-opt-in-callback", func(t *testing.T) { trPairResultV1(t, 2, 1, 1, false, false) })
	t.Run("tip-admission", tpTipAdmissionV1)
	t.Run("callback-lifetime", tpCallbackV1)
}

func tpProfileV1(t *testing.T) {
	rows := []struct {
		name string
		edit func(*TreeOperationV1)
	}{
		{"no-primitives", func(o *TreeOperationV1) { o.Primitives = nil }},
		{"ordinary", func(o *TreeOperationV1) { o.Primitives[0].Kind = 1 }},
		{"standalone-lag", func(o *TreeOperationV1) { o.Primitives = o.Primitives[1:] }},
		{"reversed", func(o *TreeOperationV1) { o.Primitives[0], o.Primitives[1] = o.Primitives[1], o.Primitives[0] }},
		{"same-generation", func(o *TreeOperationV1) { o.Primitives[1].Generation = 1 }},
		{"inverse", func(o *TreeOperationV1) { o.Primitives[0].Direction = 2 }},
		{"header116", func(o *TreeOperationV1) { o.Primitives[0].Coverage.HeaderBytes = 116 }},
		{"nonsharing", func(o *TreeOperationV1) {
			trBodyV1(o, 3, false)
			o.Primitives[1].Coverage.CurrentBody = bytes.Clone(o.Primitives[0].Coverage.CurrentBody)
		}},
		{"proof", func(o *TreeOperationV1) { o.Proof = func(*TreeDeltaReportV1) error { return nil } }},
		{"slot", func(o *TreeOperationV1) { o.HeaderSlot = &TreeHeaderSlotV1{} }},
		{"inventory", func(o *TreeOperationV1) { o.Pair.EntryInventory = &EntryInventoryV1{} }},
		{"prepaid", func(o *TreeOperationV1) { o.Pair.PrepaidReadBytes = 1 }},
		{"undo-consulted", func(o *TreeOperationV1) {
			o.Pair.Consulted = []ConsultedRow{{DBI: schemaDBIs[5], Key: tdManifestKey(tdTxid(0x77))}}
		}},
		{"other-body", func(o *TreeOperationV1) {
			o.Pair.Consulted = []ConsultedRow{{DBI: schemaDBIs[4], Key: bytes.Repeat([]byte{0x77}, 32)}}
		}},
		{"extra-target", func(o *TreeOperationV1) { o.Pair.Mutations = append(o.Pair.Mutations, tsTarget(99)) }},
		{"malformed-row", func(o *TreeOperationV1) { o.Pair.Mutations[0].AfterKind = 99 }},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			s, _, owner := tsNew(t)
			calls := 0
			op := trOperationV1(t, tsSource(func(TreePositionV1, *Reader, *TreeDeltaSinkV1) error { calls++; return nil }), 2)
			op.Pair.PreserveReplayObservations = true
			row.edit(&op)
			slices.SortFunc(op.Pair.Mutations, func(a, b Mutation) int { return treeMutationCmpV1(a, treeRowKeyV1{rank: b.DBI.Rank, key: b.Key}) })
			result := tpRunV1(t, s, owner, op, 7)
			if row.name == "inventory" {
				result.tuple(t, 1, 1, -1)
				treeNativeError(t, result.err, "update", "InvalidInput", 22, "invalid ENTRY inventory", nil)
			} else {
				tsRefusal(t, result, false)
			}
			if calls != 0 || s.state != storeOPEN {
				t.Fatal("unsupported replay reached Source or consumed Store", calls, s.state)
			}
			tsFollowing(t, s, owner)
		})
	}
}

func tpTipAdmissionV1(t *testing.T) {
	for _, generation := range []uint64{0, 1, 7, 9} {
		for _, height := range []uint64{3, 5, 7} {
			t.Run(fmt.Sprintf("generation%d/height%d", generation, height), func(t *testing.T) {
				s, path, owner := tsNew(t)
				if generation != 0 {
					ctxTreeSeed(t, s, generation, height, 1, nil, nil)
				}
				calls := 0
				marker := errors.New("selected replay Source")
				op := trOperationV1(t, tsSource(func(TreePositionV1, *Reader, *TreeDeltaSinkV1) error { calls++; return marker }), 1)
				op.Pair.PreserveReplayObservations = true
				r := tpRunV1(t, s, owner, op, generation)
				if generation == 1 {
					tsRefusal(t, r, false)
					if calls != 0 || s.state != storeOPEN {
						t.Fatal("observed generation target reached native work")
					}
				} else {
					r.tuple(t, 1, 1, 0)
					if !sameError(r.err, marker) || calls != 1 {
						t.Fatal("independent observed generation refused", r.err, calls)
					}
					tsConsumed(t, s, owner, 1, marker)
					s = tsReopen(t, s, path)
				}
				tsFollowing(t, s, owner)
			})
		}
	}
	for _, deletion := range []string{"undo", "body"} {
		t.Run("missing-cell/"+deletion, func(t *testing.T) {
			s, _, owner := tsNew(t)
			calls := 0
			op := trOperationV1(t, tsSource(func(TreePositionV1, *Reader, *TreeDeltaSinkV1) error { calls++; return nil }), 1)
			op.Pair.PreserveReplayObservations = true
			if deletion == "undo" {
				op.Primitives[0].Undo = 4
			} else {
				raw := trBodyV1(&op, 2, true)
				seed := TreeOperationV1{Pair: TreePairV1{Mutations: []Mutation{{DBI: schemaDBIs[4], Key: op.Primitives[0].Block[:], AfterKind: 2, Literal: raw}}}}
				mustEnvironment(t, tsRun(t, s, owner, TreeOperation, seed).err)
			}
			tsRefusal(t, tpRunV1(t, s, owner, op, 0), false)
			if calls != 0 || s.state != storeOPEN {
				t.Fatal("deletion without endpoint reached Source")
			}
			tsFollowing(t, s, owner)
		})
	}
}

func tpCallbackV1(t *testing.T) {
	for _, mode := range []string{"nil", "direct", "wrapped", "typed-nil", "panic", "goexit"} {
		t.Run(mode, func(t *testing.T) {
			s, path, owner := tsNew(t)
			marker := errors.New("callback stopped")
			var typed *pairReadNilErrorV1
			application := error(marker)
			if mode == "wrapped" {
				application = fmt.Errorf("callback: %w", marker)
			}
			if mode == "typed-nil" {
				application = typed
			}
			var reader *Reader
			var cell *canonicalTipCell
			var result tsResult
			var recovered any
			returned := false
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer func() { recovered = recover() }()
				mustEnvironment(t, owner.WithOperation(TreeOperation, func(a *OperationAccount) error {
					result = tsInvoke(s, a, func(r *Reader) (TreeOperationV1, error) {
						reader = r
						_, err := r.CanonicalTipV1(7)
						mustEnvironment(t, err)
						cell = r.tip
						if mode == "panic" {
							panic(marker)
						}
						if mode == "goexit" {
							runtime.Goexit()
						}
						if mode != "nil" {
							return TreeOperationV1{Pair: TreePairV1{PreserveReplayObservations: true}}, application
						}
						op := trOperationV1(t, tsSource(func(TreePositionV1, *Reader, *TreeDeltaSinkV1) error { return marker }), 1)
						op.Pair.PreserveReplayObservations = true
						return op, nil
					})
					return nil
				}))
				returned = true
			}()
			<-done
			tipRetired(t, reader, cell)
			if reservationLive(owner) != 0 {
				t.Fatal("callback unwind retained its account")
			}
			switch mode {
			case "panic":
				if recovered != any(marker) || returned || s.state != storeOPEN {
					t.Fatal("callback panic changed delivery or cleanup")
				}
			case "goexit":
				if recovered != nil || returned || s.state != storeOPEN {
					t.Fatal("callback Goexit changed delivery or cleanup")
				}
			default:
				want := application
				index := -1
				if mode == "nil" {
					want, index = marker, 0
				}
				result.tuple(t, 1, 1, index)
				if !returned || !sameError(result.err, want) {
					t.Fatal("callback/source result identity changed", result.err)
				}
				if mode == "nil" {
					tsConsumed(t, s, owner, 1, result.err)
					s = tsReopen(t, s, path)
				} else {
					tipOutcome(t, s, result.truth, result.stage, result.err, 1, 1, "OPEN")
				}
			}
			tsFollowing(t, s, owner)
		})
	}
}

func trPairResultV1(t *testing.T, roles int, kind uint8, events uint32, deleteBody bool, preserve ...bool) {
	t.Helper()
	s, path, owner := tsNew(t)
	var calls [3]int
	meta := TreeBlockV1{TxCount: 1, EventCount: events}
	var readers []*Reader
	var sinks []*TreeDeltaSinkV1
	source := tsSource(func(pos TreePositionV1, r *Reader, sink *TreeDeltaSinkV1) error {
		calls[pos]++
		readers, sinks = append(readers, r), append(sinks, sink)
		if err := sink.BeginV1(meta); err != nil {
			return err
		}
		if events == 0 {
			return nil
		}
		return sink.EventV1(tsCreate(0x31, 0, 0, 148, 11))
	})
	op := trOperationV1(t, source, roles)
	for j := range op.Primitives {
		op.Primitives[j].Coverage.BlockMeta = meta
		tsRoots(t, s, owner, uint64(j+1))
		tsSeedCounter(t, s, owner, uint64(j+1), false, make([]byte, 16))
	}
	raw := trBodyV1(&op, kind, deleteBody)
	if kind == 2 {
		r := tsRun(t, s, owner, TreeOperation, TreeOperationV1{Pair: TreePairV1{Mutations: []Mutation{{DBI: schemaDBIs[4], Key: op.Primitives[0].Block[:], AfterKind: AfterLiteral, Literal: raw}}}})
		mustEnvironment(t, r.err)
	}
	var r tsResult
	if len(preserve) != 0 {
		op.Pair.PreserveReplayObservations = preserve[0]
		r = tpRunV1(t, s, owner, op, 7)
	} else {
		r = tsRun(t, s, owner, TreeOperation, op)
	}
	r.tuple(t, 2, 3, -1)
	mustEnvironment(t, r.err)
	if calls != [3]int{0, roles, 0} {
		t.Fatal("Source reinvoked during physical regeneration", calls)
	}
	for j := range readers {
		tsExpiredReader(t, readers[j])
		if sinks[j].WindowV1() != nil {
			t.Fatal("retired Source window remains available")
		}
	}
	s = tsReopen(t, s, path)
	for j, p := range op.Primitives {
		trPairRowsV1(t, s, p, raw, events)
		if p.Generation != uint64(j+1) {
			t.Fatal("fixture generation")
		}
	}
	wantBody := raw
	if kind == 3 || deleteBody {
		wantBody = nil
	}
	tsRead(t, s, schemaDBIs[4], op.Primitives[0].Block[:], wantBody)
	for _, m := range op.Pair.Mutations {
		if m.DBI.Rank != 4 {
			tsRead(t, s, m.DBI, m.Key, m.Literal)
		}
	}
	tsFollowing(t, s, owner)
}

func trPairRowsV1(t *testing.T, s *Store, p TreePrimitiveV1, raw []byte, events uint32) {
	t.Helper()
	var value []byte
	var top *testTreeNode
	rows := map[string][]byte{}
	if events != 0 {
		value = tdFormed(raw[148:], p.Height, 1)
		var key [36]byte
		copy(key[:32], bytes.Repeat([]byte{0x31}, 32))
		node := testTreeBuild(p.Generation, []testTreeEntry{{key, value}}, rows)
		top = &node
	}
	for name, row := range rows {
		tsRead(t, s, TreeSchemaV1DBIs()[8], testTreeRowKey(name), row)
	}
	binding := testTreeOldBinding(top, p.Endpoint)
	binding.DatabaseID = [32]byte{7}
	encoded, err := binding.Encode()
	mustEnvironment(t, err)
	tsRead(t, s, schemaDBIs[0], tsRootKey(p.Generation), encoded)
	count := make([]byte, 16)
	if events != 0 {
		binary.BigEndian.PutUint64(count, 36+uint64(len(value)))
		binary.BigEndian.PutUint64(count[8:], 1)
	}
	tsRead(t, s, schemaDBIs[0], tsCounterKey(p.Generation), count)
	tsRead(t, s, schemaDBIs[1], tdUTXOKey(p.Generation, tdTxid(0x31), 0), value)
}

// RUB-1733 context window rows. Expected widths (104 index, 148 header) and the 10080 cap come from
// RUBIN_L1_CANONICAL.md §4/§10.1 and the legacy window contract, never from the production helpers.

func ctxTreeHeader(t *testing.T, gen, h uint64) []byte {
	t.Helper()
	header := initial148NativeLiteral(t)
	binary.BigEndian.PutUint64(header[132:], gen)
	binary.BigEndian.PutUint64(header[140:], h)
	return header
}

// ctxTreeRows returns the sorted rank-2 index (with its rank-7 owner) and rank-3 header insert rows of heights
// first..first+count-1.
func ctxTreeRows(t *testing.T, gen, first uint64, count int, omitIndex, omitHeader map[uint64]bool) []Mutation {
	t.Helper()
	var index, headers, owners []Mutation
	for i := range uint64(count) {
		h := first + i
		header := ctxTreeHeader(t, gen, h)
		hash := sha3.Sum256(header)
		if !omitIndex[h] {
			forward := canonicalForwardLiteral(gen, h, hash, [40]byte{39: 0x41})
			owner := canonicalOwnerPairOf(forward)
			forward.DBI, owner.DBI = TreeSchemaV1DBIs()[2], TreeSchemaV1DBIs()[7]
			index, owners = append(index, forward), append(owners, owner)
		}
		if !omitHeader[h] {
			headers = append(headers, Mutation{DBI: TreeSchemaV1DBIs()[3], Key: hash[:], AfterKind: 2, Literal: header})
		}
	}
	slices.SortFunc(headers, func(a, b Mutation) int { return bytes.Compare(a.Key, b.Key) })
	slices.SortFunc(owners, func(a, b Mutation) int { return bytes.Compare(a.Key, b.Key) })
	return append(append(index, headers...), owners...)
}

func ctxTreeSeed(t *testing.T, s *Store, gen, first uint64, count int, omitIndex, omitHeader map[uint64]bool) {
	t.Helper()
	o := reservationOwner(t, 805_306_368)
	for done := 0; done < count; done += 1000 {
		n := min(1000, count-done)
		rows := ctxTreeRows(t, gen, first+uint64(done), n, omitIndex, omitHeader)
		r := tsRun(t, s, o, TreeOperation, TreeOperationV1{Pair: TreePairV1{Mutations: rows}})
		r.tuple(t, 2, 3, -1)
		mustEnvironment(t, r.err)
	}
}

func ctxTreeOp(n uint64, window *CanonicalContextWindowV1) TreeOperationV1 {
	op := tsPair(n)
	op.Pair.ContextConsulted = window
	return op
}

// ctxTreePC is the step-5 charge of a pair-only plan (one owned-row array element and its key/literal bytes
// per Mutation and Consulted row), computed independently of the production helper.
func ctxTreePC(op TreeOperationV1) uint64 {
	n := uint64(len(op.Pair.Mutations))*uint64(unsafe.Sizeof(ownedMutation{})) + uint64(len(op.Pair.Consulted))*uint64(unsafe.Sizeof(ownedConsulted{}))
	for _, m := range op.Pair.Mutations {
		n += uint64(len(m.Key) + len(m.Literal))
	}
	for _, c := range op.Pair.Consulted {
		n += uint64(len(c.Key))
	}
	return n
}

func ctxTreeFree(t *testing.T, s *Store, free uint64, op TreeOperationV1) tsResult {
	t.Helper()
	return tsRun(t, s, reservationFilled(t, free), LaneOperation, op)
}

var ctxTreeNext uint64 = 5_000_000

func ctxTreeOpen(t *testing.T, s *Store) {
	t.Helper()
	if s.state != storeOPEN || s.terminal != nil || s.terminalTruth != 0 {
		t.Fatalf("lifecycle %s/%v/%d, want OPEN", s.state, s.terminal, s.terminalTruth)
	}
	ctxTreeNext++
	r := tsRun(t, s, reservationOwner(t, 805_306_368), TreeOperation, tsPair(ctxTreeNext))
	r.tuple(t, 2, 3, -1)
	mustEnvironment(t, r.err)
}

func ctxTreeIncomplete(t *testing.T, r tsResult) {
	t.Helper()
	r.tuple(t, 1, 1, -1)
	treeNativeError(t, r.err, "update", "StateMismatch", -30779, "canonical context OLD image is incomplete", nil)
}

func TestCtxTreeAdmittedV1(t *testing.T) {
	s, path, o := tsNew(t)
	ctxTreeSeed(t, s, 7, 100, 10080, nil, nil)
	for i, count := range []uint32{10080, 1, 11} {
		for _, kind := range []OperationKind{TreeOperation, LaneOperation} {
			n := uint64(1000 + 10*i + int(kind))
			r := tsRun(t, s, o, kind, ctxTreeOp(n, &CanonicalContextWindowV1{Generation: 7, FirstHeight: 100, Count: count}))
			r.tuple(t, 2, 3, -1)
			mustEnvironment(t, r.err)
		}
	}
	// A3: generation 8 lacks its index row at 101, so a window over it is refused; the nil-window plan reads no
	// context, so that absent row does not affect its result.
	ctxTreeSeed(t, s, 8, 100, 3, map[uint64]bool{101: true}, nil)
	ctxTreeIncomplete(t, tsRun(t, s, o, TreeOperation, ctxTreeOp(1999, &CanonicalContextWindowV1{Generation: 8, FirstHeight: 100, Count: 3})))
	r := tsRun(t, s, o, TreeOperation, ctxTreeOp(2000, nil))
	r.tuple(t, 2, 3, -1)
	mustEnvironment(t, r.err)
	// A4: 16384 Consulted rows plus a full window plus one target.
	op := ctxTreeOp(2001, &CanonicalContextWindowV1{Generation: 7, FirstHeight: 100, Count: 10080})
	for i := range uint64(16384) {
		op.Pair.Consulted = append(op.Pair.Consulted, ConsultedRow{DBI: TreeSchemaV1DBIs()[6], Key: tsTarget(3_000_000 + i).Key})
	}
	r = tsRun(t, s, o, TreeOperation, op)
	r.tuple(t, 2, 3, -1)
	mustEnvironment(t, r.err)
	s = tsReopen(t, s, path)
	for _, n := range []uint64{1000 + uint64(TreeOperation), 1000 + uint64(LaneOperation), 2000} {
		target := tsTarget(n)
		tsRead(t, s, target.DBI, target.Key, target.Literal)
	}
	tsRead(t, s, tsTarget(1999).DBI, tsTarget(1999).Key, nil)
	for _, row := range ctxTreeRows(t, 7, 100, 10080, nil, nil) {
		tsRead(t, s, row.DBI, row.Key, row.Literal)
	}
}

func TestCtxTreeAccountBoundaryV1(t *testing.T) {
	s, _, _ := tsNew(t)
	ctxTreeSeed(t, s, 7, 100, 10080, nil, nil)
	window := &CanonicalContextWindowV1{Generation: 7, FirstHeight: 100, Count: 10080}
	pc := ctxTreePC(tsPair(1))
	r := ctxTreeFree(t, s, pc+343, ctxTreeOp(10, window))
	r.tuple(t, 1, 1, -1)
	if any(r.err) != any(errOperationReservationCapacity) {
		t.Fatalf("PC+343 = %v, want capacity", r.err)
	}
	ctxTreeOpen(t, s)
	r = ctxTreeFree(t, s, pc+344+104, ctxTreeOp(11, window))
	r.tuple(t, 2, 3, -1)
	mustEnvironment(t, r.err)
	r = ctxTreeFree(t, s, pc+104, ctxTreeOp(12, nil))
	r.tuple(t, 2, 3, -1)
	mustEnvironment(t, r.err)
	r = ctxTreeFree(t, s, pc-1, ctxTreeOp(13, nil))
	if any(r.err) != any(errOperationReservationCapacity) {
		t.Fatalf("nil window PC-1 = %v, want capacity", r.err)
	}
	// R5b: the absent-index refusal precedes the step-5 charge.
	r = ctxTreeFree(t, s, pc+343, ctxTreeOp(14, &CanonicalContextWindowV1{Generation: 8, FirstHeight: 100, Count: 1}))
	ctxTreeIncomplete(t, r)
	ctxTreeOpen(t, s)
}

// ctxTreeCapacity runs op at free capacity free and wants the direct capacity refusal with the owner live
// unchanged and the Store OPEN.
func ctxTreeCapacity(t *testing.T, s *Store, free uint64, op TreeOperationV1) {
	t.Helper()
	o := reservationFilled(t, free)
	live := reservationLive(o)
	r := tsRun(t, s, o, LaneOperation, op)
	r.tuple(t, 1, 1, -1)
	if any(r.err) != any(errOperationReservationCapacity) {
		t.Fatalf("capacity %d = %v, want capacity", free, r.err)
	}
	if reservationLive(o) != live {
		t.Fatalf("owner live %d, want %d", reservationLive(o), live)
	}
	ctxTreeOpen(t, s)
}

// ctxTreeOverlaps returns the R3 Mutation-overlap and Consulted-overlap plans for the generation-7 window.
func ctxTreeOverlaps(t *testing.T, n uint64, window *CanonicalContextWindowV1) (TreeOperationV1, TreeOperationV1) {
	t.Helper()
	index := ctxTreeRows(t, 7, 100, 1, nil, map[uint64]bool{100: true})[0]
	mutation := ctxTreeOp(n, window)
	mutation.Pair.Mutations = append([]Mutation{index}, mutation.Pair.Mutations...)
	consulted := ctxTreeOp(n+1, window)
	consulted.Pair.Consulted = []ConsultedRow{{DBI: index.DBI, Key: index.Key}}
	return mutation, consulted
}

func TestCtxTreeChargeOrderV1(t *testing.T) {
	s, _, _ := tsNew(t)
	ctxTreeSeed(t, s, 7, 100, 3, nil, nil)
	window := &CanonicalContextWindowV1{Generation: 7, FirstHeight: 100, Count: 3}
	// R5c: the 344-byte charge precedes overlap and qualification; scalar rows precede it.
	ctxTreeCapacity(t, s, 343, ctxTreeOp(15, &CanonicalContextWindowV1{Generation: 8, FirstHeight: 100, Count: 1}))
	mutation, consulted := ctxTreeOverlaps(t, 16, window)
	ctxTreeCapacity(t, s, 343, mutation)
	// R3: the Consulted-overlap variant also follows the charge.
	ctxTreeCapacity(t, s, 343, consulted)
	r := ctxTreeFree(t, s, 0, ctxTreeOp(18, &CanonicalContextWindowV1{Generation: 0, FirstHeight: 100, Count: 1}))
	tsRefusal(t, r, false)
	ctxTreeOpen(t, s)
}

func TestCtxTreeScalarRowsV1(t *testing.T) {
	s, _, _ := tsNew(t)
	for _, c := range []struct {
		name     string
		window   CanonicalContextWindowV1
		capacity bool
	}{
		{"R1-bound", CanonicalContextWindowV1{Generation: 1, FirstHeight: 0, Count: 10081}, true},
		{"R2-generation", CanonicalContextWindowV1{Generation: 0, FirstHeight: 0, Count: 1}, false},
		{"R2-first", CanonicalContextWindowV1{Generation: 1, FirstHeight: 0x1_0000_0000, Count: 1}, false},
		{"R2-empty", CanonicalContextWindowV1{Generation: 1, FirstHeight: 0, Count: 0}, false},
		{"R2-wrap", CanonicalContextWindowV1{Generation: 1, FirstHeight: 0xffffffff, Count: 2}, false},
		{"R2-invalid-before-bound", CanonicalContextWindowV1{Generation: 0, FirstHeight: 0, Count: 10081}, false},
		{"R2-bound-before-wrap", CanonicalContextWindowV1{Generation: 1, FirstHeight: 0xfffffff0, Count: 10081}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, free := range []uint64{0, 1 << 20} {
				w := c.window
				tsRefusal(t, ctxTreeFree(t, s, free, ctxTreeOp(20, &w)), c.capacity)
				ctxTreeOpen(t, s)
			}
		})
	}
}

func TestCtxTreeOverlapAndQualificationV1(t *testing.T) {
	s, _, _ := tsNew(t)
	ctxTreeSeed(t, s, 7, 100, 3, nil, nil)
	ctxTreeSeed(t, s, 9, 100, 3, map[uint64]bool{101: true}, nil)
	ctxTreeSeed(t, s, 10, 100, 3, nil, map[uint64]bool{101: true})
	window := CanonicalContextWindowV1{Generation: 7, FirstHeight: 100, Count: 3}
	index := ctxTreeRows(t, 7, 101, 1, nil, map[uint64]bool{101: true})[0]
	header := ctxTreeRows(t, 7, 101, 1, map[uint64]bool{101: true}, nil)[0]
	big := uint64(1 << 20)
	for _, c := range []struct {
		name string
		edit func(*TreeOperationV1)
	}{
		{"R3-mutation", func(op *TreeOperationV1) {
			op.Pair.Mutations = append([]Mutation{index}, op.Pair.Mutations...)
		}},
		{"R3-consulted", func(op *TreeOperationV1) {
			op.Pair.Consulted = []ConsultedRow{{DBI: index.DBI, Key: index.Key}}
		}},
		{"R4-mutation", func(op *TreeOperationV1) {
			op.Pair.Mutations = append([]Mutation{header}, op.Pair.Mutations...)
		}},
		{"R4-consulted", func(op *TreeOperationV1) {
			op.Pair.Consulted = []ConsultedRow{{DBI: header.DBI, Key: header.Key}}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			own, _, _ := tsNew(t)
			ctxTreeSeed(t, own, 7, 100, 3, nil, nil)
			w := window
			op := ctxTreeOp(30, &w)
			c.edit(&op)
			o := reservationFilled(t, big)
			live := reservationLive(o)
			tsRefusal(t, tsRun(t, own, o, LaneOperation, op), false)
			if reservationLive(o) != live {
				t.Fatalf("owner live %d, want %d", reservationLive(o), live)
			}
			ctxTreeOpen(t, own)
		})
	}
	for _, gen := range []uint64{9, 10} {
		ctxTreeIncomplete(t, ctxTreeFree(t, s, big, ctxTreeOp(31, &CanonicalContextWindowV1{Generation: gen, FirstHeight: 100, Count: 3})))
		ctxTreeOpen(t, s)
	}
	// R5 order, lowest failing offset wins: an absent index at offset 1 wins over a header overlap at offset 2,
	// and a header overlap at offset 0 wins over the absent index at offset 1.
	op := ctxTreeOp(32, &CanonicalContextWindowV1{Generation: 9, FirstHeight: 100, Count: 3})
	op.Pair.Consulted = []ConsultedRow{{DBI: TreeSchemaV1DBIs()[3], Key: ctxTreeRows(t, 9, 102, 1, map[uint64]bool{102: true}, nil)[0].Key}}
	ctxTreeIncomplete(t, ctxTreeFree(t, s, big, op))
	ctxTreeOpen(t, s)
	op = ctxTreeOp(34, &CanonicalContextWindowV1{Generation: 9, FirstHeight: 100, Count: 3})
	op.Pair.Consulted = []ConsultedRow{{DBI: TreeSchemaV1DBIs()[3], Key: ctxTreeRows(t, 9, 100, 1, map[uint64]bool{100: true}, nil)[0].Key}}
	tsRefusal(t, ctxTreeFree(t, s, big, op), false)
	ctxTreeOpen(t, s)
	// R5 order at one offset: the index check precedes the header-key overlap. The index at offset 1 is
	// absent, and a rank-3 Consulted row with 32 zero bytes is the key an overlap check run before the presence
	// check would compare.
	op = ctxTreeOp(35, &CanonicalContextWindowV1{Generation: 9, FirstHeight: 100, Count: 3})
	op.Pair.Consulted = []ConsultedRow{{DBI: TreeSchemaV1DBIs()[3], Key: make([]byte, 32)}}
	ctxTreeIncomplete(t, ctxTreeFree(t, s, big, op))
	ctxTreeOpen(t, s)
	// At one offset the header-key overlap precedes the header presence check.
	op = ctxTreeOp(33, &CanonicalContextWindowV1{Generation: 10, FirstHeight: 100, Count: 3})
	op.Pair.Consulted = []ConsultedRow{{DBI: TreeSchemaV1DBIs()[3], Key: ctxTreeRows(t, 10, 101, 1, map[uint64]bool{101: true}, nil)[0].Key}}
	tsRefusal(t, ctxTreeFree(t, s, big, op), false)
	ctxTreeOpen(t, s)
}

func TestCtxTreeAdmissionOrderV1(t *testing.T) {
	s, _, _ := tsNew(t)
	over := &CanonicalContextWindowV1{Generation: 1, FirstHeight: 0, Count: 10081}
	big := uint64(1 << 20)
	// R9: window-only plan.
	tsRefusal(t, ctxTreeFree(t, s, big, TreeOperationV1{Pair: TreePairV1{ContextConsulted: &CanonicalContextWindowV1{Generation: 7, FirstHeight: 100, Count: 1}}}), false)
	ctxTreeOpen(t, s)
	// R10: relation row wins over bound; Consulted cap wins over Count 0.
	op := ctxTreeOp(40, over)
	op.Pair.Consulted = []ConsultedRow{{DBI: tsTarget(40).DBI, Key: tsTarget(40).Key}}
	tsRefusal(t, ctxTreeFree(t, s, big, op), false)
	ctxTreeOpen(t, s)
	op = ctxTreeOp(41, &CanonicalContextWindowV1{Generation: 1})
	for i := range uint64(16385) {
		op.Pair.Consulted = append(op.Pair.Consulted, ConsultedRow{DBI: TreeSchemaV1DBIs()[6], Key: tsTarget(3_000_000 + i).Key})
	}
	tsRefusal(t, tsRun(t, s, reservationOwner(t, 805_306_368), TreeOperation, op), true)
	ctxTreeOpen(t, s)
	// R12: merged admission rows win over the bound row.
	op = ctxTreeOp(42, over)
	op.Proof = func(*TreeDeltaReportV1) error { t.Fatal("Proof called"); return nil }
	tsRefusal(t, ctxTreeFree(t, s, big, op), false)
	ctxTreeOpen(t, s)
	op = ctxTreeOp(43, over)
	op.HeaderSlot = &TreeHeaderSlotV1{}
	tsRefusal(t, ctxTreeFree(t, s, big, op), false)
	ctxTreeOpen(t, s)
	op = ctxTreeOp(44, over)
	op.Pair.EntryInventory = &EntryInventoryV1{}
	r := ctxTreeFree(t, s, big, op)
	r.tuple(t, 1, 1, -1)
	if r.err == nil || !strings.Contains(r.err.Error(), "invalid ENTRY inventory") {
		t.Fatalf("R12 unprepared ENTRY = %v", r.err)
	}
	ctxTreeOpen(t, s)
}

func TestCtxTreeLegacyFormatV1(t *testing.T) {
	s := newUpdateStore(t)
	t.Cleanup(func() { _ = s.Close() })
	calls := 0
	mustEnvironment(t, reservationOwner(t, 805_306_368).WithOperation(TreeOperation, func(a *OperationAccount) error {
		r := tsInvoke(s, a, func(*Reader) (TreeOperationV1, error) {
			calls++
			return ctxTreeOp(1, &CanonicalContextWindowV1{Generation: 1, FirstHeight: 0, Count: 10081}), nil
		})
		r.tuple(t, 1, 1, -1)
		treeNativeError(t, r.err, "update", "StateMismatch", -30779, "typed tree operation requires tree store", nil)
		if calls != 0 {
			t.Fatalf("R10 format-2 calls%d", calls)
		}
		return nil
	}))
}

func TestCtxTreeClosedAccountV1(t *testing.T) {
	for _, count := range []uint32{1, 10081} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			s, _, o := tsNew(t)
			window := &CanonicalContextWindowV1{Generation: 8, FirstHeight: 100, Count: count}
			ready, release := make(chan *OperationAccount), make(chan struct{})
			done := make(chan struct{})
			go func() {
				defer close(done)
				_ = o.WithOperation(TreeOperation, func(acc *OperationAccount) error { ready <- acc; <-release; return nil })
			}()
			a := <-ready
			r := tsInvoke(s, a, func(*Reader) (TreeOperationV1, error) { close(release); <-done; return ctxTreeOp(51, window), nil })
			ctxTreeClosedWant(t, s, o, r, count)
		})
	}
}

func ctxTreeClosedWant(t *testing.T, s *Store, o *OperationReservationOwner, r tsResult, count uint32) {
	t.Helper()
	if count > 10080 {
		tsRefusal(t, r, true)
	} else {
		r.tuple(t, 1, 1, -1)
		if any(r.err) != any(errOperationReservationInput) {
			t.Fatalf("closed account = %v, want reservation input", r.err)
		}
	}
	if reservationLive(o) != 0 {
		t.Fatalf("owner live %d", reservationLive(o))
	}
	ctxTreeOpen(t, s)
}

// ctxTreeEntry runs pair with a completed ENTRY token, prepared on pair plus an optional window, then applies edit.
func ctxTreeEntry(t *testing.T, f *eisFixture, pair TreePairV1, prepared *CanonicalContextWindowV1, edit func(*TreeOperationV1, EntryInventoryV1)) (tsResult, []EntryInventoryRowV1) {
	t.Helper()
	var r tsResult
	var rows []EntryInventoryRowV1
	mustEnvironment(t, f.o.WithOperation(TreeOperation, func(a *OperationAccount) error {
		r = tsInvoke(f.s, a, func(reader *Reader) (TreeOperationV1, error) {
			withWindow := pair
			withWindow.ContextConsulted = prepared
			token := eiPrepare(t, reader, a, withWindow)
			failure, err := reader.VisitEntryInventoryV1(token, func(row EntryInventoryRowV1) error { rows = append(rows, row); return nil })
			if failure != nil || err != nil || !token.scope.completed {
				t.Fatalf("ENTRY visit %+v/%v", failure, err)
			}
			op := TreeOperationV1{Pair: pair}
			edit(&op, token)
			return op, nil
		})
		return nil
	}))
	if reservationLive(f.o) != 0 {
		t.Fatalf("ENTRY hold live %d", reservationLive(f.o))
	}
	return r, rows
}

// ctxTreeRowsText renders the exported fields of ENTRY inventory rows.
func ctxTreeRowsText(rows []EntryInventoryRowV1) string {
	var text strings.Builder
	for _, row := range rows {
		row.access, row.serial = nil, 0
		fmt.Fprintf(&text, "%+v\n", row)
	}
	return text.String()
}

// ctxTreePairImage reads every Mutation and Consulted row of pair (nil when absent).
func ctxTreePairImage(t *testing.T, s *Store, pair TreePairV1) [][]byte {
	t.Helper()
	var image [][]byte
	mustEnvironment(t, s.View(func(reader *Reader) error {
		for _, m := range pair.Mutations {
			value, _, err := reader.Get(m.DBI, m.Key)
			image = append(image, slices.Clone(value))
			mustEnvironment(t, err)
		}
		for _, c := range pair.Consulted {
			value, _, err := reader.Get(c.DBI, c.Key)
			image = append(image, slices.Clone(value))
			mustEnvironment(t, err)
		}
		return nil
	}))
	return image
}

func TestCtxTreeEntryCombinationV1(t *testing.T) {
	f := eisNew(t, 3, 1, nil)
	pair := eisCapture(t, f, 1, 1, false, false)
	ctxTreeSeed(t, f.s, 7, 100, 3, nil, nil)
	before := ctxTreePairImage(t, f.s, pair)
	for _, w := range []CanonicalContextWindowV1{{Generation: 7, FirstHeight: 100, Count: 3}, {Generation: 8, FirstHeight: 100, Count: 3}, {Generation: 7, FirstHeight: 100, Count: 10081}} {
		r, _ := ctxTreeEntry(t, f, pair, nil, func(op *TreeOperationV1, token EntryInventoryV1) {
			op.Pair.EntryInventory, op.Pair.ContextConsulted = &token, &w
		})
		tsRefusal(t, r, false)
		tsRead(t, f.s, TreeSchemaV1DBIs()[0], []byte{2}, eiEncoded(t, f.old))
		if after := ctxTreePairImage(t, f.s, pair); !reflect.DeepEqual(after, before) {
			t.Fatalf("R11 pair rows changed")
		}
		ctxTreeOpen(t, f.s)
	}
	op := TreeOperationV1{Pair: pair}
	op.Pair.EntryInventory = &EntryInventoryV1{}
	op.Pair.ContextConsulted = &CanonicalContextWindowV1{Generation: 7, FirstHeight: 100, Count: 3}
	r := tsRun(t, f.s, f.o, TreeOperation, op)
	r.tuple(t, 1, 1, -1)
	eiInput(t, r.err)
	ctxTreeOpen(t, f.s)
	// Preparation returns the same inventory with and without a window (also a Count-0 one); that token
	// submitted without the window is admitted.
	var want []EntryInventoryRowV1
	for i, w := range []*CanonicalContextWindowV1{nil, {Generation: 7, FirstHeight: 100, Count: 3}, {}} {
		g := eisNew(t, 3, 1, nil)
		gpair := eisCapture(t, g, 1, 1, false, false)
		r, rows := ctxTreeEntry(t, g, gpair, w, func(op *TreeOperationV1, token EntryInventoryV1) { op.Pair.EntryInventory = &token })
		r.tuple(t, 2, 3, -1)
		mustEnvironment(t, r.err)
		if i == 0 {
			want = rows
		}
		if len(rows) == 0 || ctxTreeRowsText(rows) != ctxTreeRowsText(want) {
			t.Fatalf("R11 preparation with window %+v = %+v, want %+v", w, rows, want)
		}
	}
}

// psScope captures the generation-g counter page from this invocation's ORIGINAL OLD Reader.
func psScope(t *testing.T, r *Reader, g uint64) ObsoletePageV1 {
	t.Helper()
	page, err := r.ObsoleteGenerationPageV1(g, ObsoleteCounterV1, nil, 1)
	mustEnvironment(t, err)
	if len(page.Rows) != 1 {
		t.Fatalf("counter page g%d rows%d, want1", g, len(page.Rows))
	}
	return page
}

// psPageGrant is a test-side covering bound, not a production value, of the caller-held input
// of a case that reads at most two one-row counter pages or one scene's node/root pages (page, row and
// witness records, tokens, continuation and key copies), and adds at most one ordinary row with its literal
// and a few selectors. Cases with larger inputs pass their own bound to psRunG.
const psPageGrant = 4096

// psRun invokes UpdateTreeV1 once with a Reader-dependent plan on a fresh account of kind.
func psRun(t *testing.T, s *Store, o *OperationReservationOwner, kind OperationKind, build func(*Reader) TreeOperationV1) tsResult {
	t.Helper()
	return psRunG(t, s, o, kind, psPageGrant, build)
}

// psRunG is psRun whose caller holds one real grant g on the invocation's own account from before the
// callback creates or reads its input through UpdateTreeV1's return; g stays outside the engine's metadata
// and read-window charges.
func psRunG(t *testing.T, s *Store, o *OperationReservationOwner, kind OperationKind, g uint64, build func(*Reader) TreeOperationV1) tsResult {
	t.Helper()
	var r tsResult
	calls := 0
	before := reservationLive(o)
	mustEnvironment(t, o.WithOperation(kind, func(a *OperationAccount) error {
		return a.WithReservation(g, func() error {
			held := reservationLive(o)
			r = tsInvoke(s, a, func(reader *Reader) (TreeOperationV1, error) { calls++; return build(reader), nil })
			if reservationLive(o) != held {
				t.Fatalf("scope grant leaked: engine hold live%d want%d", reservationLive(o), held)
			}
			return nil
		})
	}))
	if calls != 1 || reservationLive(o) != before {
		t.Fatalf("scope grant leaked: calls%d live%d want%d", calls, reservationLive(o), before)
	}
	return r
}

// psRawDelete is the raw-only plan deleting generation g's counter under its own witness.
func psRawDelete(t *testing.T, g uint64) func(*Reader) TreeOperationV1 {
	return func(r *Reader) TreeOperationV1 {
		page := psScope(t, r, g)
		return TreeOperationV1{Pair: TreePairV1{ObsoleteDeletes: page.Rows, ObsoleteConsulted: []ObsoletePageWitnessV1{page.Witness}}}
	}
}

func psStore(t *testing.T) (*Store, string, *OperationReservationOwner) {
	t.Helper()
	s, path, o := tsNew(t)
	for _, g := range []uint64{9, 10} {
		tsSeedCounter(t, s, o, g, false, tsCounterLiteral(g, 1))
	}
	return s, path, o
}

// psRefused asserts the direct pre-section refusal, the unchanged counters and an OPEN Store.
func psRefused(t *testing.T, s *Store, r tsResult, capacity bool, label string) {
	t.Helper()
	if s.state != storeOPEN {
		t.Fatalf("%s: Store %s, want OPEN", label, s.state)
	}
	tsRefusal(t, r, capacity)
	tsRead(t, s, TreeSchemaV1DBIs()[0], tsCounterKey(9), tsCounterLiteral(9, 1))
	tsRead(t, s, TreeSchemaV1DBIs()[0], tsCounterKey(10), tsCounterLiteral(10, 1))
}

// psF is the physical-scope metadata envelope computed from its literal formula, independently of production.
func psF(m, c, d, w, p, l, k, u uint64) uint64 {
	return 4096 + 128*(m+d) + 48*c + k + 176*w + 8*w + 8*d + 32*p + 32*(p+3*w) + 33*l + u
}

func TestTreeStreamPhysicalScopeV1(t *testing.T) {
	t.Run("accepted", psAccepted)
	t.Run("shape", psShape)
	t.Run("provenance", psProvenance)
	t.Run("provenance-recreated", psProvenanceRecreated)
	t.Run("duplicates", psDuplicates)
	t.Run("overlap", psOverlap)
	t.Run("counts", psCounts)
	t.Run("ordinary-first", psOrdinaryFirst)
	t.Run("metadata", psMetadata)
	t.Run("successor", psSuccessor)
	t.Run("key-slot-order", psKeySlotOrder)
	t.Run("owned-capacity", psOwnedCapacity)
	t.Run("combined-cap", psCombinedCap)
	t.Run("store-update-and-rank8", psLegacy)
	t.Run("callback", psCallback)
}

// A callback application error (plain, wrapped, typed-nil), panic or Goexit wins over a physical-scope
// carrier holding three zero ObsoleteDeletes tokens and one LargeConsulted kind 9 selector; the caller
// grant held inside the callback and the account are released on those five exits. The scene is seeded
// without the shared owner-live precondition.
func psCallback(t *testing.T) {
	s, _, _ := treeNativeStore(t)
	o := reservationOwner(t, 805_306_368)
	seeds := []TreeOperationV1{tsEntry(t)}
	for _, g := range []uint64{9, 10} {
		seeds = append(seeds, TreeOperationV1{Pair: TreePairV1{Mutations: []Mutation{{DBI: TreeSchemaV1DBIs()[0], Key: tsCounterKey(g), AfterKind: 2, Literal: tsCounterLiteral(g, 1)}}}})
	}
	for _, op := range seeds {
		mustEnvironment(t, o.WithOperation(TreeOperation, func(a *OperationAccount) error {
			tsInvoke(s, a, func(*Reader) (TreeOperationV1, error) { return op, nil }).tuple(t, 2, 3, -1)
			return nil
		}))
	}
	marker := errors.New("scope callback marker")
	// The five invocations below create the carrier inside their psPageGrant caller grant frame.
	garbage := func() TreeOperationV1 {
		return TreeOperationV1{Pair: TreePairV1{ObsoleteDeletes: make([]ObsoleteRowV1, 3), LargeConsulted: []LargeImageSelectorV1{{Kind: 9}}}}
	}
	before := reservationLive(o)
	var typedNil *nilPointerError
	for _, application := range []error{marker, fmt.Errorf("scope wrapper: %w", marker), typedNil} {
		mustEnvironment(t, o.WithOperation(LaneOperation, func(a *OperationAccount) error {
			return a.WithReservation(psPageGrant, func() error {
				var kept *Reader
				r := tsInvoke(s, a, func(rd *Reader) (TreeOperationV1, error) {
					kept = rd
					return garbage(), a.WithPhaseReservationV1(64, 0, func(func() error) error { return application })
				})
				r.tuple(t, 1, 1, -1)
				tsExpiredReader(t, kept)
				if any(r.err) != any(application) {
					t.Fatalf("scope callback error identity lost: %v want %v", r.err, application)
				}
				return nil
			})
		}))
		if reservationLive(o) != before || s.state != storeOPEN {
			t.Errorf("scope grant leaked: error %v live%d want%d state%s", application, reservationLive(o), before, s.state)
		}
	}
	var recovered any
	var kept *Reader
	func() {
		defer func() { recovered = recover() }()
		_ = o.WithOperation(LaneOperation, func(a *OperationAccount) error {
			return a.WithReservation(psPageGrant, func() error {
				tsInvoke(s, a, func(rd *Reader) (TreeOperationV1, error) {
					kept = rd
					return garbage(), a.WithPhaseReservationV1(64, 0, func(func() error) error { panic(marker) })
				})
				return nil
			})
		})
	}()
	if recovered != any(marker) || reservationLive(o) != before || s.state != storeOPEN {
		t.Errorf("scope grant leaked: panic%v live%d state%s", recovered, reservationLive(o), s.state)
	}
	tsExpiredReader(t, kept)
	tsExpiredReader(t, psGoexit(t, s, o, garbage))
	if reservationLive(o) != before || s.state != storeOPEN {
		t.Errorf("scope grant leaked: Goexit live%d want%d state%s", reservationLive(o), before, s.state)
	}
	r := psRun(t, s, o, LaneOperation, psRawDelete(t, 9))
	r.tuple(t, 2, 3, -1)
	if r.err != nil || s.state != storeOPEN {
		t.Fatalf("scope next operation differs: %v %s", r.err, s.state)
	}
}

// psGoexit runs one Lane operation whose callback calls runtime.Goexit on its own goroutine.
// It returns the callback's Reader for the caller's expiry check.
func psGoexit(t *testing.T, s *Store, o *OperationReservationOwner, garbage func() TreeOperationV1) *Reader {
	t.Helper()
	var kept *Reader
	done := make(chan bool)
	go func() {
		returned := false
		defer func() { done <- returned }()
		_ = o.WithOperation(LaneOperation, func(a *OperationAccount) error {
			return a.WithReservation(psPageGrant, func() error {
				tsInvoke(s, a, func(rd *Reader) (TreeOperationV1, error) {
					kept = rd
					return garbage(), a.WithPhaseReservationV1(64, 0, func(func() error) error { runtime.Goexit(); return nil })
				})
				return nil
			})
		})
		returned = true
	}()
	if <-done {
		t.Fatal("scope Goexit callback returned normally")
	}
	return kept
}

// A raw-only delete commits NEW, removes exactly its target and leaves the next operation healthy.
func psAccepted(t *testing.T) {
	s, path, o := psStore(t)
	r := psRun(t, s, o, LaneOperation, psRawDelete(t, 9))
	r.tuple(t, 2, 3, -1)
	mustEnvironment(t, r.err)
	psGone(t, s, tsCounterKey(9))
	tsRead(t, s, TreeSchemaV1DBIs()[0], tsCounterKey(10), tsCounterLiteral(10, 1))
	tsFollowing(t, s, o)
	s = tsReopen(t, s, path)
	tsRead(t, s, TreeSchemaV1DBIs()[0], tsCounterKey(9), nil)
	tsRead(t, s, TreeSchemaV1DBIs()[0], tsCounterKey(10), tsCounterLiteral(10, 1))
	// Ordinary target plus witness-only domain is legal; the witnessed counter stays equal.
	r = psRun(t, s, o, LaneOperation, func(reader *Reader) TreeOperationV1 {
		page := psScope(t, reader, 10)
		op := tsPair(77)
		op.Pair.ObsoleteConsulted = []ObsoletePageWitnessV1{page.Witness}
		return op
	})
	r.tuple(t, 2, 3, -1)
	mustEnvironment(t, r.err)
	tsRead(t, s, TreeSchemaV1DBIs()[0], tsCounterKey(10), tsCounterLiteral(10, 1))
	// Ordinary target plus a witness-only empty counter point (generation 11 has no counter) is legal.
	r = psRun(t, s, o, LaneOperation, func(reader *Reader) TreeOperationV1 {
		page, err := reader.ObsoleteGenerationPageV1(11, ObsoleteCounterV1, nil, 1)
		mustEnvironment(t, err)
		if len(page.Rows) != 0 {
			t.Fatalf("generation 11 counter page rows%d, want0", len(page.Rows))
		}
		op := tsPair(78)
		op.Pair.ObsoleteConsulted = []ObsoletePageWitnessV1{page.Witness}
		return op
	})
	r.tuple(t, 2, 3, -1)
	mustEnvironment(t, r.err)
	tsRead(t, s, TreeSchemaV1DBIs()[0], tsCounterKey(11), nil)
	psEmptyIntervals(t, s, path, o)
}

// Ordinary targets plus witness-only empty range intervals commit NEW: a UTXO interval of generation 11
// beside the target, the same interval from two separate reads, and empty index and derived-owner
// intervals of generation 1 that contain the canonical (rank 2) and owner (rank 7) targets, which the
// residual comparison excludes by exact key.
func psEmptyIntervals(t *testing.T, s *Store, path string, o *OperationReservationOwner) {
	t.Helper()
	// The ordinary rows are created inside the callback; the two-row case holds one more Mutation, its
	// 40-byte key (capacity 48) and 8-byte literal above psPageGrant.
	cases := []struct {
		g       uint64
		classes []ObsoleteClassV1
		extra   uint64
		op      func() TreeOperationV1
	}{
		{11, []ObsoleteClassV1{ObsoleteUTXOV1}, 0, func() TreeOperationV1 { return tsPair(79) }},
		{11, []ObsoleteClassV1{ObsoleteUTXOV1, ObsoleteUTXOV1}, 0, func() TreeOperationV1 { return tsPair(80) }},
		{1, []ObsoleteClassV1{ObsoleteIndexV1, ObsoleteDerivedV1}, uint64(unsafe.Sizeof(Mutation{})) + 56, func() TreeOperationV1 {
			forward, owner := tsIndexRows(tdTxid(0x55), 23)
			return TreeOperationV1{Pair: TreePairV1{Mutations: []Mutation{forward, owner}}}
		}},
	}
	for _, c := range cases {
		r := psRunG(t, s, o, LaneOperation, psPageGrant+c.extra, func(reader *Reader) TreeOperationV1 {
			op := c.op()
			for _, class := range c.classes {
				page, err := reader.ObsoleteGenerationPageV1(c.g, class, nil, 1)
				mustEnvironment(t, err)
				if len(page.Rows) != 0 || page.Stop != PrefixPageExhausted {
					t.Fatalf("generation %d class %d page rows%d stop%d, want empty exhausted", c.g, class, len(page.Rows), page.Stop)
				}
				op.Pair.ObsoleteConsulted = append(op.Pair.ObsoleteConsulted, page.Witness)
			}
			return op
		})
		r.tuple(t, 2, 3, -1)
		if r.err != nil {
			t.Fatalf("empty interval scope refused: generation %d %v", c.g, r.err)
		}
	}
	s = tsReopen(t, s, path)
	forward, owner := tsIndexRows(tdTxid(0x55), 23)
	for _, m := range []Mutation{tsTarget(79), tsTarget(80), forward, owner} {
		tsRead(t, s, m.DBI, m.Key, m.Literal)
	}
}

// psGone requires the raw counter target to be absent after the owned plan committed.
func psGone(t *testing.T, s *Store, key []byte) {
	t.Helper()
	mustEnvironment(t, s.View(func(r *Reader) error {
		_, present, err := r.Get(TreeSchemaV1DBIs()[0], key)
		if err != nil || present {
			t.Fatalf("owned raw target survived: %x present%v %v", key, present, err)
		}
		return nil
	}))
}

// The listed forbidden companions of a nonempty physical-scope field refuse with "invalid Update Batch" ahead of
// a selector count over its bound.
func psShape(t *testing.T) {
	s, _, o := psStore(t)
	// primitive adds one admissible primitive and its body row; its Source is not run.
	primitive := func(op *TreeOperationV1) {
		p, body := tsPrimitive(t, tsSource(func(TreePositionV1, *Reader, *TreeDeltaSinkV1) error {
			t.Error("scope shape ran a primitive Source")
			return nil
		}))
		op.Primitives = []TreePrimitiveV1{p}
		op.Pair.Mutations = append(op.Pair.Mutations, body)
	}
	edits := []struct {
		name string
		kind OperationKind
		edit func(*TreeOperationV1)
	}{
		{"tree-account", TreeOperation, func(*TreeOperationV1) {}},
		{"primitive", LaneOperation, primitive},
		{"primitive-tree-account", TreeOperation, primitive},
		{"prepaid", LaneOperation, func(op *TreeOperationV1) { op.Pair.PrepaidReadBytes = 1 }},
		{"context", LaneOperation, func(op *TreeOperationV1) {
			op.Pair.ContextConsulted = &CanonicalContextWindowV1{Generation: 8, FirstHeight: 100, Count: 1}
		}},
		{"entry", LaneOperation, func(op *TreeOperationV1) { op.Pair.EntryInventory = &EntryInventoryV1{} }},
		{"proof", LaneOperation, func(op *TreeOperationV1) { op.Proof = tsProofNil }},
		{"slot", LaneOperation, func(op *TreeOperationV1) { op.HeaderSlot = &TreeHeaderSlotV1{} }},
		{"preserve-replay", LaneOperation, func(op *TreeOperationV1) { op.Pair.PreserveReplayObservations = true }},
		{"large-only-tree", TreeOperation, func(op *TreeOperationV1) {
			op.Pair.ObsoleteDeletes, op.Pair.ObsoleteConsulted = nil, nil
			op.Pair.Mutations = []Mutation{tsTarget(5)}
			op.Pair.LargeConsulted = append(op.Pair.LargeConsulted, LargeImageSelectorV1{Kind: LargeImageBlockBodyV1})
		}},
	}
	for _, row := range edits {
		r := psRunG(t, s, o, row.kind, psPageGrant+33*2882, func(reader *Reader) TreeOperationV1 {
			op := psRawDelete(t, 9)(reader)
			op.Pair.LargeConsulted = make([]LargeImageSelectorV1, 2881, 2882)
			row.edit(&op)
			return op
		})
		if s.state != storeOPEN || !treeNativeIsInvalid(r.err) {
			t.Fatalf("scope shape admitted: %s %v", row.name, r.err)
		}
		psRefused(t, s, r, false, row.name)
	}
	// Witnesses with no Mutation or delete are an empty operation and refuse with "invalid Update Batch".
	r := psRun(t, s, o, LaneOperation, func(reader *Reader) TreeOperationV1 {
		return TreeOperationV1{Pair: TreePairV1{ObsoleteConsulted: []ObsoletePageWitnessV1{psScope(t, reader, 9).Witness}}}
	})
	psRefused(t, s, r, false, "consulted-only")
	// A malformed ordinary Pair returns its own capacity refusal ahead of the scope shape refusal.
	consultedGrant := (maxUpdateConsulted + 1) * (uint64(unsafe.Sizeof(ConsultedRow{})) + 16)
	r = psRunG(t, s, o, TreeOperation, psPageGrant+consultedGrant, func(reader *Reader) TreeOperationV1 {
		op := psRawDelete(t, 9)(reader)
		op.Pair.Consulted = tsConsulted(int(maxUpdateConsulted) + 1)
		return op
	})
	psRefused(t, s, r, true, "ordinary-first")
}

// Invalid ordinary rows refuse with "invalid Update Batch" ahead of a scope selector count above
// its bound; an unpaired canonical forward row in a scoped plan refuses with the canonical pairing
// error from the native preflight and consumes the Store.
func psOrdinaryFirst(t *testing.T) {
	s, _, o := psStore(t)
	// The listed rows' Mutations are created inside the callback, under the caller grant.
	for _, row := range []struct {
		name      string
		mutations func() []Mutation
	}{
		{"order", func() []Mutation { return []Mutation{tsTarget(6), tsTarget(5)} }},
		{"rank8", func() []Mutation {
			rank8 := tsTarget(5)
			rank8.DBI = TreeSchemaV1DBIs()[8]
			return []Mutation{rank8}
		}},
		{"authority", func() []Mutation {
			return []Mutation{{DBI: TreeSchemaV1DBIs()[0], Key: []byte{2}, BeforePresent: true, AfterKind: 2, Literal: []byte{1}}}
		}},
	} {
		t.Run(row.name, func(t *testing.T) {
			r := psRunG(t, s, o, LaneOperation, psPageGrant+33*2882, func(reader *Reader) TreeOperationV1 {
				op := psRawDelete(t, 9)(reader)
				op.Pair.Mutations = row.mutations()
				op.Pair.LargeConsulted = make([]LargeImageSelectorV1, 2881)
				return op
			})
			if !treeNativeIsInvalid(r.err) {
				t.Fatalf("scope shape admitted: ordinary %s %v", row.name, r.err)
			}
			psRefused(t, s, r, false, row.name)
		})
	}
	r := psRun(t, s, o, LaneOperation, func(reader *Reader) TreeOperationV1 {
		op := psRawDelete(t, 9)(reader)
		op.Pair.Mutations = []Mutation{canonicalForwardLiteral(1, 5, [32]byte{0x41}, [40]byte{39: 1})}
		return op
	})
	treeNativeError(t, r.err, "update", "InvalidInput", 22, "unpaired canonical owner mutation", nil)
	r.tuple(t, 1, 1, -1)
	tsConsumed(t, s, o, 1, r.err)
}

// Zero-value and earlier-invocation tokens (the five foreign builds) refuse before the metadata charge.
func psProvenance(t *testing.T) {
	s, _, o := psStore(t)
	var earlier ObsoletePageV1
	r := psRun(t, s, o, LaneOperation, func(reader *Reader) TreeOperationV1 {
		earlier = psScope(t, reader, 9)
		return tsPair(31)
	})
	mustEnvironment(t, r.err)
	// After callback expiry the row read refuses with "Reader is not active".
	if n, err := earlier.Rows[0].ReadAt(make([]byte, 1), 0); n != 0 {
		t.Fatalf("expired scope row returned %d bytes", n)
	} else {
		treeNativeError(t, err, "get", "InvalidInput", 22, "Reader is not active", nil)
	}
	foreign := []func(*Reader) TreeOperationV1{
		func(*Reader) TreeOperationV1 {
			return TreeOperationV1{Pair: TreePairV1{ObsoleteDeletes: earlier.Rows, ObsoleteConsulted: []ObsoletePageWitnessV1{earlier.Witness}}}
		},
		func(reader *Reader) TreeOperationV1 {
			page := psScope(t, reader, 9)
			return TreeOperationV1{Pair: TreePairV1{ObsoleteDeletes: earlier.Rows, ObsoleteConsulted: []ObsoletePageWitnessV1{page.Witness}}}
		},
		func(reader *Reader) TreeOperationV1 {
			page := psScope(t, reader, 9)
			return TreeOperationV1{Pair: TreePairV1{ObsoleteDeletes: page.Rows, ObsoleteConsulted: []ObsoletePageWitnessV1{earlier.Witness}}}
		},
		func(reader *Reader) TreeOperationV1 {
			page := psScope(t, reader, 9)
			return TreeOperationV1{Pair: TreePairV1{ObsoleteDeletes: []ObsoleteRowV1{{}}, ObsoleteConsulted: []ObsoletePageWitnessV1{page.Witness}}}
		},
		func(reader *Reader) TreeOperationV1 {
			page := psScope(t, reader, 9)
			return TreeOperationV1{Pair: TreePairV1{ObsoleteDeletes: page.Rows, ObsoleteConsulted: []ObsoletePageWitnessV1{{}}}}
		},
	}
	for i, build := range foreign {
		// One byte below the metadata envelope still yields the charge-free provenance refusal.
		f := psF(0, 0, 1, 1, 0, 0, 9, 9)
		r = psRun(t, s, reservationFilled(t, psPageGrant+f-1), LaneOperation, build)
		if r.err != nil && s.state == storeOPEN && treeNativeIsInvalid(r.err) {
			psRefused(t, s, r, false, fmt.Sprint("foreign", i))
			continue
		}
		t.Fatalf("foreign scope admitted: %d %v", i, r.err)
	}
}

// An earlier invocation's generation-9 counter token refuses before the metadata charge after a later
// invocation deleted that counter through its own token and the counter was written again with other
// bytes; the rewritten counter stays readable through View.
func psProvenanceRecreated(t *testing.T) {
	s, _, o := psStore(t)
	var earlier ObsoletePageV1
	r := psRun(t, s, o, LaneOperation, func(reader *Reader) TreeOperationV1 {
		earlier = psScope(t, reader, 9)
		return tsPair(31)
	})
	mustEnvironment(t, r.err)
	r = psRun(t, s, o, LaneOperation, psRawDelete(t, 9))
	r.tuple(t, 2, 3, -1)
	mustEnvironment(t, r.err)
	psGone(t, s, tsCounterKey(9))
	recreated := tsCounterLiteral(9, 2)
	if bytes.Equal(recreated, tsCounterLiteral(9, 1)) {
		t.Fatal("recreated counter bytes equal the deleted bytes")
	}
	tsSeedCounter(t, s, o, 9, false, recreated)
	builds := []struct {
		name  string
		build func(*Reader) TreeOperationV1
	}{
		{"earlier-row", func(reader *Reader) TreeOperationV1 {
			page := psScope(t, reader, 9)
			return TreeOperationV1{Pair: TreePairV1{ObsoleteDeletes: earlier.Rows, ObsoleteConsulted: []ObsoletePageWitnessV1{page.Witness}}}
		}},
		{"earlier-row-and-witness", func(*Reader) TreeOperationV1 {
			return TreeOperationV1{Pair: TreePairV1{ObsoleteDeletes: earlier.Rows, ObsoleteConsulted: []ObsoletePageWitnessV1{earlier.Witness}}}
		}},
	}
	f := psF(0, 0, 1, 1, 0, 0, 9, 9)
	for _, row := range builds {
		r = psRun(t, s, reservationFilled(t, psPageGrant+f-1), LaneOperation, row.build)
		if s.state != storeOPEN || !treeNativeIsInvalid(r.err) {
			t.Fatalf("recreated slot admitted an earlier scope token: %s %s %v", row.name, s.state, r.err)
		}
		tsRefusal(t, r, false)
		tsRead(t, s, TreeSchemaV1DBIs()[0], tsCounterKey(9), recreated)
		tsRead(t, s, TreeSchemaV1DBIs()[0], tsCounterKey(10), tsCounterLiteral(10, 1))
	}
}

func treeNativeIsInvalid(err error) bool {
	engine, direct := directTestEngineError(err)
	return direct && engine.Diagnostic == "invalid Update Batch"
}

// A repeated witness, a repeated delete and a delete outside its witness refuse.
func psDuplicates(t *testing.T) {
	s, _, o := psStore(t)
	builds := map[string]func(*Reader) TreeOperationV1{
		"witness": func(reader *Reader) TreeOperationV1 {
			page := psScope(t, reader, 9)
			return TreeOperationV1{Pair: TreePairV1{ObsoleteDeletes: page.Rows, ObsoleteConsulted: []ObsoletePageWitnessV1{page.Witness, page.Witness}}}
		},
		"row": func(reader *Reader) TreeOperationV1 {
			page := psScope(t, reader, 9)
			return TreeOperationV1{Pair: TreePairV1{ObsoleteDeletes: []ObsoleteRowV1{page.Rows[0], page.Rows[0]}, ObsoleteConsulted: []ObsoletePageWitnessV1{page.Witness}}}
		},
		"uncovered": func(reader *Reader) TreeOperationV1 {
			covered, other := psScope(t, reader, 10), psScope(t, reader, 9)
			return TreeOperationV1{Pair: TreePairV1{ObsoleteDeletes: other.Rows, ObsoleteConsulted: []ObsoletePageWitnessV1{covered.Witness}}}
		},
	}
	// One byte below the metadata envelope of the witness, row and uncovered builds the charge refuses
	// before the duplicate and coverage checks that need its scratch (the repeated witness is counted twice).
	short := map[string]uint64{"witness": psF(0, 0, 1, 2, 0, 0, 9, 18), "row": psF(0, 0, 2, 1, 0, 0, 18, 9), "uncovered": psF(0, 0, 1, 1, 0, 0, 9, 9)}
	for _, name := range []string{"witness", "row", "uncovered"} {
		r := psRun(t, s, reservationFilled(t, psPageGrant+short[name]-1), LaneOperation, builds[name])
		if any(r.err) != any(errOperationReservationCapacity) || s.state != storeOPEN {
			t.Fatalf("duplicate scope admitted: %s one byte below the envelope %v %s", name, r.err, s.state)
		}
		r.tuple(t, 1, 1, -1)
	}
	for _, name := range []string{"witness", "row", "uncovered"} {
		r := psRun(t, s, o, LaneOperation, builds[name])
		if r.err == nil || r.stage != 1 || s.state != storeOPEN {
			t.Fatalf("duplicate scope admitted: %s stage%d %s %v", name, r.stage, s.state, r.err)
		}
		psRefused(t, s, r, false, name)
	}
	// Two witness values from separate reads of generation 9 commit together with its delete.
	r := psRun(t, s, o, LaneOperation, func(reader *Reader) TreeOperationV1 {
		a, b := psScope(t, reader, 9), psScope(t, reader, 9)
		return TreeOperationV1{Pair: TreePairV1{ObsoleteDeletes: a.Rows, ObsoleteConsulted: []ObsoletePageWitnessV1{a.Witness, b.Witness}}}
	})
	r.tuple(t, 2, 3, -1)
	mustEnvironment(t, r.err)
	tsRead(t, s, TreeSchemaV1DBIs()[0], tsCounterKey(9), nil)
}

// Ordinary-target and Consulted overlap with a raw delete refuse.
func psOverlap(t *testing.T) {
	s, _, o := psStore(t)
	r := psRun(t, s, o, LaneOperation, func(reader *Reader) TreeOperationV1 {
		op := psRawDelete(t, 9)(reader)
		op.Pair.Mutations = []Mutation{{DBI: TreeSchemaV1DBIs()[0], Key: tsCounterKey(9), BeforePresent: true, AfterKind: 2, Literal: tsCounterLiteral(9, 2)}}
		return op
	})
	psRefused(t, s, r, false, "target overlap")
	r = psRun(t, s, o, LaneOperation, func(reader *Reader) TreeOperationV1 {
		op := psRawDelete(t, 9)(reader)
		op.Pair.Consulted = []ConsultedRow{{DBI: TreeSchemaV1DBIs()[0], Key: tsCounterKey(9)}}
		return op
	})
	psRefused(t, s, r, false, "consulted overlap")
	// A body selector equal to a rank-4 Consulted key and an undo-family selector whose family holds a
	// rank-5 Consulted key refuse; the same Consulted row beside a selector of another hash commits.
	for _, c := range []struct {
		kind LargeImageKindV1
		rank int
		size int
	}{{LargeImageBlockBodyV1, 4, 32}, {LargeImageUndoFamilyV1, 5, 33}} {
		scoped := func(hash byte) func(*Reader) TreeOperationV1 {
			return func(reader *Reader) TreeOperationV1 {
				op := psRawDelete(t, 9)(reader)
				op.Pair.Consulted = []ConsultedRow{{DBI: TreeSchemaV1DBIs()[c.rank], Key: make([]byte, c.size)}}
				op.Pair.LargeConsulted = []LargeImageSelectorV1{{Kind: c.kind, Hash: [32]byte{hash}}}
				return op
			}
		}
		r = psRun(t, s, o, LaneOperation, scoped(0))
		psRefused(t, s, r, false, fmt.Sprintf("selector kind %d over Consulted rank %d", c.kind, c.rank))
		s2, _, o2 := psStore(t)
		r = psRun(t, s2, o2, LaneOperation, scoped(1))
		r.tuple(t, 2, 3, -1)
		if r.err != nil {
			t.Fatalf("disjoint selector kind %d refused beside Consulted rank %d: %v", c.kind, c.rank, r.err)
		}
		psGone(t, s2, tsCounterKey(9))
	}
}

// psSelectorRun fills run with selectors of kind whose hashes are 0..len(run)-1.
func psSelectorRun(run []LargeImageSelectorV1, kind LargeImageKindV1) {
	for i := range run {
		run[i].Kind = kind
		binary.BigEndian.PutUint32(run[i].Hash[:], uint32(i))
	}
}

// Count capacity precedes unknown-kind/order and token content; zero hash is legal.
func psCounts(t *testing.T) {
	s, _, o := psStore(t)
	run := func(label string, capacity bool, extra uint64, edit func(*TreeOperationV1)) {
		r := psRunG(t, s, o, LaneOperation, psPageGrant+extra, func(reader *Reader) TreeOperationV1 {
			op := psRawDelete(t, 9)(reader)
			edit(&op)
			return op
		})
		psRefused(t, s, r, capacity, label)
	}
	// selectors builds one exactly sized array: the lead kinds, then bodies and families with hashes 0..n-1.
	selectors := func(bodies, families int, lead ...LargeImageKindV1) []LargeImageSelectorV1 {
		out := make([]LargeImageSelectorV1, len(lead)+bodies+families)
		for i, kind := range lead {
			out[i].Kind = kind
		}
		psSelectorRun(out[len(lead):len(lead)+bodies], LargeImageBlockBodyV1)
		psSelectorRun(out[len(lead)+bodies:], LargeImageUndoFamilyV1)
		return out
	}
	run("2881", true, 33*2881, func(op *TreeOperationV1) {
		op.Pair.LargeConsulted = selectors(1440, 1440, 0)
	})
	run("1441 bodies", true, 33*1442, func(op *TreeOperationV1) {
		op.Pair.LargeConsulted = selectors(1441, 0, 255)
	})
	run("1441 families", true, 33*1442, func(op *TreeOperationV1) { op.Pair.LargeConsulted = selectors(0, 1441, 3) })
	for _, kind := range []LargeImageKindV1{0, 3, 255} {
		run(fmt.Sprint("kind", kind), false, 0, func(op *TreeOperationV1) {
			op.Pair.LargeConsulted = []LargeImageSelectorV1{{Kind: kind}}
		})
	}
	// The selector order and duplicate checks need admitted scratch, so one byte below the envelope
	// (one delete, one witness, two selectors) refuses with the metadata charge first.
	for _, edit := range []func(*TreeOperationV1){
		func(op *TreeOperationV1) { op.Pair.LargeConsulted = []LargeImageSelectorV1{{Kind: 2}, {Kind: 1}} },
		func(op *TreeOperationV1) { op.Pair.LargeConsulted = []LargeImageSelectorV1{{Kind: 1}, {Kind: 1}} },
	} {
		r := psRun(t, s, reservationFilled(t, psPageGrant+psF(0, 0, 1, 1, 0, 2, 9, 9)-1), LaneOperation, func(reader *Reader) TreeOperationV1 {
			op := psRawDelete(t, 9)(reader)
			edit(&op)
			return op
		})
		if any(r.err) != any(errOperationReservationCapacity) || s.state != storeOPEN {
			t.Fatalf("scope metadata high-water differs: selector order one byte below the envelope %v %s", r.err, s.state)
		}
		r.tuple(t, 1, 1, -1)
	}
	run("order", false, 0, func(op *TreeOperationV1) { op.Pair.LargeConsulted = []LargeImageSelectorV1{{Kind: 2}, {Kind: 1}} })
	run("duplicate", false, 0, func(op *TreeOperationV1) {
		op.Pair.LargeConsulted = selectors(1, 0)[:1:1]
		op.Pair.LargeConsulted = append(op.Pair.LargeConsulted, op.Pair.LargeConsulted[0])
	})
	run("deletes plus witnesses", true, 8*maxUpdateMutations, func(op *TreeOperationV1) {
		op.Pair.ObsoleteDeletes = make([]ObsoleteRowV1, maxUpdateMutations)
	})
	// One delete under 1600000 copies of its witness: the envelope sum exceeds TreeLaneMaxBytes, and the
	// charge refuses with OPEN ahead of the duplicate witness check that needs its scratch.
	const copies = 1_600_000
	if psF(0, 0, 1, copies, 0, 0, 9, 9*copies) <= TreeLaneMaxBytes {
		t.Fatal("scope metadata high-water differs: saturated envelope below TreeLaneMaxBytes")
	}
	r := psRunG(t, s, o, LaneOperation, psPageGrant+8*copies, func(reader *Reader) TreeOperationV1 {
		op := psRawDelete(t, 9)(reader)
		witnesses := make([]ObsoletePageWitnessV1, copies)
		for i := range witnesses {
			witnesses[i] = op.Pair.ObsoleteConsulted[0]
		}
		op.Pair.ObsoleteConsulted = witnesses
		return op
	})
	if any(r.err) != any(errOperationReservationCapacity) || s.state != storeOPEN {
		t.Fatalf("scope metadata high-water differs: saturated envelope %v %s", r.err, s.state)
	}
	r.tuple(t, 1, 1, -1)
	tsRead(t, s, TreeSchemaV1DBIs()[0], tsCounterKey(9), tsCounterLiteral(9, 1))
	// At the four bounds below (deletes plus witnesses, 2880 selectors, 1440 bodies, 1440 families) the
	// count admits and the next refusal is "invalid Update Batch".
	run("deletes plus witnesses at bound", false, 8*maxUpdateMutations, func(op *TreeOperationV1) {
		op.Pair.ObsoleteDeletes = make([]ObsoleteRowV1, maxUpdateMutations-1)
	})
	run("2880", false, 33*2880, func(op *TreeOperationV1) {
		op.Pair.LargeConsulted = selectors(1440, 1439, 0)
	})
	run("1440 bodies", false, 33*1441, func(op *TreeOperationV1) {
		op.Pair.LargeConsulted = selectors(1440, 0, 255)
	})
	run("1440 families", false, 33*1441, func(op *TreeOperationV1) {
		op.Pair.LargeConsulted = selectors(0, 1440, 3)
	})
	// Counts 1 and 1440 of one known kind commit; the first selector's hash is zero.
	for _, n := range []int{1, 1440} {
		s2, _, o2 := psStore(t)
		r := psRunG(t, s2, o2, LaneOperation, psPageGrant+33*uint64(n), func(reader *Reader) TreeOperationV1 {
			op := psRawDelete(t, 9)(reader)
			op.Pair.LargeConsulted = selectors(n, 0)
			return op
		})
		r.tuple(t, 2, 3, -1)
		mustEnvironment(t, r.err)
		tsRead(t, s2, TreeSchemaV1DBIs()[0], tsCounterKey(9), nil)
	}
}

// The metadata envelope is charged before allocation and one byte less refuses at admission with
// OPEN; the scoped read window is a separate same-account charge refused after the section begins.
func psMetadata(t *testing.T) {
	s, _, o := psStore(t)
	f := psF(0, 0, 1, 1, 0, 0, 9, 9)
	if got := treeScopeBytesV1(&TreePairV1{}); got != psF(0, 0, 0, 0, 0, 0, 0, 0) {
		t.Fatalf("scope metadata high-water differs: empty %d", got)
	}
	r := psRun(t, s, reservationFilled(t, psPageGrant+f-1), LaneOperation, psRawDelete(t, 9))
	if any(r.err) != any(errOperationReservationCapacity) || s.state != storeOPEN {
		t.Fatalf("scope metadata high-water differs: one byte below the envelope %v %s", r.err, s.state)
	}
	r.tuple(t, 1, 1, -1)
	tsRead(t, s, TreeSchemaV1DBIs()[0], tsCounterKey(9), tsCounterLiteral(9, 1))
	if s.state != storeOPEN {
		t.Fatal("admission metadata refusal did not leave OPEN", s.state)
	}
	var maxKey uint64
	mustEnvironment(t, s.View(func(reader *Reader) error { maxKey = reader.maxKey; return nil }))
	window := 4 * (maxKey + 1)
	// The envelope alone admits; the scoped preflight window then refuses after beginTreeSectionV1 (CLOSED).
	r = psRun(t, s, reservationFilled(t, psPageGrant+f+window-1), LaneOperation, psRawDelete(t, 9))
	if any(r.err) != any(errOperationReservationCapacity) {
		t.Fatalf("scope operand window not funded: %v", r.err)
	}
	r.tuple(t, 1, 1, -1)
	tsConsumed(t, s, o, 1, errOperationReservationCapacity)
	s2, _, o2 := psStore(t)
	// Bound equality: exactly the caller grant, envelope and window remaining admits the raw-only plan.
	r = psRun(t, s2, reservationFilled(t, psPageGrant+f+window), LaneOperation, psRawDelete(t, 9))
	r.tuple(t, 2, 3, -1)
	mustEnvironment(t, r.err)
	tsRead(t, s2, TreeSchemaV1DBIs()[0], tsCounterKey(9), nil)
	tsFollowing(t, s2, o2)
}

// The successor of a key shorter than the bound is one exact-capacity copy with a trailing zero byte.
func psSuccessor(t *testing.T) {
	key := []byte{1, 2, 3}
	var next []byte
	allocs := testing.AllocsPerRun(100, func() { next = largeImageAdvance(key, 8) })
	if allocs != 1 || len(next) != 4 || cap(next) != 4 || !bytes.Equal(next, []byte{1, 2, 3, 0}) || &next[0] == &key[0] {
		t.Fatalf("scope successor copy differs: allocs%v len%d cap%d %x", allocs, len(next), cap(next), next)
	}
	// A maximum-width successor is one copy whose capacity equals its length.
	wide := bytes.Repeat([]byte{7}, 77)
	allocs = testing.AllocsPerRun(100, func() { next = largeImageAdvance(wide, 77) })
	if allocs != 1 || len(next) != 77 || cap(next) != 77 || next[76] != 8 || wide[76] != 7 {
		t.Fatalf("scope successor capacity differs: allocs%v len%d cap%d", allocs, len(next), cap(next))
	}
	carried := append(bytes.Repeat([]byte{7}, 74), 9, 255, 255)
	next = largeImageAdvance(carried, 77)
	if len(next) != 75 || cap(next) != 75 || next[74] != 10 {
		t.Fatalf("scope successor capacity differs: carried len%d cap%d", len(next), cap(next))
	}
	if next = largeImageAdvance([]byte{255, 255}, 2); next != nil {
		t.Fatalf("scope successor copy differs: %x", next)
	}
}

// The borrowed native key is ordered against the seek before its one copy (a refused key allocates
// only its error), and a residual stream drops its seek field before the fetch.
func psKeySlotOrder(t *testing.T) {
	seek := []byte{5, 5}
	below, above := []byte{5, 4, 9}, []byte{5, 6}
	errAllocs := testing.AllocsPerRun(100, func() { _ = largeImageShapeError() })
	var err error
	allocs := testing.AllocsPerRun(100, func() { _, err = largeNativeKey(unsafe.Pointer(&below[0]), 3, 8, seek) })
	if allocs != errAllocs || err == nil {
		t.Fatalf("scope key slot order differs: refused key allocs%v error allocs%v %v", allocs, errAllocs, err)
	}
	var key []byte
	allocs = testing.AllocsPerRun(100, func() { key, err = largeNativeKey(unsafe.Pointer(&above[0]), 2, 8, seek) })
	if allocs != 1 || err != nil || !bytes.Equal(key, above) || cap(key) != 2 || &key[0] == &above[0] {
		t.Fatalf("scope key slot order differs: admitted key allocs%v cap%d %v", allocs, cap(key), err)
	}
	stream := largeResidualStream{reader: &Reader{}, selector: LargeImageSelectorV1{Kind: LargeImageUndoFamilyV1}, seek: []byte{1}}
	if _, err = stream.next(); err == nil || stream.seek != nil {
		t.Fatalf("scope key slot order differs: seek field %x held across the fetch: %v", stream.seek, err)
	}
}

// Owned raw rows, raw target keys, control keys and selectors have capacity equal to their charged
// length or count; the inputs are sized where an appended or cloned copy rounds its capacity up.
func psOwnedCapacity(t *testing.T) {
	reader := &Reader{updateOld: true, format: 3}
	prefix := bytes.Repeat([]byte{7}, 76)
	witness := &obsoleteWitness{reader: reader, domain: obsoleteDomain{rank: 8, prefix: prefix, end: true}}
	deletes := make([]ObsoleteRowV1, 5)
	for i := range deletes {
		deletes[i] = ObsoleteRowV1{span: &obsoleteSpan{reader: reader, rank: 8, key: append(bytes.Clone(prefix), byte(5-i))}}
	}
	batch := Batch{ObsoleteDeletes: deletes, ObsoleteConsulted: []ObsoletePageWitnessV1{{scope: witness}}}
	rows, err := obsoleteAdmitRows(batch, reader, nil)
	if err != nil || len(rows) != 5 || cap(rows) != 5 {
		t.Fatalf("scope owned capacity differs: rows len%d cap%d %v", len(rows), cap(rows), err)
	}
	plan, err := obsoleteCompileRows(batch, rows, make([]ownedMutation, 0, 5))
	if err != nil || len(plan) != 5 {
		t.Fatalf("scope owned capacity differs: plan %d %v", len(plan), err)
	}
	for _, m := range plan {
		if len(m.key) != 77 || cap(m.key) != 77 {
			t.Fatalf("scope owned capacity differs: target key len%d cap%d", len(m.key), cap(m.key))
		}
	}
	selectors := make([]LargeImageSelectorV1, 16)
	for i := range selectors {
		selectors[i] = LargeImageSelectorV1{Kind: LargeImageUndoFamilyV1, Hash: [32]byte{byte(i + 1)}}
	}
	scope, err := updateOwnedLarge(Batch{LargeConsulted: selectors, ObsoleteConsulted: batch.ObsoleteConsulted}, nil, 77)
	if err != nil || len(scope.selectors) != 16 || cap(scope.selectors) != 16 {
		t.Fatalf("scope owned capacity differs: selectors len%d cap%d %v", len(scope.selectors), cap(scope.selectors), err)
	}
	if len(scope.domains) != 1 || len(scope.domains[0].prefix) != 76 || cap(scope.domains[0].prefix) != 76 || &scope.domains[0].prefix[0] == &prefix[0] {
		t.Fatalf("scope owned capacity differs: control key %+v", scope.domains)
	}
}

// Ordinary counter targets and one raw counter delete share the aux cap 16384: 16384 ordinary rows
// plus the raw row exceed it, 16383 plus the raw row commit, and 16384 ordinary rows with the witness but
// no raw row commit (the raw row is what crosses the combined cap).
func psCombinedCap(t *testing.T) {
	for _, n := range []uint64{16384, 16383, 0} {
		witnessOnly := n == 0
		if witnessOnly {
			n = 16384
		}
		s, _, o := psStore(t)
		// The Mutations and one key/literal backing are each created once at their final size.
		mutations := func() []Mutation {
			out := make([]Mutation, n)
			backing := make([]byte, 25*n)
			for i := range out {
				g := 1000 + uint64(i)
				row := backing[25*i : 25*(i+1) : 25*(i+1)]
				row[0] = 0x10
				binary.BigEndian.PutUint64(row[1:9], g)
				binary.BigEndian.PutUint64(row[9:17], g)
				binary.BigEndian.PutUint64(row[17:25], 1)
				out[i] = Mutation{DBI: TreeSchemaV1DBIs()[0], Key: row[:9:9], AfterKind: 2, Literal: row[9:25:25]}
			}
			return out
		}
		grant := psPageGrant + n*(uint64(unsafe.Sizeof(Mutation{}))+uint64(len(tsCounterKey(1000))+len(tsCounterLiteral(1000, 1))))
		r := psRunG(t, s, o, LaneOperation, grant, func(reader *Reader) TreeOperationV1 {
			op := psRawDelete(t, 9)(reader)
			op.Pair.Mutations = mutations()
			if witnessOnly {
				op.Pair.ObsoleteDeletes = nil
			}
			return op
		})
		if n == 16384 && !witnessOnly {
			psRefused(t, s, r, true, "combined aux cap")
			continue
		}
		r.tuple(t, 2, 3, -1)
		mustEnvironment(t, r.err)
		if witnessOnly {
			tsRead(t, s, TreeSchemaV1DBIs()[0], tsCounterKey(9), tsCounterLiteral(9, 1))
			continue
		}
		psGone(t, s, tsCounterKey(9))
	}
}

// Store.Update on a format-3 store refuses before its callback; a Pair Mutation at rank 8 is "invalid Update Batch".
func psLegacy(t *testing.T) {
	s, _, o := psStore(t)
	calls := 0
	truth, stage, err := s.Update(func(*Reader) (Batch, error) { calls++; return Batch{}, nil })
	treeNativeError(t, err, operationUpdate, EngineClass("StateMismatch"), -30779, "tree store requires typed tree operation", nil)
	if truth != 1 || stage != 1 || calls != 0 {
		t.Fatal("format3 Store.Update reached its callback")
	}
	r := psRun(t, s, o, LaneOperation, func(reader *Reader) TreeOperationV1 {
		op := psRawDelete(t, 9)(reader)
		op.Pair.Mutations = []Mutation{{DBI: TreeSchemaV1DBIs()[8], Key: append(obsoleteGenerationLiteral(9), make([]byte, 38)...), AfterKind: 1}}
		return op
	})
	psRefused(t, s, r, false, "rank8 pair")
}
