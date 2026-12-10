//go:build cgo && (darwin || linux) && (amd64 || arm64)

package mdbx

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"sync"
	"testing"
	"time"
	"unsafe"
)

// One real Reader entry is the primary root/origin boundary. The independent
// tree fixture builder supplies expected digests and canonical node bytes.
func trRequestV1(t *testing.T, height uint64) (TreeRootReadV1, []TreeEventV1, []byte) {
	t.Helper()
	frame := tdFrame(37, 0, []byte{8, 9})
	body := append(initial148NativeLiteral(t), frame...)
	block := sha3.Sum256(body[:148])
	events := []TreeEventV1{{Kind: 2, Outpoint: TreeOutpointV1{Txid: tdTxid(37)}, FrameOffset: 148, FrameLength: uint32(len(frame))}}
	meta := TreeBlockV1{TxCount: 1, EventCount: 1}
	coverage := &TreeSourceCoverageV1{DatabaseID: [32]byte{7}, Generation: 1, Block: block, Height: height, HeaderBytes: 148, BodyKind: 1, CurrentBody: body, BlockMeta: meta}
	p := TreePrimitiveV1{Direction: 1, Kind: 1, Generation: 1, Block: block, Height: height, Undo: 2, Endpoint: TreeEndpointV1{Kind: 1, Height: height, BlockHash: block, CumulativeChainwork: [40]byte{39: 37}}, Coverage: coverage}
	p.Source = tsSource(func(pos TreePositionV1, _ *Reader, sink *TreeDeltaSinkV1) error {
		if pos != 1 {
			return fmt.Errorf("unexpected source position %d", pos)
		}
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
	parent := TreeEndpointV1{}
	if height != 0 {
		parent = TreeEndpointV1{Kind: 1, Height: height - 1, BlockHash: tdTxid(5), CumulativeChainwork: [40]byte{39: 37}}
	}
	return TreeRootReadV1{Primitive: p, Parent: parent}, events, frame
}

func trReadV1(t *testing.T, s *Store, o *OperationReservationOwner, request TreeRootReadV1, use func(*Reader, *OperationAccount, [32]byte, error)) (viewErr error) {
	t.Helper()
	mustEnvironment(t, o.WithOperation(TreeOperation, func(account *OperationAccount) error {
		viewErr = s.View(func(reader *Reader) error {
			before := append([]TreeOutpointV1(nil), request.Inputs...)
			root, err := reader.DeriveTreeRootV1(account, request)
			if !reflect.DeepEqual(append([]TreeOutpointV1(nil), request.Inputs...), before) {
				t.Fatal("root derivation changed borrowed input keys")
			}
			use(reader, account, root, err)
			return err
		})
		return nil
	}))
	if reservationLive(o) != 0 {
		t.Fatal("root method leaked its reservation")
	}
	return viewErr
}

func trSeedV1(t *testing.T, s *Store, o *OperationReservationOwner, rank uint8, key, value []byte) {
	t.Helper()
	var present bool
	mustEnvironment(t, s.View(func(reader *Reader) error {
		_, found, err := reader.Get(TreeSchemaV1DBIs()[rank], key)
		present = found
		return err
	}))
	op := TreeOperationV1{Pair: TreePairV1{Mutations: []Mutation{{DBI: TreeSchemaV1DBIs()[rank], Key: key, BeforePresent: present, AfterKind: 2, Literal: value}}}}
	result := tsRun(t, s, o, TreeOperation, op)
	result.tuple(t, 2, 3, -1)
	mustEnvironment(t, result.err)
}

func trEntryV1(key, value []byte) testTreeEntry {
	return testTreeEntry{k: [36]byte(key[8:]), v: value}
}

func trBindingV1(t *testing.T, generation uint64, endpoint TreeEndpointV1, entries ...testTreeEntry) []byte {
	return trBindingIDV1(t, [32]byte{7}, generation, endpoint, entries...)
}

func trBindingIDV1(t *testing.T, database [32]byte, generation uint64, endpoint TreeEndpointV1, entries ...testTreeEntry) []byte {
	t.Helper()
	entries = append([]testTreeEntry(nil), entries...)
	sort.Slice(entries, func(i, j int) bool { return bytes.Compare(entries[i].k[:], entries[j].k[:]) < 0 })
	var top *testTreeNode
	if len(entries) != 0 {
		root := testTreeBuild(generation, entries, map[string][]byte{})
		top = &root
	}
	binding := testTreeOldBinding(top, endpoint)
	binding.DatabaseID = database
	encoded, err := binding.Encode()
	mustEnvironment(t, err)
	return encoded
}

func trWantRootV1(t *testing.T, frame []byte, height uint64) [32]byte {
	t.Helper()
	key := tdUTXOKey(1, tdTxid(37), 0)
	value := tdFormed(frame, height, 1)
	root := testTreeBuild(1, []testTreeEntry{trEntryV1(key, value)}, map[string][]byte{})
	return root.digest
}

func TestTreeRootReadV1(t *testing.T) {
	t.Run("shared-admission", trAdmissionV1)
	t.Run("sorted-inputs", trInputsV1)
	t.Run("fresh-point-only-root", func(t *testing.T) {
		s, _, o := tsNew(t)
		request, _, frame := trRequestV1(t, 6)
		trSeedV1(t, s, o, 0, tsRootKey(1), trBindingV1(t, 1, request.Parent))
		// Malformed counters must be unconsumed by D. Covered UpdateTree keeps
		// its independent counter checks in TestTreeCoveredCountersV1.
		trSeedV1(t, s, o, 0, tsCounterKey(1), tsCounterLiteral(1, 0))
		before, err := s.Inspect()
		mustEnvironment(t, err)
		for range 2 {
			trReadV1(t, s, o, request, func(reader *Reader, _ *OperationAccount, root [32]byte, err error) {
				mustEnvironment(t, err)
				if root != trWantRootV1(t, frame, 6) || !reader.usable() {
					t.Fatalf("fresh root %x or Reader usability", root)
				}
			})
		}
		after, err := s.Inspect()
		mustEnvironment(t, err)
		if !reflect.DeepEqual(before, after) {
			t.Fatal("noncommitting root changed persistent image")
		}
	})
	t.Run("original-input-bytes", trOriginalV1)
	t.Run("original-input-groups", trOriginalGroupsV1)
	t.Run("closed-input-domain", trInvalidV1)
	t.Run("single-reservation-and-width", trBoundV1)
	t.Run("trusted-unchanged-subtree", trTrustedV1)
	t.Run("top-premises", trTopPremisesV1)
	t.Run("child-premises", trChildPremisesV1)
	t.Run("created-identities", trCreatedIdentitiesV1)
	t.Run("matching-premises", trMatchingPremisesV1)
	t.Run("formed-reinsertion", trReinsertV1)
}

func trTrustedV1(t *testing.T) {
	s, _, o := tsNew(t)
	request, _, frame := trRequestV1(t, 6)
	oldKey := tdUTXOKey(1, tdTxid(9), 0)
	oldValue := tdFormed(tdFrame(9, 0, nil), 5, 0)
	old := trEntryV1(oldKey, oldValue)
	trSeedV1(t, s, o, 0, tsRootKey(1), trBindingV1(t, 1, request.Parent, old))
	// The unused OLD subtree is trusted through its binding hash. Its missing
	// leaf row is not an extra spent-leaf authentication requirement.
	want := testTreeBuild(1, []testTreeEntry{old, trEntryV1(tdUTXOKey(1, tdTxid(37), 0), tdFormed(frame, 6, 1))}, map[string][]byte{})
	trReadV1(t, s, o, request, func(_ *Reader, _ *OperationAccount, root [32]byte, err error) {
		mustEnvironment(t, err)
		if root != want.digest {
			t.Fatalf("trusted unchanged subtree root %x want%x", root, want.digest)
		}
	})
}

func trOriginalV1(t *testing.T) {
	for _, variant := range []string{"equal", "missing-R", "absent-D", "value", "type", "data", "height", "coinbase"} {
		t.Run(variant, func(t *testing.T) {
			s, _, o := tsNew(t)
			request, _, _ := trRequestV1(t, 6)
			op := TreeOutpointV1{Txid: tdTxid(9), Vout: 3}
			key := tdUTXOKey(1, op.Txid, op.Vout)
			value := tdFormed(tdFrame(7, 0, []byte{4}), 5, 1)
			request.Inputs = []TreeOutpointV1{op}
			meta := TreeBlockV1{TxCount: 2, EventCount: 1}
			request.Primitive.Coverage.BlockMeta = meta
			request.Primitive.Source = tsSource(func(_ TreePositionV1, _ *Reader, sink *TreeDeltaSinkV1) error {
				if err := sink.BeginV1(meta); err != nil {
					return err
				}
				return sink.EventV1(TreeEventV1{Kind: 1, Outpoint: op, TxIndex: 1})
			})
			if variant == "absent-D" {
				trSeedNodesV1(t, s, o, request, trEntryV1(key, value))
			} else {
				seed, _, _ := trRequestV1(t, 5)
				frame := tdFrame(7, 0, []byte{4})
				seed.Primitive.Coverage.CurrentBody = append(initial148NativeLiteral(t), frame...)
				seed.Primitive.Source = tsSource(func(_ TreePositionV1, _ *Reader, sink *TreeDeltaSinkV1) error {
					if err := sink.BeginV1(TreeBlockV1{TxCount: 1, EventCount: 1}); err != nil {
						return err
					}
					return sink.EventV1(TreeEventV1{Kind: 2, Outpoint: op, FrameOffset: 148, FrameLength: uint32(len(frame))})
				})
				trPopulateV1(t, s, o, seed)
				request.Parent = seed.Primitive.Endpoint
			}
			switch variant {
			case "missing-R":
				request.Inputs = nil
			case "value":
				value[0]++
			case "type":
				value[8]++
			case "data":
				value[11]++
			case "height":
				value[len(value)-9]++
			case "coinbase":
				value[len(value)-1] = 0
			}
			if variant != "absent-D" && variant != "missing-R" {
				trSeedV1(t, s, o, 1, key, value)
			}
			before := trInputSnapshotV1(request.Inputs)
			trReadV1(t, s, o, request, func(reader *Reader, _ *OperationAccount, root [32]byte, err error) {
				if !reflect.DeepEqual(request.Inputs, before) {
					t.Fatal("original comparison changed borrowed inputs")
				}
				if variant != "missing-R" {
					mustEnvironment(t, err)
					if root != sha3.Sum256([]byte("RUBIN_UTXO_TREE_V1\x00")) || !reader.usable() || reader.failure != nil {
						t.Fatal("last original SPEND did not produce empty root")
					}
					return
				}
				treeNativeIntegrity(t, err, operationUpdate, nil)
				var engine *EngineError
				if root != ([32]byte{}) || !errors.As(err, &engine) || engine.TreeObservation != nil || reader.usable() || any(reader.failure) != any(err) {
					t.Fatalf("original-input refusal root%x err%v active%v", root, err, reader.usable())
				}
			})
		})
	}
}

func trGroupedRequestV1(t *testing.T, height uint64, paired bool) (TreeRootReadV1, []TreeEventV1, []TreeOutpointV1) {
	t.Helper()
	request, _, _ := trRequestV1(t, height)
	ops := []TreeOutpointV1{{Txid: [32]byte{31: 255}, Vout: 255}, {Txid: [32]byte{31: 255}, Vout: 256}, {Txid: [32]byte{0: 1}}}
	body := initial148NativeLiteral(t)
	var events []TreeEventV1
	inputs := make([]TreeOutpointV1, len(ops))
	// Increasing output indexes, but key order differs from arrival order.
	for _, i := range []int{2, 0, 1} {
		frame := tdFrame(7, 0, []byte{4})
		events = append(events, TreeEventV1{Kind: 2, Outpoint: ops[i], FrameOffset: uint64(len(body)), FrameLength: uint32(len(frame))})
		body = append(body, frame...)
		inputs[i] = ops[i]
	}
	if paired {
		for i, op := range ops {
			events = append(events, TreeEventV1{Kind: 1, Outpoint: op, TxIndex: 1, InputIndex: uint32(i)})
		}
	}
	meta := TreeBlockV1{TxCount: 2, EventCount: uint32(len(events))}
	request.Primitive.Coverage.CurrentBody, request.Primitive.Coverage.BlockMeta = body, meta
	request.Primitive.Source = tsSource(func(_ TreePositionV1, _ *Reader, sink *TreeDeltaSinkV1) error {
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
	return request, events, inputs
}

func trOriginalGroupsV1(t *testing.T) {
	for _, variant := range []string{"first", "middle", "last", "equal", "CREATE-SPEND", "SPEND-CREATE"} {
		t.Run(variant, func(t *testing.T) {
			s, _, o := tsNew(t)
			request, events, _ := trGroupedRequestV1(t, 6, variant == "CREATE-SPEND" || variant == "SPEND-CREATE")
			trSeedV1(t, s, o, 0, tsRootKey(1), trBindingV1(t, 1, request.Parent))
			if variant != "CREATE-SPEND" {
				seed, _, inputs := trGroupedRequestV1(t, 5, false)
				trPopulateV1(t, s, o, seed)
				request.Parent, request.Inputs = seed.Primitive.Endpoint, inputs
				for i := range 3 {
					if variant == "SPEND-CREATE" {
						events[i+3] = events[i]
						events[i+3].TxIndex = 1
					}
					events[i] = TreeEventV1{Kind: 1, Outpoint: events[i].Outpoint, TxIndex: 1, InputIndex: uint32(i)}
				}
				for i, name := range []string{"first", "middle", "last"} {
					if variant == name || variant == "SPEND-CREATE" && i == 1 {
						request.Inputs = append(request.Inputs[:i], request.Inputs[i+1:]...)
					}
				}
			}
			before := trInputSnapshotV1(request.Inputs)
			trReadV1(t, s, o, request, func(reader *Reader, _ *OperationAccount, root [32]byte, err error) {
				if !reflect.DeepEqual(request.Inputs, before) {
					t.Fatal("grouped original comparison changed borrowed inputs")
				}
				if variant == "equal" || variant == "CREATE-SPEND" {
					mustEnvironment(t, err)
					if root != sha3.Sum256([]byte("RUBIN_UTXO_TREE_V1\x00")) || !reader.usable() {
						t.Fatalf("grouped cancellation root %x active%v", root, reader.usable())
					}
					return
				}
				treeNativeIntegrity(t, err, operationUpdate, nil)
				var engine *EngineError
				if root != ([32]byte{}) || !errors.As(err, &engine) || engine.TreeObservation != nil || reader.usable() || any(reader.failure) != any(err) {
					t.Fatalf("grouped missing R root%x err%v active%v", root, err, reader.usable())
				}
			})
		})
	}
}

// trEventsV1 supplies actual ordered events and complete valid CREATE frames.
func trEventsV1(t *testing.T, events ...TreeEventV1) TreeRootReadV1 {
	t.Helper()
	request, _, _ := trRequestV1(t, 6)
	body := initial148NativeLiteral(t)
	for i := range events {
		events[i].TxIndex = uint32(i + 1)
		if events[i].Kind == 2 {
			frame := tdFrame(7, 0, nil)
			events[i].FrameOffset, events[i].FrameLength = uint64(len(body)), uint32(len(frame))
			body = append(body, frame...)
		}
	}
	meta := TreeBlockV1{TxCount: uint32(len(events) + 1), EventCount: uint32(len(events))}
	request.Primitive.Coverage.CurrentBody, request.Primitive.Coverage.BlockMeta = body, meta
	request.Primitive.Source = tsSource(func(_ TreePositionV1, _ *Reader, sink *TreeDeltaSinkV1) error {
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
	return request
}

func trPremiseV1(op TreeOutpointV1) testTreeEntry {
	return trEntryV1(tdUTXOKey(1, op.Txid, op.Vout), tdFormed(tdFrame(7, 0, nil), 5, 0))
}

// trNodeSourceV1 recreates the supplied formed values through admitted CREATEs.
func trNodeSourceV1(t *testing.T, entries []testTreeEntry) TreeRootReadV1 {
	t.Helper()
	height := binary.LittleEndian.Uint64(entries[0].v[len(entries[0].v)-9:])
	var frames []byte
	var events []TreeEventV1
	for i, entry := range entries {
		n := len(entry.v) - 9
		if binary.LittleEndian.Uint64(entry.v[n:]) != height || entry.v[n+8] > 1 {
			t.Fatal("node fixture requires one height and canonical coinbase tags")
		}
		txIndex := uint32(i + 1)
		if entry.v[n+8] == 1 {
			txIndex = 0
		}
		op := TreeOutpointV1{Txid: [32]byte(entry.k[:32]), Vout: binary.BigEndian.Uint32(entry.k[32:])}
		events = append(events, TreeEventV1{Kind: 2, Outpoint: op, TxIndex: txIndex, FrameOffset: uint64(148 + len(frames)), FrameLength: uint32(n)})
		frames = append(frames, entry.v[:n]...)
	}
	meta := TreeBlockV1{TxCount: uint32(len(entries) + 1), EventCount: uint32(len(entries))}
	op := tsCoveredDelta(t, height, 0x47, meta, events, frames)
	return TreeRootReadV1{Primitive: op.Primitives[0]}
}

// trSeedNodesV1 uses the writer for nodes, then removes its logical rows.
func trSeedNodesV1(t *testing.T, s *Store, o *OperationReservationOwner, request TreeRootReadV1, entries ...testTreeEntry) testTreeNode {
	t.Helper()
	entries = append([]testTreeEntry(nil), entries...)
	sort.Slice(entries, func(i, j int) bool { return bytes.Compare(entries[i].k[:], entries[j].k[:]) < 0 })
	rows := map[string][]byte{}
	top := testTreeBuild(1, entries, rows)
	trPopulateV1(t, s, o, trNodeSourceV1(t, entries))
	var mutations []Mutation
	for _, entry := range entries {
		key := append(binary.BigEndian.AppendUint64(nil, 1), entry.k[:]...)
		tsRead(t, s, TreeSchemaV1DBIs()[1], key, entry.v)
		mutations = append(mutations, Mutation{DBI: TreeSchemaV1DBIs()[1], Key: key, BeforePresent: true, AfterKind: 1})
	}
	result := tsRun(t, s, o, TreeOperation, TreeOperationV1{Pair: TreePairV1{Mutations: mutations}})
	result.tuple(t, 2, 3, -1)
	mustEnvironment(t, result.err)
	for _, mutation := range mutations {
		tsRead(t, s, mutation.DBI, mutation.Key, nil)
	}
	trSeedV1(t, s, o, 0, tsRootKey(1), trBindingV1(t, 1, request.Parent, entries...))
	keys := make([]string, 0, len(rows))
	for key := range rows {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		raw, err := hex.DecodeString(key[2:])
		mustEnvironment(t, err)
		tsRead(t, s, TreeSchemaV1DBIs()[8], raw, rows[key])
	}
	return top
}

func trSemanticV1(t *testing.T, request TreeRootReadV1, reader *Reader, account *OperationAccount, root [32]byte, err error) {
	t.Helper()
	trSemanticAssertionV1(t, request, reader, account, root, err)()
}

// Defer tuple assertions when native counters must also diagnose a mutant.
func trSemanticAssertionV1(t *testing.T, request TreeRootReadV1, reader *Reader, account *OperationAccount, root [32]byte, err error) func() {
	t.Helper()
	usable, failure := reader.usable(), reader.failure
	nextRoot, next := reader.DeriveTreeRootV1(account, request)
	first := reader.failure
	return func() {
		t.Helper()
		treeNativeError(t, err, "update", "Integrity", -30796, "invalid tree native representation", nil)
		engine, _ := directTestEngineError(err)
		if engine.TreeObservation != nil || root != ([32]byte{}) || usable || any(failure) != any(err) {
			t.Fatalf("semantic integrity/no-result root%x error%v active%v", root, err, usable)
		}
		treeNativeError(t, next, "get", "InvalidInput", 22, "Reader is not active", nil)
		if nextRoot != ([32]byte{}) || any(first) != any(err) {
			t.Fatal("semantic refusal lost the first cause or allowed a sibling")
		}
	}
}

func trTopPremisesV1(t *testing.T) {
	a, b, pad := TreeOutpointV1{Txid: [32]byte{0: 0x10}}, TreeOutpointV1{Txid: [32]byte{0: 0x70}}, TreeOutpointV1{Txid: [32]byte{0: 0xe0}}
	for _, variant := range []string{"empty-digest-empty-top", "empty-digest-nonempty-top", "empty-top-nonempty-digest", "other-leaf", "outside-prefix", "no-group-last", "no-group-first"} {
		t.Run(variant, func(t *testing.T) {
			s, _, o := tsNew(t)
			request := trEventsV1(t, TreeEventV1{Kind: 1, Outpoint: a}, TreeEventV1{Kind: 2, Outpoint: pad})
			request.Inputs = []TreeOutpointV1{a, b}
			if variant == "empty-digest-empty-top" || variant == "empty-digest-nonempty-top" || variant == "empty-top-nonempty-digest" {
				request.Inputs = []TreeOutpointV1{a}
			}
			entries := []testTreeEntry{trPremiseV1(a)}
			switch variant {
			case "other-leaf":
				entries = []testTreeEntry{trPremiseV1(b)}
			case "outside-prefix":
				other := a
				other.Txid[0] = 0x18
				entries = append(entries, trPremiseV1(other))
			case "no-group-first":
				request.Inputs = []TreeOutpointV1{{Txid: [32]byte{0: 0x05}}, a}
			}
			trSeedNodesV1(t, s, o, request, entries...)
			binding, err := DecodeRootBindingV1(trBindingV1(t, 1, request.Parent, entries...))
			mustEnvironment(t, err)
			if variant == "empty-digest-empty-top" || variant == "empty-digest-nonempty-top" {
				binding.RootDigest = sha3.Sum256([]byte("RUBIN_UTXO_TREE_V1\x00"))
			}
			if variant == "empty-digest-empty-top" || variant == "empty-top-nonempty-digest" {
				binding.Top = TreeTopV1{Kind: 0}
			}
			encoded, err := binding.Encode()
			mustEnvironment(t, err)
			trSeedV1(t, s, o, 0, tsRootKey(1), encoded)
			trReadV1(t, s, o, request, func(r *Reader, account *OperationAccount, root [32]byte, err error) {
				trSemanticV1(t, request, r, account, root, err)
			})
		})
	}
}

func trChildPremisesV1(t *testing.T) {
	for _, variant := range []string{"zero-leaf", "one-leaf", "zero-prefix", "one-prefix", "first-fits-last-misses", "first-misses-last-fits"} {
		t.Run(variant, func(t *testing.T) {
			s, _, o := tsNew(t)
			dirty := TreeOutpointV1{Txid: [32]byte{0: 0x80}}
			missing, child := TreeOutpointV1{}, TreeOutpointV1{Txid: [32]byte{0: 0x40}}
			pad := TreeOutpointV1{Txid: [32]byte{0: 0x60}}
			if variant == "one-leaf" || variant == "one-prefix" {
				dirty, missing, child = TreeOutpointV1{}, dirty, TreeOutpointV1{Txid: [32]byte{0: 0xc0}}
			}
			inputs := []TreeOutpointV1{missing, dirty}
			entries := []testTreeEntry{trPremiseV1(dirty), trPremiseV1(child)}
			events := []TreeEventV1{{Kind: 1, Outpoint: dirty}, {Kind: 2, Outpoint: pad}}
			if variant == "zero-prefix" || variant == "one-prefix" {
				other := child
				other.Txid[0]++
				entries = append(entries, trPremiseV1(other))
			}
			if variant == "first-fits-last-misses" || variant == "first-misses-last-fits" {
				first, last := TreeOutpointV1{Txid: [32]byte{0: 0x10}}, TreeOutpointV1{Txid: [32]byte{0: 0x20}}
				child = first
				if variant == "first-misses-last-fits" {
					child = last
				}
				inputs = []TreeOutpointV1{first, last, dirty}
				entries = []testTreeEntry{trPremiseV1(child), trPremiseV1(dirty)}
				events = append(events, TreeEventV1{Kind: 2, Outpoint: TreeOutpointV1{Txid: [32]byte{0: 0xe0}}})
			}
			sort.Slice(inputs, func(i, j int) bool {
				return bytes.Compare(tdUTXOKey(1, inputs[i].Txid, inputs[i].Vout), tdUTXOKey(1, inputs[j].Txid, inputs[j].Vout)) < 0
			})
			request := trEventsV1(t, events...)
			request.Inputs = inputs
			trSeedNodesV1(t, s, o, request, entries...)
			trReadV1(t, s, o, request, func(r *Reader, account *OperationAccount, root [32]byte, err error) {
				trSemanticV1(t, request, r, account, root, err)
			})
		})
	}
}

func trCreatedIdentitiesV1(t *testing.T) {
	for _, place := range []string{"top", "zero-child", "one-child"} {
		for _, length := range []int{1, 2, 4} {
			t.Run(fmt.Sprintf("%s/events%d", place, length), func(t *testing.T) {
				s, _, o := tsNew(t)
				created, dirty := TreeOutpointV1{Txid: [32]byte{0: 0xc0}}, TreeOutpointV1{}
				if place == "zero-child" {
					created, dirty = TreeOutpointV1{Txid: [32]byte{0: 0x40}}, TreeOutpointV1{Txid: [32]byte{0: 0x80}}
				}
				var events []TreeEventV1
				var inputs []TreeOutpointV1
				entries := []testTreeEntry{trPremiseV1(created)}
				if place != "top" {
					events = append(events, TreeEventV1{Kind: 1, Outpoint: dirty})
					inputs = []TreeOutpointV1{dirty}
					entries = append(entries, trPremiseV1(dirty))
				}
				for i := range length {
					events = append(events, TreeEventV1{Kind: TreeEventKindV1(2 - i%2), Outpoint: created})
				}
				request := trEventsV1(t, events...)
				request.Inputs = inputs
				trSeedNodesV1(t, s, o, request, entries...)
				trReadV1(t, s, o, request, func(r *Reader, account *OperationAccount, root [32]byte, err error) {
					trSemanticV1(t, request, r, account, root, err)
				})
			})
		}
	}
}

func trMatchingPremisesV1(t *testing.T) {
	for _, variant := range []string{"depth0-both", "depth287-both", "vout-boundaries", "raw-txid-boundaries", "zero-side", "one-side", "empty-P", "no-group-many", "opaque-canceled"} {
		t.Run(variant, func(t *testing.T) {
			s, _, o := tsNew(t)
			ops := []TreeOutpointV1{{}, {Txid: [32]byte{0: 0x80}}}
			switch variant {
			case "depth287-both":
				ops[1] = TreeOutpointV1{Vout: 1}
			case "vout-boundaries":
				ops = []TreeOutpointV1{{Vout: 255}, {Vout: 256}, {Vout: 4294967295}}
			case "raw-txid-boundaries":
				ops[1].Txid = [32]byte{0: 255, 31: 255}
				var maximum [32]byte
				for i := range maximum {
					maximum[i] = 255
				}
				ops = append(ops, TreeOutpointV1{Txid: maximum})
			}
			var entries, final []testTreeEntry
			var events []TreeEventV1
			for _, op := range ops {
				entries = append(entries, trPremiseV1(op))
				events = append(events, TreeEventV1{Kind: 1, Outpoint: op})
			}
			inputs := append([]TreeOutpointV1(nil), ops...)
			if variant == "zero-side" || variant == "one-side" {
				i := 0
				if variant == "one-side" {
					i = 1
				}
				inputs, events = inputs[i:i+1], events[i:i+1]
				final = append(final, entries[1-i])
			}
			if variant == "no-group-many" || variant == "opaque-canceled" {
				pad := TreeOutpointV1{Txid: [32]byte{0: 0xc0}}
				events = []TreeEventV1{{Kind: 2, Outpoint: pad}, {Kind: 1, Outpoint: pad}}
				final = append(final, entries...)
				if variant == "opaque-canceled" {
					inputs = nil
					events[0].Outpoint, events[1].Outpoint = ops[0], ops[0]
				}
			}
			if variant == "empty-P" {
				fresh := TreeOutpointV1{Txid: [32]byte{0: 0x40}}
				inputs, events = nil, []TreeEventV1{{Kind: 2, Outpoint: fresh}}
				final = append(append(final, entries[0]), trEntryV1(tdUTXOKey(1, fresh.Txid, fresh.Vout), tdFormed(tdFrame(7, 0, nil), 6, 0)), entries[1])
			}
			request := trEventsV1(t, events...)
			request.Inputs = inputs
			trSeedNodesV1(t, s, o, request, entries...)
			want := sha3.Sum256([]byte("RUBIN_UTXO_TREE_V1\x00"))
			if len(final) != 0 {
				want = testTreeBuild(1, final, map[string][]byte{}).digest
			}
			trReadV1(t, s, o, request, func(r *Reader, _ *OperationAccount, root [32]byte, err error) {
				mustEnvironment(t, err)
				if root != want || !r.usable() || r.failure != nil {
					t.Fatalf("matching premise root%x want%x error%v", root, want, err)
				}
			})
		})
	}
}

func trReinsertV1(t *testing.T) {
	for _, equal := range []bool{false, true} {
		t.Run(fmt.Sprintf("equal-%v", equal), func(t *testing.T) {
			s, _, o := tsNew(t)
			op := TreeOutpointV1{Txid: tdTxid(9), Vout: 3}
			request := trEventsV1(t, TreeEventV1{Kind: 1, Outpoint: op}, TreeEventV1{Kind: 2, Outpoint: op})
			request.Inputs = []TreeOutpointV1{op}
			final := trEntryV1(tdUTXOKey(1, op.Txid, op.Vout), tdFormed(tdFrame(7, 0, nil), 6, 0))
			old := trPremiseV1(op)
			if equal {
				old = final
			}
			trSeedNodesV1(t, s, o, request, old)
			want := testTreeBuild(1, []testTreeEntry{final}, map[string][]byte{}).digest
			trReadV1(t, s, o, request, func(r *Reader, _ *OperationAccount, root [32]byte, err error) {
				mustEnvironment(t, err)
				if root != want || !r.usable() || r.failure != nil {
					t.Fatalf("formed final value root%x want%x", root, want)
				}
			})
		})
	}
}

func trAdmissionRefusedV1(t *testing.T, reader *Reader, account *OperationAccount, owner *OperationReservationOwner, request TreeRootReadV1, op engineOperation, diagnostic string) {
	t.Helper()
	active, failure, held := false, error(nil), reservationLive(owner)
	if reader != nil {
		active, failure = reader.active.Load(), reader.failure
	}
	for _, derive := range []bool{false, true} {
		err := reader.CheckTreeRootReadV1(account, request)
		if derive {
			var root [32]byte
			root, err = reader.DeriveTreeRootV1(account, request)
			if root != ([32]byte{}) {
				t.Fatal("admission refusal produced root")
			}
		}
		treeNativeError(t, err, op, EngineClass("InvalidInput"), 22, diagnostic, nil)
		var engine *EngineError
		if !errors.As(err, &engine) || engine.TreeObservation != nil || reservationLive(owner) != held {
			t.Fatal("admission observed or changed account charge")
		}
		if reader != nil && (reader.active.Load() != active || any(reader.failure) != any(failure)) {
			t.Fatal("admission changed Reader state")
		}
	}
}

func trAdmissionV1(t *testing.T) {
	s, _, o := tsNew(t)
	request, _, _ := trRequestV1(t, 0)
	request.Primitive.Source = trCountingSourceV1(request.Primitive.Source, t)
	var closed *OperationAccount
	mustEnvironment(t, o.WithOperation(TreeOperation, func(a *OperationAccount) error { closed = a; return nil }))
	var expired *Reader
	mustEnvironment(t, s.View(func(r *Reader) error { expired = r; return nil }))
	mustEnvironment(t, o.WithOperation(TreeOperation, func(account *OperationAccount) error {
		for _, reader := range []*Reader{nil, {}, expired} {
			trAdmissionRefusedV1(t, reader, nil, o, request, operationGet, "Reader is not active")
			trAdmissionRefusedV1(t, reader, account, o, request, operationGet, "Reader is not active")
		}
		return s.View(func(reader *Reader) error {
			copied := &Reader{self: reader, txn: reader.txn, dbis: reader.dbis, format: 3, databaseID: reader.databaseID, treeConfig: reader.treeConfig}
			copied.active.Store(true)
			trAdmissionRefusedV1(t, copied, nil, o, request, operationGet, "Reader is not active")
			trAdmissionRefusedV1(t, copied, account, o, request, operationGet, "Reader is not active")
			for _, invalid := range []*OperationAccount{nil, {}, closed} {
				trAdmissionRefusedV1(t, reader, invalid, o, request, operationUpdate, "invalid tree delta")
			}
			mustEnvironment(t, o.WithOperation(LaneOperation, func(a *OperationAccount) error {
				trAdmissionRefusedV1(t, reader, a, o, request, operationUpdate, "invalid tree delta")
				return nil
			}))
			bad := request
			bad.Parent.Kind = 1
			mustEnvironment(t, account.WithReservation(402653184, func() error {
				trAdmissionRefusedV1(t, reader, account, o, bad, operationUpdate, "invalid tree delta")
				mustEnvironment(t, reader.CheckTreeRootReadV1(account, request))
				return nil
			}))
			fresh, _, _ := trRequestV1(t, 0)
			_, err := reader.DeriveTreeRootV1(account, fresh)
			return err
		})
	}))
	for _, tree := range []bool{false, true} {
		path := filepath.Join(t.TempDir(), "admission")
		var foreign *Store
		var err error
		if tree {
			foreign, err = CreateTreeV1(path, environmentConfig(), [32]byte{8})
		} else {
			foreign, err = Create(path, environmentConfig())
		}
		mustEnvironment(t, err)
		for _, height := range []uint64{0, 6} {
			request, _, _ := trRequestV1(t, height)
			request.Primitive.Source = trCountingSourceV1(request.Primitive.Source, t)
			mustEnvironment(t, o.WithOperation(TreeOperation, func(a *OperationAccount) error {
				return foreign.View(func(r *Reader) error {
					if tree {
						trAdmissionRefusedV1(t, r, a, o, request, operationUpdate, "invalid tree delta")
					} else {
						trAdmissionRefusedV1(t, r, nil, o, request, operationGet, "tree Reader required")
						trAdmissionRefusedV1(t, r, a, o, request, operationGet, "tree Reader required")
					}
					return nil
				})
			}))
		}
		mustEnvironment(t, foreign.Close())
	}
}

func trInputsV1(t *testing.T) {
	for _, variant := range []string{"descending", "duplicate"} {
		t.Run(variant, func(t *testing.T) {
			s, _, o := tsNew(t)
			request, _, inputs := trGroupedRequestV1(t, 6, false)
			trSeedV1(t, s, o, 0, tsRootKey(1), trBindingV1(t, 1, request.Parent))
			request.Inputs = inputs
			switch variant {
			case "descending":
				inputs[0], inputs[1] = inputs[1], inputs[0]
			case "duplicate":
				inputs[1] = inputs[0]
			}
			before := trInputSnapshotV1(request.Inputs)
			request.Primitive.Source = trCountingSourceV1(request.Primitive.Source, t)
			mustEnvironment(t, o.WithOperation(TreeOperation, func(a *OperationAccount) error {
				return s.View(func(r *Reader) error {
					trAdmissionRefusedV1(t, r, a, o, request, operationUpdate, "invalid tree delta")
					mustEnvironment(t, a.WithReservation(402653184, func() error {
						trAdmissionRefusedV1(t, r, a, o, request, operationUpdate, "invalid tree delta")
						return nil
					}))
					if !reflect.DeepEqual(request.Inputs, before) {
						t.Fatal("native loan changed descriptors or suffixes")
					}
					return nil
				})
			}))
		})
	}
}

func trInputSnapshotV1(inputs []TreeOutpointV1) []TreeOutpointV1 {
	return append([]TreeOutpointV1(nil), inputs...)
}

func BenchmarkTreeRootInputsV1(b *testing.B) {
	for _, count := range []int{64, 512, 4096} {
		inputs := make([]TreeOutpointV1, count)
		keys := make([][]byte, count)
		value := tdFormed(tdFrame(7, 0, []byte{4}), 5, 1)
		for i := range inputs {
			inputs[i] = TreeOutpointV1{Txid: tdTxid(9), Vout: uint32(i)}
			keys[i] = tdUTXOKey(1, tdTxid(9), uint32(i))
		}
		b.Run(fmt.Sprintf("validate-%d", count), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if err := treeRootReadInputsV1(inputs); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(fmt.Sprintf("original-%d", count), func(b *testing.B) {
			old := &treeRootOldV1{inputs: inputs}
			image := treeImageV1{value: value, present: true}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if err := old.originalV1(keys[i%count], image); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestTreeRootReadCandidate(t *testing.T) {
	t.Run("admission", trCandidateAdmission)
	t.Run("attempt_before_qualification", trCandidateEarlyAttempt)
	t.Run("stale_work", trCandidateStaleWork)
	t.Run("empty_source", trCandidateEmptySource)
	t.Run("funded_key_premise", trCandidateFundedPremise)
	t.Run("binding_error", trCandidateBindingError)
	t.Run("unfunded_current", trCandidateUnfundedCurrent)
	t.Run("body_and_funding", trCandidateBodyFunding)
	t.Run("scope_ceiling", trCandidateCeiling)
	t.Run("facts_funding", trCandidateFacts)
	t.Run("derivation_capacity", trCandidateDerivationCapacity)
	t.Run("scope_expiry", trCandidateExpiry)
	t.Run("scope_unwind", trCandidateUnwind)
	t.Run("option_bearing_authority", trCandidateOrdinaryAuthority)
	t.Run("empty_current_index", trCandidateEmptyIndex)
	t.Run("control_layout", func(t *testing.T) {
		fixed := unsafe.Sizeof(candidateRootScopeStateV1{}) + unsafe.Sizeof(operationAccountState{}) +
			4*unsafe.Sizeof(operationHold{}) + unsafe.Sizeof(candidateFactHoldV1{}) + 512
		authority := unsafe.Sizeof(authorityDecodeControl{}) + unsafe.Sizeof(authorityInspection{}) +
			unsafe.Sizeof(TreeAuthorityV1{}) + unsafe.Sizeof(canonicalTipRow{})
		if fixed > 1024 || authority > 4096 {
			t.Fatalf("native candidate control layout %d/%d", fixed, authority)
		}
		if treeStepBytesV1+treeValueBytesV1+treeNodeWorkBytesV1 != 288440 || unsafe.Sizeof(TreeOutpointV1{}) != 36 {
			t.Fatal("candidate root descriptor or native workspace width changed")
		}
	})
}

func trCandidateOrdinaryAuthority(t *testing.T) {
	s, owner, selection, body, _ := trCandidateSetup(t)
	authority := treeAuthorityFixture(modelOrdinary(3, 1, 2, 1, 1, 0, 0))
	encoded, err := authority.Encode()
	mustEnvironment(t, err)
	trSeedV1(t, s, owner, 0, []byte{2}, encoded)
	selection.Generation = 3
	trCandidateQualification(t, s, owner, selection, body.Raw, encoded, nil)
}

func trCandidateEmptyIndex(t *testing.T) {
	parent := testTreeApplied(0, 5, 1)
	selection := CandidateRootParentV1{DatabaseID: [32]byte{7}, Generation: 1, Height: 1, Parent: parent}
	raw := make([]byte, 149)
	authority := tsEntry(t).Pair.Mutations[0].Literal
	foreign := treeRoleBuildV1(t, 1, TreeEndpointV1{})
	foreign.binding.DatabaseID = [32]byte{9}
	missingTip := func(t *testing.T, err error) {
		t.Helper()
		if tipError(t, err, "prefix-page", "Integrity", -30793, "canonical tip absent", true).Cause != nil {
			t.Fatalf("missing tip reported a cause: %v", err)
		}
	}
	wrongDatabase := func(t *testing.T, err error) {
		t.Helper()
		treeNativeIntegrity(t, err, "get", nil)
	}
	for _, row := range []struct {
		name          string
		binding       *treeRoleTreeV1
		nextAuthority []byte
		assertFailure func(*testing.T, error)
	}{
		{"pre_genesis", treeRoleBuildV1(t, 1, TreeEndpointV1{}), authority, nil},
		{"applied", treeRoleBuildV1(t, 1, parent), nil, missingTip},
		{"absent_binding", nil, nil, missingTip},
		{"foreign_binding", foreign, nil, wrongDatabase},
	} {
		t.Run(row.name, func(t *testing.T) {
			s, _, owner := tsNew(t)
			if row.binding == nil {
				tsSeedCounter(t, s, owner, 1, false, tsCounterLiteral(0, 0))
			} else {
				row.binding.seedV1(t, s, owner, false)
			}
			treeRoleBuildV1(t, 2, TreeEndpointV1{}).seedV1(t, s, owner, false)
			trCandidateQualification(t, s, owner, selection, raw, row.nextAuthority, row.assertFailure)
		})
	}
}

func trCandidateQualification(t *testing.T, s *Store, owner *OperationReservationOwner, selection CandidateRootParentV1, raw, nextAuthority []byte, assertFailure func(*testing.T, error)) {
	t.Helper()
	var selected error
	viewErr := s.View(func(r *Reader) error {
		selected = owner.WithCandidateRootV1(r, selection, raw, func(scope *CandidateRootScopeV1) error {
			return scope.WithCandidateValidationV1(uint64(len(raw))+4096, func(func() error) error {
				return scope.QualifyCurrentV1()
			})
		})
		value, found, readErr := r.Get(TreeSchemaV1DBIs()[0], []byte{2})
		if assertFailure != nil {
			assertFailure(t, selected)
			treeNativeError(t, readErr, "get", "InvalidInput", 22, "Reader is not active", nil)
			if value != nil || found {
				t.Fatalf("inactive Reader returned %x/%t", value, found)
			}
			return nil
		}
		if !treeSameErrorV1(selected, ErrCandidateParentNotCurrent) {
			t.Fatalf("candidate qualification selected %v, want stale parent", selected)
		}
		if readErr != nil || !found || !bytes.Equal(value, nextAuthority) {
			t.Fatalf("Reader after stale selection: %x/%t/%v", value, found, readErr)
		}
		return selected
	})
	if selected == nil || !treeSameErrorV1(viewErr, selected) {
		t.Fatalf("View qualification result: %v, want %v", viewErr, selected)
	}
}

func trCandidateSetup(t *testing.T) (*Store, *OperationReservationOwner, CandidateRootParentV1, CandidateRootBodyV1, [32]byte) {
	t.Helper()
	s, _, o := tsNew(t)
	parent := TreeEndpointV1{Kind: 1, Height: 5, BlockHash: tdTxid(5), CumulativeChainwork: [40]byte{39: 37}}
	selection := CandidateRootParentV1{DatabaseID: [32]byte{7}, Generation: 1, Height: 6, Parent: parent}
	tip := canonicalForwardLiteral(1, parent.Height, parent.BlockHash, parent.CumulativeChainwork)
	op := TreeOperationV1{Pair: TreePairV1{Mutations: []Mutation{tip, canonicalOwnerPairOf(tip)}}}
	result := tsRun(t, s, o, TreeOperation, op)
	result.tuple(t, 2, 3, -1)
	mustEnvironment(t, result.err)
	trSeedV1(t, s, o, 0, tsRootKey(1), trBindingV1(t, 1, parent))
	raw := append(initial148NativeLiteral(t), 1)
	copy(raw[4:36], parent.BlockHash[:])
	frame := tdFrame(37, 0, []byte{8, 9})
	raw = append(raw, 1, 0, 0, 0, 0)
	raw = append(raw, make([]byte, 8)...)
	raw = append(raw, 1)
	raw = append(raw, make([]byte, 32)...)
	raw = append(raw, 255, 255, 255, 255, 0, 255, 255, 255, 255, 1)
	raw = append(append(raw, frame...), 6, 0, 0, 0, 0, 0)
	meta := TreeBlockV1{TxCount: 1, EventCount: 1}
	body := CandidateRootBodyV1{Raw: raw, HeaderBytes: 148, BlockMeta: meta}
	key := tdUTXOKey(1, sha3.Sum256(raw[149:len(raw)-2]), 0)
	root := testTreeBuild(1, []testTreeEntry{trEntryV1(key, tdFormed(frame, 6, 1))}, map[string][]byte{})
	return s, o, selection, body, root.digest
}

func trCandidateAdmission(t *testing.T) {
	s, owner, selection, body, want := trCandidateSetup(t)
	mustEnvironment(t, s.View(func(r *Reader) error {
		trCandidateParentAdmission(t, r, owner, selection)
		trCandidateCoverageAdmission(t, r, owner, selection, body)
		return owner.WithCandidateRootV1(r, selection, body.Raw, func(scope *CandidateRootScopeV1) error {
			copied := *scope
			held := uint64(len(body.Raw)) + 4096
			short := scope.WithCandidateValidationV1(held-1, func(func() error) error {
				t.Fatal("short validation entered callback")
				return nil
			})
			wantReservationSentinel(t, "short validation", short, errOperationReservationInput, "invalid storage operation reservation input")
			return scope.WithCandidateValidationV1(held, func(func() error) error {
				mustEnvironment(t, scope.QualifyCurrentV1())
				tip, err := r.CanonicalTipV1(selection.Generation)
				if err != nil || tip == nil || tip.Height != selection.Parent.Height || tip.BlockHash != selection.Parent.BlockHash {
					t.Fatalf("canonical tip after qualification: %+v/%v", tip, err)
				}
				for _, other := range [][]byte{bytes.Clone(body.Raw), body.Raw[:len(body.Raw)-1]} {
					meta, err := scope.CandidateCensusV1(other)
					wantReservationSentinel(t, "unbound census", err, errOperationReservationInput, "invalid storage operation reservation input")
					if meta != (TreeBlockV1{}) {
						t.Fatalf("unbound census returned counts: %+v", meta)
					}
				}
				trCandidateCensus(t, scope, body.Raw)
				got, err := scope.DeriveCandidateRootV1(body, nil)
				if err != nil || got != want {
					t.Fatalf("native candidate %x/%v, want %x", got, err, want)
				}
				got, err = copied.DeriveCandidateRootV1(body, nil)
				trCandidateRefusal(t, got, err)
				return nil
			})
		})
	}))
}

func trCandidateEarlyAttempt(t *testing.T) {
	s, owner, selection, body, want := trCandidateSetup(t)
	mustEnvironment(t, s.View(func(r *Reader) error {
		mustEnvironment(t, owner.WithCandidateRootV1(r, selection, body.Raw, func(scope *CandidateRootScopeV1) error {
			copied := *scope
			got, err := scope.DeriveCandidateRootV1(body, nil)
			trCandidateRefusal(t, got, err)
			return scope.WithCandidateValidationV1(uint64(len(body.Raw))+4096, func(func() error) error {
				mustEnvironment(t, scope.QualifyCurrentV1())
				trCandidateCensus(t, scope, body.Raw)
				got, err := copied.DeriveCandidateRootV1(body, nil)
				trCandidateRefusal(t, got, err)
				return nil
			})
		}))
		return trCandidateReuse(t, r, owner, selection, body, want)
	}))
}

func trCandidateStaleWork(t *testing.T) {
	s, owner, selection, body, want := trCandidateSetup(t)
	stale := selection
	stale.Parent.CumulativeChainwork[39]++
	viewErr := s.View(func(r *Reader) error {
		err := owner.WithCandidateRootV1(r, stale, body.Raw, func(scope *CandidateRootScopeV1) error {
			return scope.WithCandidateValidationV1(uint64(len(body.Raw))+4096, func(func() error) error {
				return scope.QualifyCurrentV1()
			})
		})
		if !treeSameErrorV1(err, ErrCandidateParentNotCurrent) {
			t.Fatalf("candidate chainwork refusal: %v", err)
		}
		mustEnvironment(t, trCandidateReuse(t, r, owner, selection, body, want))
		return err
	})
	if !treeSameErrorV1(viewErr, ErrCandidateParentNotCurrent) {
		t.Fatalf("View changed stale chainwork result: %v", viewErr)
	}
}

func trCandidateFundedPremise(t *testing.T) {
	s, owner, selection, body, _ := trCandidateSetup(t)
	take := TreeOutpointV1{Txid: tdTxid(1)}
	keep := TreeOutpointV1{Txid: tdTxid(2)}
	parent := []testTreeEntry{trPremiseV1(take), trPremiseV1(keep)}
	trPopulateV1(t, s, owner, trNodeSourceV1(t, parent))
	trSeedV1(t, s, owner, 0, tsRootKey(1), trBindingV1(t, 1, selection.Parent, parent...))
	created := trEntryV1(tdUTXOKey(1, sha3.Sum256(body.Raw[149:len(body.Raw)-2]), 0),
		tdFormed(tdFrame(37, 0, []byte{8, 9}), 6, 1))
	final := []testTreeEntry{created, trPremiseV1(keep)}
	sort.Slice(final, func(i, j int) bool { return bytes.Compare(final[i].k[:], final[j].k[:]) < 0 })
	want := testTreeBuild(1, final, map[string][]byte{}).digest

	body.Raw[148] = 2
	spend := append(binary.LittleEndian.AppendUint32(nil, 1), 0)
	spend = append(binary.LittleEndian.AppendUint64(spend, 0), 1)
	spend = append(spend, take.Txid[:]...)
	spend = binary.LittleEndian.AppendUint32(spend, take.Vout)
	body.Raw = append(append(body.Raw, spend...), make([]byte, 12)...)
	body.BlockMeta = TreeBlockV1{TxCount: 2, EventCount: 2}
	mustEnvironment(t, s.View(func(r *Reader) error {
		root, err := trCandidateWithFacts(t, r, owner, selection, body, []TreeOutpointV1{take})
		if err != nil || root != want {
			t.Fatalf("funded candidate key root %x/%v, want %x", root, err, want)
		}
		return nil
	}))
	trCandidateTerminal(t, s, owner, selection, body, []TreeOutpointV1{keep}, nil)
}

func trCandidateBindingError(t *testing.T) {
	s, owner, selection, body, want := trCandidateSetup(t)
	mustEnvironment(t, s.View(func(r *Reader) error {
		root, err := trCandidateWithFacts(t, r, owner, selection, body, nil)
		if err != nil || root != want {
			t.Fatalf("retired facts root %x/%v, want %x", root, err, want)
		}
		return nil
	}))
	wrong := selection.Parent
	wrong.CumulativeChainwork[39]++
	key := tsRootKey(1)
	trSeedV1(t, s, owner, 0, key, trBindingV1(t, 1, wrong))
	observed := &TreeObservationV1{
		DatabaseID: [32]byte{7}, Generation: 1, Height: 6, Position: TreeWriterV1,
		Rank: 0, KeyLength: 9, Kind: TreeObservationIdentityMismatchV1, OriginalImage: true, OriginalReference: true,
	}
	copy(observed.Key[:], key)
	trCandidateTerminal(t, s, owner, selection, body, nil, observed)
}

func trCandidateWithFacts(t *testing.T, r *Reader, owner *OperationReservationOwner, selection CandidateRootParentV1, body CandidateRootBodyV1, inputs []TreeOutpointV1) (root [32]byte, err error) {
	t.Helper()
	err = owner.WithCandidateRootV1(r, selection, body.Raw, func(scope *CandidateRootScopeV1) error {
		return scope.WithCandidateValidationV1(uint64(len(body.Raw))+4097, func(retire func() error) error {
			mustEnvironment(t, scope.QualifyCurrentV1())
			trCandidateCensus(t, scope, body.Raw)
			return scope.WithCandidateFactsV1(body.BlockMeta.EventCount, func(retireLookup, retireLengths, retireKeys func() error) error {
				mustEnvironment(t, retire())
				mustEnvironment(t, retireLookup())
				mustEnvironment(t, retireLengths())
				if len(inputs) == 0 {
					mustEnvironment(t, retireKeys())
				} else {
					trCandidateFactRefusal(t, scope, body.BlockMeta.EventCount, errOperationReservationInput)
				}
				var deriveErr error
				root, deriveErr = scope.DeriveCandidateRootV1(body, inputs)
				return deriveErr
			})
		})
	})
	return root, err
}

func trCandidateTerminal(t *testing.T, s *Store, owner *OperationReservationOwner, selection CandidateRootParentV1, body CandidateRootBodyV1, inputs []TreeOutpointV1, observation *TreeObservationV1) {
	t.Helper()
	var selected error
	viewErr := s.View(func(r *Reader) error {
		root, err := trCandidateWithFacts(t, r, owner, selection, body, inputs)
		selected = err
		if root != ([32]byte{}) {
			t.Fatalf("native candidate refusal returned root %x", root)
		}
		treeNativeIntegrity(t, err, operationUpdate, nil)
		next := owner.WithCandidateRootV1(r, selection, body.Raw, func(*CandidateRootScopeV1) error {
			t.Fatal("inactive Reader invoked callback")
			return nil
		})
		treeNativeError(t, next, "get", "InvalidInput", 22, "Reader is not active", nil)
		var engine *EngineError
		if !errors.As(err, &engine) || !reflect.DeepEqual(engine.TreeObservation, observation) {
			t.Fatalf("candidate native observation: %v", err)
		}
		return nil
	})
	if any(viewErr) != any(selected) {
		t.Fatalf("View changed native candidate error: %v, want %v", viewErr, selected)
	}
	trCandidateLive(t, owner, 0)
}

func trCandidateEmptySource(t *testing.T) {
	s, _, database := treeNativeStore(t)
	owner := reservationOwner(t, specRMin)
	raw := make([]byte, 149)
	selection := CandidateRootParentV1{
		DatabaseID: database, Generation: 1, Height: 6,
		Parent: TreeEndpointV1{Kind: TreeEndpointAppliedV1, Height: 5, BlockHash: tdTxid(5), CumulativeChainwork: [40]byte{39: 37}},
	}
	mustEnvironment(t, s.View(func(r *Reader) error {
		err := owner.WithCandidateRootV1(r, selection, raw, func(scope *CandidateRootScopeV1) error {
			return scope.WithCandidateValidationV1(4245, func(func() error) error { return scope.QualifyCurrentV1() })
		})
		if !treeSameErrorV1(err, ErrCandidateSourceUnavailable) {
			t.Fatalf("empty candidate source: %v", err)
		}
		_, present, err := r.ReadTreeAuthorityV1()
		if present || err != nil {
			t.Fatalf("authority after empty candidate source: %t/%v", present, err)
		}
		return nil
	}))
}

func trCandidateUnfundedCurrent(t *testing.T) {
	s, owner, selection, body, want := trCandidateSetup(t)
	mustEnvironment(t, s.View(func(r *Reader) error {
		err := owner.WithCandidateRootV1(r, selection, body.Raw, func(scope *CandidateRootScopeV1) error {
			mustEnvironment(t, scope.WithCandidateValidationV1(uint64(len(body.Raw))+4096, func(func() error) error {
				trCandidateCensus(t, scope, body.Raw)
				return nil
			}))
			return scope.WithCandidateFactsV1(1, func(func() error, func() error, func() error) error {
				meta, err := scope.CandidateCensusV1(body.Raw)
				if meta != (TreeBlockV1{}) || !treeSameErrorV1(err, errOperationReservationInput) {
					t.Fatalf("census with facts alone: %+v/%v", meta, err)
				}
				return scope.QualifyCurrentV1()
			})
		})
		trCandidateInvalid(t, err)
		return trCandidateReuse(t, r, owner, selection, body, want)
	}))
}

func trCandidateBodyFunding(t *testing.T) {
	s, owner, selection, body, want := trCandidateSetup(t)
	mustEnvironment(t, s.View(func(r *Reader) error {
		for _, name := range []string{"different_backing", "different_width", "unfunded_validation", "key_funding_one_byte_short", "unreduced_validation", "unreduced_facts", "empty_keys_live_facts"} {
			t.Run(name, func(t *testing.T) {
				offered := body
				admitted := body.Raw
				validation := uint64(len(body.Raw)) + 4096
				live := validation
				var inputs []TreeOutpointV1
				keys := [2]TreeOutpointV1{{Txid: tdTxid(1)}}
				switch name {
				case "different_backing":
					offered.Raw = bytes.Clone(body.Raw)
				case "different_width":
					offered.Raw = admitted[:len(admitted)-1]
				case "unfunded_validation":
					inputs, live = keys[:1:1], 8192+36
				case "unreduced_validation":
					validation++
					live = validation
				case "unreduced_facts":
					inputs = keys[:1:1]
					fallthrough
				case "empty_keys_live_facts":
					live = validation + 135240
				case "key_funding_one_byte_short":
					offered.Raw = bytes.Clone(body.Raw)
					trCandidateTwoEvents(&offered)
					admitted = offered.Raw
					inputs = keys[:1]
					validation = uint64(len(admitted)) + 4096
					live = validation + 72
				}
				preheld := specRMin - live - 288_439
				reservationFill(t, owner, preheld)
				unfunded := name == "unfunded_validation"
				mustEnvironment(t, owner.WithCandidateRootV1(r, selection, admitted, func(scope *CandidateRootScopeV1) error {
					derive := func() error {
						trCandidateLive(t, owner, specRMin-288_439)
						got, err := scope.DeriveCandidateRootV1(offered, inputs)
						trCandidateRefusal(t, got, err)
						return nil
					}
					facts := func() error {
						return scope.WithCandidateFactsV1(offered.BlockMeta.EventCount, func(lookup, lengths, _ func() error) error {
							if name == "unreduced_facts" || name == "empty_keys_live_facts" {
								return derive()
							}
							mustEnvironment(t, lookup())
							mustEnvironment(t, lengths())
							if unfunded {
								return scope.state.account.WithReservation(8192, derive)
							}
							mustEnvironment(t, scope.state.facts.Load().shrink(1))
							return scope.state.account.WithReservation(1, derive)
						})
					}
					err := scope.WithCandidateValidationV1(validation, func(func() error) error {
						mustEnvironment(t, scope.QualifyCurrentV1())
						trCandidateCensus(t, scope, admitted)
						if unfunded {
							return nil
						}
						if live != validation {
							return facts()
						}
						return derive()
					})
					if err == nil && unfunded {
						return facts()
					}
					return err
				}))
				mustEnvironment(t, owner.WithReservation(specRMin-preheld, func() error { return nil }))
				trCandidateLive(t, owner, preheld)
			})
			mustEnvironment(t, trCandidateReuse(t, r, owner, selection, body, want))
		}
		return nil
	}))
}

func trCandidateParentAdmission(t *testing.T, r *Reader, owner *OperationReservationOwner, original CandidateRootParentV1) {
	t.Helper()
	for _, row := range []struct {
		name string
		edit func(*CandidateRootParentV1)
	}{
		{"database_absent", func(p *CandidateRootParentV1) { p.DatabaseID = [32]byte{} }},
		{"database_other", func(p *CandidateRootParentV1) { p.DatabaseID[0]++ }},
		{"generation_absent", func(p *CandidateRootParentV1) { p.Generation = 0 }},
		{"genesis", func(p *CandidateRootParentV1) { p.Height = 0 }},
		{"height_overflow", func(p *CandidateRootParentV1) { p.Height = 1 << 32 }},
		{"parent_kind", func(p *CandidateRootParentV1) { p.Parent.Kind = 0 }},
		{"parent_height", func(p *CandidateRootParentV1) { p.Parent.Height-- }},
		{"parent_work", func(p *CandidateRootParentV1) { p.Parent.CumulativeChainwork = [40]byte{} }},
	} {
		t.Run(row.name, func(t *testing.T) {
			input := original
			row.edit(&input)
			err := owner.WithCandidateRootV1(r, input, nil, func(*CandidateRootScopeV1) error {
				t.Fatal("invalid selection invoked callback")
				return nil
			})
			trCandidateInvalid(t, err)
		})
	}
}

func trCandidateCoverageAdmission(t *testing.T, r *Reader, owner *OperationReservationOwner, p CandidateRootParentV1, original CandidateRootBodyV1) {
	t.Helper()
	for _, row := range []struct {
		name   string
		edit   func(*CandidateRootBodyV1)
		inputs []TreeOutpointV1
	}{
		{"absent", func(b *CandidateRootBodyV1) { b.Raw = nil }, nil},
		{"wrong_width", func(b *CandidateRootBodyV1) { b.HeaderBytes = 116 }, nil},
		{"wrong_linkage", func(b *CandidateRootBodyV1) { b.Raw[4] ^= 1 }, nil},
		{"missing_census", nil, nil},
		{"missing_transactions", func(b *CandidateRootBodyV1) { b.Raw, b.BlockMeta.EventCount = b.Raw[:149], 0 }, nil},
		{"wrong_count", func(b *CandidateRootBodyV1) { b.BlockMeta.TxCount++ }, nil},
		{"excess_events", func(b *CandidateRootBodyV1) { b.BlockMeta.EventCount = 0xffffffff }, nil},
		{"excess_inputs", nil, []TreeOutpointV1{{Txid: tdTxid(1)}, {Txid: tdTxid(2)}}},
		{"empty_input_backing", nil, make([]TreeOutpointV1, 0, 1)},
		{"excess_input_capacity", nil, []TreeOutpointV1{{Txid: tdTxid(1)}, {}}[:1]},
		{"duplicate_inputs", trCandidateTwoEvents, []TreeOutpointV1{{Txid: tdTxid(1)}, {Txid: tdTxid(1)}}},
		{"descending_inputs", trCandidateTwoEvents, []TreeOutpointV1{{Txid: tdTxid(2)}, {Txid: tdTxid(1)}}},
		{"underdeclared_events", func(b *CandidateRootBodyV1) { b.BlockMeta.EventCount = 0 }, nil},
	} {
		t.Run(row.name, func(t *testing.T) {
			body := original
			if row.name != "underdeclared_events" {
				body.Raw = bytes.Clone(original.Raw)
			}
			if row.edit != nil {
				row.edit(&body)
			}
			admitted := body.Raw
			if len(admitted) == 0 {
				admitted = original.Raw
			}
			held := uint64(len(admitted)) + 4096
			reservationFill(t, owner, specRMin-held-288_439)
			mustEnvironment(t, owner.WithCandidateRootV1(r, p, admitted, func(scope *CandidateRootScopeV1) error {
				return scope.WithCandidateValidationV1(held, func(func() error) error {
					mustEnvironment(t, scope.QualifyCurrentV1())
					if row.name != "missing_census" {
						trCandidateCensus(t, scope, admitted)
					}
					derive := func() error {
						got, err := scope.DeriveCandidateRootV1(body, row.inputs)
						trCandidateRefusal(t, got, err)
						return nil
					}
					if len(row.inputs) != 0 {
						return scope.WithCandidateFactsV1(body.BlockMeta.EventCount, func(lookup, lengths, _ func() error) error {
							mustEnvironment(t, lookup())
							mustEnvironment(t, lengths())
							return derive()
						})
					}
					return derive()
				})
			}))
		})
	}
}

func trCandidateTwoEvents(body *CandidateRootBodyV1) {
	body.Raw[204] = 2
	body.Raw = append(append(body.Raw[:len(body.Raw)-6], tdFrame(1, 0, []byte{8})...), 6, 0, 0, 0, 0, 0)
	body.BlockMeta.EventCount = 2
}

func trCandidateRefusal(t *testing.T, got [32]byte, err error) {
	t.Helper()
	if got != ([32]byte{}) {
		t.Fatalf("rejected native root %x", got)
	}
	trCandidateInvalid(t, err)
}

func trCandidateInvalid(t *testing.T, err error) {
	t.Helper()
	treeNativeError(t, err, "update", "InvalidInput", 22, "invalid tree delta", nil)
}

func trCandidateCeiling(t *testing.T) {
	s, owner, selection, _, _ := trCandidateSetup(t)
	mustEnvironment(t, s.View(func(r *Reader) error {
		for _, demand := range []uint64{154611184, 402653184, 402653185} {
			mustEnvironment(t, owner.WithCandidateRootV1(r, selection, make([]byte, 149), func(scope *CandidateRootScopeV1) error {
				called := false
				err := scope.WithCandidateValidationV1(demand, func(retire func() error) error {
					called = true
					trCandidateLive(t, owner, demand)
					nested := scope.WithCandidateValidationV1(4245, func(func() error) error {
						t.Fatal("refused validation ran the callback")
						return nil
					})
					wantReservationSentinel(t, "active validation", nested, errOperationReservationInput, "invalid storage operation reservation input")
					mustEnvironment(t, scope.QualifyCurrentV1())
					mustEnvironment(t, retire())
					trCandidateLive(t, owner, 4245)
					return nil
				})
				if demand > 402653184 {
					if called || !IsOperationReservationCapacity(err) {
						t.Fatalf("native scope ceiling+1: %v/%v", called, err)
					}
					mustEnvironment(t, scope.WithCandidateValidationV1(4245, func(func() error) error { return scope.QualifyCurrentV1() }))
				} else if !called || err != nil {
					t.Fatalf("native scope equality: %v/%v", called, err)
				}
				trCandidateLive(t, owner, 0)
				return nil
			}))
		}
		return nil
	}))
}

func trCandidateExpiry(t *testing.T) {
	s, owner, selection, body, want := trCandidateSetup(t)
	var escaped *CandidateRootScopeV1
	var reader *Reader
	mustEnvironment(t, s.View(func(r *Reader) error {
		reader = r
		expired := func(*CandidateRootScopeV1) error { t.Fatal("invalid scope invoked callback"); return nil }
		for _, invalid := range []*OperationReservationOwner{nil, {}} {
			err := invalid.WithCandidateRootV1(r, selection, body.Raw, expired)
			if !errors.Is(err, errOperationReservationInput) {
				t.Fatalf("invalid reservation owner: %v", err)
			}
		}
		for _, invalid := range []*Reader{nil, {}} {
			err := owner.WithCandidateRootV1(invalid, selection, body.Raw, expired)
			treeNativeError(t, err, "get", "InvalidInput", 22, "Reader is not active", nil)
		}
		mustEnvironment(t, owner.WithCandidateRootV1(r, selection, body.Raw, func(scope *CandidateRootScopeV1) error {
			escaped = scope
			return scope.WithCandidateValidationV1(uint64(len(body.Raw))+4096, func(func() error) error {
				return scope.QualifyCurrentV1()
			})
		}))
		if escaped.state.rawStart.Load() != nil {
			t.Fatal("expired scope retained candidate body backing")
		}
		for _, invalid := range []*CandidateRootScopeV1{nil, {}, escaped} {
			got, err := invalid.DeriveCandidateRootV1(body, nil)
			trCandidateRefusal(t, got, err)
			err = invalid.WithCandidateValidationV1(402653185, func(func() error) error {
				t.Fatal("invalid scope lent a reservation")
				return nil
			})
			if !errors.Is(err, errOperationReservationInput) {
				t.Fatalf("expired scope/capacity order: %v", err)
			}
		}
		_, err := escaped.CandidateCensusV1(body.Raw)
		wantReservationSentinel(t, "expired census", err, errOperationReservationInput, "invalid storage operation reservation input")
		trCandidateFactRefusal(t, escaped, 0xffffffff, errOperationReservationInput)
		trCandidateInvalid(t, escaped.QualifyCurrentV1())
		return trCandidateReuse(t, r, owner, selection, body, want)
	}))
	err := owner.WithCandidateRootV1(reader, selection, body.Raw, func(*CandidateRootScopeV1) error {
		t.Fatal("expired Reader invoked callback")
		return nil
	})
	treeNativeError(t, err, "get", "InvalidInput", 22, "Reader is not active", nil)
}

func trCandidateFacts(t *testing.T) {
	s, owner, selection, body, _ := trCandidateSetup(t)
	const held = 402_653_184 - 135_240
	mustEnvironment(t, s.View(func(r *Reader) error {
		trCandidateFactAdmission(t, r, owner, selection)
		raw := bytes.Clone(body.Raw)
		raw[213] = 2
		mustEnvironment(t, owner.WithCandidateRootV1(r, selection, raw, func(scope *CandidateRootScopeV1) error {
			return scope.WithCandidateValidationV1(held+1, func(func() error) error {
				trCandidateCensus(t, scope, raw)
				trCandidateFactCharge(t, scope, owner, held+1, 0)
				return nil
			})
		}))
		return owner.WithCandidateRootV1(r, selection, body.Raw, func(scope *CandidateRootScopeV1) error {
			trCandidateFactRefusal(t, scope, 0, errOperationReservationInput)
			const validation = TreeLaneMaxBytes - 4824
			mustEnvironment(t, scope.WithCandidateValidationV1(validation, func(func() error) error {
				trCandidateCensusCharge(t, scope, owner, validation, body)
				return scope.QualifyCurrentV1()
			}))
			trCandidateFactRefusal(t, scope, 2, errOperationReservationInput)
			if err := scope.WithCandidateFactsV1(1, nil); !treeSameErrorV1(err, errOperationReservationInput) {
				t.Fatalf("nil facts callback error %v, want invalid reservation input", err)
			}
			mustEnvironment(t, scope.WithCandidateValidationV1(held+1, func(func() error) error {
				trCandidateFactRefusal(t, scope, 1, errOperationReservationCapacity)
				return nil
			}))
			mustEnvironment(t, scope.WithCandidateValidationV1(held, func(func() error) error {
				trCandidateFactCharge(t, scope, owner, held, 1)
				return nil
			}))
			trCandidateLive(t, owner, 0)
			return nil
		})
	}))
}

func trCandidateFactRefusal(t *testing.T, scope *CandidateRootScopeV1, events uint32, want error) {
	t.Helper()
	err := scope.WithCandidateFactsV1(events, func(func() error, func() error, func() error) error {
		t.Fatalf("refused facts ran the callback at %d events", events)
		return nil
	})
	if !treeSameErrorV1(err, want) {
		t.Fatalf("facts at %d events: %v, want %v", events, err, want)
	}
}

func trCandidateFactAdmission(t *testing.T, r *Reader, owner *OperationReservationOwner, selection CandidateRootParentV1) {
	t.Helper()
	for _, row := range []struct {
		raw    int
		events uint32
	}{{148, 0}, {159, 1}} {
		mustEnvironment(t, owner.WithCandidateRootV1(r, selection, make([]byte, row.raw), func(scope *CandidateRootScopeV1) error {
			trCandidateFactRefusal(t, scope, row.events, errOperationReservationCapacity)
			return nil
		}))
	}
}

func trCandidateCensus(t *testing.T, scope *CandidateRootScopeV1, raw []byte) {
	t.Helper()
	_, err := scope.CandidateCensusV1(raw)
	mustEnvironment(t, err)
}

func trCandidateCensusCharge(t *testing.T, scope *CandidateRootScopeV1, owner *OperationReservationOwner, held uint64, body CandidateRootBodyV1) {
	t.Helper()
	mustEnvironment(t, scope.state.account.WithReservation(1, func() error {
		_, err := scope.CandidateCensusV1(body.Raw)
		if !treeSameErrorV1(err, errOperationReservationCapacity) {
			t.Fatalf("census one byte short: %v", err)
		}
		trCandidateLive(t, owner, held+1)
		return nil
	}))
	meta, err := scope.CandidateCensusV1(body.Raw)
	if err != nil || meta != body.BlockMeta {
		t.Fatalf("exact census grant: %+v/%v", meta, err)
	}
	trCandidateLive(t, owner, held)
}

func trCandidateFactCharge(t *testing.T, scope *CandidateRootScopeV1, owner *OperationReservationOwner, held uint64, events uint32) {
	t.Helper()
	observed := errors.New("facts callback result")
	err := scope.WithCandidateFactsV1(events, func(retireLookup, retireLengths, retireKeys func() error) error {
		trCandidateLive(t, owner, held+135192+48*uint64(events))
		if events == 0 {
			return observed
		}
		trCandidateFactRefusal(t, scope, events, errOperationReservationInput)
		mustEnvironment(t, retireLookup())
		trCandidateLive(t, owner, held+40)
		mustEnvironment(t, retireLengths())
		trCandidateLive(t, owner, held+36)
		mustEnvironment(t, retireKeys())
		trCandidateLive(t, owner, held)
		return observed
	})
	if !treeSameErrorV1(err, observed) {
		t.Fatalf("facts at %d events: %v, want callback result", events, err)
	}
	mustEnvironment(t, scope.WithCandidateFactsV1(events, func(func() error, func() error, func() error) error { return nil }))
	trCandidateLive(t, owner, held)
}

func trCandidateLive(t *testing.T, owner *OperationReservationOwner, want uint64) {
	t.Helper()
	if got := reservationLive(owner); got != want {
		t.Fatalf("candidate reservation live bytes %d, want %d", got, want)
	}
}

func trCandidateDerivationCapacity(t *testing.T) {
	s, owner, selection, body, want := trCandidateSetup(t)
	held := uint64(len(body.Raw)) + 4096
	continuing := specRMin - held - 288_544
	reservationFill(t, owner, continuing)
	mustEnvironment(t, s.View(func(r *Reader) error {
		t.Run("one_byte_short", func(t *testing.T) {
			mustEnvironment(t, owner.WithCandidateRootV1(r, selection, body.Raw, func(scope *CandidateRootScopeV1) error {
				return scope.WithCandidateValidationV1(held, func(func() error) error {
					mustEnvironment(t, scope.QualifyCurrentV1())
					trCandidateCensus(t, scope, body.Raw)
					mustEnvironment(t, owner.WithReservation(1, func() error {
						root, err := scope.DeriveCandidateRootV1(body, nil)
						if root != ([32]byte{}) || !treeSameErrorV1(err, errOperationReservationCapacity) {
							t.Fatalf("derivation one byte short: root %x, error %v", root, err)
						}
						return nil
					}))
					copied := *scope
					root, err := copied.DeriveCandidateRootV1(body, nil)
					trCandidateRefusal(t, root, err)
					trCandidateLive(t, owner, specRMin-288_544)
					return nil
				})
			}))
		})
		root, err := trCandidateWithFacts(t, r, owner, selection, body, nil)
		if root != want || err != nil {
			t.Fatalf("derivation at exact capacity after refusal: %x/%v, want %x", root, err, want)
		}
		trCandidateLive(t, owner, continuing)
		return nil
	}))
}

func trCandidateReuse(t *testing.T, r *Reader, owner *OperationReservationOwner, selection CandidateRootParentV1, body CandidateRootBodyV1, want [32]byte) error {
	t.Helper()
	err := owner.WithCandidateRootV1(r, selection, body.Raw, func(scope *CandidateRootScopeV1) error {
		return scope.WithCandidateValidationV1(uint64(len(body.Raw))+4096, func(func() error) error {
			mustEnvironment(t, scope.QualifyCurrentV1())
			trCandidateCensus(t, scope, body.Raw)
			root, err := scope.DeriveCandidateRootV1(body, nil)
			if err != nil || root != want {
				t.Fatalf("candidate after refusal: %x/%v, want %x", root, err, want)
			}
			return nil
		})
	})
	trCandidateLive(t, owner, 0)
	return err
}

func trCandidateUnwind(t *testing.T) {
	type unwindObservation struct {
		recovered         any
		liveBefore        uint64
		entered, returned bool
	}
	const reserved = 25_000_000
	for _, goexit := range []bool{true, false} {
		s, owner, selection, _, _ := trCandidateSetup(t)
		reservationFill(t, owner, specRMin-reserved)
		done := make(chan unwindObservation, 1)
		go func() {
			var observed unwindObservation
			defer func() {
				observed.recovered = recover()
				done <- observed
			}()
			_ = s.View(func(r *Reader) error {
				return owner.WithCandidateRootV1(r, selection, make([]byte, 149), func(scope *CandidateRootScopeV1) error {
					return scope.WithCandidateValidationV1(reserved, func(func() error) error {
						observed.entered = true
						observed.liveBefore = reservationLive(owner)
						if goexit {
							runtime.Goexit()
						}
						panic("candidate callback")
					})
				})
			})
			observed.returned = true
		}()
		result := <-done
		if !result.entered || result.returned {
			t.Fatalf("candidate unwind %t: callback entered %t, View returned %t", goexit, result.entered, result.returned)
		}
		if result.liveBefore != specRMin {
			t.Fatalf("candidate unwind %t: live before %d, want %d", goexit, result.liveBefore, specRMin)
		}
		mustEnvironment(t, owner.WithReservation(reserved, func() error { return nil }))
		liveAfter := reservationLive(owner)
		if (goexit && result.recovered != nil) || (!goexit && result.recovered != "candidate callback") || liveAfter != specRMin-reserved {
			t.Fatalf("candidate unwind %t: recovered %v, live after %d", goexit, result.recovered, liveAfter)
		}
	}
}

// Measure CREATE-first premise admission without native I/O. Complete CREATE
// groups remain in the setup; SPEND origin now belongs to spendV1.
func BenchmarkTreeRootOriginalV1(b *testing.B) {
	for _, count := range []int{64, 512, 4096} {
		b.Run(fmt.Sprintf("events-%d", count), func(b *testing.B) {
			rec := &treeRecorderV1{descs: make([]treeDescV1, count)}
			keys := make([][]byte, count)
			for i := range rec.descs {
				rec.descs[i] = treeDescV1{txid: tdTxid(9), vout: uint32(2*i + 1), seq: uint32(i), kind: 2}
				keys[i] = tdUTXOKey(1, tdTxid(9), uint32(2*i+1))
			}
			if !treeGroupV1(rec.descs, uint32(count)) {
				b.Fatal("CREATE groups refused")
			}
			old := &treeRootOldV1{rec: rec}
			for _, vout := range []uint32{0, uint32(count), uint32(2 * count)} {
				if err := old.originalV1(tdUTXOKey(1, tdTxid(9), vout), treeImageV1{}); err != nil {
					b.Fatalf("absent identity: %v", err)
				}
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if err := old.originalV1(keys[i%count], treeImageV1{}); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func trInvalidV1(t *testing.T) {
	variants := []string{"generation", "database", "coverage-generation", "coverage-block", "coverage-height", "header", "body-kind", "body-empty", "direction", "kind", "undo", "endpoint", "parent-height", "parent-kind", "parent-work", "meta-tx", "inputs-duplicate", "inputs-count", "inputs-genesis", "nil-source"}
	for _, variant := range variants {
		t.Run(variant, func(t *testing.T) {
			s, _, o := tsNew(t)
			request, _, _ := trRequestV1(t, 6)
			p, c := &request.Primitive, request.Primitive.Coverage
			switch variant {
			case "generation":
				p.Generation, c.Generation = 0, 0
			case "database":
				c.DatabaseID[0]++
			case "coverage-generation":
				c.Generation++
			case "coverage-block":
				c.Block[0]++
			case "coverage-height":
				c.Height++
			case "header":
				c.HeaderBytes = 116
			case "body-kind":
				c.BodyKind = 2
			case "body-empty":
				c.CurrentBody = nil
			case "direction":
				p.Direction = 2
			case "kind":
				p.Kind = 2
			case "undo":
				p.Undo = 1
			case "endpoint":
				p.Endpoint.BlockHash[0]++
			case "parent-height":
				request.Parent.Height++
			case "parent-kind":
				request.Parent.Kind = 0
			case "parent-work":
				request.Parent.CumulativeChainwork = [40]byte{}
			case "meta-tx":
				c.BlockMeta.TxCount = 0
			case "inputs-duplicate":
				c.BlockMeta.EventCount = 2
				request.Inputs = []TreeOutpointV1{{}, {}}
			case "inputs-count":
				request.Inputs = []TreeOutpointV1{{}, {Vout: 1}}
			case "inputs-genesis":
				p.Height, p.Endpoint.Height, c.Height = 0, 0, 0
				request.Parent = TreeEndpointV1{}
				request.Inputs = []TreeOutpointV1{{}}
			case "nil-source":
				p.Source = nil
			}
			p.Source = trCountingSourceV1(p.Source, t)
			mustEnvironment(t, o.WithOperation(TreeOperation, func(account *OperationAccount) error {
				return s.View(func(reader *Reader) error {
					trAdmissionRefusedV1(t, reader, account, o, request, operationUpdate, "invalid tree delta")
					return nil
				})
			}))
		})
	}
}

func trCountingSourceV1(source TreeSourceV1, t *testing.T) TreeSourceV1 {
	if source == nil {
		return nil
	}
	return tsSource(func(TreePositionV1, *Reader, *TreeDeltaSinkV1) error {
		t.Fatal("invalid request reached Source")
		return nil
	})
}

func trBoundV1(t *testing.T) {
	if unsafe.Sizeof(TreeOutpointV1{}) > 64 {
		t.Fatal("input descriptor exceeds captured allowance")
	}
	s, _, o := tsNew(t)
	request, _, _ := trRequestV1(t, 0)
	base := request.Primitive.Source
	request.Primitive.Source = tsSource(func(pos TreePositionV1, reader *Reader, sink *TreeDeltaSinkV1) error {
		if reservationLive(o) != 288544 {
			t.Fatalf("D reservation = %d, want 288544", reservationLive(o))
		}
		return base.TreeDeltaV1(pos, reader, sink)
	})
	trReadV1(t, s, o, request, func(_ *Reader, _ *OperationAccount, _ [32]byte, err error) { mustEnvironment(t, err) })
	mustEnvironment(t, o.WithOperation(TreeOperation, func(account *OperationAccount) error {
		return s.View(func(reader *Reader) error {
			return account.WithReservation(266480, func() error {
				request.Primitive.Source = tsSource(func(pos TreePositionV1, sourceReader *Reader, sink *TreeDeltaSinkV1) error {
					if reservationLive(o) != 555024 {
						t.Fatalf("simultaneous R+D backing %d, want 555024", reservationLive(o))
					}
					return base.TreeDeltaV1(pos, sourceReader, sink)
				})
				_, err := reader.DeriveTreeRootV1(account, request)
				mustEnvironment(t, err)
				if reservationLive(o) != 266480 {
					t.Fatal("D released R or retained native backing past last use")
				}
				return nil
			})
		})
	}))
	for _, kind := range []OperationKind{LaneOperation, TreeOperation} {
		mustEnvironment(t, o.WithOperation(kind, func(account *OperationAccount) error {
			var old *Reader
			mustEnvironment(t, s.View(func(reader *Reader) error { old = reader; return nil }))
			root, err := old.DeriveTreeRootV1(account, request)
			if err == nil || root != ([32]byte{}) || reservationLive(o) != 0 {
				t.Fatal("expired Reader admitted/reserved")
			}
			return nil
		}))
	}
	trCapacityV1(t, s, o)
}

func trCapacityV1(t *testing.T, s *Store, o *OperationReservationOwner) {
	trCapacityRetryV1(t, s, o)
	mustEnvironment(t, o.WithOperation(LaneOperation, func(account *OperationAccount) error {
		return s.View(func(reader *Reader) error {
			request, _, _ := trRequestV1(t, 0)
			request.Primitive.Source = trCountingSourceV1(request.Primitive.Source, t)
			root, err := reader.DeriveTreeRootV1(account, request)
			var engine *EngineError
			if root != ([32]byte{}) || !errors.As(err, &engine) || engine.Class != EngineInvalidInput || !reader.usable() {
				t.Fatal("wrong account kind admitted or changed Reader")
			}
			return nil
		})
	}))
	var closed *OperationAccount
	mustEnvironment(t, o.WithOperation(TreeOperation, func(account *OperationAccount) error { closed = account; return nil }))
	for _, account := range []*OperationAccount{nil, {}, closed} {
		mustEnvironment(t, s.View(func(reader *Reader) error {
			request, _, _ := trRequestV1(t, 0)
			request.Primitive.Source = trCountingSourceV1(request.Primitive.Source, t)
			root, err := reader.DeriveTreeRootV1(account, request)
			var engine *EngineError
			if root != ([32]byte{}) || !errors.As(err, &engine) || engine.Class != EngineInvalidInput || !reader.usable() || reservationLive(o) != 0 {
				t.Fatal("nil/zero/closed account reached source/reservation")
			}
			return nil
		}))
	}
}

func trCapacityRetryV1(t *testing.T, s *Store, owner *OperationReservationOwner) {
	t.Helper()
	const competing = 402653184 - 288544
	mustEnvironment(t, owner.WithOperation(TreeOperation, func(account *OperationAccount) error {
		return s.View(func(r *Reader) error {
			request, _, frame := trRequestV1(t, 0)
			calls := 0
			source := request.Primitive.Source
			request.Primitive.Source = tsSource(func(pos TreePositionV1, reader *Reader, sink *TreeDeltaSinkV1) error {
				calls++
				return source.TreeDeltaV1(pos, reader, sink)
			})
			return account.WithReservation(competing, func() error {
				mustEnvironment(t, account.WithReservation(1, func() error {
					root, err := r.DeriveTreeRootV1(account, request)
					if !sameError(err, errOperationReservationCapacity) || root != ([32]byte{}) || !r.usable() || calls != 0 {
						t.Fatalf("D capacity-before-source %x/%v, source calls %d", root, err, calls)
					}
					return nil
				}))
				root, err := r.DeriveTreeRootV1(account, request)
				if want := trWantRootV1(t, frame, 0); root != want || err != nil || calls != 1 {
					t.Fatalf("root at exact funding after refusal %x/%v, want %x, source calls %d", root, err, want, calls)
				}
				return nil
			})
		})
	}))
}

func TestTreeRootReadGenesisV1(t *testing.T) {
	s, _, o := tsNew(t)
	request, _, frame := trRequestV1(t, 0)
	// Populate all parent domains through the actual mutating owner. Their
	// nonempty height-six image conflicts with the empty genesis parent.
	stored, _, _ := trRequestV1(t, 6)
	trPopulateV1(t, s, o, stored)
	for _, inputs := range [][]TreeOutpointV1{nil, {}} {
		request.Inputs = inputs
		trReadV1(t, s, o, request, func(reader *Reader, _ *OperationAccount, root [32]byte, err error) {
			mustEnvironment(t, err)
			if root != trWantRootV1(t, frame, 0) || root == sha3.Sum256([]byte("RUBIN_UTXO_TREE_V1\x00")) || !reader.usable() {
				t.Fatalf("genesis CREATE result %x", root)
			}
		})
	}
}

func trPopulateV1(t *testing.T, s *Store, o *OperationReservationOwner, request TreeRootReadV1) {
	t.Helper()
	trSeedV1(t, s, o, 0, tsRootKey(1), trBindingV1(t, 1, request.Parent))
	trSeedV1(t, s, o, 0, tsCounterKey(1), make([]byte, 16))
	primitive := request.Primitive
	op := TreeOperationV1{Primitives: []TreePrimitiveV1{primitive}, Pair: TreePairV1{Mutations: []Mutation{{DBI: TreeSchemaV1DBIs()[4], Key: primitive.Block[:], AfterKind: 2, Literal: primitive.Coverage.CurrentBody}}}}
	result := tsRun(t, s, o, TreeOperation, op)
	result.tuple(t, 2, 3, -1)
	mustEnvironment(t, result.err)
}

func TestTreeRootReadOutcomeV1(t *testing.T) {
	for _, variant := range []string{"binding-absent", "binding-endpoint", "binding-database"} {
		t.Run(variant, func(t *testing.T) {
			s, _, o := tsNew(t)
			request, _, _ := trRequestV1(t, 6)
			kind := TreeObservationAbsentV1
			if variant == "binding-endpoint" || variant == "binding-database" {
				id, endpoint := [32]byte{7}, request.Parent
				if variant == "binding-endpoint" {
					endpoint.BlockHash[0]++
				}
				if variant == "binding-database" {
					id[0]++
				}
				trSeedV1(t, s, o, 0, tsRootKey(1), trBindingIDV1(t, id, 1, endpoint))
				kind = TreeObservationIdentityMismatchV1
			}
			trReadV1(t, s, o, request, func(reader *Reader, account *OperationAccount, root [32]byte, err error) {
				var engine *EngineError
				if root != ([32]byte{}) || !errors.As(err, &engine) || engine.Class != EngineIntegrity || engine.TreeObservation == nil {
					t.Fatalf("localized refusal %x/%v", root, err)
				}
				want := TreeObservationV1{DatabaseID: [32]byte{7}, Generation: 1, Block: request.Primitive.Block, Height: 6, Primitive: 0, Position: 1, Rank: 0, KeyLength: 9, Kind: kind, OriginalImage: true, OriginalReference: true}
				copy(want.Key[:], tsRootKey(1))
				if *engine.TreeObservation != want || reader.usable() || any(reader.failure) != any(err) {
					t.Fatalf("observation %+v want %+v; active%v", engine.TreeObservation, want, reader.usable())
				}
				_, next := reader.DeriveTreeRootV1(account, request)
				if next == nil || any(reader.failure) != any(err) {
					t.Fatal("failed Reader reused")
				}
			})
		})
	}
	for _, delivery := range []string{"error", "panic", "goexit"} {
		t.Run(delivery, func(t *testing.T) { trUnwindV1(t, delivery) })
	}
}

func trUnwindV1(t *testing.T, delivery string) {
	s, _, o := tsNew(t)
	request, _, _ := trRequestV1(t, 0)
	primary, panicValue := errors.New("source application error"), new(int)
	var kept *TreeDeltaSinkV1
	var recovered any
	request.Primitive.Source = tsSource(func(_ TreePositionV1, _ *Reader, sink *TreeDeltaSinkV1) error {
		kept = sink
		mustEnvironment(t, sink.BeginV1(request.Primitive.Coverage.BlockMeta))
		switch delivery {
		case "panic":
			panic(panicValue)
		case "goexit":
			runtime.Goexit()
		}
		return primary
	})
	ranAfter := false
	run := func() {
		defer func() { recovered = recover() }()
		trReadV1(t, s, o, request, func(reader *Reader, _ *OperationAccount, root [32]byte, err error) {
			if any(err) != any(primary) || root != ([32]byte{}) || !reader.usable() {
				t.Fatal("source primary changed")
			}
		})
		ranAfter = true
	}
	if delivery == "goexit" {
		done := make(chan struct{})
		go func() { defer close(done); run() }()
		<-done
	} else {
		run()
	}
	if delivery == "panic" && recovered != panicValue {
		t.Fatal("original panic changed")
	}
	if delivery != "error" && ranAfter {
		t.Fatal("unwind continued")
	}
	if reservationLive(o) != 0 || kept.WindowV1() != nil || kept.BeginV1(TreeBlockV1{}) == nil {
		t.Fatal("unwind leaked backing/sink")
	}
}

type trBadWrap struct {
	b []byte
	error
}

func (e trBadWrap) Unwrap() error { return e.error }

var trEvidenceRef = TreeImportReferenceV1{OriginalDatabaseID: [32]byte{1}, OriginalCurrentID: 1, OriginalLagID: 2, OriginalRole: TreeOriginalCurrentV1}

func trOutOfBodyRequestV1(t *testing.T, onEmit func(*Reader)) TreeRootReadV1 {
	t.Helper()
	req, events, _ := trRequestV1(t, 0)
	events[0].FrameLength++
	meta := req.Primitive.Coverage.BlockMeta
	req.Primitive.Source = tsSource(func(_ TreePositionV1, r *Reader, sink *TreeDeltaSinkV1) error {
		if err := sink.BeginV1(meta); err != nil {
			return err
		}
		if err := sink.EventV1(events[0]); err != nil {
			return err
		}
		if onEmit != nil {
			onEmit(r)
		}
		return nil
	})
	return req
}

func trExpectStoreStateV1(t *testing.T, s *Store, wantConsumed error) {
	t.Helper()
	ran := false
	err := s.View(func(*Reader) error { ran = true; return nil })
	if (wantConsumed == nil && (err != nil || !ran)) || (wantConsumed != nil && (ran || any(err) != any(wantConsumed))) {
		t.Fatalf("Store View = %v (ran=%t), want consumed=%v", err, ran, wantConsumed)
	}
}

func trAssertExpiredOutcomeV1(t *testing.T, s *Store, r *Reader, root [32]byte, viewErr, deriveErr error) {
	t.Helper()
	if viewErr != nil || root != ([32]byte{}) || r.usable() || r.failure != nil {
		t.Fatalf("expired Reader view=%v root=%x usable=%t failure=%v", viewErr, root, r.usable(), r.failure)
	}
	treeNativeError(t, deriveErr, operationGet, EngineInvalidInput, codeEINVAL, "Reader is not active", nil)
	trExpectStoreStateV1(t, s, nil)
}

func trAssertRecordedFailureV1(t *testing.T, s *Store, r *Reader, root [32]byte, gotErr, wantErr, viewErr error, wantOp engineOperation, wantObs *TreeObservationKindV1) {
	t.Helper()
	expected := gotErr
	if wantErr != nil {
		expected = wantErr
	}
	if gotErr == nil || root != ([32]byte{}) || r.usable() || any(r.failure) != any(expected) || any(gotErr) != any(expected) || any(viewErr) != any(expected) {
		t.Fatalf("failure state mismatch: root=%x usable=%t failure=%v got=%v view=%v want=%v", root, r.usable(), r.failure, gotErr, viewErr, expected)
	}
	treeNativeIntegrity(t, gotErr, wantOp, nil)
	if wantObs != nil {
		if engine, _ := directTestEngineError(gotErr); engine.TreeObservation == nil || engine.TreeObservation.Kind != *wantObs {
			t.Fatalf("observation mismatch: %+v, want kind %d", engine.TreeObservation, *wantObs)
		}
	}
	trExpectStoreStateV1(t, s, expected)
}

func trCheckPassthroughV1(t *testing.T, r *Reader, p error) {
	t.Helper()
	assertPassthrough := func(got error) {
		t.Helper()
		if any(got) != any(p) || !r.usable() || r.failure != nil {
			t.Fatalf("passthrough %v changed result=%v usable=%t failure=%v", p, got, r.usable(), r.failure)
		}
	}
	assertPassthrough(r.treeRootRecordV1(p))
	ch := make(chan error, 1)
	r.getMu.Lock()
	go func() { ch <- r.treeRootRecordV1(p) }()
	select {
	case got := <-ch:
		r.getMu.Unlock()
		assertPassthrough(got)
	case <-time.After(time.Second):
		r.getMu.Unlock()
		<-ch
		t.Fatalf("passthrough %v unexpectedly locked getMu", p)
	}
}

func trCheckRecordInactiveV1(t *testing.T, r *Reader, inErr, wantErr, wantFailure error, wantActive bool, wantDiag string) {
	t.Helper()
	got := r.treeRootRecordV1(inErr)
	if wantErr != nil && any(got) != any(wantErr) {
		t.Fatalf("treeRootRecordV1 = %v, want %v", got, wantErr)
	} else if wantErr == nil {
		treeNativeError(t, got, operationGet, EngineInvalidInput, codeEINVAL, wantDiag, nil)
	}
	if r != nil && (r.active.Load() != wantActive || (wantActive && !r.usable()) || any(r.failure) != any(wantFailure)) {
		t.Fatalf("Reader state active=%t failure=%v, want active=%t failure=%v", r.active.Load(), r.failure, wantActive, wantFailure)
	}
}

func TestTreeRootReadExpiredReaderV1(t *testing.T) {
	s, _, o := tsNew(t)
	req := trOutOfBodyRequestV1(t, func(r *Reader) { r.expire().retire() })
	var reader *Reader
	var root [32]byte
	var deriveErr error
	viewErr := o.WithOperation(TreeOperation, func(a *OperationAccount) error {
		return s.View(func(r *Reader) error { reader = r; root, deriveErr = r.DeriveTreeRootV1(a, req); return nil })
	})
	trAssertExpiredOutcomeV1(t, s, reader, root, viewErr, deriveErr)
}

func TestTreeRootReadRecordBoundaryV1(t *testing.T) {
	integrity := treeIntegrity(operationUpdate, nil)
	s, _, _ := tsNew(t)
	var expired *Reader
	mustEnvironment(t, s.View(func(r *Reader) error { expired = r; return nil }))
	t.Run("nil-reader", func(t *testing.T) { trCheckRecordInactiveV1(t, nil, integrity, integrity, nil, false, "") })
	t.Run("zero-reader", func(t *testing.T) {
		trCheckRecordInactiveV1(t, &Reader{}, integrity, nil, nil, false, "Reader is not active")
	})
	t.Run("expired-reader", func(t *testing.T) {
		trCheckRecordInactiveV1(t, expired, integrity, nil, nil, false, "Reader is not active")
	})
	t.Run("format2-reader", func(t *testing.T) {
		f2, err := Create(filepath.Join(t.TempDir(), "f2"), environmentConfig())
		mustEnvironment(t, err)
		defer func() { _ = f2.Close() }()
		mustEnvironment(t, f2.View(func(r *Reader) error {
			trCheckRecordInactiveV1(t, r, integrity, nil, nil, true, "tree Reader required")
			return nil
		}))
	})
	t.Run("disarmed-and-passthrough", func(t *testing.T) {
		var err0 error
		viewErr := s.View(func(r *Reader) error {
			for _, p := range []error{nil, errors.New("app sentinel"), treeDeltaInvalidV1(), (*EngineError)(nil)} {
				trCheckPassthroughV1(t, r, p)
			}
			_, err0 = r.ReadTreeEvidenceV1(trEvidenceRef)
			treeNativeIntegrity(t, err0, operationGet, nil)
			trCheckRecordInactiveV1(t, r, integrity, nil, err0, false, "Reader is not active")
			trCheckRecordInactiveV1(t, r, trBadWrap{b: []byte{1}, error: err0}, nil, err0, false, "Reader is not active")
			trCheckRecordInactiveV1(t, r, err0, err0, err0, false, "")
			return nil
		})
		if any(viewErr) != any(err0) {
			t.Fatalf("disarmed View = %v, want %v", viewErr, err0)
		}
		trExpectStoreStateV1(t, s, err0)
	})
}

func TestTreeRootReadFailurePreservationV1(t *testing.T) {
	mismatch, absent := TreeObservationIdentityMismatchV1, TreeObservationAbsentV1
	t.Run("derive-h0-out-of-body", func(t *testing.T) { trDeriveFailureCaseV1(t, 0, operationUpdate, nil) })
	t.Run("derive-h6-binding-mismatch", func(t *testing.T) { trDeriveFailureCaseV1(t, 1, operationUpdate, &mismatch) })
	t.Run("sync-source-evidence-failure", func(t *testing.T) { trDeriveFailureCaseV1(t, 2, operationGet, nil) })
	t.Run("candidate-absent-binding", func(t *testing.T) { trCandFailureCaseV1(t, absent) })
	t.Run("candidate-h6-binding-mismatch", func(t *testing.T) { trCandFailureCaseV1(t, mismatch) })
}

func trDeriveFailureCaseV1(t *testing.T, mode int, op engineOperation, obs *TreeObservationKindV1) {
	t.Helper()
	s, _, o := tsNew(t)
	var req TreeRootReadV1
	var evErr, deriveErr error
	switch mode {
	case 0:
		req = trOutOfBodyRequestV1(t, nil)
	case 1:
		req, _, _ = trRequestV1(t, 6)
		bad := req.Parent
		bad.BlockHash[0]++
		trSeedV1(t, s, o, 0, tsRootKey(1), trBindingV1(t, 1, bad))
	case 2:
		req, _, _ = trRequestV1(t, 0)
		req.Primitive.Source = tsSource(func(_ TreePositionV1, r *Reader, _ *TreeDeltaSinkV1) error {
			_, evErr = r.ReadTreeEvidenceV1(trEvidenceRef)
			return nil
		})
	}
	var reader *Reader
	var root [32]byte
	viewErr := o.WithOperation(TreeOperation, func(a *OperationAccount) error {
		return s.View(func(r *Reader) error { reader = r; root, deriveErr = r.DeriveTreeRootV1(a, req); return deriveErr })
	})
	var want error
	if mode == 2 {
		want = evErr
	}
	trAssertRecordedFailureV1(t, s, reader, root, deriveErr, want, viewErr, op, obs)
}

func trCandFailureCaseV1(t *testing.T, obs TreeObservationKindV1) {
	t.Helper()
	s, owner, sel, body, _ := trCandidateSetup(t)
	if obs == TreeObservationAbsentV1 {
		res := tsRun(t, s, owner, TreeOperation, TreeOperationV1{Pair: TreePairV1{Mutations: []Mutation{{DBI: TreeSchemaV1DBIs()[0], Key: tsRootKey(1), BeforePresent: true, AfterKind: 1}}}})
		res.tuple(t, 2, 3, -1)
		mustEnvironment(t, res.err)
	} else {
		bad := sel.Parent
		bad.BlockHash[0]++
		trSeedV1(t, s, owner, 0, tsRootKey(1), trBindingV1(t, 1, bad))
	}
	var reader *Reader
	var root [32]byte
	var deriveErr error
	viewErr := s.View(func(r *Reader) error {
		reader = r
		root, deriveErr = trCandidateWithFacts(t, r, owner, sel, body, nil)
		return deriveErr
	})
	trAssertRecordedFailureV1(t, s, reader, root, deriveErr, nil, viewErr, operationUpdate, &obs)
}

func TestTreeRootReadConcurrentExpiryV1(t *testing.T) {
	s, _, o := tsNew(t)
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	req := trOutOfBodyRequestV1(t, func(*Reader) { close(entered); <-release })
	var reader *Reader
	var root [32]byte
	var early, timedOut bool
	var earlyErr error
	mustEnvironment(t, o.WithOperation(TreeOperation, func(a *OperationAccount) error {
		vErr := s.View(func(r *Reader) error {
			reader = r
			go func() { var err error; root, err = r.DeriveTreeRootV1(a, req); done <- err }()
			select {
			case <-entered:
			case earlyErr = <-done:
				early = true
			case <-time.After(5 * time.Second):
				timedOut = true
			}
			return nil
		})
		close(release)
		if early {
			t.Fatalf("DeriveTreeRootV1 returned before entering Source: %v (view=%v)", earlyErr, vErr)
		}
		var err error
		select {
		case err = <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("DeriveTreeRootV1 did not finish after release")
		}
		if timedOut {
			t.Fatal("DeriveTreeRootV1 did not enter Source before timeout")
		}
		trAssertExpiredOutcomeV1(t, s, reader, root, vErr, err)
		return nil
	}))
	if reservationLive(o) != 0 {
		t.Fatalf("reservation leaked %d bytes", reservationLive(o))
	}
}

func TestTreeRootReadConcurrentEvidenceRaceV1(t *testing.T) {
	s, _, o := tsNew(t)
	req, _, frame := trRequestV1(t, 0)
	base, armed, finished := req.Primitive.Source, make(chan struct{}), make(chan struct{})
	req.Primitive.Source = tsSource(func(pos TreePositionV1, r *Reader, sink *TreeDeltaSinkV1) error {
		defer close(armed)
		return base.TreeDeltaV1(pos, r, sink)
	})
	var wg sync.WaitGroup
	var bgErr, deriveErr error
	var root [32]byte
	var reader *Reader
	viewErr := o.WithOperation(TreeOperation, func(a *OperationAccount) error {
		return s.View(func(r *Reader) error {
			reader = r
			wg.Add(1)
			go func() {
				defer wg.Done()
				select {
				case <-armed:
					_, bgErr = r.ReadTreeEvidenceV1(trEvidenceRef)
				case <-finished:
					select {
					case <-armed:
						_, bgErr = r.ReadTreeEvidenceV1(trEvidenceRef)
					default:
					}
				}
			}()
			root, deriveErr = r.DeriveTreeRootV1(a, req)
			close(finished)
			wg.Wait()
			return nil
		})
	})
	select {
	case <-armed:
	default:
		t.Fatal("Source was not invoked")
	}
	treeNativeIntegrity(t, bgErr, operationGet, nil)
	if any(reader.failure) != any(bgErr) || any(viewErr) != any(bgErr) || reader.usable() {
		t.Fatalf("concurrent evidence mismatch: bg=%v failure=%v view=%v usable=%t", bgErr, reader.failure, viewErr, reader.usable())
	}
	if (deriveErr != nil && (root != ([32]byte{}) || any(deriveErr) != any(bgErr))) || (deriveErr == nil && root != trWantRootV1(t, frame, 0)) {
		t.Fatalf("concurrent derive mismatch: root=%x derive=%v bg=%v", root, deriveErr, bgErr)
	}
	trExpectStoreStateV1(t, s, bgErr)
}

func TestTreeReaderMatchesTreeDatabaseIDV1(t *testing.T) {
	s, _, id := treeNativeStore(t)
	var expired *Reader
	mustEnvironment(t, s.View(func(r *Reader) error {
		expired = r
		last := id
		last[31] ^= 1
		for _, candidate := range [][32]byte{id, last, {8}, {}} {
			got, err := r.MatchesTreeDatabaseIDV1(candidate)
			if err != nil || got != (candidate == id) {
				t.Fatalf("identity %x: matched=%v err=%v", candidate, got, err)
			}
		}
		return nil
	}))
	refuse := func(r *Reader, diag string) {
		t.Helper()
		got, err := r.MatchesTreeDatabaseIDV1(id)
		if got {
			t.Fatal("invalid Reader matched")
		}
		treeNativeError(t, err, operationGet, EngineInvalidInput, codeEINVAL, diag, nil)
	}
	refuse(expired, "Reader is not active")
	refuse(nil, "Reader is not active")
	legacy := newUpdateStore(t)
	defer legacy.Close()
	mustEnvironment(t, legacy.View(func(r *Reader) error { refuse(r, "tree Reader required"); return nil }))
}
