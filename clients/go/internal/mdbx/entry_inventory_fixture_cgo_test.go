//go:build rubin_mdbx_fixture && cgo && (darwin || linux) && (amd64 || arm64)

package mdbx

import (
	"bytes"
	"context"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestEntryInventoryV1ControlsNativeOutcomes(t *testing.T) {
	t.Run("source-frontiers", eifSourceFrontiers)
	t.Run("positive-absence-malformation", eifPositiveFailures)
	t.Run("malformed exclusion", eifMalformedExclusions)
	t.Run("counter-width-root-provenance", eifControlShapes)
	t.Run("ReadAt-and-native-disposition", eifNativeProducts)
	t.Run("suspended-visitor-retirement", eifSuspended)
	t.Run("independent-Reader-failure", eifIndependentRead)
	t.Run("capacity-before-native-source", eifCapacity)
	t.Run("prepared-account-close", eifAccountClose)
	t.Run("pre-hold-close-window", tsClosedBeforeHoldV1)
}

func eifMalformedExclusions(t *testing.T) {
	for _, row := range []struct {
		name            string
		badOld, badNext bool
		authorityGets   uint64
	}{
		{"OLD", true, false, 1},
		{"NEXT", false, true, 1},
		{"NEXT before OLD", true, true, 0},
	} {
		t.Run(row.name, func(t *testing.T) {
			eifMalformedExclusion(t, row.badOld, row.badNext, row.authorityGets)
		})
	}
}

func eifMalformedExclusion(t *testing.T, badOld, badNext bool, authorityGets uint64) {
	t.Helper()
	x := eiNew(t, 1, 1, false)
	slot := InvalidBranchV1{FirstInvalidHeight: 3, FirstInvalidBlockHash: [32]byte{9}, ExactConsensusError: []byte("TX_ERR_PARSE")}
	x.old.Authority.ExcludedInvalidBranch = &slot
	x.next.Authority.ExcludedInvalidBranch = &slot
	x.storeOld(t)
	x.retarget(t)
	next := x.pair
	next.Mutations = append([]Mutation(nil), next.Mutations...)
	first := next.Mutations[0].Literal
	mustEnvironment(t, inspectTreeAuthorityV1(x.oldBytes))
	mustEnvironment(t, inspectTreeAuthorityV1(first))
	if badOld {
		x.oldBytes = replaceTreeAuthorityToken(t, x.oldBytes, "TX_ERR_PARSE", []byte("UX_ERR_PARSE"))
		treeNativeSeed(t, x.s, 0, []byte{2}, x.oldBytes)
	}
	if badNext {
		next.Mutations[0].Literal = replaceTreeAuthorityToken(t, first, "TX_ERR_PARSE", []byte("UX_ERR_PARSE"))
	}
	before, err := x.s.Inspect()
	mustEnvironment(t, err)
	refused := errors.New("stop after ENTRY observation")
	var result tsResult
	evidence, err := FixtureSelectedDamage(x.s, x.o, SelectedDamageProbeOnly, 0, []byte{2}, func() {
		result = x.run(t, func(r *Reader, a *OperationAccount) (TreeOperationV1, error) {
			eifCheckMalformedExclusion(t, r, a, next, x.pair, badOld, badNext)
			return TreeOperationV1{}, refused
		})
	})
	mustEnvironment(t, err)
	result.tuple(t, 1, 1, -1)
	readsMatch := evidence.OldGets == ([8]uint64{0: authorityGets}) && evidence.OldPulls == ([8]uint64{}) && evidence.NodeGets == 0 && evidence.NodePulls == 0
	if result.err != refused || evidence.BeginOld != 1 || !readsMatch || evidence.OldAborts != 1 || evidence.BeginWrite != 0 || evidence.Commits != 0 {
		t.Fatalf("ENTRY exclusion read frontier = %+v/%v", evidence, result.err)
	}
	after, err := x.s.Inspect()
	mustEnvironment(t, err)
	if after.DBIs != before.DBIs || after.RecentTxnID != before.RecentTxnID {
		t.Fatal("ENTRY exclusion changed DBI counts")
	}
	x.unchanged(t)
}

func eifCheckMalformedExclusion(t *testing.T, r *Reader, account *OperationAccount, first, legal TreePairV1, badOld, badNext bool) {
	t.Helper()
	token, failure, err := r.PrepareEntryInventoryV1(account, first)
	if badNext {
		treeNativeError(t, err, "update", "InvalidInput", 22, "invalid Update Batch", nil)
		if token != (EntryInventoryV1{}) || failure != nil {
			t.Fatalf("malformed NEXT prepared inventory: %#v/%+v", token, failure)
		}
		if !badOld {
			eiPrepare(t, r, account, legal)
		}
		return
	}
	eifFailure(t, failure, 25, 1, 0, 1, 4, 0, []byte{2}, nil)
	if token != (EntryInventoryV1{}) || err != nil {
		t.Fatalf("malformed OLD returned token or error: %#v/%v", token, err)
	}
	token, failure, err = r.PrepareEntryInventoryV1(account, legal)
	eiInput(t, err)
	if token != (EntryInventoryV1{}) || failure != nil {
		t.Fatalf("registered OLD failure allowed another preparation: %#v/%+v", token, failure)
	}
}

func eifAccountClose(t *testing.T) {
	for _, prepared := range []bool{false, true} {
		t.Run(fmt.Sprintf("prepared%v", prepared), func(t *testing.T) {
			eifClosedAccountAttempt(t, prepared)
		})
	}
}

func eifClosedAccountAttempt(t *testing.T, prepared bool) {
	t.Helper()
	x := eiNew(t, 1, 1, false)
	ready, closeNow, closed := make(chan *OperationAccount, 1), make(chan struct{}), make(chan struct{})
	released := false
	release := func() {
		if !released {
			close(closeNow)
			released = true
		}
	}
	t.Cleanup(func() {
		release()
		select {
		case <-closed:
		case <-time.After(5 * time.Second):
			t.Error("operation account did not close")
		}
	})
	go func() {
		defer close(closed)
		_ = x.o.WithOperation(TreeOperation, func(a *OperationAccount) error {
			ready <- a
			<-closeNow
			return nil
		})
	}()
	var a *OperationAccount
	select {
	case a = <-ready:
	case <-closed:
		t.Fatal("operation account closed before reaching its callback")
	case <-time.After(5 * time.Second):
		t.Fatal("operation account did not reach its callback")
	}
	var token EntryInventoryV1
	result := tsInvoke(x.s, a, func(r *Reader) (TreeOperationV1, error) {
		if prepared {
			token = eiPrepare(t, r, a, x.pair)
		}
		release()
		select {
		case <-closed:
		case <-time.After(5 * time.Second):
			t.Fatal("prepared operation account did not close")
		}
		if !prepared {
			// No Pair backing exists: even grow(0) must check the closed account
			// after ordinary admission and before clone/native composer entry.
			p, _ := tsPrimitive(t, tsSource(func(TreePositionV1, *Reader, *TreeDeltaSinkV1) error {
				t.Fatal("closed zero-PC account reached Source")
				return nil
			}))
			return TreeOperationV1{Primitives: []TreePrimitiveV1{p}}, nil
		}
		f, err := r.VisitEntryInventoryV1(token, func(EntryInventoryRowV1) error {
			t.Fatal("closed prepared account emitted a source")
			return nil
		})
		if f != nil {
			t.Fatal("closed account manufactured source provenance")
		}
		eiInput(t, err)
		return TreeOperationV1{Pair: x.pair}, nil
	})
	result.tuple(t, 1, 1, -1)
	if prepared {
		eiInput(t, result.err)
		eiRetired(t, token)
	} else if any(result.err) != any(errOperationReservationInput) {
		t.Fatal("closed zero-PC account lost the original input singleton")
	}
	if reservationLive(x.o) != 0 {
		t.Fatal("closed prepared account retained its hold")
	}
	x.unchanged(t)
}

func eifControlShapes(t *testing.T) {
	for _, source := range []uint8{1, 2, 3, 4} {
		for _, variant := range []string{"empty", "short", "wide", "database", "PRE_GENESIS-digest"} {
			if source%2 == 1 && (variant == "database" || variant == "PRE_GENESIS-digest") {
				continue
			}
			t.Run(fmt.Sprintf("source%d-%s", source, variant), func(t *testing.T) {
				x := eiNew(t, 1, 1, false)
				g := uint64((source + 1) / 2)
				artifact, key := uint8(2), tsCounterKey(g)
				value := bytes.Clone(x.values[source-1])
				if source%2 == 0 {
					artifact, key = 11, tsRootKey(g)
				}
				switch variant {
				case "empty":
					value = nil
				case "short":
					value = value[:len(value)-1]
				case "wide":
					value = append(value, 0)
				case "database":
					root, err := DecodeRootBindingV1(value)
					mustEnvironment(t, err)
					root.DatabaseID = [32]byte{8}
					value, err = root.Encode()
					mustEnvironment(t, err)
				case "PRE_GENESIS-digest":
					value[99] ^= 1
				}
				treeNativeSeed(t, x.s, 0, key, value)
				calls := 0
				var failure *EntryInventoryFailureV1
				result := x.run(t, func(r *Reader, a *OperationAccount) (TreeOperationV1, error) {
					token := eiPrepare(t, r, a, x.pair)
					var err error
					failure, err = r.VisitEntryInventoryV1(token, func(EntryInventoryRowV1) error {
						calls++
						return nil
					})
					if err != nil {
						t.Fatal("malformed complete source acquired an error")
					}
					return TreeOperationV1{Pair: x.pair}, nil
				})
				eifFailure(t, failure, source, artifact, uint8(g), 1, 4, g, key, nil)
				if calls != int(source)-1 {
					t.Fatal("malformed control frontier changed")
				}
				eiInput(t, result.err)
				if x.s.state != storeOPEN || reservationLive(x.o) != 0 {
					t.Fatal("malformed control cleanup")
				}
			})
		}
	}
}

// Imported capsules and both canonical/owner bijections are persisted before
// StartupVerifyCanonicalV1 inspects them. No unconditional completion is used.
func eifImported(t *testing.T) (*eiScene, []byte) {
	t.Helper()
	x := eiNew(t, 1, 1, false)
	header := initial148NativeLiteral(t)
	hash := sha3.Sum256(header)
	evidence, err := (TreeEvidenceV1{OriginalDatabaseID: [32]byte{7}, OriginalCurrentID: 1, OriginalLagID: 2, Payload: []byte{0xab, 0xcd}}).Encode()
	mustEnvironment(t, err)
	id := sha3.Sum256(evidence)
	evidenceKey := append([]byte{0x12}, id[:]...)
	treeNativeSeed(t, x.s, 0, evidenceKey, evidence)
	for i, g := range []uint64{1, 2} {
		root, err := DecodeRootBindingV1(x.values[i*2+1])
		mustEnvironment(t, err)
		root.Endpoint = TreeEndpointV1{Kind: 1, BlockHash: hash, CumulativeChainwork: [40]byte{39: 1}}
		root.Assurance = TreeAssuranceV1{Kind: 2, Import: &TreeImportReferenceV1{OriginalDatabaseID: [32]byte{7}, OriginalCurrentID: 1, OriginalLagID: 2, OriginalRole: TreeOriginalRoleV1(i + 1), EvidenceID: id}}
		x.values[i*2+1], err = root.Encode()
		mustEnvironment(t, err)
		treeNativeSeed(t, x.s, 0, tsRootKey(g), x.values[i*2+1])
		key := binary.BigEndian.AppendUint64(nil, g)
		key = binary.BigEndian.AppendUint64(key, 0)
		value := append(bytes.Clone(hash[:]), make([]byte, 72)...)
		value[103] = 1
		treeNativeSeed(t, x.s, 2, key, value)
		owner := binary.BigEndian.AppendUint64(nil, g)
		owner = append(owner, hash[:]...)
		treeNativeSeed(t, x.s, 7, owner, make([]byte, 8))
	}
	err, cached := x.s.StartupVerifyCanonicalV1(func(r *Reader) (StartupCanonicalCompletionV1, error) {
		authority, present, failure := r.ReadTreeAuthorityV1()
		if failure != nil {
			return 0, failure
		}
		if !present || authority.Authority.ActiveGenerationID != 1 || authority.LagGenerationID != 2 || authority.Authority.Phase != 1 || authority.Authority.Lifecycle != 1 {
			return 0, errors.New("seeded authority roles not established")
		}
		for _, g := range []uint64{1, 2} {
			index, found, failure := r.StartupCanonicalNextV1(TreeSchemaV1DBIs()[2], g, nil)
			if failure != nil {
				return 0, failure
			}
			if !found || len(index.Key) != 16 || len(index.Value) != 104 || binary.BigEndian.Uint64(index.Key[8:]) != 0 || !bytes.Equal(index.Value[:32], hash[:]) || index.Value[103] != 1 {
				return 0, errors.New("seeded canonical tuple not established")
			}
			owner, present, failure := r.StartupCanonicalNextV1(TreeSchemaV1DBIs()[7], g, nil)
			if failure != nil {
				return 0, failure
			}
			if !present || len(owner.Key) != 40 || !bytes.Equal(owner.Key[8:], hash[:]) || !bytes.Equal(owner.Value, make([]byte, 8)) {
				return 0, errors.New("seeded owner bijection not established")
			}
			for _, last := range []struct {
				rank uint8
				row  PrefixRow
			}{{2, index}, {7, owner}} {
				_, extra, failure := r.StartupCanonicalNextV1(TreeSchemaV1DBIs()[last.rank], g, last.row.Key)
				if failure != nil {
					return 0, failure
				}
				if extra {
					return 0, errors.New("unexpected seeded canonical sibling")
				}
			}
			root, present, failure := r.ReadTreeRootBindingV1(g)
			if failure != nil {
				return 0, failure
			}
			if !present || root.Endpoint.Kind != 1 || root.Endpoint.Height != 0 || root.Endpoint.BlockHash != hash || root.Assurance.Import == nil {
				return 0, errors.New("seeded complete-role binding not established")
			}
			capsule, failure := r.ReadTreeEvidenceV1(*root.Assurance.Import)
			if failure != nil {
				return 0, failure
			}
			if !bytes.Equal(capsule.Payload, []byte{0xab, 0xcd}) {
				return 0, errors.New("capsule source changed")
			}
		}
		got, present, failure := r.Get(TreeSchemaV1DBIs()[3], hash[:])
		if failure != nil {
			return 0, failure
		}
		if !present || !bytes.Equal(got, header) || sha3.Sum256(got) != hash {
			return 0, errors.New("seeded canonical header not established")
		}
		return 1, nil
	})
	mustEnvironment(t, err)
	if cached || !x.s.canonicalOwnerVerified {
		t.Fatal("startup did not publish real checked role sources")
	}
	return x, evidenceKey
}

func eifFailure(t *testing.T, f *EntryInventoryFailureV1, source, artifact, role, access, observation uint8, generation uint64, key []byte, cause error) {
	t.Helper()
	if f == nil || f.Source != source || f.Artifact != artifact || f.Role != role || f.Access != access || f.Observation != observation || f.Generation != generation || !bytes.Equal(f.Key, key) || f.Prefix != nil || f.Height != 0 || f.Hash != ([32]byte{}) || any(f.SourceError) != any(cause) {
		t.Fatalf("first request tuple %+v want %d/%d/%d/%d/%d/%d/%x/%v", f, source, artifact, role, access, observation, generation, key, cause)
	}
}

func eifSourceFrontiers(t *testing.T) {
	for _, source := range []uint8{25, 1, 2, 3, 4, 26, 126, 102, 103, 104} {
		t.Run(fmt.Sprint(source), func(t *testing.T) {
			x, evidenceKey := eifImported(t)
			readAt := source >= 102 && source <= 104
			wantSource, access := source%100, uint8(1)
			if readAt {
				access = 3
			}
			key, artifact, role, generation, before := []byte{2}, uint8(1), uint8(0), uint64(0), 0
			switch source {
			case 1:
				key, artifact, role, generation, before = tsCounterKey(1), 2, 1, 1, 0
			case 2, 102:
				key, artifact, role, generation, before = tsRootKey(1), 11, 1, 1, 1
			case 3, 103:
				key, artifact, role, generation, before = tsCounterKey(2), 2, 2, 2, 2
			case 4, 104:
				key, artifact, role, generation, before = tsRootKey(2), 11, 2, 2, 3
			case 26:
				key, artifact, role, generation, before = evidenceKey, 12, 1, 1, 2
			case 126:
				key, artifact, role, generation, before = evidenceKey, 12, 2, 2, 4
			}
			var failure *EntryInventoryFailureV1
			var sourceErr, physical error
			calls := 0
			var result tsResult
			scenario := SelectedDamageGetEIO
			if readAt || source == 126 {
				scenario = SelectedDamageProbeOnly
			}
			evidence, err := FixtureSelectedDamage(x.s, x.o, scenario, 0, key, func() {
				run := func() {
					result = x.run(t, func(r *Reader, a *OperationAccount) (TreeOperationV1, error) {
						token, f, err := r.PrepareEntryInventoryV1(a, x.pair)
						failure, sourceErr = f, err
						if token.scope != nil {
							failure, sourceErr = r.VisitEntryInventoryV1(token, func(row EntryInventoryRowV1) error {
								if row.Source != uint8(calls+1) {
									t.Fatal("literal controls order changed")
								}
								calls++
								if readAt && row.Source == wantSource {
									_, physical = row.ReadAt(make([]byte, 17), 0)
								}
								return nil
							})
						}
						return TreeOperationV1{Pair: x.pair}, nil
					})
				}
				if readAt || source == 126 {
					large, err := fixtureLargeFault(x.s, 1, 0, key, run)
					mustEnvironment(t, err)
					if large.gets != 2 || large.commits != 0 || large.aborts != 1 {
						t.Fatalf("delayed point/ReadAt stop %+v", large)
					}
				} else {
					run()
				}
			})
			mustEnvironment(t, err)
			wantGets := map[uint8]uint64{25: 1, 1: 2, 2: 3, 3: 5, 4: 6, 26: 4, 126: 5, 102: 2, 103: 4, 104: 5}[source]
			if evidence.BeginOld != 1 || evidence.OldGets[0] != wantGets || evidence.BeginWrite != 0 || evidence.Commits != 0 || evidence.OldAborts != map[uint8]uint64{25: 1, 1: 1, 2: 1, 3: 1, 4: 1, 26: 1}[source] || evidence.NodeGets != 0 {
				t.Fatalf("source frontier native writes %+v", evidence)
			}
			if readAt && any(sourceErr) != any(physical) {
				t.Fatal("ReadAt source error interface changed")
			}
			if readAt {
				before++
			}
			eifFailure(t, failure, wantSource, artifact, role, access, 1, generation, key, sourceErr)
			treeNativeError(t, sourceErr, "get", "IO", 5, "error 5", nil)
			result.tuple(t, 1, 1, -1)
			if any(result.err) != any(sourceErr) || calls != before {
				t.Fatalf("source stop/cause %d/%d/%v", calls, before, result.err)
			}
			tsConsumed(t, x.s, x.o, 1, result.err)
		})
	}
	t.Run("four-events-and-two-assurance-reads", func(t *testing.T) {
		x, key := eifImported(t)
		var result tsResult
		calls := 0
		evidence, err := FixtureSelectedDamage(x.s, x.o, SelectedDamageProbeOnly, 0, key, func() {
			result = x.run(t, func(r *Reader, a *OperationAccount) (TreeOperationV1, error) {
				token := eiPrepare(t, r, a, x.pair)
				failure, err := r.VisitEntryInventoryV1(token, func(row EntryInventoryRowV1) error {
					calls++
					if row.Source != uint8(calls) || row.Role != uint8((calls+1)/2) || row.Generation != uint64((calls+1)/2) {
						t.Fatal("imported role/control order")
					}
					if calls%2 == 0 && row.IndexCount != 1 {
						t.Fatal("APPLIED index count must be height+1")
					}
					return nil
				})
				if failure != nil || token.scope.completed {
					t.Fatal("partial prefix became complete")
				}
				eiInput(t, err)
				return TreeOperationV1{Pair: x.pair}, nil
			})
		})
		mustEnvironment(t, err)
		eiInput(t, result.err)
		if calls != 4 || evidence.OldGets[0] != 7 || evidence.BeginWrite != 0 || evidence.Commits != 0 {
			t.Fatalf("actual Source25/1/2/26/3/4/26 frontier %+v", evidence)
		}
		x.unchanged(t)
	})
}

func eifPositiveFailures(t *testing.T) {
	for _, source := range []uint8{25, 1, 2, 3, 4, 26, 126} {
		for _, malformed := range []bool{false, true} {
			if (source == 26 || source == 126) && malformed {
				continue // immutable qualified capsule; no new owning decoder
			}
			t.Run(fmt.Sprintf("%d-malformed%v", source, malformed), func(t *testing.T) {
				x, assuranceKey := eifImported(t)
				key, artifact, role, generation, callsBefore := []byte{2}, uint8(1), uint8(0), uint64(0), 0
				switch source {
				case 1:
					key, artifact, role, generation, callsBefore = tsCounterKey(1), 2, 1, 1, 0
				case 2:
					key, artifact, role, generation, callsBefore = tsRootKey(1), 11, 1, 1, 1
				case 3:
					key, artifact, role, generation, callsBefore = tsCounterKey(2), 2, 2, 2, 2
				case 4:
					key, artifact, role, generation, callsBefore = tsRootKey(2), 11, 2, 2, 3
				case 26:
					key, artifact, role, generation, callsBefore = assuranceKey, 12, 1, 1, 2
				case 126:
					key, artifact, role, generation, callsBefore = assuranceKey, 12, 2, 2, 4
					root, err := DecodeRootBindingV1(x.values[1])
					mustEnvironment(t, err)
					root.Assurance = TreeAssuranceV1{Kind: 1}
					value, err := root.Encode()
					mustEnvironment(t, err)
					treeNativeSeed(t, x.s, 0, tsRootKey(1), value)
				}
				if malformed {
					treeNativeSeed(t, x.s, 0, key, []byte{0xff})
				} else {
					mustEnvironment(t, FixtureStartupDeleteRow(x.s, 0, key))
				}
				var failure *EntryInventoryFailureV1
				calls := 0
				result := x.run(t, func(r *Reader, a *OperationAccount) (TreeOperationV1, error) {
					token, f, err := r.PrepareEntryInventoryV1(a, x.pair)
					failure = f
					if token.scope != nil {
						failure, err = r.VisitEntryInventoryV1(token, func(EntryInventoryRowV1) error {
							calls++
							return nil
						})
					}
					if err != nil {
						t.Fatalf("positive observation manufactured source error %v", err)
					}
					return TreeOperationV1{Pair: x.pair}, nil
				})
				observation := uint8(2)
				if malformed {
					observation = 4
				}
				wantSource := source
				if source == 126 {
					wantSource = 26
				}
				eifFailure(t, failure, wantSource, artifact, role, 1, observation, generation, key, nil)
				if calls != callsBefore {
					t.Fatal("positive failure did not stop exact event frontier")
				}
				eiInput(t, result.err)
				if x.s.state != storeOPEN {
					t.Fatal("positive native observation consumed Store")
				}
				mustEnvironment(t, x.s.View(func(*Reader) error { return nil }))
			})
		}
	}
}

func eifNativeProducts(t *testing.T) {
	for _, cleanup := range []uint32{1, 2, 9, 10} {
		applications := []string{"nil", "direct", "wrapped", "typed-nil", "panic", "panic-nil", "goexit", "visitor-panic", "visitor-panic-nil", "visitor-goexit"}
		if cleanup == 1 || cleanup == 2 {
			applications = append(applications, "returned")
		}
		for _, application := range applications {
			t.Run(fmt.Sprintf("cleanup%d-%s", cleanup, application), func(t *testing.T) {
				inside := strings.HasPrefix(application, "visitor-")
				application = strings.TrimPrefix(application, "visitor-")
				x := eiNew(t, 1, 1, false)
				marker, value := errors.New("application cause"), new(int)
				var token EntryInventoryV1
				var row EntryInventoryRowV1
				var failure *EntryInventoryFailureV1
				var physical, app, visitErr error
				var result tsResult
				var recovered any
				returned := false
				calls, nativeCalls := 0, uint32(0)
				resume := func() {
					switch application {
					case "panic":
						panic(value)
					case "panic-nil":
						panic(treeCallNilPanicValue)
					case "goexit":
						runtime.Goexit()
					}
				}
				run := func() {
					defer func() { recovered = recover() }()
					large, err := fixtureLargeFault(x.s, cleanup, 0, tsCounterKey(1), func() {
						result = x.run(t, func(r *Reader, a *OperationAccount) (TreeOperationV1, error) {
							token = eiPrepare(t, r, a, x.pair)
							failure, visitErr = r.VisitEntryInventoryV1(token, func(v EntryInventoryRowV1) error {
								calls++
								row, nativeCalls = v, fixtureLargeNativeCalls()
								if cleanup == 1 || cleanup == 2 {
									_, physical = v.ReadAt(make([]byte, 17), 0)
									if physical == nil {
										t.Fatal("current ReadAt fault not reached")
									}
									failure = token.scope.failure
								}
								if inside {
									resume()
								}
								switch application {
								case "direct":
									app = marker
								case "returned":
									app = physical
								case "wrapped":
									cause := physical
									if cause == nil {
										cause = marker
									}
									app = fmt.Errorf("context: %w", cause)
								case "typed-nil":
									var p *nilPointerError
									app = p
								}
								return app
							})
							wantVisit := app
							if wantVisit == nil {
								wantVisit = physical
							}
							if wantVisit != nil {
								if any(visitErr) != any(wantVisit) {
									t.Fatal("visitor application/native error interface changed")
								}
							} else {
								eiInput(t, visitErr)
							}
							resume()
							if app != nil {
								return TreeOperationV1{Pair: x.pair}, visitErr
							}
							return TreeOperationV1{Pair: x.pair}, nil
						})
					})
					mustEnvironment(t, err)
					wantGets := uint32(0)
					if physical != nil {
						wantGets = 2
					}
					if large.gets != wantGets || large.commits != 0 || large.aborts != 1 {
						t.Fatalf("visitor stop native frontier %+v", large)
					}
					returned = true
				}
				if application == "goexit" {
					done := make(chan struct{})
					go func() {
						defer close(done)
						run()
					}()
					eiAwait(t, done)
				} else {
					run()
				}
				if application == "panic" && (returned || recovered != value) {
					t.Fatal("native cleanup changed panic")
				}
				if application == "panic-nil" && (returned || recovered == nil) {
					t.Fatal("native cleanup changed panic(nil)")
				}
				if application == "goexit" && (returned || recovered != nil) {
					t.Fatal("native cleanup changed Goexit")
				}
				if application != "panic" && application != "panic-nil" && application != "goexit" {
					result.tuple(t, 1, 1, -1)
					if physical != nil && !errors.Is(result.err, physical) {
						t.Fatal("native cause was lost")
					}
					if app != nil && !errors.Is(result.err, app) {
						t.Fatal("application cause was lost")
					}
				}
				wantCalls := 1
				if physical == nil && app == nil && !inside {
					wantCalls = 4
				}
				if calls != wantCalls || nativeCalls != uint32(wantCalls+2) {
					t.Fatalf("visitor stop emitted %d events", calls)
				}
				eiRetired(t, token)
				if physical != nil {
					treeNativeError(t, physical, "get", "IO", 5, "error 5", nil)
					eifFailure(t, failure, 1, 2, 1, 3, 1, 1, []byte{0x10, 0, 0, 0, 0, 0, 0, 0, 1}, physical)
				} else if failure != nil {
					t.Fatal("application/cleanup error acquired ENTRY sidecar")
				}
				eiRowInput(t, row, "ENTRY inventory row is not active")
				if reservationLive(x.o) != 0 || x.s.terminal == nil || x.s.terminalTruth != 1 {
					t.Fatal("native failure lost terminal or grant release")
				}
				unwind := application == "panic" || application == "panic-nil" || application == "goexit"
				primary := x.s.terminal
				if cleanup == 2 || cleanup == 10 {
					engine := requireEnvironmentError(t, primary, "LocalInvariant", operationAbort, -30416, "MDBX_THREAD_MISMATCH: A thread has attempted to use a not owned object, e.g. a transaction that started by another thread")
					if !engine.ReopenRequired {
						t.Fatal("retained native reopen bit changed")
					}
					primary = engine.Cause
				}
				if cleanup == 9 {
					if app == nil && unwind {
						treeNativeError(t, primary, "abort", "IO", 5, "error 5", nil)
						primary = nil
					} else {
						joined, ok := primary.(interface{ Unwrap() []error })
						if !ok || len(joined.Unwrap()) != 2 {
							t.Fatal("consumed cleanup cause order changed")
						}
						treeNativeError(t, joined.Unwrap()[1], "abort", "IO", 5, "error 5", nil)
						primary = joined.Unwrap()[0]
					}
				}
				eifPrimary(t, primary, app, physical, !unwind)
				if cleanup == 2 || cleanup == 10 {
					if x.s.state != storePOISONEDTHREAD || x.s.txn == nil {
						t.Fatal("retained OLD ownership lost")
					}
					calls := 0
					if any(x.s.View(func(*Reader) error {
						calls++
						return nil
					})) != any(x.s.terminal) || calls != 0 {
						t.Fatal("retained Store permitted next View")
					}
					mustEnvironment(t, x.o.WithOperation(TreeOperation, func(a *OperationAccount) error {
						next := tsInvoke(x.s, a, func(*Reader) (TreeOperationV1, error) {
							calls++
							return tsPair(55), nil
						})
						next.tuple(t, 1, 1, -1)
						if any(next.err) != any(x.s.terminal) || calls != 0 {
							t.Fatal("retained Store permitted next Update")
						}
						return nil
					}))
					mustEnvironment(t, FixtureStartupRelease(x.s))
				} else {
					tsConsumed(t, x.s, x.o, 1, x.s.terminal)
				}
			})
		}
	}
}

func eifPrimary(t *testing.T, got, application, physical error, ordinary bool) {
	t.Helper()
	if physical != nil && application != nil && any(application) != any(physical) {
		joined, ok := got.(interface{ Unwrap() []error })
		if !ok || len(joined.Unwrap()) != 2 || any(joined.Unwrap()[0]) != any(application) || any(joined.Unwrap()[1]) != any(physical) {
			t.Fatal("application/native cause identity or ordering changed")
		}
		return
	}
	want := application
	if want == nil {
		want = physical
	}
	if want == nil && ordinary {
		eiInput(t, got)
		return
	}
	if any(got) != any(want) {
		t.Fatal("single original primary interface changed")
	}
}

func eifSuspended(t *testing.T) {
	for _, physical := range []bool{false, true} {
		t.Run(fmt.Sprint(physical), func(t *testing.T) {
			x := eiNew(t, 1, 1, false)
			entered, finish, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
			started := make(chan struct{}, 8)
			reads := make(chan struct {
				n     int
				err   error
				value []byte
			}, 8)
			drained := 0
			launched, released := false, false
			release := func() {
				if !released {
					close(finish)
					released = true
				}
			}
			t.Cleanup(func() {
				if !launched {
					return
				}
				release()
				select {
				case <-done:
				case <-time.After(5 * time.Second):
					t.Error("ENTRY visitor did not exit after retirement/release")
					return
				}
				if !physical {
					select {
					case <-entered:
						for drained < 8 {
							select {
							case <-reads:
								drained++
							case <-time.After(5 * time.Second):
								t.Error("ReadAt did not exit after callback retirement")
								return
							}
						}
					default:
					}
				}
			})
			var token EntryInventoryV1
			var row EntryInventoryRowV1
			var failure *EntryInventoryFailureV1
			var sourceErr, visitErr error
			run := func() {
				result := x.run(t, func(r *Reader, a *OperationAccount) (TreeOperationV1, error) {
					token = eiPrepare(t, r, a, x.pair)
					launched = true
					go func() {
						defer close(done)
						failure, visitErr = r.VisitEntryInventoryV1(token, func(v EntryInventoryRowV1) error {
							row = v
							if physical {
								_, sourceErr = v.ReadAt(make([]byte, 17), 0)
							}
							if !physical {
								for range 8 {
									go func() {
										dst := bytes.Repeat([]byte{0xa5}, 17)
										started <- struct{}{}
										n, err := v.ReadAt(dst, 0)
										reads <- struct {
											n     int
											err   error
											value []byte
										}{n, err, dst}
									}()
								}
							}
							close(entered)
							<-finish
							return nil
						})
					}()
					select {
					case <-entered:
					case <-done:
						t.Fatal("Visit returned before its first actual event")
					case <-time.After(5 * time.Second):
						t.Fatal("Visit did not reach its first actual event")
					}
					if !physical {
						for range 8 {
							<-started
						}
					}
					return TreeOperationV1{Pair: x.pair}, nil
				})
				result.tuple(t, 1, 1, -1)
				if physical && any(result.err) != any(sourceErr) {
					t.Fatal("callback expiry dropped native failure")
				}
				if !physical {
					eiInput(t, result.err)
				}
			}
			if physical {
				_, err := fixtureLargeFault(x.s, 1, 0, tsCounterKey(1), run)
				mustEnvironment(t, err)
			} else {
				run()
			}
			eiRetired(t, token)
			eiRowInput(t, row, "ENTRY inventory row is not active")
			if !physical {
				for range 8 {
					select {
					case read := <-reads:
						drained++
						if read.n == 0 {
							treeNativeError(t, read.err, "get", "InvalidInput", 22, "ENTRY inventory row is not active", nil)
						} else if read.n != 16 || !treeSameErrorV1(read.err, io.EOF) || !bytes.Equal(read.value, []byte{0, 0, 0, 0, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 9, 0xa5}) {
							t.Fatal("ReadAt crossed retirement with partial or redirected bytes")
						}
					case <-time.After(5 * time.Second):
						t.Fatal("ReadAt did not return across callback expiry")
					}
				}
			}
			release()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("Visit did not return after callback retirement")
			}
			eiInput(t, visitErr)
			if physical {
				eifFailure(t, failure, 1, 2, 1, 3, 1, 1, tsCounterKey(1), sourceErr)
				tsConsumed(t, x.s, x.o, 1, x.s.terminal)
			} else {
				if failure != nil {
					t.Fatal("retirement fabricated sidecar")
				}
				x.unchanged(t)
			}
		})
	}
}

func eifIndependentRead(t *testing.T) {
	for _, application := range []string{"nil", "direct", "returned", "wrapped", "typed-nil"} {
		t.Run(application, func(t *testing.T) {
			x := eiNew(t, 1, 1, false)
			marker := errors.New("independent application cause")
			var token EntryInventoryV1
			var row EntryInventoryRowV1
			var failure *EntryInventoryFailureV1
			var sourceErr, app error
			_, err := FixtureSelectedDamage(x.s, x.o, SelectedDamageGetEIO, 0, []byte{1}, func() {
				result := x.run(t, func(r *Reader, a *OperationAccount) (TreeOperationV1, error) {
					token = eiPrepare(t, r, a, x.pair)
					var visitErr error
					failure, visitErr = r.VisitEntryInventoryV1(token, func(v EntryInventoryRowV1) error {
						row = v
						_, _, sourceErr = r.Get(TreeSchemaV1DBIs()[0], []byte{1})
						switch application {
						case "direct":
							app = marker
						case "returned":
							app = sourceErr
						case "wrapped":
							app = fmt.Errorf("independent context: %w", sourceErr)
						case "typed-nil":
							var p *nilPointerError
							app = p
						}
						return app
					})
					wantVisit := app
					if wantVisit == nil {
						wantVisit = sourceErr
					}
					if failure != nil || any(visitErr) != any(wantVisit) {
						t.Fatal("independent Reader failure acquired ENTRY sidecar or replaced visitor error")
					}
					if app != nil {
						return TreeOperationV1{Pair: x.pair}, visitErr
					}
					return TreeOperationV1{Pair: x.pair}, nil
				})
				result.tuple(t, 1, 1, -1)
				treeNativeError(t, sourceErr, "get", "IO", 5, "error 5", nil)
				eifPrimary(t, result.err, app, sourceErr, false)
			})
			mustEnvironment(t, err)
			eiRetired(t, token)
			eiRowInput(t, row, "ENTRY inventory row is not active")
			tsConsumed(t, x.s, x.o, 1, x.s.terminal)
		})
	}
}

func eifCapacity(t *testing.T) {
	if treeReaderBytesV1 != 1184 || treeStepBytesV1 != 74912 || treeStepBytesV1+treeValueBytesV1+treeNodeWorkBytesV1 != 288440 {
		t.Fatal("actual sibling Reader/step/readback tariffs differ from 1184/74912/288440")
	}
	x := eiNew(t, 1, 1, false)
	var result tsResult
	evidence, err := FixtureSelectedDamage(x.s, x.o, SelectedDamageProbeOnly, 0, []byte{2}, func() {
		mustEnvironment(t, x.o.WithOperation(TreeOperation, func(a *OperationAccount) error {
			e := uint64(8192) + 6*uint64(limitsForPage(x.s.config.PageSize).maxKey)
			return a.WithReservation(402653184-e+1, func() error {
				result = tsInvoke(x.s, a, func(r *Reader) (TreeOperationV1, error) {
					token, f, err := r.PrepareEntryInventoryV1(a, x.pair)
					if token.scope != nil || f != nil || r.entry.inventory != nil || any(err) != any(errOperationReservationCapacity) {
						t.Fatal("capacity refusal allocated ENTRY state")
					}
					return TreeOperationV1{}, err
				})
				return nil
			})
		}))
	})
	mustEnvironment(t, err)
	result.tuple(t, 1, 1, -1)
	if any(result.err) != any(errOperationReservationCapacity) {
		t.Fatal("capacity error identity changed")
	}
	if evidence.OldGets[0] != 0 || evidence.BeginWrite != 0 || evidence.Commits != 0 || evidence.OldAborts != 1 {
		t.Fatalf("E refusal reached native source %+v", evidence)
	}
	x.unchanged(t)
}

// TestEntryInventoryV1NativeOutcomes checks native failures, equality and Store disposition.
func TestEntryInventoryV1NativeOutcomes(t *testing.T) {
	t.Run("physical-source-frontiers", eissFrontiers)
	t.Run("required-native-content", eissRequired)
	t.Run("raw-family-and-exhaustion", eissRaw)
	t.Run("late-17001st-body-fault", eissLate)
	t.Run("ReadAt-native-and-literal", eissReads)
	t.Run("registered-stream-unwind", eissUnwind)
	t.Run("parked-link-expiry", eissExpiry)
	t.Run("CompleteAttachment", eissNoWrite)
	t.Run("GENFirstFailure", eissGEN)
	t.Run("owed-required-content", eissOwedRequired)
	t.Run("raw-family-16385-spent", eissLargeFamily)
	t.Run("stream-exact-capacity", eissCapacity)
	t.Run("native-stream-unwind-disposition", eissNativeUnwind)
	t.Run("physical-link-shapes", eissLinkShapes)
	t.Run("present-hash-bound-rewrite", eissProspectiveMalformed)
	t.Run("ExactEquality", eicExactEquality)
	t.Run("LateDomain", eicLateDomain)
	t.Run("ExactTargetExclusion", eicTargetExclusion)
	t.Run("FirstFailure", eicFirstFailure)
	t.Run("NativeDisposition", eicDisposition)
	t.Run("PairRoles", eicPairRoles)
	t.Run("NodeRemnant", eicNodeRemnant)
	t.Run("ControlEquality", eicControlEquality)
	t.Run("GENMaxKey", eicGENMaxKey)
	t.Run("OwnerPriority", eicOwnerPriority)
	t.Run("ProjectionResult", eicProjectionResult)
	t.Run("ProjectedHeaderOwnership", eicProjectedHeaderOwnership)
	t.Run("PriorOrphanNonzeroUndo", eicPriorOrphan)
	t.Run("PassRetirement", eicPassRetirement)
}

func eissProspectiveMalformed(t *testing.T) {
	for _, owner := range []struct{ rank, index, source, artifact, last uint8 }{{3, 1, 11, 6, 9}, {4, 2, 12, 7, 11}} {
		t.Run(fmt.Sprintf("present-rank%d-rewrite-samefalse", owner.rank), func(t *testing.T) {
			f := eisNew(t, 3, 1, nil)
			pair := eisCapture(t, f, 1, 1, false, false)
			m := pair.Mutations[owner.index]
			value := bytes.Clone(m.Literal)
			value[len(value)-1] ^= 1
			mustEnvironment(t, fixtureSeedPrefixRawRow(f.s, m.DBI, m.Key, value))
			last := uint8(0)
			result, token, failure, err := eisInvoke(t, f, pair, func(row EntryInventoryRowV1) error {
				last = row.Source
				return nil
			})
			eiInput(t, result.err)
			eissFailure(t, failure, owner.source, owner.artifact, 0, 1, 4, 21, 3, [32]byte(m.Key), m.Key, nil, nil)
			if err != nil || token.scope.completed || last != owner.last || f.s.state != storeOPEN {
				t.Fatalf("differing required bytes lost positive failure %+v/%v/last%d", failure, err, last)
			}
			tsRead(t, f.s, TreeSchemaV1DBIs()[0], []byte{2}, eiEncoded(t, f.old))
			tsFollowing(t, f.s, f.o)
		})
	}
}

func eissFailure(t *testing.T, failure *EntryInventoryFailureV1, source, artifact, role, access, observation uint8, generation, height uint64, hash [32]byte, key, prefix []byte, cause error) {
	t.Helper()
	if failure == nil || failure.Source != source || failure.Artifact != artifact || failure.Role != role || failure.Access != access || failure.Observation != observation || failure.Generation != generation || failure.Height != height || failure.Hash != hash || !bytes.Equal(failure.Key, key) || !bytes.Equal(failure.Prefix, prefix) || any(failure.SourceError) != any(cause) {
		t.Fatalf("exact physical source tuple %+v, want %d/%d/%d/%d/%d/%d/%d/%x/%x/%x/%v", failure, source, artifact, role, access, observation, generation, height, hash, key, prefix, cause)
	}
}

func eissFrontiers(t *testing.T) {
	for _, site := range []string{"canonical-forward", "canonical-header", "O-manifest", "canonical-body", "captured-link", "first-cursor", "final-cursor"} {
		t.Run(site, func(t *testing.T) {
			f := eisNew(t, 3, 1, nil)
			pair := eisCapture(t, f, 1, 1, false, false)
			source, artifact, role, access, generation, height, before := uint8(27), uint8(4), uint8(1), uint8(1), uint64(11), uint64(3), 4
			hash := [32]byte{}
			rank, key := uint8(2), eisHeight(11, 3)
			var prefix []byte
			scenario := SelectedDamageGetEIO
			switch site {
			case "canonical-header":
				artifact, rank, hash, key = 6, 3, f.hashes[3], f.hashes[3][:]
			case "O-manifest":
				source, artifact, rank, hash, key = 5, 8, 5, f.hashes[3], UndoManifestKey(f.hashes[3])
			case "canonical-body":
				source, artifact, rank, height, hash, key, before = 7, 7, 4, 0, f.hashes[0], f.hashes[0][:], 6
			case "captured-link":
				source, artifact, role, generation, rank, key, before = 13, 9, 0, 21, 6, eisHeight(21, 3), 13
				hash = [32]byte(pair.Mutations[1].Key)
			case "first-cursor", "final-cursor":
				source, artifact, rank, access, hash, scenario = 5, 8, 5, 2, f.hashes[3], SelectedDamageStartupPullEIO
				prefix, key = f.hashes[3][:], bytes.Clone(f.hashes[3][:])
				if site == "final-cursor" {
					key = append(UndoManifestKey(f.hashes[3]), 0)
					before = 5
				}
			}
			calls := 0
			var result tsResult
			var failure *EntryInventoryFailureV1
			var sourceErr error
			evidence, err := FixtureSelectedDamage(f.s, f.o, scenario, rank, key, func() {
				result, _, failure, sourceErr = eisInvoke(t, f, pair, func(EntryInventoryRowV1) error {
					calls++
					return nil
				})
			})
			mustEnvironment(t, err)
			eissFailure(t, failure, source, artifact, role, access, 1, generation, height, hash, key, prefix, sourceErr)
			treeNativeError(t, sourceErr, "get", "IO", 5, "error 5", nil)
			if calls != before || any(result.err) != any(sourceErr) || evidence.Faults != 1 || evidence.BeginOld != 1 || evidence.BeginWrite != 0 || evidence.Commits != 0 || evidence.OldAborts != 1 {
				t.Fatalf("exact stop frontier %d/%d/%+v", calls, before, evidence)
			}
			tsConsumed(t, f.s, f.o, 1, sourceErr)
		})
	}
}

func eissRequired(t *testing.T) {
	// The hundreds select distinct canonical header owners; output stays Source27.
	for _, selected := range []uint16{5, 7, 9, 11, 12, 13, 14, 15, 27, 127, 227, 327} {
		source := uint8(selected % 100)
		for _, malformed := range []bool{false, true} {
			if selected >= 200 && !malformed {
				continue // absence already belongs to the same actual header key
			}
			t.Run(fmt.Sprintf("source%d-owner%d-malformed%v", source, selected/100, malformed), func(t *testing.T) {
				f := eisNew(t, 3, 1, nil)
				c, rolling := 2, false
				if source == 14 || source == 15 {
					c, rolling = 1440, true
				}
				pair := eisCapture(t, f, 1, c, rolling, false)
				hash, height, generation := f.hashes[3], uint64(3), uint64(11)
				rank, artifact, key, role := uint8(5), uint8(8), UndoManifestKey(hash), uint8(1)
				switch source {
				case 7:
					hash, height, rank, artifact = f.hashes[0], 0, 4, 7
					key = hash[:]
				case 9:
					hash, height = f.hashes[0], 0
					key = UndoManifestKey(hash)
				case 11, 12, 13, 14, 15:
					header := eisHeader(3, f.hashes[2], 9)
					hash, height, generation, role = sha3.Sum256(header), 3, 21, 0
					rank, artifact, key = 3, 6, hash[:]
					if source == 12 || source == 14 {
						rank, artifact = 4, 7
					}
					if source == 13 || source == 15 {
						rank, artifact, key = 6, 9, eisHeight(21, 3)
					}
				case 27:
					rank, artifact, key, hash = 2, 4, eisHeight(11, 3), [32]byte{}
					if selected >= 100 {
						rank, artifact, hash, key = 3, 6, f.hashes[3], f.hashes[3][:]
					}
				}
				if malformed {
					value := []byte{0xff}
					if selected == 227 {
						value = bytes.Clone(f.headers[3])
						value[140] ^= 1
					}
					if selected == 327 {
						// Header bytes/hash remain valid; only the forward parent differs.
						value = f.headers[3]
						wrong := eisChain(f.hashes[3], f.hashes[1], 3)
						mustEnvironment(t, fixtureSeedPrefixRawRow(f.s, TreeSchemaV1DBIs()[2], eisHeight(11, 3), wrong))
					}
					mustEnvironment(t, fixtureSeedPrefixRawRow(f.s, TreeSchemaV1DBIs()[rank], key, value))
				} else {
					mustEnvironment(t, FixtureStartupDeleteRow(f.s, rank, key))
				}
				last, later := uint8(0), false
				result, token, failure, err := eisInvoke(t, f, pair, func(row EntryInventoryRowV1) error {
					last = row.Source
					if row.Source == source {
						later = true
					}
					return nil
				})
				observation := uint8(2)
				if malformed {
					observation = 4
				}
				eissFailure(t, failure, source, artifact, role, 1, observation, generation, height, hash, key, nil, nil)
				if err != nil || token.scope.completed || later || last == 13 || f.s.state != storeOPEN {
					t.Fatalf("required-source refusal %+v/%v/%d/%v", failure, err, last, later)
				}
				eiInput(t, result.err)
				tsFollowing(t, f.s, f.o)
			})
		}
	}
}

func eissRaw(t *testing.T) {
	for _, variant := range []string{"zero", "one", "manifest-version", "manifest-height", "short-key", "max-key", "max-key-minus-one", "wrong-tag", "spent-value", "excess", "declared-excess", "transient-before-shape"} {
		t.Run(variant, func(t *testing.T) {
			f := eisNew(t, 3, 1, nil)
			pair := eisCapture(t, f, 1, 1, false, false)
			hash := f.hashes[3]
			manifest := UndoManifestValue(3, [16]byte{}, 0, 0)
			key := UndoEntryKey(hash, [32]byte{3}, 0, 0, 0)
			value, err := (UTXOValue{Value: 17, CovenantType: 2, CovenantData: []byte{3}, CreationHeight: 1}).Encode()
			mustEnvironment(t, err)
			switch variant {
			case "manifest-version":
				manifest[0] = 2
			case "manifest-height":
				manifest[8] = 4
			case "one", "spent-value", "declared-excess":
				manifest[32] = 1
			case "short-key":
				key = append(bytes.Clone(hash[:]), 1)
			case "max-key", "max-key-minus-one":
				width := int(limitsForPage(f.s.config.PageSize).maxKey)
				if variant == "max-key-minus-one" {
					width--
				}
				key = make([]byte, width)
				copy(key, hash[:])
				key[32] = 1
			case "wrong-tag", "transient-before-shape":
				key[32] = 2
			}
			mustEnvironment(t, fixtureSeedPrefixRawRow(f.s, TreeSchemaV1DBIs()[5], UndoManifestKey(hash), manifest))
			if variant != "zero" && variant != "manifest-version" && variant != "manifest-height" && variant != "declared-excess" {
				if variant == "spent-value" {
					value = []byte{0xff}
				}
				mustEnvironment(t, fixtureSeedPrefixRawRow(f.s, TreeSchemaV1DBIs()[5], key, value))
			}
			calls := 0
			var result tsResult
			var failure *EntryInventoryFailureV1
			var sourceErr error
			run := func() {
				result, _, failure, sourceErr = eisInvoke(t, f, pair, func(row EntryInventoryRowV1) error {
					if row.Source == 5 {
						calls++
					}
					return nil
				})
			}
			seek := append(UndoManifestKey(hash), 0)
			if variant == "transient-before-shape" {
				evidence, err := FixtureSelectedDamage(f.s, f.o, SelectedDamageStartupPullEIO, 5, seek, run)
				mustEnvironment(t, err)
				eissFailure(t, failure, 5, 8, 1, 2, 1, 11, 3, hash, seek, hash[:], sourceErr)
				if evidence.Faults != 1 || evidence.OldPulls[5] != 2 || calls != 1 || any(result.err) != any(sourceErr) {
					t.Fatal("transient cursor fault did not precede positive shape")
				}
				tsConsumed(t, f.s, f.o, 1, sourceErr)
				return
			}
			// Pin the native request frontier; ProbeOnly does not inject a later fault.
			evidence, err := FixtureSelectedDamage(f.s, f.o, SelectedDamageProbeOnly, 5, seek, run)
			mustEnvironment(t, err)
			wantGets, wantPulls, wantCalls := uint64(1), uint64(2), 1
			switch variant {
			case "zero":
				wantGets, wantPulls, wantCalls = 4, 8, 1
			case "one":
				wantGets, wantPulls, wantCalls = 4, 9, 2
			case "manifest-version", "manifest-height":
				wantGets, wantPulls, wantCalls = 1, 0, 0
			}
			if evidence.OldGets[5] != wantGets || evidence.OldPulls[5] != wantPulls || calls != wantCalls || evidence.Faults != 0 || evidence.BeginOld != 1 || evidence.BeginWrite != 0 || evidence.Commits != 0 || evidence.OldAborts != 1 {
				t.Fatalf("raw-family request frontier %+v, Source5 callbacks %d", evidence, calls)
			}
			if variant == "zero" || variant == "one" {
				if failure != nil || sourceErr != nil {
					t.Fatalf("valid zero/nonzero family %+v/%v/%d", failure, sourceErr, calls)
				}
				eiInput(t, result.err)
				tsFollowing(t, f.s, f.o)
				return
			}
			access, before := uint8(2), 1
			if variant == "manifest-version" || variant == "manifest-height" {
				key, access, before = UndoManifestKey(hash), 1, 0
			} else if variant == "declared-excess" {
				key = seek
			}
			prefix := hash[:]
			if access == 1 {
				prefix = nil
			}
			eissFailure(t, failure, 5, 8, 1, access, 4, 11, 3, hash, key, prefix, nil)
			if sourceErr != nil || calls != before {
				t.Fatalf("malformed raw row source error %v, Source5 callbacks %d", sourceErr, calls)
			}
			eiInput(t, result.err)
			tsFollowing(t, f.s, f.o)
		})
	}
}

func eissLate(t *testing.T) {
	f := eisNew(t, 17000, 2, nil)
	pair := eisCapture(t, f, 1, 1, false, false)
	var result tsResult
	var failure *EntryInventoryFailureV1
	var sourceErr error
	count := 0
	evidence, err := FixtureSelectedDamage(f.s, f.o, SelectedDamageGetEIO, 4, f.hashes[17000][:], func() {
		result, _, failure, sourceErr = eisInvoke(t, f, pair, func(row EntryInventoryRowV1) error {
			if row.Source == 7 {
				count++
			}
			if row.Source >= 9 {
				t.Fatal("late body fault reached a later source")
			}
			return nil
		})
	})
	mustEnvironment(t, err)
	eissFailure(t, failure, 7, 7, 1, 1, 1, 11, 17000, f.hashes[17000], f.hashes[17000][:], nil, sourceErr)
	if count != 17000 || evidence.OldGets[4] != 17001 || evidence.Faults != 1 || evidence.BeginWrite != 0 || any(result.err) != any(sourceErr) {
		t.Fatalf("17001st physical stop frontier %d/%+v", count, evidence)
	}
	tsConsumed(t, f.s, f.o, 1, sourceErr)
}

func eissReads(t *testing.T) {
	for _, literal := range []bool{false, true} {
		t.Run(fmt.Sprintf("literal%v", literal), func(t *testing.T) {
			f := eisNew(t, 3, 1, nil)
			pair := eisCapture(t, f, 1, 1, false, false)
			rank, key, source, height, generation, role := uint8(4), f.hashes[0][:], uint8(7), uint64(0), uint64(11), uint8(1)
			if literal {
				rank, key, source, height, generation, role = 3, pair.Mutations[1].Key, 11, 3, 21, 0
			}
			var physical, sourceErr error
			var result tsResult
			var failure *EntryInventoryFailureV1
			calls := 0
			evidence, err := fixtureLargeFault(f.s, 1, rank, key, func() {
				result, _, failure, sourceErr = eisInvoke(t, f, pair, func(row EntryInventoryRowV1) error {
					calls++
					if row.Source == source && row.Height == height {
						dst := bytes.Repeat([]byte{0xa5}, 17)
						n, readErr := row.ReadAt(dst, 4)
						physical = readErr
						if literal && (n != 17 || readErr != nil || !bytes.Equal(dst, pair.Mutations[1].Literal[4:21])) {
							t.Fatal("literal ReadAt made a native getter or changed its bytes")
						}
					}
					return nil // ignored actual ReadAt error must still stop
				})
			})
			mustEnvironment(t, err)
			if literal {
				if evidence.gets != 1 || failure != nil || sourceErr != nil {
					t.Fatalf("literal source performed extra native request %+v/%+v/%v", evidence, failure, sourceErr)
				}
				eiInput(t, result.err)
				return
			}
			eissFailure(t, failure, source, 7, role, 3, 1, generation, height, f.hashes[0], key, nil, physical)
			if evidence.gets != 2 || calls != 7 || any(sourceErr) != any(physical) || any(result.err) != any(physical) {
				t.Fatal("ignored native ReadAt fault lost exact stop/cause")
			}
			tsConsumed(t, f.s, f.o, 1, physical)
		})
	}
}

// eissRetired checks source retirement under the surviving immutable mutex locator.
func eissRetired(t *testing.T, token EntryInventoryV1, stream *entryStreamV1) {
	t.Helper()
	mu := token.scope.access.mu
	if mu == nil {
		t.Fatal("retirement lost the immutable mutex locator")
	}
	mu.Lock()
	defer mu.Unlock()
	if stream == nil || stream.reader != nil || stream.seek != nil || stream.row.key != nil || stream.row.image != (updateImage{}) || stream.domain.prefix != nil || stream.domain.after != nil || stream.domain.last != nil {
		t.Fatal("actual registered stream retained source backing")
	}
	s := token.scope
	if !s.retired || s.reader != nil || s.entry != nil || s.account != nil || s.access.reader != nil || s.access.key != nil || s.access.image != (updateImage{}) || s.access.active || s.mutations != nil || s.consulted != nil || s.oldBytes != nil || s.nextBytes != nil || !reflect.ValueOf(s.authority).IsZero() || !reflect.ValueOf(s.inspection).IsZero() || !reflect.ValueOf(s.decode).IsZero() || !reflect.ValueOf(s.endpoints).IsZero() || !reflect.ValueOf(s.rootControl).IsZero() || !reflect.ValueOf(s.row).IsZero() {
		t.Fatal("actual source retirement retained state/access borrows")
	}
}

func eissUnwind(t *testing.T) {
	for _, site := range []uint8{5, 11} {
		for _, application := range []string{"error", "panic", "panic-nil", "goexit", "callback-panic", "callback-panic-nil", "callback-goexit"} {
			t.Run(fmt.Sprintf("source%d-%s", site, application), func(t *testing.T) {
				f := eisNew(t, 3, 1, nil)
				pair := eisCapture(t, f, 1, 2, false, false)
				marker := errors.New("visitor result")
				panicValue := new(int)
				var token EntryInventoryV1
				var stream *entryStreamV1
				var kept EntryInventoryRowV1
				var recovered any
				returned, reached := false, false
				resume := func(mode string) {
					switch mode {
					case "panic":
						panic(panicValue)
					case "panic-nil":
						panic(treeCallNilPanicValue)
					case "goexit":
						runtime.Goexit()
					}
				}
				run := func() {
					defer func() { recovered = recover() }()
					mustEnvironment(t, f.o.WithOperation(TreeOperation, func(a *OperationAccount) error {
						result := tsInvoke(f.s, a, func(r *Reader) (TreeOperationV1, error) {
							token = eiPrepare(t, r, a, pair)
							_, err := r.VisitEntryInventoryV1(token, func(row EntryInventoryRowV1) error {
								if row.Source != site {
									return nil
								}
								reached, kept, stream = true, row, token.scope.stream
								if reservationLive(f.o) != 8192+6*r.maxKey || stream == nil || stream.seek == nil {
									t.Fatal("real source stream/hold absent")
								}
								if site == 11 && !stream.row.image.present {
									t.Fatal("captured link was not parked through header visitor")
								}
								if !strings.HasPrefix(application, "callback-") {
									resume(application)
									return marker
								}
								return nil
							})
							resume(strings.TrimPrefix(application, "callback-"))
							return TreeOperationV1{Pair: pair}, err
						})
						result.tuple(t, 1, 1, -1)
						if any(result.err) != any(marker) {
							t.Fatal("visitor error interface changed")
						}
						return nil
					}))
					returned = true
				}
				if strings.HasSuffix(application, "goexit") {
					done := make(chan struct{})
					go func() {
						defer close(done)
						run()
					}()
					eiAwait(t, done)
				} else {
					run()
				}
				if !reached || application == "error" && !returned || strings.HasSuffix(application, "panic") && (returned || recovered != panicValue) || strings.HasSuffix(application, "panic-nil") && (returned || recovered == nil) || strings.HasSuffix(application, "goexit") && (returned || recovered != nil) {
					t.Fatal("source unwind/visitor frontier changed")
				}
				eissRetired(t, token, stream)
				eiRowInput(t, kept, "ENTRY inventory row is not active")
				if reservationLive(f.o) != 0 || f.s.state != storeOPEN || f.s.terminal != nil {
					t.Fatal("clean unwind did not release its exact hold")
				}
				tsFollowing(t, f.s, f.o)
			})
		}
	}
}

// eissExpiry covers callback expiry while a captured or obsolete header is parked.
func eissExpiry(t *testing.T) {
	for _, site := range []uint8{11, 17} {
		for _, physical := range []bool{false, true} {
			t.Run(fmt.Sprintf("source%d-physical%v", site, physical), func(t *testing.T) { eissExpiryCase(t, site, physical) })
		}
	}
}

// eissExpiryCase checks parked-header and row retirement at the selected callback source.
func eissExpiryCase(t *testing.T, site uint8, physical bool) {
	var cleanup []CleanupSpanV1
	if site == 17 {
		cleanup = []CleanupSpanV1{{Kind: 1, GenerationID: 5}}
	}
	f := eisNew(t, 3, 1, cleanup)
	pair := eisCapture(t, f, 1, 2, false, false)
	hash := sha3.Sum256(eisHeader(3, f.hashes[2], 9))
	key, pending := hash[:], eisChain(hash, f.hashes[2], 3)
	rank, mode, gets, first := uint8(3), uint32(1), uint32(2), byte(1)
	if site == 17 {
		header := eisHeader(9, [32]byte{0x77}, 0x64)
		hash = sha3.Sum256(header)
		key, pending = eisHeight(5, 9), header
		rank, mode, gets, first = 2, 28, 1, hash[0]
		eisSeed(t, f, []Mutation{
			eisMutation(2, key, eisChain(hash, [32]byte(header[4:36]), 9)),
			eisMutation(3, hash[:], header),
			eisMutation(7, eisOwner(5, hash), CanonicalOwnerValue(9)),
		})
	}
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	type reading struct {
		n     int
		err   error
		value byte
	}
	reads := make(chan reading, 4)
	var token EntryInventoryV1
	var stream *entryStreamV1
	var row EntryInventoryRowV1
	var failure *EntryInventoryFailureV1
	var visitErr, sourceErr error
	released := false
	finish := func() {
		if !released {
			close(release)
			released = true
		}
	}
	t.Cleanup(func() {
		finish()
		eiAwait(t, done)
	})
	run := func() {
		mustEnvironment(t, f.o.WithOperation(TreeOperation, func(a *OperationAccount) error {
			result := tsInvoke(f.s, a, func(r *Reader) (TreeOperationV1, error) {
				token = eiPrepare(t, r, a, pair)
				go func() {
					defer close(done)
					failure, visitErr = r.VisitEntryInventoryV1(token, func(v EntryInventoryRowV1) error {
						if v.Source != site {
							return nil
						}
						row, stream = v, token.scope.stream
						if stream == nil || reservationLive(f.o) != 8192+6*r.maxKey {
							t.Error("expiry did not suspend a registered source with its exact hold")
						} else {
							borrow, err := treeBorrowV1(stream.row.image)
							if err != nil || !borrow.present || !bytes.Equal(borrow.value, pending) {
								t.Error("expiry did not suspend the actual registered pending link/header")
							}
						}
						if site == 17 && (v.Projection != 3 || v.Artifact != 4 || v.Role != 0 || v.Generation != 5 || v.Height != 9 || v.Hash != hash || !bytes.Equal(v.Key, key) || !v.Present || v.Length != 104) {
							t.Error("expiry did not reach the complete Proven GEN projection")
						}
						if physical {
							_, sourceErr = v.ReadAt(make([]byte, 1), 0)
						} else {
							for range 4 {
								go func() {
									dst := []byte{0xa5}
									n, err := v.ReadAt(dst, 0)
									reads <- reading{n, err, dst[0]}
								}()
							}
						}
						close(entered)
						<-release
						return nil
					})
				}()
				select {
				case <-entered:
				case <-time.After(5 * time.Second):
					t.Fatal("Visit did not reach the pending source visitor")
				}
				return TreeOperationV1{Pair: pair}, nil
			})
			result.tuple(t, 1, 1, -1)
			if physical {
				if sourceErr == nil || any(result.err) != any(sourceErr) {
					t.Fatal("callback expiry lost the original source error")
				}
			} else {
				eiInput(t, result.err)
			}
			return nil
		}))
	}
	if physical {
		evidence, err := fixtureLargeFault(f.s, mode, rank, key, run)
		mustEnvironment(t, err)
		if evidence.gets != gets || evidence.aborts != 1 || evidence.commits != 0 {
			t.Fatalf("expiry native source frontier %+v", evidence)
		}
	} else {
		run()
	}
	eissRetired(t, token, stream)
	eiRowInput(t, row, "ENTRY inventory row is not active")
	if token.scope.stream != nil || reservationLive(f.o) != 0 {
		t.Fatal("suspended visitor retained its registered source or hold before release")
	}
	if !physical {
		for range 4 {
			select {
			case read := <-reads:
				if read.n == 0 {
					treeNativeError(t, read.err, "get", "InvalidInput", 22, "ENTRY inventory row is not active", nil)
					if read.value != 0xa5 {
						t.Fatal("expired source read touched destination")
					}
				} else if read.n != 1 || read.err != nil || read.value != first {
					t.Fatal("native row read crossed retirement with changed bytes")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("source ReadAt did not return across retirement")
			}
		}
	}
	finish()
	eiAwait(t, done)
	eiInput(t, visitErr)
	if token.scope.completed || reservationLive(f.o) != 0 {
		t.Fatal("expired visitor completed or retained a hold")
	}
	if physical {
		treeNativeError(t, sourceErr, "get", "IO", 5, "error 5", nil)
		if site == 17 {
			eissFailure(t, failure, 17, 4, 0, 3, 1, 5, 9, hash, key, nil, sourceErr)
		} else {
			eissFailure(t, failure, 11, 6, 0, 3, 1, 21, 3, hash, key, nil, sourceErr)
		}
		tsConsumed(t, f.s, f.o, 1, sourceErr)
		return
	}
	if failure != nil || f.s.state != storeOPEN {
		t.Fatal("clean expiry acquired a source failure or terminal Store")
	}
	tsFollowing(t, f.s, f.o)
}

// eissNoWrite checks attachment admission and the actual native write/commit frontier.
func eissNoWrite(t *testing.T) {
	for _, attach := range []bool{false, true} {
		t.Run(fmt.Sprintf("attach%v", attach), func(t *testing.T) {
			f := eisNew(t, 3, 1, []CleanupSpanV1{{Kind: 1, GenerationID: 5}})
			// Remove the selected GEN through the actual codec before preparing B.
			f.old.Authority.Phase, f.old.Authority.Cleanup = 1, nil
			control := eisMutation(0, []byte{2}, eiEncoded(t, f.old))
			control.BeforePresent = true
			eisSeed(t, f, []Mutation{control})
			pair := eisCapture(t, f, 1, 1, false, false)
			var result tsResult
			evidence, err := FixtureSelectedDamage(f.s, f.o, SelectedDamageProbeOnly, 0, []byte{2}, func() {
				mustEnvironment(t, f.o.WithOperation(TreeOperation, func(a *OperationAccount) error {
					result = tsInvoke(f.s, a, func(r *Reader) (TreeOperationV1, error) {
						token := eiPrepare(t, r, a, pair)
						failure, err := r.VisitEntryInventoryV1(token, func(EntryInventoryRowV1) error { return nil })
						if failure != nil || err != nil || !token.scope.completed {
							t.Fatalf("full query %+v/%v", failure, err)
						}
						if attach {
							pair.EntryInventory = &token
						}
						return TreeOperationV1{Pair: pair}, nil
					})
					return nil
				}))
			})
			mustEnvironment(t, err)
			if attach {
				result.tuple(t, 2, 3, -1)
				mustEnvironment(t, result.err)
				if evidence.BeginWrite != 1 || evidence.Commits != 1 || evidence.OldAborts != 1 {
					t.Fatalf("complete attachment missed native commit %+v", evidence)
				}
				tsRead(t, f.s, TreeSchemaV1DBIs()[0], []byte{2}, pair.Mutations[0].Literal)
			} else {
				result.tuple(t, 1, 1, -1)
				eiInput(t, result.err)
				if evidence.BeginWrite != 0 || evidence.Commits != 0 || evidence.OldGets[3] != 3 {
					t.Fatalf("unattached complete inventory wrote %+v", evidence)
				}
				tsRead(t, f.s, TreeSchemaV1DBIs()[0], []byte{2}, eiEncoded(t, f.old))
			}
			if reservationLive(f.o) != 0 || evidence.NodeGets != 0 || evidence.NodePulls != 0 {
				t.Fatalf("prepared full query crossed write boundary %+v", evidence)
			}
			tsFollowing(t, f.s, f.o)
		})
	}
}

// eissGEN checks the first physical GEN failure and its incomplete-token result.
func eissGEN(t *testing.T) {
	f := eisNew(t, 3, 1, []CleanupSpanV1{{Kind: 1, GenerationID: 5}})
	// A real zero counter is still a selected GEN; it cannot authorize omission.
	eisSeed(t, f, []Mutation{eisMutation(0, tsCounterKey(5), make([]byte, 16))})
	pair := eisCapture(t, f, 1, 1, false, false)
	last := uint8(0)
	var result tsResult
	var failure *EntryInventoryFailureV1
	var sourceErr error
	evidence, err := fixtureLargeFault(f.s, 28, 0, tsCounterKey(5), func() {
		result, _, failure, sourceErr = eisInvoke(t, f, pair, func(row EntryInventoryRowV1) error {
			last = row.Source
			return nil
		})
	})
	mustEnvironment(t, err)
	eissFailure(t, failure, 19, 2, 0, 1, 1, 5, 0, [32]byte{}, tsCounterKey(5), nil, sourceErr)
	treeNativeError(t, sourceErr, "get", "IO", 5, "error 5", nil)
	if any(result.err) != any(sourceErr) || last != 13 || evidence.gets != 1 || evidence.commits != 0 || evidence.aborts != 1 {
		t.Fatalf("first GEN counter lost physical failure %+v/%d/%+v", failure, last, evidence)
	}
	tsConsumed(t, f.s, f.o, 1, sourceErr)
}

func eissOwedRequired(t *testing.T) {
	for _, source := range []uint8{8, 10} {
		for _, malformed := range []bool{false, true} {
			t.Run(fmt.Sprintf("source%d-malformed%v", source, malformed), func(t *testing.T) {
				spans := []CleanupSpanV1{{Kind: 2, GenerationID: 11, FirstHeight: 0, NextHeight: 3, LastHeight: 4}, {Kind: 3, GenerationID: 11, FirstHeight: 0, NextHeight: 2, LastHeight: 3}}
				f := eisNew(t, 15845, 1, spans)
				for _, h := range []uint64{2, 3} {
					eisSeed(t, f, []Mutation{eisMutation(5, UndoManifestKey(f.hashes[h]), UndoManifestValue(h, [16]byte{}, 0, 0))})
				}
				pair := eisCapture(t, f, 1, 1, false, false)
				h, rank, artifact := uint64(3), uint8(4), uint8(7)
				if source == 10 {
					h, rank, artifact = 2, 5, 8
				}
				key := bytes.Clone(f.hashes[h][:])
				if source == 10 {
					key = append(key, 0)
				}
				if malformed {
					mustEnvironment(t, fixtureSeedPrefixRawRow(f.s, TreeSchemaV1DBIs()[rank], key, []byte{0xff}))
				} else {
					mustEnvironment(t, FixtureStartupDeleteRow(f.s, rank, key))
				}
				result, _, failure, err := eisInvoke(t, f, pair, func(EntryInventoryRowV1) error { return nil })
				observation := uint8(2)
				if malformed {
					observation = 4
				}
				eissFailure(t, failure, source, artifact, 1, 1, observation, 11, h, f.hashes[h], key, nil, nil)
				if err != nil || f.s.state != storeOPEN {
					t.Fatal("owed required source acquired native error")
				}
				eiInput(t, result.err)
				tsFollowing(t, f.s, f.o)
			})
		}
	}
}

func eissLargeFamily(t *testing.T) {
	f := eisNew(t, 3, 1, nil)
	pair := eisCapture(t, f, 1, 1, false, false)
	hash := f.hashes[3]
	dbi := TreeSchemaV1DBIs()[5]
	rows := []fixtureRawRow{{dbi, UndoManifestKey(hash), UndoManifestValue(3, [16]byte{}, 1, 16385)}}
	value, err := (UTXOValue{Value: 17, CovenantType: 2, CovenantData: []byte{3}, CreationHeight: 1}).Encode()
	mustEnvironment(t, err)
	for i := uint32(0); i < 16385; i++ {
		rows = append(rows, fixtureRawRow{dbi, UndoEntryKey(hash, [32]byte{3}, 0, i, 0), value})
		if len(rows) == 1000 {
			mustEnvironment(t, fixtureSeedRows(f.s, rows...))
			rows = nil
		}
	}
	if len(rows) != 0 {
		mustEnvironment(t, fixtureSeedRows(f.s, rows...))
	}
	count := 0
	eisSuccess(t, f, pair, func(row EntryInventoryRowV1) error {
		if row.Source == 5 {
			if count > 0 && !bytes.Equal(row.Key, UndoEntryKey(hash, [32]byte{3}, 0, uint32(count-1), 0)) {
				t.Fatal("raw spent order/identity changed")
			}
			if count == 16385 {
				dst := make([]byte, len(value))
				n, err := row.ReadAt(dst, 0)
				if n != len(value) || err != nil || !bytes.Equal(dst, value) {
					t.Fatal("last actual raw spent row ReadAt changed its source bytes")
				}
			}
			count++
		}
		return nil
	})
	if count != 16386 {
		t.Fatalf("uncapped manifest+16385 actual spent rows = %d", count)
	}
}

func eissCapacity(t *testing.T) {
	for _, short := range []uint64{0, 1} {
		t.Run(fmt.Sprint(short), func(t *testing.T) {
			f := eisNew(t, 3, 1, nil)
			pair := eisCapture(t, f, 1, 1, false, false)
			mustEnvironment(t, f.o.WithOperation(TreeOperation, func(a *OperationAccount) error {
				e := uint64(8192) + 6*uint64(limitsForPage(f.s.config.PageSize).maxKey)
				filler := uint64(402653184) - e + short
				return a.WithReservation(filler, func() error {
					calls := 0
					result := tsInvoke(f.s, a, func(r *Reader) (TreeOperationV1, error) {
						token, failure, err := r.PrepareEntryInventoryV1(a, pair)
						if short == 1 {
							if any(err) != any(errOperationReservationCapacity) || token.scope != nil || failure != nil || reservationLive(f.o) != filler {
								t.Fatal("one-byte-short source capacity did not refuse before backing")
							}
							return TreeOperationV1{}, err
						}
						if err != nil || failure != nil {
							t.Fatalf("exact source E preparation %+v/%v", failure, err)
						}
						failure, err = r.VisitEntryInventoryV1(token, func(EntryInventoryRowV1) error {
							calls++
							if reservationLive(f.o) != 402653184 || token.scope.stream == nil || token.scope.stream.seek == nil {
								t.Fatal("row/stream exact funded coexistence changed")
							}
							return nil
						})
						if failure != nil || err != nil || !token.scope.completed || calls != 16 {
							t.Fatalf("exact E full source query %+v/%v/%d", failure, err, calls)
						}
						return TreeOperationV1{Pair: pair}, nil
					})
					result.tuple(t, 1, 1, -1)
					if reservationLive(f.o) != filler {
						t.Fatal("source E did not release exactly once")
					}
					return nil
				})
			}))
		})
	}
}

func eissNativeUnwind(t *testing.T) {
	for _, cleanup := range []uint32{1, 2, 9, 10} {
		for _, unwind := range []string{"panic", "panic-nil", "goexit"} {
			t.Run(fmt.Sprintf("cleanup%d-%s", cleanup, unwind), func(t *testing.T) {
				f := eisNew(t, 3, 1, nil)
				pair := eisCapture(t, f, 1, 2, false, false)
				header := eisHeader(3, f.hashes[2], 9)
				hash := sha3.Sum256(header)
				var token EntryInventoryV1
				var stream *entryStreamV1
				var physical error
				var recovered any
				marker := new(int)
				returned := false
				run := func() {
					defer func() { recovered = recover() }()
					_, err := fixtureLargeFault(f.s, cleanup, 3, hash[:], func() {
						mustEnvironment(t, f.o.WithOperation(TreeOperation, func(a *OperationAccount) error {
							_ = tsInvoke(f.s, a, func(r *Reader) (TreeOperationV1, error) {
								token = eiPrepare(t, r, a, pair)
								_, _ = r.VisitEntryInventoryV1(token, func(row EntryInventoryRowV1) error {
									if row.Source != 11 {
										return nil
									}
									stream = token.scope.stream
									if !stream.row.image.present {
										t.Fatal("native unwind has no parked link")
									}
									if cleanup == 1 || cleanup == 2 {
										_, physical = row.ReadAt(make([]byte, 1), 0)
										if physical == nil {
											t.Fatal("actual source11 ReadAt fault was not reached")
										}
									}
									switch unwind {
									case "panic":
										panic(marker)
									case "panic-nil":
										panic(treeCallNilPanicValue)
									default:
										runtime.Goexit()
									}
									return nil
								})
								return TreeOperationV1{}, nil
							})
							return nil
						}))
					})
					mustEnvironment(t, err)
					returned = true
				}
				if unwind == "goexit" {
					done := make(chan struct{})
					go func() {
						defer close(done)
						run()
					}()
					eiAwait(t, done)
				} else {
					run()
				}
				if returned || unwind == "panic" && recovered != marker || unwind == "panic-nil" && recovered == nil || unwind == "goexit" && recovered != nil {
					t.Fatal("native source/cleanup changed original unwind")
				}
				eissRetired(t, token, stream)
				primary := f.s.terminal
				if cleanup == 2 || cleanup == 10 {
					engine := requireEnvironmentError(t, primary, "LocalInvariant", operationAbort, -30416, "MDBX_THREAD_MISMATCH: A thread has attempted to use a not owned object, e.g. a transaction that started by another thread")
					if !engine.ReopenRequired || f.s.state != storePOISONEDTHREAD || f.s.txn == nil {
						t.Fatal("retained source cleanup lost its exact disposition")
					}
					primary = engine.Cause
				}
				if cleanup == 9 {
					treeNativeError(t, primary, "abort", "IO", 5, "error 5", nil)
				} else if any(primary) != any(physical) {
					t.Fatal("raw original source cause changed under unwind")
				}
				if physical != nil {
					eissFailure(t, token.scope.failureResultV1(), 11, 6, 0, 3, 1, 21, 3, hash, hash[:], nil, physical)
				}
				if reservationLive(f.o) != 0 || f.s.terminalTruth != 1 {
					t.Fatal("native source unwind retained its hold/truth")
				}
				if cleanup == 1 || cleanup == 9 {
					tsConsumed(t, f.s, f.o, 1, f.s.terminal)
					return
				}
				calls := 0
				mustEnvironment(t, f.o.WithOperation(TreeOperation, func(a *OperationAccount) error {
					next := tsInvoke(f.s, a, func(*Reader) (TreeOperationV1, error) {
						calls++
						return TreeOperationV1{}, nil
					})
					next.tuple(t, 1, 1, -1)
					if calls != 0 || any(next.err) != any(f.s.terminal) {
						t.Fatal("retained source allowed a next operation")
					}
					return nil
				}))
				mustEnvironment(t, FixtureStartupRelease(f.s))
			})
		}
	}
}

func eissLinkShapes(t *testing.T) {
	for _, field := range []string{"hash", "parent", "work"} {
		t.Run(field, func(t *testing.T) {
			f := eisNew(t, 3, 1, nil)
			pair := eisCapture(t, f, 1, 2, false, false)
			hash := sha3.Sum256(eisHeader(3, f.hashes[2], 9))
			value := eisChain(hash, f.hashes[2], 3)
			switch field {
			case "hash":
				value[0] ^= 1
			case "parent":
				value[32] ^= 1
			case "work":
				clear(value[64:])
			}
			key := eisHeight(21, 3)
			mustEnvironment(t, fixtureSeedPrefixRawRow(f.s, TreeSchemaV1DBIs()[6], key, value))
			last := uint8(0)
			result, _, failure, err := eisInvoke(t, f, pair, func(row EntryInventoryRowV1) error {
				last = row.Source
				return nil
			})
			eissFailure(t, failure, 13, 9, 0, 1, 4, 21, 3, hash, key, nil, nil)
			if err != nil || last != 9 {
				t.Fatal("physical SideLink identity was trusted before validation")
			}
			eiInput(t, result.err)
		})
	}
}

// eicExactEquality checks residual bytes and key presence at all three equality positions.
func eicExactEquality(t *testing.T) {
	for _, domain := range []struct {
		rank uint8
		root bool
	}{
		{0, false},
		{0, true},
		{1, false},
		{2, false},
		{7, false},
		{8, false},
	} {
		rank := domain.rank
		for _, mode := range []uint32{14, 13, 3} {
			t.Run(fmt.Sprintf("rank%d-position%d", rank, mode), func(t *testing.T) {
				f := eisNew(t, 3, 1, []CleanupSpanV1{{Kind: 1, GenerationID: 5}})
				pair := eisCapture(t, f, 1, 1, false, false)
				key := eisHeight(5, 9)
				switch rank {
				case 0:
					key = tsCounterKey(5)
					if domain.root {
						key = tsRootKey(5)
					}
				case 1:
					key = make([]byte, 44)
					binary.BigEndian.PutUint64(key, 5)
					key[43] = 1
				case 7:
					key = eisOwner(5, [32]byte{0x41})
				case 8:
					key = make([]byte, 46)
					binary.BigEndian.PutUint64(key, 5)
					key[43] = 1 // literal leaf upper bound, code0
				}
				// These disposable raw controls have equal length before and after;
				// no semantic source owner or logical charge is manufactured.
				treeNativeSeed(t, f.s, rank, key, []byte{0x35})
				var result tsResult
				var token EntryInventoryV1
				evidence, err := fixtureLargeFault(f.s, mode, rank, key, func() {
					result, token, _, _ = eicInvoke(t, f, pair, func(EntryInventoryRowV1) error { return nil })
				})
				mustEnvironment(t, err)
				eicMismatch(t, f, result, evidence, mode)
				if !token.scope.retired || token.scope.stream != nil || token.scope.access.active || token.scope.access.image != (updateImage{}) {
					t.Fatal("failed equality retained a source lease")
				}
			})
		}
	}
	for _, present := range []bool{false, true} {
		for _, mode := range []uint32{14, 13, 3} {
			t.Run(fmt.Sprintf("keyset-old-present%v-position%d", present, mode), func(t *testing.T) {
				f := eisNew(t, 3, 1, []CleanupSpanV1{{Kind: 1, GenerationID: 5}})
				pair := eisCapture(t, f, 1, 1, false, false)
				key := eisHeight(5, 9)
				if present {
					treeNativeSeed(t, f.s, 2, key, []byte{0x35})
				}
				var result tsResult
				var evidence fixtureLargeEvidence
				_, err := fixtureTipCursor(f.s, 1, 1, 1, 0, func() {
					mustEnvironment(t, fixtureTipDrift(key, []byte{0x35}, !present))
					var faultErr error
					evidence, faultErr = fixtureLargeFault(f.s, mode, 2, key, func() {
						result, _, _, _ = eicInvoke(t, f, pair, func(EntryInventoryRowV1) error { return nil })
					})
					mustEnvironment(t, faultErr)
				})
				mustEnvironment(t, err)
				eicMismatch(t, f, result, evidence, mode)
			})
		}
	}
}

// eicMismatch pins mismatch truth/stage, native counts and the original commit cause.
func eicMismatch(t *testing.T, f *eisFixture, result tsResult, evidence fixtureLargeEvidence, mode uint32) {
	t.Helper()
	stage, truth, commits := UpdateStage(1), CommitTruth(1), uint32(0)
	diagnostic := "OLD/write snapshot mismatch"
	crossed := mode == 3 || mode == 7
	if mode == 13 {
		stage, diagnostic = 2, "final update image mismatch"
	}
	if crossed {
		stage, truth, commits = 3, 3, 1
	}
	result.tuple(t, truth, stage, -1)
	if crossed {
		commit := tipCommit(t, result.err, 3, nil)
		if commit.ReadbackCause != nil || commit.Cause == nil {
			t.Fatalf("residual false acquired an invented readback cause %+v", commit)
		}
	} else {
		treeNativeError(t, result.err, "update", "StateMismatch", -30779, diagnostic, nil)
	}
	if evidence.drift != 1 || evidence.commits != commits || evidence.aborts != 1 || reservationLive(f.o) != 0 {
		t.Fatalf("exact equality native frontier %+v", evidence)
	}
	tsConsumed(t, f.s, f.o, truth, result.err)
	if mode != 3 {
		tsRead(t, tsReopen(t, f.s, f.path), TreeSchemaV1DBIs()[0], []byte{2}, eiEncoded(t, f.old))
	}
}

// eicLateDomain checks drift beyond 16,384 bodies after complete public traversal.
func eicLateDomain(t *testing.T) {
	t.Run("false-before-required-read", eicTruthContinuation)
	t.Run("ordinary-OLD-residual-UNKNOWN", eicOldTruthContinuation)
	t.Run("late-source-read-error", eicLateRead)
	for _, mode := range []uint32{14, 13, 3} {
		t.Run(fmt.Sprintf("position%d", mode), func(t *testing.T) {
			f := eisNew(t, 17000, 2, nil)
			pair := eisCapture(t, f, 1, 1, false, false)
			var result tsResult
			count := 0
			// This body is beyond16384 and outside O, the common boundary and Pair.
			evidence, err := fixtureLargeFault(f.s, mode, 4, f.hashes[16998][:], func() {
				result, _, _, _ = eicInvoke(t, f, pair, func(row EntryInventoryRowV1) error {
					if row.Source == 7 {
						if row.Height != uint64(count) {
							t.Fatal("late equality fixture did not visit its full literal archive")
						}
						count++
					}
					return nil
				})
			})
			mustEnvironment(t, err)
			if count != 17001 {
				t.Fatalf("late residual was never reached after literal row17001: %d", count)
			}
			eicMismatch(t, f, result, evidence, mode)
			if mode == 3 {
				tsRead(t, tsReopen(t, f.s, f.path), TreeSchemaV1DBIs()[0], []byte{2}, pair.Mutations[0].Literal)
			}
		})
	}
}

// eicOldTruthContinuation requires UNKNOWN for ordinary OLD with a false ENTRY residual.
func eicOldTruthContinuation(t *testing.T) {
	f := eisNew(t, 17000, 2, nil)
	pair := eisCapture(t, f, 1, 1, false, false)
	// This common-boundary drift distinguishes ordinary OLD from residual UNKNOWN;
	// it makes no claim about first detection at a late private source.
	key := eisHeight(11, 16999)
	changed := eisChain(f.hashes[16999], f.hashes[16998], 16999)
	changed[103] ^= 1
	var result tsResult
	var evidence fixtureLargeEvidence
	count := 0
	_, err := fixtureTipCursor(f.s, 1, 1, 1, 0, func() {
		mustEnvironment(t, fixtureTipDrift(key, changed, true))
		var faultErr error
		evidence, faultErr = fixtureLargeFault(f.s, 7, 2, key, func() {
			result, _, _, _ = eicInvoke(t, f, pair, func(row EntryInventoryRowV1) error {
				if row.Source == 7 {
					if row.Height != uint64(count) {
						t.Fatal("continuation fixture did not visit its full literal archive")
					}
					count++
				}
				return nil
			})
		})
		mustEnvironment(t, faultErr)
	})
	mustEnvironment(t, err)
	if count != 17001 {
		t.Fatalf("continuation public archive rows: %d", count)
	}
	eicMismatch(t, f, result, evidence, 7)
}

// eicLateRead checks late body-read cause/stage and owner disposal in each private pass.
func eicLateRead(t *testing.T) {
	for _, test := range []struct {
		mode, gets, commits uint32
		stage               UpdateStage
		truth               CommitTruth
	}{{1, 2, 0, 1, 1}, {30, 3, 0, 2, 1}, {8, 1, 1, 3, 3}} {
		t.Run(fmt.Sprintf("position%d-mode%d", test.stage, test.mode), func(t *testing.T) {
			f := eisNew(t, 17000, 2, nil)
			pair := eisCapture(t, f, 1, 1, false, false)
			var result tsResult
			var token EntryInventoryV1
			var publicFailure *EntryInventoryFailureV1
			var publicError error
			count := 0
			evidence, err := fixtureLargeFault(f.s, test.mode, 4, f.hashes[16998][:], func() {
				result, token, publicFailure, publicError = eicInvoke(t, f, pair, func(row EntryInventoryRowV1) error {
					if row.Source == 7 {
						if row.Height != uint64(count) {
							t.Fatal("late read fixture did not visit its full literal archive")
						}
						count++
					}
					return nil // No ReadAt: each selected OLD get belongs to one pass.
				})
			})
			mustEnvironment(t, err)
			result.tuple(t, test.truth, test.stage, -1)
			if count != 17001 || publicFailure != nil || publicError != nil || !token.scope.completed || token.scope.failure == nil {
				t.Fatalf("private error interrupted public completion: %d/%+v/%v", count, publicFailure, publicError)
			}
			physical := result.err
			want := eiEncoded(t, f.old)
			if test.stage == 3 {
				commit := tipCommit(t, result.err, 3, token.scope.failure.SourceError)
				treeNativeError(t, commit.Cause, "update", "Capacity", 28, "error 28", nil)
				physical, want = commit.ReadbackCause, pair.Mutations[0].Literal
			}
			treeNativeError(t, physical, "update", "IO", 5, "error 5", nil)
			eissFailure(t, token.scope.failure, 7, 7, 1, 1, 1, 11, 16998, f.hashes[16998], f.hashes[16998][:], nil, physical)
			if token.scope.failure.Prefix != nil || evidence.gets != test.gets || evidence.commits != test.commits || evidence.aborts != 1 || evidence.closes != 0 || evidence.drift != 0 || reservationLive(f.o) != 0 {
				t.Fatalf("late read/native cleanup frontier %+v", evidence)
			}
			if !token.scope.retired || token.scope.reader != nil || token.scope.stream != nil || token.scope.access.active || token.scope.access.reader != nil || token.scope.access.key != nil || token.scope.access.image != (updateImage{}) || f.s.txn != nil || f.s.env != nil {
				t.Fatal("late read consumed owner retained native handles or source capability")
			}
			tsConsumed(t, f.s, f.o, test.truth, result.err)
			tsRead(t, tsReopen(t, f.s, f.path), TreeSchemaV1DBIs()[0], []byte{2}, want)
		})
	}
}

// eicTruthContinuation checks that a false fold still preserves a later required-read error.
func eicTruthContinuation(t *testing.T) {
	f := eisNew(t, 3, 1, nil)
	pair := eisCapture(t, f, 1, 1, false, false)
	var result tsResult
	var token EntryInventoryV1
	var publicFailure *EntryInventoryFailureV1
	var publicError error
	// Mode29 is the existing commit+drift/strict-later-cursor fault. CURRENT's
	// counter is already false before the exact O-undo cursor request fails.
	evidence, err := fixtureLargeFault(f.s, 29, 0, tsCounterKey(11), func() {
		result, token, publicFailure, publicError = eicInvoke(t, f, pair, func(EntryInventoryRowV1) error { return nil })
	})
	mustEnvironment(t, err)
	result.tuple(t, 3, 3, -1)
	commit, ok := result.err.(*CommitError)
	if !ok || publicFailure != nil || publicError != nil || !token.scope.completed || commit.Truth != 3 || commit.ReadbackCause == nil {
		t.Fatalf("early false suppressed later strict source: %v/%+v/%v", result.err, publicFailure, publicError)
	}
	treeNativeError(t, commit.Cause, "update", "Capacity", 28, "error 28", nil)
	treeNativeError(t, commit.ReadbackCause, "update", "IO", 5, "error 5", nil)
	eissFailure(t, token.scope.failure, 5, 8, 1, 2, 1, 11, 3, f.hashes[3], f.hashes[3][:], f.hashes[3][:], commit.ReadbackCause)
	// closes counts injected close failures (modes11/24), not successful closes.
	if evidence.drift != 1 || evidence.gets != 1 || evidence.commits != 1 || evidence.aborts != 1 || evidence.closes != 0 || !token.scope.retired || token.scope.stream != nil || token.scope.access.image != (updateImage{}) {
		t.Fatalf("one strict-snapshot false/fault/cleanup frontier %+v", evidence)
	}
	tsConsumed(t, f.s, f.o, 3, result.err)
}

// eicTargetExclusion checks exact-key exclusion against a same-family residual.
func eicTargetExclusion(t *testing.T) {
	for _, mode := range []uint32{14, 13, 3} {
		t.Run(fmt.Sprintf("body-family-position%d", mode), func(t *testing.T) {
			f := eisNew(t, 3, 1, nil)
			pair := eisCapture(t, f, 1, 1, false, false)
			if pair.Mutations[2].DBI.Rank != 4 || bytes.Equal(pair.Mutations[2].Key, f.hashes[0][:]) {
				t.Fatal("target and residual must be independent exact identities in one family")
			}
			var result tsResult
			evidence, err := fixtureLargeFault(f.s, mode, 4, f.hashes[0][:], func() {
				result, _, _, _ = eicInvoke(t, f, pair, func(EntryInventoryRowV1) error { return nil })
			})
			mustEnvironment(t, err)
			eicMismatch(t, f, result, evidence, mode)
		})
	}
}

// eicFirstFailure pins first-source context and cause identity after expiry and retirement.
func eicFirstFailure(t *testing.T) {
	for _, source := range []uint8{17, 20, 23, 24, 28} {
		for _, wrapped := range []bool{false, true} {
			t.Run(fmt.Sprintf("source%d-wrapped%v", source, wrapped), func(t *testing.T) {
				f := eisNew(t, 3, 1, []CleanupSpanV1{{Kind: 1, GenerationID: 5}})
				pair := eisCapture(t, f, 1, 1, false, false)
				header := eisHeader(9, [32]byte{0x77}, 0x62)
				hash := sha3.Sum256(header)
				eisSeed(t, f, []Mutation{eisMutation(2, eisHeight(5, 9), eisChain(hash, [32]byte(header[4:36]), 9)), eisMutation(3, hash[:], header), eisMutation(7, eisOwner(5, hash), CanonicalOwnerValue(9))})
				rank, artifact, role, g, h := uint8(7), uint8(5), uint8(0), uint64(5), uint64(9)
				key, prefix, access, mode := eisOwner(5, hash), []byte(nil), uint8(1), uint32(28)
				contextHash := hash
				switch source {
				case 20:
					rank, artifact, key = 3, 6, hash[:]
				case 23:
					rank, artifact, key, access, mode = 8, 10, eisHeight(5, 0)[:8], 2, 0
					prefix, h, contextHash = bytes.Clone(key), 0, [32]byte{}
				case 24:
					rank, artifact, key, h, contextHash = 0, 11, tsRootKey(5), 0, [32]byte{}
				case 28:
					role, g, h, key = 1, 11, 0, eisOwner(11, hash)
				}
				var token EntryInventoryV1
				var failure *EntryInventoryFailureV1
				var physical, callback error
				var result tsResult
				run := func() {
					mustEnvironment(t, f.o.WithOperation(TreeOperation, func(a *OperationAccount) error {
						result = tsInvoke(f.s, a, func(r *Reader) (TreeOperationV1, error) {
							token = eiPrepare(t, r, a, pair)
							failure, physical = r.VisitEntryInventoryV1(token, func(EntryInventoryRowV1) error { return nil })
							callback = physical
							if wrapped {
								callback = fmt.Errorf("native source: %w", physical)
							}
							return TreeOperationV1{Pair: pair}, callback
						})
						return nil
					}))
				}
				if mode == 0 {
					evidence, err := FixtureSelectedDamage(f.s, f.o, SelectedDamageStartupPullEIO, rank, key, run)
					mustEnvironment(t, err)
					if evidence.Faults != 1 || evidence.NodePulls != 1 || evidence.Commits != 0 {
						t.Fatalf("exact node page request did not fail %+v", evidence)
					}
				} else {
					evidence, err := fixtureLargeFault(f.s, mode, rank, key, run)
					mustEnvironment(t, err)
					if evidence.gets != 1 || evidence.commits != 0 {
						t.Fatalf("raw own request did not fail %+v", evidence)
					}
				}
				eissFailure(t, failure, source, artifact, role, access, 1, g, h, contextHash, key, prefix, physical)
				treeNativeError(t, physical, "get", "IO", 5, "error 5", nil)
				if !errors.Is(result.err, callback) || !errors.Is(result.err, physical) || token.scope.completed || !token.scope.retired || token.scope.stream != nil || token.scope.access.active {
					t.Fatal("first physical interface/context or retirement was replaced")
				}
				frozenKey, frozenPrefix := bytes.Clone(failure.Key), bytes.Clone(failure.Prefix)
				pair.Mutations[0].Literal[0] ^= 1 // callback and original OLD have ended
				if !bytes.Equal(failure.Key, frozenKey) || !bytes.Equal(failure.Prefix, frozenPrefix) || any(failure.SourceError) != any(physical) {
					t.Fatal("inert first failure changed after input mutation/Reader expiry")
				}
				tsConsumed(t, f.s, f.o, 1, result.err)
			})
		}
	}
}

// eicNodeRemnant checks native postorder/root-last traversal and reached-key failure.
func eicNodeRemnant(t *testing.T) {
	for _, malformed := range []bool{false, true} {
		t.Run(fmt.Sprintf("malformed-key%v", malformed), func(t *testing.T) {
			f := eisNew(t, 3, 1, []CleanupSpanV1{{Kind: 1, GenerationID: 5}})
			pair := eisCapture(t, f, 1, 1, false, false)
			keys := make([][]byte, 4)
			for i := range keys {
				keys[i] = make([]byte, 46)
				binary.BigEndian.PutUint64(keys[i], 5)
			}
			keys[1][8] = 0x7f
			for i := 9; i < 44; i++ {
				keys[1][i] = 0xff
			}
			keys[1][44], keys[1][45] = 1, 31 // depth1 branch, upper zero subtree
			keys[2][8] = 0x80
			for i := 8; i < 44; i++ {
				keys[3][i] = 0xff
			}
			keys[3][44], keys[3][45] = 1, 32 // root last; child links may be absent
			for i, key := range keys {
				value := bytes.Repeat([]byte{byte(i + 1)}, 32)
				if i == 1 || i == 3 {
					value = bytes.Repeat([]byte{byte(i + 1)}, 140)
				}
				treeNativeSeed(t, f.s, 8, key, value)
			}
			bad := append(bytes.Clone(eisHeight(5, 0)[:8]), 0x40)
			if malformed {
				treeNativeSeed(t, f.s, 8, bad, []byte{0x72})
			}
			nodes, roots := 0, 0
			var prefix []byte
			result, token, failure, err := eicInvoke(t, f, pair, func(row EntryInventoryRowV1) error {
				if row.Source == 24 {
					roots++
					if nodes != 4 {
						t.Fatal("root binding preceded a remaining native postorder node")
					}
				}
				if row.Source == 23 {
					if !bytes.Equal(row.Key, keys[nodes]) || row.Role != 0 || row.Generation != 5 || row.Hash != ([32]byte{}) || row.Height != 0 || row.Count != 0 || row.IndexCount != 0 || row.Projection != 0 || !row.Present {
						t.Fatalf("native zero-first postorder identity %d: %+v", nodes, row)
					}
					wantKind, wantDepth := TreeNodeKindV1(1), uint16(288)
					if nodes == 1 {
						wantKind, wantDepth = 2, 1
					}
					if nodes == 3 {
						wantKind, wantDepth = 2, 0
					}
					if row.Node.Kind != wantKind || row.Node.Depth != wantDepth {
						t.Fatal("node remnant fabricated kind or branch depth")
					}
					nodes++
					prefix = bytes.Clone(row.Key[:8])
				}
				return nil
			})
			if malformed {
				result.tuple(t, 1, 1, -1)
				eiInput(t, result.err)
				eissFailure(t, failure, 23, 10, 0, 2, 4, 5, 0, [32]byte{}, bad, prefix, nil)
				if err != nil || nodes != 1 || roots != 0 || token.scope.completed {
					t.Fatal("complete malformed node was skipped or prepassed")
				}
			} else {
				result.tuple(t, 2, 3, -1)
				mustEnvironment(t, result.err)
				if err != nil || failure != nil || nodes != 4 || roots != 1 {
					t.Fatal("partial node remnant was not exhausted through root-last")
				}
			}
			tsFollowing(t, f.s, f.o)
		})
	}
}

// eicDisposition checks completed-callback/native outcomes and the next Store operation.
func eicDisposition(t *testing.T) {
	for _, cleanup := range []uint32{0, 9, 10} {
		for _, application := range []string{"nil", "direct", "wrapped", "typed-nil", "panic", "panic-nil", "goexit"} {
			t.Run(fmt.Sprintf("completed-%s-cleanup%d", application, cleanup), func(t *testing.T) {
				f := eisNew(t, 3, 1, nil)
				pair := eisCapture(t, f, 1, 1, false, false)
				marker := errors.New("completed callback result")
				var app error
				switch application {
				case "direct":
					app = marker
				case "wrapped":
					app = fmt.Errorf("application: %w", marker)
				case "typed-nil":
					var typed *nilPointerError
					app = typed
				}
				var token EntryInventoryV1
				var result tsResult
				var recovered any
				var evidence fixtureLargeEvidence
				returned := false
				invoke := func() {
					mustEnvironment(t, f.o.WithOperation(TreeOperation, func(a *OperationAccount) error {
						result = tsInvoke(f.s, a, func(r *Reader) (TreeOperationV1, error) {
							token = eiPrepare(t, r, a, pair)
							failure, err := r.VisitEntryInventoryV1(token, func(EntryInventoryRowV1) error { return nil })
							if failure != nil || err != nil || !token.scope.completed || token.scope.stream != nil || token.scope.access.active {
								t.Fatal("completed callback retained sources or failed before its application result")
							}
							switch application {
							case "panic":
								panic(marker)
							case "panic-nil":
								panic(treeCallNilPanicValue)
							case "goexit":
								runtime.Goexit()
							}
							pair.EntryInventory = &token
							return TreeOperationV1{Pair: pair}, app
						})
						return nil
					}))
				}
				run := func() {
					defer func() { recovered = recover() }()
					if cleanup == 0 {
						invoke()
					} else {
						var err error
						evidence, err = fixtureLargeFault(f.s, cleanup, 0, []byte{2}, invoke)
						mustEnvironment(t, err)
					}
					returned = true
				}
				if application == "goexit" {
					done := make(chan struct{})
					go func() {
						defer close(done)
						run()
					}()
					eiAwait(t, done)
				} else {
					run()
				}
				unwind := application == "panic" || application == "panic-nil" || application == "goexit"
				if application == "panic" && recovered != marker || application == "panic-nil" && recovered == nil || application == "goexit" && recovered != nil || returned == unwind {
					t.Fatal("native cleanup replaced the completed callback's unwind")
				}
				truth := CommitTruth(1)
				if application == "nil" {
					truth = 2
				}
				if !unwind {
					stage := UpdateStage(1)
					if application == "nil" {
						stage = 3
					}
					result.tuple(t, truth, stage, -1)
					if cleanup == 0 && any(result.err) != any(app) {
						t.Fatal("clean application interface changed")
					}
					if cleanup != 0 && (evidence.aborts != 1 || evidence.commits != uint32(truth-1)) {
						t.Fatalf("application refusal attempted a commit or skipped cleanup %+v", evidence)
					}
					if app != nil && !errors.Is(result.err, app) {
						t.Fatal("native cleanup lost the original application interface")
					}
				}
				if !token.scope.retired || token.scope.reader != nil || token.scope.stream != nil || token.scope.access.reader != nil || token.scope.access.key != nil || token.scope.access.image != (updateImage{}) || reservationLive(f.o) != 0 {
					t.Fatal("completed callback cleanup retained a capability or charged hold")
				}
				if cleanup == 0 {
					if f.s.state != storeOPEN {
						t.Fatal("clean completed callback closed the Store")
					}
					tsFollowing(t, f.s, f.o)
				} else {
					eicTerminalNext(t, f, truth, cleanup == 10)
				}
			})
		}
	}
	for _, mode := range []uint32{7, 8, 12, 15, 16} {
		t.Run(fmt.Sprintf("native-position-mode%d", mode), func(t *testing.T) {
			const childEnv = "RUBIN_MDBX_ENTRY_RETAINED_CHILD"
			const childMarker = "RUBIN_MDBX_ENTRY_RETAINED_REACHED"
			if mode == 15 && os.Getenv(childEnv) != "1" {
				// Retained readback permanently parks its worker, even after release.
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestEntryInventoryV1NativeOutcomes$/^NativeDisposition$/^native-position-mode15$", "-test.count=1", "-test.v")
				cmd.Env = append(os.Environ(), childEnv+"=1")
				output, err := cmd.CombinedOutput()
				if err != nil || strings.Count(string(output), "\n"+childMarker+"\n") != 1 {
					t.Fatalf("retained ENTRY readback child: %v\n%s", err, output)
				}
				return
			}
			f := eisNew(t, 3, 1, nil)
			pair := eisCapture(t, f, 1, 1, false, false)
			var result tsResult
			var token EntryInventoryV1
			evidence, err := fixtureLargeFault(f.s, mode, 0, tsCounterKey(13), func() {
				result, token, _, _ = eicInvoke(t, f, pair, func(EntryInventoryRowV1) error { return nil })
			})
			mustEnvironment(t, err)
			truth := CommitTruth(2)
			if mode == 7 {
				truth = 1
			}
			if mode == 8 {
				truth = 3
			}
			result.tuple(t, truth, 3, -1)
			var commit *CommitError
			if !errors.As(result.err, &commit) || commit.Truth != truth || commit.Cause == nil || evidence.commits != 1 || evidence.aborts != 1 || !token.scope.retired {
				t.Fatalf("raw truth/cause/cleanup disposition %+v/%v", evidence, result.err)
			}
			treeNativeError(t, commit.Cause, "update", "Capacity", 28, "error 28", nil)
			if mode == 8 {
				treeNativeError(t, commit.ReadbackCause, "update", "IO", 5, "error 5", nil)
				eissFailure(t, token.scope.failure, 3, 2, 2, 1, 1, 13, 0, [32]byte{}, tsCounterKey(13), nil, commit.ReadbackCause)
			}
			if (mode == 7 || mode == 12) && commit.ReadbackCause != nil {
				t.Fatal("complete OLD/NEW truth acquired a readback cause")
			}
			eicTerminalNext(t, f, truth, mode == 15)
			want := pair.Mutations[0].Literal
			if mode == 7 {
				want = eiEncoded(t, f.old)
			}
			tsRead(t, tsReopen(t, f.s, f.path), TreeSchemaV1DBIs()[0], []byte{2}, want)
			if mode == 15 {
				fmt.Println(childMarker)
			}
		})
	}
}

// eicTerminalNext checks terminal owner shape and rejects subsequent callbacks.
func eicTerminalNext(t *testing.T, f *eisFixture, truth CommitTruth, retained bool) {
	t.Helper()
	want := storeCLOSED
	if retained {
		want = storePOISONEDTHREAD
	}
	if f.s.state != want || f.s.terminal == nil || f.s.terminalTruth != truth || reservationLive(f.o) != 0 || retained != (f.s.txn != nil) {
		t.Fatalf("raw native owner shape %s/%v/%d/retained%v", f.s.state, f.s.terminal, f.s.terminalTruth, f.s.txn != nil)
	}
	calls := 0
	if any(f.s.View(func(*Reader) error {
		calls++
		return nil
	})) != any(f.s.terminal) {
		t.Fatal("terminal View did not return the exact terminal interface")
	}
	mustEnvironment(t, f.o.WithOperation(TreeOperation, func(a *OperationAccount) error {
		next := tsInvoke(f.s, a, func(*Reader) (TreeOperationV1, error) {
			calls++
			return tsPair(55), nil
		})
		next.tuple(t, truth, 1, -1)
		if calls != 0 || any(next.err) != any(f.s.terminal) {
			t.Fatal("terminal ENTRY permitted a next callback or replaced its terminal")
		}
		return nil
	}))
	if retained {
		mustEnvironment(t, FixtureStartupRelease(f.s))
	}
}

// eicPairRoles checks independent role controls and assurance sources through equality.
func eicPairRoles(t *testing.T) {
	for _, test := range []struct {
		role uint8
		mode uint32
	}{
		{0, 0},
		{1, 28},
		{2, 28},
		{1, 14},
		{2, 14},
		{1, 13},
		{2, 13},
		{1, 3},
		{2, 3},
	} {
		failRole := test.role
		t.Run(fmt.Sprintf("distinct-assurance-role%d-mode%d", failRole, test.mode), func(t *testing.T) {
			f := eisNew(t, 3, 1, nil)
			var evidenceKeys [2][]byte
			for i, g := range []uint64{11, 13} {
				capsule, err := (TreeEvidenceV1{OriginalDatabaseID: [32]byte{7}, OriginalCurrentID: 11, OriginalLagID: 13, Payload: []byte{byte(0xa1 + i)}}).Encode()
				mustEnvironment(t, err)
				id := sha3.Sum256(capsule)
				evidenceKeys[i] = append([]byte{0x12}, id[:]...)
				treeNativeSeed(t, f.s, 0, evidenceKeys[i], capsule)
				var value []byte
				mustEnvironment(t, f.s.View(func(r *Reader) error {
					root, present, err := r.ReadTreeRootBindingV1(g)
					if err != nil || !present {
						return errors.New("missing actual role binding")
					}
					root.Assurance = TreeAssuranceV1{Kind: 2, Import: &TreeImportReferenceV1{OriginalDatabaseID: [32]byte{7}, OriginalCurrentID: 11, OriginalLagID: 13, OriginalRole: TreeOriginalRoleV1(i + 1), EvidenceID: id}}
					value, err = root.Encode()
					if err != nil {
						return err
					}
					return nil
				}))
				treeNativeSeed(t, f.s, 0, tsRootKey(g), value)
			}
			mustEnvironment(t, f.s.Close())
			var err error
			f.s, err = OpenTreeV1(f.path, environmentConfig(), [32]byte{7})
			mustEnvironment(t, err)
			t.Cleanup(func() { _ = f.s.Close() })
			eisQualify(t, f, func(r *Reader) error {
				for i, g := range []uint64{11, 13} {
					root, present, err := r.ReadTreeRootBindingV1(g)
					if err != nil || !present || root.Assurance.Import == nil || root.Assurance.Import.OriginalRole != TreeOriginalRoleV1(i+1) {
						return errors.New("imported role reference mismatch")
					}
					capsule, err := r.ReadTreeEvidenceV1(*root.Assurance.Import)
					if err != nil || !bytes.Equal(capsule.Payload, []byte{byte(0xa1 + i)}) {
						return errors.New("actual independent role capsule mismatch")
					}
				}
				return nil
			})
			pair := eisCapture(t, f, 1, 1, false, false)
			controls := 0
			var result tsResult
			var token EntryInventoryV1
			var failure *EntryInventoryFailureV1
			var sourceErr error
			run := func() {
				result, token, failure, sourceErr = eicInvoke(t, f, pair, func(row EntryInventoryRowV1) error {
					if row.Source <= 4 {
						controls++
						if row.Source != uint8(controls) || row.Role != uint8((controls+1)/2) || row.Generation != []uint64{11, 11, 13, 13}[controls-1] {
							t.Fatal("equal roots deduplicated distinct role controls")
						}
						if row.Source == 2 && row.IndexCount != 4 || row.Source == 4 && row.IndexCount != 0 {
							t.Fatal("endpoint-only handoff replaced CURRENT or empty-LAG state")
						}
					}
					return nil
				})
			}
			if failRole == 0 {
				run()
				result.tuple(t, 2, 3, -1)
				mustEnvironment(t, result.err)
				if failure != nil || sourceErr != nil || controls != 4 {
					t.Fatal("complete per-role assurance was not independently preserved")
				}
				tsFollowing(t, f.s, f.o)
			} else if test.mode != 28 {
				evidence, err := fixtureLargeFault(f.s, test.mode, 0, evidenceKeys[failRole-1], run)
				mustEnvironment(t, err)
				if failure != nil || sourceErr != nil || controls != 4 {
					t.Fatal("assurance drift fixture failed before complete public inventory")
				}
				eicMismatch(t, f, result, evidence, test.mode)
			} else {
				key := evidenceKeys[failRole-1]
				evidence, err := fixtureLargeFault(f.s, 28, 0, key, run)
				mustEnvironment(t, err)
				g := []uint64{11, 13}[failRole-1]
				eissFailure(t, failure, 26, 12, failRole, 1, 1, g, 0, [32]byte{}, key, nil, sourceErr)
				if controls != int(failRole)*2 || evidence.gets != 1 || evidence.commits != 0 || token.scope.completed || !token.scope.retired {
					t.Fatalf("per-role shared-control last use changed %d/%+v", controls, evidence)
				}
				tsConsumed(t, f.s, f.o, 1, result.err)
			}
		})
	}
}

// eicControlEquality checks both roles' controls in all three residual comparisons.
func eicControlEquality(t *testing.T) {
	for _, source := range []uint8{1, 2, 3, 4} {
		for _, mode := range []uint32{14, 13, 3} {
			t.Run(fmt.Sprintf("source%d-position%d", source, mode), func(t *testing.T) {
				f := eisNew(t, 3, 1, nil)
				pair := eisCapture(t, f, 1, 1, false, false)
				g := uint64(11)
				if source >= 3 {
					g = 13
				}
				key := tsCounterKey(g)
				if source%2 == 0 {
					key = tsRootKey(g)
				}
				var result tsResult
				evidence, err := fixtureLargeFault(f.s, mode, 0, key, func() {
					result, _, _, _ = eicInvoke(t, f, pair, func(EntryInventoryRowV1) error { return nil })
				})
				mustEnvironment(t, err)
				eicMismatch(t, f, result, evidence, mode)
			})
		}
	}
}

// eicGENMaxKey checks full-length successor handling and selected-generation isolation.
func eicGENMaxKey(t *testing.T) {
	f := eisNew(t, 3, 1, []CleanupSpanV1{{Kind: 1, GenerationID: 5}, {Kind: 1, GenerationID: 7}})
	pair := eisCapture(t, f, 1, 1, false, false)
	m := int(limitsForPage(f.s.config.PageSize).maxKey)
	key := bytes.Repeat([]byte{0xff}, m)
	binary.BigEndian.PutUint64(key, 5)
	treeNativeSeed(t, f.s, 1, key, []byte{0x36})
	outside := make([]byte, 44)
	binary.BigEndian.PutUint64(outside, 6)
	treeNativeSeed(t, f.s, 1, outside, []byte{0x37})
	seen, roots := 0, 0
	result, _, failure, err := eicInvoke(t, f, pair, func(row EntryInventoryRowV1) error {
		if row.Source == 16 {
			seen++
			if !bytes.Equal(row.Key, key) || row.Generation != 5 || row.Artifact != 3 || row.Role != 0 || row.Length != 1 || row.Projection != 0 {
				t.Fatalf("full-M successor changed the selected GEN prefix %+v", row)
			}
			buf := []byte{0}
			n, readErr := row.ReadAt(buf, 0)
			if n != 1 || readErr != nil || buf[0] != 0x36 {
				t.Fatal("raw max-key row lost its current-access bytes")
			}
		}
		if row.Source == 24 {
			roots++
		}
		return nil
	})
	result.tuple(t, 2, 3, -1)
	mustEnvironment(t, result.err)
	if failure != nil || err != nil || seen != 1 || roots != 2 || m < 77 || m >= 65536 {
		t.Fatalf("actual-M complete GEN frontier: %d/%d/M%d/%+v/%v", seen, roots, m, failure, err)
	}
}

// eicOwnerPriority checks required-owner precedence; see entryWalkV1.ownerV1.
func eicOwnerPriority(t *testing.T) {
	for _, role := range []uint8{1, 2} {
		for _, defect := range []string{"owner-width", "owner-height", "forward-absent", "forward-width", "forward-hash", "forward-work"} {
			t.Run(fmt.Sprintf("role%d-%s", role, defect), func(t *testing.T) {
				f := eisNew(t, 3, 1, []CleanupSpanV1{{Kind: 1, GenerationID: 5}})
				pair := eisCapture(t, f, 1, 1, false, false)
				hash := [32]byte{0x82}
				treeNativeSeed(t, f.s, 2, eisHeight(5, 9), eisChain(hash, [32]byte{0x77}, 9))
				g := []uint64{11, 13}[role-1]
				owner := CanonicalOwnerValue(9)
				if defect == "owner-width" {
					owner = owner[:7]
				}
				if defect == "owner-height" {
					owner = CanonicalOwnerValue(0x100000000)
				}
				treeNativeSeed(t, f.s, 7, eisOwner(g, hash), owner)
				if defect != "forward-absent" && defect != "owner-width" && defect != "owner-height" {
					forward := eisChain(hash, [32]byte{0x77}, 9)
					switch defect {
					case "forward-width":
						forward = forward[:103]
					case "forward-hash":
						forward[0] ^= 1
					case "forward-work":
						clear(forward[64:])
					}
					treeNativeSeed(t, f.s, 2, eisHeight(g, 9), forward)
				}
				last := uint8(0)
				result, token, failure, err := eicAttached(t, f, pair, func(row EntryInventoryRowV1) error {
					last = row.Source
					return nil
				})
				eicHeaderNext(t, f, result, false)
				result.tuple(t, 1, 1, -1)
				eiInput(t, result.err)
				artifact, height, key := uint8(4), uint64(9), eisHeight(g, 9)
				if defect == "owner-width" || defect == "owner-height" {
					artifact, height, key = 5, 0, eisOwner(g, hash)
				}
				eissFailure(t, failure, 28, artifact, role, 1, 4, g, height, hash, key, nil, nil)
				eicHeaderFlag(t, failure, false)
				if err != nil || token.scope.completed || last != 19 || reservationLive(f.o) != 0 {
					t.Fatal("raw absent header or reverse displaced the earlier active ownership inconsistency")
				}
				tsRead(t, f.s, TreeSchemaV1DBIs()[0], []byte{2}, eiEncoded(t, f.old))
				tsFollowing(t, f.s, f.o)
			})
		}
	}
}

type eicHeaderAttempt struct {
	result   tsResult
	token    EntryInventoryV1
	failure  *EntryInventoryFailureV1
	visitErr error
	last     [3]uint64
	native   fixtureLargeEvidence
	probe    SelectedDamageEvidence
}

func eicHeaderRun(t *testing.T, f *eisFixture, pair TreePairV1, mode uint32, rank uint8, key []byte, visit func(EntryInventoryRowV1) error) eicHeaderAttempt {
	t.Helper()
	var a eicHeaderAttempt
	run := func() {
		a.result, a.token, a.failure, a.visitErr = eicAttached(t, f, pair, func(row EntryInventoryRowV1) error {
			a.last = [3]uint64{uint64(row.Source), row.Generation, uint64(row.Projection)}
			if visit != nil {
				return visit(row)
			}
			return nil
		})
	}
	probe, err := FixtureSelectedDamage(f.s, f.o, SelectedDamageProbeOnly, 0, []byte{2}, func() {
		if mode == 0 {
			run()
			return
		}
		var faultErr error
		a.native, faultErr = fixtureLargeFault(f.s, mode, rank, key, run)
		mustEnvironment(t, faultErr)
	})
	eicHeaderNext(t, f, a.result, mode != 0)
	mustEnvironment(t, err)
	a.probe = probe
	return a
}

func eicHeaderNext(t *testing.T, f *eisFixture, result tsResult, terminal bool) {
	t.Helper()
	calls := 0
	if !terminal {
		mustEnvironment(t, f.s.View(func(*Reader) error { calls++; return nil }))
		if calls != 1 || f.s.state != storeOPEN {
			t.Fatal("next View did not use the still-open Store")
		}
		return
	}
	mustEnvironment(t, f.o.WithOperation(TreeOperation, func(account *OperationAccount) error {
		next := tsInvoke(f.s, account, func(*Reader) (TreeOperationV1, error) { calls++; return tsPair(9), nil })
		next.tuple(t, 1, 1, -1)
		if calls != 0 || any(next.err) != any(result.err) || f.s.state != storeCLOSED {
			t.Fatal("next UpdateTreeV1 changed the terminal error or invoked its callback")
		}
		return nil
	}))
}

func eicHeaderFrontier(t *testing.T, f *eisFixture, a eicHeaderAttempt, mode, gets uint32, last [3]uint64) {
	t.Helper()
	a.result.tuple(t, 1, 1, -1)
	writes, aborts := uint64(0), a.native.aborts
	if mode == 34 {
		writes = 1
	}
	if mode == 0 {
		aborts = uint32(a.probe.OldAborts)
		eiInput(t, a.result.err)
	}
	s := a.token.scope
	if a.last != last || a.native.gets != gets || aborts != 1 || a.probe.BeginWrite != writes || a.probe.Commits != 0 || a.native.commits != 0 {
		t.Fatalf("visitor/native frontier last%v/get%d/abort%d/write%d/commit%d", a.last, a.native.gets, aborts, a.probe.BeginWrite, a.probe.Commits)
	}
	if s.completed != (mode == 34) || !s.retired || s.stream != nil || s.access.active || s.access.reader != nil || reservationLive(f.o) != 0 {
		t.Fatal("stopped update kept a source, reservation or unexpected completion")
	}
	store := f.s
	if mode != 0 {
		store = tsReopen(t, store, f.path)
	}
	tsRead(t, store, TreeSchemaV1DBIs()[0], []byte{2}, eiEncoded(t, f.old))
}

func eicHeaderFlag(t *testing.T, failure *EntryInventoryFailureV1, want bool) {
	t.Helper()
	if failure.Prefix != nil {
		t.Fatal("point failure retained a prefix")
	}
	if failure.ProjectedHeaderCanonical != want {
		t.Fatalf("projected header owner = %v, want %v", failure.ProjectedHeaderCanonical, want)
	}
}

func eicHeaderSeed(t *testing.T, f *eisFixture, hash, parent [32]byte, generations ...uint64) {
	t.Helper()
	for _, g := range generations {
		treeNativeSeed(t, f.s, 2, eisHeight(g, 9), eisChain(hash, parent, 9))
		treeNativeSeed(t, f.s, 7, eisOwner(g, hash), CanonicalOwnerValue(9))
	}
}

func eicHeaderOld(t *testing.T, height uint64, branch byte, generations ...uint64) (*eisFixture, TreePairV1, [32]byte) {
	t.Helper()
	spans := make([]CleanupSpanV1, len(generations))
	for i, g := range generations {
		spans[i] = CleanupSpanV1{Kind: 1, GenerationID: g}
	}
	f := eisNew(t, height, 1, spans, branch)
	pair := eisCapture(t, f, 1, 1, false, false)
	header := eisHeader(0, [32]byte{}, 1)
	x := sha3.Sum256(header)
	if branch != 1 {
		treeNativeSeed(t, f.s, 3, x[:], header)
	}
	eicHeaderSeed(t, f, x, [32]byte{}, generations...)
	return f, pair, x
}

func eicProjectedHeaderOwnership(t *testing.T) {
	t.Run("Direct", eicProjectedDirect)
	t.Run("Prior", eicProjectedPrior)
	t.Run("Captured", eicProjectedCaptured)
	t.Run("FollowingRequest", eicProjectedFollowing)
	t.Run("ReadAt", eicProjectedReadAt)
}

func eicProjectedDirect(t *testing.T) {
	for _, tc := range []struct {
		name      string
		branch    byte
		mode      uint32
		canonical bool
	}{{"canonical", 1, 28, true}, {"disposable", 2, 28, false}, {"candidate", 1, 34, true}} {
		t.Run(tc.name, func(t *testing.T) {
			f, pair, x := eicHeaderOld(t, 3, tc.branch, 5)
			a := eicHeaderRun(t, f, pair, tc.mode, 3, x[:], nil)
			failure, raw, op, last := a.failure, a.visitErr, operationGet, [3]uint64{19, 5, 0}
			if tc.mode == 34 {
				if failure != nil || raw != nil {
					t.Fatal("public Visit failed before candidate equality")
				}
				failure, raw, op, last = a.token.scope.failure, a.result.err, operationUpdate, [3]uint64{24, 5, 0}
			}
			eicHeaderFrontier(t, f, a, tc.mode, 1, last)
			eicHeaderPoint(t, failure, x, raw, a.result.err, op, tc.canonical)
		})
	}
}

func eicHeaderPoint(t *testing.T, failure *EntryInventoryFailureV1, x [32]byte, raw, resultErr error, op engineOperation, canonical bool) {
	t.Helper()
	eissFailure(t, failure, 20, 6, 0, 1, 1, 5, 9, x, x[:], nil, raw)
	eicHeaderCause(t, raw, resultErr, op)
	eicHeaderFlag(t, failure, canonical)
}

func eicHeaderCause(t *testing.T, raw, resultErr error, op engineOperation) {
	t.Helper()
	treeNativeError(t, raw, op, "IO", 5, "error 5", nil)
	if any(resultErr) != any(raw) {
		t.Fatal("UpdateTreeV1 replaced the native error")
	}
}

func eicProjectedPrior(t *testing.T) {
	for _, tc := range []struct {
		name          string
		height        uint64
		branch        byte
		mode, gets    uint32
		canonical     bool
		last          [3]uint64
		dependentRank uint8
		dependentGets uint64
	}{
		{"disposable", 3, 2, 1, 2, false, [3]uint64{19, 7, 0}, 0, 0},
		{"unowed-undo", 1440, 1, 30, 3, true, [3]uint64{17, 7, 3}, 5, 1441},
		{"unowed-body", 15120, 1, 30, 3, true, [3]uint64{17, 7, 3}, 4, 15122},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, pair, x := eicHeaderOld(t, tc.height, tc.branch, 5, 7)
			a := eicHeaderRun(t, f, pair, tc.mode, 3, x[:], func(row EntryInventoryRowV1) error {
				if row.Generation == 7 && (row.Source >= 20 && row.Source <= 22 || row.Source == 17 && !tc.canonical) {
					t.Fatal("prior header refusal allowed a later row")
				}
				return nil
			})
			eicHeaderFrontier(t, f, a, tc.mode, tc.gets, tc.last)
			if tc.canonical && a.probe.OldGets[7] != 11 {
				t.Fatalf("rank-7 OLD point requests = %d, want 11", a.probe.OldGets[7])
			}
			if got := a.probe.OldGets[tc.dependentRank]; tc.canonical && got != tc.dependentGets {
				t.Fatalf("rank-%d OLD point requests = %d, want %d", tc.dependentRank, got, tc.dependentGets)
			}
			eicHeaderPoint(t, a.failure, x, a.visitErr, a.result.err, operationGet, tc.canonical)
		})
	}
}

func eicProjectedCaptured(t *testing.T) {
	for _, count := range []int{1, 2} {
		t.Run(fmt.Sprintf("count%d", count), func(t *testing.T) {
			f := eisNew(t, 3, 1, []CleanupSpanV1{{Kind: 1, GenerationID: 5}})
			pair := eisCapture(t, f, 1, count, false, false)
			parent := f.hashes[2]
			x := sha3.Sum256(eisHeader(3, parent, 9))
			eicHeaderSeed(t, f, x, parent, 5)
			a := eicHeaderRun(t, f, pair, 1, 3, x[:], nil)
			eicHeaderFrontier(t, f, a, 1, 2, [3]uint64{19, 5, 0})
			eicHeaderPoint(t, a.failure, x, a.visitErr, a.result.err, operationGet, false)
		})
	}
}

func eicProjectedFollowing(t *testing.T) {
	for _, laterOwner := range []bool{false, true} {
		t.Run(fmt.Sprintf("lag-owner%v", laterOwner), func(t *testing.T) {
			f, pair, x := eicHeaderOld(t, 1440, 1, 5)
			rank, source, artifact, role, g, h, key := uint8(5), uint8(22), uint8(8), uint8(0), uint64(5), uint64(9), UndoManifestKey(x)
			if laterOwner {
				rank, source, artifact, role, g, h, key = 7, 28, 5, 2, 13, 0, eisOwner(13, x)
			}
			a := eicHeaderRun(t, f, pair, 28, rank, key, nil)
			eicHeaderFrontier(t, f, a, 28, 1, [3]uint64{17, 5, 3})
			eissFailure(t, a.failure, source, artifact, role, 1, 1, g, h, x, key, nil, a.visitErr)
			eicHeaderCause(t, a.visitErr, a.result.err, operationGet)
			eicHeaderFlag(t, a.failure, false)
		})
	}
}

func eicProjectedReadAt(t *testing.T) {
	for _, wrap := range []bool{false, true} {
		t.Run(fmt.Sprintf("wrap%v", wrap), func(t *testing.T) {
			f, pair, x := eicHeaderOld(t, 3, 2, 5)
			var saved EntryInventoryRowV1
			var frame *EntryInventoryFailureV1
			var physical, wrapped error
			a := eicHeaderRun(t, f, pair, 1, 3, x[:], func(row EntryInventoryRowV1) error {
				if row.Source != 20 {
					return nil
				}
				frame = row.access.reader.entry.inventory.failure
				row.Source, row.Artifact, row.Role, row.Generation, row.Height = 27, 8, 2, 11, 0
				row.Hash, row.Key = [32]byte{}, []byte{9}
				saved = row
				n, readErr := row.ReadAt(make([]byte, 1), 0)
				if n != 0 {
					t.Fatal("faulted ReadAt returned bytes")
				}
				physical = readErr
				if wrap {
					wrapped = fmt.Errorf("header read: %w", physical)
					return wrapped
				}
				return nil
			})
			eicHeaderFrontier(t, f, a, 1, 2, [3]uint64{20, 5, 0})
			eiRowInput(t, saved, "ENTRY inventory row is not active")
			eissFailure(t, a.failure, 20, 6, 0, 3, 1, 5, 9, x, x[:], nil, physical)
			treeNativeError(t, physical, "get", "IO", 5, "error 5", nil)
			eicHeaderFlag(t, a.failure, false)
			want := physical
			if wrap {
				want = wrapped
			}
			if !wrap && any(a.result.err) != any(physical) {
				t.Fatal("UpdateTreeV1 replaced the ignored ReadAt cause")
			}
			if a.failure != frame || any(a.visitErr) != any(want) || !errors.Is(a.result.err, want) {
				t.Fatal("expired ReadAt lost the original frame or callback error")
			}
		})
	}
}

// eicProjectionResult checks Invalid versus Unverifiable; see entryWalkV1.indexV1.
func eicProjectionResult(t *testing.T) {
	for _, name := range []string{
		"canonical-healthy", "canonical-absent", "canonical-malformed", "canonical-wrong-header-hash",
		"canonical-parent-conflict", "canonical-and-obsolete-wrong-parent", "canonical-header-io", "candidate-after-invalid",
	} {
		t.Run(name, func(t *testing.T) { eicCanonicalProjectionCase(t, name) })
	}
	eicCapturedProjection(t)
	t.Run("canonical-absent-with-captured-literal", eicCanonicalWithLiteral)
	for _, reverse := range []string{"missing-reverse", "short-reverse", "wrong-reverse"} {
		t.Run(reverse, func(t *testing.T) {
			f := eisNew(t, 3, 1, []CleanupSpanV1{{Kind: 1, GenerationID: 5}})
			pair := eisCapture(t, f, 1, 1, false, false)
			header := eisHeader(9, [32]byte{0x77}, 0x64)
			hash := sha3.Sum256(header)
			treeNativeSeed(t, f.s, 2, eisHeight(5, 9), eisChain(hash, [32]byte(header[4:36]), 9))
			treeNativeSeed(t, f.s, 3, hash[:], header)
			if reverse != "missing-reverse" {
				owner := CanonicalOwnerValue(10)
				if reverse == "short-reverse" {
					owner = CanonicalOwnerValue(9)[:7]
				}
				treeNativeSeed(t, f.s, 7, eisOwner(5, hash), owner)
			}
			var result tsResult
			var token EntryInventoryV1
			var failure *EntryInventoryFailureV1
			var visitErr error
			last := uint8(0)
			evidence, err := FixtureSelectedDamage(f.s, f.o, SelectedDamageProbeOnly, 0, []byte{2}, func() {
				result, token, failure, visitErr = eicInvoke(t, f, pair, func(row EntryInventoryRowV1) error {
					last = row.Source
					return nil
				})
			})
			mustEnvironment(t, err)
			result.tuple(t, 1, 1, -1)
			eiInput(t, result.err)
			eissFailure(t, failure, 17, 5, 0, 1, 3, 5, 9, hash, eisOwner(5, hash), nil, nil)
			if visitErr != nil || token.scope.completed || last != 19 || evidence.BeginWrite != 0 || evidence.Commits != 0 || f.s.state != storeOPEN {
				t.Fatal("valid own header with unproven raw reverse became absent ownership or a completed token")
			}
			tsFollowing(t, f.s, f.o)
		})
	}
	for _, defect := range []string{"absent", "width147", "hash", "parent"} {
		t.Run(defect, func(t *testing.T) {
			f := eisNew(t, 3, 1, []CleanupSpanV1{{Kind: 1, GenerationID: 5}})
			pair := eisCapture(t, f, 1, 1, false, false)
			header := eisHeader(9, [32]byte{0x77}, 0x63)
			hash, parent := sha3.Sum256(header), [32]byte(header[4:36])
			if defect == "parent" {
				parent[0] ^= 1
			}
			treeNativeSeed(t, f.s, 2, eisHeight(5, 9), eisChain(hash, parent, 9))
			if defect != "absent" {
				if defect == "width147" {
					header = header[:147]
				}
				if defect == "hash" {
					header[147] ^= 1
				}
				treeNativeSeed(t, f.s, 3, hash[:], header)
			}
			seen := 0
			var result tsResult
			var failure *EntryInventoryFailureV1
			var visitErr error
			// The existing point fault is an actual non-access sentinel. Its
			// commit transport still runs, so NEW retains its ordinary capacity cause.
			evidence, err := fixtureLargeFault(f.s, 28, 7, eisOwner(5, hash), func() {
				result, _, failure, visitErr = eicInvoke(t, f, pair, func(row EntryInventoryRowV1) error {
					if row.Source == 17 {
						seen++
						if row.Projection != 1 || row.Height != 0 || row.Hash != ([32]byte{}) {
							t.Fatal("invalid own header supplied a dependent identity")
						}
					}
					if row.Source == 20 || row.Source == 21 || row.Source == 22 {
						t.Fatal("Invalid own projection reached a dependent source")
					}
					return nil
				})
			})
			mustEnvironment(t, err)
			result.tuple(t, 2, 3, -1)
			_ = tipCommit(t, result.err, 2, nil)
			if failure != nil || visitErr != nil || seen != 1 || evidence.gets != 0 || evidence.commits != 1 {
				t.Fatalf("invalid header queried raw reverse or changed its outcome %+v/%+v/%v", evidence, failure, visitErr)
			}
			tsConsumed(t, f.s, f.o, 2, result.err)
		})
	}
}

func eicCanonicalProjectionCase(t *testing.T, name string) {
	t.Helper()
	f, pair, x := eicHeaderOld(t, 3, 1, 5)
	root := tsRootKey(5)
	treeNativeSeed(t, f.s, 0, root, []byte{0x35})
	wrong := [32]byte{1}
	obsolete := wrong
	if name == "canonical-parent-conflict" {
		obsolete = [32]byte{}
	}
	eicHeaderSeed(t, f, x, obsolete, 5)
	switch name {
	case "canonical-healthy", "candidate-after-invalid":
		trace := eicProjectionTrace{hash: x, forward: eisChain(x, obsolete, 9), projection: 1}
		visit := func(row EntryInventoryRowV1) error { return trace.visit(t, row) }
		if name == "candidate-after-invalid" {
			a := eicHeaderRun(t, f, pair, 34, 0, root, visit)
			trace.completed(t, a, []byte{17, 18, 24})
			failure := a.token.scope.failure
			eissFailure(t, failure, 24, 11, 0, 1, 1, 5, 0, [32]byte{}, root, nil, a.result.err)
			eicHeaderFlag(t, failure, false)
			eicHeaderCause(t, failure.SourceError, a.result.err, operationUpdate)
			eicHeaderFrontier(t, f, a, 34, 1, [3]uint64{24, 5, 0})
			return
		}
		a := eicHeaderRun(t, f, pair, 0, 0, nil, visit)
		trace.completed(t, a, []byte{17, 18, 24})
		eicProjectionCommit(t, f, a, 3)
		return
	case "canonical-header-io":
		a := eicHeaderRun(t, f, pair, 28, 3, x[:], nil)
		eicHeaderPoint(t, a.failure, x, a.visitErr, a.result.err, operationGet, true)
		eicHeaderFrontier(t, f, a, 28, 1, [3]uint64{19, 5, 0})
		return
	case "canonical-absent":
		mustEnvironment(t, fixtureDeletePrefixRow(f.s, TreeSchemaV1DBIs()[3], x[:]))
	case "canonical-malformed":
		treeNativeSeed(t, f.s, 3, x[:], f.headers[0][:147])
	case "canonical-wrong-header-hash":
		header := bytes.Clone(f.headers[0])
		header[147] ^= 1
		treeNativeSeed(t, f.s, 3, x[:], header)
	case "canonical-parent-conflict", "canonical-and-obsolete-wrong-parent":
		treeNativeSeed(t, f.s, 2, eisHeight(11, 0), eisChain(x, wrong, 0))
	default:
		t.Fatalf("unknown header damage %s", name)
	}
	eicProjectionRequired(t, f, pair, x)
}

func eicCanonicalWithLiteral(t *testing.T) {
	f := eisNew(t, 3, 1, []CleanupSpanV1{{Kind: 1, GenerationID: 5}})
	pair := eisCapture(t, f, 1, 1, false, true)
	parent := f.hashes[2]
	header := eisHeader(3, parent, 9)
	x := sha3.Sum256(header)
	mustEnvironment(t, fixtureDeletePrefixRow(f.s, TreeSchemaV1DBIs()[3], x[:]))
	pair.Mutations = append(pair.Mutations[:1:1], eisMutation(3, x[:], header), pair.Mutations[1])
	treeNativeSeed(t, f.s, 7, eisOwner(11, x), CanonicalOwnerValue(1))
	treeNativeSeed(t, f.s, 2, eisHeight(11, 1), eisChain(x, parent, 1))
	treeNativeSeed(t, f.s, 5, UndoManifestKey(x), UndoManifestValue(1, [16]byte{}, 0, 0))
	parent[0] ^= 1
	eicHeaderSeed(t, f, x, parent, 5)
	eicProjectionRequired(t, f, pair, x)
}

func eicProjectionRequired(t *testing.T, f *eisFixture, pair TreePairV1, x [32]byte) {
	t.Helper()
	var last EntryInventoryRowV1
	a := eicHeaderRun(t, f, pair, 0, 0, nil, func(row EntryInventoryRowV1) error { last = row; return nil })
	eissFailure(t, a.failure, 20, 6, 0, 1, 4, 5, 9, x, x[:], nil, nil)
	eicHeaderFlag(t, a.failure, true)
	if a.visitErr != nil || a.probe.OldGets[7] != 1 || a.probe.OldGets[4] != 5 || a.probe.OldGets[5] != 4 {
		t.Fatalf("positive header stop reached reverse or dependents, rank counts %v, Visit %v", a.probe.OldGets, a.visitErr)
	}
	eicHeaderFrontier(t, f, a, 0, 0, [3]uint64{19, 5, 0})
	eiRowInput(t, last, "ENTRY inventory row is not active")
}

func eicCapturedProjection(t *testing.T) {
	for _, tc := range []struct {
		name         string
		count        int
		projection   uint8
		oldOwnerGets uint64
	}{
		{"captured-parent", 1, 1, 6},
		{"captured-stored-parent", 2, 1, 6},
		{"captured-stored-parent-match", 2, 3, 21},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := eisNew(t, 3, 1, []CleanupSpanV1{{Kind: 1, GenerationID: 5}})
			pair := eisCapture(t, f, 1, tc.count, false, false)
			parent := f.hashes[2]
			x := sha3.Sum256(eisHeader(3, parent, 9))
			if tc.projection == 1 {
				parent[0] ^= 1
			}
			eicHeaderSeed(t, f, x, parent, 5)
			trace := eicProjectionTrace{hash: x, forward: eisChain(x, parent, 9), projection: tc.projection}
			a := eicHeaderRun(t, f, pair, 0, 0, nil, func(row EntryInventoryRowV1) error { return trace.visit(t, row) })
			trace.completed(t, a, []byte{11, 12, 13, 17, 18, 24})
			eicProjectionCommit(t, f, a, tc.oldOwnerGets)
		})
	}
}

type eicProjectionTrace struct {
	hash       [32]byte
	forward    []byte
	projection uint8
	sources    []byte
}

func (p *eicProjectionTrace) visit(t *testing.T, row EntryInventoryRowV1) error {
	t.Helper()
	if all(row.Generation == 21, row.Height == 3, row.Hash == p.hash) {
		p.capture(t, row)
	}
	if row.Generation != 5 {
		return nil
	}
	switch row.Source {
	case 17:
		p.readForward(t, row)
	case 18:
		want := EntryInventoryRowV1{Source: 18, Artifact: 5, Generation: 5, Key: eisOwner(5, p.hash), Present: true, Length: 8}
		eicProjectionRow(t, row, want)
		p.sources = append(p.sources, 18)
	case 20, 21, 22:
		if !all(row.Source == 22, p.projection == 3) {
			t.Fatalf("unexpected dependent source %+v", row)
		}
	case 24:
		p.sources = append(p.sources, 24)
	}
	return nil
}

func (p *eicProjectionTrace) readForward(t *testing.T, row EntryInventoryRowV1) {
	t.Helper()
	want := EntryInventoryRowV1{Source: 17, Artifact: 4, Projection: p.projection, Generation: 5, Key: eisHeight(5, 9), Present: true, Length: 104}
	if p.projection == 3 {
		want.Height, want.Hash = 9, p.hash
	}
	eicProjectionRow(t, row, want)
	var value [104]byte
	n, err := row.ReadAt(value[:], 0)
	if n != len(value) || err != nil || !bytes.Equal(value[:], p.forward) {
		t.Fatalf("forward ReadAt = %d/%v/%x, want 104/nil/%x", n, err, value, p.forward)
	}
	p.sources = append(p.sources, 17)
}

func (p *eicProjectionTrace) capture(t *testing.T, row EntryInventoryRowV1) {
	t.Helper()
	want := EntryInventoryRowV1{Source: row.Source, Artifact: 6, Generation: 21, Height: 3, Hash: p.hash, Key: p.hash[:], Present: true, Length: 148}
	switch row.Source {
	case 12:
		want.Artifact = 7
	case 13:
		want.Artifact, want.Key, want.Length = 9, eisHeight(21, 3), 104
	}
	eicProjectionRow(t, row, want)
	p.sources = append(p.sources, row.Source)
}

func eicProjectionRow(t *testing.T, row, want EntryInventoryRowV1) {
	t.Helper()
	if !all(row.Source == want.Source, row.Artifact == want.Artifact, row.Role == want.Role, row.Projection == want.Projection,
		row.Generation == want.Generation, row.Height == want.Height, row.Hash == want.Hash,
		row.Count == want.Count, row.IndexCount == want.IndexCount, row.Node == want.Node,
		bytes.Equal(row.Key, want.Key), row.Present == want.Present, row.Length == want.Length) {
		t.Fatalf("projection row %+v, want %+v", row, want)
	}
}

func (p *eicProjectionTrace) completed(t *testing.T, a eicHeaderAttempt, sources []byte) {
	t.Helper()
	if a.last != ([3]uint64{24, 5, 0}) || a.failure != nil || a.visitErr != nil || !bytes.Equal(p.sources, sources) {
		t.Fatalf("public projection did not finish: last%v failure%+v error%v sources%v, want sources%v", a.last, a.failure, a.visitErr, p.sources, sources)
	}
}

func eicProjectionCommit(t *testing.T, f *eisFixture, a eicHeaderAttempt, oldOwnerGets uint64) {
	t.Helper()
	a.result.tuple(t, 2, 3, -1)
	mustEnvironment(t, a.result.err)
	s := a.token.scope
	if a.probe.Commits != 1 || !s.completed || !s.retired || s.stream != nil || s.access.active || s.access.reader != nil || reservationLive(f.o) != 0 {
		t.Fatalf("completed projection did not commit or retire: commits%d hold%d", a.probe.Commits, reservationLive(f.o))
	}
	if got := a.probe.OldGets[7]; got != oldOwnerGets {
		t.Fatalf("rank-7 OLD point requests = %d, want %d", got, oldOwnerGets)
	}
}

// eicPriorOrphan prevents orphan reverse rows from gaining prior-owner authority.
func eicPriorOrphan(t *testing.T) {
	f := eisNew(t, 3, 1, []CleanupSpanV1{{Kind: 1, GenerationID: 5}, {Kind: 1, GenerationID: 7}})
	pair := eisCapture(t, f, 1, 1, false, false)
	header := eisHeader(9, [32]byte{0x77}, 0x65)
	hash := sha3.Sum256(header)
	eisSeed(t, f, []Mutation{
		eisMutation(2, eisHeight(7, 9), eisChain(hash, [32]byte(header[4:36]), 9)),
		eisMutation(3, hash[:], header), eisMutation(4, hash[:], header),
		eisMutation(5, UndoManifestKey(hash), UndoManifestValue(9, [16]byte{}, 1, 2)),
		eisMutation(7, eisOwner(7, hash), CanonicalOwnerValue(9)),
	})
	// This is the actual raw disposable namespace writer. The ordinary Pair
	// owner correctly refuses an unpaired forward/reverse mutation.
	treeNativeSeed(t, f.s, 7, eisOwner(5, hash), CanonicalOwnerValue(9))
	for i := range 2 {
		key := make([]byte, 77)
		copy(key[:32], hash[:])
		key[32] = 1
		binary.BigEndian.PutUint32(key[37:41], uint32(i))
		key[41] = byte(0x81 + i)
		treeNativeSeed(t, f.s, 5, key, tdFormed(tdFrame(7, 0, nil), 9, 0))
	}
	counts := [25]int{}
	result, _, failure, err := eicInvoke(t, f, pair, func(row EntryInventoryRowV1) error {
		counts[row.Source]++
		if row.Source >= 20 && row.Source <= 22 {
			if row.Generation != 7 || row.Height != 9 || row.Hash != hash {
				t.Fatal("orphan derived row displaced the complete later own proof")
			}
		}
		return nil
	})
	result.tuple(t, 2, 3, -1)
	mustEnvironment(t, result.err)
	if failure != nil || err != nil || counts[17] != 1 || counts[18] != 2 || counts[20] != 1 || counts[21] != 1 || counts[22] != 3 {
		t.Fatalf("earlier orphan derived owner gained authority or escaped raw enumeration: %v/%+v/%v", counts, failure, err)
	}
}

// eicPassRetirement observes source retirement at entryInventoryStateV1.equalV1 return.
func eicPassRetirement(t *testing.T) {
	eicOwnedBacking(t, func(s *entryInventoryStateV1, plan *treePlanV1, r *Reader) {
		equal, err := s.equalV1(r.txn, plan)
		if err != nil || !equal || s.failed {
			t.Fatalf("actual residual pass over live ORIGINAL OLD failed: %v/%v", equal, err)
		}
		// Observe the actual helper return before the sentinel's outer cleanup
		// could clear these same cells and conceal an omitted pass retirement.
		if s.stream != nil || s.access.active || s.access.reader != nil || s.access.key != nil || s.access.image != (updateImage{}) || !reflect.ValueOf(s.row).IsZero() {
			t.Fatal("private equalV1 returned with live sources before its caller could abort a snapshot")
		}
		if !r.getMu.TryLock() {
			t.Fatal("private equality retained the initial-reader mutex")
		}
		r.getMu.Unlock()
	})
}
