//go:build rubin_mdbx_fixture && cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

type fgWorld struct {
	*btWorld
	database     [32]byte
	current, lag uint64
	raw          []byte
	genesis      PublishedGenesisContextV1
}

func fgNew(t *testing.T, database [32]byte, current, lag uint64) *fgWorld {
	t.Helper()
	base := &btWorld{path: filepath.Join(t.TempDir(), "first-genesis"), cfg: mdbx.ConfigV1{Lower: 1 << 20, Now: 2 << 20, Upper: 256 << 20, Growth: 1 << 20, Shrink: 2 << 20, PageSize: 4096, MaxReaders: 492}}
	var err error
	base.s, err = mdbx.CreateTreeV1(base.path, base.cfg, database)
	logicalMDBXAssert(t, err == nil, "create first genesis Store: %v", err)
	base.owner, err = mdbx.NewOperationReservationOwner(805306368)
	logicalMDBXAssert(t, err == nil, "first genesis owner: %v", err)
	t.Cleanup(func() { _ = base.s.Close() })
	w := &fgWorld{btWorld: base, database: database, current: current, lag: lag}
	w.raw = initial148BlockGenesis(t)
	w.genesis = fgContext(t, bytes.Clone(w.raw))
	a := mdbx.TreeAuthorityV1{Authority: mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: 1, ActiveGenerationID: current, NextGenerationID: max(current, lag) + 1, Phase: 1, Lifecycle: 1}, LagGenerationID: lag}
	w.seedAuthority(t, a)
	for _, generation := range []uint64{current, lag} {
		w.seed(t, 0, btMeta(0x10, generation), mdbx.LogicalCounterValue(0, 0))
		w.seedBinding(t, generation, w.emptyBinding())
	}
	return w
}

func (w *fgWorld) seed(t *testing.T, rank uint8, key, value []byte) {
	t.Helper()
	key, value = bytes.Clone(key), bytes.Clone(value)
	var err error
	if value == nil {
		err = mdbx.FixtureStartupDeleteRow(w.s, rank, key)
	} else {
		err = mdbx.FixtureSeedRawRow(w.s, rank, key, value)
	}
	logicalMDBXAssert(t, err == nil, "seed rank%d key%x: %v", rank, key, err)
}

func (w *fgWorld) emptyBinding() mdbx.RootBindingV1 {
	return mdbx.RootBindingV1{
		DatabaseID: w.database, CommitmentVersion: 1, ChainID: w.genesis.ChainID, GenesisHash: w.genesis.GenesisHash,
		RootDigest: sha3.Sum256([]byte("RUBIN_UTXO_TREE_V1\x00")), Assurance: mdbx.TreeAssuranceV1{Kind: 1},
	}
}

func (w *fgWorld) seedBinding(t *testing.T, g uint64, root mdbx.RootBindingV1) {
	t.Helper()
	raw, err := root.Encode()
	logicalMDBXAssert(t, err == nil, "binding encode: %v", err)
	w.seed(t, 0, btMeta(0x11, g), raw)
}

func (w *fgWorld) seedAuthority(t *testing.T, a mdbx.TreeAuthorityV1) {
	t.Helper()
	raw, err := a.Encode()
	logicalMDBXAssert(t, err == nil, "authority encode: %v", err)
	w.seed(t, 0, []byte{2}, raw)
}

func (w *fgWorld) call() Initial148FirstGenesisOutcomeV1 {
	return w.context(w.database, w.current)
}

func (w *fgWorld) context(database [32]byte, generation uint64) Initial148FirstGenesisOutcomeV1 {
	return ConnectPublishedInitial148GenesisMDBX(w.s, w.owner, w.raw, w.genesis.Published, w.genesis.ChainID, w.genesis.GenesisHash, database, generation)
}

func (w *fgWorld) reopen(t *testing.T) {
	t.Helper()
	_ = w.s.Close()
	var err error
	w.s, err = mdbx.OpenTreeV1(w.path, w.cfg, w.database)
	logicalMDBXAssert(t, err == nil, "first genesis reopen: %v", err)
}

func (w *fgWorld) outpoint(t *testing.T) Outpoint {
	t.Helper()
	parsed, err := ParseInitial148BlockBytes(w.raw)
	logicalMDBXAssert(t, err == nil && len(parsed.Txids) == 1, "first genesis outpoint: %v", err)
	return Outpoint{Txid: parsed.Txids[0]}
}

func (w *fgWorld) leafKey(t *testing.T) []byte {
	t.Helper()
	op := w.outpoint(t)
	var routing [36]byte
	copy(routing[:], op.Txid[:])
	key, err := mdbx.TreeNodeKey(w.current, mdbx.TreeNodeIDV1{Kind: 1, RoutingKey: routing, Depth: 288})
	logicalMDBXAssert(t, err == nil, "first genesis leaf key: %v", err)
	return key
}

// image covers every finite reachable write target and every DBI count of a
// healthy image. Damaged refusal images use complete physical byte snapshots.
func (w *fgWorld) image(t *testing.T) []mdbx.PrefixRow {
	t.Helper()
	inspection, err := w.s.Inspect()
	logicalMDBXAssert(t, err == nil, "first genesis inspect: %v", err)
	var counts []byte
	for _, dbi := range inspection.DBIs {
		counts = binary.BigEndian.AppendUint64(counts, dbi.Entries)
	}
	rows := []mdbx.PrefixRow{{Key: []byte{0xff}, Value: counts}}
	err = w.s.View(func(r *mdbx.Reader) error {
		for _, key := range [][]byte{{0}, {1}, {2}, {3}, btMeta(0x10, w.current), btMeta(0x10, w.lag), btMeta(0x11, w.current), btMeta(0x11, w.lag)} {
			if e := fgImageRow(r, &rows, 0, key); e != nil {
				return e
			}
		}
		canonical, _ := mdbx.HeightKey(w.current, 0)
		owner, _ := mdbx.CanonicalOwnerKey(w.current, w.genesis.GenesisHash)
		op := w.outpoint(t)
		for _, row := range []struct {
			rank int
			key  []byte
		}{{1, btUTXOKey(w.current, op)}, {1, btUTXOKey(w.current, Outpoint{Txid: op.Txid, Vout: 1})}, {2, canonical}, {3, w.genesis.GenesisHash[:]}, {5, mdbx.UndoManifestKey(w.genesis.GenesisHash)}, {7, owner}, {8, w.leafKey(t)}} {
			if e := fgImageRow(r, &rows, row.rank, row.key); e != nil {
				return e
			}
		}
		return fgImageRow(r, &rows, 4, w.genesis.GenesisHash[:])
	})
	logicalMDBXAssert(t, err == nil, "first genesis image: %v", err)
	return rows
}

func fgImageRow(r *mdbx.Reader, rows *[]mdbx.PrefixRow, rank int, key []byte) error {
	value, present, err := r.Get(mdbx.TreeSchemaV1DBIs()[rank], bytes.Clone(key))
	if err == nil && present {
		*rows = append(*rows, mdbx.PrefixRow{Key: append([]byte{byte(rank)}, key...), Value: bytes.Clone(value)})
	}
	return err
}

func fgSameImage(t *testing.T, before, after []mdbx.PrefixRow) {
	t.Helper()
	logicalMDBXAssert(t, reflect.DeepEqual(before, after), "first genesis changed OLD image:\nbefore %+v\nafter %+v", before, after)
}

func (w *fgWorld) applied(t *testing.T, before []mdbx.PrefixRow) {
	t.Helper()
	parsed, err := ParseInitial148BlockBytes(w.raw)
	logicalMDBXAssert(t, err == nil, "readback parse: %v", err)
	inspection, inspectErr := w.s.Inspect()
	logicalMDBXAssert(t, inspectErr == nil && len(inspection.DBIs) == 9, "readback DBIs: %v", inspectErr)
	counts := [9]uint64{8, 1, 1, 1, 1, 1, 0, 1, 1}
	for _, dbi := range inspection.DBIs {
		logicalMDBXAssert(t, dbi.Entries == counts[dbi.DBI.Rank], "readback rank%d entries %d", dbi.DBI.Rank, dbi.Entries)
	}
	w.read(t, 3, bytes.Clone(w.genesis.GenesisHash[:]), w.raw[:148])
	w.read(t, 4, bytes.Clone(w.genesis.GenesisHash[:]), w.raw)
	canonical, _ := mdbx.HeightKey(w.current, 0)
	owner, _ := mdbx.CanonicalOwnerKey(w.current, w.genesis.GenesisHash)
	w.read(t, 2, canonical, mdbx.ChainValue(w.genesis.GenesisHash, [32]byte{}, [40]byte{39: 1}))
	w.read(t, 7, owner, make([]byte, 8))
	w.read(t, 0, btMeta(0x10, w.current), mdbx.LogicalCounterValue(89, 1))
	w.read(t, 0, btMeta(0x10, w.lag), make([]byte, 16))
	w.read(t, 5, mdbx.UndoManifestKey(w.genesis.GenesisHash), mdbx.UndoManifestValue(0, [16]byte{}, 1, 0))
	op := Outpoint{Txid: parsed.Txids[0]}
	value := btValue(btFrame(parsed.Txs[0].Outputs[0].Value, parsed.Txs[0].Outputs[0].CovenantType, parsed.Txs[0].Outputs[0].CovenantData), 0, true)
	logicalMDBXAssert(t, len(value) == 53, "readback UTXO width %d", len(value))
	w.read(t, 1, btUTXOKey(w.current, op), value)
	w.read(t, 1, btUTXOKey(w.current, Outpoint{Txid: op.Txid, Vout: 1}), nil)
	root, rootErr := parseHex32("c53b167dd819e13c2442bde23729bfe6c09d899624ebaf7e98e0bb44466c694b")
	logicalMDBXAssert(t, rootErr == nil, "literal root: %v", rootErr)
	w.read(t, 8, w.leafKey(t), root[:])
	logicalMDBXAssert(t, w.s.View(func(r *mdbx.Reader) error {
		rawBinding, present, e := r.Get(mdbx.TreeSchemaV1DBIs()[0], btMeta(0x11, w.current))
		logicalMDBXAssert(t, e == nil && present && len(rawBinding) == 247, "CURRENT binding width: %d/%v", len(rawBinding), e)
		binding, present, e := r.ReadTreeRootBindingV1(w.current)
		logicalMDBXAssert(t, e == nil && present && binding.DatabaseID == w.database && binding.ChainID == w.genesis.ChainID && binding.GenesisHash == w.genesis.GenesisHash && binding.Endpoint == (mdbx.TreeEndpointV1{Kind: 1, BlockHash: w.genesis.GenesisHash, CumulativeChainwork: [40]byte{39: 1}}) && binding.CommitmentVersion == 1 && binding.RootDigest == root && binding.Top.Kind == 1 && binding.Top.Node != nil && binding.Top.Node.Kind == 1 && binding.Top.Node.Depth == 288 && binding.Assurance.Kind == 1 && binding.Assurance.Import == nil, "complete CURRENT binding: %+v / %v", binding, e)
		lag, present, e := r.ReadTreeRootBindingV1(w.lag)
		logicalMDBXAssert(t, e == nil && present && reflect.DeepEqual(lag, w.emptyBinding()), "LAG changed: %+v / %v", lag, e)
		return nil
	}) == nil, "readback bindings")
	for _, row := range before {
		if row.Key[0] == 0 && (len(row.Key) == 2 || bytes.Equal(row.Key[1:], btMeta(0x11, w.lag)) || bytes.Equal(row.Key[1:], btMeta(0x10, w.lag))) {
			w.read(t, 0, row.Key[1:], row.Value)
		}
	}
	btReservationsReleased(t, w.owner)
}

// G3/G4 cover the absent and both independently reused hash-global rows, and
// nondefault opening identity/generation. A second attempt must be a no-op.
func TestInitial148FirstGenesisCommitAndRepeat(t *testing.T) {
	for _, shape := range []string{"absent", "header", "body", "both", "nondefault"} {
		t.Run(shape, func(t *testing.T) {
			database, current, lag := [32]byte{7}, uint64(1), uint64(2)
			if shape == "nondefault" {
				database, current, lag = [32]byte{0xa5, 0x22}, 9, 10
			}
			w := fgNew(t, database, current, lag)
			if shape == "header" || shape == "both" {
				w.seed(t, 3, w.genesis.GenesisHash[:], w.raw[:148])
			}
			if shape == "body" || shape == "both" {
				w.seed(t, 4, w.genesis.GenesisHash[:], w.raw)
			}
			before := w.image(t)
			raw, published := bytes.Clone(w.raw), bytes.Clone(w.genesis.Published)
			q := map[string]uint64{"absent": 1451, "header": 1223, "body": 1073, "both": 845, "nondefault": 1451}[shape]
			fgPlanBoundV1(t, w, q)
			fgTuple(t, w.call(), "ACCEPTED", 2, 3)
			logicalMDBXAssert(t, bytes.Equal(raw, w.raw) && bytes.Equal(published, w.genesis.Published), "accepted call mutated input")
			w.applied(t, before)
			after := w.image(t)
			fgTuple(t, w.call(), "STALE_LOCAL_PLAN", 1, 1)
			fgSameImage(t, after, w.image(t))
			w.reopen(t)
			fgSameImage(t, after, w.image(t))
			fgTuple(t, w.call(), "STALE_LOCAL_PLAN", 1, 1)
			btReservationsReleased(t, w.owner)
		})
	}
}

// fgPlanBoundV1 observes the actual dormant builder's complete owned Pair
// footprint for each independent header/body presence combination.
func fgPlanBoundV1(t *testing.T, w *fgWorld, expectedQ uint64) {
	t.Helper()
	err := w.owner.WithOperation(mdbx.TreeOperation, func(a *mdbx.OperationAccount) error {
		input := initial148FirstGenesisInputV1(w.raw, w.genesis.Published, w.genesis.ChainID, w.genesis.GenesisHash, w.database, w.current)
		_, err := withInitial148CompleteBlockV1(a, input, func(validate func(*mdbx.Reader) (*initial148CompleteBlockResultV1, error)) error {
			return a.WithReservation(139146042, func() error {
				return w.s.View(func(r *mdbx.Reader) error {
					call := initial148FirstGenesisCallV1{input: input, account: a, validate: validate}
					op, err := call.planV1(r)
					if err != nil {
						return err
					}
					q := fgPairBytesV1(op.Pair)
					logicalMDBXAssert(t, q == expectedQ && icbHoldsExactlyV1(a, 155924450), "first-genesis Q/B+M: %d/%d", q, expectedQ)
					logicalMDBXAssert(t, 139146042+16778408+q+554+288544+131274 <= 156346273, "actual finite first-genesis writer bound")
					return nil
				})
			})
		})
		return err
	})
	logicalMDBXAssert(t, err == nil, "first-genesis bound builder: %v", err)
	btReservationsReleased(t, w.owner)
}

// fgPairBytesV1 counts the independently pinned 128/48-byte owned rows plus
// every distinct cloned key/literal, including fixed meta consultations.
func fgPairBytesV1(pair mdbx.TreePairV1) uint64 {
	var q uint64
	for _, m := range pair.Mutations {
		q += 128 + uint64(len(m.Key)+len(m.Literal))
	}
	for _, row := range pair.Consulted {
		q += 48 + uint64(len(row.Key))
	}
	return q
}

// G12 observes the real operation builder under W/B. Its validated and
// committing sources have equal immutable block identity/meta and final delta;
// the explicit kind/undo are the only semantic operation differences.
func TestInitial148FirstGenesisValidatedEffectEquality(t *testing.T) {
	for _, reuse := range []bool{false, true} {
		w := fgNew(t, [32]byte{7}, 1, 2)
		if reuse {
			w.seed(t, 4, w.genesis.GenesisHash[:], w.raw)
		}
		before := w.image(t)
		err := w.owner.WithOperation(mdbx.TreeOperation, func(a *mdbx.OperationAccount) error {
			input := initial148FirstGenesisInputV1(w.raw, w.genesis.Published, w.genesis.ChainID, w.genesis.GenesisHash, w.database, w.current)
			_, e := withInitial148CompleteBlockV1(a, input, func(validate func(*mdbx.Reader) (*initial148CompleteBlockResultV1, error)) error {
				return a.WithReservation(139146042, func() error {
					call := initial148FirstGenesisCallV1{input: input, account: a}
					var validated blockTreeEffectV1
					var transition *connectBlockInputViewResult
					call.validate = func(r *mdbx.Reader) (*initial148CompleteBlockResultV1, error) {
						got, e := validate(r)
						if got != nil {
							validated, transition = got.effect, got.transition
						}
						logicalMDBXAssert(t, icbHoldsExactlyV1(a, 155924450), "first-genesis retains exactly B+M after required/D")
						return got, e
					}
					truth, stage, index, e := w.s.UpdateTreeV1(a, func(r *mdbx.Reader) (mdbx.TreeOperationV1, error) {
						op, e := call.planV1(r)
						if e != nil {
							return op, e
						}
						fgPlanEquality(t, w, op, validated, transition, reuse)
						return op, nil
					})
					logicalMDBXAssert(t, e == nil && truth == 2 && stage == 3 && index == -1, "equality commit: %d/%d/%d/%v", truth, stage, index, e)
					return e
				})
			})
			return e
		})
		logicalMDBXAssert(t, err == nil, "equality enclosing W/B: %v", err)
		w.applied(t, before)
	}
}

func fgPlanEquality(t *testing.T, w *fgWorld, op mdbx.TreeOperationV1, validated blockTreeEffectV1, transition *connectBlockInputViewResult, reuse bool) {
	t.Helper()
	q := fgPairBytesV1(op.Pair)
	wantQ := uint64(1451)
	if reuse {
		wantQ = 1073
	}
	logicalMDBXAssert(t, len(w.raw) == 298 && q == wantQ && 139146042+16778408+q+554+288544+131274 <= 156346273, "actual first-genesis fallback bound Q=%d want=%d", q, wantQ)
	logicalMDBXAssert(t, len(op.Primitives) == 1 && op.Proof == nil && op.HeaderSlot == nil && op.Pair.ContextConsulted == nil && op.Pair.EntryInventory == nil, "first genesis added a non-owned domain")
	p := op.Primitives[0]
	logicalMDBXAssert(t, p.Kind == 4 && p.Undo == 1 && p.Direction == 1 && p.Generation == w.current && p.Height == 0 && p.Endpoint == (mdbx.TreeEndpointV1{Kind: 1, BlockHash: w.genesis.GenesisHash, CumulativeChainwork: [40]byte{39: 1}}), "committing primitive: %+v", p)
	v, c := *validated.Primitive.Coverage, *p.Coverage
	logicalMDBXAssert(t, validated.Primitive.Kind == 1 && validated.Primitive.Undo == 2 && v.DatabaseID == c.DatabaseID && v.Generation == c.Generation && v.Block == c.Block && v.Height == c.Height && v.HeaderBytes == c.HeaderBytes && v.BlockMeta == c.BlockMeta, "coverage identity/meta differs")
	logicalMDBXAssert(t, c.BlockMeta.TxCount == 1 && c.BlockMeta.EventCount == 1 && c.BlockMeta.Generated == ([16]byte{}), "frozen BEGIN differs: %+v", c.BlockMeta)
	logicalMDBXAssert(t, transition.alreadyGeneratedN1 == (Uint128{}) && transition.sumFees == (Uint128{}) && len(transition.createdUtxos) == 1, "validated final delta differs: %+v", transition)
	entry, present := transition.createdUtxos[w.outpoint(t)]
	wantEntry := UtxoEntry{Value: 100000000000000, CovenantType: 0, CovenantData: genesisMDBXHex("018448b91b88d1a6fbb65e872b72c381b2a9f3ce286a232f56309667f639dd7279"), CreatedByCoinbase: true}
	logicalMDBXAssert(t, present && reflect.DeepEqual(entry, wantEntry), "validated frozen CREATE differs: %+v", entry)
	if reuse {
		logicalMDBXAssert(t, c.BodyKind == 2 && c.CurrentBody == nil, "reused body payload: %+v", c)
	} else {
		logicalMDBXAssert(t, c.BodyKind == 1 && bytes.Equal(c.CurrentBody, w.raw), "new body payload")
	}
	fgPair(t, w, op.Pair, reuse)
}

func fgPair(t *testing.T, w *fgWorld, pair mdbx.TreePairV1, reuse bool) {
	t.Helper()
	wantMutations, wantConsulted := 4, 5
	if reuse {
		wantMutations, wantConsulted = 3, 6
	}
	logicalMDBXAssert(t, len(pair.Mutations) == wantMutations && len(pair.Consulted) == wantConsulted, "Pair cardinality %+v", pair)
	canonical, _ := mdbx.HeightKey(w.current, 0)
	owner, _ := mdbx.CanonicalOwnerKey(w.current, w.genesis.GenesisHash)
	want := []mdbx.Mutation{btMutation(2, canonical, mdbx.ChainValue(w.genesis.GenesisHash, [32]byte{}, [40]byte{39: 1})), btMutation(3, w.genesis.GenesisHash[:], w.raw[:148]), btMutation(7, owner, make([]byte, 8))}
	if !reuse {
		want = append(want, btMutation(4, w.genesis.GenesisHash[:], w.raw))
	}
	btSort(want)
	logicalMDBXAssert(t, reflect.DeepEqual(pair.Mutations, want), "Pair target bytes differ: %+v", pair.Mutations)
	keys := [][]byte{{0}, {1}, {2}, btMeta(0x10, w.lag), btMeta(0x11, w.lag)}
	for i, key := range keys {
		logicalMDBXAssert(t, pair.Consulted[i].DBI.Rank == 0 && bytes.Equal(pair.Consulted[i].Key, key), "Pair consulted %d: %+v", i, pair.Consulted[i])
	}
	if reuse {
		logicalMDBXAssert(t, pair.Consulted[5].DBI.Rank == 4 && bytes.Equal(pair.Consulted[5].Key, w.genesis.GenesisHash[:]), "body reuse not consulted")
	}
}

// G15 all ordered prestate and expected-context rows are exercised through the
// public entry. Each carries exact image preservation, no commit and release.
func TestInitial148FirstGenesisPrestateOrder(t *testing.T) {
	for _, name := range []string{"authority-absent", "authority-malformed", "phase", "lifecycle", "current-absent", "lag-absent", "current-malformed", "lag-malformed", "current-chain", "lag-chain", "current-hash", "lag-hash", "current-endpoint", "lag-endpoint", "current-assurance", "lag-assurance", "database-mismatch", "generation-mismatch", "both-context-mismatch", "stored-database-with-expected-mismatch", "lag-database-with-expected-mismatch", "stored-chain-with-expected-mismatch", "stored-hash-with-expected-mismatch", "foreign-chain-applied", "lag-counter", "lag-counter-bytes", "lag-counter-count", "lag-counter-absent", "lag-counter-malformed", "current-counter", "current-counter-bytes", "current-counter-count", "canonical", "owner", "header-different", "body-different", "body-long", "body-overbound"} {
		t.Run(name, func(t *testing.T) {
			w := fgNew(t, [32]byte{7}, 1, 2)
			expectedDB, expectedGeneration := w.database, w.current
			want := "TERMINAL_STORE_INTEGRITY(canonical)"
			skipBody := name == "body-overbound"
			fgPrestateCase(t, w, name, &expectedDB, &expectedGeneration, &want)
			before := fgDisk(t, w)
			rawSnapshot, publishedSnapshot := bytes.Clone(w.raw), bytes.Clone(w.genesis.Published)
			var out Initial148FirstGenesisOutcomeV1
			evidence, fixtureErr := mdbx.FixtureSelectedDamage(w.s, w.owner, mdbx.SelectedDamageProbeOnly, 0, nil, func() { out = w.context(expectedDB, expectedGeneration) })
			logicalMDBXAssert(t, fixtureErr == nil && evidence.Commits == 0, "prestate native effects %s: %+v/%v", name, evidence, fixtureErr)
			fgTuple(t, out, want, 1, 1)
			fgPrestateCause(t, name, out, evidence)
			// Native shape failures consume their Reader/Store under the existing
			// disposition; reopen before observing. Application refusals stay open.
			if e := w.s.View(func(*mdbx.Reader) error { return nil }); e != nil {
				cached := w.context(expectedDB, expectedGeneration)
				logicalMDBXAssert(t, cached.Truth == out.Truth && cached.Stage == 1 && any(cached.Err) == any(out.Err), "cached prestate cause changed")
				if name != "authority-malformed" && name != "authority-absent" {
					w.reopen(t)
				} else {
					opened, openErr := mdbx.OpenTreeV1(w.path, w.cfg, w.database)
					var engine *mdbx.EngineError
					logicalMDBXAssert(t, opened == nil && errors.As(openErr, &engine) && engine.Class == mdbx.EngineIntegrity, "damaged authority reopened as qualified: %v", openErr)
				}
			}
			logicalMDBXAssert(t, bytes.Equal(before, fgDisk(t, w)) && bytes.Equal(rawSnapshot, w.raw) && bytes.Equal(publishedSnapshot, w.genesis.Published), "prestate refusal mutated committed bytes/input")
			btReservationsReleased(t, w.owner)
			if name == "database-mismatch" || name == "generation-mismatch" || name == "both-context-mismatch" {
				image := w.image(t)
				fgTuple(t, w.call(), "ACCEPTED", 2, 3)
				w.applied(t, image)
			}
			if skipBody {
				e := w.s.View(func(r *mdbx.Reader) error {
					_, _, e := r.Get(mdbx.TreeSchemaV1DBIs()[4], bytes.Clone(w.genesis.GenesisHash[:]))
					return e
				})
				var engine *mdbx.EngineError
				logicalMDBXAssert(t, errors.As(e, &engine) && engine.Class == mdbx.EngineIntegrity, "overbound Reader payload refusal: %v", e)
			}
		})
	}
}

func fgPrestateCase(t *testing.T, w *fgWorld, name string, database *[32]byte, generation *uint64, want *string) {
	t.Helper()
	if name == "authority-absent" {
		w.seed(t, 0, []byte{2}, nil)
		return
	}
	if name == "authority-malformed" {
		w.seed(t, 0, []byte{2}, []byte{0xff})
		return
	}
	if name == "phase" || name == "lifecycle" {
		a := mdbx.TreeAuthorityV1{Authority: mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: 1, ActiveGenerationID: w.current, NextGenerationID: 3, Phase: 1, Lifecycle: 1}, LagGenerationID: w.lag}
		if name == "lifecycle" {
			a.Authority.Lifecycle = 2
			profile := a.Authority.ActiveProfile
			a.Authority.PendingTargetProfile = &profile
		} else {
			a.Authority.Phase = 2
			a.Authority.Cleanup = &mdbx.CleanupV1{Spans: []mdbx.CleanupSpanV1{{Kind: mdbx.CleanupSpanGenerationV1, GenerationID: 3}}}
			a.Authority.NextGenerationID = 4
		}
		w.seedAuthority(t, a)
		*want = "STALE_LOCAL_PLAN"
		return
	}
	if name == "database-mismatch" {
		database[0] ^= 1
		*want = "STALE_LOCAL_PLAN"
		return
	}
	if name == "generation-mismatch" {
		*generation = 9
		*want = "STALE_LOCAL_PLAN"
		return
	}
	if name == "both-context-mismatch" {
		database[0] ^= 2
		*generation = 9
		*want = "STALE_LOCAL_PLAN"
		return
	}
	if name == "lag-counter-bytes" {
		w.seed(t, 0, btMeta(0x10, w.lag), mdbx.LogicalCounterValue(89, 0))
		return
	}
	if name == "lag-counter-count" {
		w.seed(t, 0, btMeta(0x10, w.lag), mdbx.LogicalCounterValue(0, 1))
		return
	}
	if name == "current-counter-bytes" {
		w.seed(t, 0, btMeta(0x10, w.current), mdbx.LogicalCounterValue(89, 0))
		return
	}
	if name == "current-counter-count" {
		w.seed(t, 0, btMeta(0x10, w.current), mdbx.LogicalCounterValue(0, 1))
		return
	}
	if name == "current-counter" {
		w.seed(t, 0, btMeta(0x10, w.current), mdbx.LogicalCounterValue(89, 1))
		return
	}
	if name == "lag-counter" {
		w.seed(t, 0, btMeta(0x10, w.lag), mdbx.LogicalCounterValue(89, 1))
		return
	}
	if name == "lag-counter-absent" {
		w.seed(t, 0, btMeta(0x10, w.lag), nil)
		return
	}
	if name == "lag-counter-malformed" {
		w.seed(t, 0, btMeta(0x10, w.lag), []byte{0xff})
		return
	}
	if name == "canonical" {
		key, _ := mdbx.HeightKey(w.current, 0)
		w.seed(t, 2, key, mdbx.ChainValue(w.genesis.GenesisHash, [32]byte{}, [40]byte{39: 1}))
		return
	}
	if name == "owner" {
		key, _ := mdbx.CanonicalOwnerKey(w.current, w.genesis.GenesisHash)
		w.seed(t, 7, key, make([]byte, 8))
		return
	}
	if name == "header-different" {
		value := bytes.Clone(w.raw[:148])
		value[0] ^= 1
		w.seed(t, 3, w.genesis.GenesisHash[:], value)
		return
	}
	if name == "body-different" || name == "body-long" || name == "body-overbound" {
		value := bytes.Clone(w.raw)
		switch name {
		case "body-different":
			value[200] ^= 1
		case "body-long":
			value = append(value, 0)
		case "body-overbound":
			value = make([]byte, 68_000_158)
		}
		w.seed(t, 4, w.genesis.GenesisHash[:], value)
		return
	}
	fgBindingCase(t, w, name, database, generation, want)
}

func fgBindingCase(t *testing.T, w *fgWorld, name string, database *[32]byte, generation *uint64, want *string) {
	t.Helper()
	role := w.current
	if len(name) >= 4 && name[:4] == "lag-" {
		role = w.lag
	}
	if name == "current-absent" || name == "lag-absent" {
		w.seed(t, 0, btMeta(0x11, role), nil)
		return
	}
	if name == "current-malformed" || name == "lag-malformed" {
		w.seed(t, 0, btMeta(0x11, role), []byte{0xff})
		return
	}
	root := w.emptyBinding()
	switch name {
	case "current-chain", "lag-chain":
		root.ChainID[0] ^= 1
	case "current-hash", "lag-hash":
		root.GenesisHash[0] ^= 1
	case "current-endpoint", "lag-endpoint":
		root.Endpoint = mdbx.TreeEndpointV1{Kind: 1, BlockHash: w.genesis.GenesisHash, CumulativeChainwork: [40]byte{39: 1}}
		*want = "STALE_LOCAL_PLAN"
	case "current-assurance", "lag-assurance":
		root.Assurance = mdbx.TreeAssuranceV1{Kind: 2, Import: &mdbx.TreeImportReferenceV1{OriginalDatabaseID: [32]byte{9}, OriginalCurrentID: 1, OriginalLagID: 2, OriginalRole: 1, EvidenceID: [32]byte{4}}}
		*want = "STALE_LOCAL_PLAN"
	case "stored-database-with-expected-mismatch", "lag-database-with-expected-mismatch":
		root.DatabaseID[0] ^= 1
		database[0] ^= 2
		*generation = 9
	case "stored-chain-with-expected-mismatch":
		root.ChainID[0] ^= 1
		database[0] ^= 2
		*generation = 9
	case "stored-hash-with-expected-mismatch":
		root.GenesisHash[0] ^= 1
		database[0] ^= 2
		*generation = 9
	case "foreign-chain-applied":
		root.ChainID[0] ^= 1
		root.Endpoint = mdbx.TreeEndpointV1{Kind: 1, BlockHash: w.genesis.GenesisHash, CumulativeChainwork: [40]byte{39: 1}}
	default:
		t.Fatalf("unowned prestate row %s", name)
	}
	w.seedBinding(t, role, root)
}

// G13 uses only the existing actual reservation owner and native probe.
func fgHeld(t *testing.T, owner *mdbx.OperationReservationOwner, held uint64, run func()) {
	t.Helper()
	if held == 0 {
		run()
		return
	}
	charge := min(held, uint64(402653184))
	err := owner.WithOperation(mdbx.TreeOperation, func(a *mdbx.OperationAccount) error {
		return a.WithReservation(charge, func() error { fgHeld(t, owner, held-charge, run); return nil })
	})
	logicalMDBXAssert(t, err == nil, "external held capacity: %v", err)
}

func TestInitial148FirstGenesisReservationBoundaries(t *testing.T) {
	for _, row := range []struct {
		name     string
		residual uint64
		begins   uint64
		mutate   string
	}{{"B-one-short", 160513458, 0, ""}, {"B-exact", 160513459, 1, ""}, {"E-one-short", 161070375, 1, ""}, {"D-one-short", 161358887, 1, ""}, {"identity-before-B", 160513458, 0, "identity"}, {"zero-context-before-B", 160513458, 0, "context"}} {
		t.Run(row.name, func(t *testing.T) {
			w := fgNew(t, [32]byte{7}, 1, 2)
			before := w.image(t)
			var out Initial148FirstGenesisOutcomeV1
			var counts mdbx.SelectedDamageEvidence
			fgHeld(t, w.owner, 805306368-row.residual, func() {
				var fixtureErr error
				counts, fixtureErr = mdbx.FixtureSelectedDamage(w.s, w.owner, mdbx.SelectedDamageProbeOnly, 0, nil, func() {
					switch row.mutate {
					case "identity":
						hash := w.genesis.GenesisHash
						hash[0] ^= 1
						out = ConnectPublishedInitial148GenesisMDBX(w.s, w.owner, w.raw, w.genesis.Published, w.genesis.ChainID, hash, w.database, w.current)
					case "context":
						out = w.context([32]byte{}, w.current)
					default:
						out = w.call()
					}
				})
				logicalMDBXAssert(t, fixtureErr == nil, "boundary fixture: %v", fixtureErr)
			})
			want := "LOCAL_RESOURCE_UNAVAILABLE(storage_capacity)"
			if row.mutate != "" {
				want = "TERMINAL_LOCAL_INVARIANT(evidence)"
			}
			fgTuple(t, out, want, 1, 1)
			logicalMDBXAssert(t, counts.BeginOld == row.begins && counts.BeginWrite == 0 && counts.Commits == 0, "B/E acquired at wrong point: %+v", counts)
			fgSameImage(t, before, w.image(t))
			btReservationsReleased(t, w.owner)
			fgTuple(t, w.call(), "ACCEPTED", 2, 3)
			w.applied(t, before)
		})
	}
}

func TestInitial148FirstGenesisBorrowedLifetime(t *testing.T) {
	w := fgNew(t, [32]byte{7}, 1, 2)
	before := w.image(t)
	var out Initial148FirstGenesisOutcomeV1
	var evidence mdbx.SelectedDamageEvidence
	fgHeld(t, w.owner, 805306368-176955237, func() {
		var err error
		evidence, err = mdbx.FixtureSelectedDamage(w.s, w.owner, mdbx.SelectedDamageCommitNew, 0, nil, func() { out = w.call() })
		logicalMDBXAssert(t, err == nil, "borrowed lifetime fixture: %v", err)
	})
	fgTuple(t, out, "TERMINAL_PERSISTENCE(new)", 2, 3)
	logicalMDBXAssert(t, evidence.BeginOld == 1 && evidence.BeginWrite == 1 && evidence.Commits == 1 && evidence.BeginRead == 1 && evidence.OldAborts > 0 && evidence.Probes > 0 && evidence.ProbeDenied == evidence.Probes && evidence.ProbeRan == 0, "B ended before native last use: %+v", evidence)
	w.reopen(t)
	w.applied(t, before)
}

func TestInitial148FirstGenesisCrossedTruth(t *testing.T) {
	for _, row := range []struct {
		name     string
		scenario mdbx.SelectedDamageScenario
		truth    mdbx.CommitTruth
		result   string
		faults   uint64
	}{{"old", mdbx.SelectedDamageCommitOld, 1, "TERMINAL_PERSISTENCE(old)", 1}, {"new", mdbx.SelectedDamageCommitNew, 2, "TERMINAL_PERSISTENCE(new)", 1}, {"unreadable", mdbx.SelectedDamageCommitUnreadable, 3, "TERMINAL_PERSISTENCE(neither_or_unreadable)", 2}, {"third", mdbx.SelectedDamageCommitThird, 3, "TERMINAL_PERSISTENCE(neither_or_unreadable)", 1}, {"abort", mdbx.SelectedDamageAbortEIO, 2, "TERMINAL_PERSISTENCE(new)", 1}} {
		t.Run(row.name, func(t *testing.T) {
			w := fgNew(t, [32]byte{7}, 1, 2)
			before := w.image(t)
			beforeDisk := fgDisk(t, w)
			var out Initial148FirstGenesisOutcomeV1
			evidence, err := mdbx.FixtureSelectedDamage(w.s, w.owner, row.scenario, 0, []byte{2}, func() { out = w.call() })
			readbacks := uint64(1)
			if row.name == "abort" {
				readbacks = 0
			}
			logicalMDBXAssert(t, err == nil && evidence.Faults == row.faults && evidence.Commits == 1 && evidence.BeginRead == readbacks, "crossed fixture: %+v / %v", evidence, err)
			fgTuple(t, out, row.result, row.truth, 3)
			var crossed *mdbx.CommitError
			logicalMDBXAssert(t, errors.As(out.Err, &crossed) && reflect.TypeOf(out.Err) == reflect.TypeFor[*mdbx.CommitError]() && crossed.Truth == row.truth && crossed.Cause != nil, "raw crossed tuple: %v", out.Err)
			if row.name == "abort" {
				abort := btfEngine(t, crossed.Cause, "abort", mdbx.EngineIO, 5, "error 5")
				logicalMDBXAssert(t, errors.Unwrap(out.Err) == abort && crossed.ReadbackCause == nil, "raw abort cause identity changed: %v", out.Err)
			} else {
				_ = btfEngine(t, crossed.Cause, "update", mdbx.EngineCapacity, 28, "error 28")
			}
			cached := w.call()
			cachedResult := ""
			if row.truth == 1 {
				cachedResult = "LOCAL_RESOURCE_UNAVAILABLE(storage_capacity)"
			}
			logicalMDBXAssert(t, cached.Result == cachedResult && cached.Stage == 1 && cached.Truth == out.Truth && any(cached.Err) == any(out.Err), "cached tuple changed: %+v", cached)
			btReservationsReleased(t, w.owner)
			if row.name == "third" {
				opened, openErr := mdbx.OpenTreeV1(w.path, w.cfg, w.database)
				var engine *mdbx.EngineError
				logicalMDBXAssert(t, opened == nil && errors.As(openErr, &engine) && engine.Class == mdbx.EngineIntegrity, "UNKNOWN third image became qualified: %v", openErr)
				logicalMDBXAssert(t, !bytes.Equal(fgDisk(t, w), beforeDisk), "third image was reported as unchanged OLD")
				return
			}
			w.reopen(t)
			if row.truth == 1 {
				fgSameImage(t, before, w.image(t))
				fgTuple(t, w.call(), "ACCEPTED", 2, 3)
				w.applied(t, before)
			}
			if row.name == "new" || row.name == "unreadable" || row.name == "abort" {
				w.applied(t, before)
				fgTuple(t, w.call(), "STALE_LOCAL_PLAN", 1, 1)
			}
		})
	}
}

func TestInitial148FirstGenesisNativeRefusals(t *testing.T) {
	for _, row := range []struct {
		name     string
		scenario mdbx.SelectedDamageScenario
		rank     uint8
		result   string
		stage    mdbx.UpdateStage
		class    mdbx.EngineClass
	}{{"begin-io", mdbx.SelectedDamageBeginEIO, 0, "LOCAL_RESOURCE_UNAVAILABLE(storage_io)", 1, mdbx.EngineIO}, {"begin-full", mdbx.SelectedDamageBeginTxnFull, 0, "LOCAL_RESOURCE_UNAVAILABLE(storage_transaction)", 1, mdbx.EngineTransaction}, {"write-begin-full", mdbx.SelectedDamageWriteBeginTxnFull, 0, "LOCAL_RESOURCE_UNAVAILABLE(storage_transaction)", 1, mdbx.EngineTransaction}, {"get", mdbx.SelectedDamageGetEIO, 0, "LOCAL_RESOURCE_UNAVAILABLE(storage_io)", 1, mdbx.EngineIO}, {"get-abort", mdbx.SelectedDamageGetAbortEIO, 0, "LOCAL_RESOURCE_UNAVAILABLE(storage_io)", 1, mdbx.EngineIO}, {"counter-get", mdbx.SelectedDamageGetEIO, 0, "LOCAL_RESOURCE_UNAVAILABLE(storage_io)", 1, mdbx.EngineIO}, {"put", mdbx.SelectedDamagePutEIO, 1, "LOCAL_PERSISTENCE_ERROR(precommit)", 2, mdbx.EngineIO}} {
		t.Run(row.name, func(t *testing.T) {
			w := fgNew(t, [32]byte{7}, 1, 2)
			before := w.image(t)
			key := []byte{2}
			if row.name == "put" {
				key = btUTXOKey(w.current, w.outpoint(t))
			}
			if row.name == "counter-get" {
				key = btMeta(0x10, w.current)
			}
			var out Initial148FirstGenesisOutcomeV1
			evidence, err := mdbx.FixtureSelectedDamage(w.s, w.owner, row.scenario, row.rank, key, func() { out = w.call() })
			faults := uint64(1)
			if row.name == "get-abort" {
				faults = 2
			}
			logicalMDBXAssert(t, err == nil && evidence.Faults == faults && evidence.Commits == 0, "native refusal site: %+v/%v", evidence, err)
			fgTuple(t, out, row.result, 1, row.stage)
			var engine *mdbx.EngineError
			logicalMDBXAssert(t, errors.As(out.Err, &engine) && engine.Class == row.class && engine.Code != 0 && engine.Diagnostic != "", "native cause fidelity: %v", out.Err)
			if row.name == "get-abort" {
				joined, ok := out.Err.(interface{ Unwrap() []error })
				logicalMDBXAssert(t, ok && len(joined.Unwrap()) == 2, "read/cleanup shape: %v", out.Err)
				parts := joined.Unwrap()
				_ = btfEngine(t, parts[0], "get", mdbx.EngineIO, 5, "error 5")
				_ = btfEngine(t, parts[1], "abort", mdbx.EngineIO, 5, "error 5")
			}
			w.reopen(t)
			fgSameImage(t, before, w.image(t))
			btReservationsReleased(t, w.owner)
			fgTuple(t, w.call(), "ACCEPTED", 2, 3)
		})
	}
}

func TestInitial148FirstGenesisWriteSnapshotDrift(t *testing.T) {
	w := fgNew(t, [32]byte{7}, 1, 2)
	before := w.image(t)
	var out Initial148FirstGenesisOutcomeV1
	drifts, err := mdbx.FixtureWriteSnapshotDrift(w.s, 0, btMeta(0x11, w.lag), func() { out = w.call() })
	logicalMDBXAssert(t, err == nil && drifts == 1, "write snapshot fixture: %d/%v", drifts, err)
	fgTuple(t, out, "STALE_LOCAL_PLAN", 1, 1)
	var engine *mdbx.EngineError
	logicalMDBXAssert(t, errors.As(out.Err, &engine) && engine.Class == mdbx.EngineStateMismatch, "write snapshot raw cause: %v", out.Err)
	btReservationsReleased(t, w.owner)
	w.reopen(t)
	w.read(t, 2, binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, w.current), 0), nil)
	w.read(t, 4, bytes.Clone(w.genesis.GenesisHash[:]), nil)
	for _, row := range before {
		if row.Key[0] == 0 && !bytes.Equal(row.Key[1:], btMeta(0x11, w.lag)) {
			w.read(t, 0, row.Key[1:], row.Value)
		}
	}
	equal, rawErr := mdbx.FixtureRawRowEqual(w.s, 0, btMeta(0x11, w.lag), []byte{0x7f})
	logicalMDBXAssert(t, rawErr == nil && equal, "drifted row is not the external fixture image: %v", rawErr)
	inspection, inspectErr := w.s.Inspect()
	var counts []byte
	for _, dbi := range inspection.DBIs {
		counts = binary.BigEndian.AppendUint64(counts, dbi.Entries)
	}
	logicalMDBXAssert(t, inspectErr == nil && bytes.Equal(before[0].Value, counts), "write-snapshot refusal changed DBI cardinality: %v", inspectErr)
	w.read(t, 1, btUTXOKey(w.current, w.outpoint(t)), nil)
	w.read(t, 3, bytes.Clone(w.genesis.GenesisHash[:]), nil)
	w.read(t, 5, mdbx.UndoManifestKey(w.genesis.GenesisHash), nil)
	owner, _ := mdbx.CanonicalOwnerKey(w.current, w.genesis.GenesisHash)
	w.read(t, 7, owner, nil)
	w.read(t, 8, w.leafKey(t), nil)
	w.seedBinding(t, w.lag, w.emptyBinding())
	fgTuple(t, w.call(), "ACCEPTED", 2, 3)
}

// fgDisk observes the complete committed image even when malformed authority
// deliberately prevents reopening it through the qualified public factory.
func fgDisk(t *testing.T, w *fgWorld) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(w.path, "mdbx.dat"))
	logicalMDBXAssert(t, err == nil, "committed image: %v", err)
	return raw
}

// A control-only format-3 Store has genuinely absent authority. Absence does
// not grant PRE_GENESIS; it refuses before validation and stays reusable.
func TestInitial148FirstGenesisAbsentAuthority(t *testing.T) {
	w := fgNew(t, [32]byte{7}, 1, 2)
	for _, key := range [][]byte{{2}, btMeta(0x10, 1), btMeta(0x10, 2), btMeta(0x11, 1), btMeta(0x11, 2)} {
		w.seed(t, 0, key, nil)
	}
	before := fgDisk(t, w)
	fgTuple(t, w.call(), "TERMINAL_STORE_INTEGRITY(canonical)", 1, 1)
	logicalMDBXAssert(t, bytes.Equal(before, fgDisk(t, w)), "absent-authority refusal mutated control-only Store")
	logicalMDBXAssert(t, w.s.View(func(*mdbx.Reader) error { return nil }) == nil, "application refusal consumed reusable Store")
	btReservationsReleased(t, w.owner)
}

func (w *fgWorld) replaceArtifact(t *testing.T, raw []byte) {
	t.Helper()
	w.raw = raw
	w.genesis = fgContext(t, bytes.Clone(raw))
	w.seedBinding(t, w.current, w.emptyBinding())
	w.seedBinding(t, w.lag, w.emptyBinding())
}

// G6/G7 distinguish matching identity from complete validation, including a
// connect-stage refusal while E has insufficient capacity.
func TestInitial148FirstGenesisFullValidationAndRelease(t *testing.T) {
	for _, name := range []string{"root", "nonminimal-count", "coinbase-before-E"} {
		t.Run(name, func(t *testing.T) {
			w := fgNew(t, [32]byte{7}, 1, 2)
			raw := bytes.Clone(w.raw)
			code, message := BLOCK_ERR_UTXO_ROOT_MISMATCH, "utxo_root mismatch"
			switch name {
			case "root":
				raw[108] ^= 1
			case "nonminimal-count":
				raw[148] = 0xfd
				code, message = BLOCK_ERR_PARSE, "invalid tx_count"
			case "coinbase-before-E":
				binary.LittleEndian.PutUint16(raw[213:215], COV_TYPE_VAULT)
				id := sha3.Sum256(raw[149:296])
				merkle := sha3.Sum256(append([]byte{0}, id[:]...))
				copy(raw[36:68], merkle[:])
				code, message = BLOCK_ERR_COINBASE_INVALID, "coinbase must not create CORE_VAULT outputs"
			}
			w.replaceArtifact(t, raw)
			before := fgDisk(t, w)
			input, published := bytes.Clone(w.raw), bytes.Clone(w.genesis.Published)
			var out Initial148FirstGenesisOutcomeV1
			if name == "coinbase-before-E" {
				fgHeld(t, w.owner, 805306368-161070375, func() { out = w.call() })
			} else {
				out = w.call()
			}
			fgTuple(t, out, "CONSENSUS_INVALID", 1, 1)
			var tx *TxError
			logicalMDBXAssert(t, errors.As(out.Err, &tx) && tx.Code == code && tx.Msg == message, "identity-only acceptance bypassed %s validation: %v", name, out.Err)
			logicalMDBXAssert(t, bytes.Equal(before, fgDisk(t, w)) && bytes.Equal(input, w.raw) && bytes.Equal(published, w.genesis.Published), "validation refusal changed state/input")
			btReservationsReleased(t, w.owner)
			w.replaceArtifact(t, initial148BlockGenesis(t))
			image := w.image(t)
			fgTuple(t, w.call(), "ACCEPTED", 2, 3)
			w.applied(t, image)
		})
	}
}

// Exact cause and reached point counts distinguish equal-token prestate rows.
func fgPrestateCause(t *testing.T, name string, out Initial148FirstGenesisOutcomeV1, evidence mdbx.SelectedDamageEvidence) {
	t.Helper()
	message := map[string]string{
		"current-absent": "absent first genesis binding", "lag-absent": "absent first genesis binding",
		"current-chain": "first genesis binding identity differs", "lag-chain": "first genesis binding identity differs",
		"current-hash": "first genesis binding identity differs", "lag-hash": "first genesis binding identity differs",
		"stored-chain-with-expected-mismatch": "first genesis binding identity differs", "stored-hash-with-expected-mismatch": "first genesis binding identity differs",
		"foreign-chain-applied": "first genesis binding identity differs",
		"lag-counter":           "first genesis LAG counter differs", "lag-counter-bytes": "first genesis LAG counter differs", "lag-counter-count": "first genesis LAG counter differs", "lag-counter-absent": "first genesis LAG counter differs",
		"canonical": "first genesis index already present", "owner": "first genesis index already present",
		"header-different": "first genesis artifact differs", "body-different": "first genesis artifact differs", "body-long": "first genesis artifact differs",
	}[name]
	if out.Result == "STALE_LOCAL_PLAN" {
		logicalMDBXAssert(t, out.Err.Error() == "first genesis prestate changed", "stale cause %s: %v", name, out.Err)
	} else if message != "" {
		var logical *logicalStateFailure
		logicalMDBXAssert(t, errors.As(out.Err, &logical) && logical.kind == logicalStateFailureStoreIntegrity && logical.cause != nil && logical.cause.Error() == message, "canonical cause %s: %v", name, out.Err)
	} else {
		var engine *mdbx.EngineError
		op := "get"
		if name == "current-counter" || name == "current-counter-bytes" || name == "current-counter-count" {
			op = "update"
		}
		logicalMDBXAssert(t, errors.As(out.Err, &engine) && engine.Class == mdbx.EngineIntegrity && engine.Operation == op && engine.Code == -30796 && engine.Diagnostic == "invalid tree native representation" && !engine.ReopenRequired, "native integrity %s: %v", name, out.Err)
	}
	metadata := map[string]uint64{
		"authority-absent": 1, "authority-malformed": 1, "phase": 1, "lifecycle": 1, "current-absent": 2, "current-malformed": 2, "lag-absent": 3, "lag-malformed": 3,
		"current-chain": 3, "lag-chain": 3, "current-hash": 3, "lag-hash": 3, "current-endpoint": 3, "lag-endpoint": 3, "current-assurance": 3, "lag-assurance": 3, "database-mismatch": 3, "generation-mismatch": 3, "both-context-mismatch": 3,
		"stored-database-with-expected-mismatch": 2, "lag-database-with-expected-mismatch": 3, "stored-chain-with-expected-mismatch": 3, "stored-hash-with-expected-mismatch": 3, "foreign-chain-applied": 3,
		"lag-counter": 4, "lag-counter-bytes": 4, "lag-counter-count": 4, "lag-counter-absent": 4, "lag-counter-malformed": 4, "canonical": 4, "owner": 4, "header-different": 4, "body-different": 4, "body-long": 4, "body-overbound": 4,
	}[name]
	if metadata != 0 {
		logicalMDBXAssert(t, evidence.OldGets[0] == metadata && evidence.NodeGets == 0 && evidence.BeginWrite == 0, "ordered prestate points %s: %+v", name, evidence)
	}
	if name == "canonical" {
		logicalMDBXAssert(t, evidence.OldGets[2] == 1 && evidence.OldGets[7] == 0, "canonical/owner order: %+v", evidence)
	}
	if name == "owner" {
		logicalMDBXAssert(t, evidence.OldGets[2] == 1 && evidence.OldGets[7] == 1, "owner point: %+v", evidence)
	}
	if name == "header-different" {
		logicalMDBXAssert(t, evidence.OldGets[3] == 1 && evidence.OldGets[4] == 0, "header/body order: %+v", evidence)
	}
}

type fgImagePair struct {
	owner           CanonicalImageContext
	early, complete mdbx.TreePairQualificationV1
}

// fgImageWant derives the expected logical image without the native projection or selector.
func fgImageWant(t *testing.T, w *fgWorld, applied bool) CanonicalImageEvidence {
	t.Helper()
	f := imageTestFacts(t, applied)
	f.DatabaseID, f.Generation = w.database, w.current
	want := CanonicalImageEvidence{CanonicalImageFacts: f}
	if applied {
		want.NextHeight, want.CapActive, want.CapBytes = 1, true, 1649267441664
	}
	return want
}

func fgImageCaps(t *testing.T) *CandidateRootCapRegistry {
	t.Helper()
	return imageTestRegistry(t, CandidateRootCapRow{ChainID: imageTestFacts(t, false).ChainID, ActivationHeight: 1})
}

// fgImageOwner constructs an independent binding from the fixture's published block.
func fgImageOwner(t *testing.T, w *fgWorld, applied bool) CanonicalImageContext {
	t.Helper()
	f := fgImageWant(t, w, applied)
	owner := CanonicalImageContext{
		Authority: mdbx.TreeAuthorityV1{
			Authority: mdbx.StorageAuthorityV1{
				Version: 1, ActiveProfile: 1, ActiveGenerationID: w.current,
				NextGenerationID: w.lag + 1, Phase: 1, Lifecycle: 1,
			},
			LagGenerationID: w.lag,
		},
		Binding: mdbx.RootBindingV1{
			DatabaseID: f.DatabaseID, ChainID: f.ChainID, GenesisHash: f.GenesisHash, CommitmentVersion: 1,
			RootDigest: f.RootDigest, Assurance: mdbx.TreeAssuranceV1{Kind: 1},
		},
		Totals: mdbx.TreeRoleCountersV1{LogicalStateBytes: f.LogicalStateBytes, UTXOCount: f.UTXOEntries},
	}
	if applied {
		owner.Binding.Endpoint = mdbx.TreeEndpointV1{Kind: 1, BlockHash: f.BlockHash, CumulativeChainwork: f.CumulativeChainwork}
		node := &mdbx.TreeNodeIDV1{Kind: 1, Depth: 288}
		op := w.outpoint(t)
		copy(node.RoutingKey[:], op.Txid[:])
		owner.Binding.Top = mdbx.TreeTopV1{Kind: 1, Node: node}
	}
	return owner
}

// fgImageBound takes the early observation in authority order.
func fgImageBound(t *testing.T, r *mdbx.Reader, a *mdbx.OperationAccount, owner CanonicalImageContext, role mdbx.TreeRoleSelectorV1) mdbx.TreeRoleObservationV1 {
	t.Helper()
	got, err := r.ObserveTreeRoleBindingV1(a, mdbx.TreeRoleBindingRequestV1{
		Authority: owner.Authority, Role: role, ChainID: owner.Binding.ChainID, GenesisHash: owner.Binding.GenesisHash,
	})
	logicalMDBXAssert(t, err == nil && got.Status == 4 && got.Role == role, "binding role %d: %+v/%v", role, got, err)
	return got
}

// fgImageRole requires a complete finite visit, including the actual stored counters.
func fgImageRole(t *testing.T, r *mdbx.Reader, a *mdbx.OperationAccount, bound mdbx.TreeRoleObservationV1, binding mdbx.RootBindingV1, totals mdbx.TreeRoleCountersV1) mdbx.TreeRoleObservationV1 {
	t.Helper()
	req := mdbx.TreeRoleRequestV1{Bound: bound, Endpoint: binding.Endpoint}
	if binding.Endpoint.Kind == 1 {
		req.HeaderRoot = &binding.RootDigest
	}
	got, err := r.ObserveTreeRoleV1(a, req)
	logicalMDBXAssert(t, err == nil && got.Status == 1 && got.Counters == totals && reflect.DeepEqual(got.Binding, binding),
		"qualified role %d: %+v/%v, want %+v/%+v", bound.Role, got, err, binding, totals)
	return got
}

// fgImageQualify keeps the incomplete and completed observations of one real pair.
func fgImageQualify(t *testing.T, w *fgWorld, r *mdbx.Reader, a *mdbx.OperationAccount, owner CanonicalImageContext, lagBinding mdbx.RootBindingV1) fgImagePair {
	t.Helper()
	auth, present, err := r.ReadTreeAuthorityV1()
	logicalMDBXAssert(t, err == nil && present && reflect.DeepEqual(auth, owner.Authority), "selected authority: %+v/%v", auth, err)
	currentRole, lagRole := mdbx.TreeRoleCurrentV1, mdbx.TreeRoleLagV1
	currentID, lagID := w.current, w.lag
	if auth.Authority.Replay != nil {
		currentRole, lagRole = mdbx.TreeRoleTargetCurrentV1, mdbx.TreeRoleTargetLagV1
		currentID, lagID = auth.Authority.Replay.TargetGenerationID, auth.TargetLagGenerationID
	}
	current := fgImageBound(t, r, a, owner, currentRole)
	lag := fgImageBound(t, r, a, owner, lagRole)
	logicalMDBXAssert(t, current.Generation == currentID && lag.Generation == lagID, "role generations %d/%d", current.Generation, lag.Generation)
	early, err := r.QualifyTreePairAssuranceV1(a, current, lag)
	logicalMDBXAssert(t, err == nil && early.Status == 3 && !early.HealthyOn(r), "early pair %d/%v", early.Status, err)
	current = fgImageRole(t, r, a, current, owner.Binding, owner.Totals)
	var lagTotals mdbx.TreeRoleCountersV1
	if lagBinding.Endpoint.Kind == 1 {
		lagTotals = mdbx.TreeRoleCountersV1{LogicalStateBytes: 89, UTXOCount: 1}
	}
	lag = fgImageRole(t, r, a, lag, lagBinding, lagTotals)
	complete, err := r.CompleteTreePairQualificationV1(early, current, lag)
	logicalMDBXAssert(t, err == nil && complete.HealthyOn(r), "complete pair %d/%v", complete.Status, err)
	return fgImagePair{owner: owner, early: early, complete: complete}
}

// fgImageView requires the empty LAG prefix.
func fgImageView(t *testing.T, w *fgWorld, owner CanonicalImageContext, reads uint64, visit func(*mdbx.Reader, fgImagePair)) {
	t.Helper()
	fgImagePairView(t, w, owner, w.emptyBinding(), reads, visit)
}

// fgImagePairView owns the real account and closes the view before handing the result back.
func fgImagePairView(t *testing.T, w *fgWorld, owner CanonicalImageContext, lag mdbx.RootBindingV1, reads uint64, visit func(*mdbx.Reader, fgImagePair)) {
	t.Helper()
	entered := false
	var viewErr error
	probe, err := mdbx.FixtureSelectedDamage(w.s, w.owner, mdbx.SelectedDamageProbeOnly, 0, nil, func() {
		viewErr = w.owner.WithOperation(mdbx.TreeOperation, func(a *mdbx.OperationAccount) error {
			return w.s.View(func(r *mdbx.Reader) error {
				entered = true
				visit(r, fgImageQualify(t, w, r, a, owner, lag))
				return nil
			})
		})
	})
	logicalMDBXAssert(t, entered && err == nil && viewErr == nil, "image view entered=%v error=%v/%v", entered, err, viewErr)
	fgImageTraffic(t, probe, owner, lag, reads)
	btReservationsReleased(t, w.owner)
}

// Qualification reads authority, two bindings, two counters and optional evidence.
// The singleton also reads one node and one point. Only the selected image adds a meta read.
func fgImageTraffic(t *testing.T, probe mdbx.SelectedDamageEvidence, owner CanonicalImageContext, lag mdbx.RootBindingV1, reads uint64) {
	t.Helper()
	want := [8]uint64{0: 5 + reads}
	if owner.Binding.Assurance.Import != nil || lag.Assurance.Import != nil {
		want[0]++
	}
	if owner.Totals.UTXOCount == 1 {
		want[1] = 1
	}
	if lag.Endpoint.Kind == 1 {
		want[1]++
	}
	logicalMDBXAssert(t, probe.OldGets == want && probe.NodeGets == want[1] && probe.OldPulls == ([8]uint64{}) && probe.NodePulls == 0,
		"image view requests %+v, want gets %v without scans", probe, want)
}

// fgImageProbe counts only the requests issued by the evidence producer.
func fgImageProbe(w *fgWorld, r *mdbx.Reader, pair mdbx.TreePairQualificationV1, owner CanonicalImageContext, caps *CandidateRootCapRegistry) (CanonicalImageResult, mdbx.PairReadObservation, error) {
	var got CanonicalImageResult
	probe, err := mdbx.FixturePairReadObservation(w.s, nil, func() {
		got = ReadCanonicalImageMDBX(r, pair, owner, caps)
	})
	return got, probe, err
}

func requireImageRequests(t *testing.T, got CanonicalImageResult, probe mdbx.PairReadObservation, err error, reads uint64) {
	t.Helper()
	if reads == 0 && got.Value != nil {
		t.Fatalf("refused source returned an image: %s/%+v", got.Kind, got.Value)
	}
	want := mdbx.PairReadObservation{Gets: reads}
	logicalMDBXAssert(t, err == nil && probe == want, "image requests %+v/%v, want %+v", probe, err, want)
	fgImageDetached(t, reflect.ValueOf(got))
}

func fgImageRead(t *testing.T, w *fgWorld, r *mdbx.Reader, pair mdbx.TreePairQualificationV1, owner CanonicalImageContext, caps *CandidateRootCapRegistry, reads uint64) CanonicalImageResult {
	t.Helper()
	got, probe, err := fgImageProbe(w, r, pair, owner, caps)
	requireImageRequests(t, got, probe, err, reads)
	return got
}

func TestCanonicalImageEvidenceNative(t *testing.T) {
	for _, tc := range []struct {
		name         string
		database     [32]byte
		current, lag uint64
	}{
		{"default", [32]byte{7}, 1, 2},
		{"other", [32]byte{0xa5, 0x22}, 9, 10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Run("empty", func(t *testing.T) {
				w := fgNew(t, tc.database, tc.current, tc.lag)
				logicalMDBXAssert(t, len(w.raw) == 298, "initial block length %d", len(w.raw))
				retained := fgImageCapture(t, w, false)
				want := fgImageWant(t, w, false)
				requireImagePresent(t, retained, want)
				fgTuple(t, w.call(), "ACCEPTED", 2, 3)
				requireImagePresent(t, fgImageCapture(t, w, true), fgImageWant(t, w, true))
				requireImagePresent(t, retained, want)
			})
			t.Run("applied", func(t *testing.T) {
				applied := fgNew(t, tc.database, tc.current, tc.lag)
				fgTuple(t, applied.call(), "ACCEPTED", 2, 3)
				want := fgImageWant(t, applied, true)
				want.CapActive, want.CapBytes = false, 0
				owner := fgImageOwner(t, applied, true)
				var got CanonicalImageResult
				fgImageView(t, applied, owner, 1, func(r *mdbx.Reader, pair fgImagePair) {
					got = fgImageRead(t, applied, r, pair.complete, owner, imageTestRegistry(t), 1)
				})
				requireImagePresent(t, got, want)
			})
		})
	}
}

func TestCanonicalImageEvidenceGenerations(t *testing.T) {
	database := [32]byte{0xa5, 0x22}
	t.Run("laterNext", func(t *testing.T) {
		w := fgNew(t, database, 9, 10)
		owner := fgImageOwner(t, w, false)
		owner.Authority.Authority.NextGenerationID = 12
		w.seedAuthority(t, owner.Authority)
		for _, applied := range []bool{false, true} {
			if applied {
				fgTuple(t, w.call(), "ACCEPTED", 2, 3)
				owner = fgImageOwner(t, w, true)
				owner.Authority.Authority.NextGenerationID = 12
			}
			var got CanonicalImageResult
			fgImageView(t, w, owner, 1, func(r *mdbx.Reader, pair fgImagePair) {
				got = fgImageRead(t, w, r, pair.complete, owner, fgImageCaps(t), 1)
			})
			requireImagePresent(t, got, fgImageWant(t, w, applied))
		}
	})
	t.Run("nonconsecutive", func(t *testing.T) {
		w := fgNew(t, database, 9, 11)
		owner := fgImageOwner(t, w, false)
		owner.Authority.Authority.NextGenerationID = 12
		fgImageView(t, w, owner, 0, func(r *mdbx.Reader, pair fgImagePair) {
			got, probe, err := fgImageProbe(w, r, pair.complete, owner, fgImageCaps(t))
			logicalMDBXAssert(t, pair.complete.HealthyOn(r), "generation refusal invalidated the reader")
			requireImageRequests(t, got, probe, err, 0)
			requireImageFailure(t, got, "STORE_INTEGRITY", CanonicalImageError("canonical image identity mismatch"))
		})
	})
}

func fgImageCapture(t *testing.T, w *fgWorld, applied bool) CanonicalImageResult {
	t.Helper()
	var got CanonicalImageResult
	owner := fgImageOwner(t, w, applied)
	fgImageView(t, w, owner, 1, func(r *mdbx.Reader, pair fgImagePair) {
		got = fgImageRead(t, w, r, pair.complete, owner, fgImageCaps(t), 1)
		logicalMDBXAssert(t, pair.complete.HealthyOn(r), "capture consumed the reader")
	})
	owner.Binding.DatabaseID[0]++
	owner.Binding.Endpoint.CumulativeChainwork[39]++
	return got
}

// fgImageReference seeds one resolving evidence row for the supplied original pair.
func fgImageReference(t *testing.T, w *fgWorld, current, lag uint64) mdbx.TreeImportReferenceV1 {
	t.Helper()
	evidence := mdbx.TreeEvidenceV1{OriginalDatabaseID: [32]byte{6}, OriginalCurrentID: current, OriginalLagID: lag, Payload: []byte{0xde, 0xad, 0xbe}}
	raw, err := evidence.Encode()
	logicalMDBXAssert(t, err == nil && len(raw) == 56, "import evidence %x/%v", raw, err)
	id := sha3.Sum256(raw)
	w.seed(t, 0, append([]byte{0x12}, id[:]...), raw)
	return mdbx.TreeImportReferenceV1{OriginalDatabaseID: [32]byte{6}, OriginalCurrentID: current, OriginalLagID: lag, OriginalRole: 1, EvidenceID: id}
}

func fgImageImportedBinding(t *testing.T, w *fgWorld, generation uint64, root mdbx.RootBindingV1, ref mdbx.TreeImportReferenceV1) mdbx.RootBindingV1 {
	t.Helper()
	root.Assurance = mdbx.TreeAssuranceV1{Kind: 2, Import: &ref}
	binding, err := root.Encode()
	logicalMDBXAssert(t, err == nil && len(binding) == 328, "import binding width %d/%v", len(binding), err)
	w.seed(t, 0, btMeta(0x11, generation), binding)
	return root
}

func fgImageImportWant(t *testing.T, w *fgWorld) CanonicalImageEvidence {
	t.Helper()
	id := mustBytes32Hex(t, "9affa0c1517ebed2e777de92911124b072824cb0f5f526e8da042ece22cb87db")
	want := fgImageWant(t, w, true)
	want.Assurance = 2
	want.Import = &CanonicalImageImport{OriginalDatabaseID: [32]byte{6}, OriginalCurrentID: 7, OriginalLagID: 8, OriginalRole: 1, EvidenceID: id}
	return want
}

// fgImageImportCase names the active pair by its CURRENT ID and the original pair of database 06 by both IDs.
// A zero original pair keeps full history on both roles, and lag then only applies the LAG prefix.
type fgImageImportCase struct {
	name                         string
	database                     byte
	active, next                 uint64
	current, lag                 bool
	originalCurrent, originalLag uint64
}

// fgImageImportWorld applies genesis on the active pair and seeds one reference for the imported roles.
func fgImageImportWorld(t *testing.T, tc fgImageImportCase) (*fgWorld, CanonicalImageContext, mdbx.RootBindingV1) {
	t.Helper()
	w := fgNew(t, [32]byte{tc.database}, tc.active, tc.active+1)
	fgTuple(t, w.call(), "ACCEPTED", 2, 3)
	owner, lag := fgImageOwner(t, w, true), w.emptyBinding()
	owner.Authority.Authority.NextGenerationID = tc.next
	w.seedAuthority(t, owner.Authority)
	var ref mdbx.TreeImportReferenceV1
	if tc.originalCurrent != 0 {
		ref = fgImageReference(t, w, tc.originalCurrent, tc.originalLag)
	}
	if tc.originalCurrent == 7 && tc.originalLag == 8 {
		logicalMDBXAssert(t, ref.EvidenceID == fgImageImportWant(t, w).Import.EvidenceID, "import evidence ID %x", ref.EvidenceID)
	}
	if tc.lag {
		lag = fgImageAppliedLag(t, w, owner.Binding, ref)
	}
	if tc.current {
		owner.Binding = fgImageImportedBinding(t, w, w.current, owner.Binding, ref)
	}
	return w, owner, lag
}

// fgImageImportAccepted changes the borrowed references before comparing the returned image.
func fgImageImportAccepted(t *testing.T, tc fgImageImportCase) {
	w, owner, lag := fgImageImportWorld(t, tc)
	want := fgImageWant(t, w, true)
	if tc.current {
		want = fgImageImportWant(t, w)
	}
	fgImagePairView(t, w, owner, lag, 1, func(r *mdbx.Reader, pair fgImagePair) {
		got, probe, err := fgImageProbe(w, r, pair.complete, owner, fgImageCaps(t))
		logicalMDBXAssert(t, pair.complete.HealthyOn(r), "import observation invalidated the reader")
		if tc.current {
			owner.Binding.Assurance.Import.EvidenceID[0] ^= 1
			pair.complete.Current.Binding.Assurance.Import.EvidenceID[0] ^= 1
		}
		requireImagePresent(t, got, want)
		requireImageRequests(t, got, probe, err, 1)
	})
}

// fgImageImportRefused requires a refusal before the counter read that leaves the reader, the pair and the Store usable.
func fgImageImportRefused(t *testing.T, tc fgImageImportCase) {
	w, owner, lag := fgImageImportWorld(t, tc)
	fgImagePairView(t, w, owner, lag, 0, func(r *mdbx.Reader, pair fgImagePair) {
		got, probe, err := fgImageProbe(w, r, pair.complete, owner, fgImageCaps(t))
		match, readerErr := r.MatchesTreeDatabaseIDV1(w.database)
		healthy := pair.complete.HealthyOn(r)
		requireImageRequests(t, got, probe, err, 0)
		requireImageFailure(t, got, "STORE_INTEGRITY", CanonicalImageError("canonical image identity mismatch"))
		logicalMDBXAssert(t, match && readerErr == nil && healthy, "refusal left reader %v/%v and pair healthy=%v", match, readerErr, healthy)
	})
	entered, next := fgImageNextView(w)
	logicalMDBXAssert(t, entered && next == nil, "next view after refusal %v/%v", entered, next)
}

func TestCanonicalImageEvidenceImportSequence(t *testing.T) {
	for _, tc := range []fgImageImportCase{
		{"none", 7, 1, 3, false, false, 0, 0},
		{"activePair", 6, 7, 9, true, false, 7, 8},
		{"activePairShared", 6, 7, 9, true, true, 7, 8},
	} {
		t.Run(tc.name, func(t *testing.T) { fgImageImportAccepted(t, tc) })
	}
	for _, tc := range []fgImageImportCase{
		{"olderPair", 6, 9, 11, true, false, 7, 8},
		{"overlapBelow", 6, 8, 10, true, false, 7, 8},
		{"foreignSameIDs", 7, 7, 9, true, false, 7, 8},
		{"newerPair", 6, 6, 9, true, false, 7, 8},
		{"olderPairShared", 6, 9, 11, true, true, 7, 8},
		{"sameBelow", 6, 1, 9, true, false, 7, 8},
		{"sameAt", 6, 1, 8, true, false, 7, 8},
		{"sameAbove", 6, 1, 7, true, false, 7, 8},
		{"foreignAt", 7, 1, 8, true, false, 7, 8},
		{"gap", 6, 7, 10, true, false, 7, 9},
		{"initial", 6, 1, 3, true, false, 1, 2},
		{"foreignExhausted", 7, 1, 8, true, false, ^uint64(0) - 1, ^uint64(0)},
	} {
		t.Run(tc.name, func(t *testing.T) { fgImageImportRefused(t, tc) })
	}
}

// fgImageAppliedLag copies the stored singleton into LAG under its own generation keys.
// A zero reference keeps the full history of the copied binding.
func fgImageAppliedLag(t *testing.T, w *fgWorld, root mdbx.RootBindingV1, ref mdbx.TreeImportReferenceV1) mdbx.RootBindingV1 {
	t.Helper()
	op := w.outpoint(t)
	var rows []mdbx.PrefixRow
	err := w.s.View(func(r *mdbx.Reader) error {
		if err := fgImageRow(r, &rows, 8, w.leafKey(t)); err != nil {
			return err
		}
		return fgImageRow(r, &rows, 1, btUTXOKey(w.current, op))
	})
	logicalMDBXAssert(t, err == nil && len(rows) == 2 && len(rows[0].Value) == 32 && len(rows[1].Value) == 53,
		"applied singleton rows %v/%v", rows, err)
	key, err := mdbx.TreeNodeKey(w.lag, *root.Top.Node)
	logicalMDBXAssert(t, err == nil, "lag leaf key: %v", err)
	w.seed(t, 8, key, rows[0].Value)
	w.seed(t, 1, btUTXOKey(w.lag, op), rows[1].Value)
	w.seed(t, 0, btMeta(0x10, w.lag), mdbx.LogicalCounterValue(89, 1))
	if ref == (mdbx.TreeImportReferenceV1{}) {
		w.seedBinding(t, w.lag, root)
		return root
	}
	ref.OriginalRole = 2
	return fgImageImportedBinding(t, w, w.lag, root, ref)
}

func TestCanonicalImageEvidenceLagImport(t *testing.T) {
	for _, tc := range []fgImageImportCase{
		{"fullHistoryApplied", 7, 1, 3, false, true, 0, 0},
		{"olderPair", 6, 9, 11, false, true, 7, 8},
		{"olderPairWithGap", 6, 11, 13, false, true, 7, 8},
		{"foreignOlderWithGap", 7, 11, 13, false, true, 7, 8},
		{"foreignOlderPair", 7, 9, 11, false, true, 7, 8},
		{"foreignOverlapBelow", 7, 8, 10, false, true, 7, 8},
		{"foreignSameIDs", 7, 7, 9, false, true, 7, 8},
		{"foreignOverlapAbove", 7, 6, 8, false, true, 7, 8},
		{"foreignNewer", 7, 8, 10, false, true, 10, 11},
		{"foreignFirstActive", 7, 3, 5, false, true, 7, 8},
	} {
		t.Run(tc.name, func(t *testing.T) { fgImageImportAccepted(t, tc) })
	}
	for _, tc := range []fgImageImportCase{
		{"overlapBelow", 6, 8, 10, false, true, 7, 8},
		{"overlapAbove", 6, 8, 11, false, true, 9, 10},
		{"newerPair", 6, 8, 12, false, true, 10, 11},
		{"newerPairWithGap", 6, 4, 9, false, true, 7, 8},
		{"foreignInitialActive", 7, 1, 3, false, true, 7, 8},
		{"foreignSecondActive", 7, 2, 4, false, true, 7, 8},
		{"foreignAt", 7, 1, 8, false, true, 7, 8},
		{"sameAt", 6, 1, 8, false, true, 7, 8},
		{"sameBelow", 6, 1, 9, false, true, 7, 8},
		{"shared", 7, 1, 8, true, true, 7, 8},
		{"foreignGap", 7, 7, 9, false, true, 7, 9},
		{"initial", 7, 7, 9, false, true, 1, 2},
		{"belowFirst", 7, 7, 9, false, true, 2, 3},
		{"exhausted", 7, 7, 9, false, true, ^uint64(0) - 1, ^uint64(0)},
		{"sharedGap", 6, 7, 10, true, true, 7, 9},
	} {
		t.Run(tc.name, func(t *testing.T) { fgImageImportRefused(t, tc) })
	}
}

// An overlapping LAG import yields to the availability refusals and precedes the totals.
func TestCanonicalImageEvidenceImportPriority(t *testing.T) {
	for _, tc := range []struct {
		name  string
		kind  CanonicalImageKind
		cause CanonicalImageError
	}{
		{"totals", "STORE_INTEGRITY", "canonical image identity mismatch"},
		{"registry", "UNAVAILABLE", "canonical image registry missing"},
		{"unfinished", "UNAVAILABLE", "canonical image pair unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, owner, lag := fgImageImportWorld(t, fgImageImportCase{"", 6, 8, 10, false, true, 7, 8})
			fgImagePairView(t, w, owner, lag, 0, func(r *mdbx.Reader, pair fgImagePair) {
				candidate, changed, caps := pair.complete, owner, fgImageCaps(t)
				switch tc.name {
				case "totals":
					changed.Totals.LogicalStateBytes++
				case "registry":
					caps = nil
				case "unfinished":
					candidate = pair.early
				}
				got, probe, err := fgImageProbe(w, r, candidate, changed, caps)
				requireImageRequests(t, got, probe, err, 0)
				requireImageFailure(t, got, tc.kind, tc.cause)
			})
		})
	}
}

func TestCanonicalImageEvidencePreGenesisImport(t *testing.T) {
	for _, tc := range []struct {
		name string
		role mdbx.TreeOriginalRoleV1
	}{
		{"current", 1},
		{"lag", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := fgNew(t, [32]byte{6}, 7, 8)
			currentApplied := tc.role == 2
			if currentApplied {
				fgTuple(t, w.call(), "ACCEPTED", 2, 3)
			}
			owner, lag := fgImageOwner(t, w, currentApplied), w.emptyBinding()
			binding, generation := &owner.Binding, w.current
			if tc.role == 2 {
				binding, generation = &lag, w.lag
			}
			ref := fgImageReference(t, w, 7, 8)
			ref.OriginalRole = tc.role
			binding.Assurance = mdbx.TreeAssuranceV1{Kind: 2, Import: &ref}
			w.seedBinding(t, generation, *binding)
			fgImagePairView(t, w, owner, lag, 0, func(r *mdbx.Reader, pair fgImagePair) {
				got, probe, err := fgImageProbe(w, r, pair.complete, owner, fgImageCaps(t))
				logicalMDBXAssert(t, pair.complete.HealthyOn(r), "import refusal invalidated the reader")
				requireImageRequests(t, got, probe, err, 0)
				requireImageFailure(t, got, "STORE_INTEGRITY", CanonicalImageError("canonical image identity mismatch"))
			})
		})
	}
}

func TestCanonicalImageEvidenceImported(t *testing.T) {
	w, owner, lag := fgImageImportWorld(t, fgImageImportCase{"", 6, 7, 9, true, true, 7, 8})
	want := fgImageImportWant(t, w)
	ref := owner.Binding.Assurance.Import
	original := *ref
	logicalMDBXAssert(t, original.EvidenceID == want.Import.EvidenceID, "import evidence ID %x", original.EvidenceID)
	evidence, database, generations, role := original, original, original, original
	evidence.EvidenceID[0] ^= 1
	database.OriginalDatabaseID[0] = 5
	generations.OriginalCurrentID, generations.OriginalLagID = 9, 10
	role.OriginalRole = 2
	variants := [...]mdbx.TreeImportReferenceV1{evidence, database, generations, role}
	var retained [len(variants)]CanonicalImageResult
	fgImagePairView(t, w, owner, lag, uint64(len(variants)), func(r *mdbx.Reader, pair fgImagePair) {
		caps := fgImageCaps(t)
		for i := range variants {
			changed := owner
			changed.Binding.Assurance.Import = &variants[i]
			refused, probe, probeErr := fgImageProbe(w, r, pair.complete, changed, caps)
			retained[i] = fgImageRead(t, w, r, pair.complete, owner, caps, 1)
			requireImageRequests(t, refused, probe, probeErr, 0)
			requireImageFailure(t, refused, "STORE_INTEGRITY", CanonicalImageError("canonical image identity mismatch"))
			requireImagePresent(t, retained[i], want)
		}
		pair.complete.Current.Binding.Assurance.Import.EvidenceID[0] ^= 1
	})
	ref.EvidenceID[0] ^= 1
	owner.Binding.Assurance.Import = &original
	var fresh CanonicalImageResult
	fgImagePairView(t, w, owner, lag, 1, func(r *mdbx.Reader, pair fgImagePair) {
		fresh = fgImageRead(t, w, r, pair.complete, owner, fgImageCaps(t), 1)
	})
	for _, got := range retained {
		requireImagePresent(t, got, want)
	}
	requireImagePresent(t, fresh, want)
}

// The expected binding differs from the qualified one in the listed field alone.
func TestCanonicalImageEvidenceBindingField(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*mdbx.TreeImportReferenceV1, *mdbx.TreeNodeIDV1)
	}{
		{"originalCurrent", func(ref *mdbx.TreeImportReferenceV1, _ *mdbx.TreeNodeIDV1) { ref.OriginalCurrentID = 6 }},
		{"originalLag", func(ref *mdbx.TreeImportReferenceV1, _ *mdbx.TreeNodeIDV1) { ref.OriginalLagID = 9 }},
		{"nodeDepth", func(_ *mdbx.TreeImportReferenceV1, node *mdbx.TreeNodeIDV1) { node.Depth = 287 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, owner, lag := fgImageImportWorld(t, fgImageImportCase{"", 6, 7, 9, true, true, 7, 8})
			ref, node := *owner.Binding.Assurance.Import, *owner.Binding.Top.Node
			tc.change(&ref, &node)
			changed := owner
			changed.Binding.Assurance.Import, changed.Binding.Top.Node = &ref, &node
			fgImagePairView(t, w, owner, lag, 1, func(r *mdbx.Reader, pair fgImagePair) {
				got, probe, err := fgImageProbe(w, r, pair.complete, changed, fgImageCaps(t))
				retry := fgImageRead(t, w, r, pair.complete, owner, fgImageCaps(t), 1)
				requireImageRequests(t, got, probe, err, 0)
				requireImageFailure(t, got, "STORE_INTEGRITY", CanonicalImageError("canonical image identity mismatch"))
				requireImagePresent(t, retry, fgImageImportWant(t, w))
			})
		})
	}
}

func TestCanonicalImageEvidenceSelection(t *testing.T) {
	lag := func(c *CanonicalImageContext) { c.Authority.LagGenerationID = 11 }
	database := func(c *CanonicalImageContext) { c.Binding.DatabaseID[0]++ }
	cases := []struct {
		name   string
		change func(*CanonicalImageContext)
	}{
		{"activeGeneration", func(c *CanonicalImageContext) { c.Authority.Authority.ActiveGenerationID = 9 }},
		{"lagGeneration", lag},
		{"nextAtLag", func(c *CanonicalImageContext) { c.Authority.Authority.NextGenerationID = 2 }},
		{"nextBelowLag", func(c *CanonicalImageContext) { c.Authority.Authority.NextGenerationID = 1 }},
		{"database", database},
		{"registryBeforeLag", lag},
		{"registryBeforeDatabase", database},
		{"chain", func(c *CanonicalImageContext) { c.Binding.ChainID[0]++ }},
		{"genesis", func(c *CanonicalImageContext) { c.Binding.GenesisHash[0]++ }},
		{"version", func(c *CanonicalImageContext) { c.Binding.CommitmentVersion++ }},
		{"height", func(c *CanonicalImageContext) { c.Binding.Endpoint.Height = 1 }},
		{"endpointKind", func(c *CanonicalImageContext) { c.Binding.Endpoint.Kind = 0 }},
		{"tip", func(c *CanonicalImageContext) { c.Binding.Endpoint.BlockHash[0]++ }},
		{"work", func(c *CanonicalImageContext) { c.Binding.Endpoint.CumulativeChainwork[39]++ }},
		{"root", func(c *CanonicalImageContext) { c.Binding.RootDigest[0]++ }},
		{"node", func(c *CanonicalImageContext) { c.Binding.Top.Node.RoutingKey[0]++ }},
		{"assurance", func(c *CanonicalImageContext) { c.Binding.Assurance.Kind = 2 }},
		{"bytes", func(c *CanonicalImageContext) { c.Totals.LogicalStateBytes++ }},
		{"count", func(c *CanonicalImageContext) { c.Totals.UTXOCount++ }},
		{"lowerBytes", func(c *CanonicalImageContext) { c.Totals.LogicalStateBytes = 88 }},
		{"lowerCount", func(c *CanonicalImageContext) { c.Totals.UTXOCount = 0 }},
		{"highBytes", func(c *CanonicalImageContext) { c.Totals.LogicalStateBytes = 4294967385 }},
		{"highCount", func(c *CanonicalImageContext) { c.Totals.UTXOCount = 4294967297 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := fgNew(t, [32]byte{7}, 1, 2)
			fgTuple(t, w.call(), "ACCEPTED", 2, 3)
			owner := fgImageOwner(t, w, true)
			fgImageView(t, w, owner, 1, func(r *mdbx.Reader, pair fgImagePair) {
				changed := fgImageOwner(t, w, true)
				tc.change(&changed)
				valid := fgImageCaps(t)
				caps := valid
				kind, cause := CanonicalImageKind("STORE_INTEGRITY"), CanonicalImageError("canonical image identity mismatch")
				switch tc.name {
				case "registryBeforeLag", "registryBeforeDatabase":
					caps, kind, cause = nil, "UNAVAILABLE", "canonical image registry missing"
				case "bytes", "count", "lowerBytes", "lowerCount", "highBytes", "highCount":
					cause = "canonical image counter mismatch"
				}
				got, probe, err := fgImageProbe(w, r, pair.complete, changed, caps)
				retry := fgImageRead(t, w, r, pair.complete, owner, valid, 1)
				requireImagePresent(t, retry, fgImageWant(t, w, true))
				requireImageRequests(t, got, probe, err, 0)
				requireImageFailure(t, got, kind, cause)
			})
		})
	}
}

func TestCanonicalImageEvidenceAvailability(t *testing.T) {
	for _, name := range []string{"unfinished", "previousReader", "missingRegistry", "zeroRegistry", "pairBeforeRegistry"} {
		t.Run(name, func(t *testing.T) {
			w := fgNew(t, [32]byte{7}, 1, 2)
			applied := name != "unfinished" && name != "pairBeforeRegistry"
			if applied {
				fgTuple(t, w.call(), "ACCEPTED", 2, 3)
			}
			owner := fgImageOwner(t, w, applied)
			var previous mdbx.TreePairQualificationV1
			if name == "previousReader" {
				fgImageView(t, w, owner, 1, func(r *mdbx.Reader, pair fgImagePair) {
					previous = pair.complete
					got := fgImageRead(t, w, r, previous, owner, fgImageCaps(t), 1)
					requireImagePresent(t, got, fgImageWant(t, w, applied))
				})
			}
			fgImageView(t, w, owner, 1, func(r *mdbx.Reader, pair fgImagePair) {
				match, err := r.MatchesTreeDatabaseIDV1(w.database)
				logicalMDBXAssert(t, match && err == nil, "active reader identity %v/%v", match, err)
				caps := fgImageCaps(t)
				candidate, cause := pair.complete, CanonicalImageError("canonical image pair unavailable")
				switch name {
				case "unfinished":
					candidate = pair.early
				case "pairBeforeRegistry":
					candidate, caps = pair.early, nil
				case "previousReader":
					candidate = previous
				case "zeroRegistry":
					caps, cause = new(CandidateRootCapRegistry), "canonical image registry missing"
				case "missingRegistry":
					caps, cause = nil, "canonical image registry missing"
				}
				fgImageAvailability(t, w, r, pair, candidate, caps, cause)
			})
		})
	}
}

func fgImageAvailability(t *testing.T, w *fgWorld, r *mdbx.Reader, pair fgImagePair, candidate mdbx.TreePairQualificationV1, caps *CandidateRootCapRegistry, cause CanonicalImageError) {
	t.Helper()
	match := candidate.Current.Generation == 1 && candidate.Lag.Generation == 2 &&
		candidate.Current.Role == 1 && candidate.Lag.Role == 2 &&
		reflect.DeepEqual(candidate.Current.Binding, pair.complete.Current.Binding) &&
		reflect.DeepEqual(candidate.Lag.Binding, pair.complete.Lag.Binding) &&
		candidate.Current.Counters == pair.complete.Current.Counters && candidate.Lag.Counters == pair.complete.Lag.Counters
	logicalMDBXAssert(t, match && candidate.HealthyOn(r) == (cause == "canonical image registry missing"), "availability pair mismatch")
	valid := fgImageCaps(t)
	got, probe, err := fgImageProbe(w, r, candidate, pair.owner, caps)
	retry := fgImageRead(t, w, r, pair.complete, pair.owner, valid, 1)
	requireImagePresent(t, retry, fgImageWant(t, w, pair.owner.Binding.Endpoint.Kind == 1))
	requireImageRequests(t, got, probe, err, 0)
	requireImageFailure(t, got, "UNAVAILABLE", cause)
}

func TestCanonicalImageEvidencePrivateRoles(t *testing.T) {
	w := fgNew(t, [32]byte{7}, 1, 2)
	owner := fgImageOwner(t, w, false)
	auth := &owner.Authority
	auth.Authority.NextGenerationID = 5
	auth.Authority.Phase, auth.Authority.Lifecycle = mdbx.StoragePhaseReplayV1, mdbx.StorageLifecycleRecoveryRequiredV1
	auth.Authority.Replay = &mdbx.ReplayV1{
		TargetProfile: 1, TargetGenerationID: 3, Cursor: mdbx.ReplayCursorV1{Kind: 1},
		Target: mdbx.RecoveryTargetV1{
			ChainID: w.genesis.ChainID, GenesisHash: w.genesis.GenesisHash,
			TipHeight: 1, TipHash: [32]byte{3}, CumulativeChainwork: [40]byte{39: 2},
		},
	}
	auth.TargetLagGenerationID, auth.SourceKind = 4, mdbx.TreeSourceGenesisReplayV1
	w.seedAuthority(t, *auth)
	for _, id := range []uint64{3, 4} {
		w.seed(t, 0, btMeta(0x10, id), mdbx.LogicalCounterValue(0, 0))
		w.seedBinding(t, id, w.emptyBinding())
	}
	fgImageView(t, w, owner, 0, func(r *mdbx.Reader, pair fgImagePair) {
		expected := fgImageOwner(t, w, false)
		expected.Authority.Authority.ActiveGenerationID = 3
		expected.Authority.LagGenerationID, expected.Authority.Authority.NextGenerationID = 4, 5
		got, probe, err := fgImageProbe(w, r, pair.complete, expected, fgImageCaps(t))
		logicalMDBXAssert(t, pair.complete.HealthyOn(r), "private role refusal invalidated the reader")
		requireImageRequests(t, got, probe, err, 0)
		requireImageFailure(t, got, "STORE_INTEGRITY", CanonicalImageError("canonical image identity mismatch"))
	})
}

// fgImageDetached inspects the actual result, following concrete causes as well as payloads.
func fgImageDetached(t *testing.T, value reflect.Value) {
	t.Helper()
	if value.Type() == reflect.TypeFor[*mdbx.Reader]() && !value.IsNil() {
		t.Fatal("canonical image retained a borrowed reader")
	}
	switch value.Kind() {
	case reflect.Pointer, reflect.Interface:
		if !value.IsNil() {
			fgImageDetached(t, value.Elem())
		}
	case reflect.Map:
		if !value.IsNil() {
			t.Fatal("canonical image retained a map")
		}
	case reflect.Struct:
		for i := 0; i < value.NumField(); i++ {
			fgImageDetached(t, value.Field(i))
		}
	case reflect.Slice, reflect.Array:
		if value.Type().Elem().Kind() != reflect.Uint8 {
			for i := 0; i < value.Len(); i++ {
				fgImageDetached(t, value.Index(i))
			}
		}
	default:
		return
	}
}

// fgImageNextView observes the same handle before diagnostics or reopening.
func fgImageNextView(w *fgWorld) (bool, error) {
	entered := false
	err := w.s.View(func(*mdbx.Reader) error {
		entered = true
		return nil
	})
	return entered, err
}

func fgImageEngine(t *testing.T, err error, class mdbx.EngineClass, code int) *mdbx.EngineError {
	t.Helper()
	var engine *mdbx.EngineError
	logicalMDBXAssert(t, errors.As(err, &engine) && engine != nil && engine.Class == class && engine.Code == code &&
		engine.Operation == "get" && !engine.ReopenRequired, "native error %v, want get %s/%d", err, class, code)
	return engine
}

// fgImageRetainsEngine permits wrappers only if the original engine error remains the first typed match.
func fgImageRetainsEngine(err error, want *mdbx.EngineError) bool {
	var first *mdbx.EngineError
	return errors.As(err, &first) && first == want && errors.Is(err, want) && singleImageCause(err, want)
}

func TestCanonicalImageEvidenceInactiveReader(t *testing.T) {
	w := fgNew(t, [32]byte{7}, 1, 2)
	fgTuple(t, w.call(), "ACCEPTED", 2, 3)
	owner := fgImageOwner(t, w, true)
	caps := fgImageCaps(t)
	var earlier, first, probeErr error
	var got CanonicalImageResult
	var probe mdbx.PairReadObservation
	key := append([]byte{0x12}, make([]byte, 32)...)
	damage, fixtureErr := mdbx.FixtureSelectedDamage(w.s, w.owner, mdbx.SelectedDamageGetEIO, 0, key, func() {
		first = w.owner.WithOperation(mdbx.TreeOperation, func(a *mdbx.OperationAccount) error {
			return w.s.View(func(r *mdbx.Reader) error {
				pair := fgImageQualify(t, w, r, a, owner, w.emptyBinding())
				_, _, earlier = r.Get(mdbx.TreeSchemaV1DBIs()[0], key)
				got, probe, probeErr = fgImageProbe(w, r, pair.complete, owner, caps)
				return nil
			})
		})
	})
	entered, next := fgImageNextView(w)
	logicalMDBXAssert(t, fixtureErr == nil && damage.Faults == 1, "earlier read injection %v/%+v", fixtureErr, damage)
	requireImageRequests(t, got, probe, probeErr, 0)
	engine := fgImageEngine(t, earlier, "IO", 5)
	logicalMDBXAssert(t, fgImageRetainsEngine(first, engine), "view lost earlier read failure: %v", first)
	logicalMDBXAssert(t, !entered && fgImageRetainsEngine(next, engine), "next view lost earlier read failure: %v/%v", entered, next)
	inactive := fgImageEngine(t, got.Cause, "InvalidInput", 22)
	logicalMDBXAssert(t, inactive.Diagnostic == "Reader is not active", "inactive diagnostic %q", inactive.Diagnostic)
	logicalMDBXAssert(t, inactive.Cause == nil && inactive.TreeObservation == nil, "inactive reader cause %v, tree observation %+v", inactive.Cause, inactive.TreeObservation)
	requireImageFailure(t, got, "UNAVAILABLE", inactive)
	btReservationsReleased(t, w.owner)
}

type fgImageDamage struct {
	name  string
	row   []byte
	class mdbx.EngineClass
	code  int
	cause error
}

func TestCanonicalImageEvidenceDamage(t *testing.T) {
	for _, tc := range []fgImageDamage{
		{name: "emptyAbsent", cause: errLogicalMDBXAbsentCounter},
		{name: "absent", cause: errLogicalMDBXAbsentCounter},
		{name: "width", row: make([]byte, 15), class: "Integrity", code: -30796},
		{name: "maximum", row: mdbx.LogicalCounterValue(^uint64(0), 1), cause: CanonicalImageError("canonical image counter mismatch")},
		{name: "excessCount", row: mdbx.LogicalCounterValue(86545430, 1545455), cause: CanonicalImageError("canonical image counter mismatch")},
		{name: "count", row: mdbx.LogicalCounterValue(89, 2), cause: CanonicalImageError("canonical image counter mismatch")},
		{name: "total", row: mdbx.LogicalCounterValue(90, 1), cause: CanonicalImageError("canonical image counter mismatch")},
		{name: "lowerBytes", row: mdbx.LogicalCounterValue(88, 1), cause: CanonicalImageError("canonical image counter mismatch")},
		{name: "highBytes", row: mdbx.LogicalCounterValue(4294967385, 1), cause: CanonicalImageError("canonical image counter mismatch")},
		{name: "highCount", row: mdbx.LogicalCounterValue(89, 4294967297), cause: CanonicalImageError("canonical image counter mismatch")},
		{name: "io", class: "IO", code: 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fgImageDamagedRead(t, tc)
		})
	}
}

// fgImageDamagedRead holds the verified operand fixed while changing only the stored observation.
func fgImageDamagedRead(t *testing.T, tc fgImageDamage) {
	t.Helper()
	w := fgNew(t, [32]byte{7}, 1, 2)
	applied := tc.name != "emptyAbsent"
	if applied {
		fgTuple(t, w.call(), "ACCEPTED", 2, 3)
	}
	requireImagePresent(t, fgImageCapture(t, w, applied), fgImageWant(t, w, applied))
	owner, registry := fgImageOwner(t, w, applied), fgImageCaps(t).ImageRegistry()
	key := btMeta(0x10, w.current)
	scenario := mdbx.SelectedDamageProbeOnly
	var faults uint64
	if tc.class == "IO" {
		scenario, faults = mdbx.SelectedDamageGetEIO, 1
	} else {
		w.seed(t, 0, key, tc.row)
	}
	var got CanonicalImageResult
	var first error
	probe, fixtureErr := mdbx.FixtureSelectedDamage(w.s, w.owner, scenario, 0, key, func() {
		first = w.s.View(func(r *mdbx.Reader) error {
			got = readCanonicalImageCounters(r, owner, registry)
			return nil
		})
	})
	entered, next := fgImageNextView(w)
	logicalMDBXAssert(t, fixtureErr == nil && probe.Faults == faults && probe.OldGets == ([8]uint64{0: 1}) &&
		probe.OldPulls == ([8]uint64{}) && probe.NodeGets == 0 && probe.NodePulls == 0, "counter requests %+v/%v", probe, fixtureErr)
	fgImageDetached(t, reflect.ValueOf(got))
	if tc.class == "" {
		requireImageFailure(t, got, "STORE_INTEGRITY", tc.cause)
		if errors.Is(tc.cause, errLogicalMDBXAbsentCounter) {
			logicalMDBXAssert(t, got.Cause.Error() == "stored canonical image counter absent" && stepSameError(errors.Unwrap(got.Cause), tc.cause), "absent image counter cause %v", got.Cause)
		}
		logicalMDBXAssert(t, first == nil && entered && next == nil, "logical disagreement changed view availability: %v/%v/%v", first, entered, next)
		return
	}
	engine := fgImageEngine(t, first, tc.class, tc.code)
	kind := CanonicalImageKind("STORE_INTEGRITY")
	if tc.class == "IO" {
		kind = "UNAVAILABLE"
	}
	requireImageFailure(t, got, kind, engine)
	logicalMDBXAssert(t, fgImageRetainsEngine(got.Cause, engine), "counter failure changed the first native error: %v", got.Cause)
	logicalMDBXAssert(t, !entered && fgImageRetainsEngine(next, engine), "next view lost native failure: %v/%v", entered, next)
	if tc.class == "IO" {
		w.reopen(t)
		w.read(t, 0, key, mdbx.LogicalCounterValue(89, 1))
	}
}
