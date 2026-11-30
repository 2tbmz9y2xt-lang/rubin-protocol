//go:build cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"maps"
	"path/filepath"
	"slices"
	"testing"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

type candidateScene struct {
	world          *btWorld
	seed           blockTreeRequestV1
	parent         mdbx.TreeEndpointV1
	entries        map[Outpoint]UtxoEntry
	funding, other Outpoint
	key            *MLDSA87Keypair
	cov            []byte
}

func newCandidateScene(t *testing.T, height uint64) candidateScene {
	t.Helper()
	w := btNew(t)
	key := icbKeyV1(t)
	cov := p2pkCovenantDataForPubkey(key.PubkeyBytes())
	seed, cb, ordinary := icbSeedV1(t, w, cov, height)
	a, b := Outpoint{Txid: ordinary.id}, Outpoint{Txid: ordinary.id, Vout: 1}
	entries := map[Outpoint]UtxoEntry{
		{Txid: cb.id}: btEntry(7, 0, validP2PKCovenantData(), height-1, true),
		a:             btEntry(1000, 0, cov, height-1, false),
		b:             btEntry(2000, 0, cov, height-1, false),
	}
	return candidateScene{w, seed, seed.Endpoint, entries, a, b, key, cov}
}

func candidateInput(t *testing.T, raw []byte, parent mdbx.TreeEndpointV1) CandidateRootInput {
	t.Helper()
	height := parent.Height + 1
	frozen, err := FreezeCandidateRootRotation(height, DefaultRotationProvider{})
	logicalMDBXAssert(t, err == nil, "freeze candidate rotation: %v", err)
	registry, err := NewCandidateRootCapRegistry(nil)
	logicalMDBXAssert(t, err == nil, "candidate cap registry: %v", err)
	return CandidateRootInput{
		Raw: raw, Selection: mdbx.CandidateRootParentV1{DatabaseID: [32]byte{7}, Generation: 1, Height: height, Parent: parent},
		ExpectedTarget: POW_LIMIT, ParentTimestamps: slices.Repeat([]uint64{blockStepsMedian}, int(min(height, 11))),
		CapRegistry: registry, Registry: DefaultSuiteRegistry(), Rotation: frozen,
	}
}

func candidateFrame(t *testing.T, parent mdbx.TreeEndpointV1, payout uint64, others ...[]byte) ([]byte, Outpoint) {
	t.Helper()
	return candidateFrameWithCovenant(t, parent, payout, validP2PKCovenantData(), others...)
}

func candidateFrameWithCovenant(t *testing.T, parent mdbx.TreeEndpointV1, payout uint64, cov []byte, others ...[]byte) ([]byte, Outpoint) {
	t.Helper()
	commit := initial148BlockWitnessCommit(t, others...)
	cb := coinbaseTxWithOutputs(uint32(parent.Height+1), []testOutput{
		{value: payout, covenantType: 0, covenantData: cov},
		{covenantType: 2, covenantData: commit[:]},
	})
	raw := initial148BlockFrame(t, append([][]byte{cb}, others...), func(h *initial148BlockHead) { h.parent = parent.BlockHash })
	return raw, Outpoint{Txid: testTxID(t, cb)}
}

func (s candidateScene) spend(t *testing.T, nonce uint64, input Outpoint, old, next uint64) ([]byte, Outpoint) {
	t.Helper()
	tx := inputViewTx(nonce, input)
	tx.Outputs[0] = TxOutput{Value: next, CovenantType: 0, CovenantData: s.cov}
	raw := icbSignV1(t, s.key, tx, old)
	return raw, Outpoint{Txid: testTxID(t, raw)}
}

func (s candidateScene) body(t *testing.T, spends int, payout uint64) (CandidateRootInput, [32]byte) {
	t.Helper()
	final := maps.Clone(s.entries)
	h := s.parent.Height + 1
	var other [][]byte
	if spends > 0 {
		raw, created := s.spend(t, 11, s.funding, 1000, 990)
		other = append(other, raw)
		delete(final, s.funding)
		if spends > 1 {
			raw, created = s.spend(t, 12, created, 990, 980)
			other = append(other, raw)
			final[created] = btEntry(980, 0, s.cov, h, false)
		} else {
			final[created] = btEntry(990, 0, s.cov, h, false)
		}
	}
	raw, cb := candidateFrame(t, s.parent, payout, other...)
	final[cb] = btEntry(payout, 0, validP2PKCovenantData(), h, true)
	return candidateInput(t, raw, s.parent), canonicalUTXORoot(final)
}

func candidateRootOK(t *testing.T, r *mdbx.Reader, o *mdbx.OperationReservationOwner, in CandidateRootInput, want [32]byte) [32]byte {
	t.Helper()
	tail := [40]byte(in.Raw[108:148])
	got, err := DeriveCandidateUTXORootV1(r, o, in)
	initial148Unchanged(t, in.Raw[108:148], tail[:])
	logicalMDBXAssert(t, err == nil && got == want, "candidate digest %x/%v, want %x", got, err, want)
	return got
}

func candidateAssertTxError(t *testing.T, err error, code ErrorCode, diagnostic string) *TxError {
	t.Helper()
	var tx *TxError
	logicalMDBXAssert(t, errors.As(err, &tx) && tx != nil && any(err) == any(tx) && tx.Code == code && tx.Msg == diagnostic,
		"candidate error %T/%v, want %s/%q", err, err, code, diagnostic)
	return tx
}

func candidateTxError(t *testing.T, r *mdbx.Reader, o *mdbx.OperationReservationOwner, in CandidateRootInput, code ErrorCode, diagnostic string) *TxError {
	t.Helper()
	tail := [40]byte(in.Raw[108:148])
	got, err := DeriveCandidateUTXORootV1(r, o, in)
	initial148Unchanged(t, in.Raw[108:148], tail[:])
	logicalMDBXAssert(t, got == [32]byte{}, "candidate error returned digest %x", got)
	tx := candidateAssertTxError(t, err, code, diagnostic)
	_, _, logical := InspectCandidateRootFailure(err)
	logicalMDBXAssert(t, !logical, "candidate transaction error classified as logical state failure: %v", err)
	return tx
}

func mustCandidateCode(t *testing.T, err error) ErrorCode {
	t.Helper()
	var te *TxError
	logicalMDBXAssert(t, errors.As(err, &te) && te != nil && any(err) == any(te), "candidate error type %T: %v", err, err)
	return te.Code
}

func candidateView(t *testing.T, w *btWorld, use func(*mdbx.Reader)) {
	t.Helper()
	err := w.s.View(func(r *mdbx.Reader) error { use(r); return nil })
	logicalMDBXAssert(t, err == nil, "candidate View: %v", err)
}

func candidateRefusalThenRoot(t *testing.T, w *btWorld, in, next CandidateRootInput, want [32]byte, code ErrorCode, diagnostic string) {
	t.Helper()
	candidateView(t, w, func(r *mdbx.Reader) {
		candidateTxError(t, r, w.owner, in, code, diagnostic)
		candidateRootOK(t, r, w.owner, next, want)
		btReservationsReleased(t, w.owner)
	})
}

func TestCandidateRootResult(t *testing.T) {
	s := newCandidateScene(t, 5)
	full, want := s.body(t, 2, 20)
	coinbase, coinbaseWant := s.body(t, 0, 1)
	t.Run("unsolved", func(t *testing.T) { candidateUnsolved(t, s, full, want) })
	t.Run("header_tail", func(t *testing.T) {
		first, second := full, full
		first.Raw, second.Raw = bytes.Clone(full.Raw), bytes.Clone(full.Raw)
		copy(first.Raw[108:140], want[:])
		copy(second.Raw[108:148], bytes.Repeat([]byte{0xa5}, 40))
		candidateView(t, s.world, func(r *mdbx.Reader) {
			candidateRootOK(t, r, s.world.owner, first, want)
			candidateRootOK(t, r, s.world.owner, second, want)
		})
		initial148Unchanged(t, first.Raw[148:], second.Raw[148:])
	})
	t.Run("final_map", func(t *testing.T) { candidateUnchanged(t, s, full, want) })
	t.Run("coinbase_only", func(t *testing.T) {
		candidateView(t, s.world, func(r *mdbx.Reader) { candidateRootOK(t, r, s.world.owner, coinbase, coinbaseWant) })
	})
	t.Run("membership", func(t *testing.T) { candidateMembership(t, s) })
	t.Run("active_simplicity", candidateActiveSimplicity)
	t.Run("variant/payout", func(t *testing.T) { candidateVariant(t, s, full, want, 21, 2) })
	t.Run("variant/without_last_spend", func(t *testing.T) { candidateVariant(t, s, full, want, 20, 1) })
}

func candidateActiveSimplicity(t *testing.T) {
	w := btNew(t)
	f := icbH5VariantV1(t, w, icbH5OptsV1{vault: true, simplicity: 1})
	in := candidateInput(t, f.in.Raw, f.in.Parent)
	in.AlreadyGenerated, in.ChainID = f.in.AlreadyGenerated, f.in.ChainID
	var err error
	in.Rotation, err = FreezeCandidateRootRotation(f.h, activeSimplicityRotation(in.ChainID, 1))
	logicalMDBXAssert(t, err == nil, "freeze candidate Simplicity deployment: %v", err)
	unavailable := in
	unavailable.Rotation, err = FreezeCandidateRootRotation(f.h, &candidateFreezeProvider{err: errors.New("deployment source unavailable")})
	logicalMDBXAssert(t, err == nil, "freeze unavailable Simplicity deployment: %v", err)
	want := icbRootV1(f.finalLeaves)
	candidateView(t, w, func(r *mdbx.Reader) {
		failure := candidateTxError(t, r, w.owner, unavailable, "TX_ERR_COVENANT_TYPE_INVALID", "CORE_SIMPLICITY deployment lookup failure")
		logicalMDBXAssert(t, failure.Cause() == TxErrorCauseSimplicityDeploymentUnavailable, "candidate Simplicity deployment cause: %v", failure.Cause())
		candidateRootOK(t, r, w.owner, in, want)
		btReservationsReleased(t, w.owner)
	})
}

func candidateVariant(t *testing.T, s candidateScene, in CandidateRootInput, original [32]byte, payout uint64, spends int) {
	t.Helper()
	txs := candidateFullSpends(t, in.Raw)
	raw, coinbase := candidateFrame(t, s.parent, payout, txs[:spends]...)
	in.Raw = raw
	final := maps.Clone(s.entries)
	delete(final, s.funding)
	final[coinbase] = btEntry(payout, 0, validP2PKCovenantData(), 5, true)
	value := uint64(990)
	if spends == 2 {
		value = 980
	}
	final[Outpoint{Txid: testTxID(t, txs[spends-1])}] = btEntry(value, 0, s.cov, 5, false)
	want := canonicalUTXORoot(final)
	logicalMDBXAssert(t, want != original, "candidate variant has the original oracle digest")
	candidateView(t, s.world, func(r *mdbx.Reader) { candidateRootOK(t, r, s.world.owner, in, want) })
}

func candidateFullSpends(t *testing.T, raw []byte) [2][]byte {
	t.Helper()
	logicalMDBXAssert(t, len(raw) >= 149 && raw[148] == 3, "candidate variant requires three framed transactions")
	offset := 149
	_, _, _, _, err := parseBlockTx(raw, &offset)
	logicalMDBXAssert(t, err == nil, "candidate variant coinbase: %v", err)
	var spends [2][]byte
	for i := range spends {
		start := offset
		_, _, _, _, err := parseBlockTx(raw, &offset)
		logicalMDBXAssert(t, err == nil, "candidate variant spend %d: %v", i, err)
		spends[i] = raw[start:offset]
	}
	logicalMDBXAssert(t, offset == len(raw), "candidate variant trailing bytes")
	return spends
}

func candidateUnsolved(t *testing.T, s candidateScene, in CandidateRootInput, want [32]byte) {
	t.Helper()
	in.Raw = bytes.Clone(in.Raw)
	in.ExpectedTarget[0] = 0x7f
	copy(in.Raw[76:108], in.ExpectedTarget[:])
	found := false
	for nonce := uint64(0); nonce < 64; nonce++ {
		binary.LittleEndian.PutUint64(in.Raw[140:148], nonce)
		hash := sha3.Sum256(in.Raw[:148])
		if bytes.Compare(hash[:], in.ExpectedTarget[:]) >= 0 {
			found = true
			break
		}
	}
	logicalMDBXAssert(t, found, "fixture nonce search exhausted")
	initial148BlockWantError(t, "unsolved input", Initial148PowCheck(in.Raw[:148], in.ExpectedTarget), "BLOCK_ERR_POW_INVALID", "pow invalid")
	candidateView(t, s.world, func(r *mdbx.Reader) {
		root := candidateRootOK(t, r, s.world.owner, in, want)
		logicalMDBXAssert(t, candidateSolved(t, s.world, r, in, root) == nil, "solved composer acceptance")
	})
}

func candidateSolved(t *testing.T, w *btWorld, reader *mdbx.Reader, in CandidateRootInput, root [32]byte) error {
	t.Helper()
	producerBody := sha3.Sum256(in.Raw[148:])
	in.Raw = candidateMineRoot(t, in.Raw, root)
	logicalMDBXAssert(t, Initial148PowCheck(in.Raw[:148], in.ExpectedTarget) == nil, "solved composer PoW")
	solvedBody := sha3.Sum256(in.Raw[148:])
	logicalMDBXAssert(t, solvedBody == producerBody, "solved composer body digest %x, producer body digest %x", solvedBody, producerBody)
	_, _, _, count, err := initial148Frame(in.Raw)
	logicalMDBXAssert(t, err == nil, "solved frame: %v", err)
	complete := candidateCompleteInput(in)
	solvedErr := w.owner.WithOperation(mdbx.TreeOperation, func(a *mdbx.OperationAccount) error {
		_, err := withInitial148CompleteBlockV1(a, complete, func(validate func(*mdbx.Reader) (*initial148CompleteBlockResultV1, error)) error {
			result, err := validate(reader)
			if err == nil {
				logicalMDBXAssert(t, result != nil && result.summary.TxCount == count, "solved composer result")
			}
			return err
		})
		return err
	})
	t.Logf("producer body %x; solved body %x header %x root %x PoW verified; solved outcome %v", producerBody, solvedBody, complete.Endpoint.BlockHash, root, solvedErr)
	return solvedErr
}

func candidateMineRoot(t *testing.T, raw []byte, root [32]byte) []byte {
	t.Helper()
	h, err := ParseInitial148HeaderBytes(raw[:148])
	logicalMDBXAssert(t, err == nil, "solved header parse: %v", err)
	header := initial148BlockHead{version: h.Version, parent: h.PrevBlockHash, merkle: h.MerkleRoot, target: h.Target, timestamp: h.Timestamp, root: root}
	return append(initial148BlockMine(t, header), raw[148:]...)
}

func candidateCompleteInput(in CandidateRootInput) initial148CompleteBlockInputV1 {
	s := in.Selection
	work := s.Parent.CumulativeChainwork
	work[38]++
	return initial148CompleteBlockInputV1{
		Raw: in.Raw, Height: s.Height, Parent: s.Parent, ParentHash: s.Parent.BlockHash,
		ExpectedTarget: in.ExpectedTarget, ParentTimestamps: in.ParentTimestamps, DatabaseID: s.DatabaseID, Generation: s.Generation,
		CapRegistry: &in.CapRegistry.registry, Registry: in.Registry, Rotation: in.Rotation.rotation,
		ChainID: in.ChainID, AlreadyGenerated: in.AlreadyGenerated,
		Endpoint: mdbx.TreeEndpointV1{Kind: 1, Height: s.Height, BlockHash: sha3.Sum256(in.Raw[:148]), CumulativeChainwork: work},
	}
}

func candidateUnchanged(t *testing.T, s candidateScene, in CandidateRootInput, want [32]byte) {
	t.Helper()
	before, err := s.world.s.Inspect()
	logicalMDBXAssert(t, err == nil, "candidate prestate: %v", err)
	raw := bytes.Clone(in.Raw)
	candidateView(t, s.world, func(r *mdbx.Reader) {
		rows := candidateParentSnapshot(t, r, s.seed)
		candidateRootOK(t, r, s.world.owner, in, want)
		candidateRootOK(t, r, s.world.owner, in, want)
		tip, err := r.CanonicalTipV1(s.seed.Generation)
		logicalMDBXAssert(t, err == nil && tip != nil && tip.Height == s.parent.Height && tip.BlockHash == s.parent.BlockHash, "canonical tip after candidate calls: %+v/%v", tip, err)
		for _, row := range rows {
			candidateReadExact(t, r, row.rank, row.key, row.value)
		}
		candidateAssertParentRows(t, r, s)
	})
	after, err := s.world.s.Inspect()
	logicalMDBXAssert(t, err == nil && before.RecentTxnID == after.RecentTxnID && before.DBIs == after.DBIs, "candidate mutated store: %v", err)
	initial148Unchanged(t, in.Raw, raw)
	btReservationsReleased(t, s.world.owner)
}

type candidateRowSnapshot struct {
	rank       uint8
	key, value []byte
}

func candidateParentSnapshot(t *testing.T, r *mdbx.Reader, seed blockTreeRequestV1) []candidateRowSnapshot {
	t.Helper()
	tip, err := mdbx.HeightKey(seed.Generation, seed.Height)
	logicalMDBXAssert(t, err == nil, "snapshot tip key: %v", err)
	index, err := mdbx.CanonicalOwnerKey(seed.Generation, seed.Block)
	logicalMDBXAssert(t, err == nil, "snapshot owner key: %v", err)
	rows := []candidateRowSnapshot{{2, tip, nil}, {3, seed.Block[:], nil}, {4, seed.Block[:], nil}, {5, mdbx.UndoManifestKey(seed.Block), nil}, {7, index, nil}}
	for _, key := range [][]byte{{0}, {1}, {2}, {3}, btMeta(16, 1), btMeta(16, 2), btMeta(17, 1), btMeta(17, 2)} {
		rows = append(rows, candidateRowSnapshot{0, key, nil})
	}
	for i := range rows {
		row := &rows[i]
		value, found, err := r.Get(mdbx.TreeSchemaV1DBIs()[row.rank], row.key)
		logicalMDBXAssert(t, err == nil && found, "snapshot row %d/%x: %t/%v", row.rank, row.key, found, err)
		row.value = value
	}
	return rows
}

func candidateAssertParentRows(t *testing.T, r *mdbx.Reader, s candidateScene) {
	t.Helper()
	leaves := map[[36]byte][]byte{}
	for op, row := range s.entries {
		icbLeafKindV1(leaves, op, row.Value, row.CovenantType, row.CovenantData, row.CreationHeight, row.CreatedByCoinbase)
		candidateReadExact(t, r, 1, btUTXOKey(1, op), btValue(btFrame(row.Value, row.CovenantType, row.CovenantData), row.CreationHeight, row.CreatedByCoinbase))
	}
	root, present, err := r.ReadTreeRootBindingV1(1)
	logicalMDBXAssert(t, err == nil && present && root.RootDigest == canonicalUTXORoot(s.entries) && root.Endpoint == s.parent, "candidate changed binding: %v/%+v", err, root)
	icbRootV1(leaves, func(id mdbx.TreeNodeIDV1, value []byte) {
		key, err := mdbx.TreeNodeKey(1, id)
		logicalMDBXAssert(t, err == nil, "parent node key: %v", err)
		candidateReadExact(t, r, 8, key, value)
	})
}

func candidateReadExact(t *testing.T, r *mdbx.Reader, rank uint8, key, want []byte) {
	t.Helper()
	got, present, err := r.Get(mdbx.TreeSchemaV1DBIs()[rank], key)
	logicalMDBXAssert(t, err == nil && present == (want != nil) && bytes.Equal(got, want), "candidate row %d/%x: %x/%v/%v, want %x", rank, key, got, present, err, want)
}

func candidateMembership(t *testing.T, s candidateScene) {
	t.Helper()
	id, payload := [32]byte{0x75}, []byte("B")
	hash := sha3.Sum256(payload)
	commit, chunk := inputViewTx(17, s.funding), inputViewTx(18, s.other)
	commit.TxKind, commit.DaCommitCore = 1, &DaCommitCore{DaID: id, ChunkCount: 1}
	commit.Outputs = []TxOutput{{Value: 990, CovenantType: 0, CovenantData: s.cov}, {CovenantType: 0x0103, CovenantData: hash[:]}}
	chunk.TxKind, chunk.DaChunkCore, chunk.DaPayload = 2, &DaChunkCore{DaID: id, ChunkHash: hash}, payload
	chunk.Outputs = nil
	first, second := icbSignV1(t, s.key, commit, 1000), icbSignV1(t, s.key, chunk, 2000)
	raw, cb := candidateFrame(t, s.parent, 1, first, second)
	final := maps.Clone(s.entries)
	delete(final, s.funding)
	delete(final, s.other)
	final[cb] = btEntry(1, 0, validP2PKCovenantData(), 5, true)
	final[Outpoint{Txid: testTxID(t, first)}] = btEntry(990, 0, s.cov, 5, false)
	candidateView(t, s.world, func(r *mdbx.Reader) {
		candidateRootOK(t, r, s.world.owner, candidateInput(t, raw, s.parent), canonicalUTXORoot(final))
	})
}

type candidateOrderCase struct {
	name, msg string
	raw       []byte
	code      ErrorCode
}

func TestCandidateRootOrder(t *testing.T) {
	s := newCandidateScene(t, 5)
	next, want := s.body(t, 0, 1)
	for _, row := range append(candidateHeaderCases(t, s), candidateBlockResourceCases(t, s)...) {
		t.Run(row.name, func(t *testing.T) {
			in := candidateInput(t, row.raw, s.parent)
			candidateRefusalThenRoot(t, s.world, in, next, want, row.code, row.msg)
		})
	}
	t.Run("transaction_before_subsidy", func(t *testing.T) {
		in, next, want := candidateSpendOrderInputs(t, s)
		candidateRefusalThenRoot(t, s.world, in, next, want, "TX_ERR_MISSING_UTXO", "utxo not found")
	})
	t.Run("subsidy_before_law", func(t *testing.T) {
		w, in, next, want := candidateSubsidyOrderInputs(t)
		candidateRefusalThenRoot(t, w, in, next, want, "BLOCK_ERR_SUBSIDY_EXCEEDED", "coinbase outputs exceed subsidy+fees bound")
	})
	t.Run("already_generated", candidateAlreadyGenerated)
	t.Run("da_bytes", func(t *testing.T) { candidateDABytes(t, s, false) })
	t.Run("timestamp_before_da_bytes", func(t *testing.T) { candidateDABytes(t, s, true) })
}

// A later coinbase-shaped transaction with no outputs is not a coinbase match:
// the nonce rule sees it before the forbidden coinbase prevout rule, while a
// genuine later coinbase stays a placement refusal.
func TestCandidateRootCoinbasePredicate(t *testing.T) {
	s := newCandidateScene(t, 5)
	next, want := s.body(t, 0, 1)
	later := func(nonce uint64, outputs []TxOutput) []byte {
		tx := &Tx{
			Version: TX_WIRE_VERSION, TxNonce: nonce, Locktime: uint32(s.parent.Height + 1), Outputs: outputs,
			Inputs: []TxInput{{PrevVout: 0xffff_ffff, Sequence: 0xffff_ffff}},
		}
		raw, err := MarshalTx(tx)
		logicalMDBXAssert(t, err == nil, "later coinbase-shaped marshal: %v", err)
		return raw
	}
	genuine := later(0, []TxOutput{{Value: 1, CovenantType: COV_TYPE_P2PK, CovenantData: validP2PKCovenantData()}})
	for _, row := range []struct {
		name, message string
		code          ErrorCode
		raw           []byte
	}{
		{"zero_output_nonce", "tx_nonce must be >= 1 for non-coinbase", "TX_ERR_TX_NONCE_INVALID", later(0, nil)},
		{"zero_output_prevout", "coinbase prevout encoding forbidden in non-coinbase", "TX_ERR_PARSE", later(1, nil)},
		{"genuine_coinbase", "coinbase-like tx is only allowed at index 0", "BLOCK_ERR_COINBASE_INVALID", genuine},
	} {
		t.Run(row.name, func(t *testing.T) {
			raw, _ := candidateFrame(t, s.parent, 1, row.raw)
			candidateRefusalThenRoot(t, s.world, candidateInput(t, raw, s.parent), next, want, row.code, row.message)
		})
	}
}

func candidateHeaderCases(t *testing.T, s candidateScene) []candidateOrderCase {
	t.Helper()
	in, _ := s.body(t, 0, 1)
	target, link := bytes.Clone(in.Raw), bytes.Clone(in.Raw)
	target[76], target[4] = 0x7f, target[4]^1
	link[4], link[36] = link[4]^1, link[36]^1
	witness := candidateWitnessFault(t, s, nil)
	merkle := bytes.Clone(witness)
	merkle[36] ^= 1
	commit := initial148BlockWitnessCommit(t)
	wrong := commit
	wrong[0] ^= 1
	return []candidateOrderCase{
		{"trailing_bytes", "trailing bytes after tx list", append(target, 0), "BLOCK_ERR_PARSE"},
		{"target", "target mismatch", target, "BLOCK_ERR_TARGET_INVALID"},
		{"linkage", "prev_block_hash mismatch", link, "BLOCK_ERR_LINKAGE_INVALID"},
		{"merkle", "merkle_root mismatch", merkle, "BLOCK_ERR_MERKLE_INVALID"},
		{"witness", "coinbase witness commitment missing or duplicated", witness, "BLOCK_ERR_WITNESS_COMMITMENT"},
		{"witness_wrong_bytes", "coinbase witness commitment missing or duplicated", candidateWitnessFault(t, s, [][32]byte{wrong}), "BLOCK_ERR_WITNESS_COMMITMENT"},
		{"witness_duplicate", "coinbase witness commitment missing or duplicated", candidateWitnessFault(t, s, [][32]byte{commit, commit}), "BLOCK_ERR_WITNESS_COMMITMENT"},
	}
}

func candidateWitnessFault(t *testing.T, s candidateScene, commits [][32]byte) []byte {
	t.Helper()
	outs := []testOutput{{value: 1, covenantType: 0, covenantData: validP2PKCovenantData()}}
	for i := range commits {
		outs = append(outs, testOutput{covenantType: 2, covenantData: commits[i][:]})
	}
	cb := coinbaseTxWithOutputs(5, outs)
	return initial148BlockFrame(t, [][]byte{cb}, func(h *initial148BlockHead) {
		h.parent, h.timestamp = s.parent.BlockHash, blockStepsMedian
	})
}

func candidateBlockResourceCases(t *testing.T, s candidateScene) []candidateOrderCase {
	t.Helper()
	a, b, p := blockStepsIDs[0], blockStepsIDs[1], []byte{0x42}
	good, bad := blockStepsChunk(a, 0, p, sha3.Sum256(p)), blockStepsChunk(b, 0, p, [32]byte{})
	invalidPayload := blockStepsCommit(a, 1, blockStepsDAOut([32]byte{3}))
	frame := func(txs ...[]byte) []byte {
		return initial148BlockFrame(t, append([][]byte{initial148BlockCoinbase(t, txs...)}, txs...), func(h *initial148BlockHead) { h.parent = s.parent.BlockHash })
	}
	anchor := frame(blockStepsAnchors(131072-31), bad)
	weight := frame(append(blockStepsWeighted(t, 68_000_001), bad)...)
	old, future := bytes.Clone(weight), bytes.Clone(anchor)
	binary.LittleEndian.PutUint64(old[68:76], blockStepsMedian)
	binary.LittleEndian.PutUint64(future[68:76], blockStepsMedian+7201)
	return []candidateOrderCase{
		{"timestamp_old", "timestamp <= MTP median", old, "BLOCK_ERR_TIMESTAMP_OLD"},
		{"timestamp_future", "timestamp exceeds future drift", future, "BLOCK_ERR_TIMESTAMP_FUTURE"},
		{"weight", "block weight exceeded", weight, "BLOCK_ERR_WEIGHT_EXCEEDED"},
		{"anchor_bytes", "anchor bytes exceeded", anchor, "BLOCK_ERR_ANCHOR_BYTES_EXCEEDED"},
		{"chunk_hash", "chunk_hash mismatch", frame(invalidPayload, good, bad), "BLOCK_ERR_DA_CHUNK_HASH_INVALID"},
		{"set", "DA chunks without DA commit", frame(invalidPayload, good, blockStepsChunk(b, 0, p, sha3.Sum256(p))), "BLOCK_ERR_DA_SET_INVALID"},
		{"incomplete", "DA chunk count mismatch", frame(blockStepsCommit(a, 2, blockStepsDAOut([32]byte{3})), good), "BLOCK_ERR_DA_INCOMPLETE"},
		{"payload", "payload commitment mismatch", frame(invalidPayload, good), "BLOCK_ERR_DA_PAYLOAD_COMMIT_INVALID"},
	}
}

func candidateDABytes(t *testing.T, s candidateScene, old bool) {
	t.Helper()
	chunks := blockStepsDABytes(32_000_001)
	cb := initial148BlockCoinbase(t, chunks...)
	var payload int
	weight := blockStepsWeight(t, cb)
	for _, raw := range chunks {
		chunk, _, _, _, err := ParseTx(raw)
		logicalMDBXAssert(t, err == nil, "DA byte fixture parse: %v", err)
		payload += len(chunk.DaPayload)
		weight += blockStepsWeight(t, raw)
	}
	first, _, _, _, err := ParseTx(chunks[0])
	logicalMDBXAssert(t, err == nil && sha3.Sum256(first.DaPayload) != first.DaChunkCore.ChunkHash && payload == 32_000_001 && weight < 68_000_000,
		"DA byte fixture payload/weight/hash: %d/%d/%v", payload, weight, err)
	raw := initial148BlockFrame(t, append([][]byte{cb}, chunks...), func(h *initial148BlockHead) { h.parent = s.parent.BlockHash })
	code, diagnostic := ErrorCode("BLOCK_ERR_WEIGHT_EXCEEDED"), "DA bytes exceeded"
	if old {
		binary.LittleEndian.PutUint64(raw[68:76], blockStepsMedian)
		code, diagnostic = "BLOCK_ERR_TIMESTAMP_OLD", "timestamp <= MTP median"
	}
	in := candidateInput(t, raw, s.parent)
	next, want := s.body(t, 0, 1)
	candidateRefusalThenRoot(t, s.world, in, next, want, code, diagnostic)
}

func candidateSpendOrderInputs(t *testing.T, s candidateScene) (CandidateRootInput, CandidateRootInput, [32]byte) {
	t.Helper()
	first, _ := s.spend(t, 1, s.funding, 1000, 990)
	op := Outpoint{Txid: [32]byte{0x99}}
	second, _ := s.spend(t, 2, op, 990, 980)
	raw, _ := candidateFrame(t, s.parent, 4_900_000_000_000_000, first, second)
	next, want := s.body(t, 0, 1)
	return candidateInput(t, raw, s.parent), next, want
}

func candidateSubsidyOrderInputs(t *testing.T) (*btWorld, CandidateRootInput, CandidateRootInput, [32]byte) {
	t.Helper()
	w, in, _, funding := candidateGrowthSetup(t, true)
	in.Raw, _ = candidateFrame(t, in.Selection.Parent, 4_900_000_000_000_000, funding.spends...)
	next, want := candidateGrowthCoinbase(t, in, funding.parents)
	return w, in, next, want
}

func candidateAlreadyGenerated(t *testing.T) {
	s := newCandidateScene(t, 2)
	in, _ := s.body(t, 0, 4_672_999_694)
	next, want := s.body(t, 0, 4_672_999_693)
	in.AlreadyGenerated = Uint128{Lo: 4_673_004_150}
	next.AlreadyGenerated = in.AlreadyGenerated
	candidateRefusalThenRoot(t, s.world, in, next, want, "BLOCK_ERR_SUBSIDY_EXCEEDED", "coinbase outputs exceed subsidy+fees bound")
}

func candidateTipRows(t *testing.T, parent mdbx.TreeEndpointV1, generation uint64) (mdbx.Mutation, mdbx.Mutation) {
	t.Helper()
	key, err := mdbx.HeightKey(generation, parent.Height)
	logicalMDBXAssert(t, err == nil, "candidate canonical tip key: %v", err)
	ownerKey, err := mdbx.CanonicalOwnerKey(generation, parent.BlockHash)
	logicalMDBXAssert(t, err == nil, "candidate canonical owner key: %v", err)
	return btMutation(2, key, mdbx.ChainValue(parent.BlockHash, [32]byte{}, parent.CumulativeChainwork)),
		btMutation(7, ownerKey, mdbx.CanonicalOwnerValue(parent.Height))
}

func candidateSeedParent(t *testing.T, w *btWorld, parent mdbx.TreeEndpointV1, value uint64, covenants [][]byte) ([32]byte, map[Outpoint]UtxoEntry) {
	t.Helper()
	frames := make([][]byte, len(covenants))
	for i, cov := range covenants {
		frames[i] = btFrame(value, COV_TYPE_P2PK, cov)
	}
	coinbase := btTransaction(1, 0, []Outpoint{{Txid: [32]byte{0x77}}}, frames, nil, []byte{0}, nil)
	seed := btRequest(btBody(148, 8, [32]byte{}, coinbase), 0)
	seed.Kind = mdbx.TreeKindFirstGenesisV1
	result, _, _ := w.run(t, []blockTreeRequestV1{seed}, nil)
	result.want(t, 2, 3, -1)
	logicalMDBXAssert(t, result.err == nil, "candidate parent genesis: %v", result.err)
	entries := make(map[Outpoint]UtxoEntry, len(frames))
	for i, cov := range covenants {
		entries[Outpoint{Txid: coinbase.id, Vout: uint32(i)}] = btEntry(value, COV_TYPE_P2PK, cov, 0, true)
	}
	var binding mdbx.RootBindingV1
	candidateView(t, w, func(r *mdbx.Reader) {
		root, present, err := r.ReadTreeRootBindingV1(1)
		logicalMDBXAssert(t, err == nil && present && root.Endpoint == seed.Endpoint, "candidate parent binding: %+v/%t/%v", root, present, err)
		binding = root
	})
	binding.Endpoint = parent
	encoded, err := binding.Encode()
	logicalMDBXAssert(t, err == nil, "candidate seed binding: %v", err)
	rootRow := btMutation(0, btMeta(0x11, 1), encoded)
	rootRow.BeforePresent = true
	tip, owner := candidateTipRows(t, parent, 1)
	w.pair(t, rootRow, tip, owner)
	stepTreeStateV1(t, w, 1, parent, entries)
	return coinbase.id, entries
}

type candidateGrowthFunding struct {
	parents map[Outpoint]UtxoEntry
	spends  [][]byte
}

func candidateGrowthSetup(t *testing.T, over bool) (*btWorld, CandidateRootInput, [32]byte, candidateGrowthFunding) {
	t.Helper()
	return candidateGrowthAtHeight(t, over, 200)
}

func candidateGrowthAtHeight(t *testing.T, over bool, height uint64) (*btWorld, CandidateRootInput, [32]byte, candidateGrowthFunding) {
	t.Helper()
	kp := icbKeyV1(t)
	parent := mdbx.TreeEndpointV1{Kind: 1, Height: height - 1, BlockHash: [32]byte{0xd2}, CumulativeChainwork: [40]byte{38: 2, 39: 1}}
	w := btNew(t)
	cov := p2pkCovenantDataForPubkey(kp.PubkeyBytes())
	fundingID, entries := candidateSeedParent(t, w, parent, 2000, slices.Repeat([][]byte{cov}, 9))
	census, s1, events := logicalGrowthEqual, uint64(773921), 8674
	if over {
		census, s1, events = logicalGrowthOver, 773922, 8691
	}
	txs := logicalGrowthTxs(t, kp, [32]byte{}, census)
	for i, tx := range txs {
		tx.Inputs[0].PrevTxid, tx.Inputs[0].PrevVout = fundingID, uint32(i)
		tx.Witness[0] = signP2PKInputWitness(t, tx, 0, 2000, [32]byte{}, kp)
	}
	raws := logicalGrowthMarshal(t, txs)
	final := candidateGrowthOutputs(t, height, txs, raws)
	raw, cb := candidateFrame(t, parent, 1, raws...)
	final[cb] = btEntry(1, 0, validP2PKCovenantData(), height, true)
	logicalMDBXAssert(t, logicalGrowthCensusBytes(entries) == 801 && logicalGrowthCensusBytes(final) == s1 && len(final)+len(entries) == events,
		"signed growth census %d/%d/%d", logicalGrowthCensusBytes(entries), logicalGrowthCensusBytes(final), len(final)+len(entries))
	candidateAssertGrowthFunding(t, uint64(len(raw)), uint64(events))
	return w, candidateInput(t, raw, parent), canonicalUTXORoot(final), candidateGrowthFunding{parents: entries, spends: raws}
}

func candidateGrowthOutputs(t *testing.T, height uint64, txs []*Tx, raws [][]byte) map[Outpoint]UtxoEntry {
	t.Helper()
	final := map[Outpoint]UtxoEntry{}
	logicalMDBXAssert(t, len(txs) == 9, "growth input count %d", len(txs))
	for i, tx := range txs {
		witness := tx.Witness[0]
		digest, err := SighashV1DigestWithType(tx, 0, 2000, [32]byte{}, 1)
		logicalMDBXAssert(t, err == nil && len(witness.Signature) == 4628 && witness.Signature[4627] == 1, "growth signature envelope %d: %v", i, err)
		ok, err := VerifyMLDSA87Digest32(witness.Pubkey, witness.Signature[:4627], digest)
		logicalMDBXAssert(t, ok && err == nil, "growth signature %d: %v", i, err)
		id := testTxID(t, raws[i])
		for v, output := range tx.Outputs {
			final[Outpoint{Txid: id, Vout: uint32(v)}] = btEntry(output.Value, output.CovenantType, output.CovenantData, height, false)
		}
	}
	return final
}

func candidateW(n, timestamps, caps uint64) uint64 {
	w := n - 149
	b := min(17000000, w, (68000157-n)/3)
	return 16777216 + n + max(131072*min(1024, b/41)+4194304+6*b+w+512*(w/7227), 16*b) + 128*caps + 1024 + 18 + 8*timestamps
}

func candidateAssertGrowthFunding(t *testing.T, n, events uint64) {
	t.Helper()
	w := candidateW(n, 11, 0)
	r, d := 135192+48*events, 288440+104*events
	logicalMDBXAssert(t, n <= 1048576 && w <= 163652311 && w+r <= 164204671 && n+4096+36*events+d <= 2557852,
		"growth funding %d/%d: W=%d, R=%d, D=%d", n, events, w, r, d)
}

func TestCandidateRootGrowth(t *testing.T) {
	t.Run("equal", func(t *testing.T) { candidateGrowthBoundary(t, false) })
	t.Run("over", func(t *testing.T) { candidateGrowthBoundary(t, true) })
	t.Run("cap_first", candidateCapFirst)
	t.Run("inactive_counters", candidateInactiveCounters)
	t.Run("cap_activation", candidateCapActivation)
	t.Run("above_cap_nonincrease", candidateNonincrease)
}

func candidateGrowthBoundary(t *testing.T, over bool) {
	t.Helper()
	w, in, want, funding := candidateGrowthSetup(t, over)
	next, nextRoot := candidateGrowthCoinbase(t, in, funding.parents)
	candidateView(t, w, func(r *mdbx.Reader) {
		if over {
			candidateTxError(t, r, w.owner, in, "BLOCK_ERR_STATE_GROWTH_EXCEEDED", "logical state growth exceeded")
		} else {
			candidateRootOK(t, r, w.owner, in, want)
		}
		candidateRootOK(t, r, w.owner, next, nextRoot)
	})
}

func candidateGrowthCoinbase(t *testing.T, in CandidateRootInput, parents map[Outpoint]UtxoEntry) (CandidateRootInput, [32]byte) {
	t.Helper()
	raw, cb := candidateFrame(t, in.Selection.Parent, 1)
	in.Raw = raw
	final := maps.Clone(parents)
	final[cb] = btEntry(1, 0, validP2PKCovenantData(), in.Selection.Height, true)
	return in, canonicalUTXORoot(final)
}

func candidateSetCap(t *testing.T, in *CandidateRootInput, chain [32]byte, height uint64) {
	t.Helper()
	var err error
	in.CapRegistry, err = NewCandidateRootCapRegistry([]CandidateRootCapRow{{chain, height}})
	logicalMDBXAssert(t, err == nil, "candidate cap activation: %v", err)
}

func candidateCapFirst(t *testing.T) {
	w, in, funding := candidateCapFirstInputs(t)
	next, want := candidateGrowthCoinbase(t, in, funding.parents)
	candidateRefusalThenRoot(t, w, in, next, want, "BLOCK_ERR_STATE_CAP_EXCEEDED", "logical state cap exceeded")
}

func candidateCapFirstInputs(t *testing.T) (*btWorld, CandidateRootInput, candidateGrowthFunding) {
	t.Helper()
	w, in, _, funding := candidateGrowthAtHeight(t, true, 20001)
	candidateSetCap(t, &in, [32]byte{}, 20001)
	irCounterV1(t, w, 1649267441664-773120, 25200009)
	return w, in, funding
}

func candidateInactiveCounters(t *testing.T) {
	w, in, _, _ := candidateGrowthSetup(t, true)
	irCounterV1(t, w, 1, 9)
	candidateView(t, w, func(r *mdbx.Reader) {
		got, err := DeriveCandidateUTXORootV1(r, w.owner, in)
		logicalMDBXAssert(t, got == [32]byte{}, "counter refusal returned a digest")
		irFailureV1(t, err, logicalStateFailureStoreIntegrity, "invalid required logical counter envelope")
		id := [32]byte{7}
		candidateReadExact(t, r, 0, []byte{3}, id[:])
	})
}

func candidateCapActivation(t *testing.T) {
	w, in, want, _ := candidateGrowthAtHeight(t, false, 20001)
	candidateSetCap(t, &in, [32]byte{}, 20001)
	for _, s0 := range []uint64{1649267441664 - 773121, 1649267441664 - 773120} {
		irCounterV1(t, w, s0, 25200009)
		candidateView(t, w, func(r *mdbx.Reader) { candidateRootOK(t, r, w.owner, in, want) })
	}
	irCounterV1(t, w, 1649267441664+1, 25200009)
	inactive := in
	candidateSetCap(t, &inactive, [32]byte{}, 20002)
	candidateView(t, w, func(r *mdbx.Reader) {
		for _, at := range []uint64{20000, 20001} {
			candidateSetCap(t, &in, [32]byte{}, at)
			candidateTxError(t, r, w.owner, in, "BLOCK_ERR_STATE_CAP_EXCEEDED", "logical state cap exceeded")
			candidateRootOK(t, r, w.owner, inactive, want)
			btReservationsReleased(t, w.owner)
		}
		candidateSetCap(t, &in, [32]byte{1}, 20001)
		candidateRootOK(t, r, w.owner, in, want)
	})
}

func candidateNonincrease(t *testing.T) {
	s := newCandidateScene(t, 20001)
	tx := inputViewTx(22, s.funding, s.other)
	tx.Outputs[0] = TxOutput{Value: 2990, CovenantType: 0, CovenantData: s.cov}
	spend := icbSignV1(t, s.key, tx, 1000, 2000)
	raw, cb := candidateFrame(t, s.parent, 1, spend)
	in := candidateInput(t, raw, s.parent)
	candidateSetCap(t, &in, [32]byte{}, 20001)
	irCounterV1(t, s.world, 1649267441664+1, 25200003)
	final := maps.Clone(s.entries)
	delete(final, s.funding)
	delete(final, s.other)
	final[cb] = btEntry(1, 0, validP2PKCovenantData(), 20001, true)
	final[Outpoint{Txid: testTxID(t, spend)}] = btEntry(2990, 0, s.cov, 20001, false)
	candidateView(t, s.world, func(r *mdbx.Reader) { candidateRootOK(t, r, s.world.owner, in, canonicalUTXORoot(final)) })
}

type candidateInspectionWrapper struct {
	error
	calls int
}

func (e *candidateInspectionWrapper) As(any) bool   { e.calls++; return false }
func (e *candidateInspectionWrapper) Unwrap() error { e.calls++; return e.error }

func TestInspectCandidateRootFailure(t *testing.T) {
	cause := errors.New("logical state read failed")
	direct := &logicalStateFailure{kind: logicalStateFailureStoreIntegrity, cause: cause}
	wrapped := &candidateInspectionWrapper{error: direct}
	class, original, ok := InspectCandidateRootFailure(wrapped)
	logicalMDBXAssert(t, class == 0 && original == nil && !ok && wrapped.calls == 0,
		"wrapped candidate inspection: class %v, cause %v, found %t, calls %d", class, original, ok, wrapped.calls)
	class, original, ok = InspectCandidateRootFailure(direct)
	logicalMDBXAssert(t, class == CandidateRootFailureStoreIntegrity && any(original) == any(cause) && ok,
		"direct candidate inspection: class %v, cause %v, found %t", class, original, ok)
	var typedNil *logicalStateFailure
	class, original, ok = InspectCandidateRootFailure(typedNil)
	logicalMDBXAssert(t, class == 0 && original == nil && !ok,
		"typed nil candidate inspection: class %v, cause %v, found %t", class, original, ok)
}

func candidateAdmissionEngine(t *testing.T, root [32]byte, err error, operation, diagnostic string) {
	t.Helper()
	var engine *mdbx.EngineError
	logicalMDBXAssert(t, root == [32]byte{} && errors.As(err, &engine) && engine != nil && any(err) == any(engine) &&
		engine.Operation == operation && engine.Class == "InvalidInput" && engine.Code == 22 &&
		engine.Diagnostic == diagnostic && engine.Cause == nil && engine.TreeObservation == nil && !engine.ReopenRequired,
		"admission %x/%v, want %s/InvalidInput/22/%q", root, err, operation, diagnostic)
}

func TestCandidateRootAdmission(t *testing.T) {
	s := newCandidateScene(t, 5)
	in, want := s.body(t, 0, 1)
	t.Run("non_tree_reader", func(t *testing.T) { candidateOrdinaryReader(t, s, in) })
	t.Run("descriptor_suite_registry", candidateDescriptorSuite)
	t.Run("suite_registry_bounds", func(t *testing.T) { candidateAdmissionSuiteBounds(t, s.world, in, want) })
	t.Run("framing_and_overflow", func(t *testing.T) { candidateAdmissionFramingOverflow(t, s.world, in, want) })
	candidateAdmissionOwners(t, s.world, in, want)
	for _, row := range []struct {
		name string
		edit func(*CandidateRootInput)
		want error
	}{
		{"nil_cap_registry", func(in *CandidateRootInput) { in.CapRegistry = nil }, nil},
		{"zero_cap_registry", func(in *CandidateRootInput) { in.CapRegistry = &CandidateRootCapRegistry{} }, nil},
		{"nil_suite_registry", func(in *CandidateRootInput) { in.Registry = nil }, nil},
		{"zero_suite_registry", func(in *CandidateRootInput) { in.Registry = &SuiteRegistry{} }, nil},
		{"unresolved_suite", func(in *CandidateRootInput) { in.Registry = NewSuiteRegistryFromParams(nil) }, nil},
		{"missing_suite_algorithm", func(in *CandidateRootInput) {
			in.Registry = NewSuiteRegistryFromParams([]SuiteParams{{SuiteID: 0x01, PubkeyLen: 2592, SigLen: 4627, VerifyCost: 8}})
		}, nil},
		{"nil_rotation", func(in *CandidateRootInput) { in.Rotation = nil }, nil},
		{"zero_rotation", func(in *CandidateRootInput) { in.Rotation = &CandidateRootRotation{} }, nil},
		{"different_height", func(in *CandidateRootInput) { in.Rotation = &CandidateRootRotation{rotation: icbFrozenV1(4)} }, nil},
		{"zero_height", func(in *CandidateRootInput) { in.Selection.Height = 0 }, nil},
		{"overflow_height", func(in *CandidateRootInput) { in.Selection.Height = 1 << 32 }, nil},
		{"zero_target", func(in *CandidateRootInput) { in.ExpectedTarget = [32]byte{} }, ErrBlockSteps1To12Context},
		{"short_window", func(in *CandidateRootInput) { in.ParentTimestamps = in.ParentTimestamps[:4] }, ErrBlockSteps1To12Context},
		{"long_window", func(in *CandidateRootInput) { in.ParentTimestamps = make([]uint64, 6) }, ErrBlockSteps1To12Context},
		{"oversize_before_window", func(in *CandidateRootInput) { in.Raw, in.ParentTimestamps = make([]byte, 68000158), nil }, ErrInitial148BlockCapacity},
	} {
		t.Run(row.name, func(t *testing.T) {
			bad := in
			row.edit(&bad)
			candidateView(t, s.world, func(r *mdbx.Reader) {
				root, err := DeriveCandidateUTXORootV1(r, s.world.owner, bad)
				if row.want == nil {
					candidateLocalContextRefusal(t, row.name, root, err)
				} else {
					logicalMDBXAssert(t, root == [32]byte{} && any(err) == any(row.want), "candidate admission returned %x/%v, want %v", root, err, row.want)
				}
				candidateRootOK(t, r, s.world.owner, in, want)
			})
		})
	}
}

func candidateLocalContextRefusal(t *testing.T, label string, root [32]byte, err error) {
	t.Helper()
	class, cause, ok := InspectCandidateRootFailure(err)
	logicalMDBXAssert(t, root == [32]byte{} && ok && class == CandidateRootFailureLocalInvariant && cause != nil &&
		cause.Error() == "invalid candidate validation context", "%s candidate validation class/cause: %x/%v/%v", label, root, class, cause)
}

func candidateAdmissionSuiteBounds(t *testing.T, w *btWorld, in CandidateRootInput, want [32]byte) {
	t.Helper()
	genesis := canonicalDefaultRuntimeSuiteParams()
	mk := func(key, id uint8, pub, sig int, cost uint64, alg string) *SuiteRegistry {
		return &SuiteRegistry{suites: map[uint8]SuiteParams{0x01: genesis, key: {SuiteID: id, PubkeyLen: pub, SigLen: sig, VerifyCost: cost, AlgName: alg}}}
	}
	candidateView(t, w, func(r *mdbx.Reader) {
		check := func(name string, reg *SuiteRegistry) {
			bad := in
			bad.Registry = reg
			root, err := DeriveCandidateUTXORootV1(r, w.owner, bad)
			candidateLocalContextRefusal(t, name, root, err)
		}
		check("key_mismatch", mk(0x02, 0x03, 1, 1, 1, "X"))
		check("structural_carrier", mk(0xf0, 0xf0, 1, 1, 1, "X"))
		check("structural_carrier_max", mk(0xfe, 0xfe, 1, 1, 1, "X"))
		check("sentinel_id", mk(SUITE_ID_SENTINEL, SUITE_ID_SENTINEL, 2592, 4627, 8, "ML-DSA-87"))
		check("reserved_ff", mk(0xff, 0xff, 2592, 4627, 8, "ML-DSA-87"))
		check("zero_pubkey", mk(0x02, 0x02, 0, 4627, 8, "ML-DSA-87"))
		check("negative_pubkey", mk(0x02, 0x02, -1, 4627, 8, "ML-DSA-87"))
		check("oversize_pubkey", mk(0x02, 0x02, 1<<32, 4627, 8, "ML-DSA-87"))
		check("zero_sig", mk(0x02, 0x02, 2592, 0, 8, "ML-DSA-87"))
		check("negative_sig", mk(0x02, 0x02, 2592, -1, 8, "ML-DSA-87"))
		check("oversize_sig", mk(0x02, 0x02, 2592, 1<<32, 8, "ML-DSA-87"))
		check("zero_cost", mk(0x02, 0x02, 2592, 4627, 0, "ML-DSA-87"))
		check("oversize_cost", mk(0x02, 0x02, 2592, 4627, 1<<32, "ML-DSA-87"))
		check("empty_algorithm", mk(0x02, 0x02, 2592, 4627, 8, ""))
		check("blank_algorithm", mk(0x02, 0x02, 2592, 4627, 8, " \t "))
		in.Registry = mk(0x02, 0x02, 1<<32-1, 1<<32-1, 1<<32-1, "ML-DSA-87")
		candidateRootOK(t, r, w.owner, in, want)
	})
}

func candidateAdmissionOwners(t *testing.T, w *btWorld, in CandidateRootInput, want [32]byte) {
	t.Helper()
	var closedReader *mdbx.Reader
	candidateView(t, w, func(r *mdbx.Reader) { closedReader = r })
	check := func(name string, run func(*mdbx.Reader)) {
		t.Run(name, func(t *testing.T) {
			candidateView(t, w, func(r *mdbx.Reader) { run(r); candidateRootOK(t, r, w.owner, in, want) })
		})
	}
	badReader := func(name string, bad *mdbx.Reader) {
		check(name, func(*mdbx.Reader) {
			root, err := DeriveCandidateUTXORootV1(bad, w.owner, in)
			candidateAdmissionEngine(t, root, err, "get", "Reader is not active")
		})
	}
	badReader("nil_reader", nil)
	badReader("zero_reader", &mdbx.Reader{})
	badReader("inactive_reader", closedReader)
	badOwner := func(name string, bad *mdbx.OperationReservationOwner) {
		check(name, func(r *mdbx.Reader) {
			refusal := bad.WithCandidateRootV1(r, in.Selection, in.Raw, func(*mdbx.CandidateRootScopeV1) error { return nil })
			root, err := DeriveCandidateUTXORootV1(r, bad, in)
			logicalMDBXAssert(t, root == [32]byte{} && err != nil && any(err) == any(refusal), "owner admission %x/%v, want %v", root, err, refusal)
		})
	}
	badOwner("nil_owner", nil)
	badOwner("zero_owner", &mdbx.OperationReservationOwner{})
	for _, row := range []struct {
		name string
		edit func(*mdbx.CandidateRootParentV1)
	}{
		{"zero_database", func(p *mdbx.CandidateRootParentV1) { p.DatabaseID = [32]byte{} }},
		{"zero_generation", func(p *mdbx.CandidateRootParentV1) { p.Generation = 0 }},
		{"invalid_parent_kind", func(p *mdbx.CandidateRootParentV1) { p.Parent.Kind = mdbx.TreeEndpointKindV1(3) }},
		{"parent_height", func(p *mdbx.CandidateRootParentV1) { p.Parent.Height = p.Height }},
		{"zero_parent_work", func(p *mdbx.CandidateRootParentV1) { p.Parent.CumulativeChainwork = [40]byte{} }},
	} {
		check(row.name, func(r *mdbx.Reader) {
			bad := in
			row.edit(&bad.Selection)
			root, err := DeriveCandidateUTXORootV1(r, w.owner, bad)
			candidateAdmissionEngine(t, root, err, "update", "invalid tree delta")
		})
	}
}

func candidateAdmissionFramingOverflow(t *testing.T, w *btWorld, in CandidateRootInput, want [32]byte) {
	t.Helper()
	candidateView(t, w, func(r *mdbx.Reader) {
		for _, row := range []struct {
			n       int
			code    ErrorCode
			message string
		}{{148, BLOCK_ERR_PARSE, "block too short"}, {149, BLOCK_ERR_COINBASE_INVALID, "empty block tx list"}} {
			bad := in
			bad.Raw = make([]byte, row.n)
			candidateTxError(t, r, w.owner, bad, row.code, row.message)
		}
		overflow := in
		overflow.Rotation = &CandidateRootRotation{rotation: &boundSpendSurfaceWithDeployment{
			boundSpendSurface: in.Rotation.rotation.(*boundSpendSurface), have: true, descriptors: icbHugeLenV1(1 << 50),
		}}
		root, err := DeriveCandidateUTXORootV1(r, w.owner, overflow)
		logicalMDBXAssert(t, root == [32]byte{} && mdbx.IsOperationReservationCapacity(err), "tariff overflow returned %x/%v", root, err)
		candidateRootOK(t, r, w.owner, in, want)
	})
}

func candidateDescriptorParent(t *testing.T, key *MLDSA87Keypair) (*btWorld, CandidateRootInput, *Tx, map[Outpoint]UtxoEntry) {
	t.Helper()
	const height, newSuite = 10, 0x02
	registry := candidateTwoSuiteRegistry(8)
	descriptor := CryptoRotationDescriptor{Name: "test-rotation", OldSuiteID: 0x01, NewSuiteID: newSuite, CreateHeight: 1, SpendHeight: 5, SunsetHeight: height}
	logicalMDBXAssert(t, ValidateRotationDescriptorForNetwork("devnet", descriptor, registry) == nil, "candidate rotation descriptor")
	frozen, err := FreezeCandidateRootRotation(height, DescriptorRotationProvider{Descriptor: descriptor})
	logicalMDBXAssert(t, err == nil, "freeze candidate descriptor: %v", err)
	w := btNew(t)
	cov := p2pkCovenantDataForPubkey(key.PubkeyBytes())
	cov[0] = newSuite
	seed, seedCoinbase, funding := icbSeedV1(t, w, cov, height)
	spend := inputViewTx(11, Outpoint{Txid: funding.id})
	spend.Outputs[0] = TxOutput{Value: 990, CovenantType: COV_TYPE_P2PK, CovenantData: cov}
	in := candidateInput(t, nil, seed.Endpoint)
	in.Registry, in.Rotation = registry, frozen
	return w, in, spend, map[Outpoint]UtxoEntry{
		{Txid: seedCoinbase.id}:     btEntry(7, COV_TYPE_P2PK, validP2PKCovenantData(), height-1, true),
		{Txid: funding.id}:          btEntry(1000, COV_TYPE_P2PK, cov, height-1, false),
		{Txid: funding.id, Vout: 1}: btEntry(2000, COV_TYPE_P2PK, cov, height-1, false),
	}
}

func candidateDescriptorInputs(t *testing.T) (*btWorld, CandidateRootInput, *Tx, [32]byte) {
	t.Helper()
	key := icbKeyV1(t)
	w, in, spend, entries := candidateDescriptorParent(t, key)
	icbSignV1(t, key, spend, 1000)
	spend.Witness[0].SuiteID = 0x02
	signed := icbSignedRawV1(t, spend)
	cov, height := spend.Outputs[0].CovenantData, in.Selection.Height
	var cb Outpoint
	in.Raw, cb = candidateFrameWithCovenant(t, in.Selection.Parent, 1, cov, signed)
	delete(entries, Outpoint{Txid: spend.Inputs[0].PrevTxid, Vout: spend.Inputs[0].PrevVout})
	entries[Outpoint{Txid: testTxID(t, signed)}] = btEntry(990, COV_TYPE_P2PK, cov, height, false)
	entries[cb] = btEntry(1, COV_TYPE_P2PK, cov, height, true)
	return w, in, spend, canonicalUTXORoot(entries)
}

func candidateDescriptorSuite(t *testing.T) {
	w, in, spend, want := candidateDescriptorInputs(t)
	legacy, _ := in.Registry.Lookup(0x01)
	active, _ := in.Registry.Lookup(0x02)
	params := []SuiteParams{legacy, active}
	candidateView(t, w, func(r *mdbx.Reader) {
		for _, subset := range [][]SuiteParams{params[1:], params[:1]} {
			incomplete := in
			incomplete.Registry = NewSuiteRegistryFromParams(subset)
			root, err := DeriveCandidateUTXORootV1(r, w.owner, incomplete)
			candidateLocalContextRefusal(t, "incomplete_suite_registry", root, err)
			candidateRootOK(t, r, w.owner, in, want)
		}
		create, spendSet := NewNativeSuiteSet(0x01, 0x02), NewNativeSuiteSet(0x01, 0x02)
		copied := in
		var err error
		copied.Rotation, err = FreezeCandidateRootRotation(in.Selection.Height, &nativeSuiteAvailabilityRotation{create: create, spend: spendSet})
		logicalMDBXAssert(t, err == nil && copied.Rotation != nil, "freeze suite sets: %v", err)
		for _, set := range []*NativeSuiteSet{create, spendSet} {
			delete(set.suites, 0x02)
			candidateRootOK(t, r, w.owner, copied, want)
			set.suites[0x02] = struct{}{}
		}
	})
	t.Run("parameterized_suite", func(t *testing.T) {
		params[1].VerifyCost = 9
		repriced := in
		repriced.Registry = NewSuiteRegistryFromParams(params)
		candidateView(t, w, func(r *mdbx.Reader) { candidateRootOK(t, r, w.owner, repriced, want) })
	})
	t.Run("registered_witness", func(t *testing.T) { candidateDescriptorWitness(t, w, in, spend.Witness[0], want) })
	t.Run("short_signature", func(t *testing.T) { candidateDescriptorShortSignature(t, w, in, spend, want) })
}

func candidateDescriptorWitness(t *testing.T, w *btWorld, in CandidateRootInput, witness WitnessItem, want [32]byte) {
	t.Helper()
	const pubWidth, sigWidth = 2592, 4628
	start := len(in.Raw) - (1 + 3 + pubWidth + 3 + sigWidth + 1)
	logicalMDBXAssert(t, in.Raw[start] == 0x02, "registered witness suite offset")
	signature := append(bytes.Clone(witness.Signature), 0)
	for _, row := range []struct {
		name, message string
		suite         byte
		pub, sig      int
		code          ErrorCode
	}{
		{"pubkey", "non-canonical registered witness item lengths", 0x02, 2591, sigWidth, TX_ERR_SIG_NONCANONICAL},
		{"signature", "non-canonical registered witness item lengths", 0x02, pubWidth, sigWidth + 1, TX_ERR_SIG_NONCANONICAL},
		{"signature_minimum", "target mismatch", 0x02, pubWidth, 1, BLOCK_ERR_TARGET_INVALID},
		{"signature_empty", "missing sighash_type byte", 0x02, pubWidth, 0, TX_ERR_PARSE},
		{"unknown", "target mismatch", 0x03, 2591, sigWidth, BLOCK_ERR_TARGET_INVALID},
		{"simplicity", "non-canonical Simplicity envelope witness item", 0xf0, 2591, sigWidth, TX_ERR_PARSE},
		{"sentinel", "non-canonical sentinel witness item", 0, 2591, sigWidth, TX_ERR_PARSE},
	} {
		t.Run(row.name, func(t *testing.T) {
			bad := in
			bad.Raw = append(bytes.Clone(in.Raw[:start]), row.suite)
			bad.Raw = append(AppendCompactSize(bad.Raw, uint64(row.pub)), witness.Pubkey[:row.pub]...)
			bad.Raw = append(AppendCompactSize(bad.Raw, uint64(row.sig)), signature[:row.sig]...)
			bad.Raw = append(bad.Raw, 0)
			bad.ExpectedTarget[0] = 0x7f
			candidateRefusalThenRoot(t, w, bad, in, want, row.code, row.message)
			_, _, err := initial148CompleteStepsV1(candidateCompleteInput(bad))
			logicalMDBXAssert(t, mustCandidateCode(t, err) == row.code, "solved %s: %v, want %s", row.name, err, row.code)
			if row.name == "pubkey" || row.name == "signature" {
				// The registry-free solved path accepts the registered shape and
				// reaches the header target instead of the parse refusal.
				_, registryFree := ValidateInitial148BlockSteps1To12(bad.Raw, in.Selection.Parent.BlockHash, bad.ExpectedTarget, in.Selection.Height, in.ParentTimestamps)
				logicalMDBXAssert(t, mustCandidateCode(t, registryFree) == "BLOCK_ERR_TARGET_INVALID",
					"registry-free solved %s: %v", row.name, registryFree)
			}
		})
	}
}

// candidateDescriptorShortSignature keeps the qualified 0x02 parent, key and
// header context and shortens only the spend witness signature, which parse
// permits for registered native suites other than the genesis suite.
func candidateDescriptorShortSignature(t *testing.T, w *btWorld, base CandidateRootInput, spend *Tx, want [32]byte) {
	t.Helper()
	for _, row := range []struct {
		name, message string
		code          ErrorCode
		signature     []byte
	}{
		{"sighash_type", "invalid sighash_type", "TX_ERR_SIGHASH_TYPE_INVALID", []byte{0x04}},
		{"verification", "CORE_P2PK signature invalid", "TX_ERR_SIG_INVALID", []byte{SIGHASH_ALL}},
	} {
		t.Run(row.name, func(t *testing.T) {
			in := candidateShortInput(t, base, spend, row.signature, false)
			candidateRefusalThenRoot(t, w, in, base, want, row.code, row.message)
			candidateView(t, w, func(r *mdbx.Reader) {
				candidateAssertTxError(t, candidateSolved(t, w, r, in, want), row.code, row.message)
			})
		})
	}
}

func candidateShortInput(t *testing.T, in CandidateRootInput, spend *Tx, signature []byte, missing bool) CandidateRootInput {
	t.Helper()
	short := *spend
	short.Witness = slices.Clone(spend.Witness)
	short.Witness[0].Signature = bytes.Clone(signature)
	if missing {
		short.Inputs = slices.Clone(spend.Inputs)
		short.Inputs[0].PrevTxid = [32]byte{0x88}
	}
	raw, err := MarshalTx(&short)
	logicalMDBXAssert(t, err == nil, "short witness marshal: %v", err)
	in.Raw, _ = candidateFrameWithCovenant(t, in.Selection.Parent, 1, spend.Outputs[0].CovenantData, raw)
	return in
}

func candidateOrdinaryReader(t *testing.T, s candidateScene, in CandidateRootInput) {
	t.Helper()
	store, err := mdbx.Create(filepath.Join(t.TempDir(), "ordinary"), s.world.cfg)
	logicalMDBXAssert(t, err == nil, "ordinary store: %v", err)
	t.Cleanup(func() { _ = store.Close() })
	err = store.View(func(r *mdbx.Reader) error {
		root, err := DeriveCandidateUTXORootV1(r, s.world.owner, in)
		candidateAdmissionEngine(t, root, err, "get", "tree Reader required")
		got, found, err := r.Get(mdbx.SchemaV2DBIs()[0], []byte{0})
		logicalMDBXAssert(t, err == nil && found && bytes.Equal(got, []byte{0, 0, 0, 2}), "ordinary Reader after refusal: %x/%t/%v", got, found, err)
		return nil
	})
	logicalMDBXAssert(t, err == nil, "ordinary View after refusal: %v", err)
}

func TestCandidateRootContextConstruction(t *testing.T) {
	for _, rows := range [][]CandidateRootCapRow{
		{{ChainID: [32]byte{1}, ActivationHeight: 1 << 32}},
		{{ChainID: [32]byte{2}}, {ChainID: [32]byte{1}}},
		{{ChainID: [32]byte{1}}, {ChainID: [32]byte{1}}},
	} {
		registry, err := NewCandidateRootCapRegistry(rows)
		logicalMDBXAssert(t, registry == nil && err != nil, "invalid candidate cap rows: %+v/%v", registry, err)
	}
	var missing *candidateFreezeProvider
	for _, row := range []struct {
		height   uint64
		provider RotationProvider
	}{{0, DefaultRotationProvider{}}, {1 << 32, DefaultRotationProvider{}}, {5, nil}, {5, missing}} {
		frozen, err := FreezeCandidateRootRotation(row.height, row.provider)
		logicalMDBXAssert(t, frozen == nil, "invalid rotation height %d returned context", row.height)
		irFailureV1(t, err, logicalStateFailureLocalInvariant, "invalid candidate rotation context")
	}
	empty, populated := NewNativeSuiteSet(), DefaultRotationProvider{}.NativeCreateSuites(5)
	for _, row := range []struct {
		name          string
		create, spend *NativeSuiteSet
	}{{"empty_create", empty, populated}, {"empty_spend", populated, empty}} {
		t.Run(row.name, func(t *testing.T) {
			got, err := FreezeCandidateRootRotation(5, &nativeSuiteAvailabilityRotation{create: row.create, spend: row.spend})
			logicalMDBXAssert(t, got == nil, "empty suite set returned a frozen context")
			irFailureV1(t, err, logicalStateFailureLocalInvariant, "unresolved candidate suite context")
		})
	}
	t.Run("deployment_read", candidateFrozenDeployment)
	t.Run("copied_cap", candidateCopiedCap)
}

type candidateFreezeProvider struct {
	DefaultRotationProvider
	descriptor []SimplicityDeploymentDescriptor
	calls      int
	err        error
}

func (provider *candidateFreezeProvider) PublishedSimplicityDeployments() ([]SimplicityDeploymentDescriptor, [32]byte, bool, error) {
	provider.calls++
	return provider.descriptor, [32]byte{7}, true, provider.err
}

func candidateFrozenDeployment(t *testing.T) {
	t.Helper()
	cause := errors.New("deployment source unavailable")
	provider := &candidateFreezeProvider{descriptor: []SimplicityDeploymentDescriptor{{ActivationHeight: 5}}, err: cause}
	frozen, err := FreezeCandidateRootRotation(5, provider)
	logicalMDBXAssert(t, err == nil && frozen != nil, "freeze deployment: %v", err)
	provider.descriptor[0].ActivationHeight, provider.err = 6, nil
	deployment := frozen.rotation.(SimplicityDeploymentProvider)
	for range 2 {
		rows, anchor, present, got := deployment.PublishedSimplicityDeployments()
		logicalMDBXAssert(t, len(rows) == 1 && rows[0].ActivationHeight == 5 && anchor == [32]byte{7} && present && any(got) == any(cause),
			"frozen deployment changed: %+v/%x/%t/%v", rows, anchor, present, got)
		rows[0].ActivationHeight = 7
	}
	logicalMDBXAssert(t, provider.calls == 1, "deployment provider read count %d", provider.calls)
}

func candidateCopiedCap(t *testing.T) {
	t.Helper()
	s := newCandidateScene(t, 20001)
	in, want := s.body(t, 0, 1)
	rows := []CandidateRootCapRow{{ChainID: [32]byte{1}, ActivationHeight: 20001}}
	var err error
	in.CapRegistry, err = NewCandidateRootCapRegistry(rows)
	logicalMDBXAssert(t, err == nil, "ordered cap configuration: %v", err)
	rows[0].ActivationHeight, in.ChainID = 20002, [32]byte{1}
	irCounterV1(t, s.world, 1649267441664+1, 25200003)
	candidateView(t, s.world, func(r *mdbx.Reader) {
		candidateTxError(t, r, s.world.owner, in, "BLOCK_ERR_STATE_CAP_EXCEEDED", "logical state cap exceeded")
		in.ChainID = [32]byte{2}
		candidateRootOK(t, r, s.world.owner, in, want)
	})
}

const (
	candidateBoundaryHeight  = 200
	candidateBoundaryInputs  = 259
	candidateBoundaryCommits = 128
	candidateBoundaryPads    = 3
)

// candidateBoundaryRotationV1 keeps the genesis create set while choosing the
// spend set exercised by the boundary body.
type candidateBoundaryRotationV1 struct {
	testRotationProvider
	spendSuites []uint8
}

func (p candidateBoundaryRotationV1) NativeSpendSuites(uint64) *NativeSuiteSet {
	return mustNewNativeSuiteSet(p.spendSuites...)
}

func candidateTwoSuiteRegistry(cost uint64) *SuiteRegistry {
	legacy := SuiteParams{SuiteID: 0x01, PubkeyLen: 2592, SigLen: 4627, VerifyCost: 8, AlgName: "ML-DSA-87"}
	other := legacy
	other.SuiteID, other.VerifyCost = 0x02, cost
	return NewSuiteRegistryFromParams([]SuiteParams{legacy, other})
}

func candidateBoundaryRotation(t *testing.T, spend []uint8) *CandidateRootRotation {
	t.Helper()
	provider := testRotationProvider{createSuiteID: SUITE_ID_ML_DSA_87, simplicityActiveHeight: 1, chainID: [32]byte{0x42}}
	rotation, err := FreezeCandidateRootRotation(candidateBoundaryHeight, candidateBoundaryRotationV1{testRotationProvider: provider, spendSuites: spend})
	logicalMDBXAssert(t, err == nil, "boundary rotation: %v", err)
	return rotation
}

// candidateBoundaryDATxsV1 builds 128 complete DA sets; their batch-signature
// bytes supply the four-times-discounted weight part of the boundary body.
func candidateBoundaryDATxsV1(t *testing.T, kp *MLDSA87Keypair, seed [32]byte) [][]byte {
	t.Helper()
	txs := make([][]byte, 0, 2*candidateBoundaryCommits)
	for i := 0; i < candidateBoundaryCommits; i++ {
		payloadLen, batchSigLen := 250_000, 65_536
		if i == candidateBoundaryCommits-1 {
			payloadLen = 71_563
		}
		if i == 0 {
			batchSigLen = 65_474
		}
		payload := bytes.Repeat([]byte{byte(i + 1)}, payloadLen)
		daID, chunkHash := sha3.Sum256([]byte{0xd0, byte(i), byte(i >> 8)}), sha3.Sum256(payload)
		chunk := &Tx{
			Version: TX_WIRE_VERSION, TxKind: 0x02, TxNonce: uint64(1 + i),
			Inputs: []TxInput{{PrevTxid: seed, PrevVout: uint32(i)}}, Witness: make([]WitnessItem, 1),
			DaChunkCore: &DaChunkCore{DaID: daID, ChunkHash: chunkHash}, DaPayload: payload,
		}
		commit := &Tx{
			Version: TX_WIRE_VERSION, TxKind: 0x01, TxNonce: uint64(1 + candidateBoundaryCommits + i),
			Inputs: []TxInput{{PrevTxid: seed, PrevVout: uint32(candidateBoundaryCommits + i)}}, Witness: make([]WitnessItem, 1),
			Outputs:      []TxOutput{{CovenantType: COV_TYPE_DA_COMMIT, CovenantData: chunkHash[:]}},
			DaCommitCore: &DaCommitCore{DaID: daID, ChunkCount: 1, BatchSigSuite: SUITE_ID_ML_DSA_87, BatchSig: bytes.Repeat([]byte{0x5a}, batchSigLen)},
		}
		txs = append(txs, icbSignV1(t, kp, commit, 1024), icbSignV1(t, kp, chunk, 1024))
	}
	return txs
}

// candidateBoundaryPadTxsV1 builds the three active-suite spends that create
// the final map and returns their created entries.
func candidateBoundaryPadTxsV1(t *testing.T, kp *MLDSA87Keypair, seed [32]byte, cov []byte) ([][]byte, map[Outpoint]UtxoEntry) {
	t.Helper()
	txs := make([][]byte, 0, candidateBoundaryPads)
	created := make(map[Outpoint]UtxoEntry, candidateBoundaryPads*1024)
	for i := 0; i < candidateBoundaryPads; i++ {
		pad := &Tx{
			Version: TX_WIRE_VERSION, TxNonce: uint64(1 + 2*candidateBoundaryCommits + i),
			Inputs: []TxInput{{PrevTxid: seed, PrevVout: uint32(candidateBoundaryInputs - candidateBoundaryPads + i)}}, Witness: make([]WitnessItem, 1),
			Outputs: slices.Repeat([]TxOutput{{Value: 1, CovenantType: COV_TYPE_P2PK, CovenantData: cov}}, 1024),
		}
		icbSignV1(t, kp, pad, 1024)
		pad.Witness[0].SuiteID = 0x02
		raw := icbSignedRawV1(t, pad)
		txs = append(txs, raw)
		_, txid, _, _, err := ParseTx(raw)
		logicalMDBXAssert(t, err == nil, "boundary pad parse: %v", err)
		for j := range pad.Outputs {
			created[Outpoint{Txid: txid, Vout: uint32(j)}] = btEntry(1, COV_TYPE_P2PK, cov, candidateBoundaryHeight, false)
		}
	}
	return txs, created
}

type candidateBoundaryV1 struct {
	world         *btWorld
	input, retry  CandidateRootInput
	want, retWant [32]byte
}

// newCandidateBoundaryV1 builds one real format-3 parent and a final body whose
// Section 9 weight equals the inclusive block-weight limit: one canonical
// coinbase, 128 complete DA commit/chunk sets and three active-suite spends.
func newCandidateBoundaryV1(t *testing.T) candidateBoundaryV1 {
	t.Helper()
	kp := icbKeyV1(t)
	cov := p2pkCovenantDataForPubkey(kp.PubkeyBytes())
	activeCov := bytes.Clone(cov)
	activeCov[0] = 0x02
	covenants := slices.Repeat([][]byte{cov}, candidateBoundaryInputs-candidateBoundaryPads)
	covenants = append(covenants, slices.Repeat([][]byte{activeCov}, candidateBoundaryPads)...)
	parent := mdbx.TreeEndpointV1{Kind: 1, Height: candidateBoundaryHeight - 1, BlockHash: [32]byte{0xd7}, CumulativeChainwork: [40]byte{38: 2, 39: 1}}
	w := btNew(t)
	seed, parents := candidateSeedParent(t, w, parent, 1024, covenants)
	pads, created := candidateBoundaryPadTxsV1(t, kp, seed, cov)
	txs := append(candidateBoundaryDATxsV1(t, kp, seed), pads...)
	raw, coinbase := candidateFrame(t, parent, 1, txs...)
	created[coinbase] = btEntry(1, COV_TYPE_P2PK, validP2PKCovenantData(), candidateBoundaryHeight, true)
	in := candidateInput(t, raw, parent)
	in.Registry, in.Rotation = candidateTwoSuiteRegistry(8), candidateBoundaryRotation(t, []uint8{SUITE_ID_ML_DSA_87, 0x02})
	retry, retWant := candidateGrowthCoinbase(t, in, parents)
	weight := candidateBoundaryWireWeight(t, raw)
	logicalMDBXAssert(t, weight == 68_000_000, "boundary wire weight %d, want 68000000", weight)
	p, err := initial148FirstPass(raw, in.Registry)
	logicalMDBXAssert(t, err == nil && p.stats.sumWeight == MAX_BLOCK_WEIGHT, "boundary consensus weight %d/%v", p.stats.sumWeight, err)
	return candidateBoundaryV1{world: w, input: in, retry: retry, want: canonicalUTXORoot(created), retWant: retWant}
}

// candidateBoundaryWitnessWeight is the fixture-native witness byte count and
// the pinned Section 9 cost: both fixture suites use 2,592-byte keys,
// 4,627-byte signatures and verification cost 8.
func candidateBoundaryWitnessWeight(t *testing.T, tx *Tx) (uint64, uint64) {
	t.Helper()
	witness, cost := uint64(len(btCompact(uint64(len(tx.Witness))))), uint64(0)
	for _, item := range tx.Witness {
		witness += 1 + uint64(len(btCompact(uint64(len(item.Pubkey))))) + uint64(len(item.Pubkey))
		witness += uint64(len(btCompact(uint64(len(item.Signature))))) + uint64(len(item.Signature))
		if item.SuiteID == SUITE_ID_SENTINEL {
			continue
		}
		logicalMDBXAssert(t, (item.SuiteID == 0x01 || item.SuiteID == 0x02) && len(item.Pubkey) == 2592 && len(item.Signature) == 4628,
			"unexpected boundary witness shape %02x/%d/%d", item.SuiteID, len(item.Pubkey), len(item.Signature))
		cost += 8
	}
	return witness, cost
}

// candidateBoundaryWireWeight prices the framed transaction spans.
func candidateBoundaryWireWeight(t *testing.T, raw []byte) uint64 {
	t.Helper()
	_, _, off, count, err := initial148Frame(raw)
	logicalMDBXAssert(t, err == nil, "boundary frame: %v", err)
	var total uint64
	for i := uint64(0); i < count; i++ {
		start := off
		tx, _, _, n, err := parseBlockTx(raw, &off)
		logicalMDBXAssert(t, err == nil && n > 0 && off-start == n, "boundary tx %d span %d/%d: %v", i, off-start, n, err)
		witness, cost := candidateBoundaryWitnessWeight(t, tx)
		da := uint64(len(btCompact(uint64(len(tx.DaPayload))))) + uint64(len(tx.DaPayload))
		logicalMDBXAssert(t, uint64(n) >= witness+da, "boundary tx %d has inconsistent wire widths", i)
		total += 4*(uint64(n)-witness-da) + witness + da + cost
	}
	logicalMDBXAssert(t, off == len(raw), "boundary consumed %d/%d bytes", off, len(raw))
	return total
}

func TestCandidateRootWeightBoundary(t *testing.T) {
	b := newCandidateBoundaryV1(t)
	t.Run("inclusive_weight", func(t *testing.T) {
		candidateView(t, b.world, func(r *mdbx.Reader) {
			digest := sha3.Sum256(b.input.Raw)
			root, err := DeriveCandidateUTXORootV1(r, b.world.owner, b.input)
			logicalMDBXAssert(t, err == nil && root == b.want, "boundary candidate root %x/%v, want %x", root, err, b.want)
			t.Logf("boundary producer root %x err %v", root, err)
			logicalMDBXAssert(t, sha3.Sum256(b.input.Raw) == digest, "boundary producer mutated the body")
			solvedErr := candidateSolved(t, b.world, r, b.input, root)
			logicalMDBXAssert(t, solvedErr == nil, "boundary solved composer rejected the body: %v", solvedErr)
			logicalMDBXAssert(t, sha3.Sum256(b.input.Raw) == digest, "boundary solved composer mutated the body")
		})
	})
	costly, excluded := b.input, b.input
	costly.Registry = candidateTwoSuiteRegistry(9)
	excluded.Rotation = candidateBoundaryRotation(t, []uint8{SUITE_ID_ML_DSA_87})
	for _, row := range []struct {
		name, diagnostic string
		in               CandidateRootInput
		code             ErrorCode
	}{
		{"cost9_rejects", "block weight exceeded", costly, "BLOCK_ERR_WEIGHT_EXCEEDED"},
		{"excluded_spend_set", "CORE_P2PK suite not in native spend set", excluded, "TX_ERR_SIG_ALG_INVALID"},
	} {
		t.Run(row.name, func(t *testing.T) {
			candidateView(t, b.world, func(r *mdbx.Reader) {
				digest := sha3.Sum256(row.in.Raw)
				candidateTxError(t, r, b.world.owner, row.in, row.code, row.diagnostic)
				candidateRootOK(t, r, b.world.owner, b.retry, b.retWant)
				logicalMDBXAssert(t, sha3.Sum256(row.in.Raw) == digest, "boundary producer mutated the input")
				candidateAssertTxError(t, candidateSolved(t, b.world, r, row.in, b.want), row.code, row.diagnostic)
				btReservationsReleased(t, b.world.owner)
			})
		})
	}
}
