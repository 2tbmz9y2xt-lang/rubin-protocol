//go:build rubin_mdbx_fixture && cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

func candidateShortSuiteScene(t *testing.T) (*btWorld, CandidateRootInput, CandidateRootInput, *Tx, [32]byte) {
	t.Helper()
	key := icbKeyV1(t)
	w, base, spend, entries := candidateDescriptorParent(t, key)
	spend.Witness[0] = WitnessItem{SuiteID: 0x02, Pubkey: key.PubkeyBytes()}
	cov := spend.Outputs[0].CovenantData
	next := base
	var cb Outpoint
	next.Raw, cb = candidateFrameWithCovenant(t, next.Selection.Parent, 1, cov)
	entries[cb] = btEntry(1, COV_TYPE_P2PK, cov, next.Selection.Height, true)
	return w, base, next, spend, canonicalUTXORoot(entries)
}

func TestInitial148CompleteBlockFixtureQueueFunding(t *testing.T) {
	w, base, next, spend, want := candidateShortSuiteScene(t)
	next.Raw = candidateMineRoot(t, next.Raw, want)
	for _, row := range []struct {
		name, message string
		selector      byte
		free          uint64
		code          ErrorCode
	}{
		{"missing_input", "utxo not found", 0x01, 0, "TX_ERR_MISSING_UTXO"},
		{"sighash_type", "invalid sighash_type", 0x04, 511, "TX_ERR_SIGHASH_TYPE_INVALID"},
		{"short_signature/one_short", "", 0x01, 511, ""},
		{"short_signature/exact", "CORE_P2PK signature invalid", 0x01, 512, "TX_ERR_SIG_INVALID"},
	} {
		t.Run(row.name, func(t *testing.T) {
			in := candidateShortInput(t, base, spend, []byte{row.selector}, row.name == "missing_input")
			logicalMDBXAssert(t, len(in.Raw) == 3002 && Initial148PowCheck(in.Raw[:148], in.ExpectedTarget) == nil,
				"short frame width or PoW: %d bytes", len(in.Raw))
			t.Logf("queued raw %x, retry raw %x, retry root %x", sha3_256(in.Raw), sha3_256(next.Raw), want)
			// The short body has one spend and two creates. Its full-width task allowance is zero.
			const validation, required = 30_040_625, 135_336
			icbFixtureQueueV1(t, w, in, next, want, validation, icbLaneV1-validation-required-row.free, row.free, row.code, row.message)
		})
	}
}

func icbFixtureQueueV1(t *testing.T, w *btWorld, in, next CandidateRootInput, want [32]byte, validation, held, free uint64, code ErrorCode, message string) {
	t.Helper()
	icbWithAccountV1(t, w, func(account *mdbx.OperationAccount) {
		candidateView(t, w, func(r *mdbx.Reader) {
			var live uint64
			reads, obsErr := mdbx.FixturePairReadObservation(w.s, func(site uint32) {
				if site == 1 {
					live = mdbx.FixtureReservationLive(w.owner)
				}
			}, func() {
				err := account.WithReservation(held, func() error {
					icbFixtureQueueRefusalV1(t, account, r, candidateCompleteInput(in), held+validation, code, message)
					return nil
				})
				logicalMDBXAssert(t, err == nil, "queue obstruction: %v", err)
			})
			var delivered bool
			out, err := withInitial148CompleteBlockParallelV1(account, candidateCompleteInput(next), 2, func(validate func(*mdbx.Reader) (*initial148CompleteBlockResultV1, error)) error {
				result, err := validate(r)
				delivered = result != nil
				return err
			})
			logicalMDBXAssert(t, err == nil && delivered && out.attempted && out.required.derived && out.required.root == want,
				"same Reader and account retry: root %x, want %x, error %v", out.required.root, want, err)
			logicalMDBXAssert(t, obsErr == nil && reads.Gets == 1 && reads.Writes == 0 && live == icbLaneV1-free,
				"OLD read charge %d, expected %d; native events %+v/%v", live, uint64(icbLaneV1)-free, reads, obsErr)
		})
	})
}

func icbFixtureQueueRefusalV1(t *testing.T, account *mdbx.OperationAccount, r *mdbx.Reader, in initial148CompleteBlockInputV1, held uint64, code ErrorCode, message string) {
	t.Helper()
	var delivered, funded bool
	out, err := withInitial148CompleteBlockParallelV1(account, in, 2, func(validate func(*mdbx.Reader) (*initial148CompleteBlockResultV1, error)) error {
		result, err := validate(r)
		funded = icbHoldsExactlyV1(account, held)
		delivered = result != nil
		return err
	})
	if code == "" {
		logicalMDBXAssert(t, mdbx.IsOperationReservationCapacity(err), "queue capacity identity: %v", err)
	} else {
		candidateAssertTxError(t, err, code, message)
	}
	logicalMDBXAssert(t, !delivered && funded, "queue refusal returned a result or retained excess funding")
	logicalMDBXAssert(t, out.attempted && any(out.validationErr) == any(err) && out.required == (initial148RootReadOutcomeV1{}), "queue refusal outcome: %+v", out)
}

func TestCandidateRootFixtureOrder(t *testing.T) {
	t.Run("trailing_bytes", candidateTrailingBytesBeforeReads)
	t.Run("transaction_before_binding", func(t *testing.T) {
		s := newCandidateScene(t, 5)
		in, next, want := candidateSpendOrderInputs(t, s)
		candidateBeforeBinding(t, s.world, in, next, want, "TX_ERR_MISSING_UTXO", "utxo not found", 1)
	})
	t.Run("subsidy_before_binding", func(t *testing.T) {
		w, in, next, want := candidateSubsidyOrderInputs(t)
		candidateBeforeBinding(t, w, in, next, want, "BLOCK_ERR_SUBSIDY_EXCEEDED", "coinbase outputs exceed subsidy+fees bound", 1)
	})
	t.Run("cap_before_binding", func(t *testing.T) {
		w, in, funding := candidateCapFirstInputs(t)
		next, want := candidateGrowthCoinbase(t, in, funding.parents)
		candidateBeforeBinding(t, w, in, next, want, "BLOCK_ERR_STATE_CAP_EXCEEDED", "logical state cap exceeded", 2)
	})
	t.Run("growth_before_binding", func(t *testing.T) {
		w, in, _, funding := candidateGrowthSetup(t, true)
		after, want := candidateGrowthCoinbase(t, in, funding.parents)
		candidateBeforeBinding(t, w, in, after, want, "BLOCK_ERR_STATE_GROWTH_EXCEEDED", "logical state growth exceeded", 2)
		candidateBindingIO(t, w, after, 5)
	})
	t.Run("coinbase_placement", candidatePlacementBeforeReads)
}

func candidateTrailingBytesBeforeReads(t *testing.T) {
	s := newCandidateScene(t, 5)
	next, want := s.body(t, 0, 1)
	in := next
	in.Raw = append(bytes.Clone(next.Raw), 0)
	candidateFixtureRetry(t, s.world, next, want, func(r *mdbx.Reader) {
		var cursor mdbx.CanonicalTipStepFixtureEvidence
		var cursorErr error
		reads, readErr := mdbx.FixturePairReadObservation(s.world.s, nil, func() {
			cursor, cursorErr = mdbx.FixtureCanonicalTipStep(s.world.s, 1, nil, nil, false, func() {
				candidateTxError(t, r, s.world.owner, in, "BLOCK_ERR_PARSE", "trailing bytes after tx list")
			})
		})
		logicalMDBXAssert(t, readErr == nil && reads == (mdbx.PairReadObservation{}), "trailing bytes reached native point reads or writes: %+v/%v", reads, readErr)
		logicalMDBXAssert(t, cursorErr == nil && cursor == (mdbx.CanonicalTipStepFixtureEvidence{}), "trailing bytes reached the canonical tip cursor: %+v/%v", cursor, cursorErr)
	})
}

func candidateBeforeBinding(t *testing.T, w *btWorld, in, next CandidateRootInput, want [32]byte, code ErrorCode, diagnostic string, metadataGets uint64) {
	t.Helper()
	var outer error
	evidence, fixtureErr := mdbx.FixtureSelectedDamage(w.s, w.owner, mdbx.SelectedDamageGetEIO, 0, btMeta(17, 1), func() {
		outer = w.s.View(func(r *mdbx.Reader) error {
			candidateTxError(t, r, w.owner, in, code, diagnostic)
			logicalMDBXAssert(t, mdbx.FixtureReservationLive(w.owner) == 0, "armed refusal retained bytes")
			return nil
		})
	})
	candidateUnreached(t, evidence, fixtureErr)
	logicalMDBXAssert(t, evidence.BeginOld == 1 && evidence.OldGets[0] == metadataGets && evidence.NodeGets == 0 && evidence.NodePulls == 0,
		"validation refusal read unexpected metadata or reached a node: %+v, want %d metadata GETs", evidence, metadataGets)
	candidateNoNativeWrite(t, evidence)
	logicalMDBXAssert(t, outer == nil, "candidate View after validation refusal: %v", outer)
	candidateFixtureRetry(t, w, next, want, func(r *mdbx.Reader) {
		candidateTxError(t, r, w.owner, in, code, diagnostic)
	})
}

func candidatePlacementBeforeReads(t *testing.T) {
	s := newCandidateScene(t, 5)
	spend, _ := s.spend(t, 1, s.funding, 1000, 990)
	raw, _ := candidateFrame(t, s.parent, 1, spend, initial148BlockCoinbase(t))
	in := candidateInput(t, raw, s.parent)
	next, want := s.body(t, 0, 1)
	candidateFixtureRetry(t, s.world, next, want, func(r *mdbx.Reader) {
		evidence, err := mdbx.FixturePairReadObservation(s.world.s, nil, func() {
			candidateTxError(t, r, s.world.owner, in, "BLOCK_ERR_COINBASE_INVALID", "coinbase-like tx is only allowed at index 0")
		})
		logicalMDBXAssert(t, err == nil && evidence.Gets == 0 && evidence.Writes == 0, "coinbase placement reached storage: %+v/%v", evidence, err)
	})
}

func candidateFixtureRetry(t *testing.T, w *btWorld, next CandidateRootInput, want [32]byte, refuse func(*mdbx.Reader)) {
	t.Helper()
	candidateContinuingView(t, w, func(r *mdbx.Reader) {
		refuse(r)
		live := mdbx.FixtureReservationLive(w.owner)
		logicalMDBXAssert(t, live == candidateContinuing, "refusal retained %d bytes, want %d", live, candidateContinuing)
		candidateRootOK(t, r, w.owner, next, want)
		live = mdbx.FixtureReservationLive(w.owner)
		logicalMDBXAssert(t, live == candidateContinuing, "retry retained %d bytes, want %d", live, candidateContinuing)
		candidateReadControl(t, r)
	})
}

const candidateContinuing = 127

func candidateContinuingView(t *testing.T, w *btWorld, use func(*mdbx.Reader)) {
	t.Helper()
	err := w.owner.WithReservation(candidateContinuing, func() error {
		candidateView(t, w, use)
		logicalMDBXAssert(t, mdbx.FixtureReservationLive(w.owner) == candidateContinuing, "View changed continuing bytes")
		return nil
	})
	logicalMDBXAssert(t, err == nil && mdbx.FixtureReservationLive(w.owner) == 0, "continuing hold release: %v", err)
}

func TestCandidateRootFixtureFailure(t *testing.T) {
	t.Run("get_consumed", func(t *testing.T) { candidateFailedView(t, mdbx.SelectedDamageGetEIO) })
	t.Run("get_and_abort", func(t *testing.T) { candidateFailedView(t, mdbx.SelectedDamageGetAbortEIO) })
	t.Run("abort_after_success", func(t *testing.T) { candidateFailedView(t, mdbx.SelectedDamageAbortEIO) })
	t.Run("binding_integrity", candidateBindingFailures)
	t.Run("node_get_eio", candidateNodeGetIO)
	t.Run("application_integrity", candidateApplicationFailures)
}

func candidateNodeGetIO(t *testing.T) {
	t.Helper()
	s := newCandidateScene(t, 5)
	in, _ := s.body(t, 1, 1)
	w := s.world
	var key []byte
	candidateView(t, w, func(r *mdbx.Reader) {
		binding, present, err := r.ReadTreeRootBindingV1(1)
		logicalMDBXAssert(t, err == nil && present && binding.Top.Node != nil, "CURRENT tree top: %+v/%t/%v", binding, present, err)
		key, err = mdbx.TreeNodeKey(1, *binding.Top.Node)
		logicalMDBXAssert(t, err == nil, "CURRENT tree top key: %v", err)
	})
	var selected, outer error
	evidence, fixtureErr := mdbx.FixtureSelectedDamage(w.s, w.owner, mdbx.SelectedDamageGetEIO, 8, key, func() {
		outer = w.s.View(func(r *mdbx.Reader) error {
			root, err := DeriveCandidateUTXORootV1(r, w.owner, in)
			selected = err
			logicalMDBXAssert(t, root == [32]byte{}, "node I/O returned digest %x", root)
			engine := candidateEngine(t, err, "update", "IO", 5, "error 5")
			logicalMDBXAssert(t, engine.Cause == nil && engine.TreeObservation == nil, "node I/O changed native error: %+v", engine)
			candidateInactiveReader(t, r)
			return err
		})
	})
	logicalMDBXAssert(t, fixtureErr == nil && evidence.Faults == 1 && evidence.NodeGets > 0, "rank-8 GET %x: %+v/%v", key, evidence, fixtureErr)
	logicalMDBXAssert(t, any(outer) == any(selected), "node I/O changed View error: %v/%v", selected, outer)
	candidateTerminalView(t, w, outer)
}

func candidateFailedView(t *testing.T, scenario mdbx.SelectedDamageScenario) {
	t.Helper()
	s := newCandidateScene(t, 5)
	in, want := s.body(t, 1, 1)
	w := s.world
	preview := scenario == mdbx.SelectedDamageAbortEIO
	var viewErr, selected error
	evidence, fixtureErr := mdbx.FixtureSelectedDamage(w.s, w.owner, scenario, 1, btUTXOKey(1, s.funding), func() {
		viewErr = w.s.View(func(r *mdbx.Reader) error {
			root, err := DeriveCandidateUTXORootV1(r, w.owner, in)
			selected = err
			if preview {
				logicalMDBXAssert(t, err == nil && root == want, "candidate preview %x/%v, want %x", root, err, want)
				candidateReadControl(t, r)
			} else {
				logicalMDBXAssert(t, root == [32]byte{}, "native refusal returned digest %x", root)
				candidateEIO(t, err, "get")
				candidateInactiveReader(t, r)
			}
			return err
		})
	})
	candidateViewFailure(t, scenario, selected, viewErr)
	candidateTerminalView(t, w, viewErr)
	wantFaults := uint64(1)
	if scenario == mdbx.SelectedDamageGetAbortEIO {
		wantFaults = 2
	}
	logicalMDBXAssert(t, fixtureErr == nil && evidence.Faults == wantFaults && evidence.BeginOld == 1 && evidence.OldAborts == 1 && evidence.OldGets[1] > 0,
		"candidate reached fault: %+v/%v", evidence, fixtureErr)
	candidateNoNativeWrite(t, evidence)
	logicalMDBXAssert(t, mdbx.FixtureReservationLive(w.owner) == 0, "native error leaked a candidate reservation")
}

func candidateViewFailure(t *testing.T, scenario mdbx.SelectedDamageScenario, selected, viewErr error) {
	t.Helper()
	switch scenario {
	case mdbx.SelectedDamageAbortEIO:
		candidateEIO(t, viewErr, "abort")
	case mdbx.SelectedDamageGetAbortEIO:
		joint, ok := viewErr.(interface{ Unwrap() []error })
		logicalMDBXAssert(t, ok, "expected ordered native errors: %v", viewErr)
		items := joint.Unwrap()
		logicalMDBXAssert(t, len(items) == 2 && any(items[0]) == any(selected), "original get does not lead View error: %v", viewErr)
		candidateEIO(t, items[1], "abort")
	default:
		logicalMDBXAssert(t, any(viewErr) == any(selected), "View replaced original get error: %v/%v", selected, viewErr)
	}
}

func candidateEngine(t *testing.T, err error, op string, class mdbx.EngineClass, code int, diagnostic string) *mdbx.EngineError {
	t.Helper()
	engine, ok := err.(*mdbx.EngineError)
	logicalMDBXAssert(t, ok && engine != nil && engine.Operation == op && engine.Class == class && engine.Code == code && engine.Diagnostic == diagnostic,
		"native result %T/%v, want %s/%s/%d/%q", err, err, op, class, code, diagnostic)
	return engine
}

func candidateEIO(t *testing.T, err error, op string) {
	t.Helper()
	candidateEngine(t, err, op, "IO", 5, "error 5")
}

func candidateInactiveReader(t *testing.T, r *mdbx.Reader) {
	t.Helper()
	raw, found, err := r.Get(mdbx.TreeSchemaV1DBIs()[0], []byte{3})
	candidateEngine(t, err, "get", "InvalidInput", 22, "Reader is not active")
	logicalMDBXAssert(t, raw == nil && !found, "inactive Reader returned data")
}

func candidateTerminalView(t *testing.T, w *btWorld, first error) {
	t.Helper()
	called := false
	next := w.s.View(func(*mdbx.Reader) error { called = true; return nil })
	logicalMDBXAssert(t, !called && any(next) == any(first), "terminal View replaced its error or entered callback: %v", next)
}

func candidateReadControl(t *testing.T, r *mdbx.Reader) {
	t.Helper()
	id := [32]byte{7}
	candidateReadExact(t, r, 0, []byte{3}, id[:])
}

func candidateNoNativeWrite(t *testing.T, evidence mdbx.SelectedDamageEvidence) {
	t.Helper()
	bodyRead := evidence.OldGets[4] != 0 || evidence.OldPulls[4] != 0
	undoRead := evidence.OldGets[5] != 0 || evidence.OldPulls[5] != 0
	logicalMDBXAssert(t, evidence.BeginWrite == 0 && evidence.Commits == 0 && evidence.Deletes == 0 && !bodyRead && !undoRead,
		"candidate performed write, body or undo I/O: %+v", evidence)
}

func candidateUnreached(t *testing.T, evidence mdbx.SelectedDamageEvidence, err error) {
	t.Helper()
	logicalMDBXAssert(t, err != nil && err.Error() == "selected damage fixture site was not reached exactly as armed" && evidence.Faults == 0,
		"unexpected damage site: %+v/%v", evidence, err)
}

func candidateApplicationFailures(t *testing.T) {
	for _, row := range []struct {
		name, message string
		rank          uint8
		value         []byte
	}{
		{"consumed_utxo", "invalid MDBX SchemaV2 bytes", 1, nil},
		{"counter_absent", "required logical counters are absent or malformed", 0, nil},
		{"counter_envelope", "invalid required logical counter envelope", 0, []byte{7: 1, 15: 3}},
	} {
		t.Run(row.name, func(t *testing.T) {
			s := newCandidateScene(t, 5)
			w := s.world
			key, value := btMeta(16, 1), row.value
			var sourceCause error
			if row.rank == 1 {
				key = btUTXOKey(1, s.funding)
				entry := s.entries[s.funding]
				value = btValue(btFrame(entry.Value, entry.CovenantType, entry.CovenantData), entry.CreationHeight, false)
				value[len(value)-1] = 2
				_, sourceCause = mdbx.DecodeUTXOValue(value)
				logicalMDBXAssert(t, sourceCause != nil && sourceCause.Error() == row.message, "consumed row decoder cause: %v", sourceCause)
			}
			candidateRawRow(t, w, row.rank, key, value)
			in, _ := s.body(t, 1, 1)
			var selected error
			outer := w.s.View(func(r *mdbx.Reader) error {
				root, err := DeriveCandidateUTXORootV1(r, w.owner, in)
				selected = err
				logicalMDBXAssert(t, root == [32]byte{}, "application integrity returned digest %x", root)
				class, cause, ok := InspectCandidateRootFailure(err)
				logicalMDBXAssert(t, ok && class == CandidateRootFailureStoreIntegrity && cause != nil && cause.Error() == row.message,
					"candidate integrity class/cause: %v/%v, want %q", class, cause, row.message)
				if sourceCause != nil {
					logicalMDBXAssert(t, any(cause) == any(sourceCause), "candidate changed consumed row decoder cause: %v", cause)
					_, _, joined := InspectCandidateRootFailure(errors.Join(err, errors.New("secondary view failure")))
					logicalMDBXAssert(t, !joined, "joined View error classified as a direct candidate failure")
				}
				candidateReadControl(t, r)
				return err
			})
			logicalMDBXAssert(t, any(outer) == any(selected), "retained View replaced selected application failure: %v/%v", outer, selected)
			candidateView(t, w, func(r *mdbx.Reader) { candidateReadControl(t, r) })
		})
	}
}

func candidateRawRow(t *testing.T, w *btWorld, rank uint8, key, value []byte) {
	t.Helper()
	var err error
	if value == nil {
		err = mdbx.FixtureStartupDeleteRow(w.s, rank, key)
	} else {
		err = mdbx.FixtureSeedRawRow(w.s, rank, key, value)
	}
	logicalMDBXAssert(t, err == nil, "candidate raw row %d/%x: %v", rank, key, err)
}

func candidateBindingFailures(t *testing.T) {
	for _, row := range []struct {
		name string
		kind mdbx.TreeObservationKindV1
	}{{"absent", 1}, {"malformed", 2}, {"wrong_database", 3}, {"wrong_endpoint", 3}, {"node_digest", 4}} {
		t.Run(row.name, func(t *testing.T) {
			s := newCandidateScene(t, 5)
			in, _ := s.body(t, 1, 1)
			rank, key := candidateDamageBinding(t, s.world, row.name)
			candidateObserveBinding(t, s.world, in, rank, key, row.kind)
		})
	}
}

func candidateDamageBinding(t *testing.T, w *btWorld, name string) (uint8, []byte) {
	t.Helper()
	key := btMeta(17, 1)
	switch name {
	case "absent":
		candidateRawRow(t, w, 0, key, nil)
	case "malformed":
		candidateRawRow(t, w, 0, key, []byte{3})
	default:
		var binding mdbx.RootBindingV1
		candidateView(t, w, func(r *mdbx.Reader) {
			var err error
			binding, _, err = r.ReadTreeRootBindingV1(1)
			logicalMDBXAssert(t, err == nil && binding.Top.Node != nil, "candidate binding prestate: %v", err)
		})
		if name == "node_digest" {
			return 8, candidateDamageNode(t, w, *binding.Top.Node)
		}
		if name == "wrong_database" {
			binding.DatabaseID[0] = 8
		} else if name == "wrong_work" {
			binding.Endpoint.CumulativeChainwork[39] ^= 1
		} else {
			binding.Endpoint.BlockHash[0] ^= 1
		}
		encoded, err := binding.Encode()
		logicalMDBXAssert(t, err == nil, "candidate altered binding: %v", err)
		candidateRawRow(t, w, 0, key, encoded)
	}
	return 0, key
}

func candidateDamageNode(t *testing.T, w *btWorld, node mdbx.TreeNodeIDV1) []byte {
	t.Helper()
	key, err := mdbx.TreeNodeKey(1, node)
	logicalMDBXAssert(t, err == nil, "candidate branch key: %v", err)
	var value []byte
	candidateView(t, w, func(r *mdbx.Reader) {
		value, _, err = r.Get(mdbx.TreeSchemaV1DBIs()[8], key)
		logicalMDBXAssert(t, err == nil && len(value) == 140, "candidate branch row: %d/%v", len(value), err)
	})
	value[38] ^= 1
	candidateRawRow(t, w, 8, key, value)
	return key
}

func candidateObserveBinding(t *testing.T, w *btWorld, in CandidateRootInput, rank uint8, key []byte, kind mdbx.TreeObservationKindV1) {
	t.Helper()
	var selected error
	outer := w.s.View(func(r *mdbx.Reader) error {
		root, err := DeriveCandidateUTXORootV1(r, w.owner, in)
		selected = err
		logicalMDBXAssert(t, root == [32]byte{}, "binding integrity returned digest %x", root)
		engine := candidateEngine(t, err, "update", "Integrity", -30796, "invalid tree native representation")
		if rank == 0 && kind == mdbx.TreeObservationMalformedV1 {
			_, cause := mdbx.DecodeRootBindingV1([]byte{3})
			logicalMDBXAssert(t, cause != nil && any(engine.Cause) == any(cause), "malformed binding decoder cause: %v, want %v", engine.Cause, cause)
		}
		observation := engine.TreeObservation
		logicalMDBXAssert(t, observation != nil && observation.Rank == rank && observation.Kind == kind, "candidate binding observation: %+v", observation)
		logicalMDBXAssert(t, observation.DatabaseID == [32]byte{7} && observation.Generation == 1 && observation.Height == 5 && observation.Block == [32]byte{} &&
			bytes.Equal(observation.Key[:observation.KeyLength], key) && observation.OriginalImage && observation.OriginalReference,
			"candidate observation identity: %+v", observation)
		candidateInactiveReader(t, r)
		return err
	})
	logicalMDBXAssert(t, any(outer) == any(selected), "binding View replaced selected cause: %v/%v", outer, selected)
	candidateTerminalView(t, w, outer)
}

func TestCandidateRootFixtureParent(t *testing.T) {
	t.Run("spent_after_advance", candidateAfterAdvance)
	t.Run("lag_named", candidateLagNamed)
	t.Run("work_only", func(t *testing.T) { candidateStaleParent(t, true) })
	t.Run("stale_reader_reuse", func(t *testing.T) { candidateStaleParent(t, false) })
	t.Run("different_generation_missing_tip", func(t *testing.T) { candidateDifferentGeneration(t, "missing_tip", 1) })
	t.Run("different_generation_malformed_tip", func(t *testing.T) { candidateDifferentGeneration(t, "malformed_tip", 1) })
	t.Run("different_generation_cursor_eio", func(t *testing.T) { candidateDifferentGeneration(t, "cursor_eio", 2) })
	t.Run("matching_generation_cursor_eio", func(t *testing.T) {
		s := newCandidateScene(t, 5)
		in, _ := s.body(t, 1, 1)
		candidateCheckMatchingTip(t, s.world, in, "cursor_eio", 2)
	})
	t.Run("authority_get_eio", candidateAuthorityIO)
	t.Run("authority_absent_nonempty", func(t *testing.T) { candidateAuthorityIntegrity(t, nil) })
	t.Run("authority_malformed", func(t *testing.T) { candidateAuthorityIntegrity(t, []byte{3}) })
	t.Run("qualified_tip_binding_mismatch", func(t *testing.T) {
		s := newCandidateScene(t, 5)
		in, _ := s.body(t, 1, 1)
		rank, key := candidateDamageBinding(t, s.world, "wrong_work")
		candidateObserveBinding(t, s.world, in, rank, key, 3)
	})
	t.Run("wrong_reader_db", candidateWrongDatabase)
	t.Run("empty_control", candidateEmptyControl)
	t.Run("current_read", candidateNoIdentityRead)
}

func candidateRootStale(t *testing.T, r *mdbx.Reader, w *btWorld, in CandidateRootInput) error {
	t.Helper()
	root, err := DeriveCandidateUTXORootV1(r, w.owner, in)
	logicalMDBXAssert(t, root == [32]byte{} && errors.Is(err, mdbx.ErrCandidateParentNotCurrent), "stale parent returned %x/%v", root, err)
	return err
}

func candidateStaleParent(t *testing.T, workOnly bool) {
	s := newCandidateScene(t, 5)
	in, want := s.body(t, 1, 1)
	old := in
	if workOnly {
		old.Selection.Parent.CumulativeChainwork[39] = 98
	} else {
		old.Selection.Parent.BlockHash[0] ^= 1
		old.Raw = bytes.Clone(in.Raw)
		copy(old.Raw[4:36], old.Selection.Parent.BlockHash[:])
	}
	evidence, err := mdbx.FixtureSelectedDamage(s.world.s, s.world.owner, mdbx.SelectedDamageGetEIO, 1, btUTXOKey(1, s.other), func() {
		candidateView(t, s.world, func(r *mdbx.Reader) {
			candidateRootStale(t, r, s.world, old)
			logicalMDBXAssert(t, mdbx.FixtureReservationLive(s.world.owner) == 0, "stale result retained bytes")
			candidateRootOK(t, r, s.world.owner, in, want)
			logicalMDBXAssert(t, mdbx.FixtureReservationLive(s.world.owner) == 0, "candidate retry retained bytes")
		})
	})
	candidateUnreached(t, evidence, err)
	logicalMDBXAssert(t, evidence.OldGets[1] == 5 && mdbx.FixtureReservationLive(s.world.owner) == 0, "stale parent entered UTXO reads: %+v", evidence)
}

func candidateAfterAdvance(t *testing.T) {
	s := newCandidateScene(t, 5)
	old, _ := s.body(t, 1, 1)
	req := btRequest(old.Raw, 5)
	req.Endpoint.CumulativeChainwork[39] = 100
	result, _, _ := s.world.run(t, []blockTreeRequestV1{req}, nil)
	logicalMDBXAssert(t, result.err == nil, "advance native CURRENT: %v", result.err)
	p, err := ParseInitial148BlockBytes(old.Raw)
	logicalMDBXAssert(t, err == nil, "advance body parse: %v", err)
	delete(s.entries, s.funding)
	s.entries[Outpoint{Txid: p.Txids[0]}] = btEntry(1, 0, validP2PKCovenantData(), 5, true)
	s.entries[Outpoint{Txid: p.Txids[1]}] = btEntry(990, 0, s.cov, 5, false)
	s.parent = req.Endpoint
	next, want := s.body(t, 0, 1)
	evidence, err := mdbx.FixtureSelectedDamage(s.world.s, s.world.owner, mdbx.SelectedDamageGetEIO, 1, btUTXOKey(1, s.funding), func() {
		candidateView(t, s.world, func(r *mdbx.Reader) {
			candidateRootStale(t, r, s.world, old)
			candidateRootOK(t, r, s.world.owner, next, want)
		})
	})
	candidateUnreached(t, evidence, err)
}

func candidateAuthority(t *testing.T, w *btWorld, active, lag uint64) {
	t.Helper()
	value, err := (mdbx.TreeAuthorityV1{Authority: mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: 1, ActiveGenerationID: active, NextGenerationID: 5, Phase: 1, Lifecycle: 1}, LagGenerationID: lag}).Encode()
	logicalMDBXAssert(t, err == nil, "candidate authority encoding: %v", err)
	row := btMutation(0, []byte{2}, value)
	row.BeforePresent = true
	w.pair(t, row)
}

func candidateLagNamed(t *testing.T) {
	s := newCandidateScene(t, 5)
	candidateAuthority(t, s.world, 3, 1)
	in, _ := s.body(t, 1, 1)
	candidateSeedTip(t, s.world, in.Selection.Parent, 3, false)
	candidateView(t, s.world, func(r *mdbx.Reader) {
		candidateTipCalls(t, s.world, 0, func() { candidateRootStale(t, r, s.world, in) })
		candidateReadControl(t, r)
	})
}

func candidateDifferentGeneration(t *testing.T, mode string, scenario uint8) {
	t.Helper()
	s := newCandidateScene(t, 5)
	candidateAuthority(t, s.world, 3, 1)
	in, _ := s.body(t, 1, 1)
	if mode != "missing_tip" {
		candidateSeedTip(t, s.world, in.Selection.Parent, 3, mode == "malformed_tip")
	}
	viewErr := s.world.s.View(func(r *mdbx.Reader) error {
		var cursor mdbx.CanonicalTipStepFixtureEvidence
		var cursorErr, stale error
		reads, readErr := mdbx.FixturePairReadObservation(s.world.s, nil, func() {
			cursor, cursorErr = mdbx.FixtureCanonicalTipStep(s.world.s, scenario, nil, nil, false, func() {
				stale = candidateRootStale(t, r, s.world, in)
			})
		})
		candidateReadControl(t, r)
		logicalMDBXAssert(t, readErr == nil && reads.Gets == 1 && reads.Writes == 0, "unselected generation native reads: %+v/%v", reads, readErr)
		logicalMDBXAssert(t, cursorErr == nil && cursor == (mdbx.CanonicalTipStepFixtureEvidence{}), "unselected generation cursor: %+v/%v", cursor, cursorErr)
		return stale
	})
	logicalMDBXAssert(t, errors.Is(viewErr, mdbx.ErrCandidateParentNotCurrent), "stale View error: %v", viewErr)
	candidateView(t, s.world, func(r *mdbx.Reader) { candidateReadControl(t, r) })
	in.Selection.Generation = 3
	candidateCheckMatchingTip(t, s.world, in, mode, scenario)
}

func candidateSeedTip(t *testing.T, w *btWorld, parent mdbx.TreeEndpointV1, generation uint64, malformed bool) {
	t.Helper()
	tip, owner := candidateTipRows(t, parent, generation)
	if malformed {
		candidateRawRow(t, w, 2, tip.Key, make([]byte, 103))
		return
	}
	w.pair(t, tip, owner)
}

func candidateCheckMatchingTip(t *testing.T, w *btWorld, in CandidateRootInput, mode string, scenario uint8) {
	t.Helper()
	var selected, outer error
	wantGets := uint64(1)
	run := func() {
		outer = w.s.View(func(r *mdbx.Reader) error {
			root, err := DeriveCandidateUTXORootV1(r, w.owner, in)
			selected = err
			logicalMDBXAssert(t, root == [32]byte{}, "canonical tip error returned digest %x", root)
			switch mode {
			case "cursor_eio":
				candidateEIO(t, err, "prefix-page")
			case "missing_tip":
				wantGets = 2
				candidateEngine(t, err, "prefix-page", "Integrity", -30793, "canonical tip absent")
			case "malformed_tip":
				candidateEngine(t, err, "prefix-page", "Integrity", -30793, "stored value width outside SchemaV2 bound")
			}
			candidateInactiveReader(t, r)
			return err
		})
	}
	var counts mdbx.CanonicalTipStepFixtureEvidence
	var err error
	reads, readErr := mdbx.FixturePairReadObservation(w.s, nil, func() {
		counts, err = mdbx.FixtureCanonicalTipStep(w.s, scenario, nil, nil, false, run)
	})
	logicalMDBXAssert(t, any(outer) == any(selected), "canonical tip View replaced selected result: %v/%v", outer, selected)
	candidateTerminalView(t, w, outer)
	logicalMDBXAssert(t, err == nil && counts.Opens == 1 && counts.Closes == 1 && counts.Gets > 0, "canonical tip cursor counters: %+v/%v", counts, err)
	if mode == "cursor_eio" {
		logicalMDBXAssert(t, counts.Queries == 1 && counts.Faults == 1 && counts.Gets == 1, "canonical tip cursor fault: %+v", counts)
	}
	logicalMDBXAssert(t, readErr == nil && reads.Gets == wantGets && reads.Writes == 0, "canonical tip failure native reads: %+v/%v, want %d GETs", reads, readErr, wantGets)
}

func candidateAuthorityIO(t *testing.T) {
	s := newCandidateScene(t, 5)
	in, _ := s.body(t, 1, 1)
	w := s.world
	var reads mdbx.SelectedDamageEvidence
	var fixtureErr, outer error
	cursors, err := mdbx.FixtureCanonicalTipStep(w.s, 1, nil, nil, false, func() {
		reads, fixtureErr = mdbx.FixtureSelectedDamage(w.s, w.owner, mdbx.SelectedDamageGetEIO, 0, []byte{2}, func() {
			outer = w.s.View(func(r *mdbx.Reader) error {
				root, err := DeriveCandidateUTXORootV1(r, w.owner, in)
				logicalMDBXAssert(t, root == [32]byte{}, "authority refusal returned digest %x", root)
				candidateEIO(t, err, "get")
				candidateInactiveReader(t, r)
				return err
			})
		})
	})
	candidateTerminalView(t, w, outer)
	logicalMDBXAssert(t, err == nil && fixtureErr == nil && cursors == (mdbx.CanonicalTipStepFixtureEvidence{}) && reads.Faults == 1 && reads.OldGets[0] == 1,
		"authority reached tip or wrong read: %+v/%+v/%v/%v", reads, cursors, fixtureErr, err)
}

func candidateAuthorityIntegrity(t *testing.T, value []byte) {
	t.Helper()
	s := newCandidateScene(t, 5)
	in, _ := s.body(t, 1, 1)
	w := s.world
	candidateRawRow(t, w, 0, []byte{2}, value)
	var outer error
	candidateTipCalls(t, w, 0, func() {
		outer = w.s.View(func(r *mdbx.Reader) error {
			root, err := DeriveCandidateUTXORootV1(r, w.owner, in)
			logicalMDBXAssert(t, root == [32]byte{}, "authority integrity returned digest %x", root)
			engine := candidateEngine(t, err, "get", "Integrity", -30796, "invalid tree native representation")
			logicalMDBXAssert(t, (engine.Cause != nil) == (value != nil), "authority error cause: %v", engine)
			candidateInactiveReader(t, r)
			return err
		})
	})
	candidateTerminalView(t, w, outer)
}

func candidateWrongDatabase(t *testing.T) {
	s := newCandidateScene(t, 5)
	in, _ := s.body(t, 1, 1)
	in.Selection.DatabaseID[0] = 8
	w := s.world
	evidence, err := mdbx.FixtureSelectedDamage(w.s, w.owner, mdbx.SelectedDamageGetEIO, 0, []byte{2}, func() {
		candidateView(t, w, func(r *mdbx.Reader) {
			candidateTipCalls(t, w, 0, func() {
				root, err := DeriveCandidateUTXORootV1(r, w.owner, in)
				logicalMDBXAssert(t, root == [32]byte{}, "wrong database returned digest %x", root)
				candidateEngine(t, err, "update", "InvalidInput", 22, "invalid tree delta")
			})
			candidateReadControl(t, r)
		})
	})
	candidateUnreached(t, evidence, err)
	logicalMDBXAssert(t, evidence.OldGets[0] == 1 && evidence.OldGets[1] == 0, "invalid database reached authority: %+v", evidence)
}

func candidateEmptyControl(t *testing.T) {
	cfg := mdbx.ConfigV1{Lower: 1 << 20, Now: 2 << 20, Upper: 256 << 20, Growth: 1 << 20, Shrink: 2 << 20, PageSize: 4096, MaxReaders: 492}
	store, err := mdbx.CreateTreeV1(filepath.Join(t.TempDir(), "empty"), cfg, [32]byte{7})
	logicalMDBXAssert(t, err == nil, "empty tree: %v", err)
	t.Cleanup(func() { _ = store.Close() })
	owner, err := mdbx.NewOperationReservationOwner(805306368)
	logicalMDBXAssert(t, err == nil, "empty owner: %v", err)
	w := &btWorld{s: store, owner: owner}
	parent := mdbx.TreeEndpointV1{Kind: 1, BlockHash: [32]byte{9}, CumulativeChainwork: [40]byte{39: 1}}
	raw, _ := candidateFrame(t, parent, 1)
	in := candidateInput(t, raw, parent)
	candidateView(t, w, func(r *mdbx.Reader) {
		root, err := DeriveCandidateUTXORootV1(r, w.owner, in)
		logicalMDBXAssert(t, root == [32]byte{} && errors.Is(err, mdbx.ErrCandidateSourceUnavailable), "exact empty returned %x/%v", root, err)
		candidateReadControl(t, r)
	})
	id := [32]byte{8}
	candidateRawRow(t, w, 0, []byte{3}, id[:])
	outer := w.s.View(func(r *mdbx.Reader) error {
		root, err := DeriveCandidateUTXORootV1(r, w.owner, in)
		logicalMDBXAssert(t, root == [32]byte{}, "damaged empty control returned digest %x", root)
		candidateEngine(t, err, "get", "Integrity", -30796, "invalid tree native representation")
		candidateInactiveReader(t, r)
		return err
	})
	candidateTerminalView(t, w, outer)
}

func candidateNoIdentityRead(t *testing.T) {
	s := newCandidateScene(t, 5)
	in, want := s.body(t, 1, 1)
	evidence, err := mdbx.FixtureSelectedDamage(s.world.s, s.world.owner, mdbx.SelectedDamageGetEIO, 0, []byte{3}, func() {
		candidateView(t, s.world, func(r *mdbx.Reader) { candidateRootOK(t, r, s.world.owner, in, want) })
	})
	candidateUnreached(t, evidence, err)
	logicalMDBXAssert(t, evidence.OldGets[0] == 3 && evidence.OldGets[1] == 5, "qualified current read shape: %+v", evidence)
}

func TestCandidateRootFixtureResource(t *testing.T) {
	t.Run("w_admit", candidateWAdmission)
	t.Run("short_suite_w", candidateShortSuiteW)
	t.Run("growth_funding/equal", func(t *testing.T) { candidateGrowthLive(t, false) })
	t.Run("growth_funding/over", func(t *testing.T) { candidateGrowthLive(t, true) })
	t.Run("d_live", candidateDLive)
	t.Run("d_aggregate", candidateDAggregate)
	t.Run("below_floor", candidateBelowFloor)
	t.Run("next_operation", candidateNextOperation)
	t.Run("no_write", candidateNoWrite)
}

func candidateGrowthLive(t *testing.T, over bool) {
	t.Helper()
	w, in, want, funding := candidateGrowthSetup(t, over)
	next, nextRoot := candidateGrowthCoinbase(t, in, funding.parents)
	var live []uint64
	evidence, obsErr := mdbx.FixturePairReadObservation(w.s, func(site uint32) {
		if site == 1 {
			live = append(live, mdbx.FixtureReservationLive(w.owner))
		}
	}, func() {
		candidateContinuingView(t, w, func(r *mdbx.Reader) {
			if over {
				candidateTxError(t, r, w.owner, in, "BLOCK_ERR_STATE_GROWTH_EXCEEDED", "logical state growth exceeded")
			} else {
				candidateRootOK(t, r, w.owner, in, want)
			}
			logicalMDBXAssert(t, mdbx.FixtureReservationLive(w.owner) == candidateContinuing, "growth result changed continuing bytes")
			candidateGrowthPhaseBytes(t, live, uint64(len(in.Raw)), candidateContinuing, over)
			candidateRootOK(t, r, w.owner, next, nextRoot)
			logicalMDBXAssert(t, mdbx.FixtureReservationLive(w.owner) == candidateContinuing, "growth retry changed continuing bytes")
		})
	})
	logicalMDBXAssert(t, obsErr == nil && evidence.Gets == uint64(len(live)) && evidence.Writes == 0, "growth native GET trace: %+v/%v", evidence, obsErr)
}

func candidateGrowthPhaseBytes(t *testing.T, live []uint64, n, continuing uint64, over bool) {
	t.Helper()
	logicalMDBXAssert(t, len(live) > 2, "growth native GET count %d", len(live))
	events := uint64(8674)
	if over {
		events = 8691
	}
	w := candidateW(n, 11, 0)
	logicalMDBXAssert(t, live[0] == continuing+w, "growth authority GET live %d, want %d", live[0], continuing+w)
	check := continuing + w + 135192 + 48*events
	logicalMDBXAssert(t, live[1] == check, "growth first parent GET live %d, want %d", live[1], check)
	if !over {
		// The final producer GET precedes digest return and the next producer call.
		check = continuing + n + 4096 + 36*events + 288440 + 104*events
		logicalMDBXAssert(t, live[len(live)-1] == check, "growth final derivation GET live %d, want %d", live[len(live)-1], check)
	}
}

func candidateCapacity(t *testing.T, r *mdbx.Reader, owner *mdbx.OperationReservationOwner, in CandidateRootInput) {
	t.Helper()
	got, err := DeriveCandidateUTXORootV1(r, owner, in)
	logicalMDBXAssert(t, got == [32]byte{} && mdbx.IsOperationReservationCapacity(err), "capacity returned %x/%v", got, err)
}

func candidateFill(owner *mdbx.OperationReservationOwner, amount uint64, entered *uint64, use func() error) error {
	if amount == 0 {
		return use()
	}
	shard := min(amount, 154611183)
	return owner.WithReservation(shard, func() error {
		(*entered)++
		return candidateFill(owner, amount-shard, entered, use)
	})
}

func candidateWBoundary(t *testing.T, w *btWorld, owner *mdbx.OperationReservationOwner, limit, demand uint64, in CandidateRootInput) {
	t.Helper()
	for _, short := range []uint32{0, 1} {
		evidence, err := mdbx.FixturePairReadObservation(w.s, nil, func() {
			candidateView(t, w, func(r *mdbx.Reader) {
				var shards uint64
				preheld := limit - demand + uint64(short)
				err := candidateFill(owner, preheld, &shards, func() error {
					candidateTipCalls(t, w, 1-short, func() { candidateCapacity(t, r, owner, in) })
					logicalMDBXAssert(t, mdbx.FixtureReservationLive(owner) == preheld, "W refusal changed continuing bytes")
					return nil
				})
				logicalMDBXAssert(t, err == nil && shards > 0, "candidate W competing shards: %v", err)
			})
		})
		logicalMDBXAssert(t, err == nil && evidence.Gets == uint64(1-short) && evidence.Writes == 0, "W admission at short=%d: %+v/%v", short, evidence, err)
	}
}

func candidateWAdmission(t *testing.T) {
	s := newCandidateScene(t, 5)
	in, _ := s.body(t, 1, 1)
	w := candidateW(uint64(len(in.Raw)), 5, 0)
	for _, limit := range []uint64{805306368, 1073741824} {
		owner, err := mdbx.NewOperationReservationOwner(limit)
		logicalMDBXAssert(t, err == nil, "candidate aggregate owner: %v", err)
		candidateWBoundary(t, s.world, owner, limit, w, in)
	}
}

func candidateShortSuiteW(t *testing.T) {
	w, base, next, spend, want := candidateShortSuiteScene(t)
	in := candidateShortInput(t, base, spend, []byte{SIGHASH_ALL}, false)
	const limit, shortW, required = uint64(805_306_368), uint64(30_041_137), uint64(135_336)
	logicalMDBXAssert(t, len(in.Raw) == 3002, "short suite frame width %d", len(in.Raw))
	candidateWBoundary(t, w, w.owner, limit, shortW, in)
	candidateView(t, w, func(r *mdbx.Reader) {
		for _, short := range []uint64{0, 1} {
			var shards uint64
			preheld := limit - shortW - required + short
			err := candidateFill(w.owner, preheld, &shards, func() error {
				if short == 0 {
					candidateTxError(t, r, w.owner, in, "TX_ERR_SIG_INVALID", "CORE_P2PK signature invalid")
				} else {
					candidateCapacity(t, r, w.owner, in)
				}
				logicalMDBXAssert(t, mdbx.FixtureReservationLive(w.owner) == preheld, "short suite peak changed continuing bytes")
				return nil
			})
			logicalMDBXAssert(t, err == nil && shards > 0, "short suite peak obstruction: %v", err)
		}
		candidateRootOK(t, r, w.owner, next, want)
	})
}

func candidateTipCalls(t *testing.T, w *btWorld, queries uint32, run func()) {
	t.Helper()
	got, err := mdbx.FixtureCanonicalTipStep(w.s, 1, nil, nil, false, run)
	want := mdbx.CanonicalTipStepFixtureEvidence{Opens: queries, Gets: 2 * queries, Closes: queries, Queries: queries}
	logicalMDBXAssert(t, err == nil && got == want, "candidate canonical tip: %+v/%v, want %+v", got, err, want)
}

func candidateDLive(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		spends                int
		get, events, keyBytes uint64
	}{{"present_keys", 1, 8, 3, 108}, {"no_present_keys", 0, 5, 1, 0}} {
		t.Run(tc.name, func(t *testing.T) {
			s := newCandidateScene(t, 5)
			in, want := s.body(t, tc.spends, 1)
			expected := candidateContinuing + uint64(len(in.Raw)) + 4096 + tc.keyBytes + 288440 + 104*tc.events
			var gets, observed uint64
			counts, err := mdbx.FixturePairReadObservation(s.world.s, func(site uint32) {
				if site == 1 {
					gets++
					if gets == tc.get {
						observed = mdbx.FixtureReservationLive(s.world.owner)
					}
				}
			}, func() {
				candidateContinuingView(t, s.world, func(r *mdbx.Reader) { candidateRootOK(t, r, s.world.owner, in, want) })
			})
			logicalMDBXAssert(t, err == nil && counts.Gets >= tc.get && counts.Writes == 0 && observed == expected,
				"D native reads/live at get %d: %+v/%v, live %d want %d", tc.get, counts, err, observed, expected)
			candidatePhaseReferences(t, s.world, in, want, uint32(tc.events), tc.spends > 0, s.funding)
			fault := newCandidateScene(t, 5)
			logicalMDBXAssert(t, fault.parent == in.Selection.Parent, "binding fault parent differs from observed parent")
			candidateBindingIO(t, fault.world, in, tc.get)
		})
	}
}

func candidatePhaseReferences(t *testing.T, w *btWorld, in CandidateRootInput, want [32]byte, events uint32, hasSpend bool, spend Outpoint) {
	t.Helper()
	logicalMDBXAssert(t, in.CapRegistry != nil && in.Registry != nil && in.Rotation != nil && len(in.ParentTimestamps) != 0, "validation fixture lacks context")
	validation := candidateW(uint64(len(in.Raw)), uint64(len(in.ParentTimestamps)), 0)
	candidateView(t, w, func(reader *mdbx.Reader) {
		for _, held := range []uint64{validation, uint64(len(in.Raw)) + 4096} {
			err := w.owner.WithCandidateRootV1(reader, in.Selection, in.Raw, func(native *mdbx.CandidateRootScopeV1) error {
				return native.WithCandidateValidationV1(held, func(retire func() error) error {
					if held == validation {
						current := in
						out, err := current.deriveFundedV1(reader, native, func() error {
							logicalMDBXAssert(t, current.CapRegistry == nil && current.Registry == nil && current.Rotation == nil && current.ParentTimestamps == nil,
								"validation context still referenced before retirement")
							return retire()
						})
						logicalMDBXAssert(t, err == nil && out.derived && out.root == want, "retired validation returned %x/%v", out.root, err)
						return err
					}
					logicalMDBXAssert(t, native.QualifyCurrentV1() == nil, "qualify retained facts")
					meta, err := native.CandidateCensusV1(in.Raw)
					logicalMDBXAssert(t, err == nil && meta.EventCount == events, "count retained facts: %+v/%v", meta, err)
					return native.WithCandidateFactsV1(events, func(lookup, lengths, keys func() error) error {
						scope := newInitial148RequiredScopeV1(reader, 1, in.Selection.Height, int(events))
						if hasSpend {
							logicalMDBXAssert(t, scope.Lookup(spend).kind == logicalStateRowPresent, "present key lookup failed")
						}
						var keyCalls int
						body := mdbx.CandidateRootBodyV1{Raw: in.Raw, HeaderBytes: 148, BlockMeta: meta}
						out := scope.deriveCandidateV1(native, body, func() error {
							logicalMDBXAssert(t, scope.index == nil, "lookup index still referenced at retirement")
							return lookup()
						}, func() error {
							logicalMDBXAssert(t, scope.keys == nil && scope.lengths == nil, "fact backing still referenced at retirement")
							return lengths()
						}, func() error { keyCalls++; return keys() })
						logicalMDBXAssert(t, out.derived && out.root == want && keyCalls == 1, "retired facts %x/%v keyCalls=%d", out.root, out.cause, keyCalls)
						return out.cause
					})
				})
			})
			logicalMDBXAssert(t, err == nil, "retire candidate references: %v", err)
		}
		candidateRootOK(t, reader, w.owner, in, want)
	})
}

func candidateBindingIO(t *testing.T, w *btWorld, in CandidateRootInput, atGet uint64) {
	t.Helper()
	var viewErr, fixtureErr error
	var selected mdbx.SelectedDamageEvidence
	counts, observationErr := mdbx.FixturePairReadObservation(w.s, nil, func() {
		selected, fixtureErr = mdbx.FixtureSelectedDamage(w.s, w.owner, mdbx.SelectedDamageGetEIO, 0, btMeta(17, 1), func() {
			viewErr = w.s.View(func(r *mdbx.Reader) error {
				root, err := DeriveCandidateUTXORootV1(r, w.owner, in)
				logicalMDBXAssert(t, root == [32]byte{}, "binding I/O returned digest %x", root)
				candidateEIO(t, err, "update")
				candidateInactiveReader(t, r)
				return err
			})
		})
	})
	candidateTerminalView(t, w, viewErr)
	logicalMDBXAssert(t, observationErr == nil && fixtureErr == nil && counts.Gets == atGet && selected.Faults == 1 && selected.OldGets[0] == 3 && selected.NodeGets == 0,
		"binding I/O reached get %d not %d: %+v/%v/%v", counts.Gets, atGet, selected, fixtureErr, observationErr)
}

type candidateAggregateProbe struct {
	gets, live, inside, after, entered uint64
	err                                error
}

func (p *candidateAggregateProbe) observe(owner *mdbx.OperationReservationOwner, limit, expected, excess uint64, site uint32) {
	if site != 1 {
		return
	}
	p.gets++
	if p.gets != 8 {
		return
	}
	p.live = mdbx.FixtureReservationLive(owner)
	p.err = candidateFill(owner, limit-expected+excess, &p.entered, func() error {
		p.inside = mdbx.FixtureReservationLive(owner)
		return nil
	})
	p.after = mdbx.FixtureReservationLive(owner)
}

func candidateDAggregate(t *testing.T) {
	s := newCandidateScene(t, 5)
	in, want := s.body(t, 1, 1)
	expected := uint64(len(in.Raw)) + 4096 + 108 + 288752
	for _, limit := range []uint64{805306368, 1073741824} {
		owner, err := mdbx.NewOperationReservationOwner(limit)
		logicalMDBXAssert(t, err == nil, "aggregate owner: %v", err)
		for _, excess := range []uint64{0, 1} {
			p := &candidateAggregateProbe{}
			counts, err := mdbx.FixturePairReadObservation(s.world.s, func(site uint32) {
				p.observe(owner, limit, expected, excess, site)
			}, func() {
				candidateView(t, s.world, func(r *mdbx.Reader) { candidateRootOK(t, r, owner, in, want) })
			})
			last := (limit - expected + excess + 154611182) / 154611183
			logicalMDBXAssert(t, err == nil && counts.Gets >= 8 && p.live == expected && p.after == expected && p.entered == last-excess,
				"D probe %d/%d: %+v/%+v/%v", limit, excess, p, counts, err)
			if excess == 0 {
				logicalMDBXAssert(t, p.err == nil && p.inside == limit, "D aggregate equality: %+v", p)
			} else {
				logicalMDBXAssert(t, mdbx.IsOperationReservationCapacity(p.err) && p.inside == 0, "D aggregate excess: %+v", p)
			}
			logicalMDBXAssert(t, mdbx.FixtureReservationLive(owner) == 0, "D aggregate owner leaked reservation")
		}
	}
}

func candidateBelowFloor(t *testing.T) {
	s := newCandidateScene(t, 5)
	in, want := s.body(t, 1, 1)
	owner, err := mdbx.NewOperationReservationOwner(805306367)
	logicalMDBXAssert(t, err == nil, "below-floor owner: %v", err)
	candidateView(t, s.world, func(r *mdbx.Reader) {
		candidateCapacity(t, r, owner, in)
		candidateCapacity(t, r, owner, in)
		candidateRootOK(t, r, s.world.owner, in, want)
	})
	logicalMDBXAssert(t, mdbx.FixtureReservationLive(owner) == 0, "below-floor admission leaked bytes")
}

func candidateNextOperation(t *testing.T) {
	s := newCandidateScene(t, 5)
	in, want := s.body(t, 1, 1)
	owner := s.world.owner
	candidateView(t, s.world, func(r *mdbx.Reader) {
		var entered uint64
		fill := uint64(805306368) - candidateW(uint64(len(in.Raw)), 5, 0) + 1
		err := candidateFill(owner, fill, &entered, func() error {
			for range 2 {
				candidateCapacity(t, r, owner, in)
				logicalMDBXAssert(t, mdbx.FixtureReservationLive(owner) == fill, "refusal changed competing owner")
			}
			return nil
		})
		logicalMDBXAssert(t, err == nil && mdbx.FixtureReservationLive(owner) == 0, "competing release: %v", err)
		candidateRootOK(t, r, owner, in, want)
		logicalMDBXAssert(t, mdbx.FixtureReservationLive(owner) == 0, "next root leaked bytes")
	})
}

func candidateNoWrite(t *testing.T) {
	s := newCandidateScene(t, 5)
	in, want := s.body(t, 1, 1)
	evidence, err := mdbx.FixtureSelectedDamage(s.world.s, s.world.owner, mdbx.SelectedDamageProbeOnly, 0, nil, func() {
		candidateContinuingView(t, s.world, func(r *mdbx.Reader) {
			for range 2 {
				candidateRootOK(t, r, s.world.owner, in, want)
				logicalMDBXAssert(t, mdbx.FixtureReservationLive(s.world.owner) == candidateContinuing, "candidate changed continuing bytes")
			}
		})
	})
	logicalMDBXAssert(t, err == nil && evidence.BeginOld == 1 && evidence.OldGets[0] == 6 && evidence.NodeGets > 0 && evidence.OldAborts == 1,
		"candidate native read path: %+v/%v", evidence, err)
	candidateNoNativeWrite(t, evidence)
}
