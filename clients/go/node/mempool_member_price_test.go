package node

import (
	"bytes"
	"errors"
	"maps"
	"math"
	"testing"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/consensus"
	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/memberprice"
)

func buildSignedMemberPriceFixture(t *testing.T) (*ChainState, []consensus.Outpoint, *consensus.MLDSA87Keypair, []byte, []byte) {
	t.Helper()
	fromKey := mustNodeMLDSA87Keypair(t)
	toKey := mustNodeMLDSA87Keypair(t)
	fromAddr := consensus.P2PKCovenantDataForPubkey(fromKey.PubkeyBytes())
	toAddr := consensus.P2PKCovenantDataForPubkey(toKey.PubkeyBytes())
	st, outpoints := testSpendableChainState(fromAddr, []uint64{1_000_000, 1_000_000, 1_000_000, 1_000_000})
	return st, outpoints, fromKey, fromAddr, toAddr
}

func buildSignedGrowthTransfer(
	t *testing.T,
	st *ChainState,
	outpoints []consensus.Outpoint,
	signer *consensus.MLDSA87Keypair,
	fromAddr, toAddr []byte,
	fee uint64,
) (*consensus.Tx, [32]byte, []byte) {
	t.Helper()
	baseBytes := mustBuildSignedTransferTx(t, st.Utxos, []consensus.Outpoint{outpoints[0]}, 100_000, fee, 1, signer, fromAddr, toAddr)
	tx, _, _, consumed, err := consensus.ParseTx(baseBytes)
	if err != nil || consumed != len(baseBytes) {
		t.Fatalf("ParseTx base transfer: consumed=%d len=%d err=%v", consumed, len(baseBytes), err)
	}
	if len(tx.Outputs) != 2 || tx.Outputs[1].Value <= 200_000 {
		t.Fatalf("unexpected base outputs: %+v", tx.Outputs)
	}
	tx.Outputs[1].Value -= 200_000
	tx.Outputs = append(tx.Outputs, consensus.TxOutput{
		Value:        200_000,
		CovenantType: consensus.COV_TYPE_P2PK,
		CovenantData: append([]byte(nil), fromAddr...),
	})
	tx.Witness = nil
	if err := consensus.SignTransaction(tx, st.Utxos, DevnetGenesisChainID(), signer); err != nil {
		t.Fatalf("SignTransaction growth transfer: %v", err)
	}
	raw, err := consensus.MarshalTx(tx)
	if err != nil {
		t.Fatalf("MarshalTx growth transfer: %v", err)
	}
	parsed, txid, _, consumed, err := consensus.ParseTx(raw)
	if err != nil || consumed != len(raw) {
		t.Fatalf("ParseTx growth transfer: consumed=%d len=%d err=%v", consumed, len(raw), err)
	}
	return parsed, txid, raw
}

func buildSignedConsolidationTransfer(
	t *testing.T,
	st *ChainState,
	outpoints []consensus.Outpoint,
	signer *consensus.MLDSA87Keypair,
	fromAddr, toAddr []byte,
	fee uint64,
) (*consensus.Tx, [32]byte, []byte) {
	t.Helper()
	raw := mustBuildSignedTransferTx(t, st.Utxos, []consensus.Outpoint{outpoints[1], outpoints[2]}, 2_000_000-fee, fee, 2, signer, fromAddr, toAddr)
	parsed, txid, _, consumed, err := consensus.ParseTx(raw)
	if err != nil || consumed != len(raw) {
		t.Fatalf("ParseTx consolidation transfer: consumed=%d len=%d err=%v", consumed, len(raw), err)
	}
	return parsed, txid, raw
}

func assertValidSignedTx(t *testing.T, tx *consensus.Tx, txid [32]byte, utxos map[consensus.Outpoint]consensus.UtxoEntry, spendHeight uint64, wantFee uint64) {
	t.Helper()
	summary, err := consensus.ApplyNonCoinbaseTxBasic(tx, txid, maps.Clone(utxos), spendHeight, 0, DevnetGenesisChainID())
	if err != nil {
		t.Fatalf("ApplyNonCoinbaseTxBasic: %v", err)
	}
	if summary.Fee != consensus.Uint128FromU64(wantFee) {
		t.Fatalf("consensus fee = %s, want %d", summary.Fee.String(), wantFee)
	}
}

func TestMemberPriceSignedTransferAndConsolidation(t *testing.T) {
	st, outpoints, fromKey, fromAddr, toAddr := buildSignedMemberPriceFixture(t)
	spendHeight := st.Height + 1

	t.Run("growth_transfer_default_rate", func(t *testing.T) {
		for _, tc := range []struct {
			fee            uint64
			wantSufficient bool
		}{{15_656, false}, {15_657, true}} {
			tx, txid, raw := buildSignedGrowthTransfer(t, st, outpoints, fromKey, fromAddr, toAddr, tc.fee)
			if len(raw) != 7_421 {
				t.Fatalf("growth transfer wire bytes = %d, want 7421", len(raw))
			}
			assertValidSignedTx(t, tx, txid, st.Utxos, spendHeight, tc.fee)
			res, err := evaluateStandardMemberPrecheckPrice(tx, st.Utxos)
			if err != nil {
				t.Fatalf("evaluateStandardMemberPrecheckPrice(fee=%d): %v", tc.fee, err)
			}
			if res.weight != 8_005 || res.stateDelta != 178 || res.effectiveWeight != 15_657 ||
				res.required != consensus.Uint128FromU64(15_657) || res.fee != consensus.Uint128FromU64(tc.fee) ||
				res.overspend || res.sufficient != tc.wantSufficient {
				t.Fatalf("precheck(fee=%d) = %+v, want W=8005 d=178 E=15657 req=15657 sufficient=%v", tc.fee, res, tc.wantSufficient)
			}
			direct, err := evaluateStandardMemberPrice(res.fee, res.weight, res.stateDelta)
			if err != nil || direct != res {
				t.Fatalf("evaluateStandardMemberPrice mismatch: direct=%+v precheck=%+v err=%v", direct, res, err)
			}
		}
	})

	t.Run("growth_transfer_explicit_rate", func(t *testing.T) {
		const rateP uint64 = 10_000_000
		for _, tc := range []struct {
			fee            uint64
			wantSufficient bool
		}{{1_565, false}, {1_566, true}} {
			tx, txid, _ := buildSignedGrowthTransfer(t, st, outpoints, fromKey, fromAddr, toAddr, tc.fee)
			assertValidSignedTx(t, tx, txid, st.Utxos, spendHeight, tc.fee)
			res, err := evaluateStandardMemberPrecheckPriceAtRate(tx, st.Utxos, rateP)
			if err != nil {
				t.Fatalf("evaluateStandardMemberPrecheckPriceAtRate(fee=%d): %v", tc.fee, err)
			}
			if res.effectiveWeight != 15_657 || res.required != consensus.Uint128FromU64(1_566) || res.sufficient != tc.wantSufficient {
				t.Fatalf("precheck at rate %d (fee=%d) = %+v, want E=15657 req=1566 sufficient=%v", rateP, tc.fee, res, tc.wantSufficient)
			}
			direct, err := evaluateStandardMemberPriceAtRate(res.fee, res.weight, res.stateDelta, rateP)
			if err != nil || direct != res {
				t.Fatalf("evaluateStandardMemberPriceAtRate mismatch: direct=%+v precheck=%+v err=%v", direct, res, err)
			}
		}
	})

	t.Run("consolidation_negative_delta", func(t *testing.T) {
		for _, tc := range []struct {
			fee            uint64
			wantSufficient bool
		}{{15_051, false}, {15_052, true}} {
			tx, txid, raw := buildSignedConsolidationTransfer(t, st, outpoints, fromKey, fromAddr, toAddr, tc.fee)
			if len(raw) != 14_601 {
				t.Fatalf("consolidation wire bytes = %d, want 14601", len(raw))
			}
			assertValidSignedTx(t, tx, txid, st.Utxos, spendHeight, tc.fee)
			res, err := evaluateStandardMemberPrecheckPrice(tx, st.Utxos)
			if err != nil {
				t.Fatalf("evaluateStandardMemberPrecheckPrice consolidation(fee=%d): %v", tc.fee, err)
			}
			if res.weight != 15_052 || res.stateDelta != -89 || res.effectiveWeight != 15_052 ||
				res.required != consensus.Uint128FromU64(15_052) || res.sufficient != tc.wantSufficient {
				t.Fatalf("consolidation(fee=%d) = %+v, want W=15052 d=-89 E=15052 req=15052 sufficient=%v", tc.fee, res, tc.wantSufficient)
			}
		}
	})

	t.Run("no_cross_tx_credit_after_consolidation", func(t *testing.T) {
		txI, _, _ := buildSignedConsolidationTransfer(t, st, outpoints, fromKey, fromAddr, toAddr, 15_052)
		txV, _, _ := buildSignedGrowthTransfer(t, st, outpoints, fromKey, fromAddr, toAddr, 15_657)
		resI, err := evaluateStandardMemberPrecheckPrice(txI, st.Utxos)
		if err != nil || resI.stateDelta != -89 {
			t.Fatalf("consolidation precheck = (%+v, %v), want d=-89", resI, err)
		}
		resAfter, err := evaluateStandardMemberPrecheckPrice(txV, st.Utxos)
		if err != nil || resAfter.stateDelta != 178 || resAfter.effectiveWeight != 15_657 || resAfter.required != consensus.Uint128FromU64(15_657) {
			t.Fatalf("growth transfer after consolidation = (%+v, %v), want d=178 E=15657 req=15657", resAfter, err)
		}
		resAlone, err := evaluateStandardMemberPrecheckPrice(txV, maps.Clone(st.Utxos))
		if err != nil || resAlone != resAfter {
			t.Fatalf("growth transfer alone = (%+v, %v), want %+v", resAlone, err, resAfter)
		}
	})
}

func makeSyntheticTwoInputTx(inVals [2]uint64, outVals [2]uint64) (*consensus.Tx, map[consensus.Outpoint]consensus.UtxoEntry) {
	op0 := consensus.Outpoint{Txid: [32]byte{0x10}, Vout: 0}
	op1 := consensus.Outpoint{Txid: [32]byte{0x20}, Vout: 1}
	p2pk33 := bytes.Repeat([]byte{0x01}, 33)
	// Output 0 (33 B -> 89 B entry) + Output 1 (122 B -> 178 B entry) minus two 89 B inputs yields d = +89 and E = 7829.
	p2pk122 := bytes.Repeat([]byte{0x02}, 122)
	tx := &consensus.Tx{
		Version: 1,
		TxKind:  0x00,
		TxNonce: 1,
		Inputs: []consensus.TxInput{
			{PrevTxid: op0.Txid, PrevVout: op0.Vout},
			{PrevTxid: op1.Txid, PrevVout: op1.Vout},
		},
		Outputs: []consensus.TxOutput{
			{Value: outVals[0], CovenantType: consensus.COV_TYPE_P2PK, CovenantData: p2pk33},
			{Value: outVals[1], CovenantType: consensus.COV_TYPE_P2PK, CovenantData: p2pk122},
		},
	}
	resolved := map[consensus.Outpoint]consensus.UtxoEntry{
		op0: {Value: inVals[0], CovenantType: consensus.COV_TYPE_P2PK, CovenantData: append([]byte(nil), p2pk33...)},
		op1: {Value: inVals[1], CovenantType: consensus.COV_TYPE_P2PK, CovenantData: append([]byte(nil), p2pk33...)},
	}
	return tx, resolved
}

func TestMemberPriceCarryOverspendAndMissingInput(t *testing.T) {
	t.Run("u128_carry_fee_thresholds", func(t *testing.T) {
		for _, tc := range []struct {
			in1            uint64
			wantFee        uint64
			wantSufficient bool
		}{{7_829, 7_829, true}, {7_828, 7_828, false}} {
			tx, resolved := makeSyntheticTwoInputTx([2]uint64{math.MaxUint64, tc.in1}, [2]uint64{math.MaxUint64, 0})
			res, err := evaluateStandardMemberPrecheckPrice(tx, resolved)
			if err != nil {
				t.Fatalf("carry precheck(in1=%d): %v", tc.in1, err)
			}
			if res.fee != consensus.Uint128FromU64(tc.wantFee) || res.required != consensus.Uint128FromU64(7_829) ||
				res.overspend || res.sufficient != tc.wantSufficient {
				t.Fatalf("carry precheck(in1=%d) = %+v, want fee=%d req=7829 sufficient=%v", tc.in1, res, tc.wantFee, tc.wantSufficient)
			}
		}
	})

	t.Run("overspend_continues_without_underpayment", func(t *testing.T) {
		tx, resolved := makeSyntheticTwoInputTx([2]uint64{1, 0}, [2]uint64{1, 1})
		res, err := evaluateStandardMemberPrecheckPrice(tx, resolved)
		if err != nil {
			t.Fatalf("overspend precheck returned error: %v", err)
		}
		if !res.overspend {
			t.Fatalf("overspend precheck overspend = false, want true (res=%+v)", res)
		}
		if res.sufficient || !res.fee.IsZero() {
			t.Fatalf("overspend precheck = %+v, want sufficient=false fee=0", res)
		}
	})

	t.Run("zero_fee_is_underpayment_not_overspend", func(t *testing.T) {
		tx, resolved := makeSyntheticTwoInputTx([2]uint64{1, 0}, [2]uint64{1, 0})
		res, err := evaluateStandardMemberPrecheckPrice(tx, resolved)
		if err != nil {
			t.Fatalf("zero-fee precheck returned error: %v", err)
		}
		if res.overspend {
			t.Fatalf("zero-fee precheck overspend = true, want false (res=%+v)", res)
		}
		if !res.fee.IsZero() || res.sufficient || res.required != consensus.Uint128FromU64(7_829) {
			t.Fatalf("zero-fee precheck = %+v, want fee=0 req=7829 sufficient=false", res)
		}
	})

	t.Run("high_limb_precheck_fee_sufficient", func(t *testing.T) {
		tx, resolved := makeSyntheticTwoInputTx([2]uint64{math.MaxUint64, 2}, [2]uint64{1, 0})
		res, err := evaluateStandardMemberPrecheckPrice(tx, resolved)
		if err != nil {
			t.Fatalf("high-limb precheck returned error: %v", err)
		}
		wantFee := consensus.Uint128{Hi: 1, Lo: 0}
		if res.overspend || res.fee != wantFee || res.required != consensus.Uint128FromU64(7_829) || !res.sufficient {
			t.Fatalf("high-limb precheck = %+v, want overspend=false fee=%s req=7829 sufficient=true", res, wantFee.String())
		}
	})

	t.Run("output_carry_overspend_continues", func(t *testing.T) {
		tx, resolved := makeSyntheticTwoInputTx([2]uint64{math.MaxUint64, 0}, [2]uint64{math.MaxUint64, 1})
		res, err := evaluateStandardMemberPrecheckPrice(tx, resolved)
		if err != nil {
			t.Fatalf("output-carry overspend precheck returned error: %v", err)
		}
		if !res.overspend || res.sufficient || !res.fee.IsZero() {
			t.Fatalf("output-carry overspend precheck = %+v, want overspend=true sufficient=false fee=0", res)
		}
	})

	t.Run("output_carry_subtraction_preserves_high_limb", func(t *testing.T) {
		tx, resolved := makeSyntheticTwoInputTx([2]uint64{math.MaxUint64, 7_830}, [2]uint64{math.MaxUint64, 1})
		res, err := evaluateStandardMemberPrecheckPrice(tx, resolved)
		if err != nil {
			t.Fatalf("output-carry subtraction precheck returned error: %v", err)
		}
		want := consensus.Uint128FromU64(7_829)
		if res.overspend || res.fee != want || res.required != want || !res.sufficient {
			t.Fatalf("output-carry subtraction precheck = %+v, want overspend=false fee=7829 req=7829 sufficient=true", res)
		}
	})

	t.Run("missing_second_input_retains_cause", func(t *testing.T) {
		tx, resolved := makeSyntheticTwoInputTx([2]uint64{100_000, 100_000}, [2]uint64{50_000, 50_000})
		delete(resolved, consensus.Outpoint{Txid: tx.Inputs[1].PrevTxid, Vout: tx.Inputs[1].PrevVout})
		_, err := evaluateStandardMemberPrecheckPrice(tx, resolved)
		if err == nil {
			t.Fatal("missing second input succeeded, want error")
		}
		if !errors.Is(err, errMemberPriceMissingInput) {
			t.Fatalf("missing second input err = %v, want errMemberPriceMissingInput", err)
		}
		if errors.Is(err, memberprice.ErrMissingInputs) {
			t.Fatalf("missing second input err matched unrelated sentinel: %v", err)
		}
		if wantMsg := errMemberPriceMissingInput.Error() + ": missing utxo"; err.Error() != wantMsg {
			t.Fatalf("missing second input message = %q, want %q", err.Error(), wantMsg)
		}
		cause := errors.Unwrap(err)
		if cause == nil || cause.Error() != "missing utxo" {
			t.Fatalf("missing second input unwrap = %v, want cause 'missing utxo'", cause)
		}
		if _, deltaErr := standardMemberStateDelta(tx, resolved); !errors.Is(deltaErr, memberprice.ErrMissingInputEvidence) {
			t.Fatalf("standardMemberStateDelta missing input = %v, want ErrMissingInputEvidence", deltaErr)
		}
	})
}

func TestMemberPriceNodeAdapterSpendableExcludedAndExtraView(t *testing.T) {
	st, outpoints, fromKey, fromAddr, toAddr := buildSignedMemberPriceFixture(t)
	baseTx, baseTxid, baseRaw := buildSignedGrowthTransfer(t, st, outpoints, fromKey, fromAddr, toAddr, 15_657)
	malformed33 := bytes.Repeat([]byte{0xee}, 33)

	t.Run("listed_spendable_types_malformed_payload", func(t *testing.T) {
		listed := []uint16{
			consensus.COV_TYPE_P2PK,
			consensus.COV_TYPE_HTLC,
			consensus.COV_TYPE_VAULT,
			consensus.COV_TYPE_MULTISIG,
			consensus.COV_TYPE_CORE_SIMPLICITY,
		}
		for _, covType := range listed {
			tx, _, _, _, err := consensus.ParseTx(baseRaw)
			if err != nil {
				t.Fatalf("ParseTx: %v", err)
			}
			tx.Outputs[2].CovenantType = covType
			tx.Outputs[2].CovenantData = append([]byte(nil), malformed33...)
			view := maps.Clone(st.Utxos)
			inEntryBefore := append([]byte(nil), view[outpoints[0]].CovenantData...)
			delta, err := standardMemberStateDelta(tx, view)
			if err != nil || delta != 178 {
				t.Fatalf("standardMemberStateDelta(0x%04x) = (%d, %v), want (178, nil)", covType, delta, err)
			}
			res, err := evaluateStandardMemberPrecheckPrice(tx, view)
			if err != nil || res.stateDelta != 178 || res.effectiveWeight != 15_657 || res.required != consensus.Uint128FromU64(15_657) {
				t.Fatalf("precheck(0x%04x) = (%+v, %v), want d=178 E=15657 req=15657", covType, res, err)
			}
			if len(view) != len(st.Utxos) || !bytes.Equal(view[outpoints[0]].CovenantData, inEntryBefore) || !bytes.Equal(tx.Outputs[2].CovenantData, malformed33) {
				t.Fatalf("precheck(0x%04x) mutated source entries or payload bytes", covType)
			}
		}
	})

	t.Run("extra_unrelated_output_key_ignored", func(t *testing.T) {
		extraView := maps.Clone(st.Utxos)
		extraKey := consensus.Outpoint{Txid: baseTxid, Vout: 0}
		extraView[extraKey] = consensus.UtxoEntry{
			Value:        100_000,
			CovenantType: consensus.COV_TYPE_P2PK,
			CovenantData: append([]byte(nil), toAddr...),
		}
		delta, err := standardMemberStateDelta(baseTx, extraView)
		if err != nil || delta != 178 {
			t.Fatalf("standardMemberStateDelta with extra output key = (%d, %v), want (178, nil)", delta, err)
		}
		res, err := evaluateStandardMemberPrecheckPrice(baseTx, extraView)
		if err != nil || res.stateDelta != 178 || res.effectiveWeight != 15_657 || res.required != consensus.Uint128FromU64(15_657) {
			t.Fatalf("precheck with extra output key = (%+v, %v), want d=178 E=15657 req=15657", res, err)
		}
		if _, kept := extraView[extraKey]; !kept {
			t.Fatal("extra synthetic entry removed from resolved view")
		}
	})

	excludedCases := []struct {
		name    string
		covType uint16
	}{
		{"excluded_type_anchor", consensus.COV_TYPE_ANCHOR},
		{"excluded_type_da_commit", consensus.COV_TYPE_DA_COMMIT},
		{"excluded_type_unknown_0xfefe", 0xfefe},
	}
	for _, tc := range excludedCases {
		t.Run(tc.name, func(t *testing.T) {
			tx, _, _, _, err := consensus.ParseTx(baseRaw)
			if err != nil {
				t.Fatalf("ParseTx: %v", err)
			}
			tx.Outputs[2].CovenantType = tc.covType
			delta, err := standardMemberStateDelta(tx, st.Utxos)
			if err != nil || delta != 89 {
				t.Fatalf("standardMemberStateDelta(0x%04x) = (%d, %v), want (89, nil)", tc.covType, delta, err)
			}
			res, err := evaluateStandardMemberPrecheckPrice(tx, st.Utxos)
			if err != nil {
				t.Fatalf("precheck(0x%04x): %v", tc.covType, err)
			}
			if res.weight != 8_005 || res.stateDelta != 89 || res.effectiveWeight != 8_005 ||
				res.required != consensus.Uint128FromU64(8_005) || res.fee != consensus.Uint128FromU64(15_657) || !res.sufficient {
				t.Fatalf("precheck(0x%04x) = %+v, want W=8005 d=89 E=8005 req=8005 fee=15657 sufficient=true", tc.covType, res)
			}
		})
	}
}

func TestMemberPriceNodeAdapterErrorsAndWideFee(t *testing.T) {
	res, err := evaluateStandardMemberPrice(consensus.Uint128{Hi: 1, Lo: 0}, 7_829, 0)
	if err != nil || !res.sufficient || res.required != consensus.Uint128FromU64(7_829) {
		t.Fatalf("wide fee price = (%+v, %v), want sufficient=true req=7829", res, err)
	}
	if _, err := evaluateStandardMemberPriceAtRate(consensus.Uint128FromU64(10), 0, 0, memberprice.DefaultRateP); !errors.Is(err, memberprice.ErrZeroWeight) {
		t.Fatalf("zero weight direct price = %v, want ErrZeroWeight", err)
	}
	if _, err := evaluateStandardMemberPriceAtRate(consensus.Uint128FromU64(10), 100, 0, 0); !errors.Is(err, memberprice.ErrInvalidRate) {
		t.Fatalf("zero rate direct price = %v, want ErrInvalidRate", err)
	}
	tx, resolved := makeSyntheticTwoInputTx([2]uint64{100, 100}, [2]uint64{50, 50})
	if _, err := evaluateStandardMemberPrecheckPriceAtRate(nil, resolved, memberprice.DefaultRateP); !errors.Is(err, memberprice.ErrNilTx) {
		t.Fatalf("nil tx precheck = %v, want ErrNilTx", err)
	}
	if _, err := evaluateStandardMemberPrecheckPriceAtRate(tx, nil, memberprice.DefaultRateP); !errors.Is(err, memberprice.ErrMissingInputs) {
		t.Fatalf("nil resolved precheck = %v, want ErrMissingInputs", err)
	}
	if _, err := evaluateStandardMemberPrecheckPriceAtRate(&consensus.Tx{}, resolved, memberprice.DefaultRateP); !errors.Is(err, memberprice.ErrMissingInputs) {
		t.Fatalf("empty inputs precheck = %v, want ErrMissingInputs", err)
	}
	if _, err := evaluateStandardMemberPrecheckPriceAtRate(&consensus.Tx{Version: 1, TxKind: 0x01}, resolved, memberprice.DefaultRateP); !errors.Is(err, memberprice.ErrMissingInputs) {
		t.Fatalf("empty inputs malformed kind precheck = %v, want ErrMissingInputs", err)
	}
	if _, err := evaluateStandardMemberPrecheckPriceAtRate(tx, resolved, 0); !errors.Is(err, memberprice.ErrInvalidRate) {
		t.Fatalf("zero rate precheck = %v, want ErrInvalidRate", err)
	}
	if _, err := evaluateStandardMemberPrecheckPriceAtRate(tx, map[consensus.Outpoint]consensus.UtxoEntry{}, 0); !errors.Is(err, memberprice.ErrInvalidRate) {
		t.Fatalf("zero rate empty view precheck = %v, want ErrInvalidRate", err)
	}
	badWeightTx := &consensus.Tx{Version: 1, TxKind: 0x01, Inputs: tx.Inputs, Outputs: tx.Outputs}
	if _, err := evaluateStandardMemberPrecheckPrice(badWeightTx, resolved); err == nil {
		t.Fatal("malformed DA kind tx passed TxWeightAndStats")
	}
	corruptView := maps.Clone(resolved)
	op0 := consensus.Outpoint{Txid: tx.Inputs[0].PrevTxid, Vout: tx.Inputs[0].PrevVout}
	corruptView[op0] = consensus.UtxoEntry{Value: 100, CovenantType: consensus.COV_TYPE_P2PK, CovenantData: make([]byte, consensus.MAX_COVENANT_DATA_PER_OUTPUT+1)}
	if _, err := evaluateStandardMemberPrecheckPrice(tx, corruptView); !errors.Is(err, memberprice.ErrCorruptInputEvidence) {
		t.Fatalf("corrupt input precheck = %v, want ErrCorruptInputEvidence", err)
	}
	var typedNil *memberPriceMissingInputError
	if typedNil.Unwrap() != nil || errors.Is(typedNil, errMemberPriceMissingInput) || typedNil.Error() != errMemberPriceMissingInput.Error() {
		t.Fatalf("typed-nil missing input error behaved unexpectedly: %q", typedNil.Error())
	}
	if bare := (&memberPriceMissingInputError{}); bare.Error() != errMemberPriceMissingInput.Error() || !errors.Is(bare, errMemberPriceMissingInput) {
		t.Fatalf("cause-free missing input error behaved unexpectedly: %q", bare.Error())
	}
	other := errors.New("sum_in overflow")
	if wrapped := wrapMemberPriceInputError(other); !errors.Is(wrapped, other) || errors.Is(wrapped, errMemberPriceMissingInput) {
		t.Fatalf("wrapMemberPriceInputError altered non-missing error: %v", wrapped)
	}
	if _, err := finishStandardMemberPrecheckPrice(consensus.Uint128FromU64(1), consensus.Uint128{}, 0, 0, memberprice.DefaultRateP); !errors.Is(err, memberprice.ErrZeroWeight) {
		t.Fatalf("finishStandardMemberPrecheckPrice zero weight = %v, want ErrZeroWeight", err)
	}
	if _, err := finishStandardMemberPrecheckPrice(consensus.Uint128FromU64(1), consensus.Uint128{}, 1, math.MaxInt64, memberprice.DefaultRateP); !errors.Is(err, memberprice.ErrOverflow) {
		t.Fatalf("finishStandardMemberPrecheckPrice overflow = %v, want ErrOverflow", err)
	}
}
