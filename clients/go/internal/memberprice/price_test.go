package memberprice

import (
	"bytes"
	"errors"
	"maps"
	"math"
	"math/big"
	"testing"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/consensus"
)

func bigCeilDiv(num, den *big.Int) *big.Int {
	q, r := new(big.Int).QuoRem(num, den, new(big.Int))
	if r.Sign() != 0 {
		q.Add(q, big.NewInt(1))
	}
	return q
}

func assertMemberPriceThresholds(t *testing.T, weight uint64, delta int64, rateP uint64, wantE uint64, wantReq consensus.Uint128) {
	t.Helper()
	gotE, gotReq, err := Quote(weight, delta, rateP)
	if err != nil {
		t.Fatalf("Quote(%d, %d, %d): %v", weight, delta, rateP, err)
	}
	if gotE != wantE {
		t.Fatalf("Quote(%d, %d, %d) effective weight = %d, want %d", weight, delta, rateP, gotE, wantE)
	}
	if gotReq != wantReq {
		t.Fatalf("Quote(%d, %d, %d) required fee = %s, want %s", weight, delta, rateP, gotReq.String(), wantReq.String())
	}
	below, ok := wantReq.CheckedSub(consensus.Uint128FromU64(1))
	if !ok {
		t.Fatalf("required fee %s cannot decrement by 1", wantReq.String())
	}
	if FeeSufficient(below, gotReq) {
		t.Fatalf("FeeSufficient(%s, %s) = true, want false", below.String(), gotReq.String())
	}
	if !FeeSufficient(wantReq, gotReq) {
		t.Fatalf("FeeSufficient(%s, %s) = false, want true", wantReq.String(), gotReq.String())
	}
}

func TestMemberPriceGrowthDominant(t *testing.T) {
	wantReq := consensus.Uint128FromU64(8_795_530)
	assertMemberPriceThresholds(t, 2_000, 100_000, DefaultRateP, 8_795_530, wantReq)
	if FeeSufficient(consensus.Uint128FromU64(5_000), wantReq) {
		t.Fatalf("FeeSufficient(5000, %s) = true, want false", wantReq.String())
	}
}

func TestMemberPriceZeroAndNegativeDelta(t *testing.T) {
	t.Run("zero_delta", func(t *testing.T) {
		assertMemberPriceThresholds(t, 2_000, 0, DefaultRateP, 2_000, consensus.Uint128FromU64(2_000))
	})
	t.Run("negative_delta", func(t *testing.T) {
		assertMemberPriceThresholds(t, 2_000, -89, DefaultRateP, 2_000, consensus.Uint128FromU64(2_000))
		for _, delta := range []int64{-89, -1, math.MinInt64} {
			assertMemberPriceThresholds(t, 15_052, delta, DefaultRateP, 15_052, consensus.Uint128FromU64(15_052))
		}
	})
}

func TestMemberPriceGrowthCeilingThresholds(t *testing.T) {
	cases := []struct {
		name   string
		weight uint64
		delta  int64
		wantE  uint64
	}{
		{"unit_weight_unit_delta", 1, 1, 88},
		{"weight_dominates_unit_delta", 2_000, 1, 2_000},
		{"exact_block_growth_cap", 2_000, 773_120, 68_000_000},
		{"block_growth_cap_plus_one", 2_000, 773_121, 68_000_088},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertMemberPriceThresholds(t, tc.weight, tc.delta, DefaultRateP, tc.wantE, consensus.Uint128FromU64(tc.wantE))
		})
	}
}

func TestMemberPriceWideDomainAndHighLimb(t *testing.T) {
	t.Run("max_qualified_default_rate", func(t *testing.T) {
		assertMemberPriceThresholds(t, 68_000_000, 67_170_304, DefaultRateP, 5_907_984_106, consensus.Uint128FromU64(5_907_984_106))
	})
	t.Run("max_qualified_max_u64_rate", func(t *testing.T) {
		const wantDecimal = "1089830707949257234019"
		wantReq, err := consensus.ParseUint128Decimal(wantDecimal)
		if err != nil {
			t.Fatalf("ParseUint128Decimal(%s): %v", wantDecimal, err)
		}
		prod := new(big.Int).Mul(new(big.Int).SetUint64(math.MaxUint64), new(big.Int).SetUint64(5_907_984_106))
		if got := bigCeilDiv(prod, new(big.Int).SetUint64(ScaleQ)).String(); got != wantDecimal {
			t.Fatalf("independent big.Int ceiling = %s, want %s", got, wantDecimal)
		}
		assertMemberPriceThresholds(t, 68_000_000, 67_170_304, math.MaxUint64, 5_907_984_106, wantReq)
	})
	t.Run("explicit_fractional_rate", func(t *testing.T) {
		assertMemberPriceThresholds(t, 8_005, 178, 10_000_000, 15_657, consensus.Uint128FromU64(1_566))
	})
	t.Run("high_limb_fee_comparison", func(t *testing.T) {
		wideFee := consensus.Uint128{Hi: 1, Lo: 0}
		reqLow := consensus.Uint128FromU64(7_829)
		if !FeeSufficient(wideFee, reqLow) {
			t.Fatalf("FeeSufficient(%s, %s) = false, want true", wideFee.String(), reqLow.String())
		}
		if FeeSufficient(reqLow, wideFee) {
			t.Fatalf("FeeSufficient(%s, %s) = true, want false", reqLow.String(), wideFee.String())
		}
	})
	t.Run("ceil_div_carry_into_high_limb", func(t *testing.T) {
		got := ceilDivU128ByU64(1, math.MaxUint64, 2)
		want := consensus.Uint128{Hi: 1, Lo: 0}
		if got != want {
			t.Fatalf("ceilDivU128ByU64(1, u64max, 2) = %s, want %s", got.String(), want.String())
		}
		exact := ceilDivU128ByU64(0, 100, 10)
		if exact != consensus.Uint128FromU64(10) {
			t.Fatalf("ceilDivU128ByU64(0, 100, 10) = %s, want 10", exact.String())
		}
	})
}

func makeDeltaTestTx(thirdType uint16, thirdData []byte) (*consensus.Tx, map[consensus.Outpoint]consensus.UtxoEntry) {
	var txid [32]byte
	txid[0] = 0x33
	op := consensus.Outpoint{Txid: txid, Vout: 0}
	p2pk := bytes.Repeat([]byte{0x11}, 33)
	tx := &consensus.Tx{
		Version: 1,
		TxKind:  0x00,
		TxNonce: 1,
		Inputs:  []consensus.TxInput{{PrevTxid: txid, PrevVout: 0}},
		Outputs: []consensus.TxOutput{
			{Value: 100_000, CovenantType: consensus.COV_TYPE_P2PK, CovenantData: append([]byte(nil), p2pk...)},
			{Value: 600_000, CovenantType: consensus.COV_TYPE_P2PK, CovenantData: append([]byte(nil), p2pk...)},
			{Value: 200_000, CovenantType: thirdType, CovenantData: append([]byte(nil), thirdData...)},
		},
	}
	resolved := map[consensus.Outpoint]consensus.UtxoEntry{
		op: {Value: 1_000_000, CovenantType: consensus.COV_TYPE_P2PK, CovenantData: append([]byte(nil), p2pk...)},
	}
	return tx, resolved
}

func TestMemberPriceStateDeltaSpendableAndExcludedTypes(t *testing.T) {
	malformed33 := bytes.Repeat([]byte{0xee}, 33)
	t.Run("listed_spendable_types", func(t *testing.T) {
		listed := []uint16{
			consensus.COV_TYPE_P2PK,
			consensus.COV_TYPE_HTLC,
			consensus.COV_TYPE_VAULT,
			consensus.COV_TYPE_MULTISIG,
			consensus.COV_TYPE_CORE_SIMPLICITY,
		}
		for _, covType := range listed {
			if !IsSpendableCovenantType(covType) {
				t.Fatalf("IsSpendableCovenantType(0x%04x) = false, want true", covType)
			}
			tx, resolved := makeDeltaTestTx(covType, malformed33)
			beforeMap := maps.Clone(resolved)
			got, err := StateDelta(tx, resolved)
			if err != nil {
				t.Fatalf("StateDelta(0x%04x): %v", covType, err)
			}
			if got != 178 {
				t.Fatalf("StateDelta(0x%04x) = %d, want 178", covType, got)
			}
			if len(resolved) != len(beforeMap) || !bytes.Equal(tx.Outputs[2].CovenantData, malformed33) {
				t.Fatalf("StateDelta(0x%04x) mutated input state", covType)
			}
		}
	})
	excluded := []struct {
		name    string
		covType uint16
	}{
		{"excluded_anchor", consensus.COV_TYPE_ANCHOR},
		{"excluded_da_commit", consensus.COV_TYPE_DA_COMMIT},
		{"excluded_unknown_0xfefe", 0xfefe},
	}
	for _, tc := range excluded {
		t.Run(tc.name, func(t *testing.T) {
			tx, resolved := makeDeltaTestTx(tc.covType, malformed33)
			got, err := StateDelta(tx, resolved)
			if err != nil {
				t.Fatalf("StateDelta(0x%04x): %v", tc.covType, err)
			}
			if got != 89 {
				t.Fatalf("StateDelta(0x%04x) = %d, want 89", tc.covType, got)
			}
			if IsSpendableCovenantType(tc.covType) {
				t.Fatalf("IsSpendableCovenantType(0x%04x) = true, want false", tc.covType)
			}
			eff, err := EffectiveWeight(8_005, got)
			if err != nil || eff != 8_005 {
				t.Fatalf("EffectiveWeight(8005, %d) = (%d, %v), want (8005, nil)", got, eff, err)
			}
		})
	}
	t.Run("unrelated_resolved_entry_ignored", func(t *testing.T) {
		tx, resolved := makeDeltaTestTx(consensus.COV_TYPE_P2PK, malformed33)
		var otherTxid [32]byte
		otherTxid[0] = 0x77
		resolved[consensus.Outpoint{Txid: otherTxid, Vout: 0}] = consensus.UtxoEntry{
			Value:        500_000,
			CovenantType: consensus.COV_TYPE_P2PK,
			CovenantData: bytes.Repeat([]byte{0x22}, 33),
		}
		got, err := StateDelta(tx, resolved)
		if err != nil || got != 178 {
			t.Fatalf("StateDelta with extra resolved key = (%d, %v), want (178, nil)", got, err)
		}
	})
	t.Run("spent_entry_not_filtered_by_type", func(t *testing.T) {
		tx, resolved := makeDeltaTestTx(consensus.COV_TYPE_P2PK, malformed33)
		op := consensus.Outpoint{Txid: tx.Inputs[0].PrevTxid, Vout: tx.Inputs[0].PrevVout}
		entry := resolved[op]
		entry.CovenantType = 0xfefe
		resolved[op] = entry
		got, err := StateDelta(tx, resolved)
		if err != nil || got != 178 {
			t.Fatalf("StateDelta with non-standard spent entry = (%d, %v), want (178, nil)", got, err)
		}
	})
}

func TestMemberPriceValidationAndCheckedArithmetic(t *testing.T) {
	tx, resolved := makeDeltaTestTx(consensus.COV_TYPE_P2PK, bytes.Repeat([]byte{0x11}, 33))
	if _, err := StateDelta(nil, resolved); !errors.Is(err, ErrNilTx) {
		t.Fatalf("StateDelta(nil) = %v, want ErrNilTx", err)
	}
	if _, err := StateDelta(tx, nil); !errors.Is(err, ErrMissingInputs) {
		t.Fatalf("StateDelta(nil resolved) = %v, want ErrMissingInputs", err)
	}
	emptyInputs := &consensus.Tx{Outputs: tx.Outputs}
	if _, err := StateDelta(emptyInputs, resolved); !errors.Is(err, ErrMissingInputs) {
		t.Fatalf("StateDelta(no inputs) = %v, want ErrMissingInputs", err)
	}
	if _, err := StateDelta(tx, map[consensus.Outpoint]consensus.UtxoEntry{}); !errors.Is(err, ErrMissingInputEvidence) {
		t.Fatalf("StateDelta(missing input) = %v, want ErrMissingInputEvidence", err)
	}
	oversized := make([]byte, consensus.MAX_COVENANT_DATA_PER_OUTPUT+1)
	corruptResolved := maps.Clone(resolved)
	op := consensus.Outpoint{Txid: tx.Inputs[0].PrevTxid, Vout: tx.Inputs[0].PrevVout}
	corruptResolved[op] = consensus.UtxoEntry{Value: 1, CovenantType: consensus.COV_TYPE_P2PK, CovenantData: oversized}
	if _, err := StateDelta(tx, corruptResolved); !errors.Is(err, ErrCorruptInputEvidence) {
		t.Fatalf("StateDelta(corrupt spent) = %v, want ErrCorruptInputEvidence", err)
	}
	corruptOutTx, okResolved := makeDeltaTestTx(consensus.COV_TYPE_P2PK, oversized)
	if _, err := StateDelta(corruptOutTx, okResolved); !errors.Is(err, ErrCorruptInputEvidence) {
		t.Fatalf("StateDelta(corrupt output) = %v, want ErrCorruptInputEvidence", err)
	}
	maxCov := make([]byte, consensus.MAX_COVENANT_DATA_PER_OUTPUT)
	maxOutTx, maxOutResolved := makeDeltaTestTx(consensus.COV_TYPE_P2PK, maxCov)
	if got, err := StateDelta(maxOutTx, maxOutResolved); err != nil || got != 65_685 {
		t.Fatalf("StateDelta(max output covenant_data) = (%d, %v), want (65685, nil)", got, err)
	}
	maxSpentResolved := maps.Clone(resolved)
	maxSpentResolved[op] = consensus.UtxoEntry{Value: 1_000_000, CovenantType: consensus.COV_TYPE_P2PK, CovenantData: maxCov}
	if got, err := StateDelta(tx, maxSpentResolved); err != nil || got != -65_329 {
		t.Fatalf("StateDelta(max spent covenant_data) = (%d, %v), want (-65329, nil)", got, err)
	}
	if _, err := EffectiveWeight(0, 100); !errors.Is(err, ErrZeroWeight) {
		t.Fatalf("EffectiveWeight(0, 100) = %v, want ErrZeroWeight", err)
	}
	if _, err := EffectiveWeight(0, 0); !errors.Is(err, ErrZeroWeight) {
		t.Fatalf("EffectiveWeight(0, 0) = %v, want ErrZeroWeight", err)
	}
	if _, err := EffectiveWeight(0, -89); !errors.Is(err, ErrZeroWeight) {
		t.Fatalf("EffectiveWeight(0, -89) = %v, want ErrZeroWeight", err)
	}
	if _, err := EffectiveWeight(1, math.MaxInt64); !errors.Is(err, ErrOverflow) {
		t.Fatalf("EffectiveWeight(1, MaxInt64) = %v, want ErrOverflow", err)
	}
	if _, err := RequiredFee(0, 100); !errors.Is(err, ErrInvalidRate) {
		t.Fatalf("RequiredFee(0, 100) = %v, want ErrInvalidRate", err)
	}
	if _, err := RequiredFee(DefaultRateP, 0); !errors.Is(err, ErrZeroWeight) {
		t.Fatalf("RequiredFee(DefaultRateP, 0) = %v, want ErrZeroWeight", err)
	}
	if _, _, err := Quote(0, 0, DefaultRateP); !errors.Is(err, ErrZeroWeight) {
		t.Fatalf("Quote(0, 0, DefaultRateP) = %v, want ErrZeroWeight", err)
	}
	if _, _, err := Quote(2_000, 0, 0); !errors.Is(err, ErrInvalidRate) {
		t.Fatalf("Quote(2000, 0, 0) = %v, want ErrInvalidRate", err)
	}
	if got, err := addBoundedInt64(math.MaxInt64, 0); err != nil || got != math.MaxInt64 {
		t.Fatalf("addBoundedInt64(MaxInt64, 0) = (%d, %v), want (MaxInt64, nil)", got, err)
	}
	if _, err := addBoundedInt64(math.MaxInt64, 1); !errors.Is(err, ErrOverflow) {
		t.Fatalf("addBoundedInt64(MaxInt64, 1) = %v, want ErrOverflow", err)
	}
	if _, err := addBoundedInt64(math.MaxUint64, 1); !errors.Is(err, ErrOverflow) {
		t.Fatalf("addBoundedInt64(MaxUint64, 1) = %v, want ErrOverflow", err)
	}
	if got, ok := CheckedMulU64(consensus.Uint128FromU64(15_657), 2); !ok || got != consensus.Uint128FromU64(31_314) {
		t.Fatalf("CheckedMulU64(15657, 2) = (%s, %v), want (31314, true)", got.String(), ok)
	}
	u128Max := consensus.Uint128{Hi: math.MaxUint64, Lo: math.MaxUint64}
	if got, ok := CheckedMulU64(u128Max, 0); !ok || !got.IsZero() {
		t.Fatalf("CheckedMulU64(u128max, 0) = (%s, %v), want (0, true)", got.String(), ok)
	}
	if got, ok := CheckedMulU64(u128Max, 1); !ok || got != u128Max {
		t.Fatalf("CheckedMulU64(u128max, 1) = (%s, %v), want (u128max, true)", got.String(), ok)
	}
	if _, ok := CheckedMulU64(consensus.Uint128{Hi: 1 << 63, Lo: 0}, 2); ok {
		t.Fatal("CheckedMulU64(2^127, 2) succeeded, want overflow")
	}
	if _, ok := CheckedMulU64(consensus.Uint128{Hi: math.MaxUint64 / 3, Lo: math.MaxUint64}, 3); ok {
		t.Fatal("CheckedMulU64(carry overflow) succeeded, want overflow")
	}
}
