package memberprice

import (
	"errors"
	"math"
	"math/bits"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/consensus"
)

// Fixed decimal rate scale and default rate (RUBIN_MEMPOOL_POLICY.md Sections 3 and 10).
const (
	ScaleQ       uint64 = 100_000_000
	DefaultRateP uint64 = ScaleQ
)

// Member pricing error sentinels for invalid inputs, missing or corrupt evidence, and overflow.
var (
	ErrNilTx                = errors.New("member price: nil transaction")
	ErrMissingInputs        = errors.New("member price: missing inputs")
	ErrMissingInputEvidence = errors.New("member price: missing input evidence")
	ErrCorruptInputEvidence = errors.New("member price: corrupt input evidence")
	ErrZeroWeight           = errors.New("member price: zero weight")
	ErrInvalidRate          = errors.New("member price: zero fee rate")
	ErrOverflow             = errors.New("member price: arithmetic overflow")
)

// IsSpendableCovenantType reports whether covenantType is in the spendable set (RUBIN_NETWORK_PARAMS.md Section 12.5).
func IsSpendableCovenantType(covenantType uint16) bool {
	switch covenantType {
	case consensus.COV_TYPE_P2PK, consensus.COV_TYPE_HTLC, consensus.COV_TYPE_VAULT, consensus.COV_TYPE_MULTISIG, consensus.COV_TYPE_CORE_SIMPLICITY:
		return true
	}
	return false
}

// StateDelta computes created(tx) - spent(tx) in logical state entry bytes (RUBIN_MEMPOOL_POLICY.md Section 10).
func StateDelta(tx *consensus.Tx, resolved map[consensus.Outpoint]consensus.UtxoEntry) (int64, error) {
	if tx == nil {
		return 0, ErrNilTx
	}
	if resolved == nil || len(tx.Inputs) == 0 {
		return 0, ErrMissingInputs
	}
	spent, err := spentStateBytes(tx.Inputs, resolved)
	if err != nil {
		return 0, err
	}
	created, err := createdStateBytes(tx.Outputs)
	if err != nil {
		return 0, err
	}
	return int64(min(created, math.MaxInt64)) - int64(min(spent, math.MaxInt64)), nil
}

// spentStateBytes sums logical state entry lengths over resolved inputs in candidate order.
func spentStateBytes(inputs []consensus.TxInput, resolved map[consensus.Outpoint]consensus.UtxoEntry) (total uint64, err error) {
	for _, in := range inputs {
		entry, ok := resolved[consensus.Outpoint{Txid: in.PrevTxid, Vout: in.PrevVout}]
		if !ok {
			return 0, ErrMissingInputEvidence
		}
		if total, err = addStateEntryBytes(total, entry); err != nil {
			return 0, err
		}
	}
	return total, nil
}

// createdStateBytes sums logical state entry lengths over spendable outputs.
func createdStateBytes(outputs []consensus.TxOutput) (total uint64, err error) {
	for _, out := range outputs {
		if !IsSpendableCovenantType(out.CovenantType) {
			continue
		}
		if total, err = addStateEntryBytes(total, consensus.UtxoEntry{CovenantData: out.CovenantData}); err != nil {
			return 0, err
		}
	}
	return total, nil
}

// addStateEntryBytes validates entry covenant data bounds and adds its state length.
func addStateEntryBytes(total uint64, entry consensus.UtxoEntry) (uint64, error) {
	if len(entry.CovenantData) > consensus.MAX_COVENANT_DATA_PER_OUTPUT {
		return 0, ErrCorruptInputEvidence
	}
	return addBoundedInt64(total, consensus.LogicalStateEntryLength(entry))
}

// addBoundedInt64 adds n to total and rejects sums exceeding math.MaxInt64.
func addBoundedInt64(total, n uint64) (uint64, error) {
	sum, carry := bits.Add64(total, n, 0)
	if carry != 0 || sum > math.MaxInt64 {
		return 0, ErrOverflow
	}
	return sum, nil
}

// EffectiveWeight returns max(weight, ceil(max(stateDelta, 0) * MAX_BLOCK_WEIGHT / MAX_BLOCK_NET_STATE_GROWTH_BYTES)) (RUBIN_MEMPOOL_POLICY.md Section 10).
func EffectiveWeight(weight uint64, stateDelta int64) (uint64, error) {
	if weight == 0 {
		return 0, ErrZeroWeight
	}
	if stateDelta <= 0 {
		return weight, nil
	}
	hi, lo := bits.Mul64(uint64(stateDelta), consensus.MAX_BLOCK_WEIGHT)
	growth := ceilDivU128ByU64(hi, lo, consensus.MAX_BLOCK_NET_STATE_GROWTH_BYTES)
	if growth.Hi != 0 {
		return 0, ErrOverflow
	}
	return max(weight, growth.Lo), nil
}

// RequiredFee returns ceil(rateP * effectiveWeight / ScaleQ) in unsigned 128-bit arithmetic (RUBIN_MEMPOOL_POLICY.md Section 10).
func RequiredFee(rateP uint64, effectiveWeight uint64) (consensus.Uint128, error) {
	if rateP == 0 {
		return consensus.Uint128{}, ErrInvalidRate
	}
	if effectiveWeight == 0 {
		return consensus.Uint128{}, ErrZeroWeight
	}
	hi, lo := bits.Mul64(rateP, effectiveWeight)
	return ceilDivU128ByU64(hi, lo, ScaleQ), nil
}

// Quote returns effective weight and required fee at rateP/ScaleQ (RUBIN_MEMPOOL_POLICY.md Section 10).
func Quote(weight uint64, stateDelta int64, rateP uint64) (uint64, consensus.Uint128, error) {
	effWeight, err := EffectiveWeight(weight, stateDelta)
	if err != nil {
		return 0, consensus.Uint128{}, err
	}
	required, err := RequiredFee(rateP, effWeight)
	if err != nil {
		return 0, consensus.Uint128{}, err
	}
	return effWeight, required, nil
}

// FeeSufficient reports whether fee is at least required in unsigned 128-bit width (RUBIN_MEMPOOL_POLICY.md Section 10).
func FeeSufficient(fee, required consensus.Uint128) bool { return fee.Cmp(required) >= 0 }

// CheckedMulU64 multiplies v by factor in checked unsigned 128-bit arithmetic without wrapping or saturating.
func CheckedMulU64(v consensus.Uint128, factor uint64) (consensus.Uint128, bool) {
	loCarry, lo := bits.Mul64(v.Lo, factor)
	hiOverflow, hiLo := bits.Mul64(v.Hi, factor)
	hi, carry := bits.Add64(hiLo, loCarry, 0)
	if hiOverflow != 0 || carry != 0 {
		return consensus.Uint128{}, false
	}
	return consensus.Uint128{Hi: hi, Lo: lo}, true
}

// ceilDivU128ByU64 returns ceil((hi*2^64 + lo) / d) in unsigned 128-bit arithmetic.
func ceilDivU128ByU64(hi, lo, d uint64) consensus.Uint128 {
	qHi, remHi := hi/d, hi%d
	qLo, rem := bits.Div64(remHi, lo, d)
	if rem != 0 {
		var carry uint64
		qLo, carry = bits.Add64(qLo, 1, 0)
		qHi += carry
	}
	return consensus.Uint128{Hi: qHi, Lo: qLo}
}
