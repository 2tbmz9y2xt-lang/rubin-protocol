package node

import (
	"errors"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/consensus"
	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/memberprice"
)

var errMemberPriceMissingInput = errors.New("member price: missing input evidence")

type memberPriceMissingInputError struct{ cause error }

// Error formats the missing-input sentinel and its underlying cause when present.
func (e *memberPriceMissingInputError) Error() string {
	if e == nil || e.cause == nil {
		return errMemberPriceMissingInput.Error()
	}
	return errMemberPriceMissingInput.Error() + ": " + e.cause.Error()
}

// Unwrap returns the underlying missing-input cause.
func (e *memberPriceMissingInputError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.cause
}

// Is reports whether target matches errMemberPriceMissingInput.
func (e *memberPriceMissingInputError) Is(target error) bool {
	return e != nil && target == errMemberPriceMissingInput
}

type standardMemberPriceResult struct {
	fee, required           consensus.Uint128
	weight, effectiveWeight uint64
	stateDelta              int64
	overspend, sufficient   bool
}

// standardMemberStateDelta computes signed logical state growth for tx (RUBIN_MEMPOOL_POLICY.md Section 10).
func standardMemberStateDelta(tx *consensus.Tx, resolved map[consensus.Outpoint]consensus.UtxoEntry) (int64, error) {
	return memberprice.StateDelta(tx, resolved)
}

// evaluateStandardMemberPrice prices a transaction at the default rate (RUBIN_MEMPOOL_POLICY.md Section 10).
func evaluateStandardMemberPrice(fee consensus.Uint128, weight uint64, stateDelta int64) (standardMemberPriceResult, error) {
	return evaluateStandardMemberPriceAtRate(fee, weight, stateDelta, memberprice.DefaultRateP)
}

// evaluateStandardMemberPriceAtRate prices a transaction at positive rateP/ScaleQ (RUBIN_MEMPOOL_POLICY.md Section 10).
func evaluateStandardMemberPriceAtRate(fee consensus.Uint128, weight uint64, stateDelta int64, rateP uint64) (standardMemberPriceResult, error) {
	effWeight, required, err := memberprice.Quote(weight, stateDelta, rateP)
	if err != nil {
		return standardMemberPriceResult{}, err
	}
	return standardMemberPriceResult{
		fee: fee, required: required, weight: weight, effectiveWeight: effWeight,
		stateDelta: stateDelta, sufficient: memberprice.FeeSufficient(fee, required),
	}, nil
}

// evaluateStandardMemberPrecheckPrice evaluates precheck fee sufficiency at the default rate (RUBIN_MEMPOOL_POLICY.md Section 6.2).
func evaluateStandardMemberPrecheckPrice(tx *consensus.Tx, resolved map[consensus.Outpoint]consensus.UtxoEntry) (standardMemberPriceResult, error) {
	return evaluateStandardMemberPrecheckPriceAtRate(tx, resolved, memberprice.DefaultRateP)
}

// evaluateStandardMemberPrecheckPriceAtRate binds sums, weight, and delta against resolved inputs (RUBIN_MEMPOOL_POLICY.md Sections 6.2 and 10).
func evaluateStandardMemberPrecheckPriceAtRate(tx *consensus.Tx, resolved map[consensus.Outpoint]consensus.UtxoEntry, rateP uint64) (standardMemberPriceResult, error) {
	if err := validateStandardMemberPrecheckInputs(tx, resolved, rateP); err != nil {
		return standardMemberPriceResult{}, err
	}
	inputSum, outputSum, err := standardMemberPrecheckSums(tx, resolved)
	if err != nil {
		return standardMemberPriceResult{}, err
	}
	weight, _, _, err := consensus.TxWeightAndStats(tx)
	if err != nil {
		return standardMemberPriceResult{}, err
	}
	stateDelta, err := standardMemberStateDelta(tx, resolved)
	if err != nil {
		return standardMemberPriceResult{}, err
	}
	return finishStandardMemberPrecheckPrice(inputSum, outputSum, weight, stateDelta, rateP)
}

// validateStandardMemberPrecheckInputs rejects nil transaction, missing view, empty inputs, or zero rate.
func validateStandardMemberPrecheckInputs(tx *consensus.Tx, resolved map[consensus.Outpoint]consensus.UtxoEntry, rateP uint64) error {
	if tx == nil {
		return memberprice.ErrNilTx
	}
	if resolved == nil || len(tx.Inputs) == 0 {
		return memberprice.ErrMissingInputs
	}
	if rateP == 0 {
		return memberprice.ErrInvalidRate
	}
	return nil
}

// standardMemberPrecheckSums computes exact u128 input and output value sums without signature verification.
func standardMemberPrecheckSums(tx *consensus.Tx, resolved map[consensus.Outpoint]consensus.UtxoEntry) (consensus.Uint128, consensus.Uint128, error) {
	inputSum, err := sumInputValueNoVerify(tx, resolved)
	if err != nil {
		return consensus.Uint128{}, consensus.Uint128{}, wrapMemberPriceInputError(err)
	}
	outputSum, err := sumOutputValueNoVerify(tx)
	if err != nil {
		return consensus.Uint128{}, consensus.Uint128{}, err
	}
	return inputSum, outputSum, nil
}

// wrapMemberPriceInputError wraps missing-utxo lookup errors while preserving the underlying cause.
func wrapMemberPriceInputError(err error) error {
	if err.Error() == "missing utxo" {
		return &memberPriceMissingInputError{cause: err}
	}
	return err
}

// finishStandardMemberPrecheckPrice quotes the fee floor and classifies overspend before subtraction.
func finishStandardMemberPrecheckPrice(inputSum, outputSum consensus.Uint128, weight uint64, stateDelta int64, rateP uint64) (standardMemberPriceResult, error) {
	effWeight, required, err := memberprice.Quote(weight, stateDelta, rateP)
	if err != nil {
		return standardMemberPriceResult{}, err
	}
	res := standardMemberPriceResult{required: required, weight: weight, effectiveWeight: effWeight, stateDelta: stateDelta}
	if inputSum.Cmp(outputSum) < 0 {
		res.overspend = true
		return res, nil
	}
	res.fee, _ = inputSum.CheckedSub(outputSum)
	res.sufficient = memberprice.FeeSufficient(res.fee, required)
	return res, nil
}
