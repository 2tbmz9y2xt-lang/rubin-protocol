package node

import (
	"errors"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/consensus"
)

func nativeSuiteRelayContextTrusted(policy MempoolConfig) bool {
	switch rotation := policy.RotationProvider.(type) {
	case nil:
		return policy.SuiteRegistry == nil
	case consensus.DefaultRotationProvider:
		return policy.SuiteRegistry == nil || policy.SuiteRegistry.IsCanonicalDefaultLiveManifest()
	case *consensus.DefaultRotationProvider:
		return rotation != nil && (policy.SuiteRegistry == nil || policy.SuiteRegistry.IsCanonicalDefaultLiveManifest())
	case consensus.DescriptorRotationProvider:
		return rotation.Descriptor.Validate(policy.SuiteRegistry) == nil
	default:
		return false
	}
}

func relayDispositionForConsensusError(err error, policy MempoolConfig) RelayAdmissionDisposition {
	disposition := relayDispositionForInputError(err, RelayAdmissionStableTerminalReject)
	var txErr *consensus.TxError
	if disposition == RelayAdmissionStableTerminalReject && errors.As(err, &txErr) && txErr.Cause() == consensus.TxErrorCauseUnspecified && txErr.Code == consensus.TX_ERR_SIG_ALG_INVALID && !nativeSuiteRelayContextTrusted(policy) {
		return RelayAdmissionUnavailable
	}
	return disposition
}

// buildPolicyInputSnapshotIfNeeded returns the immutable pre-validation
// snapshot of only the transaction inputs that policy lanes inspect.
// Built before CheckTransaction*WithOwnedUtxoSet; that helper owns supplied utxos and removes spent inputs during validation. Extracted from checkTransactionWithSnapshot to keep
// cyclomatic complexity within the repository's lint budget.
func buildPolicyInputSnapshotIfNeeded(parsedTx *consensus.Tx, snapshot *chainStateAdmissionSnapshot, policy MempoolConfig) (map[consensus.Outpoint]consensus.UtxoEntry, error) {
	needs, err := policyNeedsInputSnapshotForTx(parsedTx, policy)
	if err != nil {
		// Only a nil parsed transaction reaches here, which the callers cannot
		// produce: an impossible invariant, never a candidate property.
		return nil, selectRelayDisposition(txAdmitRejected(err.Error()), RelayAdmissionInternal)
	}
	if !needs {
		return nil, nil
	}
	policyUtxos, err := policyInputSnapshot(parsedTx, snapshot.utxos)
	if err != nil {
		// An input the snapshot does not carry is a retryable dependency gap;
		// the remaining shapes (nil tx, nil utxo set) are impossible invariants.
		return nil, selectRelayDisposition(txAdmitRejected(err.Error()), relayDispositionForInputError(err, RelayAdmissionInternal))
	}
	return policyUtxos, nil
}

// checkTxParseAndContext resolves next-block height and MTP from view, clones
// txBytes before parsing in canonical-bytes mode, and records candidate
// identity on probe. Returns unavailable on chain-context failure and rejected
// on parse or trailing-bytes failure.
func (m *Mempool) checkTxParseAndContext(txBytes []byte, view chainStateView, probe *relayAdmissionProbe) ([]byte, *consensus.Tx, consensus.ParsedTxIDs, uint64, uint64, error) {
	nextHeight, _, err := nextBlockContextFromFields(view.hasTip, view.height, view.tipHash)
	if err != nil {
		return nil, nil, consensus.ParsedTxIDs{}, 0, 0, selectRelayDisposition(txAdmitUnavailable(err.Error()), RelayAdmissionUnavailable)
	}
	blockMTP, err := m.nextBlockMTP(nextHeight)
	if err != nil {
		return nil, nil, consensus.ParsedTxIDs{}, 0, 0, selectRelayDisposition(txAdmitUnavailable(err.Error()), RelayAdmissionUnavailable)
	}
	owned := append([]byte(nil), txBytes...)
	parsedTx, txid, wtxid, consumed, err := consensus.ParseTx(owned)
	if err != nil {
		return nil, nil, consensus.ParsedTxIDs{}, 0, 0, selectRelayDisposition(txAdmitRejected(err.Error()), RelayAdmissionStableTerminalReject)
	}
	if consumed != len(owned) {
		return nil, nil, consensus.ParsedTxIDs{}, 0, 0, selectRelayDisposition(txAdmitRejected("trailing bytes after canonical tx"), RelayAdmissionStableTerminalReject)
	}
	// The canonical identity exists from here on, so every later outcome
	// reports the real candidate and an unparseable candidate reports none.
	probe.noteIdentity(txid, wtxid)
	return owned, parsedTx, consensus.ParsedTxIDs{TxID: txid, WTxID: wtxid}, nextHeight, blockMTP, nil
}

// checkTransactionWithSnapshot validates txBytes under the caller's held
// ChainState admission read guard. It resolves tip/MTP context and canonical
// parsing from view before copying only referenced input UTXOs via
// admissionSnapshotForInputs, then runs floor precheck, consensus validation
// without reparsing, static policy, and state-delta calculation.
func (m *Mempool) checkTransactionWithSnapshot(txBytes []byte, view chainStateView, policy MempoolConfig, snappedFloor uint64, probe *relayAdmissionProbe) (*consensus.CheckedTransaction, []consensus.Outpoint, int64, error) {
	owned, parsedTx, ids, nextHeight, blockMTP, err := m.checkTxParseAndContext(txBytes, view, probe)
	if err != nil {
		return nil, nil, 0, err
	}
	snapshot := m.chainState.admissionSnapshotForInputs(relayMetadataInputs(parsedTx))
	// Only plain P2PK candidates use the cheap floor reject. Transactions
	// that may hit DA, CORE_ANCHOR, CORE_SIMPLICITY, or missing-UTXO policy lanes
	// keep the existing validation and policy-error precedence below.
	if err := cheapFeeFloorPrecheck(parsedTx, snapshot, snappedFloor, nextHeight, policy.RotationProvider, policy.SuiteRegistry); err != nil {
		// The cheap precheck produces exactly one failure: below the rolling
		// floor. Every shape it cannot decide defers to the slow path above.
		return nil, nil, 0, selectRelayDisposition(err, RelayAdmissionRollingFloor)
	}
	policyUtxos, err := buildPolicyInputSnapshotIfNeeded(parsedTx, snapshot, policy)
	if err != nil {
		return nil, nil, 0, err
	}
	if err := m.rejectSimplicityPreActivationLane(parsedTx, policyUtxos, nextHeight, policy); err != nil {
		return nil, nil, 0, err
	}
	checked, err := consensus.CheckParsedTransactionWithOwnedUtxoSetAndSuiteContext(
		owned,
		parsedTx,
		ids,
		snapshot.utxos,
		nextHeight,
		blockMTP,
		m.chainID,
		// Same validation, same order, same errors: the live AddTx path carries
		// this Mempool's positive signature cache into the suite-aware seam.
		consensus.SuiteValidationContext{
			Rotation: policy.RotationProvider,
			Registry: policy.SuiteRegistry,
			SigCache: m.sigCache,
		},
	)
	if err != nil {
		// An input that is absent, still immature, or not yet unlocked becomes
		// spendable at a later height and stays retryable; every other
		// consensus failure is stable terminal invalidity of these exact bytes
		// unless its typed cause or untrusted native-suite policy selects otherwise.
		return nil, nil, 0, selectRelayDisposition(txAdmitRejected(err.Error()), relayDispositionForConsensusError(err, policy))
	}
	if err := m.applyPolicyAgainstState(checked, nextHeight, policyUtxos, policy); err != nil {
		// Constructor-frozen, context-bound static policy: anchor outputs, the
		// DA fee/budget terms and Simplicity
		// pre-activation. The one state-availability outcome this fan-out can
		// produce — an undetermined CORE_SIMPLICITY deployment state — is typed,
		// and is UNAVAILABLE rather than stable terminal.
		return nil, nil, 0, selectRelayDisposition(txAdmitRejected(err.Error()), relayDispositionForPolicyError(err))
	}
	stateDelta, err := standardAdmissionStateDelta(checked, policyUtxos)
	if err != nil {
		return nil, nil, 0, err
	}
	inputs := extractTxInputs(checked)
	return checked, inputs, stateDelta, nil
}

// standardAdmissionStateDelta computes signed logical state growth for STANDARD entries from pre-spend inputs (RUBIN_MEMPOOL_POLICY.md Sections 5 and 10).
func standardAdmissionStateDelta(checked *consensus.CheckedTransaction, policyUtxos map[consensus.Outpoint]consensus.UtxoEntry) (int64, error) {
	if checked.Tx.TxKind != 0x00 {
		return 0, nil
	}
	stateDelta, err := standardMemberStateDelta(checked.Tx, policyUtxos)
	if err != nil {
		return 0, selectRelayDisposition(txAdmitRejected(err.Error()), RelayAdmissionInternal)
	}
	return stateDelta, nil
}
