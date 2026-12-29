//go:build cgo && (darwin || linux) && (amd64 || arm64)

package mdbx

import "errors"

// ErrTreePairAlreadyPresentV1 is the initialization refusal of a tree store whose authority row is already valid.
var ErrTreePairAlreadyPresentV1 = errors.New("tree pair already present")

const (
	// treeInitialEvidenceBytesV1 is the one grant held from before ORIGINAL OLD through native completion and cleanup.
	treeInitialEvidenceBytesV1 uint64 = 153_558_511
	// treeInitialPairBytesV1 is the grant share left to the original Pair and other live caller data after handoff.
	treeInitialPairBytesV1 uint64 = 1_052_672
)

// treeInitialCallV1 is one initialization call. handed is set once planV1 returns the complete plan for the native engine.
type treeInitialCallV1 struct {
	account     *OperationAccount
	profile     StorageProfileV1
	chainID     [32]byte
	genesisHash [32]byte
	qualify     func(*Reader, uint64) error
	handed      bool
}

// InitializeTreePairV1 commits the empty CURRENT 1 and LAG 2 of an exact-empty tree store, bound to chainID and genesisHash as given. Refusals in order: nil Store, nil qualify, nil or closed account, busy
// Store, an account that is no LaneOperation, invalid profile. One 153558511-byte charge then precedes Store state, format and ORIGINAL OLD. When only its capacity is refused, those checks and the census
// still decide first: a read or integrity error, ErrTreePairAlreadyPresentV1, then that refusal. On proved absence qualify runs once with the Reader and the charged bound. Its nil asserts no explicit IMAGE
// request, a complete source with no qualified positive-height target (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.6), source protection until this call returns, no Reader call or data that outlives qualify, and
// live caller data that fits 1052672 bytes together with the Pair built next. Its error or a failure the Reader recorded returns OLD/Prewrite/-1 without a plan; other results and unwinds follow
// UpdateTreeV1. Beyond the comparisons of UpdateTreeV1, this method also refuses a row outside this pair or another catalog: StateMismatch before commit, UNKNOWN on the strict read. The bool reports that
// the complete plan reached the native engine; a plan-copy or later engine refusal can still accompany true. Crossed NEW, also with an error, verifies the canonical-owner index of this handle before the
// Store unlocks; no other result changes it.
func (s *Store) InitializeTreePairV1(account *OperationAccount, profile StorageProfileV1, chainID, genesisHash [32]byte, qualify func(*Reader, uint64) error) (CommitTruth, UpdateStage, int, bool, error) {
	call := &treeInitialCallV1{account: account, profile: profile, chainID: chainID, genesisHash: genesisHash, qualify: qualify}
	truth, stage, index, err := s.treeEntryGateV1(account, qualify == nil, "nil initialization qualifier", func() (CommitTruth, UpdateStage, int, treeUnwindV1, error) {
		return s.initializeTreePairLockedV1(call)
	})
	return truth, stage, index, call.handed, err
}

// initializeTreePairLockedV1 runs one call while operations is held and verifies this handle only for its own plan's crossed NEW.
// It binds the admitted account by value, so a qualify that overwrites the caller's variable changes nothing.
func (s *Store) initializeTreePairLockedV1(call *treeInitialCallV1) (CommitTruth, UpdateStage, int, treeUnwindV1, error) {
	admitted := *call.account
	call.account = &admitted
	err := call.admitV1()
	if err != nil {
		return CommitTruthOld, UpdateStagePrewrite, -1, treeUnwindV1{}, err
	}
	truth, stage, index, unwind, err := s.treeInitialFundedV1(call)
	if call.handed && truth == CommitTruthNew && stage == UpdateStageCommitMayHaveCrossed && index == -1 {
		s.canonicalOwnerVerified = true
	}
	return truth, stage, index, unwind, err
}

// admitV1 refuses another account kind, then an undefined profile.
func (c *treeInitialCallV1) admitV1() error {
	if !c.account.IsLaneOperationV1() {
		return adapterError(operationUpdate, EngineInvalidInput, codeEINVAL, "initialization requires lane", nil)
	}
	if !validProfile(c.profile) {
		return adapterError(operationUpdate, EngineInvalidInput, codeEINVAL, "invalid initialization profile", nil)
	}
	return nil
}

// treeInitialFundedV1 runs the operation inside the evidence grant. Only a capacity refusal of that grant itself selects the
// census-only operation; an error of the entered operation, capacity included, returns unchanged.
func (s *Store) treeInitialFundedV1(call *treeInitialCallV1) (CommitTruth, UpdateStage, int, treeUnwindV1, error) {
	truth, stage, index := CommitTruthOld, UpdateStagePrewrite, -1
	var unwind treeUnwindV1
	entered := false
	err := call.account.WithReservation(treeInitialEvidenceBytesV1, func() error {
		entered = true
		var entryErr error
		truth, stage, index, unwind, entryErr = s.treeEntryLockedV1(call.account, call.planV1)
		return entryErr
	})
	if entered || !IsOperationReservationCapacity(err) {
		return truth, stage, index, unwind, err
	}
	return s.treeEntryLockedV1(call.account, func(reader *Reader) (TreeOperationV1, error) {
		censusErr := treeInitialAbsentV1(reader)
		if censusErr != nil {
			return TreeOperationV1{}, censusErr
		}
		return TreeOperationV1{}, err
	})
}

// treeInitialAbsentV1 returns nil only for the whole exact-empty census of this Reader's snapshot.
func treeInitialAbsentV1(reader *Reader) error {
	_, present, err := reader.ReadTreeAuthorityV1()
	if err == nil && present {
		return ErrTreePairAlreadyPresentV1
	}
	return err
}

// planV1 qualifies proved absence once and builds the plan. A failure that qualify left recorded yields no plan;
// the enclosing callback owner returns that failure.
func (c *treeInitialCallV1) planV1(reader *Reader) (TreeOperationV1, error) {
	err := treeInitialAbsentV1(reader)
	if err != nil {
		return TreeOperationV1{}, err
	}
	err = c.qualify(reader, treeInitialEvidenceBytesV1)
	if err != nil || treeInitialFailedV1(reader) {
		return TreeOperationV1{}, err
	}
	op, err := c.operationV1(reader.databaseID)
	c.handed = err == nil
	return op, err
}

func treeInitialFailedV1(reader *Reader) bool {
	reader.getMu.Lock()
	defer reader.getMu.Unlock()
	return reader.failure != nil
}

// operationV1 is the closed five-row empty pair with the three immutable control rows consulted, bound to the exact-empty store.
func (c *treeInitialCallV1) operationV1(databaseID [32]byte) (TreeOperationV1, error) {
	authority, err := TreeAuthorityV1{
		Authority: StorageAuthorityV1{
			Version: StorageAuthorityVersionV1, ActiveProfile: c.profile, ActiveGenerationID: 1, NextGenerationID: 3,
			Phase: StoragePhaseNoneV1, Lifecycle: StorageLifecycleStableV1,
		},
		LagGenerationID: 2,
	}.Encode()
	if err != nil {
		return TreeOperationV1{}, err
	}
	current, err := c.rootV1(databaseID)
	if err != nil {
		return TreeOperationV1{}, err
	}
	lag, err := c.rootV1(databaseID)
	if err != nil {
		return TreeOperationV1{}, err
	}
	meta := TreeSchemaV1DBIs()[0]
	return TreeOperationV1{Pair: TreePairV1{
		Mutations: []Mutation{
			{DBI: meta, Key: []byte{0x02}, AfterKind: AfterLiteral, Literal: authority},
			{DBI: meta, Key: retryRoleKeyV1(0x10, 1), AfterKind: AfterLiteral, Literal: LogicalCounterValue(0, 0)},
			{DBI: meta, Key: retryRoleKeyV1(0x10, 2), AfterKind: AfterLiteral, Literal: LogicalCounterValue(0, 0)},
			{DBI: meta, Key: retryRoleKeyV1(0x11, 1), AfterKind: AfterLiteral, Literal: current},
			{DBI: meta, Key: retryRoleKeyV1(0x11, 2), AfterKind: AfterLiteral, Literal: lag},
		},
		Consulted:        []ConsultedRow{{DBI: meta, Key: []byte{0x00}}, {DBI: meta, Key: []byte{0x01}}, {DBI: meta, Key: []byte{0x03}}},
		PrepaidReadBytes: treeInitialEvidenceBytesV1 - treeInitialPairBytesV1,
		exactEmpty:       true,
	}}, nil
}

// rootV1 encodes one empty PRE_GENESIS binding of this database and network (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.2).
func (c *treeInitialCallV1) rootV1(databaseID [32]byte) ([]byte, error) {
	return RootBindingV1{
		DatabaseID: databaseID, CommitmentVersion: 1, ChainID: c.chainID, GenesisHash: c.genesisHash,
		Endpoint: TreeEndpointV1{Kind: TreeEndpointPreGenesisV1}, RootDigest: treeEmptyDigestV1(),
		Top: TreeTopV1{Kind: TreeTopEmptyV1}, Assurance: TreeAssuranceV1{Kind: TreeAssuranceFullHistoryV1},
	}.Encode()
}
