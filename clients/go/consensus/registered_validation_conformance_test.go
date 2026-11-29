package consensus

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

const registeredValidationFixturePath = "../../../conformance/fixtures/protocol/registered_validation_v1.json"

// Exact required case ids, independent of the fixture body: a dropped, renamed
// or replaced case fails this census instead of silently erasing coverage.
const registeredValidationCaseIDs = "parse.registry_pubkey_short,parse.registry_pubkey_long,parse.registry_signature_long,parse.registry_signature_min,parse.registry_signature_max," +
	"parse.registry_signature_empty,parse.nil_registry_tolerant,parse.unknown_suite_tolerant,parse.genesis_short_signature," +
	"p2pk.direct.sighash_type,p2pk.direct.signature,p2pk.queued.sighash_type,p2pk.queued.signature,coinbase.first.zero_output,coinbase.suffix.zero_output_nonce,coinbase.suffix.zero_output_prevout,coinbase.suffix.genuine"

type registeredValidationSuite struct {
	Suite      uint8  `json:"suite"`
	PubkeyLen  int    `json:"pubkey_len"`
	SigLen     int    `json:"sig_len"`
	VerifyCost uint64 `json:"verify_cost"`
	Algorithm  string `json:"algorithm"`
}

type registeredValidationFixture struct {
	ContractVersion uint32                     `json:"contract_version"`
	FixtureKind     string                     `json:"fixture_kind"`
	RegisteredSuite registeredValidationSuite  `json:"registered_suite"`
	Cases           []registeredValidationCase `json:"cases"`
}

type registeredValidationCase struct {
	ID        string `json:"id"`
	Op        string `json:"op"`
	Suite     uint8  `json:"suite,omitempty"`
	PubkeyLen int    `json:"pubkey_len,omitempty"`
	SigLen    int    `json:"sig_len"`
	Registry  string `json:"registry,omitempty"`
	Signature string `json:"signature,omitempty"`
	Ordinal   uint64 `json:"ordinal"`
	Nonce     uint64 `json:"nonce"`
	Outputs   int    `json:"outputs"`
	Queued    int    `json:"queued"`
	Err       string `json:"err,omitempty"`
	Message   string `json:"message,omitempty"`
}

func loadRegisteredValidationFixture(t *testing.T) registeredValidationFixture {
	t.Helper()
	raw, err := os.ReadFile(registeredValidationFixturePath)
	if err != nil {
		t.Fatalf("read registered validation fixture: %v", err)
	}
	var fixture registeredValidationFixture
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&fixture); err != nil {
		t.Fatalf("decode registered validation fixture: %v", err)
	}
	if fixture.ContractVersion != 1 || fixture.FixtureKind != "registered_validation_v1" || len(fixture.Cases) == 0 {
		t.Fatalf("registered validation fixture version=%d kind=%q cases=%d",
			fixture.ContractVersion, fixture.FixtureKind, len(fixture.Cases))
	}
	required := strings.Split(registeredValidationCaseIDs, ",")
	seen := make(map[string]bool, len(required))
	for _, c := range fixture.Cases {
		if c.ID == "" || seen[c.ID] || (c.Err == "") != (c.Message == "") {
			t.Fatalf("fixture case %q empty, duplicated or inconsistent", c.ID)
		}
		seen[c.ID] = true
	}
	if len(fixture.Cases) != len(required) {
		t.Fatalf("registered validation fixture has %d cases, want %d", len(fixture.Cases), len(required))
	}
	for _, id := range required {
		if !seen[id] {
			t.Fatalf("fixture is missing required case %q", id)
		}
	}
	return fixture
}

func TestRegisteredValidationConformance(t *testing.T) {
	fixture := loadRegisteredValidationFixture(t)
	registered := fixture.RegisteredSuite
	full := NewSuiteRegistryFromParams([]SuiteParams{{
		SuiteID: registered.Suite, PubkeyLen: registered.PubkeyLen, SigLen: registered.SigLen,
		VerifyCost: registered.VerifyCost, AlgName: registered.Algorithm,
	}})
	for _, c := range fixture.Cases {
		t.Run(c.ID, func(t *testing.T) {
			switch c.Op {
			case "parse":
				registeredValidationParse(t, c, full)
			case "p2pk_direct", "p2pk_queued":
				registeredValidationP2PK(t, c, full)
			case "coinbase":
				registeredValidationCoinbase(t, c)
			default:
				t.Fatalf("unknown fixture operation %q", c.Op)
			}
		})
	}
}

func registeredValidationParse(t *testing.T, c registeredValidationCase, full *SuiteRegistry) {
	t.Helper()
	tx, _, _, _ := testSighashContextTx()
	tx.Witness = []WitnessItem{{SuiteID: c.Suite, Pubkey: make([]byte, c.PubkeyLen), Signature: make([]byte, c.SigLen)}}
	raw, err := MarshalTx(tx)
	if err != nil {
		t.Fatalf("marshal fixture tx: %v", err)
	}
	registry, known := map[string]*SuiteRegistry{"full": full, "nil": nil}[c.Registry]
	if !known {
		t.Fatalf("unknown fixture registry %q", c.Registry)
	}
	parsed, _, _, consumed, err := parseTxWithRegistry(raw, registry)
	if c.Err == "" {
		if err != nil || consumed != len(raw) || len(parsed.Witness) != 1 ||
			len(parsed.Witness[0].Pubkey) != c.PubkeyLen || len(parsed.Witness[0].Signature) != c.SigLen {
			t.Fatalf("parse consumed %d/%d witness=%+v, error %v, want full consumption", consumed, len(raw), parsed, err)
		}
		return
	}
	assertTxErrCodeMsg(t, err, ErrorCode(c.Err), c.Message)
}

func registeredValidationP2PK(t *testing.T, c registeredValidationCase, full *SuiteRegistry) {
	t.Helper()
	tx, inputIndex, inputValue, chainID := testSighashContextTx()
	publicKey := make([]byte, c.PubkeyLen)
	signature, err := hex.DecodeString(c.Signature)
	if err != nil {
		t.Fatalf("decode fixture signature: %v", err)
	}
	entry := p2pkEntryForPub(t, c.Suite, publicKey)
	witness := WitnessItem{SuiteID: c.Suite, Pubkey: publicKey, Signature: signature}
	env := testSpendSigEnv{tx: tx, inputIndex: inputIndex, inputValue: inputValue, chainID: chainID, blockHeight: 1, rotation: &mockRotationProvider{h2: 1}, registry: full}
	if c.Op == "p2pk_direct" {
		assertTxErrCodeMsg(t, validateP2PKSpendAtHeight(testP2PKSpendCheck(entry, witness, env)), ErrorCode(c.Err), c.Message)
		return
	}
	queue := NewSigCheckQueue(1).WithRegistry(full)
	err = validateP2PKSpendQ(entry, witness, tx, inputIndex, inputValue, chainID, 1, nil, queue, env.rotation, full)
	if c.Queued == 0 {
		assertTxErrCodeMsg(t, err, ErrorCode(c.Err), c.Message)
		if queue.Len() != 0 {
			t.Fatalf("inline refusal queued %d signature checks", queue.Len())
		}
		return
	}
	if err != nil {
		t.Fatalf("queued S4 returned %v, want deferred verification", err)
	}
	if queue.Len() != 1 {
		t.Fatalf("queued tasks %d, want 1", queue.Len())
	}
	assertTxErrCodeMsg(t, queue.Flush(), ErrorCode(c.Err), c.Message)
	if queue.Len() != 0 {
		t.Fatalf("flush retained %d signature checks", queue.Len())
	}
}

func registeredValidationCoinbase(t *testing.T, c registeredValidationCase) {
	t.Helper()
	tx := &Tx{Version: TX_WIRE_VERSION, TxKind: 0x00, TxNonce: c.Nonce}
	tx.Inputs = []TxInput{{PrevTxid: [32]byte{}, PrevVout: ^uint32(0), Sequence: ^uint32(0)}}
	tx.Outputs = make([]TxOutput, c.Outputs)
	if c.Outputs != 0 {
		tx.Outputs[0] = TxOutput{Value: 1, CovenantType: COV_TYPE_P2PK, CovenantData: validP2PKCovenantData()}
	}
	raw, err := MarshalTx(tx)
	if err != nil {
		t.Fatalf("marshal fixture tx: %v", err)
	}
	parsed, _, _, consumed, err := ParseTx(raw)
	if err != nil || consumed != len(raw) {
		t.Fatalf("parse fixture tx consumed %d/%d: %v", consumed, len(raw), err)
	}
	if c.Ordinal == 0 {
		assertTxErrCodeMsg(t, validateInputViewPlacementTx(parsed, 0), ErrorCode(c.Err), c.Message)
		return
	}
	assertTxErrCodeMsg(t, validateNonCoinbaseBlockTx(parsed, map[uint64]struct{}{}), ErrorCode(c.Err), c.Message)
}
