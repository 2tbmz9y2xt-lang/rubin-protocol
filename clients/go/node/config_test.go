package node

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/consensus"
	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

type operatorPathFixture struct {
	ContractVersion uint64 `json:"contract_version"`
	FixtureKind     string `json:"fixture_kind"`
	Description     string `json:"description"`
	Cases           []struct {
		ID           *string `json:"id"`
		Input        *string `json:"input"`
		ExpectedUnix *string `json:"expected_unix"`
	} `json:"cases"`
}

func TestNormalizePeers(t *testing.T) {
	got := NormalizePeers("127.0.0.1:19111, 127.0.0.1:19112", "127.0.0.1:19111", " ", "10.0.0.1:19111")
	want := []string{"127.0.0.1:19111", "127.0.0.1:19112", "10.0.0.1:19111"}
	if !slices.Equal(got, want) {
		t.Fatalf("got=%v want=%v", got, want)
	}
}

func TestValidateConfigOK(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Peers = []string{"127.0.0.1:19111"}
	if err := ValidateConfig(cfg); err != nil {
		t.Fatalf("expected valid config, got %v", err)
	}
}

func TestValidateConfigRejectsBadBind(t *testing.T) {
	cfg := DefaultConfig()
	cfg.BindAddr = "127.0.0.1"
	if err := ValidateConfig(cfg); err == nil {
		t.Fatalf("expected error")
	}
}

func TestValidateConfigAcceptsRPCBindAddr(t *testing.T) {
	cfg := DefaultConfig()
	cfg.RPCBindAddr = "127.0.0.1:19112"
	if err := ValidateConfig(cfg); err != nil {
		t.Fatalf("expected valid rpc_bind_addr, got %v", err)
	}
}

func TestValidateConfigRejectsBadRPCBindAddr(t *testing.T) {
	cfg := DefaultConfig()
	cfg.RPCBindAddr = "127.0.0.1"
	if err := ValidateConfig(cfg); err == nil {
		t.Fatalf("expected error")
	}
}

func TestValidateConfigRejectsBadPeer(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Peers = []string{"bad-peer"}
	if err := ValidateConfig(cfg); err == nil {
		t.Fatalf("expected error")
	}
}

func TestValidateConfigRejectsPeerMissingHost(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Peers = []string{":19111"}
	if err := ValidateConfig(cfg); err == nil {
		t.Fatalf("expected error")
	}
}

func TestValidateConfigRejectsEmptyNetwork(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Network = " "
	if err := ValidateConfig(cfg); err == nil {
		t.Fatalf("expected error")
	}
}

func TestValidateConfigRejectsEmptyDataDir(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DataDir = ""
	if err := ValidateConfig(cfg); err == nil {
		t.Fatalf("expected error")
	}
}

func TestValidateConfigRejectsWhitespaceDataDir(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DataDir = " \t "
	if err := ValidateConfig(cfg); err == nil {
		t.Fatalf("expected error")
	}
}

func TestNormalizeDataDir(t *testing.T) {
	abs := t.TempDir()
	for _, tc := range []struct {
		name  string
		input string
		want  string
	}{
		{name: "parent", input: filepath.Join("a", "..", "b"), want: "b"},
		{name: "dot-prefix", input: "." + string(filepath.Separator) + "a", want: "a"},
		{name: "dot-middle", input: filepath.Join("a", ".", "b"), want: filepath.Join("a", "b")},
		{name: "clean-absolute", input: abs, want: abs},
		{name: "clean-relative", input: filepath.Join("clean", "path"), want: filepath.Join("clean", "path")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := NormalizeDataDir(tc.input); got != tc.want {
				t.Fatalf("NormalizeDataDir(%q)=%q, want %q", tc.input, got, tc.want)
			}
		})
	}
}

func TestOperatorPathNormalizationFixture(t *testing.T) {
	if filepath.Separator != '/' {
		t.Skip("fixture assertions are scoped to Unix")
	}
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "conformance", "fixtures", "protocol", "operator_path_normalization_v1.json"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	var fixture operatorPathFixture
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&fixture); err != nil {
		t.Fatalf("decode fixture: %v", err)
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		t.Fatalf("fixture has trailing JSON: %v", err)
	}
	if fixture.ContractVersion != 1 || fixture.FixtureKind != "operator_path_normalization_v1" {
		t.Fatalf("unexpected fixture identity: version=%d kind=%q", fixture.ContractVersion, fixture.FixtureKind)
	}
	if strings.TrimSpace(fixture.Description) == "" {
		t.Fatal("fixture description must be non-empty")
	}
	required := map[string]string{"empty": "", "dot": ".", "parent": "..", "dot-prefix": "./name", "bare-name": "name", "repeated-separator": "a//b", "trailing-separator": "a/b/", "trailing-dot": "a/b/.", "trailing-parent": "a/b/..", "mid-dot": "a/./b", "mid-parent": "a/x/../b", "absolute-root": "/", "rooted-parent": "/../name", "symlink-lexical": "sub/link/../genesis.json"}
	for _, tc := range fixture.Cases {
		if tc.ID == nil || tc.Input == nil || tc.ExpectedUnix == nil {
			t.Fatalf("fixture case has a missing field: %+v", tc)
		}
		wantInput, ok := required[*tc.ID]
		if !ok {
			t.Fatalf("unknown or duplicate fixture id %q", *tc.ID)
		}
		delete(required, *tc.ID)
		if *tc.Input != wantInput {
			t.Fatalf("%s: input=%q, want %q", *tc.ID, *tc.Input, wantInput)
		}
		if got := NormalizeDataDir(*tc.Input); got != *tc.ExpectedUnix {
			t.Errorf("%s: NormalizeDataDir(%q)=%q, want %q", *tc.ID, *tc.Input, got, *tc.ExpectedUnix)
		}
	}
	for id := range required {
		t.Errorf("missing fixture id %q", id)
	}
}

func TestCanonicalNetworkName(t *testing.T) {
	for _, tc := range []struct {
		name   string
		input  string
		want   string
		wantOK bool
	}{
		{name: "mainnet-trimmed", input: " MAINNET ", want: "mainnet", wantOK: true},
		{name: "empty-defaults-devnet", input: " \t ", want: "devnet", wantOK: true},
		{name: "unknown-stays-unknown", input: "private-net", want: "private-net", wantOK: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := CanonicalNetworkName(tc.input)
			if got != tc.want || ok != tc.wantOK {
				t.Fatalf("CanonicalNetworkName(%q)=(%q,%v), want (%q,%v)", tc.input, got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

func TestValidateConfigRejectsInvalidLogLevel(t *testing.T) {
	cfg := DefaultConfig()
	cfg.LogLevel = "verbose"
	if err := ValidateConfig(cfg); err == nil {
		t.Fatalf("expected error")
	}
}

func TestValidateConfigRejectsMaxPeersZero(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxPeers = 0
	if err := ValidateConfig(cfg); err == nil {
		t.Fatalf("expected error")
	}
}

func TestValidateConfigRejectsMaxPeersTooHigh(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxPeers = 4097
	if err := ValidateConfig(cfg); err == nil {
		t.Fatalf("expected error")
	}
}

func TestDefaultConfigIncludesMempoolLimits(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.MempoolMaxTxs != DefaultMempoolMaxTransactions {
		t.Fatalf("mempool_max_txs=%d, want %d", cfg.MempoolMaxTxs, DefaultMempoolMaxTransactions)
	}
	if cfg.MempoolMaxBytes != DefaultMempoolMaxBytes {
		t.Fatalf("mempool_max_bytes=%d, want %d", cfg.MempoolMaxBytes, DefaultMempoolMaxBytes)
	}
}

func TestValidateConfigRejectsInvalidMempoolLimits(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*Config)
		want string
	}{
		{name: "zero txs", edit: func(cfg *Config) { cfg.MempoolMaxTxs = 0 }, want: "mempool_max_txs"},
		{name: "negative txs", edit: func(cfg *Config) { cfg.MempoolMaxTxs = -1 }, want: "mempool_max_txs"},
		{name: "zero bytes", edit: func(cfg *Config) { cfg.MempoolMaxBytes = 0 }, want: "mempool_max_bytes"},
		{name: "negative bytes", edit: func(cfg *Config) { cfg.MempoolMaxBytes = -1 }, want: "mempool_max_bytes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultConfig()
			tc.edit(&cfg)
			if err := ValidateConfig(cfg); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected %s rejection, got %v", tc.want, err)
			}
		})
	}
}

func TestConfigDAMempoolSize(t *testing.T) {
	const (
		minSize = uint64(536870912)
		maxSize = uint64(4294967295)
	)

	cfg := DefaultConfig()
	if cfg.DAMempoolSize != minSize {
		t.Fatalf("default da_mempool_size=%d, want %d", cfg.DAMempoolSize, minSize)
	}
	for _, size := range []uint64{minSize, 1 << 30, maxSize} {
		sizeCfg := DefaultConfig()
		sizeCfg.DAMempoolSize = size
		if err := ValidateConfig(sizeCfg); err != nil {
			t.Errorf("da_mempool_size=%d rejected: %v", size, err)
		}
	}
	for _, tc := range []struct {
		size uint64
		want string
	}{
		{size: 0, want: "da_mempool_size must be >= 536870912"},
		{size: minSize - 1, want: "da_mempool_size must be >= 536870912"},
		{size: maxSize + 1, want: "da_mempool_size must be <= 4294967295"},
	} {
		sizeCfg := DefaultConfig()
		sizeCfg.DAMempoolSize = tc.size
		if err := ValidateConfig(sizeCfg); err == nil || err.Error() != tc.want {
			t.Errorf("da_mempool_size=%d error=%v, want %q", tc.size, err, tc.want)
		}
	}

	cfg = DefaultConfig()
	cfg.MaxPeers = 0
	cfg.DAMempoolSize = 0
	if err := ValidateConfig(cfg); err == nil || err.Error() != "max_peers must be > 0" {
		t.Fatalf("combined invalid config error=%v, want max_peers refusal first", err)
	}

	raw, err := json.Marshal(DefaultConfig())
	if err != nil {
		t.Fatalf("marshal default config: %v", err)
	}
	if !bytes.Contains(raw, []byte(`"da_mempool_size":536870912`)) {
		t.Fatalf("default config JSON missing da_mempool_size: %s", raw)
	}
	var missing Config
	if err := json.Unmarshal([]byte(`{"network":"devnet","data_dir":"/tmp/test","bind_addr":"0.0.0.0:19111","log_level":"info","max_peers":64,"mempool_max_txs":300,"mempool_max_bytes":96000000,"mine_address":""}`), &missing); err != nil {
		t.Fatalf("unmarshal config without da_mempool_size: %v", err)
	}
	if err := ValidateConfig(missing); err == nil || err.Error() != "da_mempool_size must be >= 536870912" {
		t.Fatalf("missing da_mempool_size error=%v, want lower-bound refusal", err)
	}
}

func TestParseMineAddressAcceptsKeyIDAndCanonicalEncoding(t *testing.T) {
	raw := strings.Repeat("11", mineAddressKeyIDBytes)
	got, err := ParseMineAddress(raw)
	if err != nil {
		t.Fatalf("ParseMineAddress: %v", err)
	}

	want := make([]byte, 0, consensus.MAX_P2PK_COVENANT_DATA)
	want = append(want, consensus.SUITE_ID_ML_DSA_87)
	want = append(want, bytes.Repeat([]byte{0x11}, mineAddressKeyIDBytes)...)
	if !bytes.Equal(got, want) {
		t.Fatalf("mine address mismatch: got=%x want=%x", got, want)
	}
}

// TestValidateConfigMineAddressMatchesParseMineAddressDomain pins the early
// config-time check to the single domain authority: it must accept exactly
// what ParseMineAddress accepts and reject exactly what it rejects, with the
// parser's own message. The pre-fix check hex-decoded the raw string and only
// compared the byte length, so it drifted in BOTH directions — the 0x/0X and
// whitespace rows below were rejected although the parser accepts them, and
// the unsupported-suite_id rows passed config validation and were caught only
// at the miner, after the whole storage lifecycle.
func TestValidateConfigMineAddressMatchesParseMineAddressDomain(t *testing.T) {
	keyID := strings.Repeat("11", mineAddressKeyIDBytes)
	cfg := DefaultConfig()
	for _, value := range []string{
		"", "   ",
		keyID, "0x" + keyID, "0X" + keyID, "  " + keyID + "\t",
		"01" + keyID, "0x01" + keyID,
		"00" + keyID, "02" + keyID, "ff" + keyID, "0Xff" + keyID,
		strings.Repeat("11", 31), strings.Repeat("11", 34),
		"abc", "zz", "0xzz",
	} {
		cfg.MineAddress = value
		_, parseErr := ParseMineAddress(value)
		err := ValidateConfig(cfg)
		switch {
		case parseErr == nil && err != nil:
			t.Errorf("mine_address %q: ValidateConfig rejected a ParseMineAddress-valid value: %v", value, err)
		case parseErr != nil && err == nil:
			t.Errorf("mine_address %q: ValidateConfig accepted a value the parser rejects (%v)", value, parseErr)
		case parseErr != nil && !strings.Contains(err.Error(), parseErr.Error()):
			t.Errorf("mine_address %q: ValidateConfig error %q does not carry the parser error %q", value, err, parseErr)
		}
	}
}

func TestValidateConfigRejectsInvalidMineAddress(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MineAddress = "abcd"
	if err := ValidateConfig(cfg); err == nil {
		t.Fatalf("expected error")
	}
	cfg.StorageReservationLimit = 1
	cfg.MineAddress = "ff" + strings.Repeat("36", 32)
	if err := ValidateConfig(cfg); err == nil || err.Error() != "mine_address: unsupported suite_id 0xff" {
		t.Fatalf("subminimum limit with invalid payout: err=%v, want unsupported suite_id at validation", err)
	}
}

func TestStorageReservationLimitConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.StorageReservationLimit != 805306368 {
		t.Fatalf("default storage reservation limit = %d, want 805306368", cfg.StorageReservationLimit)
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || string(fields["storage_reservation_limit"]) != "805306368" {
		t.Fatalf("default storage_reservation_limit = %s, err=%v", fields["storage_reservation_limit"], err)
	}
	for _, network := range []string{"devnet", "testnet", "mainnet"} {
		cfg.Network = network
		for _, limit := range []uint64{0, 1, 805306367, 805306368, 4294967296, math.MaxUint64} {
			cfg.StorageReservationLimit = limit
			if err := ValidateConfig(cfg); err != nil {
				t.Errorf("ValidateConfig with limit %d: %v (network=%s)", limit, err, network)
			}
		}
	}
	for _, tc := range []struct {
		raw  string
		want uint64
	}{{`{"storage_reservation_limit":0}`, 0}, {`{"storage_reservation_limit":18446744073709551615}`, math.MaxUint64}} {
		cfg := DefaultConfig()
		if err := json.Unmarshal([]byte(tc.raw), &cfg); err != nil || cfg.StorageReservationLimit != tc.want {
			t.Errorf("explicit limit: got %d, want %d, err=%v", cfg.StorageReservationLimit, tc.want, err)
		}
	}
	for _, initial := range []uint64{0, 17} {
		cfg := Config{StorageReservationLimit: initial}
		if err := json.Unmarshal([]byte(`{}`), &cfg); err != nil || cfg.StorageReservationLimit != initial {
			t.Errorf("omitted limit: got %d, want %d, err=%v", cfg.StorageReservationLimit, initial, err)
		}
	}
}

func TestNewMinerRetainsReservationOwner(t *testing.T) {
	syncEngine, state, store := newDiagnosticEngine(t)
	for _, tc := range []struct {
		name   string
		limit  uint64
		refuse bool
	}{{"nil", 0, false}, {"supplied", 805306368, false}, {"fee_provider", 805306368, false}, {"partial", 805306368, false}, {"below_min", 805306367, true}} {
		t.Run(tc.name, func(t *testing.T) {
			var supplied *mdbx.OperationReservationOwner
			if tc.name != "nil" {
				var err error
				supplied, err = mdbx.NewOperationReservationOwner(tc.limit)
				if err != nil || supplied == nil {
					t.Fatalf("create owner: owner=%p err=%v", supplied, err)
				}
			}
			cfg := DefaultMinerConfig()
			if tc.name == "partial" {
				cfg = MinerConfig{}
			}
			cfg.ReservationOwner = supplied
			if tc.name == "fee_provider" {
				cfg.CurrentMempoolMinFeeRateFn = syncEngine.mempool.CurrentMinFeeRateSnapshot
			}
			miner, err := NewMiner(state, store, syncEngine, cfg)
			if err != nil {
				t.Fatalf("NewMiner rejected supplied owner before charge: %v", err)
			}
			if miner.cfg.ReservationOwner != supplied {
				t.Fatalf("stored owner = %p, want %p", miner.cfg.ReservationOwner, supplied)
			}
			if tc.refuse {
				opened, entered := false, false
				err := miner.cfg.ReservationOwner.WithOperation(mdbx.LaneOperation, func(account *mdbx.OperationAccount) error {
					opened = true
					return account.WithReservation(0, func() error { entered = true; return nil })
				})
				if !opened || entered || !mdbx.IsOperationReservationCapacity(err) {
					t.Fatalf("first charge: opened=%v entered=%v err=%v, want capacity refusal", opened, entered, err)
				}
			}
		})
	}
}

func TestNewMinerRetainsOccupiedOwnerWithDAProvider(t *testing.T) {
	t.Run("fresh", func(t *testing.T) { checkMinerRetainsOccupiedOwner(t, false) })
	t.Run("populated", func(t *testing.T) { checkMinerRetainsOccupiedOwner(t, true) })
}

func checkMinerRetainsOccupiedOwner(t *testing.T, populated bool) {
	t.Helper()
	syncEngine, state, store := newDiagnosticEngine(t)
	var wantHeight uint64
	if populated {
		seed, err := NewMiner(state, store, syncEngine, DefaultMinerConfig())
		if err != nil {
			t.Fatalf("construct seed miner: %v", err)
		}
		block, err := seed.MineOne(t.Context(), nil)
		if err != nil || block == nil || block.Height != 0 || !state.HasTip {
			t.Fatalf("populate chain before constructing miner: block=%+v err=%v", block, err)
		}
		assertReservationTestTip(t, store, block)
		wantHeight = 1
	}
	owner, err := mdbx.NewOperationReservationOwner(805306368)
	if err != nil || owner == nil {
		t.Fatalf("create owner: owner=%p err=%v", owner, err)
	}
	cfg := DefaultMinerConfig()
	cfg.ReservationOwner = owner
	cfg.CompleteDASetProvider = minerTestCompleteDASetProvider{}
	cfg.CurrentMempoolMinFeeRateFn = syncEngine.mempool.CurrentMinFeeRateSnapshot
	holdTree := func(next func() error) error {
		return owner.WithOperation(mdbx.TreeOperation, func(account *mdbx.OperationAccount) error {
			return account.WithReservation(402653184, next)
		})
	}
	probe := func(candidate *mdbx.OperationReservationOwner) (bool, error) {
		entered := false
		err := candidate.WithOperation(mdbx.LaneOperation, func(account *mdbx.OperationAccount) error {
			return account.WithReservation(1, func() error { entered = true; return nil })
		})
		return entered, err
	}
	var retained *mdbx.OperationReservationOwner
	var enteredWhileHeld bool
	var refusal error
	if err := holdTree(func() error {
		return holdTree(func() error {
			miner, err := NewMiner(state, store, syncEngine, cfg)
			if err != nil {
				return err
			}
			if miner.cfg.ReservationOwner != owner {
				t.Errorf("miner with DA provider retained owner %p, want %p", miner.cfg.ReservationOwner, owner)
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			outcome, err := miner.MineOneWithOutcome(ctx, nil)
			retained = miner.cfg.ReservationOwner
			enteredWhileHeld, refusal = probe(retained)
			if !errors.Is(err, context.Canceled) || outcome.CommitState != CanonicalCommitStateNotCommitted || outcome.Block != nil {
				t.Errorf("canceled first mine: outcome=%+v err=%v, want not committed", outcome, err)
			}
			if retained != owner {
				t.Errorf("after cancellation: retained owner %p, want %p", retained, owner)
				return nil
			}
			outcome, err = miner.MineOneWithOutcome(t.Context(), nil)
			committedOwner := miner.cfg.ReservationOwner
			committedEntered, committedProbeErr := probe(committedOwner)
			if err != nil || outcome.CommitState != CanonicalCommitStateCommitted || outcome.Block == nil || outcome.Block.Height != wantHeight {
				t.Errorf("mine after cancellation: outcome=%+v err=%v, want committed block at height %d", outcome, err, wantHeight)
			} else {
				assertReservationTestTip(t, store, outcome.Block)
			}
			if committedOwner != owner || committedEntered || !mdbx.IsOperationReservationCapacity(committedProbeErr) {
				t.Errorf("after commit with both holds live: retained=%p want=%p entered=%v err=%v, want capacity refusal", committedOwner, owner, committedEntered, committedProbeErr)
			}
			retained = committedOwner
			return nil
		})
	}); err != nil {
		t.Fatalf("construct miner with both holds live: %v", err)
	}
	readmitted, err := probe(retained)
	if enteredWhileHeld || !mdbx.IsOperationReservationCapacity(refusal) {
		t.Errorf("constructed miner with both holds live: entered=%v err=%v, want capacity refusal", enteredWhileHeld, refusal)
	}
	if !readmitted || err != nil {
		t.Errorf("next probe on the constructed miner after release: entered=%v err=%v, want grant", readmitted, err)
	}
}

func assertReservationTestTip(t *testing.T, store *BlockStore, block *MinedBlock) {
	t.Helper()
	height, hash, ok, err := store.Tip()
	if err != nil || !ok || height != block.Height || hash != block.Hash {
		t.Errorf("canonical tip differs from mined block: got=%d:%x present=%v err=%v want=%d:%x", height, hash, ok, err, block.Height, block.Hash)
	}
}
