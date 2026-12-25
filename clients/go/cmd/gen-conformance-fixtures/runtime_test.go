package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/consensus"
	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/memberprice"
	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/node"
)

func TestMustJSONUint32RejectsNonIntegralAndOverflow(t *testing.T) {
	if _, err := parseJSONUint32("bad", math.MaxUint32+1); err == nil {
		t.Fatalf("parseJSONUint32 should reject overflow")
	}
	if _, err := parseJSONUint32("bad", 1.5); err == nil {
		t.Fatalf("parseJSONUint32 should reject non-integral values")
	}
	got, err := parseJSONUint32("ok", 7.0)
	if err != nil {
		t.Fatalf("parseJSONUint32(valid): %v", err)
	}
	if got != 7 {
		t.Fatalf("got %d, want 7", got)
	}
}

func TestDecodeFixtureRejectsTrailingContentAndKeepsExactIntegers(t *testing.T) {
	valid := []byte(`{"gate":"CV-X","vectors":[{"fee":18446744073709551615}]}`)
	f, err := decodeFixture(valid)
	if err != nil {
		t.Fatalf("decodeFixture(valid): %v", err)
	}
	// UseNumber, not float64: the u64-max literal must survive verbatim.
	if got := f.Vectors[0]["fee"]; got != json.Number("18446744073709551615") {
		t.Fatalf("fee decoded as %#v, want exact json.Number", got)
	}
	// A single Decode stops after the first value, so every one of these was
	// accepted before the trailing-content check and then silently dropped on
	// the way back out.
	trailing := []struct {
		name string
		body string
	}{
		{"second object", `{"gate":"CV-X","vectors":[]} {"gate":"CV-Y","vectors":[]}`},
		{"stray brace", `{"gate":"CV-X","vectors":[]} }`},
		{"stray number", `{"gate":"CV-X","vectors":[]} 1`},
		{"garbage", `{"gate":"CV-X","vectors":[]} not-json`},
	}
	for _, tc := range trailing {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := decodeFixture([]byte(tc.body)); err == nil {
				t.Fatalf("decodeFixture accepted trailing content: %s", tc.body)
			}
		})
	}
}

func TestGenConformanceFixturesGenerator_WritesToTempRepo(t *testing.T) {
	skipIfMLDSA87DERUnavailable(t)
	tmp := t.TempDir()
	repoRoot := tmp

	// Minimal directory layout expected by repoRootFromGoModule().
	clientsGoDir := filepath.Join(repoRoot, "clients/go")
	fixturesDir := filepath.Join(repoRoot, "conformance/fixtures")
	if err := os.MkdirAll(fixturesDir, 0o755); err != nil {
		t.Fatalf("mkdir fixtures: %v", err)
	}
	if err := os.MkdirAll(clientsGoDir, 0o755); err != nil {
		t.Fatalf("mkdir clients/go: %v", err)
	}
	if err := os.WriteFile(filepath.Join(clientsGoDir, "go.mod"), []byte("module temp\n\ngo 1.22\n"), 0o600); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}

	mkTxid := func(fill byte) string {
		b := make([]byte, 32)
		for i := range b {
			b[i] = fill
		}
		return hex.EncodeToString(b)
	}
	newVector := func(id string, utxoCount int, extra map[string]any) map[string]any {
		utxos := make([]any, 0, utxoCount)
		for i := 0; i < utxoCount; i++ {
			utxos = append(utxos, map[string]any{
				"txid":          mkTxid(byte(len(id) + i + 1)),
				"vout":          float64(i),
				"value":         float64(0),
				"covenant_type": float64(0),
				"covenant_data": "",
			})
		}
		v := map[string]any{
			"id":     id,
			"utxos":  utxos,
			"tx_hex": "",
		}
		for k, val := range extra {
			v[k] = val
		}
		return v
	}

	writeFixture := func(name string, vectors []map[string]any) {
		t.Helper()
		path := filepath.Join(fixturesDir, name)
		f := fixtureFile{Gate: name[:len(name)-len(".json")], Vectors: vectors}
		raw, err := json.MarshalIndent(&f, "", "  ")
		if err != nil {
			t.Fatalf("marshal %s: %v", name, err)
		}
		raw = append(raw, '\n')
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}

	writeFixture("CV-MULTISIG.json", []map[string]any{
		newVector("CV-M-01", 1, nil),
	})

	writeFixture("CV-UTXO-BASIC.json", []map[string]any{
		newVector("CV-U-05", 1, nil),
		newVector("CV-U-06", 1, nil),
		newVector("CV-U-16", 1, nil),
		newVector("CV-U-09", 1, nil),
		newVector("CV-U-10", 2, nil),
		newVector("CV-U-11", 2, nil),
		newVector("CV-U-12", 2, nil),
		newVector("CV-U-13", 2, nil),
		newVector("CV-U-19", 1, nil), // burn-to-fee (output_count=0)
	})

	writeFixture("CV-VAULT.json", []map[string]any{
		newVector("VAULT-CREATE-01", 1, nil),
		newVector("VAULT-CREATE-02", 1, nil),
		newVector("VAULT-SPEND-02", 3, nil),
		newVector("VAULT-SPEND-04", 2, nil),
	})

	// devnet operator-evidence artifact skeleton (#1312). Lives under
	// conformance/fixtures/devnet/, intentionally outside the auto-
	// discovered CV-*.json conformance namespace because the tx is
	// signed under the canonical devnet chain_id (and would fail the
	// zero-chain conformance replay the runner/matrix/formal tools
	// enforce on top-level CV-*.json fixtures).
	devnetDir := filepath.Join(fixturesDir, "devnet")
	if err := os.MkdirAll(devnetDir, 0o755); err != nil {
		t.Fatalf("mkdir devnet: %v", err)
	}
	{
		raw, err := json.MarshalIndent(&fixtureFile{
			Gate:    "devnet-vault-create-01",
			Vectors: []map[string]any{newVector("DEVNET-VAULT-CREATE-01", 1, nil)},
		}, "", "  ")
		if err != nil {
			t.Fatalf("marshal devnet skeleton: %v", err)
		}
		raw = append(raw, '\n')
		if err := os.WriteFile(filepath.Join(devnetDir, "devnet-vault-create-01.json"), raw, 0o600); err != nil {
			t.Fatalf("write devnet skeleton: %v", err)
		}
	}
	// devnet-htlc-claim-01 skeleton (#1241 prerequisite). Same
	// non-conformance namespace rationale as devnet-vault-create-01.
	{
		raw, err := json.MarshalIndent(&fixtureFile{
			Gate:    "devnet-htlc-claim-01",
			Vectors: []map[string]any{newVector("DEVNET-HTLC-CLAIM-01", 1, nil)},
		}, "", "  ")
		if err != nil {
			t.Fatalf("marshal devnet htlc skeleton: %v", err)
		}
		raw = append(raw, '\n')
		if err := os.WriteFile(filepath.Join(devnetDir, "devnet-htlc-claim-01.json"), raw, 0o600); err != nil {
			t.Fatalf("write devnet htlc skeleton: %v", err)
		}
	}
	// devnet-multisig-spend-01 skeleton (#1242 prerequisite). Same
	// non-conformance namespace rationale as the other devnet/*
	// fixtures. The skeleton's utxos[0].covenant_type is overridden
	// to COV_TYPE_MULTISIG (260) so the temp-repo seed mirrors the
	// shape of the committed devnet-multisig-spend-01 fixture; if a
	// future generator change starts depending on covenant_type, the
	// skeleton matches what the committed artifact already encodes.
	{
		multisigVec := newVector("DEVNET-MULTISIG-SPEND-01", 1, nil)
		if utxos, ok := multisigVec["utxos"].([]any); ok && len(utxos) > 0 {
			if u, ok := utxos[0].(map[string]any); ok {
				u["covenant_type"] = float64(260) // COV_TYPE_MULTISIG
			}
		}
		raw, err := json.MarshalIndent(&fixtureFile{
			Gate:    "devnet-multisig-spend-01",
			Vectors: []map[string]any{multisigVec},
		}, "", "  ")
		if err != nil {
			t.Fatalf("marshal devnet multisig skeleton: %v", err)
		}
		raw = append(raw, '\n')
		if err := os.WriteFile(filepath.Join(devnetDir, "devnet-multisig-spend-01.json"), raw, 0o600); err != nil {
			t.Fatalf("write devnet multisig skeleton: %v", err)
		}
	}

	writeFixture("CV-HTLC.json", []map[string]any{
		newVector("CV-HTLC-13", 1, nil),
	})

	writeFixture("CV-SUBSIDY.json", []map[string]any{
		newVector("CV-SUB-01", 1, map[string]any{"expected_prev_hash": mkTxid(0x00)}),
		newVector("CV-SUB-02", 1, map[string]any{"expected_prev_hash": mkTxid(0x00)}),
		newVector("CV-SUB-SUPPLY-U128-01", 1, map[string]any{
			"op": "stale", "height": float64(1), "already_generated": "stale",
			"expect_ok": false, "expect_err": "STALE", "expected_target": "stale", "stale_extra": true,
		}),
	})

	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	if err := os.Chdir(clientsGoDir); err != nil {
		t.Fatalf("chdir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(wd) })

	// Cover main.go (calls runGeneratorCLI).
	main()

	// Sanity: generator should have written tx_hex / block_hex fields into our temp fixtures.
	mustContainField := func(file string, field string) {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(fixturesDir, file))
		if err != nil {
			t.Fatalf("read %s: %v", file, err)
		}
		var got map[string]any
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatalf("unmarshal %s: %v", file, err)
		}
		vectors, ok := got["vectors"].([]any)
		if !ok || len(vectors) == 0 {
			t.Fatalf("%s: missing vectors", file)
		}
		seenNonEmpty := false
		for _, item := range vectors {
			m, _ := item.(map[string]any)
			if s, _ := m[field].(string); s != "" {
				seenNonEmpty = true
				break
			}
		}
		if !seenNonEmpty {
			t.Fatalf("%s: expected at least one non-empty %s", file, field)
		}
	}

	mustContainField("CV-UTXO-BASIC.json", "tx_hex")
	mustContainField("CV-VAULT.json", "tx_hex")
	mustContainField("CV-HTLC.json", "tx_hex")
	mustContainField("CV-SUBSIDY.json", "block_hex")
	mustContainField(filepath.Join("devnet", "devnet-vault-create-01.json"), "tx_hex")
	mustContainField(filepath.Join("devnet", "devnet-vault-create-01.json"), "chain_id_hex")
	mustContainField(filepath.Join("devnet", "devnet-htlc-claim-01.json"), "tx_hex")
	mustContainField(filepath.Join("devnet", "devnet-htlc-claim-01.json"), "chain_id_hex")
	mustContainField(filepath.Join("devnet", "devnet-multisig-spend-01.json"), "tx_hex")
	mustContainField(filepath.Join("devnet", "devnet-multisig-spend-01.json"), "chain_id_hex")
	assertTempDevnetEvidenceFeeMetadata(t, fixturesDir, filepath.Join("devnet", "devnet-vault-create-01.json"))
	assertTempDevnetEvidenceFeeMetadata(t, fixturesDir, filepath.Join("devnet", "devnet-htlc-claim-01.json"))
	assertTempDevnetEvidenceFeeMetadata(t, fixturesDir, filepath.Join("devnet", "devnet-multisig-spend-01.json"))

	subsidyRaw, err := os.ReadFile(filepath.Join(fixturesDir, "CV-SUBSIDY.json"))
	if err != nil {
		t.Fatalf("read CV-SUBSIDY.json: %v", err)
	}
	subsidyFixture, err := decodeFixture(subsidyRaw)
	if err != nil {
		t.Fatalf("decode CV-SUBSIDY.json: %v", err)
	}
	vectorByID := make(map[string]map[string]any, len(subsidyFixture.Vectors))
	for _, vector := range subsidyFixture.Vectors {
		id, ok := vector["id"].(string)
		if !ok || id == "" {
			t.Fatalf("generated subsidy vector has empty or non-string id: %#v", vector["id"])
		}
		if _, exists := vectorByID[id]; exists {
			t.Fatalf("duplicate generated subsidy vector id %q", id)
		}
		if strings.HasPrefix(id, "CV-SUB-SUPPLY-U128-") && id != "CV-SUB-SUPPLY-U128-01" &&
			id != "CV-SUB-SUPPLY-U128-02" && id != "CV-SUB-SUPPLY-U128-03" {
			t.Fatalf("unexpected generated supply vector id %q", id)
		}
		vectorByID[id] = vector
	}
	for _, id := range []string{"CV-SUB-01", "CV-SUB-02"} {
		if got := vectorByID[id]["already_generated"]; got != json.Number("0") {
			t.Fatalf("%s already_generated=%#v, want exact numeric token 0", id, got)
		}
	}
	assertSupplyFields := func(id string, want map[string]any) {
		t.Helper()
		vector, ok := vectorByID[id]
		if !ok {
			t.Fatalf("missing generated vector %s", id)
		}
		for field, expected := range want {
			if got := vector[field]; got != expected {
				t.Fatalf("%s.%s=%#v, want %#v", id, field, got, expected)
			}
		}
		if blockHex, _ := vector["block_hex"].(string); blockHex == "" {
			t.Fatalf("%s missing generated block_hex", id)
		}
	}
	assertSupplyFields("CV-SUB-SUPPLY-U128-01", map[string]any{
		"op":                          "connect_block_basic",
		"height":                      json.Number("5771107"),
		"expected_target":             nil,
		"already_generated":           "18446744073699181041",
		"expect_ok":                   true,
		"expect_already_generated":    "18446744073699181041",
		"expect_already_generated_n1": "18446744073718206916",
	})
	for _, field := range []string{"expect_err", "stale_extra"} {
		if _, exists := vectorByID["CV-SUB-SUPPLY-U128-01"][field]; exists {
			t.Fatalf("authoritative supply vector retained stale field %q", field)
		}
	}
	assertSupplyFields("CV-SUB-SUPPLY-U128-02", map[string]any{
		"already_generated":           json.Number("18446744073709551615"),
		"expect_already_generated":    "18446744073709551615",
		"expect_already_generated_n1": "18446744073728577490",
	})
	assertSupplyFields("CV-SUB-SUPPLY-U128-03", map[string]any{
		"already_generated": "340282366920938463463374607431768211455",
		"expect_err":        "BLOCK_ERR_PARSE",
	})
	if !bytes.Contains(subsidyRaw, []byte(`"already_generated": 18446744073709551615`)) {
		t.Fatal("legacy u64-max already_generated token was quoted or rounded")
	}
}

func assertTempDevnetEvidenceFeeMetadata(t *testing.T, fixturesDir string, relPath string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(fixturesDir, relPath))
	if err != nil {
		t.Fatalf("read %s: %v", relPath, err)
	}
	f, err := decodeFixture(raw)
	if err != nil {
		t.Fatalf("decode %s: %v", relPath, err)
	}
	if len(f.Vectors) != 1 {
		t.Fatalf("%s: vectors=%d, want 1", relPath, len(f.Vectors))
	}
	v := f.Vectors[0]
	if got := v["expect_fee"]; got != json.Number("100000") {
		t.Fatalf("%s: expect_fee=%#v, want 100000", relPath, got)
	}
	utxos, _ := v["utxos"].([]any)
	if len(utxos) != 1 {
		t.Fatalf("%s: utxos=%#v, want 1 entry", relPath, v["utxos"])
	}
	u, _ := utxos[0].(map[string]any)
	if got := u["value"]; got != json.Number("1000000") {
		t.Fatalf("%s: utxos[0].value=%#v, want 1000000", relPath, got)
	}
}

// TestDevnetVaultCreateArtifactSignedUnderDevnetChainID validates the
// committed canonical devnet operator-evidence artifact end-to-end
// through the public consensus.ApplyNonCoinbaseTxBasic verification
// path. This is the hostile-matrix proof that the artifact's signature
// domain is exactly the canonical devnet chain_id (issue #1312,
// blocker for #1240); a parse-only test would not exercise signature
// verification and could not reject a zero-chain-signed tx
// accidentally tagged as devnet.
//
// Proof assertion: ApplyNonCoinbaseTxBasic returns nil when called
// with chainID == node.DevnetGenesisChainID() AND returns a non-nil
// error when called with chainID == [32]byte{} (zero) — the latter
// rejection proves the signature is bound to the devnet domain and
// not a zero-chain tx coincidentally routed.
func TestDevnetVaultCreateArtifactSignedUnderDevnetChainID(t *testing.T) {
	skipIfMLDSA87DERUnavailable(t)
	// Locate the committed fixture relative to this test file (which
	// lives at clients/go/cmd/gen-conformance-fixtures/runtime_test.go).
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	fixturePath := filepath.Join(wd, "..", "..", "..", "..", "conformance", "fixtures", "devnet", "devnet-vault-create-01.json")
	raw, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	var doc struct {
		Gate    string           `json:"gate"`
		Vectors []map[string]any `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal fixture: %v", err)
	}
	if doc.Gate != "devnet-vault-create-01" {
		t.Fatalf("gate=%q want devnet-vault-create-01", doc.Gate)
	}
	if len(doc.Vectors) != 1 {
		t.Fatalf("vectors=%d want 1", len(doc.Vectors))
	}
	v := doc.Vectors[0]
	if id, _ := v["id"].(string); id != "DEVNET-VAULT-CREATE-01" {
		t.Fatalf("vector id=%q want DEVNET-VAULT-CREATE-01", id)
	}

	// Vector chain_id_hex must match the canonical devnet chain_id from
	// node.DevnetGenesisChainID() so an operator/orchestrator reading
	// the artifact can verify the metadata without re-deriving it.
	devnetChainID := node.DevnetGenesisChainID()
	wantChainIDHex := hex.EncodeToString(devnetChainID[:])
	// Validated readers: every numeric fixture field MUST go through
	// parseJSONUint32 so missing keys, non-numeric values, fractional
	// values, and out-of-range values fail closed via t.Fatalf instead
	// of silently truncating to zero. String/bool fields use comma-ok
	// assertions with explicit type errors. The fixture stores small
	// values (height=200, value=100, etc.) so a uint32 ceiling is more
	// than sufficient; uint64 destination fields take an explicit
	// uint32→uint64 widening which is lossless.
	mustU32 := func(label string, raw any) uint32 {
		t.Helper()
		n, perr := parseJSONUint32(label, raw)
		if perr != nil {
			t.Fatalf("%v", perr)
		}
		return n
	}
	mustU16 := func(label string, raw any) uint16 {
		t.Helper()
		n, perr := parseJSONUint32(label, raw)
		if perr != nil {
			t.Fatalf("%v", perr)
		}
		if n > 0xFFFF {
			t.Fatalf("%s: value %d exceeds uint16", label, n)
		}
		return uint16(n)
	}
	mustString := func(label string, raw any) string {
		t.Helper()
		s, ok := raw.(string)
		if !ok {
			t.Fatalf("%s: expected string, got %T", label, raw)
		}
		return s
	}
	mustBool := func(label string, raw any) bool {
		t.Helper()
		b, ok := raw.(bool)
		if !ok {
			t.Fatalf("%s: expected bool, got %T", label, raw)
		}
		return b
	}

	gotChainIDHex := mustString("chain_id_hex", v["chain_id_hex"])
	if gotChainIDHex != wantChainIDHex {
		t.Fatalf("chain_id_hex=%q want %q (canonical devnet)", gotChainIDHex, wantChainIDHex)
	}

	// Reconstruct the utxoSet from the fixture so ApplyNonCoinbaseTxBasic
	// has the input it needs to verify the signature against.
	utxosRaw, ok := v["utxos"].([]any)
	if !ok {
		t.Fatalf("utxos: expected array, got %T", v["utxos"])
	}
	if len(utxosRaw) != 1 {
		t.Fatalf("utxos=%d want 1", len(utxosRaw))
	}
	u, ok := utxosRaw[0].(map[string]any)
	if !ok {
		t.Fatalf("utxos[0]: expected object, got %T", utxosRaw[0])
	}
	prevTxidHex := mustString("utxos[0].txid", u["txid"])
	prevTxidBytes, err := hex.DecodeString(prevTxidHex)
	if err != nil || len(prevTxidBytes) != 32 {
		t.Fatalf("utxo txid=%q invalid: %v", prevTxidHex, err)
	}
	var prevTxid [32]byte
	copy(prevTxid[:], prevTxidBytes)
	covenantDataHex := mustString("utxos[0].covenant_data", u["covenant_data"])
	covenantData, err := hex.DecodeString(covenantDataHex)
	if err != nil {
		t.Fatalf("utxo covenant_data hex: %v", err)
	}
	utxoSet := map[consensus.Outpoint]consensus.UtxoEntry{
		{Txid: prevTxid, Vout: mustU32("utxos[0].vout", u["vout"])}: {
			Value:             uint64(mustU32("utxos[0].value", u["value"])),
			CovenantType:      mustU16("utxos[0].covenant_type", u["covenant_type"]),
			CovenantData:      covenantData,
			CreationHeight:    uint64(mustU32("utxos[0].creation_height", u["creation_height"])),
			CreatedByCoinbase: mustBool("utxos[0].created_by_coinbase", u["created_by_coinbase"]),
		},
	}

	// Parse the committed tx_hex.
	txHex := mustString("tx_hex", v["tx_hex"])
	if txHex == "" {
		t.Fatalf("tx_hex is empty — regenerate the fixture via `cd clients/go && go run ./cmd/gen-conformance-fixtures`")
	}
	rawTx, err := hex.DecodeString(txHex)
	if err != nil {
		t.Fatalf("tx_hex decode: %v", err)
	}
	_, txid, _, consumed, err := consensus.ParseTx(rawTx)
	if err != nil {
		t.Fatalf("ParseTx: %v", err)
	}
	if consumed != len(rawTx) {
		t.Fatalf("ParseTx consumed=%d want %d", consumed, len(rawTx))
	}
	parsedTx, _, _, _, err := consensus.ParseTx(rawTx)
	if err != nil {
		t.Fatalf("ParseTx (re): %v", err)
	}

	height := uint64(mustU32("height", v["height"]))
	blockTimestamp := uint64(mustU32("block_timestamp", v["block_timestamp"]))

	// Positive: signature MUST verify under the canonical devnet chain_id.
	if _, err := consensus.ApplyNonCoinbaseTxBasic(parsedTx, txid, utxoSet, height, blockTimestamp, devnetChainID); err != nil {
		t.Fatalf("ApplyNonCoinbaseTxBasic(devnet chain_id): %v — artifact is not signed under canonical devnet domain", err)
	}

	// Re-parse the tx bytes to drop any cached state from the positive
	// call, then call ApplyNonCoinbaseTxBasic with zero chain_id.
	// Proof assertion: the second ApplyNonCoinbaseTxBasic call returns
	// a non-nil error; a nil error would mean the tx_hex validates
	// under both devnet and zero chain_id, which contradicts the
	// devnet-domain-bound contract this artifact must satisfy.
	parsedTx2, _, _, _, err := consensus.ParseTx(rawTx)
	if err != nil {
		t.Fatalf("ParseTx (negative): %v", err)
	}
	zeroChainID := [32]byte{}
	if _, err := consensus.ApplyNonCoinbaseTxBasic(parsedTx2, txid, utxoSet, height, blockTimestamp, zeroChainID); err == nil {
		t.Fatalf("ApplyNonCoinbaseTxBasic(zero chain_id) unexpectedly accepted — artifact signature must NOT verify under zero chain_id, otherwise it is not exclusively devnet-domain-bound")
	}
}

// TestDevnetHTLCClaimArtifactSignedUnderDevnetChainID validates the
// committed canonical devnet operator-evidence CORE_HTLC claim
// artifact end-to-end through the public
// consensus.ApplyNonCoinbaseTxBasicWithMTP verification path.
// Mirrors TestDevnetVaultCreateArtifactSignedUnderDevnetChainID with
// the same validated-reader pattern (parseJSONUint32 + comma-ok
// t.Fatalf) so missing/non-numeric/out-of-range fixture metadata
// fails closed; the only structural difference is the HTLC vector
// also pins block_mtp because TIMESTAMP-mode HTLC unlock checks MTP
// in addition to block_timestamp.
//
// Proof assertion: ApplyNonCoinbaseTxBasicWithMTP returns nil under
// chainID == node.DevnetGenesisChainID() AND non-nil under
// chainID == [32]byte{} zero. Issue #1241 prerequisite.
func TestDevnetHTLCClaimArtifactSignedUnderDevnetChainID(t *testing.T) {
	skipIfMLDSA87DERUnavailable(t)
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	fixturePath := filepath.Join(wd, "..", "..", "..", "..", "conformance", "fixtures", "devnet", "devnet-htlc-claim-01.json")
	raw, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	var doc struct {
		Gate    string           `json:"gate"`
		Vectors []map[string]any `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal fixture: %v", err)
	}
	if doc.Gate != "devnet-htlc-claim-01" {
		t.Fatalf("gate=%q want devnet-htlc-claim-01", doc.Gate)
	}
	if len(doc.Vectors) != 1 {
		t.Fatalf("vectors=%d want 1", len(doc.Vectors))
	}
	v := doc.Vectors[0]
	if id, _ := v["id"].(string); id != "DEVNET-HTLC-CLAIM-01" {
		t.Fatalf("vector id=%q want DEVNET-HTLC-CLAIM-01", id)
	}

	mustU32 := func(label string, raw any) uint32 {
		t.Helper()
		n, perr := parseJSONUint32(label, raw)
		if perr != nil {
			t.Fatalf("%v", perr)
		}
		return n
	}
	mustU16 := func(label string, raw any) uint16 {
		t.Helper()
		n, perr := parseJSONUint32(label, raw)
		if perr != nil {
			t.Fatalf("%v", perr)
		}
		if n > 0xFFFF {
			t.Fatalf("%s: value %d exceeds uint16", label, n)
		}
		return uint16(n)
	}
	mustString := func(label string, raw any) string {
		t.Helper()
		s, ok := raw.(string)
		if !ok {
			t.Fatalf("%s: expected string, got %T", label, raw)
		}
		return s
	}
	mustBool := func(label string, raw any) bool {
		t.Helper()
		b, ok := raw.(bool)
		if !ok {
			t.Fatalf("%s: expected bool, got %T", label, raw)
		}
		return b
	}

	devnetChainID := node.DevnetGenesisChainID()
	wantChainIDHex := hex.EncodeToString(devnetChainID[:])
	gotChainIDHex := mustString("chain_id_hex", v["chain_id_hex"])
	if gotChainIDHex != wantChainIDHex {
		t.Fatalf("chain_id_hex=%q want %q (canonical devnet)", gotChainIDHex, wantChainIDHex)
	}

	utxosRaw, ok := v["utxos"].([]any)
	if !ok {
		t.Fatalf("utxos: expected array, got %T", v["utxos"])
	}
	if len(utxosRaw) != 1 {
		t.Fatalf("utxos=%d want 1", len(utxosRaw))
	}
	u, ok := utxosRaw[0].(map[string]any)
	if !ok {
		t.Fatalf("utxos[0]: expected object, got %T", utxosRaw[0])
	}
	prevTxidHex := mustString("utxos[0].txid", u["txid"])
	prevTxidBytes, err := hex.DecodeString(prevTxidHex)
	if err != nil || len(prevTxidBytes) != 32 {
		t.Fatalf("utxo txid=%q invalid: %v", prevTxidHex, err)
	}
	var prevTxid [32]byte
	copy(prevTxid[:], prevTxidBytes)
	covenantDataHex := mustString("utxos[0].covenant_data", u["covenant_data"])
	covenantData, err := hex.DecodeString(covenantDataHex)
	if err != nil {
		t.Fatalf("utxo covenant_data hex: %v", err)
	}
	utxoSet := map[consensus.Outpoint]consensus.UtxoEntry{
		{Txid: prevTxid, Vout: mustU32("utxos[0].vout", u["vout"])}: {
			Value:             uint64(mustU32("utxos[0].value", u["value"])),
			CovenantType:      mustU16("utxos[0].covenant_type", u["covenant_type"]),
			CovenantData:      covenantData,
			CreationHeight:    uint64(mustU32("utxos[0].creation_height", u["creation_height"])),
			CreatedByCoinbase: mustBool("utxos[0].created_by_coinbase", u["created_by_coinbase"]),
		},
	}

	txHex := mustString("tx_hex", v["tx_hex"])
	if txHex == "" {
		t.Fatalf("tx_hex is empty — regenerate via `cd clients/go && go run ./cmd/gen-conformance-fixtures`")
	}
	rawTx, err := hex.DecodeString(txHex)
	if err != nil {
		t.Fatalf("tx_hex decode: %v", err)
	}
	_, txid, _, consumed, err := consensus.ParseTx(rawTx)
	if err != nil {
		t.Fatalf("ParseTx: %v", err)
	}
	if consumed != len(rawTx) {
		t.Fatalf("ParseTx consumed=%d want %d", consumed, len(rawTx))
	}
	parsedTx, _, _, _, err := consensus.ParseTx(rawTx)
	if err != nil {
		t.Fatalf("ParseTx (re): %v", err)
	}

	// HTLC TIMESTAMP-mode unlock checks block_mtp >= lockValue (the
	// helper sets lockValue=2500), so the test goes through the
	// WithMTP variant rather than the default that aliases blockMTP =
	// blockTimestamp.
	height := uint64(mustU32("height", v["height"]))
	blockTimestamp := uint64(mustU32("block_timestamp", v["block_timestamp"]))
	blockMTP := uint64(mustU32("block_mtp", v["block_mtp"]))

	// Positive: signature MUST verify under canonical devnet chain_id.
	if _, err := consensus.ApplyNonCoinbaseTxBasicWithMTP(parsedTx, txid, utxoSet, height, blockTimestamp, blockMTP, devnetChainID); err != nil {
		t.Fatalf("ApplyNonCoinbaseTxBasicWithMTP(devnet chain_id): %v — artifact is not signed under canonical devnet domain", err)
	}

	// Re-parse the tx bytes (drops cached state from the positive
	// call) before invoking ApplyNonCoinbaseTxBasicWithMTP with zero
	// chain_id.
	// Proof assertion: ApplyNonCoinbaseTxBasicWithMTP returns a
	// non-nil error under chainID == [32]byte{}; a nil error would
	// mean the tx_hex validates under both devnet and zero chain_id,
	// contradicting the devnet-domain-bound contract this artifact
	// must satisfy.
	parsedTx2, _, _, _, err := consensus.ParseTx(rawTx)
	if err != nil {
		t.Fatalf("ParseTx (negative): %v", err)
	}
	zeroChainID := [32]byte{}
	if _, err := consensus.ApplyNonCoinbaseTxBasicWithMTP(parsedTx2, txid, utxoSet, height, blockTimestamp, blockMTP, zeroChainID); err == nil {
		t.Fatalf("ApplyNonCoinbaseTxBasicWithMTP(zero chain_id) unexpectedly accepted — artifact signature must NOT verify under zero chain_id, otherwise it is not exclusively devnet-domain-bound")
	}
}

// TestDevnetMultisigSpendArtifactSignedUnderDevnetChainID validates
// the committed canonical devnet operator-evidence CORE_MULTISIG
// 1-of-1 spend artifact end-to-end through the public
// consensus.ApplyNonCoinbaseTxBasic verification path. Mirrors the
// CORE_VAULT and CORE_HTLC equivalents with the same validated-reader
// pattern (parseJSONUint32 + comma-ok t.Fatalf) so missing /
// non-numeric / out-of-range fixture metadata fails closed.
//
// Proof assertion: ApplyNonCoinbaseTxBasic returns nil under
// chainID == node.DevnetGenesisChainID() AND non-nil under
// chainID == [32]byte{} zero. Issue #1242 prerequisite.
func TestDevnetMultisigSpendArtifactSignedUnderDevnetChainID(t *testing.T) {
	skipIfMLDSA87DERUnavailable(t)
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	fixturePath := filepath.Join(wd, "..", "..", "..", "..", "conformance", "fixtures", "devnet", "devnet-multisig-spend-01.json")
	raw, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	var doc struct {
		Gate    string           `json:"gate"`
		Vectors []map[string]any `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal fixture: %v", err)
	}
	if doc.Gate != "devnet-multisig-spend-01" {
		t.Fatalf("gate=%q want devnet-multisig-spend-01", doc.Gate)
	}
	if len(doc.Vectors) != 1 {
		t.Fatalf("vectors=%d want 1", len(doc.Vectors))
	}
	v := doc.Vectors[0]
	if id, _ := v["id"].(string); id != "DEVNET-MULTISIG-SPEND-01" {
		t.Fatalf("vector id=%q want DEVNET-MULTISIG-SPEND-01", id)
	}

	mustU32 := func(label string, raw any) uint32 {
		t.Helper()
		n, perr := parseJSONUint32(label, raw)
		if perr != nil {
			t.Fatalf("%v", perr)
		}
		return n
	}
	mustU16 := func(label string, raw any) uint16 {
		t.Helper()
		n, perr := parseJSONUint32(label, raw)
		if perr != nil {
			t.Fatalf("%v", perr)
		}
		if n > 0xFFFF {
			t.Fatalf("%s: value %d exceeds uint16", label, n)
		}
		return uint16(n)
	}
	mustString := func(label string, raw any) string {
		t.Helper()
		s, ok := raw.(string)
		if !ok {
			t.Fatalf("%s: expected string, got %T", label, raw)
		}
		return s
	}
	mustBool := func(label string, raw any) bool {
		t.Helper()
		b, ok := raw.(bool)
		if !ok {
			t.Fatalf("%s: expected bool, got %T", label, raw)
		}
		return b
	}

	devnetChainID := node.DevnetGenesisChainID()
	wantChainIDHex := hex.EncodeToString(devnetChainID[:])
	gotChainIDHex := mustString("chain_id_hex", v["chain_id_hex"])
	if gotChainIDHex != wantChainIDHex {
		t.Fatalf("chain_id_hex=%q want %q (canonical devnet)", gotChainIDHex, wantChainIDHex)
	}

	utxosRaw, ok := v["utxos"].([]any)
	if !ok {
		t.Fatalf("utxos: expected array, got %T", v["utxos"])
	}
	if len(utxosRaw) != 1 {
		t.Fatalf("utxos=%d want 1", len(utxosRaw))
	}
	u, ok := utxosRaw[0].(map[string]any)
	if !ok {
		t.Fatalf("utxos[0]: expected object, got %T", utxosRaw[0])
	}
	prevTxidHex := mustString("utxos[0].txid", u["txid"])
	prevTxidBytes, err := hex.DecodeString(prevTxidHex)
	if err != nil || len(prevTxidBytes) != 32 {
		t.Fatalf("utxo txid=%q invalid: %v", prevTxidHex, err)
	}
	var prevTxid [32]byte
	copy(prevTxid[:], prevTxidBytes)
	covenantDataHex := mustString("utxos[0].covenant_data", u["covenant_data"])
	covenantData, err := hex.DecodeString(covenantDataHex)
	if err != nil {
		t.Fatalf("utxo covenant_data hex: %v", err)
	}
	utxoSet := map[consensus.Outpoint]consensus.UtxoEntry{
		{Txid: prevTxid, Vout: mustU32("utxos[0].vout", u["vout"])}: {
			Value:             uint64(mustU32("utxos[0].value", u["value"])),
			CovenantType:      mustU16("utxos[0].covenant_type", u["covenant_type"]),
			CovenantData:      covenantData,
			CreationHeight:    uint64(mustU32("utxos[0].creation_height", u["creation_height"])),
			CreatedByCoinbase: mustBool("utxos[0].created_by_coinbase", u["created_by_coinbase"]),
		},
	}

	txHex := mustString("tx_hex", v["tx_hex"])
	if txHex == "" {
		t.Fatalf("tx_hex is empty — regenerate via `cd clients/go && go run ./cmd/gen-conformance-fixtures`")
	}
	rawTx, err := hex.DecodeString(txHex)
	if err != nil {
		t.Fatalf("tx_hex decode: %v", err)
	}
	_, txid, _, consumed, err := consensus.ParseTx(rawTx)
	if err != nil {
		t.Fatalf("ParseTx: %v", err)
	}
	if consumed != len(rawTx) {
		t.Fatalf("ParseTx consumed=%d want %d", consumed, len(rawTx))
	}
	parsedTx, _, _, _, err := consensus.ParseTx(rawTx)
	if err != nil {
		t.Fatalf("ParseTx (re): %v", err)
	}

	height := uint64(mustU32("height", v["height"]))
	blockTimestamp := uint64(mustU32("block_timestamp", v["block_timestamp"]))

	// Positive: signature MUST verify under canonical devnet chain_id.
	if _, err := consensus.ApplyNonCoinbaseTxBasic(parsedTx, txid, utxoSet, height, blockTimestamp, devnetChainID); err != nil {
		t.Fatalf("ApplyNonCoinbaseTxBasic(devnet chain_id): %v — artifact is not signed under canonical devnet domain", err)
	}

	// Re-parse the tx bytes (drops cached state from the positive
	// call) before invoking ApplyNonCoinbaseTxBasic with zero chain_id.
	// Proof assertion: ApplyNonCoinbaseTxBasic returns a non-nil
	// error under chainID == [32]byte{}; a nil error would mean the
	// tx_hex validates under both devnet and zero chain_id,
	// contradicting the devnet-domain-bound contract this artifact
	// must satisfy.
	parsedTx2, _, _, _, err := consensus.ParseTx(rawTx)
	if err != nil {
		t.Fatalf("ParseTx (negative): %v", err)
	}
	zeroChainID := [32]byte{}
	if _, err := consensus.ApplyNonCoinbaseTxBasic(parsedTx2, txid, utxoSet, height, blockTimestamp, zeroChainID); err == nil {
		t.Fatalf("ApplyNonCoinbaseTxBasic(zero chain_id) unexpectedly accepted — artifact signature must NOT verify under zero chain_id, otherwise it is not exclusively devnet-domain-bound")
	}
}

// TestGenerator_DeterministicOutputDir proves the core determinism
// contract for #1366: two consecutive runGeneratorCLIWithArgs
// invocations with --output-dir pointing at distinct temp directories
// produce byte-identical fixture output for every generator-owned
// file. Reads source fixtures from the real worktree
// conformance/fixtures/** at the repo's current HEAD and writes
// candidates only into the temp directories.
//
// Proof assertion: walking the two temp dirs file-by-file, every
// regular file pair has equal bytes. If OpenSSL ML-DSA hedged signing
// leaked into the conformance fixture path, signatures would differ
// per run and the byte-equality assertion would fail.
func TestGenerator_DeterministicOutputDir(t *testing.T) {
	skipIfMLDSA87DERUnavailable(t)
	tmpA := t.TempDir()
	tmpB := t.TempDir()

	runGeneratorCLIWithArgs([]string{"-output-dir", tmpA})
	runGeneratorCLIWithArgs([]string{"-output-dir", tmpB})

	// Walk tmpA and verify every file matches the byte content of the
	// corresponding file in tmpB. Also verify every file in tmpB has a
	// counterpart in tmpA (no missing-on-A, missing-on-B drift).
	pathsA := collectGeneratorOutput(t, tmpA)
	pathsB := collectGeneratorOutput(t, tmpB)
	if len(pathsA) == 0 {
		t.Fatalf("tmpA produced no files")
	}
	if len(pathsA) != len(pathsB) {
		t.Fatalf("file count mismatch: tmpA=%d tmpB=%d", len(pathsA), len(pathsB))
	}
	for rel, bytesA := range pathsA {
		bytesB, ok := pathsB[rel]
		if !ok {
			t.Fatalf("%s present in tmpA but missing from tmpB", rel)
		}
		if !bytes.Equal(bytesA, bytesB) {
			t.Fatalf("%s bytes differ between two generator runs (deterministic-mode contract violated)", rel)
		}
	}
}

// TestGenerator_OutputDirContainmentNoCommittedWrite proves that
// --output-dir mode never mutates conformance/fixtures/** in the
// committed worktree. The contract for #1358 (drift gate) depends on
// this: the gate compares candidate bytes to committed bytes, so the
// candidate path must be physically isolated.
//
// Proof assertion: capture full file bytes for a representative set
// of committed generator-owned fixtures, run the generator with
// --output-dir, re-read bytes and compare with bytes.Equal — none
// changed. Bytes-based comparison is robust against filesystems with
// coarse mtime resolution where a write may not advance ModTime;
// the earlier mtime-based assertion would silently pass on such
// runners.
func TestGenerator_OutputDirContainmentNoCommittedWrite(t *testing.T) {
	skipIfMLDSA87DERUnavailable(t)
	tmp := t.TempDir()

	repoRoot, err := repoRootFromGoModule()
	if err != nil {
		t.Fatalf("repoRoot: %v", err)
	}
	committedFixturesRoot := filepath.Join(repoRoot, "conformance", "fixtures")
	committedSamples := []string{
		"CV-UTXO-BASIC.json",
		"CV-MULTISIG.json",
		"CV-VAULT.json",
		"CV-HTLC.json",
		"CV-SUBSIDY.json",
		filepath.Join("devnet", "devnet-vault-create-01.json"),
		filepath.Join("devnet", "devnet-htlc-claim-01.json"),
		filepath.Join("devnet", "devnet-multisig-spend-01.json"),
		filepath.Join("protocol", "canonical_pipeline_v1.json"),
	}
	beforeContents := make(map[string][]byte, len(committedSamples))
	for _, rel := range committedSamples {
		full := filepath.Join(committedFixturesRoot, rel)
		// #nosec G304 -- path is repo-rooted, joined from a static
		// allowlist of committed fixture sample names.
		data, readErr := os.ReadFile(full)
		if readErr != nil {
			t.Fatalf("read %s before generator: %v", rel, readErr)
		}
		beforeContents[rel] = data
	}

	runGeneratorCLIWithArgs([]string{"-output-dir", tmp})

	for _, rel := range committedSamples {
		full := filepath.Join(committedFixturesRoot, rel)
		// #nosec G304 -- same allowlist; second read covers the
		// post-generator containment assertion.
		afterData, readErr := os.ReadFile(full)
		if readErr != nil {
			t.Fatalf("read %s after generator: %v", rel, readErr)
		}
		if !bytes.Equal(afterData, beforeContents[rel]) {
			t.Fatalf("--output-dir mode mutated committed fixture %s (file contents changed) — containment broken", rel)
		}
	}
	// Sanity: candidate fixtures DID land under the temp output dir.
	if got := collectGeneratorOutput(t, tmp); len(got) == 0 {
		t.Fatalf("generator produced no candidate output under --output-dir=%s", tmp)
	}
}

// TestGenerator_CwdIndependence proves that --output-dir produces
// byte-identical results regardless of which directory inside the
// clients/go module the generator is invoked from. The
// cwd-independence claim is bounded by the existing
// repoRootFromGoModule walk-up: cwd MUST be somewhere under
// clients/go so the helper can find clients/go/go.mod by walking up.
//
// Proof assertion: running the generator from one directory in
// clients/go and then again from another directory within that same
// module (for example, clients/go/consensus) produces equal candidate
// bytes for the same absolute --output-dir family. Embedded DER keys
// load from the binary regardless of cwd; deterministic ML-DSA sign
// yields stable signatures; remap of the absolute --output-dir is
// cwd-free.
func TestGenerator_CwdIndependence(t *testing.T) {
	skipIfMLDSA87DERUnavailable(t)
	tmpA := t.TempDir()
	tmpB := t.TempDir()

	originalWd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chdir(originalWd)
	})

	// Run #1: from the existing test cwd (clients/go/cmd/gen-conformance-fixtures).
	runGeneratorCLIWithArgs([]string{"-output-dir", tmpA})

	// Run #2: from a sibling directory inside the same Go module
	// (clients/go). repoRootFromGoModule walks up looking for go.mod;
	// any cwd inside clients/go satisfies the walk regardless of how
	// nested it is. We chdir to the consensus package directory which
	// is a real, stable, sibling-to-cmd subdirectory.
	clientsGoModuleRoot := filepath.Join(originalWd, "..", "..") // clients/go
	siblingCwd := filepath.Join(clientsGoModuleRoot, "consensus")
	if _, err := os.Stat(siblingCwd); err != nil {
		t.Fatalf("sibling cwd %q stat: %v", siblingCwd, err)
	}
	if err := os.Chdir(siblingCwd); err != nil {
		t.Fatalf("chdir to %q: %v", siblingCwd, err)
	}
	runGeneratorCLIWithArgs([]string{"-output-dir", tmpB})

	pathsA := collectGeneratorOutput(t, tmpA)
	pathsB := collectGeneratorOutput(t, tmpB)
	if len(pathsA) == 0 {
		t.Fatalf("tmpA produced no files")
	}
	if len(pathsA) != len(pathsB) {
		t.Fatalf("file count mismatch across cwd: tmpA=%d tmpB=%d", len(pathsA), len(pathsB))
	}
	for rel, bytesA := range pathsA {
		bytesB, ok := pathsB[rel]
		if !ok {
			t.Fatalf("%s present in tmpA but missing from tmpB (run from unrelated cwd)", rel)
		}
		if !bytes.Equal(bytesA, bytesB) {
			t.Fatalf("%s bytes differ across cwd (cwd-independence contract violated)", rel)
		}
	}
}

// TestGenerator_ResolveWriteRootRejectsRelative exercises the
// reject branch for relative --output-dir; the testable variant
// returns an error so the assertion does not require subprocess
// wrapping around fatalf.
func TestGenerator_ResolveWriteRootRejectsRelative(t *testing.T) {
	repoRoot, err := repoRootFromGoModule()
	if err != nil {
		t.Fatalf("repoRoot: %v", err)
	}
	committedFixturesRoot := filepath.Join(repoRoot, "conformance", "fixtures")
	if _, err := resolveWriteRoot("relative/path", committedFixturesRoot); err == nil {
		t.Fatalf("resolveWriteRoot accepted relative path")
	} else if !strings.Contains(err.Error(), "must be absolute") {
		t.Fatalf("resolveWriteRoot relative err=%q, want substring %q", err.Error(), "must be absolute")
	}
}

// TestGenerator_ResolveWriteRootRejectsCommittedRootAlias exercises
// the reject branch for --output-dir that equals the committed root.
func TestGenerator_ResolveWriteRootRejectsCommittedRootAlias(t *testing.T) {
	repoRoot, err := repoRootFromGoModule()
	if err != nil {
		t.Fatalf("repoRoot: %v", err)
	}
	committedFixturesRoot := filepath.Join(repoRoot, "conformance", "fixtures")
	if _, err := resolveWriteRoot(committedFixturesRoot, committedFixturesRoot); err == nil {
		t.Fatalf("resolveWriteRoot accepted committed root alias")
	} else if !strings.Contains(err.Error(), "must not equal the committed fixtures root") &&
		!strings.Contains(err.Error(), "aliases the committed fixtures root") {
		t.Fatalf("resolveWriteRoot alias err=%q, want substring naming committed fixtures root", err.Error())
	}
}

// TestGenerator_ResolveWriteRootRejectsInsideCommittedRoot exercises
// the reject branch for --output-dir that is inside the committed
// root.
func TestGenerator_ResolveWriteRootRejectsInsideCommittedRoot(t *testing.T) {
	repoRoot, err := repoRootFromGoModule()
	if err != nil {
		t.Fatalf("repoRoot: %v", err)
	}
	committedFixturesRoot := filepath.Join(repoRoot, "conformance", "fixtures")
	insidePath := filepath.Join(committedFixturesRoot, "candidate-inside")
	if _, err := resolveWriteRoot(insidePath, committedFixturesRoot); err == nil {
		t.Fatalf("resolveWriteRoot accepted path inside committed root")
	} else if !strings.Contains(err.Error(), "is inside committed fixtures root") {
		t.Fatalf("resolveWriteRoot inside err=%q, want substring %q", err.Error(), "is inside committed fixtures root")
	}
}

// TestGenerator_ResolveWriteRootRejectsSymlinkedAncestor exercises
// the reject branch for --output-dir whose parent chain contains a
// symlink pointing into conformance/fixtures/**, even when the leaf
// component does not exist on disk yet.
//
// Proof assertion: a temp directory contains a symlink "link"
// pointing at the real committed fixtures root. resolveWriteRoot
// called with /tmp/<tmp>/link/newdir (a not-yet-created leaf under
// the symlink) walks up to the existing "link" ancestor, resolves
// it via filepath.EvalSymlinks to the committed fixtures root, and
// re-attaches "newdir" so the containment rule sees the real target
// and rejects.
func TestGenerator_ResolveWriteRootRejectsSymlinkedAncestor(t *testing.T) {
	repoRoot, err := repoRootFromGoModule()
	if err != nil {
		t.Fatalf("repoRoot: %v", err)
	}
	committedFixturesRoot := filepath.Join(repoRoot, "conformance", "fixtures")
	tmp := t.TempDir()
	linkPath := filepath.Join(tmp, "link")
	if err := os.Symlink(committedFixturesRoot, linkPath); err != nil {
		// Skip on platforms where symlink creation is not supported
		// or requires elevated privileges (notably Windows without
		// Developer Mode, which surfaces "A required privilege is
		// not held by the client" / "operation not supported"). The
		// generator logic this test guards is platform-independent;
		// the symlink scenario is only exercisable where the OS
		// allows the test harness to create one.
		msg := err.Error()
		if strings.Contains(msg, "operation not supported") ||
			strings.Contains(msg, "permission denied") ||
			strings.Contains(msg, "A required privilege") ||
			strings.Contains(msg, "not implemented") ||
			strings.Contains(msg, "not permitted") {
			t.Skipf("os.Symlink unsupported in this environment: %v", err)
		}
		t.Fatalf("symlink: %v", err)
	}
	candidate := filepath.Join(linkPath, "newdir")
	if _, err := resolveWriteRoot(candidate, committedFixturesRoot); err == nil {
		t.Fatalf("resolveWriteRoot accepted symlinked-ancestor path %q (resolves into committed root)", candidate)
	} else if !strings.Contains(err.Error(), "is inside committed fixtures root") {
		t.Fatalf("resolveWriteRoot symlink-ancestor err=%q, want substring %q", err.Error(), "is inside committed fixtures root")
	}
}

// TestGenerator_MustResolveWriteRootPositivePaths exercises the
// accept paths for mustResolveWriteRoot — the absolute-cleaned
// pass-through and the empty-string fall-back to the committed root.
//
// The reject paths (relative --output-dir, alias of committed root,
// symlink-resolved alias of committed root) all go through fatalf
// which calls os.Exit and cannot be exercised from the same process
// without subprocess wrapping. Those paths are documented in the
// mustResolveWriteRoot docstring in runtime.go and exercised via
// manual operator smoke; the documented contract is also enforced by
// TestGenerator_OutputDirContainmentNoCommittedWrite, which verifies
// committed fixtures are not mutated when --output-dir is supplied.
func TestGenerator_MustResolveWriteRootPositivePaths(t *testing.T) {
	tmp := t.TempDir()
	repoRoot, err := repoRootFromGoModule()
	if err != nil {
		t.Fatalf("repoRoot: %v", err)
	}
	committedFixturesRoot := filepath.Join(repoRoot, "conformance", "fixtures")
	got := mustResolveWriteRoot(tmp, committedFixturesRoot)
	if got != filepath.Clean(tmp) {
		t.Fatalf("mustResolveWriteRoot(%q)=%q, want %q", tmp, got, filepath.Clean(tmp))
	}
	// Empty string falls back to committed root (default mutating mode).
	if got := mustResolveWriteRoot("", committedFixturesRoot); got != committedFixturesRoot {
		t.Fatalf("mustResolveWriteRoot(\"\")=%q, want %q (default mode)", got, committedFixturesRoot)
	}
}

// collectGeneratorOutput walks root and returns a map keyed by the
// path RELATIVE TO root, with file bytes as values. Used by
// determinism / cwd-independence assertions to compare two output
// trees byte-for-byte.
func collectGeneratorOutput(t *testing.T, root string) map[string][]byte {
	t.Helper()
	out := make(map[string][]byte)
	walkErr := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		// #nosec G304 -- path comes from filepath.Walk under test-owned root.
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		out[rel] = raw
		return nil
	})
	if walkErr != nil {
		t.Fatalf("walk %s: %v", root, walkErr)
	}
	return out
}

// skipIfMLDSA87DERUnavailable probes whether the runtime OpenSSL
// build can decode the embedded ML-DSA-87 PKCS#8 DER format used by
// the conformance fixture generator. On builds where the ML-DSA
// provider is missing or the OID decoder is not registered (observed
// on OpenSSL 3.0.x), `consensus.NewMLDSA87KeypairFromDER` returns an
// error containing `unsupported` / `DECODER`; this helper turns that
// failure mode into a `t.Skipf` so the test suite stays clean across
// supported toolchains. Mirrors the package-wide `mustMLDSA87Keypair`
// skip convention used by `clients/go/consensus` capability-dependent
// tests.
func skipIfMLDSA87DERUnavailable(t *testing.T) {
	t.Helper()
	der, err := embeddedTestKeysFS.ReadFile(filepath.ToSlash(filepath.Join("testdata", "keys", "owner.der")))
	if err != nil {
		t.Fatalf("embedded testdata/keys/owner.der missing: %v", err)
	}
	kp, err := consensus.NewMLDSA87KeypairFromDER(der)
	if err == nil {
		kp.Close()
		return
	}
	msg := err.Error()
	if strings.Contains(msg, "unsupported") || strings.Contains(msg, "DECODER") {
		t.Skipf("ML-DSA-87 DER decoder unavailable in this OpenSSL build (OpenSSL ≥3.5 with ML-DSA provider required): %v", err)
	}
	t.Fatalf("NewMLDSA87KeypairFromDER (probe) unexpected error: %v", err)
}

// TestCanonicalPipelineCoverageReceiptIsCompleteAndClosed is the RUB-922
// coverage receipt assertion: every enumerated class (the closed taxonomy plus
// every named observable, accepted, rejected and hostile bullet of the
// contract) maps to at least one row, and every row stays inside the closed
// taxonomy and class set. A generator that silently dropped
// ORPHAN_ALREADY_RETAINED or TERMINAL_LOCAL_INVARIANT would pass the drift and
// policy gates; it fails here.
func TestCanonicalPipelineCoverageReceiptIsCompleteAndClosed(t *testing.T) {
	rows := canonicalPipelineRows()
	if len(rows) != 62 {
		t.Fatalf("canonical pipeline corpus has %d rows, want the frozen 62 (bump deliberately with a corpus revision)", len(rows))
	}
	// canonicalPipelineCoverage exits on a class with zero rows and otherwise
	// returns exactly one entry per enumerated class, so this count guard fires
	// only on a duplicate entry in canonicalPipelineClasses itself.
	if receipt := canonicalPipelineCoverage(rows); len(receipt) != len(canonicalPipelineClasses) {
		t.Fatalf("coverage receipt has %d classes, want %d", len(receipt), len(canonicalPipelineClasses))
	}
	mustValidateCanonicalPipelineRows(rows)
}

// TestCanonicalPipelinePendingOwnerRowsAreFrozen pins the exact `pending_owner`
// map (the observation rows among them are the RUB-926 exclusions). Adding an
// exclusion silently would hide a real Go/Rust divergence behind a pending owner.
func TestCanonicalPipelinePendingOwnerRowsAreFrozen(t *testing.T) {
	want := map[string]string{
		"C01-RELAY-STORED-001":           pendingOwnerRUB1195,
		"C01-RELAY-ACCEPTED-001":         pendingOwnerRUB1195,
		"C01-RES-IDENTITIES-PENDING-001": pendingOwnerRUB893,
		"C01-WIRE-OVERFLOW-001":          pendingOwnerRUB893,
		"C01-BUSY-001":                   pendingOwnerRUB910,
		"C01-BUDGET-RACE-001":            pendingOwnerRUB893,
		"C01-INVENTORY-RECLAIMED-001":    pendingOwnerRUB910,
		"C01-ORPH-DUP-001":               pendingOwnerRUB910,
		"C01-ORPH-OVERSIZE-001":          pendingOwnerRUB910,
		"C01-ORPH-SOURCE51-001":          pendingOwnerRUB910,
	}
	got := make(map[string]string)
	for _, row := range canonicalPipelineRows() {
		if row.PendingOwner != "" {
			got[row.ID] = row.PendingOwner
		}
	}
	if !maps.Equal(got, want) {
		t.Fatalf("pending-owner rows = %v, want %v", got, want)
	}
}

func TestCanonicalPipelineObservationDetailNeverCarriesEffectKeys(t *testing.T) {
	rows := canonicalPipelineRows()
	effectKeys := make(map[string]bool)
	for _, row := range rows {
		for k := range row.Effects {
			effectKeys[k] = true
		}
	}
	for _, row := range rows {
		for _, k := range slices.Sorted(maps.Keys(row.Detail)) {
			if row.Kind == "observation" && effectKeys[k] {
				t.Errorf("%s: detail carries compared effect key %q", row.ID, k)
			}
		}
	}
}

// TestCanonicalPipelineCorpusIsByteDeterministic proves the corpus writer is
// reproducible: two writes into different directories are byte-identical and
// never carry the authoring-only covers field.
func TestCanonicalPipelineCorpusIsByteDeterministic(t *testing.T) {
	first := filepath.Join(t.TempDir(), "canonical_pipeline_v1.json")
	second := filepath.Join(t.TempDir(), "canonical_pipeline_v1.json")
	mustWriteCanonicalPipelineCorpus(first)
	mustWriteCanonicalPipelineCorpus(second)
	a, err := os.ReadFile(first)
	if err != nil {
		t.Fatalf("read first: %v", err)
	}
	b, err := os.ReadFile(second)
	if err != nil {
		t.Fatalf("read second: %v", err)
	}
	if !bytes.Equal(a, b) {
		t.Fatal("canonical pipeline corpus is not byte-deterministic across runs")
	}
	if bytes.Contains(a, []byte(`"covers"`)) {
		t.Fatal("emitted corpus leaked the authoring-only covers field")
	}
}

func TestCanonicalPipelineResultPatternIsClosed(t *testing.T) {
	want := map[string]bool{"ACCEPTED(extra)": false, "KNOWN_BLOCK_NOOP(OTHER)": false, "TERMINAL_PERSISTENCE": false, "LOCAL_RESOURCE_UNAVAILABLE(bogus)": false, "CONSENSUS_INVALID()": false, "bogus": false, "ACCEPTED\n": false, "ACCEPTED": true, "KNOWN_BLOCK_NOOP(CANONICAL)": true}
	for s, ok := range want {
		if got := canonicalPipelineResultRE.MatchString(s); got != ok {
			t.Errorf("MatchString(%q) = %v, want %v", s, got, ok)
		}
	}
}

// TestCanonicalPipelineValidatorFailsClosed re-execs the test binary so every
// generator fatalf path (each calls os.Exit) is observable as a child exit code
// carrying its own message, mirroring cmd/formal-trace.TestMainExitCodeIs2OnError.
// The cases below cover all eight canonical-pipeline fatalf branches; bad_prefix
// and duplicate_id share one message and are both exercised.
func TestCanonicalPipelineValidatorFailsClosed(t *testing.T) {
	if c := os.Getenv("CP_NEGATIVE_CASE"); c != "" {
		rows := canonicalPipelineRows()
		if c == "zero_class" {
			const drop = "accepted:lazy_memoized_provider" // sole row: C01-PROVIDER-001
			canonicalPipelineCoverage(slices.DeleteFunc(rows, func(r cpRow) bool { return slices.Contains(r.Covers, drop) }))
			return
		}
		obs := slices.IndexFunc(rows, func(r cpRow) bool { return r.Kind == "observation" }) // rows[0] is authority: never Result- or CommitTruth-checked
		switch c {
		case "duplicate_id":
			rows = append(rows, rows[0])
		case "bad_prefix":
			rows[0].ID = "X01-BAD"
		case "no_covers":
			rows[0].Covers = nil
		case "unknown_class":
			rows[0].Covers = []string{"bogus:class"}
		case "duplicate_cover":
			rows[0].Covers = append(rows[0].Covers, rows[0].Covers[0])
		case "unknown_kind":
			rows[0].Kind = "conjecture"
		case "bad_result":
			rows[obs].Result = "ACCEPTED(extra)"
		case "unknown_truth":
			rows[obs].CommitTruth = "MAYBE"
		}
		mustValidateCanonicalPipelineRows(rows)
		return
	}
	for _, c := range []struct{ name, want string }{
		{"zero_class", "maps to zero rows"},
		{"duplicate_id", "must start with C01- and be unique"},
		{"bad_prefix", "must start with C01- and be unique"},
		{"no_covers", "covers no enumerated class"},
		{"unknown_class", "covers unknown class"},
		{"duplicate_cover", "twice"},
		{"unknown_kind", "has unknown kind"},
		{"bad_result", "outside the closed taxonomy"},
		{"unknown_truth", "commit truth"},
	} {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=TestCanonicalPipelineValidatorFailsClosed") //nolint:gosec // re-exec of the test binary with fixed args
		cmd.Env = append(os.Environ(), "CP_NEGATIVE_CASE="+c.name)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Run(); err == nil {
			t.Fatalf("case %s: expected non-zero exit, stderr=%s", c.name, stderr.String())
		} else if got := stderr.String(); !strings.Contains(got, "fatal: canonical pipeline: ") || !strings.Contains(got, c.want) {
			t.Fatalf("case %s: stderr = %q, want a canonical-pipeline fatal containing %q", c.name, got, c.want)
		}
	}
}

// TestCanonicalPipelineV2ParentPairIsByteFrozen makes the RUB-1207 "the R1 pair
// is a byte-frozen read-only parent" clause executable: the pins the v2 _meta
// publishes are recomputed from the committed files, so any byte change to
// either parent fails here rather than silently re-parenting the revision.
func TestCanonicalPipelineV2ParentPairIsByteFrozen(t *testing.T) {
	repoRoot, err := repoRootFromGoModule()
	if err != nil {
		t.Fatalf("repoRoot: %v", err)
	}
	for _, c := range []struct{ rel, want string }{
		{"conformance/fixtures/protocol/canonical_pipeline_v1.json", cp2ParentArtifactSHA},
		{"conformance/schemas/cv-canonical-pipeline-v1.json", cp2ParentSchemaSHA},
	} {
		raw, readErr := os.ReadFile(filepath.Join(repoRoot, c.rel))
		if readErr != nil {
			t.Fatalf("read %s: %v", c.rel, readErr)
		}
		if got := fmt.Sprintf("%x", sha256.Sum256(raw)); got != c.want {
			t.Fatalf("%s sha256 = %s, want the frozen parent pin %s", c.rel, got, c.want)
		}
	}
}

// TestCanonicalPipelineV2RegistryIsFrozen pins the C01-R2 identity map: the 62
// inherited (row_id, kind) pairs must equal the byte-frozen v1 corpus exactly
// and the 17 R2 rows must equal the closure-authorized constant list. A rename,
// removal, kind change or unauthorized addition on either side fails here, as
// does a collision that would silently shrink the merged map.
func TestCanonicalPipelineV2RegistryIsFrozen(t *testing.T) {
	registry := cp2RowRegistry()
	want := make(map[string]string, cp2RegistrySize)
	for _, row := range canonicalPipelineRows() {
		want[row.ID] = row.Kind
	}
	if len(want) != cp2RegistrySize-len(cp2NewRows) {
		t.Fatalf("inherited corpus has %d identities, want 62", len(want))
	}
	maps.Copy(want, cp2NewRows)
	if !maps.Equal(registry, want) {
		t.Fatal("row registry is not the inherited v1 identities plus the closure-authorized R2 rows")
	}
}

// TestCanonicalPipelineV2CommitTruthRelationIsExact checks the spec 6.4.1
// relation against the 62 merged R1 rows themselves, not against a restatement
// of the table: every observation row's (result, commit_truth) pair must be the
// one cp2CommitTruthFor derives, and the relation must be total on the closed
// taxonomy.
func TestCanonicalPipelineV2CommitTruthRelationIsExact(t *testing.T) {
	for _, row := range canonicalPipelineRows() {
		if row.Kind != "observation" {
			continue
		}
		truth, ok := cp2CommitTruthFor(row.Result)
		if !ok {
			t.Errorf("%s: result %q is unmapped by the 6.4.1 relation", row.ID, row.Result)
		} else if truth != row.CommitTruth {
			t.Errorf("%s: relation maps %q to %s, but the merged R1 row states %s", row.ID, row.Result, truth, row.CommitTruth)
		}
	}
	if _, ok := cp2CommitTruthFor("ACCEPTED(extra)"); ok {
		t.Error("a malformed result must not resolve to a commit truth")
	}
}

func cp2Ptr[T any](v T) *T { return &v }

func cp2ValidInput(pointer, tag string, value any) cp2Input {
	return cp2Input{Pointer: pointer, Type: tag, ValueOrAlias: value, Provenance: "witness_fixture", ProductionSetupSink: "sink", ConsumptionProofOwner: "RUB-923"}
}

const cp2CaseAlias, cp2CaseSchedAlias = "R1208_DIRECT_001_MAIN_B1", "R1208_DIRECT_001_MAIN_SCHED"

// cp2ValidCase is the known-valid control every RUB-1207 negative mutates in
// exactly one dimension.
func cp2ValidCase() cp2Case {
	return cp2Case{CaseID: "MAIN", Input: []cp2Input{cp2ValidInput("/input/stimulus_block", "alias", cp2CaseAlias)}, Expected: cp2Expected{
		Result: cp2Ptr("ACCEPTED"), CommitTruth: "NEW",
		RPC: cp2RPC{
			Class: "MINED_200_COMMITTED", HTTP: cp2Ptr(200), CommitState: cp2Ptr("committed"),
			Mined: "true", SuccessIdentity: "present", Phase: "result_selecting_mined_candidate",
		},
	}}
}

// TestCanonicalPipelineV2ValidatorFailsClosed drives the RUB-1207 mutation set:
// row-id substitution, kind change, a wrong result/truth relation, malformed RPC
// shape and a machine token carrying whitespace. Each case changes exactly one
// dimension of the control and asserts the specific reason.
func TestCanonicalPipelineV2ValidatorFailsClosed(t *testing.T) {
	registry := cp2RowRegistry()
	if err := cp2ValidateRows([]cp2Row{{RowID: "C01-DIRECT-001", Kind: "observation", Cases: []cp2Case{cp2ValidCase()}}}, registry); err != nil {
		t.Fatalf("control row must validate: %v", err)
	}
	dup := cp2Row{RowID: "C01-DIRECT-001", Kind: "observation", Cases: []cp2Case{cp2ValidCase()}}
	if err := cp2ValidateRows([]cp2Row{dup, dup}, registry); err == nil || !strings.Contains(err.Error(), "duplicate row id") {
		t.Errorf("two rows sharing an id: error = %v, want a duplicate row id rejection", err)
	}
	mutate := map[string]func(*cp2Row){
		"row id substitution":  func(r *cp2Row) { r.RowID = "C01-DIRECT-002" },
		"kind change":          func(r *cp2Row) { r.Kind = "authority" },
		"wrong result truth":   func(r *cp2Row) { r.Cases[0].Expected.CommitTruth = "OLD" },
		"result off taxonomy":  func(r *cp2Row) { r.Cases[0].Expected.Result = cp2Ptr("ACCEPTED(extra)") },
		"unknown commit truth": func(r *cp2Row) { r.Cases[0].Expected.CommitTruth = "MAYBE" },
		"rpc class":            func(r *cp2Row) { r.Cases[0].Expected.RPC.Class = "MINED_201_COMMITTED" },
		"rpc mined":            func(r *cp2Row) { r.Cases[0].Expected.RPC.Mined = "yes" },
		"rpc http":             func(r *cp2Row) { r.Cases[0].Expected.RPC.HTTP = cp2Ptr(418) },
		"rpc commit state":     func(r *cp2Row) { r.Cases[0].Expected.RPC.CommitState = cp2Ptr("maybe_committed") },
		"rpc error class":      func(r *cp2Row) { r.Cases[0].Expected.RPC.ErrorClass = cp2Ptr("LOCAL BUSY") },
		"token whitespace":     func(r *cp2Row) { r.Cases[0].CaseID = "MAIN CASE" },
		"class tuple":          func(r *cp2Row) { r.Cases[0].Expected.RPC.HTTP = cp2Ptr(503) },
		"classified wire":      func(r *cp2Row) { r.Cases[0].Expected.WireDisposition = cp2Ptr("CHECKSUM_REJECT") },
		"reached flag true": func(r *cp2Row) {
			e := &r.Cases[0].Expected
			e.Result, e.PipelineReached, e.WireDisposition = nil, cp2Ptr(true), cp2Ptr("CHECKSUM_REJECT")
		},
		"both dispositions": func(r *cp2Row) {
			e := &r.Cases[0].Expected
			e.Result, e.PipelineReached, e.WireDisposition, e.RecoveryOutcome = nil, cp2Ptr(false), cp2Ptr("CHECKSUM_REJECT"), cp2Ptr("fail_closed_no_exposure")
		},
		"neither disposition": func(r *cp2Row) { e := &r.Cases[0].Expected; e.Result, e.PipelineReached = nil, cp2Ptr(false) },
		"wire truth": func(r *cp2Row) {
			e := &r.Cases[0].Expected
			e.Result, e.PipelineReached, e.WireDisposition, e.RPC.Class = nil, cp2Ptr(false), cp2Ptr("CHECKSUM_REJECT"), "NOT_REACHED"
		},
		"empty input": func(r *cp2Row) { r.Cases[0].Input = nil },
		"array tag scalar": func(r *cp2Row) {
			r.Cases[0].Input = []cp2Input{cp2ValidInput("/input/a", "array<u64>", "1")}
		},
		"no cases":             func(r *cp2Row) { r.Cases = nil },
		"authority with cases": func(r *cp2Row) { r.RowID, r.Kind = "C01-PATHS-001", "authority" },
		"surplus error class":  func(r *cp2Row) { r.Cases[0].Expected.RPC.ErrorClass = cp2Ptr("LOCAL_BUSY") },
		"null result class": func(r *cp2Row) {
			e := &r.Cases[0].Expected
			e.Result, e.PipelineReached, e.WireDisposition = nil, cp2Ptr(false), cp2Ptr("CHECKSUM_REJECT")
		},
		"zero width sink": func(r *cp2Row) {
			in := cp2ValidInput("/input/a", "token", "T")
			in.ProductionSetupSink = "\uFEFF"
			r.Cases[0].Input = []cp2Input{in}
		},
		"u64 two to the 64": func(r *cp2Row) { r.Cases[0].Input = []cp2Input{cp2ValidInput("/input/a", "u64", math.Exp2(64))} },
		"u16 over bound":    func(r *cp2Row) { r.Cases[0].Input = []cp2Input{cp2ValidInput("/input/a", "u16", 65536)} },
		"schedule prose":    func(r *cp2Row) { r.Cases[0].ScheduleID = cp2Ptr("two arm schedule") },
		"pointer grammar":   func(r *cp2Row) { r.Cases[0].Input = []cp2Input{cp2ValidInput("/Input/B", "token", "T")} },
		"u64 not a number":  func(r *cp2Row) { r.Cases[0].Input = []cp2Input{cp2ValidInput("/input/a", "u64", "abc")} },
		"u64 negative":      func(r *cp2Row) { r.Cases[0].Input = []cp2Input{cp2ValidInput("/input/a", "u64", -1)} },
		"bool not a bool":   func(r *cp2Row) { r.Cases[0].Input = []cp2Input{cp2ValidInput("/input/a", "bool", "yes")} },
		"bytes32 uppercase": func(r *cp2Row) {
			r.Cases[0].Input = []cp2Input{cp2ValidInput("/input/a", "bytes32_hex", strings.Repeat("0A", 32))}
		},
		"token with a space": func(r *cp2Row) { r.Cases[0].Input = []cp2Input{cp2ValidInput("/input/a", "token", "a b")} },
		"inline object":      func(r *cp2Row) { r.Cases[0].Input = []cp2Input{cp2ValidInput("/input/a", "object", cpMap{"h": 1})} },
		"blank sink": func(r *cp2Row) {
			in := cp2ValidInput("/input/a", "token", "T")
			in.ProductionSetupSink = "  "
			r.Cases[0].Input = []cp2Input{in}
		},
		"owner grammar": func(r *cp2Row) {
			in := cp2ValidInput("/input/a", "token", "T")
			in.ConsumptionProofOwner = "RUB-0"
			r.Cases[0].Input = []cp2Input{in}
		},
		"not reached bounds": func(r *cp2Row) { e := &r.Cases[0].Expected.RPC; e.Class, e.Phase = "NOT_REACHED", "not_reached" },
		"wire domain": func(r *cp2Row) {
			e := &r.Cases[0].Expected
			e.Result, e.PipelineReached, e.WireDisposition, e.RPC.Class = nil, cp2Ptr(false), cp2Ptr("FRAME_BOGUS"), "NOT_REACHED"
		},
		"duplicate pointer": func(r *cp2Row) {
			p := cp2Input{Pointer: "/input/b", Type: "token", ValueOrAlias: "T", Provenance: "witness_fixture", ProductionSetupSink: "sink", ConsumptionProofOwner: "RUB-923"}
			r.Cases[0].Input = []cp2Input{p, p}
		},
		"duplicate case id":    func(r *cp2Row) { r.Cases = append(r.Cases, r.Cases[0]) },
		"missing reached flag": func(r *cp2Row) { r.Cases[0].Expected.Result = nil },
		"surplus reached flag": func(r *cp2Row) { r.Cases[0].Expected.PipelineReached = cp2Ptr(false) },
	}
	want := map[string]string{
		"row id substitution": "is not a frozen registry pair", "kind change": "is not a frozen registry pair",
		"wrong result truth": "requires commit truth NEW", "result off taxonomy": "outside the closed taxonomy",
		"unknown commit truth": "commit truth \"MAYBE\" is unknown", "rpc class": "rpc_projection.class",
		"rpc mined": "rpc_projection.mined", "rpc http": "rpc_projection.http",
		"rpc commit state": "rpc_projection.commit_state", "rpc error class": "neither a taxonomy token",
		"token whitespace": "is not a machine token", "class tuple": "requires [result_selecting_mined_candidate 200",
		"wire truth": "wire_disposition requires commit truth OLD", "classified wire": "set only when result is null",
		"reached flag true": "requires pipeline_reached false", "both dispositions": "exactly one of", "neither disposition": "exactly one of", "duplicate pointer": "duplicate input pointer /input/b",
		"schedule prose": "is not an alias", "empty input": "carries no input stimulus", "array tag scalar": "is not a array<u64> literal", "no cases": "contradicts the kind exclusions", "authority with cases": "contradicts the kind exclusions", "surplus error class": "requires [result_selecting_mined_candidate 200", "u64 two to the 64": "is not a u64 literal", "u16 over bound": "is not a u16 literal", "pointer grammar": "input pointer \"/Input/B\" is malformed", "blank sink": "blank production setup sink", "zero width sink": "blank production setup sink",
		"owner grammar": "malformed consumption owner", "null result class": "unreached or startup RPC class", "u64 not a number": "is not a u64 literal", "u64 negative": "is not a u64 literal",
		"bool not a bool": "is not a bool literal", "bytes32 uppercase": "is not a bytes32_hex literal", "token with a space": "is not a token literal",
		"inline object": "is not a object literal", "not reached bounds": "exceeds its bounds", "wire domain": "is outside its closed domain", "duplicate case id": "duplicate case id",
		"missing reached flag": "null result requires pipeline_reached",
		"surplus reached flag": "set only when result is null",
	}
	for name, apply := range mutate {
		reason, named := want[name]
		if !named {
			t.Fatalf("mutation %q has no expected reason: a table entry without one asserts nothing", name)
		}
		row := cp2Row{RowID: "C01-DIRECT-001", Kind: "observation", Cases: []cp2Case{cp2ValidCase()}}
		apply(&row)
		err := cp2ValidateRows([]cp2Row{row}, registry)
		if err == nil {
			t.Errorf("%s: expected a fail-closed rejection", name)
		} else if !strings.Contains(err.Error(), reason) {
			t.Errorf("%s: error = %q, want it to name %q", name, err, reason)
		}
	}
}

// TestCanonicalPipelineV2ValidatorAcceptsTheStatedShapes covers the success side
// of the rules whose failure rows the table above pins.
func TestCanonicalPipelineV2ValidatorAcceptsTheStatedShapes(t *testing.T) {
	registry := cp2RowRegistry()
	short := cp2RowRegistry()
	delete(short, "C01-DIRECT-001")
	if err := cp2ValidateRows(nil, short); err == nil || !strings.Contains(err.Error(), "want the frozen 79") {
		t.Errorf("78-entry registry: error = %v, want the frozen-size rejection", err)
	}
	for name, mutate := range map[string]func(*cp2Row){
		"unreached wire case": func(r *cp2Row) {
			e := &r.Cases[0].Expected
			e.Result, e.PipelineReached, e.WireDisposition, e.CommitTruth = nil, cp2Ptr(false), cp2Ptr("CHECKSUM_REJECT"), "OLD"
			e.RPC = cp2RPC{Class: "NOT_REACHED", Mined: "not_applicable", SuccessIdentity: "not_applicable", Phase: "not_reached"}
		},
		"pinned class carrying an error class": func(r *cp2Row) {
			e := &r.Cases[0].Expected
			e.Result, e.CommitTruth = cp2Ptr("LOCAL_BUSY"), "OLD"
			e.RPC = cp2RPC{
				Class: "MINED_503_NOT_COMMITTED", HTTP: cp2Ptr(503), CommitState: cp2Ptr("not_committed"), Mined: "false",
				SuccessIdentity: "absent", ErrorClass: cp2Ptr("LOCAL_BUSY"), Phase: "result_selecting_mined_candidate",
			}
		},
	} {
		row := cp2Row{RowID: "C01-DIRECT-001", Kind: "observation", Cases: []cp2Case{cp2ValidCase()}}
		mutate(&row)
		if err := cp2ValidateRows([]cp2Row{row}, registry); err != nil {
			t.Errorf("%s must validate: %v", name, err)
		}
	}
}

// TestCanonicalPipelineV2AliasesResolveInFixtures verifies that input aliases exist and resolve to their declared fixture type.
func TestCanonicalPipelineV2AliasesResolveInFixtures(t *testing.T) {
	c := cp2ValidCase()
	c.Input = []cp2Input{{
		Pointer: "/input/stimulus_block", Type: "alias", ValueOrAlias: cp2CaseAlias,
		Provenance: "normative_boundary", ProductionSetupSink: "node.Miner.MineOne", ConsumptionProofOwner: "RUB-923",
	}}
	rows := []cp2Row{{RowID: "C01-DIRECT-001", Kind: "observation", Cases: []cp2Case{c}}}
	block := map[string]cp2Fixture{cp2CaseAlias: {Type: "object", Value: cpMap{"height": 1}}}
	err := cp2ValidateAliases(rows, map[string]cp2Fixture{}, map[string]bool{})
	if err == nil || !strings.Contains(err.Error(), `alias "`+cp2CaseAlias+`"`) {
		t.Fatalf("empty catalog: error = %v, want a rejection naming alias %s", err, cp2CaseAlias)
	}
	if err := cp2ValidateAliases(rows, block, map[string]bool{}); err != nil {
		t.Fatalf("catalog carrying %s must validate: %v", cp2CaseAlias, err)
	}
	// An alias array marshals to a schema-valid array in either Go shape.
	for _, arr := range []any{[]any{cp2CaseAlias}, []string{cp2CaseAlias}} {
		rows[0].Cases[0].Input[0] = cp2Input{Pointer: "/input/prestate", Type: "array<alias>", ValueOrAlias: arr}
		if err := cp2ValidateAliases(rows, map[string]cp2Fixture{}, map[string]bool{}); err == nil || !strings.Contains(err.Error(), `alias "`+cp2CaseAlias+`"`) {
			t.Fatalf("array alias %T: error = %v, want a rejection naming %s", arr, err, cp2CaseAlias)
		}
	}
	rows[0].Cases[0].Input[0] = c.Input[0]
	for name, broken := range map[string]map[string]cp2Fixture{
		"fixture type alias":    {"B1": {Type: "alias", Value: "B2"}},
		"fixture u64 value":     {"B1": {Type: "u64", Value: "abc"}},
		"fixture key case":      {"b1": {Type: "u64", Value: 1}},
		"fixture prose leaf":    {"B1": {Type: "object", Value: cpMap{"note": "a b"}}},
		"fixture object key":    {"B1": {Type: "object", Value: cpMap{"Key": 1}}},
		"fixture empty obj":     {"B1": {Type: "object", Value: cpMap{}}},
		"fixture retired key":   {"B1": {Type: "object", Value: cpMap{"scenario": "X"}}},
		"fixture leaf over u64": {"B1": {Type: "object", Value: cpMap{"height": json.Number("18446744073709551616")}}},
	} {
		if err := cp2ValidateFixtures(broken); err == nil {
			t.Errorf("%s: expected a fail-closed rejection", name)
		}
	}
	// A pointer tagged u64 may not resolve to an object fixture.
	rows[0].Cases[0].Input[0].Type = "u64"
	if err := cp2ValidateAliases(rows, block, map[string]bool{}); err == nil || !strings.Contains(err.Error(), "is a object fixture, want u64") {
		t.Fatalf("type mismatch: error = %v, want the fixture type named", err)
	}
	// A token tag carries a machine token, never a catalog alias.
	rows[0].Cases[0].Input[0].Type, rows[0].Cases[0].Input[0].ValueOrAlias = "token", "ABSENT"
	if err := cp2ValidateAliases(rows, map[string]cp2Fixture{}, map[string]bool{}); err != nil {
		t.Fatalf("token input must not demand a fixture: %v", err)
	}
	for name, catalog := range map[string]map[string]cp2Fixture{
		"nested object":   {"B1": {Type: "object", Value: cpMap{"plan": cpMap{"rows": []any{1, "B_TWO"}}, "fenced": true}}},
		"object array":    {"B1": {Type: "array<object>", Value: []any{cpMap{"height": 1}}}},
		"u64 at two ^ 53": {"B1": {Type: "u64", Value: math.Exp2(53)}},
		"leaf at u64 max": {"B1": {Type: "object", Value: cpMap{"height": json.Number("18446744073709551615")}}},
	} {
		if err := cp2ValidateFixtures(catalog); err != nil {
			t.Errorf("%s must validate: %v", name, err)
		}
	}
}

// cp2SchemaOf loads the committed v2 schema as a generic JSON image.
func cp2SchemaOf(t *testing.T) map[string]any {
	t.Helper()
	repoRoot, err := repoRootFromGoModule()
	if err != nil {
		t.Fatalf("repoRoot: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(repoRoot, cp2SchemaRel))
	if err != nil {
		t.Fatalf("read schema: %v", err)
	}
	var schema map[string]any
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatalf("parse schema: %v", err)
	}
	return schema
}

// TestCanonicalPipelineV2GoSchemaParity pins every closed list the generator
// keeps against the committed schema: one vocabulary, two copies, no drift.
func TestCanonicalPipelineV2GoSchemaParity(t *testing.T) {
	schema := cp2SchemaOf(t)
	list := func(path ...string) []string {
		node := any(schema)
		for _, key := range path {
			node = node.(map[string]any)[key]
		}
		out := []string{}
		for _, v := range node.([]any) {
			if v != nil { // http carries an explicit null the Go list does not
				out = append(out, fmt.Sprint(v))
			}
		}
		return out
	}
	rpc := []string{"$defs", "rpcProjection", "properties"}
	httpValues := []string{}
	for _, v := range cp2HTTPValues {
		httpValues = append(httpValues, strconv.Itoa(v))
	}
	for name, pair := range map[string][2][]string{
		"class":             {cp2RPCClasses, list(append(rpc, "class", "enum")...)},
		"mined":             {cp2MinedValues, list(append(rpc, "mined", "enum")...)},
		"success_identity":  {cp2SuccessIdentityValues, list(append(rpc, "success_identity", "enum")...)},
		"commit_state":      {cp2CommitStateValues, list(append(rpc, "commit_state", "enum")...)},
		"phase":             {cp2PhaseValues, list(append(rpc, "phase", "enum")...)},
		"http":              {httpValues, list(append(rpc, "http", "enum")...)},
		"inputType":         {cp2InputTypes, list("$defs", "inputType", "enum")},
		"provenance":        {cp2Provenances, list("$defs", "inputPointer", "properties", "provenance", "enum")},
		"wire_disposition":  {cp2WireDispositionValues, list("properties", "wire_disposition_values", "const")},
		"recovery_outcome":  {cp2RecoveryOutcomeValues, list("properties", "recovery_outcome_values", "const")},
		"expected wire":     {cp2WireDispositionValues, list("$defs", "expected", "properties", "wire_disposition", "enum")},
		"expected recovery": {cp2RecoveryOutcomeValues, list("$defs", "expected", "properties", "recovery_outcome", "enum")},
	} {
		if got, want := slices.Sorted(slices.Values(pair[0])), slices.Sorted(slices.Values(pair[1])); !slices.Equal(got, want) {
			t.Errorf("%s: generator %v, schema %v", name, got, want)
		}
	}
	registry := map[string]string{}
	for id, kind := range schema["properties"].(map[string]any)["row_registry"].(map[string]any)["const"].(map[string]any) {
		registry[id] = fmt.Sprint(kind)
	}
	if !maps.Equal(registry, cp2RowRegistry()) {
		t.Error("row_registry const and the generator registry disagree")
	}
}

// TestCanonicalPipelineV2GrammarParity pins the regexp sources the generator
// keeps against the schema patterns they mirror.
func TestCanonicalPipelineV2GrammarParity(t *testing.T) {
	schema := cp2SchemaOf(t)
	str := func(path ...string) string {
		node := any(schema)
		for _, key := range path {
			node = node.(map[string]any)[key]
		}
		return node.(string)
	}
	defs := []string{"$defs"}
	for name, pair := range map[string][2]string{
		"machineToken": {cp2TokenRE.String(), str(append(defs, "machineToken", "pattern")...)},
		"snakeToken":   {cp2SnakeRE.String(), str(append(defs, "snakeToken", "pattern")...)},
		"alias":        {cp2UpperTokenRE.String(), str(append(defs, "alias", "pattern")...)},
		"resolvedKey":  {cp2ResolvedKeyRE.String(), str(append(defs, "resolvedKey", "pattern")...)},
		"case_id":      {cp2UpperTokenRE.String(), str(append(defs, "case", "properties", "case_id", "pattern")...)},
		"issueId":      {cp2IssueRE.String(), str(append(defs, "issueId", "pattern")...)},
		"bytesLit":     {cp2BytesRE.String(), str(append(defs, "bytesLit", "pattern")...)},
		"bytes32Lit":   {cp2HexRE.String(), str(append(defs, "bytes32Lit", "pattern")...)},
		"resultToken":  {canonicalPipelineResultRE.String(), str(append(defs, "resultToken", "pattern")...)},
		"pointer":      {cp2PointerRE.String(), str(append(defs, "inputPointer", "properties", "pointer", "pattern")...)},
	} {
		if pair[0] != pair[1] {
			t.Errorf("%s grammar: generator %q, schema %q", name, pair[0], pair[1])
		}
	}
	// $defs/rowId has no generator twin on purpose: a row id must be a key of the
	// frozen registry, which is strictly stronger than matching its grammar.
}

// TestCanonicalPipelineV2RelationParity derives the two relation tables from the
// schema arms and compares them to the generator's copies, so neither side can
// drift alone.
func TestCanonicalPipelineV2RelationParity(t *testing.T) {
	arms, ok := cp2SchemaOf(t)["$defs"].(map[string]any)["rpcProjection"].(map[string]any)["allOf"].([]any)
	if !ok {
		t.Fatal("rpcProjection carries no arms")
	}
	for _, arm := range arms {
		cond := arm.(map[string]any)["if"].(map[string]any)["properties"].(map[string]any)["class"].(map[string]any)
		then := arm.(map[string]any)["then"].(map[string]any)["properties"].(map[string]any)
		want, pinned := cp2ClassTuple[cond["const"].(string)]
		if !pinned {
			continue // NOT_REACHED is bounded, not pinned; its bounds are checked below
		}
		got := [6]string{
			cp2ConstOf(then, "phase"), cp2ConstOf(then, "http"), cp2ConstOf(then, "commit_state"),
			cp2ConstOf(then, "mined"), cp2ConstOf(then, "success_identity"), cp2ErrorClassOf(then),
		}
		if got != want {
			t.Errorf("class %v: schema %v, generator %v", cond["const"], got, want)
		}
	}
	for _, member := range []string{
		"ACCEPTED", "STORED_NONCANONICAL", "KNOWN_BLOCK_NOOP(CANONICAL)", "MISSING_PARENT",
		"ORPHAN_RETAINED", "ORPHAN_ALREADY_RETAINED", "CONSENSUS_INVALID(X)", "LOCAL_BUSY", "LOCAL_RESOURCE_UNAVAILABLE(orphan_pool)",
		"STALE_LOCAL_PLAN", "LOCAL_CANCELLED", "LOCAL_STORE_ERROR(noncanonical)", "LOCAL_PERSISTENCE_ERROR(precommit)", //nolint:misspell // normative spelling
		"TERMINAL_STORE_INTEGRITY(canonical)", "TERMINAL_LOCAL_INVARIANT(evidence)", "TERMINAL_PERSISTENCE(old)",
		"TERMINAL_PERSISTENCE(new)", "TERMINAL_PERSISTENCE(neither_or_unreadable)", "KNOWN_BLOCK_NOOP(STORED_NONCANONICAL)",
	} {
		want, _ := cp2CommitTruthFor(member)
		if got := cp2SchemaTruthOf(t, member); got != want {
			t.Errorf("%s: schema arm %q, generator %q", member, got, want)
		}
	}
}

// cp2ConstOf reads an arm field as the generator's tuple spells it: "" is null.
func cp2ConstOf(then map[string]any, field string) string {
	spec, ok := then[field].(map[string]any)
	if !ok {
		return ""
	}
	if value, has := spec["const"]; has {
		return fmt.Sprint(value)
	}
	return ""
}

func cp2ErrorClassOf(then map[string]any) string {
	spec, _ := then["error_class"].(map[string]any)
	if spec["type"] == "null" {
		return "no"
	}
	return "yes"
}

// cp2SchemaTruthOf evaluates the schema's result arms for one taxonomy member.
func cp2SchemaTruthOf(t *testing.T, member string) string {
	for _, arm := range cp2SchemaOf(t)["$defs"].(map[string]any)["expected"].(map[string]any)["allOf"].([]any) {
		cond, _ := arm.(map[string]any)["if"].(map[string]any)["properties"].(map[string]any)["result"].(map[string]any)
		if cond["type"] != "string" {
			continue
		}
		pattern, negated := cond["pattern"], false
		if not, wrapped := cond["not"].(map[string]any); wrapped {
			pattern, negated = not["pattern"], true
		}
		if regexp.MustCompile(pattern.(string)).MatchString(member) != negated {
			return fmt.Sprint(arm.(map[string]any)["then"].(map[string]any)["properties"].(map[string]any)["commit_truth"].(map[string]any)["const"])
		}
	}
	return ""
}

// cp2FuzzValues are the Go kinds a caller can hand a validator.
var cp2FuzzValues = []any{
	nil, true, 0, -1, 1.5, uint64(math.MaxUint64), json.Number("1"), json.Number("x"), "B1", "a b",
	[]any{nil, "B1"},
	[]string{"B1"},
	[]bool{true},
	map[string]any{"k": nil},
	cpMap{"K": 1},
	struct{ A int }{1},
}

// cp2Mutations each break ONE nested field of an otherwise valid row, so the
// validator under test is reached instead of short-circuiting on identity.
var cp2Mutations = []func(r *cp2Row, token string, value any){
	func(r *cp2Row, token string, value any) { r.Cases[0].CaseID = token },
	func(r *cp2Row, token string, value any) { r.Cases[0].ScheduleID = cp2Ptr(token) },
	func(r *cp2Row, token string, value any) { r.Cases[0].Input[0].Pointer = token },
	func(r *cp2Row, token string, value any) { r.Cases[0].Input[0].Type = token },
	func(r *cp2Row, token string, value any) { r.Cases[0].Input[0].ValueOrAlias = value },
	func(r *cp2Row, token string, value any) { r.Cases[0].Input[0].Provenance = token },
	func(r *cp2Row, token string, value any) { r.Cases[0].Input[0].ProductionSetupSink = token },
	func(r *cp2Row, token string, value any) { r.Cases[0].Input[0].ConsumptionProofOwner = token },
	func(r *cp2Row, token string, value any) { r.Cases[0].Expected.Result = nil },
	func(r *cp2Row, token string, value any) { r.Cases[0].Expected.Result = cp2Ptr(token) },
	func(r *cp2Row, token string, value any) { r.Cases[0].Expected.CommitTruth = token },
	func(r *cp2Row, token string, value any) {
		e := &r.Cases[0].Expected
		e.Result, e.PipelineReached, e.RPC.Class, e.CommitTruth = nil, cp2Ptr(false), "NOT_REACHED", token
		e.WireDisposition = cp2Ptr("CHECKSUM_REJECT")
	},
	func(r *cp2Row, token string, value any) {
		e := &r.Cases[0].Expected
		e.Result, e.PipelineReached, e.RPC.Class, e.CommitTruth = nil, cp2Ptr(false), "STARTUP_UNAVAILABLE_503", token
		e.RecoveryOutcome = cp2Ptr("fail_closed_no_exposure")
	},
	func(r *cp2Row, token string, value any) {
		rpc := &r.Cases[0].Expected.RPC
		rpc.Class, rpc.Phase, rpc.Mined, rpc.SuccessIdentity = token, token, token, token
	},
	func(r *cp2Row, token string, value any) {
		rpc := &r.Cases[0].Expected.RPC
		rpc.HTTP, rpc.CommitState, rpc.ErrorClass = nil, nil, cp2Ptr(token)
	},
	func(r *cp2Row, token string, value any) { r.Kind = token },
}

// TestCanonicalPipelineV2ValidatorsNeverPanic drives random malformed shapes
// through every validator: untrusted-looking input must yield a typed error,
// never a panic. Each iteration starts from a VALID registered row so one nested
// mutation reaches the validator it targets.
func TestCanonicalPipelineV2ValidatorsNeverPanic(t *testing.T) {
	const seed = 1207
	rng := rand.New(rand.NewSource(seed)) //nolint:gosec // deterministic test corpus, not cryptographic
	tokens := []string{"", " ", "\n", "C01-DIRECT-001", "MAIN", "a b", "/input/a", "RUB-923", "\u00fcn\u00efcode", "token", "object", "NOT_REACHED", "OLD", "NOT_APPLICABLE", "FRAME_BOGUS"}
	pick := func() string { return tokens[rng.Intn(len(tokens))] }
	registry := cp2RowRegistry()
	for i := 0; i < 2000; i++ {
		value := cp2FuzzValues[rng.Intn(len(cp2FuzzValues))]
		row := cp2Row{RowID: "C01-DIRECT-001", Kind: "observation", Cases: []cp2Case{cp2ValidCase()}}
		cp2Mutations[rng.Intn(len(cp2Mutations))](&row, pick(), value)
		fixtures := map[string]cp2Fixture{pick(): {Type: pick(), Value: value}}
		in := cp2Input{Pointer: pick(), Type: pick(), ValueOrAlias: value, Provenance: pick(), ProductionSetupSink: pick(), ConsumptionProofOwner: pick()}
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("seed %d iteration %d: panic %v on value %#v", seed, i, r, value)
				}
			}()
			rows := []cp2Row{row}
			_, _ = cp2ValidateRows(rows, registry), cp2ValidateFixtures(fixtures)
			_, _ = cp2ValidateAliases(rows, fixtures, map[string]bool{}), cp2ValidateCases(pick(), row.Cases)
			_, _ = cp2ValidateInputs(pick(), []cp2Input{in}), cp2ValidateExpected(pick(), row.Cases[0].Expected)
			_, _ = cp2ValidateRPC(pick(), row.Cases[0].Expected.RPC), cp2InputOK(in)
			_, _ = cp2FixtureValueOK(cp2Fixture{Type: pick(), Value: value}), cp2ClosedValueOK(value)
			_ = cp2ValidateR1208Expected(pick(), map[string]any{"expected": map[string]any{
				"commit_truth": pick(), "state_image": value, "canonical_applied_blocks": value,
			}, "input": []any{value, map[string]any{"pointer": pick(), "value_or_alias": value}}},
				fixtures, map[string]cp2Fixture{pick(): {Type: pick(), Value: value}},
				map[string][]string{"CHAIN_IMAGE_V1": {pick()}})
			_ = cp2ValidateResolved(fixtures)
			_, _ = cp2DirectFieldNames(cpMap{"images": value})
		}()
	}
}

// TestCanonicalPipelineV2IntegerAndScheduleAliases covers the exact-integer
// reader and the schedule-alias resolution the catalog gates.
func TestCanonicalPipelineV2IntegerAndScheduleAliases(t *testing.T) {
	for value, want := range map[any]bool{
		json.Number("18446744073709551615"): true, uint64(math.MaxUint64): true, math.Exp2(53): true,
		json.Number("18446744073709551616"): false, math.Exp2(64): false, json.Number("1.5"): false, int(-1): false,
	} {
		if cp2UintOK(value, 65535) && !want {
			t.Errorf("%v must not fit u16 when it is not a u64", value)
		}
		if got := cp2UintOK(cp2JSONImage(value), math.MaxUint64); got != want {
			t.Errorf("cp2UintOK(%v) = %v, want %v", value, got, want)
		}
	}
	for name, tc := range map[string]struct {
		in cp2Input
		ok bool
	}{
		"bool slice":    {cp2ValidInput("/input/a", "array<bool>", []bool{true}), true},
		"uint64 slice":  {cp2ValidInput("/input/a", "array<u64>", []uint64{1}), true},
		"nested string": {cp2ValidInput("/input/a", "array<token>", []string{"TOK"}), true},
		"signed slice":  {cp2ValidInput("/input/a", "array<u64>", []int{-1}), false},
		"prose slice":   {cp2ValidInput("/input/a", "array<token>", []any{"a b"}), false},
		"struct value":  {cp2ValidInput("/input/a", "object", struct{ A int }{1}), false},
	} {
		if err := cp2InputOK(tc.in); (err == nil) != tc.ok {
			t.Errorf("%s: err = %v, want ok = %v", name, err, tc.ok)
		}
	}
	if err := cp2ValidateFixtures(map[string]cp2Fixture{"B1": {Type: "object", Value: struct{ A int }{1}}}); err == nil {
		t.Error("a struct fixture images to a non-snake key and must be rejected")
	}
	if err := cp2ValidateFixtures(map[string]cp2Fixture{"B1": {Type: "object", Value: cpMap{"tags": []string{"TOK"}}}}); err != nil {
		t.Errorf("a nested string slice images to an array of tokens: %v", err)
	}
	if !cp2UintOK(float64(5), math.MaxUint64) || !cp2UintOK(float64(65535), 65535) || cp2UintOK(float64(65536), 65535) {
		t.Error("the float64 arm must accept integral values inside the bound and reject one above it")
	}
	sched := cp2Row{RowID: "C01-DIRECT-001", Kind: "observation", Cases: []cp2Case{cp2ValidCase()}}
	sched.Cases[0].ScheduleID = cp2Ptr(cp2CaseSchedAlias)
	block1 := cp2Fixture{Type: "object", Value: cpMap{"h": 1}}
	for name, tc := range map[string]struct {
		catalog map[string]cp2Fixture
		ok      bool
	}{
		"schedule present":       {map[string]cp2Fixture{cp2CaseAlias: block1, cp2CaseSchedAlias: {Type: "object", Value: cpMap{"barrier": "A"}}}, true},
		"schedule absent":        {map[string]cp2Fixture{cp2CaseAlias: block1}, false},
		"schedule not an object": {map[string]cp2Fixture{cp2CaseAlias: block1, cp2CaseSchedAlias: {Type: "u64", Value: 1}}, false},
	} {
		if err := cp2ValidateAliases([]cp2Row{sched}, tc.catalog, map[string]bool{}); (err == nil) != tc.ok {
			t.Errorf("%s: err = %v, want ok = %v", name, err, tc.ok)
		}
	}
	sched.Cases[0].ScheduleID = cp2Ptr("SCHED")
	borrowed := map[string]cp2Fixture{cp2CaseAlias: block1, "SCHED": {Type: "object", Value: cpMap{"barrier": "A"}}}
	if err := cp2ValidateAliases([]cp2Row{sched}, borrowed, map[string]bool{}); err == nil || !strings.Contains(err.Error(), "outside the case namespace") {
		t.Errorf("borrowed schedule id: error = %v, want a namespace rejection", err)
	}
}

func TestCanonicalPipelineV2CorpusIsByteDeterministic(t *testing.T) {
	first := filepath.Join(t.TempDir(), "canonical_pipeline_v2.json")
	second := filepath.Join(t.TempDir(), "canonical_pipeline_v2.json")
	mustWriteCanonicalPipelineV2Corpus(first)
	mustWriteCanonicalPipelineV2Corpus(second)
	a, err := os.ReadFile(first)
	if err != nil {
		t.Fatalf("read first: %v", err)
	}
	b, err := os.ReadFile(second)
	if err != nil {
		t.Fatalf("read second: %v", err)
	}
	if !bytes.Equal(a, b) {
		t.Fatal("canonical pipeline v2 corpus is not byte-deterministic across runs")
	}
	for _, retired := range []string{`"pending_owner"`, `"detail"`, `"scenario"`} {
		if bytes.Contains(a, []byte(retired)) {
			t.Errorf("emitted v2 corpus carries the retired v1 field %s", retired)
		}
	}
	var artifact map[string]any
	if err := json.Unmarshal(a, &artifact); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	epoch, _ := artifact["_meta"].(map[string]any)["closure_epoch"].(map[string]any)
	if epoch["manifest_root_sha256"] != cp2ManifestRootSHA256 || epoch["status"] != cp2ClosureStatus {
		t.Fatalf("closure epoch = %v, want the bound RUB-1206 manifest identity in status %q", epoch, cp2ClosureStatus)
	}
}

func cp2AuthorityControl(t *testing.T) map[string]any {
	t.Helper()
	var doc map[string]any
	dec := json.NewDecoder(bytes.NewReader(cp2AuthoritySource))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("decode authority control: %v", err)
	}
	return doc
}

func cp2ValidateAuthorityDoc(t *testing.T, doc map[string]any) error {
	t.Helper()
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("re-encode mutated authority: %v", err)
	}
	payload, err := cp2DecodeAuthority(raw, fmt.Sprintf("%x", sha256.Sum256(raw)))
	if err != nil {
		return err
	}
	return cp2ValidateR1208Payload(payload)
}

func cp2AuthorityCase(t *testing.T, doc map[string]any, rowID, caseID string) map[string]any {
	t.Helper()
	rows, _ := doc["rows"].([]any)
	for _, raw := range rows {
		row, _ := raw.(map[string]any)
		if id, _ := row["row_id"].(string); id != rowID {
			continue
		}
		cases, _ := row["cases"].([]any)
		for _, rawCase := range cases {
			c, _ := rawCase.(map[string]any)
			if id, _ := c["case_id"].(string); id == caseID {
				return c
			}
		}
	}
	t.Fatalf("negative control target %s/%s is gone", rowID, caseID)
	return nil
}

func cp2CaseInput(t *testing.T, d map[string]any, rowID, caseID, pointer string) map[string]any {
	t.Helper()
	for _, raw := range cp2AuthorityCase(t, d, rowID, caseID)["input"].([]any) {
		if in := raw.(map[string]any); in["pointer"] == pointer {
			return in
		}
	}
	t.Fatalf("case %s/%s states no %s", rowID, caseID, pointer)
	return nil
}

func cp2CaseImage(t *testing.T, c map[string]any, image string) map[string]any {
	t.Helper()
	expected, _ := c["expected"].(map[string]any)
	images, _ := expected["state_image"].(map[string]any)
	p, ok := images[image].(map[string]any)
	if !ok {
		t.Fatalf("case carries no %s projection", image)
	}
	return p
}

func cp2CaseSummary(t *testing.T, c map[string]any) []any {
	t.Helper()
	expected, _ := c["expected"].(map[string]any)
	rows, ok := expected["canonical_applied_blocks"].([]any)
	if !ok {
		t.Fatalf("case carries no summary array")
	}
	return rows
}

func TestCanonicalPipelineV2AuthorityPinIsExact(t *testing.T) {
	if _, err := cp2DecodeAuthority(cp2AuthoritySource, cp2AuthoritySourceSHA256); err != nil {
		t.Fatalf("control must decode under its pin: %v", err)
	}
	mutated := append(slices.Clone(cp2AuthoritySource), ' ')
	if _, err := cp2DecodeAuthority(mutated, cp2AuthoritySourceSHA256); err == nil ||
		!strings.Contains(err.Error(), "authority source sha256=") {
		t.Errorf("one appended byte: error = %v, want a sha256 pin rejection", err)
	}
	if _, err := cp2DecodeAuthority([]byte("{}{}"), fmt.Sprintf("%x", sha256.Sum256([]byte("{}{}")))); err == nil ||
		!strings.Contains(err.Error(), "trailing JSON") {
		t.Errorf("two documents: error = %v, want a trailing JSON rejection", err)
	}
	if _, err := cp2DecodeAuthority([]byte("{"), fmt.Sprintf("%x", sha256.Sum256([]byte("{")))); err == nil ||
		!strings.Contains(err.Error(), "authority source json") {
		t.Errorf("truncated document: error = %v, want a json rejection", err)
	}
	for _, doc := range []string{
		`{"rows":[],"unexpected_top_level":1}`,
		`{"fixtures":{"A":{"type":"u64","value":1,"stray":2}}}`,
	} {
		if _, err := cp2DecodeAuthority([]byte(doc), fmt.Sprintf("%x", sha256.Sum256([]byte(doc)))); err == nil ||
			!strings.Contains(err.Error(), "unknown field") {
			t.Errorf("%s: error = %v, want an unknown-field rejection", doc, err)
		}
	}
	if got := fmt.Sprintf("%x", sha256.Sum256(cp2AuthoritySource)); got != cp2AuthoritySourceSHA256 {
		t.Errorf("embedded authority sha256 = %s, want the pinned %s", got, cp2AuthoritySourceSHA256)
	}
}

func TestCanonicalPipelineV2DirectFieldsMatchTheManifest(t *testing.T) {
	payload, err := cp2DecodeAuthority(cp2AuthoritySource, cp2AuthoritySourceSHA256)
	if err != nil {
		t.Fatalf("decode authority: %v", err)
	}
	direct, err := cp2DirectFieldNames(payload.ImageManifest)
	if err != nil {
		t.Fatalf("derive direct fields: %v", err)
	}
	named := map[string]bool{}
	for _, fields := range direct {
		for _, f := range fields {
			named[f] = true
		}
	}
	for field := range cp2DirectFieldTypes {
		if !named[field] {
			t.Errorf("cp2DirectFieldTypes declares %q, which no manifest image names", field)
		}
	}
	if len(named) != len(cp2DirectFieldTypes) {
		t.Errorf("manifest names %d direct fields, cp2DirectFieldTypes declares %d", len(named), len(cp2DirectFieldTypes))
	}
	manifest := cp2JSONImage(payload.ImageManifest).(map[string]any)
	images := manifest["images"].(map[string]any)
	chain := images["CHAIN_IMAGE_V1"].(map[string]any)
	chain["direct_fields"] = []any{"tip_hash", "height", "already_generated"}
	if _, err := cp2DirectFieldNames(manifest); err == nil ||
		!strings.Contains(err.Error(), "has no declared type") {
		t.Errorf("substituted manifest direct field: error = %v, want an undeclared-type rejection", err)
	}
}

func TestCanonicalPipelineV2R1208ValidatorFailsClosed(t *testing.T) {
	if err := cp2ValidateAuthorityDoc(t, cp2AuthorityControl(t)); err != nil {
		t.Fatalf("control authority must validate: %v", err)
	}
	identity := func(part, field string, value any) func(*testing.T, map[string]any) {
		return func(_ *testing.T, d map[string]any) {
			v := d["fixtures"].(map[string]any)["R1208_DACLEAN_001_EXACT_MATCH_INPUT_BLOCK_INCLUDED_SET_IDENTITIES_0"].(map[string]any)["value"].(map[string]any)
			switch part {
			case "commit":
				v = v["commit"].(map[string]any)
			case "chunk0":
				v = v["chunks"].([]any)[0].(map[string]any)
			case "chunk1":
				v = v["chunks"].([]any)[1].(map[string]any)
			}
			v[field] = value
		}
	}
	fault := func(caseID, field string, value any) func(*testing.T, map[string]any) {
		return func(_ *testing.T, d map[string]any) {
			d["fixtures"].(map[string]any)["R1208_DACLEAN_001_"+caseID+"_INPUT_RETAINED_RECORD_FAULT"].(map[string]any)["value"].(map[string]any)[field] = value
		}
	}
	ownerFault := func(field string, value any) func(*testing.T, map[string]any) {
		return func(_ *testing.T, d map[string]any) {
			d["fixtures"].(map[string]any)["R1208_DACLEAN_001_OWNER_TOKEN_MISMATCH_INPUT_OWNER_TOKEN_FAULT"].(map[string]any)["value"].(map[string]any)[field] = value
		}
	}
	ownerClaim := func(field string, value any) func(*testing.T, map[string]any) {
		return func(_ *testing.T, d map[string]any) {
			d["fixtures"].(map[string]any)["R1208_DACLEAN_001_OWNER_TOKEN_MISMATCH_CLAIM_DA_SET_1"].(map[string]any)["value"].(map[string]any)[field] = value
		}
	}
	corruptFirstFixture := func(d map[string]any, suffix string) map[string]any {
		return d["fixtures"].(map[string]any)["R1208_DACLEAN_001_CORRUPT_FIRST_"+suffix].(map[string]any)
	}
	for field, value := range map[string]any{"notes": []any{"note"}, "authority": map[string]any{"bound": "fixed"}} {
		doc := cp2AuthorityControl(t)
		doc["rows"].([]any)[0].(map[string]any)[field] = value
		if err := cp2ValidateAuthorityDoc(t, doc); err != nil {
			t.Fatalf("schema-legal row %s must validate: %v", field, err)
		}
	}
	aliasDoc := cp2AuthorityControl(t)
	aliasFixtures := aliasDoc["fixtures"].(map[string]any)
	aliasFixtures["R1208_REORG_001_MAIN_CONNECT_COUNT"] = map[string]any{"type": "u64", "value": json.Number("3")}
	aliasFixtures["R1208_SUMMARY_001_SINGLE_BLOCK_NO_DA_SET_COUNT"] = map[string]any{"type": "u64", "value": json.Number("0")}
	cp2CaseInput(t, aliasDoc, "C01-REORG-001", "MAIN", "/input/connect_count")["value_or_alias"] = "R1208_REORG_001_MAIN_CONNECT_COUNT"
	cp2CaseInput(t, aliasDoc, "C01-SUMMARY-001", "SINGLE_BLOCK_NO_DA", "/input/block_complete_da_set_count")["value_or_alias"] = "R1208_SUMMARY_001_SINGLE_BLOCK_NO_DA_SET_COUNT"
	if err := cp2ValidateAuthorityDoc(t, aliasDoc); err != nil {
		t.Fatalf("schema-legal u64 count aliases must validate: %v", err)
	}
	mutate := map[string]func(*testing.T, map[string]any){
		"closure binding substituted": func(t *testing.T, d map[string]any) {
			d["closure_bindings"].(map[string]any)["image_manifest_hash"] = strings.Repeat("00", 32)
		},
		"image manifest edited": func(t *testing.T, d map[string]any) {
			m := d["image_manifest"].(map[string]any)
			m["image_manifest_version"] = "rubin-c01-image-manifest-v2-draft"
		},
		"summary manifest edited": func(t *testing.T, d map[string]any) {
			m := d["summary_manifest"].(map[string]any)
			m["summary_manifest_version"] = "tampered"
		},
		"unauthorized row id": func(t *testing.T, d map[string]any) {
			d["rows"].([]any)[0].(map[string]any)["row_id"] = "C01-DIRECT-002"
		},
		"unknown row field": func(_ *testing.T, d map[string]any) {
			d["rows"].([]any)[0].(map[string]any)["unknown"] = true
		},
		"unknown case field": func(_ *testing.T, d map[string]any) {
			d["rows"].([]any)[0].(map[string]any)["cases"].([]any)[0].(map[string]any)["unknown"] = true
		},
		"case count off the census": func(t *testing.T, d map[string]any) {
			row := d["rows"].([]any)[0].(map[string]any)
			cases := row["cases"].([]any)
			row["cases"] = append(cases, cases[0])
		},
		"resolved value unknown tag": func(t *testing.T, d map[string]any) {
			values := d["resolved_values"].(map[string]any)
			values[slices.Sorted(maps.Keys(values))[0]].(map[string]any)["type"] = "bytes"
		},
		"resolved key not a token": func(t *testing.T, d map[string]any) {
			values := d["resolved_values"].(map[string]any)
			first := slices.Sorted(maps.Keys(values))[0]
			values["bad key"] = values[first]
		},
		"orphan resolved value": func(t *testing.T, d map[string]any) {
			d["resolved_values"].(map[string]any)["tip_hash@C01-DIRECT-001/ORPHAN:new"] = map[string]any{"type": "bytes32_hex", "value": strings.Repeat("22", 32)}
		},
		"digest alias substituted": func(t *testing.T, d map[string]any) {
			c := cp2AuthorityCase(t, d, "C01-SUMMARY-001", "MULTI_BLOCK_ORDER")
			other := cp2AuthorityCase(t, d, "C01-DIRECT-001", "MAIN")
			cp2CaseImage(t, c, "CHAIN_IMAGE_V1")["digest_alias"] = cp2CaseImage(t, other, "CHAIN_IMAGE_V1")["digest_alias"]
		},
		"digest alias absent": func(t *testing.T, d map[string]any) {
			c := cp2AuthorityCase(t, d, "C01-DIRECT-001", "MAIN")
			delete(cp2CaseImage(t, c, "CHAIN_IMAGE_V1"), "digest_alias")
		},
		"digest alias wrong type": func(t *testing.T, d map[string]any) {
			c := cp2AuthorityCase(t, d, "C01-DIRECT-001", "MAIN")
			alias := cp2CaseImage(t, c, "CHAIN_IMAGE_V1")["digest_alias"].(string)
			entry := d["resolved_values"].(map[string]any)[alias].(map[string]any)
			entry["type"], entry["value"] = "u64", json.Number("7")
		},
		"direct field dropped": func(t *testing.T, d map[string]any) {
			c := cp2AuthorityCase(t, d, "C01-DIRECT-001", "MAIN")
			fields := cp2CaseImage(t, c, "STANDARD_MEMPOOL_IMAGE_V1")["direct_fields"].(map[string]any)
			delete(fields, "used_bytes")
		},
		"direct field alias substituted": func(t *testing.T, d map[string]any) {
			c := cp2AuthorityCase(t, d, "C01-DIRECT-001", "MAIN")
			other := cp2AuthorityCase(t, d, "C01-GENESIS-001", "MAIN")
			cp2CaseImage(t, c, "CHAIN_IMAGE_V1")["direct_fields"].(map[string]any)["height"] = cp2CaseImage(t, other, "CHAIN_IMAGE_V1")["direct_fields"].(map[string]any)["height"]
		},
		"one image omitted": func(t *testing.T, d map[string]any) {
			c := cp2AuthorityCase(t, d, "C01-DIRECT-001", "MAIN")
			expected := c["expected"].(map[string]any)
			delete(expected["state_image"].(map[string]any), "RETAINED_DA_IMAGE_V1")
		},
		"relation and its aliases moved together": func(t *testing.T, d map[string]any) {
			c := cp2AuthorityCase(t, d, "C01-SIDE-001", "MAIN")
			values := d["resolved_values"].(map[string]any)
			p := cp2CaseImage(t, c, "RETAINED_DA_IMAGE_V1")
			rename := func(old string) string {
				renamed := strings.Replace(old, ":unchanged", ":new", 1)
				values[renamed] = values[old]
				delete(values, old)
				return renamed
			}
			p["relation"] = "new"
			p["digest_alias"] = rename(p["digest_alias"].(string))
			fields := p["direct_fields"].(map[string]any)
			for _, f := range slices.Sorted(maps.Keys(fields)) {
				fields[f] = rename(fields[f].(string))
			}
		},
		"relation contradicts NEW truth": func(t *testing.T, d map[string]any) {
			c := cp2AuthorityCase(t, d, "C01-DIRECT-001", "MAIN")
			cp2CaseImage(t, c, "CHAIN_IMAGE_V1")["relation"] = "old"
		},
		"relation contradicts OLD truth": func(t *testing.T, d map[string]any) {
			c := cp2AuthorityCase(t, d, "C01-DACLEAN-001", "CORRUPT_FIRST")
			cp2CaseImage(t, c, "CHAIN_IMAGE_V1")["relation"] = "new"
		},
		"relation contradicts NOT_APPLICABLE truth": func(t *testing.T, d map[string]any) {
			c := cp2AuthorityCase(t, d, "C01-SIDE-001", "MAIN")
			cp2CaseImage(t, c, "CHAIN_IMAGE_V1")["relation"] = "new"
		},
		"stale owner stable tip": func(t *testing.T, d map[string]any) {
			c := cp2AuthorityCase(t, d, "C01-DIRECT-001", "MAIN")
			alias := cp2CaseImage(t, c, "OWNER_IMAGE_V1")["direct_fields"].(map[string]any)["stable_tip"].(string)
			entry := d["resolved_values"].(map[string]any)[alias].(map[string]any)
			entry["value"].(map[string]any)["hash"] = strings.Repeat("00", 32)
		},
		"stale chain tip with a consistent owner": func(t *testing.T, d map[string]any) {
			c := cp2AuthorityCase(t, d, "C01-DIRECT-001", "MAIN")
			tip := cp2CaseImage(t, c, "CHAIN_IMAGE_V1")["direct_fields"].(map[string]any)["tip_hash"].(string)
			stable := cp2CaseImage(t, c, "OWNER_IMAGE_V1")["direct_fields"].(map[string]any)["stable_tip"].(string)
			values := d["resolved_values"].(map[string]any)
			values[tip].(map[string]any)["value"] = strings.Repeat("11", 32)
			values[stable].(map[string]any)["value"].(map[string]any)["hash"] = strings.Repeat("11", 32)
		},
		"summary row substituted block_hash": func(t *testing.T, d map[string]any) {
			c := cp2AuthorityCase(t, d, "C01-SUMMARY-001", "MULTI_BLOCK_ORDER")
			rows := cp2CaseSummary(t, c)
			a, b := rows[0].(map[string]any), rows[1].(map[string]any)
			a["block_hash"], b["block_hash"] = b["block_hash"], a["block_hash"]
		},
		"summary rows reversed": func(t *testing.T, d map[string]any) {
			c := cp2AuthorityCase(t, d, "C01-SUMMARY-001", "MULTI_BLOCK_ORDER")
			rows := cp2CaseSummary(t, c)
			slices.Reverse(rows)
		},
		"summary height gap": func(_ *testing.T, d map[string]any) {
			d["fixtures"].(map[string]any)["R1208_SUMMARY_001_MULTI_BLOCK_ORDER_B1P"].(map[string]any)["value"].(map[string]any)["height"] = json.Number("1")
		},
		"summary height wraps max to zero": func(_ *testing.T, d map[string]any) {
			d["fixtures"].(map[string]any)["R1208_SUMMARY_001_MULTI_BLOCK_ORDER_B1P"].(map[string]any)["value"].(map[string]any)["height"] = json.Number("18446744073709551615")
			d["fixtures"].(map[string]any)["R1208_SUMMARY_001_MULTI_BLOCK_ORDER_B2P"].(map[string]any)["value"].(map[string]any)["height"] = json.Number("0")
			d["fixtures"].(map[string]any)["R1208_SUMMARY_001_MULTI_BLOCK_ORDER_B3P"].(map[string]any)["value"].(map[string]any)["height"] = json.Number("1")
		},
		"da occurrence duplicated": func(t *testing.T, d map[string]any) {
			c := cp2AuthorityCase(t, d, "C01-SUMMARY-001", "SINGLE_BLOCK_WITH_DA")
			ids := cp2CaseSummary(t, c)[0].(map[string]any)["complete_da_ids"].([]any)
			ids[1] = ids[0]
		},
		"da occurrence dropped": func(t *testing.T, d map[string]any) {
			c := cp2AuthorityCase(t, d, "C01-DACLEAN-001", "MULTI_SET_SUCCESS")
			row := cp2CaseSummary(t, c)[0].(map[string]any)
			ids := row["complete_da_ids"].([]any)
			row["complete_da_ids"] = ids[:len(ids)-1]
		},
		"da occurrence reordered": func(t *testing.T, d map[string]any) {
			c := cp2AuthorityCase(t, d, "C01-SUMMARY-001", "SINGLE_BLOCK_WITH_DA")
			ids := cp2CaseSummary(t, c)[0].(map[string]any)["complete_da_ids"].([]any)
			slices.Reverse(ids)
		},
		"da alias absent from the catalog": func(t *testing.T, d map[string]any) {
			c := cp2AuthorityCase(t, d, "C01-SUMMARY-001", "SINGLE_BLOCK_WITH_DA")
			cp2CaseSummary(t, c)[0].(map[string]any)["complete_da_ids"].([]any)[0] = "R1208_ABSENT_DA_ID"
		},
		"empty summary on a NEW connect": func(t *testing.T, d map[string]any) {
			c := cp2AuthorityCase(t, d, "C01-DIRECT-001", "MAIN")
			c["expected"].(map[string]any)["canonical_applied_blocks"] = []any{}
		},
		"disconnect summary null instead of empty": func(t *testing.T, d map[string]any) {
			c := cp2AuthorityCase(t, d, "C01-DISCONNECT-001", "MAIN")
			c["expected"].(map[string]any)["canonical_applied_blocks"] = nil
		},
		"non-NEW summary is not null": func(t *testing.T, d map[string]any) {
			c := cp2AuthorityCase(t, d, "C01-SIDE-001", "MAIN")
			c["expected"].(map[string]any)["canonical_applied_blocks"] = []any{}
		},
		"summary_rows effect drift": func(t *testing.T, d map[string]any) {
			c := cp2AuthorityCase(t, d, "C01-REORG-001", "MAIN")
			effects := c["expected"].(map[string]any)["effects"].(map[string]any)
			effects["summary_rows"].(map[string]any)["value"] = json.Number("99")
		},
		"resolved key trailing newline": func(t *testing.T, d map[string]any) {
			values := d["resolved_values"].(map[string]any)
			first := slices.Sorted(maps.Keys(values))[0]
			values[first+"\n"] = values[first]
			delete(values, first)
		},
		"stale standard used_bytes": func(t *testing.T, d map[string]any) {
			cp2ResolvedValueOf(t, d, cp2AuthorityCase(t, d, "C01-SIDE-001", "MAIN"), "STANDARD_MEMPOOL_IMAGE_V1", "used_bytes")["value"] = json.Number("999999")
		},
		"prestate sizes overflow the used-bytes total": func(t *testing.T, d map[string]any) {
			f := d["fixtures"].(map[string]any)
			f["R1208_SIDE_001_MAIN_TX_S1"].(map[string]any)["value"].(map[string]any)["size"] = json.Number("18446744073709551615")
			f["R1208_SIDE_001_MAIN_TX_S2"] = map[string]any{"type": "object", "value": map[string]any{"kind": "standard_record", "size": json.Number("1"), "admission_seq": json.Number("2")}}
			for _, raw := range cp2AuthorityCase(t, d, "C01-SIDE-001", "MAIN")["input"].([]any) {
				if in := raw.(map[string]any); in["pointer"] == "/input/prestate_standard_records" {
					in["value_or_alias"] = []any{"R1208_SIDE_001_MAIN_TX_S1", "R1208_SIDE_001_MAIN_TX_S2"}
				}
			}
		},
		"stale retained set_count": func(t *testing.T, d map[string]any) {
			cp2ResolvedValueOf(t, d, cp2AuthorityCase(t, d, "C01-DACLEAN-001", "ABSENT_RETAINED"), "RETAINED_DA_IMAGE_V1", "set_count")["value"] = json.Number("0")
		},
		"stale retained pinned_payload_bytes": func(t *testing.T, d map[string]any) {
			cp2ResolvedValueOf(t, d, cp2AuthorityCase(t, d, "C01-DISCONNECT-001", "MAIN"), "RETAINED_DA_IMAGE_V1", "pinned_payload_bytes")["value"] = json.Number("999999")
		},
		"rewound last_admission_seq": func(t *testing.T, d map[string]any) {
			cp2ResolvedValueOf(t, d, cp2AuthorityCase(t, d, "C01-SIDE-001", "MAIN"), "STANDARD_MEMPOOL_IMAGE_V1", "last_admission_seq")["value"] = json.Number("0")
		},
		"chain utxo_count off the tip block": func(t *testing.T, d map[string]any) {
			cp2ResolvedValueOf(t, d, cp2AuthorityCase(t, d, "C01-SIDE-001", "MAIN"), "CHAIN_IMAGE_V1", "utxo_count")["value"] = json.Number("777")
		},
		"stale owner claim_count": func(t *testing.T, d map[string]any) {
			cp2ResolvedValueOf(t, d, cp2AuthorityCase(t, d, "C01-DACLEAN-001", "CORRUPT_FIRST"), "OWNER_IMAGE_V1", "claim_count")["value"] = json.Number("99")
		},
		"da occurrence dropped from a block_includes case": func(t *testing.T, d map[string]any) {
			c := cp2AuthorityCase(t, d, "C01-DIRECT-001", "MAIN")
			cp2CaseSummary(t, c)[0].(map[string]any)["complete_da_ids"] = []any{}
		},
		"da occurrence added where the stated count is zero": func(t *testing.T, d map[string]any) {
			c := cp2AuthorityCase(t, d, "C01-SUMMARY-001", "SINGLE_BLOCK_NO_DA")
			row := cp2CaseSummary(t, c)[0].(map[string]any)
			row["complete_da_ids"] = []any{"R1208_SUMMARY_001_SINGLE_BLOCK_NO_DA_B1_HASH"}
		},
		"cross-block occurrence dropped from one row": func(t *testing.T, d map[string]any) {
			c := cp2AuthorityCase(t, d, "C01-SUMMARY-001", "CROSS_BLOCK_OCCURRENCE")
			cp2CaseSummary(t, c)[1].(map[string]any)["complete_da_ids"] = []any{}
		},
		"summary borrows another case's da alias": func(t *testing.T, d map[string]any) {
			c := cp2AuthorityCase(t, d, "C01-REORG-001", "MAIN")
			cp2CaseSummary(t, c)[0].(map[string]any)["complete_da_ids"].([]any)[0] = "R1208_DACLEAN_001_EXACT_MATCH_DA_ID_1"
		},
		"wire disposed row with an old image": func(t *testing.T, d map[string]any) {
			c := cp2AuthorityCase(t, d, "C01-SIDE-001", "MAIN")
			expected := c["expected"].(map[string]any)
			expected["result"], expected["wire_disposition"], expected["commit_truth"] = nil, "CHECKSUM_REJECT", "OLD"
			cp2CaseImage(t, c, "CHAIN_IMAGE_V1")["relation"] = "old"
		},
		"standalone disconnect publishes a row": func(t *testing.T, d map[string]any) {
			c := cp2AuthorityCase(t, d, "C01-DISCONNECT-001", "MAIN")
			c["expected"].(map[string]any)["canonical_applied_blocks"] = []any{map[string]any{}}
		},
		"connected block dropped from the summary": func(t *testing.T, d map[string]any) {
			c := cp2AuthorityCase(t, d, "C01-REORG-001", "MAIN")
			c["expected"].(map[string]any)["canonical_applied_blocks"] = cp2CaseSummary(t, c)[1:]
		},
		"summary_rows effect is a bool on a zero-row case": func(t *testing.T, d map[string]any) {
			c := cp2AuthorityCase(t, d, "C01-SUMMARY-001", "DISCONNECT_EMPTY")
			c["expected"].(map[string]any)["effects"].(map[string]any)["summary_rows"].(map[string]any)["value"] = true
		},
		"one occurrence spelling disagrees": func(t *testing.T, d map[string]any) {
			f := d["fixtures"].(map[string]any)["R1208_SUMMARY_001_SINGLE_BLOCK_WITH_DA_INPUT_BLOCK_INCLUDED_SET_IDENTITIES_1"].(map[string]any)
			f["value"].(map[string]any)["da_id"] = strings.Repeat("0", 63) + "9"
		},
		"included identity missing chunks": func(_ *testing.T, d map[string]any) {
			v := d["fixtures"].(map[string]any)["R1208_SUMMARY_001_SINGLE_BLOCK_WITH_DA_INPUT_BLOCK_INCLUDED_SET_IDENTITIES_0"].(map[string]any)["value"].(map[string]any)
			delete(v, "chunks")
		},
		"one occurrence spelling stated empty": func(t *testing.T, d map[string]any) {
			c := cp2AuthorityCase(t, d, "C01-SUMMARY-001", "SINGLE_BLOCK_WITH_DA")
			for _, raw := range c["input"].([]any) {
				if in := raw.(map[string]any); in["pointer"] == "/input/block_included_set_identities" {
					in["value_or_alias"] = []any{}
				}
			}
		},
		"grouped included-set entry stated empty": func(t *testing.T, d map[string]any) {
			entry := d["fixtures"].(map[string]any)["R1208_DACLEAN_001_MULTI_SET_SUCCESS_INPUT_BLOCK_INCLUDED_SET_IDENTITIES_1"].(map[string]any)
			entry["value"].(map[string]any)["identities"] = []any{}
		},
		"commit truth outside the closed set": func(t *testing.T, d map[string]any) {
			cp2AuthorityCase(t, d, "C01-DIRECT-001", "MAIN")["expected"].(map[string]any)["commit_truth"] = "MAYBE"
		},
		"one grouped included-set entry omitted": func(t *testing.T, d map[string]any) {
			in := cp2CaseInput(t, d, "C01-DACLEAN-001", "MULTI_SET_SUCCESS", "/input/block_included_set_identities")
			in["value_or_alias"] = in["value_or_alias"].([]any)[:1]
		},
		"summary block substituted for another stated block": func(t *testing.T, d map[string]any) {
			cp2CaseInput(t, d, "C01-REORG-001", "MAIN", "/input/prestored_side_branch")["value_or_alias"].([]any)[0] = "R1208_REORG_001_MAIN_B3P"
		},
		"input alias borrowed from another case": func(t *testing.T, d map[string]any) {
			cp2CaseInput(t, d, "C01-DACLEAN-001", "CORRUPT_FIRST", "/input/stimulus_block")["value_or_alias"] = "R1208_GENESIS_001_MAIN_G"
		},
		"included-set identity substituted": func(t *testing.T, d map[string]any) {
			fixtures := d["fixtures"].(map[string]any)
			entry := fixtures["R1208_DACLEAN_001_MULTI_SET_SUCCESS_INPUT_BLOCK_INCLUDED_SET_IDENTITIES_1"].(map[string]any)
			identities := entry["value"].(map[string]any)["identities"].([]any)
			identities[0].(map[string]any)["da_id"] = strings.Repeat("0", 63) + "9"
		},
		"genesis summary block substituted": func(t *testing.T, d map[string]any) {
			f := d["fixtures"].(map[string]any)
			f["R1208_GENESIS_001_MAIN_G2"] = f["R1208_GENESIS_001_MAIN_G"]
			cp2CaseSummary(t, cp2AuthorityCase(t, d, "C01-GENESIS-001", "MAIN"))[0].(map[string]any)["block_id"] = "R1208_GENESIS_001_MAIN_G2"
		},
		"equal-work winner substituted": func(t *testing.T, d map[string]any) {
			f := d["fixtures"].(map[string]any)
			loser := f["R1208_EQUALWORK_001_MAIN_BB"].(map[string]any)["value"].(map[string]any)["block_hash"]
			f["R1208_EQUALWORK_001_MAIN_BB_HASH"] = map[string]any{"type": "bytes32_hex", "value": loser}
			row := cp2CaseSummary(t, cp2AuthorityCase(t, d, "C01-EQUALWORK-001", "MAIN"))[0].(map[string]any)
			row["block_id"], row["block_hash"] = "R1208_EQUALWORK_001_MAIN_BB", "R1208_EQUALWORK_001_MAIN_BB_HASH"
		},
		"equal-work relation contradicts the candidates": func(t *testing.T, d map[string]any) {
			cp2CaseInput(t, d, "C01-EQUALWORK-001", "MAIN", "/input/candidate_hash_relation")["value_or_alias"] = "hash_bb_lt_hash_ba_raw_bytes"
		},
		"post-disconnect tip rolled to genesis": func(t *testing.T, d map[string]any) {
			chain := cp2CaseInput(t, d, "C01-DISCONNECT-001", "MAIN", "/input/prestate_canonical_chain")["value_or_alias"].([]any)
			chain[0], chain[1] = chain[1], chain[0]
		},
		"non-NEW chain tip rolled back one block": func(t *testing.T, d map[string]any) {
			c := cp2AuthorityCase(t, d, "C01-SIDE-001", "MAIN")
			below := d["fixtures"].(map[string]any)["R1208_SIDE_001_MAIN_B0"].(map[string]any)["value"].(map[string]any)
			cp2ResolvedValueOf(t, d, c, "CHAIN_IMAGE_V1", "tip_hash")["value"] = below["block_hash"]
			cp2ResolvedValueOf(t, d, c, "CHAIN_IMAGE_V1", "height")["value"] = below["height"]
			stable := cp2ResolvedValueOf(t, d, c, "OWNER_IMAGE_V1", "stable_tip")["value"].(map[string]any)
			stable["hash"], stable["height"] = below["block_hash"], below["height"]
		},
		"non-NEW effect claims summary rows": func(t *testing.T, d map[string]any) {
			cp2AuthorityCase(t, d, "C01-SUMMARY-001", "NON_NEW_NULL")["expected"].(map[string]any)["effects"].(map[string]any)["summary_rows"].(map[string]any)["value"] = json.Number("7")
		},
		"two grouped keys bind one summary row": func(t *testing.T, d map[string]any) {
			d["fixtures"].(map[string]any)["R1208_DACLEAN_001_MULTI_SET_SUCCESS_INPUT_BLOCK_INCLUDED_SET_IDENTITIES_1"].(map[string]any)["value"].(map[string]any)["block_id"] = "SUCCESS_B1P"
		},
		"grouped key matches no summary row": func(t *testing.T, d map[string]any) {
			d["fixtures"].(map[string]any)["R1208_DACLEAN_001_MULTI_SET_SUCCESS_INPUT_BLOCK_INCLUDED_SET_IDENTITIES_1"].(map[string]any)["value"].(map[string]any)["block_id"] = "NOPE"
		},
		"grouped key matches two summary rows": func(t *testing.T, d map[string]any) {
			cp2CaseSummary(t, cp2AuthorityCase(t, d, "C01-DACLEAN-001", "MULTI_SET_SUCCESS"))[1].(map[string]any)["block_id"] = "R1208_DACLEAN_001_MULTI_SET_SUCCESS_B1P"
		},
		"flat and grouped shapes mixed": func(t *testing.T, d map[string]any) {
			entry := d["fixtures"].(map[string]any)["R1208_DACLEAN_001_MULTI_SET_SUCCESS_INPUT_BLOCK_INCLUDED_SET_IDENTITIES_1"].(map[string]any)
			entry["value"] = entry["value"].(map[string]any)["identities"].([]any)[0]
		},
		"flat identities on a multi-row summary": func(t *testing.T, d map[string]any) {
			c := cp2AuthorityCase(t, d, "C01-DIRECT-001", "MAIN")
			c["expected"].(map[string]any)["canonical_applied_blocks"] = append(cp2CaseSummary(t, c), cp2CaseSummary(t, c)[0])
		},
		"authority row dropped": func(t *testing.T, d map[string]any) {
			rows := d["rows"].([]any)
			d["rows"] = rows[:len(rows)-1]
		},
		"migrated row duplicated": func(t *testing.T, d map[string]any) {
			rows := d["rows"].([]any)
			rows[len(rows)-1] = rows[0]
		},
		"disconnect over a one-block prestate chain": func(t *testing.T, d map[string]any) {
			cp2CaseInput(t, d, "C01-DISCONNECT-001", "MAIN", "/input/prestate_canonical_chain")["value_or_alias"] = []any{"R1208_DISCONNECT_001_MAIN_G"}
		},
		"orphan fixtures entry": func(t *testing.T, d map[string]any) {
			d["fixtures"].(map[string]any)["R1208_DIRECT_001_MAIN_ORPHAN"] = map[string]any{"type": "u64", "value": json.Number("1")}
		},
		"stated array repeats an alias": func(t *testing.T, d map[string]any) {
			in := cp2CaseInput(t, d, "C01-SUMMARY-001", "SINGLE_BLOCK_WITH_DA", "/input/block_complete_da_ids_in_transaction_order")
			ids := in["value_or_alias"].([]any)
			in["value_or_alias"] = append(ids, ids[0])
		},
		"input pointer typo": func(t *testing.T, d map[string]any) {
			cp2CaseInput(t, d, "C01-SIDE-001", "MAIN", "/input/prestate_standard_records")["pointer"] = "/input/prestate_standard_record"
		},
		"branch tip does not out-work the prestate tip": func(t *testing.T, d map[string]any) {
			d["fixtures"].(map[string]any)["R1208_REORG_001_MAIN_B3P"].(map[string]any)["value"].(map[string]any)["cumulative_chainwork"] = json.Number("3")
		},
		"equal-work candidates carry unequal work": func(t *testing.T, d map[string]any) {
			d["fixtures"].(map[string]any)["R1208_EQUALWORK_001_MAIN_BB"].(map[string]any)["value"].(map[string]any)["cumulative_chainwork"] = json.Number("4")
		},
		"included commit wtxid differs":       identity("commit", "wtxid", strings.Repeat("1", 64)),
		"included commit txid differs":        identity("commit", "txid", strings.Repeat("1", 64)),
		"included chunk wtxid differs":        identity("chunk0", "wtxid", strings.Repeat("1", 64)),
		"included chunk txid differs":         identity("chunk0", "txid", strings.Repeat("1", 64)),
		"included chunks empty":               identity("", "chunks", []any{}),
		"included chunk index overflows u16":  identity("chunk0", "chunk_index", json.Number("65536")),
		"included chunk indices nonascending": identity("chunk1", "chunk_index", json.Number("0")),
		"flat included identities duplicate": func(_ *testing.T, d map[string]any) {
			fixtures := d["fixtures"].(map[string]any)
			first := fixtures["R1208_SUMMARY_001_SINGLE_BLOCK_WITH_DA_INPUT_BLOCK_INCLUDED_SET_IDENTITIES_0"].(map[string]any)["value"].(map[string]any)
			fixtures["R1208_SUMMARY_001_SINGLE_BLOCK_WITH_DA_INPUT_BLOCK_INCLUDED_SET_IDENTITIES_1"].(map[string]any)["value"].(map[string]any)["da_id"] = first["da_id"]
		},
		"ordered DA ids duplicate": func(_ *testing.T, d map[string]any) {
			fixtures := d["fixtures"].(map[string]any)
			fixtures["R1208_SUMMARY_001_SINGLE_BLOCK_WITH_DA_DA_ID_LO"].(map[string]any)["value"] = fixtures["R1208_SUMMARY_001_SINGLE_BLOCK_WITH_DA_DA_ID_HI"].(map[string]any)["value"]
		},
		"retained aliases share one identity": func(_ *testing.T, d map[string]any) {
			corruptFirstFixture(d, "DA_SET_2")["value"] = corruptFirstFixture(d, "DA_SET_1")["value"]
		},
		"selected plan names a non-retained record": func(t *testing.T, d map[string]any) {
			in := cp2CaseInput(t, d, "C01-DACLEAN-001", "CORRUPT_FIRST", "/input/selected_record_plan_order")
			in["value_or_alias"].([]any)[2] = "R1208_DACLEAN_001_CORRUPT_FIRST_INPUT_BLOCK_INCLUDED_SET_IDENTITIES_2"
		},
		"owner token fault kind differs":   ownerFault("kind", "other"),
		"owner token fault target differs": ownerFault("target", "CLAIM_DA_SET_2"),
		"owner token claim txid differs":   ownerClaim("txid", strings.Repeat("1", 64)),
		"owner token claim kind differs":   ownerClaim("kind", "other"),
		"owner token claim domain differs": ownerClaim("domain", "standard"),
		"required removal effect absent": func(t *testing.T, d map[string]any) {
			delete(cp2AuthorityCase(t, d, "C01-DACLEAN-001", "EXACT_MATCH")["expected"].(map[string]any)["effects"].(map[string]any), "da_record_removals")
		},
		"fault kind differs":                   fault("CORRUPT_FIRST", "kind", "other"),
		"fault position differs":               fault("CORRUPT_FIRST", "position_index", json.Number("1")),
		"fault target differs":                 fault("CORRUPT_FIRST", "target", "DA_SET_2"),
		"fault position is architecture-large": fault("CORRUPT_FIRST", "position_index", json.Number("4294967296")),
		"middle fault position differs":        fault("CORRUPT_MIDDLE", "position_index", json.Number("0")),
		"middle fault target differs":          fault("CORRUPT_MIDDLE", "target", "DA_SET_1"),
		"last fault position differs":          fault("CORRUPT_LAST", "position_index", json.Number("0")),
		"last fault target differs":            fault("CORRUPT_LAST", "target", "DA_SET_1"),
	}
	want := map[string]string{
		"closure binding substituted":                        "closure bindings differ from frozen v8 pins",
		"image manifest edited":                              "image manifest hash=",
		"summary manifest edited":                            "summary manifest hash=",
		"unauthorized row id":                                "unauthorized",
		"unknown row field":                                  `json: unknown field "unknown"`,
		"unknown case field":                                 `json: unknown field "unknown"`,
		"case count off the census":                          "unauthorized",
		"resolved value unknown tag":                         "is not a valid bytes literal",
		"resolved key not a token":                           "is not the composed full form",
		"resolved key trailing newline":                      "is not the composed full form",
		"stale standard used_bytes":                          "used_bytes=999999 differs from the 201",
		"prestate sizes overflow the used-bytes total":       "overflows the used-bytes total",
		"grouped included-set entry stated empty":            "differ from the included-set identities",
		"commit truth outside the closed set":                "no allowed relation",
		"stale retained set_count":                           "set_count=0 differs from the 1",
		"stale retained pinned_payload_bytes":                "pinned_payload_bytes=999999 differs from the 308",
		"rewound last_admission_seq":                         "last_admission_seq=0 is rewound below the 1",
		"chain utxo_count off the tip block":                 "CHAIN tip must equal the stated prestate chain tip",
		"stale owner claim_count":                            "claim_count=99 differs from the 3",
		"da occurrence dropped from a block_includes case":   "differ from the included-set identities",
		"da occurrence added where the stated count is zero": "summary carries 1 complete DA-set occurrences, the case states 0",
		"cross-block occurrence dropped from one row":        "differ from the included-set identities",
		"summary borrows another case's da alias":            "is outside the case namespace",
		"wire disposed row with an old image":                "invalid for OLD",
		"orphan resolved value":                              "is referenced by no image projection",
		"digest alias substituted":                           "digest_alias=",
		"digest alias absent":                                "digest_alias missing",
		"digest alias wrong type":                            "type=u64 want bytes32_hex",
		"direct field dropped":                               "direct_fields shape",
		"direct field alias substituted":                     "alias=",
		"one image omitted":                                  "must carry exactly 4 images",
		"relation and its aliases moved together":            "invalid for NOT_APPLICABLE",
		"relation contradicts NEW truth":                     "invalid for NEW",
		"relation contradicts OLD truth":                     "invalid for OLD",
		"relation contradicts NOT_APPLICABLE truth":          "invalid for NOT_APPLICABLE",
		"stale owner stable tip":                             "OWNER/stable_tip must equal the published CHAIN tip",
		"stale chain tip with a consistent owner":            "CHAIN tip must equal the last canonical-applied block",
		"summary row substituted block_hash":                 "is not the hash of block_id",
		"summary rows reversed":                              "summary heights are not consecutive",
		"summary height gap":                                 "summary heights are not consecutive",
		"summary height wraps max to zero":                   "summary heights are not consecutive",
		"da occurrence duplicated":                           "not strictly raw-byte ascending",
		"da occurrence dropped":                              "differ from the included-set identities",
		"da occurrence reordered":                            "not strictly raw-byte ascending",
		"da alias absent from the catalog":                   "is absent",
		"empty summary on a NEW connect":                     "/input/disconnect_command",
		"disconnect summary null instead of empty":           "summary must be array for NEW",
		"non-NEW summary is not null":                        "summary must be null for NOT_APPLICABLE",
		"summary_rows effect drift":                          "effects.summary_rows",
		"summary_rows effect is a bool on a zero-row case":   "effects.summary_rows=true differs from the 0 published rows",
		"included-set identity substituted":                  "differ from the included-set identities",
		"one grouped included-set entry omitted":             "binds 1 of 2 summary rows to a stated included-set group",
		"summary block substituted for another stated block": "differ from the stated branch",
		"input alias borrowed from another case":             "is outside the case namespace",
		"one occurrence spelling disagrees":                  "stated occurrence spellings disagree",
		"included identity missing chunks":                   "invalid complete DA set identity",
		"one occurrence spelling stated empty":               "stated occurrence spellings disagree",
		"standalone disconnect publishes a row":              "standalone disconnect and must carry an exact empty summary",
		"connected block dropped from the summary":           "summary carries 2 rows, the case states connect_count 3",
		"genesis summary block substituted":                  "differ from the stated branch",
		"equal-work winner substituted":                      "differ from the stated branch",
		"equal-work relation contradicts the candidates":     "states candidate_hash_relation hash_bb_lt_hash_ba_raw_bytes, which the candidates' own hashes",
		"post-disconnect tip rolled to genesis":              "CHAIN tip must equal the block below the disconnected tip",
		"non-NEW chain tip rolled back one block":            "CHAIN tip must equal the stated prestate chain tip",
		"non-NEW effect claims summary rows":                 "effects.summary_rows=7 differs from the 0 published rows",
		"two grouped keys bind one summary row":              "is bound by more than one included-set group",
		"grouped key matches no summary row":                 "included-set block \"NOPE\" matches no summary row",
		"grouped key matches two summary rows":               "matches more than one summary row",
		"flat and grouped shapes mixed":                      "mixes flat and grouped included-set identities",
		"flat identities on a multi-row summary":             "flat included-set identities but 2 summary rows",
		"authority row dropped":                              "RUB-1208 rows=",
		"migrated row duplicated":                            "RUB-1208 row C01-DIRECT-001 cases=1 unauthorized",
		"disconnect over a one-block prestate chain":         "states a 1-block prestate chain, so entry -2 is not stated",
		"orphan fixtures entry":                              "fixtures[R1208_DIRECT_001_MAIN_ORPHAN] is named by no case",
		"stated array repeats an alias":                      "names an alias more than once",
		"input pointer typo":                                 `input pointer "/input/prestate_standard_record" is outside the closed stated vocabulary`,
		"branch tip does not out-work the prestate tip":      "branch tip cumulative_chainwork 3 does not win fork choice",
		"equal-work candidates carry unequal work":           "candidate_work_relation exactly_equal_cumulative_chainwork, which the candidates' own cumulative_chainwork 3 / 4",
		"included commit wtxid differs":                      "effects/da_record_removals=1 want 0",
		"included commit txid differs":                       "effects/da_record_removals=1 want 0",
		"included chunk wtxid differs":                       "effects/da_record_removals=1 want 0",
		"included chunk txid differs":                        "effects/da_record_removals=1 want 0",
		"included chunks empty":                              "invalid complete DA set identity",
		"included chunk index overflows u16":                 "chunks/0: invalid or non-ascending identity",
		"included chunk indices nonascending":                "chunks/1: invalid or non-ascending identity",
		"flat included identities duplicate":                 "block_included_set_identities states an identity more than once",
		"ordered DA ids duplicate":                           "block_complete_da_ids_in_transaction_order states an identity more than once",
		"retained aliases share one identity":                "prestate_retained_da_sets: aliases \"R1208_DACLEAN_001_CORRUPT_FIRST_DA_SET_1\" and \"R1208_DACLEAN_001_CORRUPT_FIRST_DA_SET_2\" resolve to the same complete identity",
		"selected plan names a non-retained record":          "selected_record_plan_order: alias \"R1208_DACLEAN_001_CORRUPT_FIRST_INPUT_BLOCK_INCLUDED_SET_IDENTITIES_2\" does not name a retained prestate record",
		"owner token fault kind differs":                     "owner_token_fault/kind: want exact_token_mismatch_against_selected_record",
		"owner token fault target differs":                   "owner_token_fault/target: does not name the stated prestate owner claim",
		"owner token claim txid differs":                     "owner claim does not exactly bind retained DA_SET_1 commit txid",
		"owner token claim kind differs":                     "owner claim does not exactly bind retained DA_SET_1 commit txid",
		"owner token claim domain differs":                   "owner claim does not exactly bind retained DA_SET_1 commit txid",
		"required removal effect absent":                     "effects/da_record_removals: required",
		"fault kind differs":                                 "retained_record_fault/kind: want selected_record_corrupt",
		"fault position differs":                             "retained_record_fault/position_index: want 0",
		"fault target differs":                               "retained_record_fault/target: does not name selected_record_plan_order[0]",
		"fault position is architecture-large":               "retained_record_fault/position_index: want 0",
		"middle fault position differs":                      "retained_record_fault/position_index: want 1",
		"middle fault target differs":                        "retained_record_fault/target: does not name selected_record_plan_order[1]",
		"last fault position differs":                        "retained_record_fault/position_index: want 2",
		"last fault target differs":                          "retained_record_fault/target: does not name selected_record_plan_order[2]",
	}
	for _, name := range slices.Sorted(maps.Keys(mutate)) {
		t.Run(name, func(t *testing.T) {
			reason, named := want[name]
			if !named {
				t.Fatalf("mutation %q has no expected reason: a table entry without one asserts nothing", name)
			}
			doc := cp2AuthorityControl(t)
			mutate[name](t, doc)
			err := cp2ValidateAuthorityDoc(t, doc)
			if err == nil {
				t.Fatalf("mutation %q was accepted", name)
			}
			if !strings.Contains(err.Error(), reason) {
				t.Errorf("mutation %q: error = %v, want it to contain %q", name, err, reason)
			}
		})
	}
}

func cp2ResolvedValueOf(t *testing.T, d, c map[string]any, image, field string) map[string]any {
	t.Helper()
	alias := cp2CaseImage(t, c, image)["direct_fields"].(map[string]any)[field].(string)
	entry, ok := d["resolved_values"].(map[string]any)[alias].(map[string]any)
	if !ok {
		t.Fatalf("resolved alias %q is absent", alias)
	}
	return entry
}

func TestCanonicalPipelineV2NullResultRowsStayExpressible(t *testing.T) {
	for _, tc := range []struct {
		label, row, key, value, truth string
		unnamed                       []string
	}{
		{"wire disposed", "C01-SIDE-001", "wire_disposition", "CHECKSUM_REJECT", "OLD", nil},
		{"recovery", "C01-DIRECT-001", "recovery_outcome", "identity_proven_route1", "NOT_APPLICABLE", []string{"R1208_DIRECT_001_MAIN_B1_HASH", "R1208_DIRECT_001_MAIN_DA_ID_1"}},
	} {
		t.Run(tc.label, func(t *testing.T) {
			doc := cp2AuthorityControl(t)
			for _, alias := range tc.unnamed {
				delete(doc["fixtures"].(map[string]any), alias)
			}
			expected := cp2AuthorityCase(t, doc, tc.row, "MAIN")["expected"].(map[string]any)
			expected["result"], expected["pipeline_reached"] = nil, false
			expected[tc.key], expected["commit_truth"] = tc.value, tc.truth
			expected["canonical_applied_blocks"] = nil
			expected["canonical_counters"] = map[string]any{"accepted_delta": "0", "rejected_delta": "0"}
			expected["rpc_projection"] = map[string]any{
				"class": "NOT_REACHED", "http": nil, "commit_state": nil, "mined": "not_applicable",
				"success_identity": "not_applicable", "error_class": nil, "phase": "not_reached",
			}
			if err := cp2ValidateAuthorityDoc(t, doc); err != nil {
				t.Fatalf("%s row must stay expressible: %v", tc.label, err)
			}
		})
	}
}

func TestCanonicalPipelineV2ProbeFile(t *testing.T) {
	path := os.Getenv("RUBIN_CP2_PROBE_FILE")
	if path == "" {
		t.Skip("RUBIN_CP2_PROBE_FILE is unset")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read probe file: %v", err)
	}
	var doc map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("probe file is not one JSON document: %v", err)
	}
	payload := cp2R1208Payload{
		ClosureBindings: map[string]string{},
		ImageManifest:   cpMap{},
		SummaryManifest: cpMap{},
	}
	if meta, ok := doc["_meta"].(map[string]any); ok {
		if epoch, ok := meta["closure_epoch"].(map[string]any); ok {
			for _, k := range []string{
				"closure_manifest_version", "manifest_root_sha256", "row_case_design_hash",
				"input_schema_design_hash", "expected_projection_design_hash",
				"image_manifest_hash", "summary_manifest_hash", "mutation_assignment_hash",
			} {
				if v, ok := epoch[k].(string); ok {
					payload.ClosureBindings[k] = v
				}
			}
		}
	}
	remarshal(t, doc["image_manifest"], &payload.ImageManifest)
	remarshal(t, doc["summary_manifest"], &payload.SummaryManifest)
	remarshal(t, doc["fixtures"], &payload.Fixtures)
	remarshal(t, doc["resolved_values"], &payload.ResolvedValues)
	rows, _ := doc["rows"].([]any)
	for _, row := range rows {
		encoded, err := json.Marshal(row)
		if err != nil {
			t.Fatalf("re-encode probe row: %v", err)
		}
		payload.Rows = append(payload.Rows, encoded)
	}
	if err := cp2ValidateR1208Payload(payload); err != nil {
		t.Fatalf("probe file rejected: %v", err)
	}
}

func remarshal(t *testing.T, from any, into any) {
	t.Helper()
	raw, err := json.Marshal(from)
	if err != nil {
		t.Fatalf("re-encode probe section: %v", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(into); err != nil {
		t.Fatalf("decode probe section: %v", err)
	}
}

func TestCanonicalPipelineV2AliasNamespacesCannotCollide(t *testing.T) {
	composed := cp2ComposedAlias("tip_hash", "C01-DIRECT-001/MAIN", "new")
	if !strings.Contains(composed, "@") {
		t.Fatalf("composed alias %q carries no @, the argument does not hold", composed)
	}
	if cp2UpperTokenRE.MatchString(composed) {
		t.Errorf("catalog alias grammar accepts the composed key %q", composed)
	}
	for _, s := range []string{"A@B", "A:B", "A/B"} {
		if cp2UpperTokenRE.MatchString(s) {
			t.Errorf("catalog alias grammar accepts %q, which a composed key may contain", s)
		}
	}
	payload, err := cp2DecodeAuthority(cp2AuthoritySource, cp2AuthoritySourceSHA256)
	if err != nil {
		t.Fatalf("decode authority: %v", err)
	}
	for name := range payload.ResolvedValues {
		if _, clash := payload.Fixtures[name]; clash {
			t.Fatalf("alias %q is in both namespaces", name)
		}
	}
}

func buildDevnetGrowthTransferFixture(t *testing.T, fee uint64) (*fixtureFile, string) {
	t.Helper()
	ownerKP := mustKeypair("owner")
	defer ownerKP.Close()
	destKP := mustKeypair("dest")
	defer destKP.Close()

	ownerCov := p2pkCovenantData(ownerKP.PubkeyBytes())
	destCov := p2pkCovenantData(destKP.PubkeyBytes())
	var prevTxid [32]byte
	for i := range prevTxid {
		prevTxid[i] = 0x5a
	}
	const inValue = devnetEvidenceInputValue
	const payValue = uint64(100_000)
	const splitValue = uint64(200_000)
	changeValue := inValue - payValue - splitValue - fee

	tx := &consensus.Tx{
		Version: 1,
		TxKind:  0x00,
		TxNonce: 1,
		Inputs:  []consensus.TxInput{{PrevTxid: prevTxid, PrevVout: 0, Sequence: 0}},
		Outputs: []consensus.TxOutput{
			{Value: payValue, CovenantType: consensus.COV_TYPE_P2PK, CovenantData: destCov},
			{Value: changeValue, CovenantType: consensus.COV_TYPE_P2PK, CovenantData: ownerCov},
			{Value: splitValue, CovenantType: consensus.COV_TYPE_P2PK, CovenantData: ownerCov},
		},
		Locktime: 0,
	}
	devnetChainID := node.DevnetGenesisChainID()
	sig := mustSignInputDigest("DEVNET-GROWTH-V", "input0", ownerKP, tx, 0, inValue, devnetChainID)
	tx.Witness = []consensus.WitnessItem{{SuiteID: consensus.SUITE_ID_ML_DSA_87, Pubkey: ownerKP.PubkeyBytes(), Signature: sig}}
	raw := mustTxBytes(tx)
	parsed, txid, _, consumed, err := consensus.ParseTx(raw)
	if err != nil || consumed != len(raw) {
		t.Fatalf("ParseTx growth transfer: consumed=%d len=%d err=%v", consumed, len(raw), err)
	}
	utxoSet := map[consensus.Outpoint]consensus.UtxoEntry{
		{Txid: prevTxid, Vout: 0}: {
			Value:             inValue,
			CovenantType:      consensus.COV_TYPE_P2PK,
			CovenantData:      ownerCov,
			CreationHeight:    1,
			CreatedByCoinbase: true,
		},
	}
	summary, err := consensus.ApplyNonCoinbaseTxBasic(parsed, txid, maps.Clone(utxoSet), 101, 1000, devnetChainID)
	if err != nil {
		t.Fatalf("ApplyNonCoinbaseTxBasic growth transfer: %v", err)
	}
	if summary.Fee != consensus.Uint128FromU64(fee) {
		t.Fatalf("consensus fee = %s, want %d", summary.Fee.String(), fee)
	}
	txHex := hex.EncodeToString(raw)
	f := &fixtureFile{
		Gate: "devnet-growth-v",
		Vectors: []map[string]any{{
			"id":     "DEVNET-GROWTH-V",
			"tx_hex": txHex,
			"utxos": []any{map[string]any{
				"txid":          hex.EncodeToString(prevTxid[:]),
				"vout":          json.Number("0"),
				"value":         json.Number("0"),
				"covenant_type": json.Number("0"),
				"covenant_data": hex.EncodeToString(ownerCov),
			}},
		}},
	}
	return f, txHex
}

func TestDevnetMemberPriceCommittedArtifactsClearMargin(t *testing.T) {
	repoRoot, err := repoRootFromGoModule()
	if err != nil {
		t.Fatalf("repoRoot: %v", err)
	}
	cases := []struct {
		file      string
		id        string
		wantW     uint64
		wantDelta int64
		wantReq   uint64
	}{
		{"devnet-htlc-claim-01.json", "DEVNET-HTLC-CLAIM-01", 7_716, -72, 15_432},
		{"devnet-multisig-spend-01.json", "DEVNET-MULTISIG-SPEND-01", 7_653, -1, 15_306},
		{"devnet-vault-create-01.json", "DEVNET-VAULT-CREATE-01", 7_921, 67, 15_842},
	}
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			path := filepath.Join(repoRoot, "conformance", "fixtures", "devnet", tc.file)
			rawBefore, readErr := os.ReadFile(path)
			if readErr != nil {
				t.Fatalf("read %s: %v", tc.file, readErr)
			}
			f, decErr := decodeFixture(rawBefore)
			if decErr != nil {
				t.Fatalf("decode %s: %v", tc.file, decErr)
			}
			v := findVector(f, tc.id)
			tx, parseErr := parseDevnetEvidenceTx(tc.id, v)
			if parseErr != nil {
				t.Fatalf("parseDevnetEvidenceTx: %v", parseErr)
			}
			utxos := anyToSliceMap(v["utxos"])
			resolved, resErr := resolveDevnetEvidenceInput(tc.id, utxos[0], tx, devnetEvidenceInputValue)
			if resErr != nil {
				t.Fatalf("resolveDevnetEvidenceInput: %v", resErr)
			}
			w, _, _, wErr := consensus.TxWeightAndStats(tx)
			if wErr != nil || w != tc.wantW {
				t.Fatalf("weight = (%d, %v), want (%d, nil)", w, wErr, tc.wantW)
			}
			delta, dErr := memberprice.StateDelta(tx, resolved)
			if dErr != nil || delta != tc.wantDelta {
				t.Fatalf("stateDelta = (%d, %v), want (%d, nil)", delta, dErr, tc.wantDelta)
			}
			eff, unitPrice, qErr := memberprice.Quote(w, delta, memberprice.DefaultRateP)
			if qErr != nil || eff != tc.wantW {
				t.Fatalf("Quote = (%d, %s, %v), want eff=%d", eff, unitPrice.String(), qErr, tc.wantW)
			}
			req, ok := memberprice.CheckedMulU64(unitPrice, devnetEvidenceMinFeeMarginFactor)
			if !ok || req != consensus.Uint128FromU64(tc.wantReq) {
				t.Fatalf("required margin = (%s, %v), want (%d, true)", req.String(), ok, tc.wantReq)
			}
			pinDevnetEvidenceFeeMetadata(f, tc.id, devnetEvidenceInputValue, devnetEvidenceOutputValue)
			rawAfter, marErr := json.MarshalIndent(f, "", "  ")
			if marErr != nil {
				t.Fatalf("marshal %s: %v", tc.file, marErr)
			}
			rawAfter = append(rawAfter, '\n')
			if !bytes.Equal(rawAfter, rawBefore) {
				t.Fatalf("%s fixture bytes drifted after pinDevnetEvidenceFeeMetadata", tc.file)
			}
		})
	}
}

func TestDevnetMemberPriceSignedGrowthTransferMargin(t *testing.T) {
	skipIfMLDSA87DERUnavailable(t)
	if sub := os.Getenv("DEVNET_MEMBER_PRICE_SUBPROC"); sub != "" {
		switch sub {
		case "below_margin_31313":
			const fee = uint64(31_313)
			f, _ := buildDevnetGrowthTransferFixture(t, fee)
			pinDevnetEvidenceFeeMetadata(f, "DEVNET-GROWTH-V", devnetEvidenceInputValue, devnetEvidenceInputValue-fee)
		case "sum_mismatch":
			const fee = uint64(31_314)
			f, _ := buildDevnetGrowthTransferFixture(t, fee)
			pinDevnetEvidenceFeeMetadata(f, "DEVNET-GROWTH-V", devnetEvidenceInputValue, devnetEvidenceInputValue-fee-1)
		default:
			t.Fatalf("unexpected subprocess case %q", sub)
		}
		return
	}

	runSubproc := func(t *testing.T, subcase string, wantSubstr string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestDevnetMemberPriceSignedGrowthTransferMargin$")
		cmd.Env = append(os.Environ(), "DEVNET_MEMBER_PRICE_SUBPROC="+subcase)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err := cmd.Run()
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() == 0 {
			t.Fatalf("subcase %s: expected non-zero exit, err=%v stdout=%q stderr=%q", subcase, err, stdout.String(), stderr.String())
		}
		if !strings.Contains(stderr.String(), wantSubstr) {
			t.Fatalf("subcase %s: stderr=%q, want substring %q (stdout=%q)", subcase, stderr.String(), wantSubstr, stdout.String())
		}
	}

	t.Run("below_margin_31313_fails", func(t *testing.T) {
		runSubproc(t, "below_margin_31313", "fatal: DEVNET-GROWTH-V: fee=31313 below required=31314")
	})

	t.Run("at_margin_31314_succeeds", func(t *testing.T) {
		const fee = uint64(31_314)
		f, origTxHex := buildDevnetGrowthTransferFixture(t, fee)
		pinDevnetEvidenceFeeMetadata(f, "DEVNET-GROWTH-V", devnetEvidenceInputValue, devnetEvidenceInputValue-fee)
		v := findVector(f, "DEVNET-GROWTH-V")
		if gotHex, ok := v["tx_hex"].(string); !ok || gotHex != origTxHex {
			t.Fatal("tx_hex changed during pinDevnetEvidenceFeeMetadata")
		}
		if gotFee, ok := v["expect_fee"].(float64); !ok || gotFee != float64(fee) {
			t.Fatalf("expect_fee = %#v, want %v", v["expect_fee"], float64(fee))
		}
		utxos := anyToSliceMap(v["utxos"])
		if gotIn, ok := utxos[0]["value"].(float64); !ok || gotIn != float64(devnetEvidenceInputValue) {
			t.Fatalf("utxos[0].value = %#v, want %v", utxos[0]["value"], float64(devnetEvidenceInputValue))
		}
	})

	t.Run("sum_mismatch_fails", func(t *testing.T) {
		runSubproc(t, "sum_mismatch", "does not match outValue")
	})
}

func TestDevnetMemberPriceMetadataGuardRejections(t *testing.T) {
	skipIfMLDSA87DERUnavailable(t)
	f, txHex := buildDevnetGrowthTransferFixture(t, 31_314)
	v := findVector(f, "DEVNET-GROWTH-V")
	tx, err := parseDevnetEvidenceTx("DEVNET-GROWTH-V", v)
	if err != nil {
		t.Fatalf("parseDevnetEvidenceTx control: %v", err)
	}
	utxo := maps.Clone(anyToSliceMap(v["utxos"])[0])

	if _, err := parseDevnetEvidenceTx("ID", map[string]any{"tx_hex": 123}); err == nil {
		t.Fatal("non-string tx_hex accepted")
	}
	if _, err := parseDevnetEvidenceTx("ID", map[string]any{"tx_hex": "zz"}); err == nil {
		t.Fatal("invalid hex tx_hex accepted")
	}
	if _, err := parseDevnetEvidenceTx("ID", map[string]any{"tx_hex": txHex + "zz"}); err == nil || !strings.Contains(err.Error(), "decode tx_hex") {
		t.Fatalf("tx_hex with trailing invalid hex = %v, want decode tx_hex error", err)
	}
	if _, err := parseDevnetEvidenceTx("ID", map[string]any{"tx_hex": "01"}); err == nil {
		t.Fatal("truncated tx_hex accepted")
	}
	if _, err := parseDevnetEvidenceTx("ID", map[string]any{"tx_hex": ""}); err == nil || !strings.Contains(err.Error(), "parse emitted tx") {
		t.Fatalf("empty tx_hex = %v, want parse emitted tx error", err)
	}
	if _, err := parseDevnetEvidenceTx("ID", map[string]any{"tx_hex": txHex + "00"}); err == nil {
		t.Fatal("tx_hex with trailing byte accepted")
	}
	if err := checkDevnetEvidenceOutputSum("ID", []consensus.TxOutput{{Value: math.MaxUint64}, {Value: 1}}, 0); err == nil {
		t.Fatal("overflowing output sum accepted")
	}
	if err := checkDevnetEvidenceOutputSum("ID", tx.Outputs, 1); err == nil {
		t.Fatal("disagreeing output sum accepted")
	}
	if err := checkDevnetEvidenceOutputSum("ID", tx.Outputs, devnetEvidenceInputValue-31_314+1); err == nil {
		t.Fatal("outValue above emitted output sum accepted")
	}
	if _, err := resolveDevnetEvidenceInput("ID", utxo, &consensus.Tx{}, devnetEvidenceInputValue); err == nil {
		t.Fatal("zero-input tx accepted")
	}
	if _, err := resolveDevnetEvidenceInput("ID", utxo, &consensus.Tx{Inputs: []consensus.TxInput{tx.Inputs[0], tx.Inputs[0]}}, devnetEvidenceInputValue); err == nil {
		t.Fatal("two-input tx accepted")
	}
	badTxid := maps.Clone(utxo)
	badTxid["txid"] = strings.Repeat("aa", 32)
	if _, err := resolveDevnetEvidenceInput("ID", badTxid, tx, devnetEvidenceInputValue); err == nil {
		t.Fatal("mismatched input txid accepted")
	}
	badVout := maps.Clone(utxo)
	badVout["vout"] = json.Number("1")
	if _, err := resolveDevnetEvidenceInput("ID", badVout, tx, devnetEvidenceInputValue); err == nil {
		t.Fatal("mismatched input vout accepted")
	}
	badHex32 := maps.Clone(utxo)
	badHex32["txid"] = "abcd"
	if _, err := resolveDevnetEvidenceInput("ID", badHex32, tx, devnetEvidenceInputValue); err == nil {
		t.Fatal("short txid hex accepted")
	}
	badLongHex32 := maps.Clone(utxo)
	badLongHex32["txid"] = strings.Repeat("5a", 33)
	if _, err := resolveDevnetEvidenceInput("ID", badLongHex32, tx, devnetEvidenceInputValue); err == nil {
		t.Fatal("33-byte txid hex accepted")
	}
	badHexChars := maps.Clone(utxo)
	badHexChars["txid"] = strings.Repeat("5a", 32) + "zz"
	if _, err := resolveDevnetEvidenceInput("ID", badHexChars, tx, devnetEvidenceInputValue); err == nil {
		t.Fatal("non-hex txid accepted")
	}
	badTxidType := maps.Clone(utxo)
	badTxidType["txid"] = 7
	if _, err := resolveDevnetEvidenceInput("ID", badTxidType, tx, devnetEvidenceInputValue); err == nil {
		t.Fatal("non-string txid accepted")
	}
	badVoutType := maps.Clone(utxo)
	badVoutType["vout"] = "bad"
	if _, err := resolveDevnetEvidenceInput("ID", badVoutType, tx, devnetEvidenceInputValue); err == nil {
		t.Fatal("non-numeric vout accepted")
	}
	badCovTypeStr := maps.Clone(utxo)
	badCovTypeStr["covenant_data"] = 7
	if _, err := resolveDevnetEvidenceInput("ID", badCovTypeStr, tx, devnetEvidenceInputValue); err == nil {
		t.Fatal("non-string covenant_data accepted")
	}
	badCovHex := maps.Clone(utxo)
	badCovHex["covenant_data"] = "zz"
	if _, err := resolveDevnetEvidenceInput("ID", badCovHex, tx, devnetEvidenceInputValue); err == nil {
		t.Fatal("invalid covenant_data hex accepted")
	}
	badCovType := maps.Clone(utxo)
	badCovType["covenant_type"] = json.Number("65536")
	if _, err := resolveDevnetEvidenceInput("ID", badCovType, tx, devnetEvidenceInputValue); err == nil {
		t.Fatal("covenant_type above uint16 accepted")
	}
	badCovTypeParse := maps.Clone(utxo)
	badCovTypeParse["covenant_type"] = "bad"
	if _, err := resolveDevnetEvidenceInput("ID", badCovTypeParse, tx, devnetEvidenceInputValue); err == nil {
		t.Fatal("non-numeric covenant_type accepted")
	}
	noCovType := maps.Clone(utxo)
	delete(noCovType, "covenant_type")
	altResolved, err := resolveDevnetEvidenceInput("ID", noCovType, tx, 2_000_000)
	if err != nil {
		t.Fatalf("omitted covenant_type rejected: %v", err)
	}
	op0 := consensus.Outpoint{Txid: tx.Inputs[0].PrevTxid, Vout: tx.Inputs[0].PrevVout}
	if altResolved[op0].Value != 2_000_000 {
		t.Fatalf("resolved input value = %d, want 2000000", altResolved[op0].Value)
	}
	maxCovType := maps.Clone(utxo)
	maxCovType["covenant_type"] = json.Number("65535")
	if resolvedMax, err := resolveDevnetEvidenceInput("ID", maxCovType, tx, devnetEvidenceInputValue); err != nil || resolvedMax[op0].CovenantType != math.MaxUint16 {
		t.Fatalf("uint16 max covenant_type = (%+v, %v), want CovenantType=65535", resolvedMax, err)
	}
	if err := checkDevnetEvidenceFeeMargin("ID", 100_000, nil, nil); err == nil {
		t.Fatal("nil tx accepted in fee margin guard")
	}
	if err := checkDevnetEvidenceQuotedMargin("ID", 100_000, 0, 0); err == nil {
		t.Fatal("zero weight accepted in margin guard")
	}
	if err := checkDevnetEvidenceQuotedMargin("ID", 100_000, 100, math.MaxInt64); err == nil {
		t.Fatal("overflowing state delta accepted in margin guard")
	}
	corruptResolved := map[consensus.Outpoint]consensus.UtxoEntry{
		{Txid: tx.Inputs[0].PrevTxid, Vout: tx.Inputs[0].PrevVout}: {
			Value:        devnetEvidenceInputValue,
			CovenantType: consensus.COV_TYPE_P2PK,
			CovenantData: make([]byte, consensus.MAX_COVENANT_DATA_PER_OUTPUT+1),
		},
	}
	if err := checkDevnetEvidenceFeeMargin("ID", 100_000, tx, corruptResolved); err == nil {
		t.Fatal("corrupt input covenant_data accepted in fee margin guard")
	}
}
