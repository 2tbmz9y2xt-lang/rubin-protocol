package consensus

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func resetOpenSSLBootstrapStateForTests() {
	opensslBootstrapOnce = sync.Once{}
	opensslBootstrapErr = nil
	opensslConsensusInitOnce = sync.Once{}
	opensslConsensusInitErr = nil
	opensslBootstrapFn = opensslBootstrap
	opensslConsensusInitFn = opensslConsensusInit
}

type cvU06Fixture struct {
	txBytes, badTxBytes, pub, sig []byte
	validDigest, badDigest        [32]byte
	utxos                         map[Outpoint]UtxoEntry
	height, mtp, expectFee        uint64
}

func mustNoErr(t *testing.T, label string, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", label, err)
	}
}

func expectVerify(t *testing.T, label string, want bool) func(bool, error) {
	return func(ok bool, err error) {
		t.Helper()
		if err != nil || ok != want {
			t.Fatalf("%s=(%v, %v), want (%v, nil)", label, ok, err, want)
		}
	}
}

func expectFalseTxErr(t *testing.T, code ErrorCode, msg string, cause TxErrorCause) func(bool, error) {
	return func(ok bool, err error) {
		t.Helper()
		if ok {
			t.Fatalf("got ok=true, want false (%s: %s)", code, msg)
		}
		mustTxErrorCause(t, err, code, msg, cause)
	}
}

func assertPreInitRefusals(t *testing.T, calls *int) {
	t.Helper()
	b, pub, sig := []byte{1}, make([]byte, ML_DSA_87_PUBKEY_BYTES), make([]byte, ML_DSA_87_SIG_BYTES)
	checkEmpty := func(alg string, p, s, m []byte, want string) {
		t.Helper()
		if ok, err := opensslVerifySigOneShot(alg, p, s, m); ok || err == nil || err.Error() != want {
			t.Fatalf("opensslVerifySigOneShot(%q)=(%v, %v), want (false, %q)", alg, ok, err, want)
		}
	}
	checkEmpty("", b, b, b, "openssl: empty algorithm")
	checkEmpty("ML-DSA-87", nil, b, b, "openssl: empty pubkey")
	checkEmpty("ML-DSA-87", b, nil, b, "openssl: empty signature")
	checkEmpty("ML-DSA-87", b, b, nil, "openssl: empty message")
	expectVerify(t, "VerifyMLDSA87Digest32 bad pub len", false)(VerifyMLDSA87Digest32(pub[:len(pub)-1], sig, [32]byte{}))
	expectVerify(t, "VerifyMLDSA87Digest32 bad sig len", false)(VerifyMLDSA87Digest32(pub, sig[:len(sig)-1], [32]byte{}))
	expectFalseTxErr(t, TX_ERR_SIG_ALG_INVALID, "verify_sig: unsupported suite_id=0xff", TxErrorCauseUnspecified)(verifySig(0xff, b, b, [32]byte{}))
	expectFalseTxErr(t, TX_ERR_SIG_ALG_INVALID, "verify_sig: unsupported suite_id", TxErrorCauseUnspecified)(verifySigWithRegistry(0x7e, pub, sig, [32]byte{}, DefaultSuiteRegistry()))
	orig := defaultRuntimeSuiteRegistryForVerification
	defer func() { defaultRuntimeSuiteRegistryForVerification = orig }()
	defaultRuntimeSuiteRegistryForVerification = func() *SuiteRegistry { return NewSuiteRegistryFromParams(nil) }
	expectFalseTxErr(t, TX_ERR_SIG_ALG_INVALID, "verify_sig: default runtime registry drift", TxErrorCauseLocalCryptoBackendFault)(verifySigWithRegistry(SUITE_ID_ML_DSA_87, pub, sig, [32]byte{}, nil))
	if *calls != 0 {
		t.Fatalf("pre-init refusals invoked init %d times, want 0", *calls)
	}
}

func parseCVU06Tuple(t *testing.T, raw []byte, inVal uint64) ([]byte, []byte, [32]byte) {
	t.Helper()
	tx, _, _, n, err := ParseTx(raw)
	if err != nil || n != len(raw) {
		t.Fatalf("ParseTx(CV-U-06) consumed=%d/%d err=%v", n, len(raw), err)
	}
	digest, err := SighashV1DigestWithType(tx, 0, inVal, [32]byte{}, SIGHASH_ALL)
	mustNoErr(t, "SighashV1DigestWithType(CV-U-06)", err)
	if len(tx.Witness) != 1 || tx.Witness[0].SuiteID != SUITE_ID_ML_DSA_87 || len(tx.Witness[0].Pubkey) != ML_DSA_87_PUBKEY_BYTES || len(tx.Witness[0].Signature) != ML_DSA_87_SIG_BYTES+1 || tx.Witness[0].Signature[ML_DSA_87_SIG_BYTES] != SIGHASH_ALL {
		t.Fatalf("unexpected CV-U-06 witness count=%d", len(tx.Witness))
	}
	return tx.Witness[0].Pubkey, tx.Witness[0].Signature[:ML_DSA_87_SIG_BYTES], digest
}

func loadCVU06Fixture(t *testing.T) cvU06Fixture {
	t.Helper()
	raw, err := os.ReadFile("../../../conformance/fixtures/CV-UTXO-BASIC.json")
	mustNoErr(t, "read CV-UTXO-BASIC.json", err)
	var doc struct {
		Vectors []struct {
			ID             string
			Height         uint64
			BlockTimestamp uint64   `json:"block_timestamp"`
			ExpectFee      *Uint128 `json:"expect_fee"`
			TxHex          string   `json:"tx_hex"`
			Utxos          []utxoJ
		}
	}
	mustNoErr(t, "unmarshal CV-UTXO-BASIC.json", json.Unmarshal(raw, &doc))
	for _, v := range doc.Vectors {
		if v.ID != "CV-U-06" {
			continue
		}
		txBytes, err := hex.DecodeString(v.TxHex)
		mustNoErr(t, "decode CV-U-06 tx_hex", err)
		if len(v.Utxos) != 1 || len(txBytes) != 7333 || txBytes[5] != 0x01 || v.ExpectFee == nil || v.ExpectFee.Hi != 0 {
			t.Fatalf("unexpected CV-U-06 shape utxos=%d len=%d", len(v.Utxos), len(txBytes))
		}
		badTx := append([]byte(nil), txBytes...)
		badTx[5] = 0x02
		pub, sig, validDigest := parseCVU06Tuple(t, txBytes, v.Utxos[0].Value)
		_, _, badDigest := parseCVU06Tuple(t, badTx, v.Utxos[0].Value)
		if validDigest == badDigest {
			t.Fatal("CV-U-06 nonce mutation produced identical digest")
		}
		return cvU06Fixture{txBytes: txBytes, badTxBytes: badTx, pub: pub, sig: sig, validDigest: validDigest, badDigest: badDigest, utxos: buildUtxoMapFromVectorJSON(t, v.Utxos), height: v.Height, mtp: v.BlockTimestamp, expectFee: v.ExpectFee.Lo}
	}
	t.Fatal("CV-U-06 missing from CV-UTXO-BASIC.json")
	return cvU06Fixture{}
}

func resolveOpenSSLBundlePaths(t *testing.T) (string, string) {
	t.Helper()
	prefix := strings.TrimSpace(os.Getenv("OPENSSL_DIR"))
	if _, err := os.Stat(filepath.Join(prefix, "ssl", "openssl-fips.cnf")); prefix == "" || err != nil {
		raw, rErr := os.ReadFile("../../../scripts/crypto/openssl/VERSION")
		home, hErr := os.UserHomeDir()
		mustNoErr(t, "resolve openssl bundle paths", errors.Join(rErr, hErr))
		prefix = filepath.Join(home, ".cache", "rubin-openssl", "bundle-"+strings.TrimSpace(string(raw)))
	}
	conf := filepath.Join(prefix, "ssl", "openssl-fips.cnf")
	_, err := os.Stat(conf)
	mustNoErr(t, "stat "+conf, err)
	for _, mods := range []string{filepath.Join(prefix, "lib", "ossl-modules"), filepath.Join(prefix, "lib64", "ossl-modules")} {
		if info, sErr := os.Stat(mods); sErr == nil && info.IsDir() {
			return conf, mods
		}
	}
	t.Fatalf("bundle ossl-modules missing under %s", prefix)
	return "", ""
}

func ownedCtxPath(t *testing.T, dir, name, body string) string {
	t.Helper()
	path, err := filepath.Abs(filepath.Join(dir, name))
	mustNoErr(t, "abs "+name, err)
	if body == "" {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected %s absent, stat err=%v", path, err)
		}
		return path
	}
	mustNoErr(t, "write "+path, os.WriteFile(path, []byte(body), 0o600))
	if got, err := os.ReadFile(path); err != nil || string(got) != body {
		t.Fatalf("readback mismatch for %s: %v", path, err)
	}
	return path
}

func runOwnedContextChildProc(t *testing.T, parentName, scName string, extra []string) {
	t.Helper()
	exe, err := os.Executable()
	mustNoErr(t, "os.Executable", err)
	env, skip := []string{"RUBIN_OWNED_CTX_CHILD_CASE=" + scName}, map[string]bool{"RUBIN_OPENSSL_FIPS_MODE": true, "RUBIN_OPENSSL_CONF": true, "RUBIN_OPENSSL_MODULES": true, "OPENSSL_CONF": true, "OPENSSL_MODULES": true, "RUBIN_OWNED_CTX_CHILD_CASE": true}
	for _, kv := range os.Environ() {
		if k, _, _ := strings.Cut(kv, "="); !skip[k] {
			env = append(env, kv)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^"+parentName+"$", "-test.count=1", "-test.v")
	cmd.Env = append(env, extra...)
	outBytes, err := cmd.CombinedOutput()
	if out := string(outBytes); err != nil || strings.Contains(out, "--- SKIP:") || !strings.Contains(out, "OWNED_CTX_CHILD_DONE="+scName) {
		t.Fatalf("child %s/%s failed err=%v:\n%s", parentName, scName, err, out)
	}
}

func assertTxErrPrefix(t *testing.T, err error, code ErrorCode, prefix string, cause TxErrorCause) *TxError {
	t.Helper()
	var txErr *TxError
	if !errors.As(err, &txErr) || txErr.Code != code || !strings.HasPrefix(txErr.Msg, prefix) || txErr.Cause() != cause || txErr.Error() != string(code)+": "+txErr.Msg {
		t.Fatalf("err=%v (%T), want (%s, prefix %q, cause=%d)", err, err, code, prefix, cause)
	}
	return txErr
}

func assertVerifyCVU06Entries(t *testing.T, fix cvU06Fixture, digest [32]byte, want bool, wantCacheLen int) {
	t.Helper()
	expectVerify(t, "VerifyMLDSA87Digest32", want)(VerifyMLDSA87Digest32(fix.pub, fix.sig, digest))
	expectVerify(t, "verifySig", want)(verifySig(SUITE_ID_ML_DSA_87, fix.pub, fix.sig, digest))
	expectVerify(t, "verifySigWithRegistry", want)(verifySigWithRegistry(SUITE_ID_ML_DSA_87, fix.pub, fix.sig, digest, nil))
	cache := NewSigCache(4)
	expectVerify(t, "verifySigWithRegistryCache", want)(verifySigWithRegistryCache(SUITE_ID_ML_DSA_87, fix.pub, fix.sig, digest, nil, cache))
	if cache.Len() != wantCacheLen || cache.Misses() != 1 {
		t.Fatalf("cache len=%d misses=%d, want %d and 1", cache.Len(), cache.Misses(), wantCacheLen)
	}
}

func assertConsensusCVU06Repeat(t *testing.T, fix cvU06Fixture) {
	t.Helper()
	expectVerify(t, "VerifyMLDSA87Digest32 repeat", true)(VerifyMLDSA87Digest32(fix.pub, fix.sig, fix.validDigest))
	if checked, err := CheckTransaction(fix.txBytes, cloneUtxoSet(fix.utxos), fix.height, fix.mtp, [32]byte{}); err != nil || checked == nil || checked.Fee.Lo != fix.expectFee || checked.Fee.Hi != 0 {
		t.Fatalf("CheckTransaction valid=(%v, %v), want fee=%d", checked, err, fix.expectFee)
	}
}

func assertConsensusCVU06(t *testing.T, fix cvU06Fixture) {
	t.Helper()
	assertVerifyCVU06Entries(t, fix, fix.validDigest, true, 1)
	assertConsensusCVU06Repeat(t, fix)
	assertVerifyCVU06Entries(t, fix, fix.badDigest, false, 0)
	checked, err := CheckTransaction(fix.badTxBytes, cloneUtxoSet(fix.utxos), fix.height, fix.mtp, [32]byte{})
	if checked != nil {
		t.Fatal("CheckTransaction nonce=2 returned non-nil result")
	}
	mustTxErrorCause(t, err, TX_ERR_SIG_INVALID, "CORE_P2PK signature invalid", TxErrorCauseUnspecified)
	assertConsensusCVU06Repeat(t, fix)
}

func assertOperatorSignTwice(t *testing.T) func() {
	t.Helper()
	kp, err := NewMLDSA87Keypair()
	mustNoErr(t, "NewMLDSA87Keypair", err)
	t.Cleanup(kp.Close)
	d1, d2 := [32]byte{0x11}, [32]byte{0x22}
	s1, err1 := kp.SignDigest32(d1)
	s2, err2 := kp.SignDigest32(d2)
	mustNoErr(t, "SignDigest32", errors.Join(err1, err2))
	return func() {
		expectVerify(t, "operator sig1", true)(VerifyMLDSA87Digest32(kp.PubkeyBytes(), s1, d1))
		expectVerify(t, "operator sig2", true)(VerifyMLDSA87Digest32(kp.PubkeyBytes(), s2, d2))
		kp.Close()
	}
}

func assertOperatorFail(t *testing.T, prefix string, cached bool) {
	t.Helper()
	kp, err1 := NewMLDSA87Keypair()
	if kp != nil || err1 == nil {
		kp.Close()
		t.Fatalf("NewMLDSA87Keypair=(%v, %v), want failure", kp, err1)
	}
	if prefix == "" {
		return
	}
	txErr := assertTxErrPrefix(t, err1, TX_ERR_PARSE, prefix, TxErrorCauseUnspecified)
	if (!cached && txErr.Msg != prefix) || (cached && any(ensureOpenSSLBootstrap()) != any(err1)) {
		t.Fatalf("bootstrap fail cached=%v msg=%q err=%v", cached, txErr.Msg, err1)
	}
}

func assertConsensusInitCryptoFailureLatched(t *testing.T, fix cvU06Fixture) {
	t.Helper()
	const pfx = "openssl consensus init: OPENSSL_init_crypto failed"
	check := func(ok bool, err error) error {
		txErr := assertTxErrPrefix(t, err, TX_ERR_PARSE, pfx, TxErrorCauseLocalCryptoBackendFault)
		if ok || (txErr.Msg != pfx && !strings.HasPrefix(txErr.Msg, pfx+": ")) {
			t.Fatalf("consensus init=(%v, %q)", ok, txErr.Msg)
		}
		return err
	}
	err1 := check(VerifyMLDSA87Digest32(fix.pub, fix.sig, fix.validDigest))
	ok2, err2 := VerifyMLDSA87Digest32(fix.pub, fix.sig, fix.validDigest)
	checked3, err3 := CheckTransaction(fix.txBytes, cloneUtxoSet(fix.utxos), fix.height, fix.mtp, [32]byte{})
	resetOpenSSLBootstrapStateForTests()
	if err4 := check(VerifyMLDSA87Digest32(fix.pub, fix.sig, fix.validDigest)); ok2 || checked3 != nil || any(err2) != any(err1) || any(err3) != any(err1) || err4.Error() != err1.Error() {
		t.Fatalf("latched mismatch: verify=(%v, %v) check=(%v, %v) postReset=%v want=%v", ok2, err2, checked3, err3, err4, err1)
	}
}
