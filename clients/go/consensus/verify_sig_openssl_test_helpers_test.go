package consensus

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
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

func mustVal[T any](t *testing.T, label string) func(T, error) T {
	return func(v T, err error) T {
		t.Helper()
		mustNoErr(t, label, err)
		return v
	}
}

func expectVerify(t *testing.T, label string, wantOK bool, wantErr string) func(bool, error) {
	return func(ok bool, err error) {
		t.Helper()
		if ok != wantOK || (wantErr == "" && err != nil) || (wantErr != "" && (err == nil || err.Error() != wantErr)) {
			t.Fatalf("%s=(%v, %v), want (%v, %q)", label, ok, err, wantOK, wantErr)
		}
	}
}

func expectZeroTxErr[T comparable](t *testing.T, code ErrorCode, msg string, cause TxErrorCause) func(T, error) {
	return func(got T, err error) {
		t.Helper()
		if got != *new(T) {
			t.Fatalf("got %v, want zero (%s: %s)", got, code, msg)
		}
		mustTxErrorCause(t, err, code, msg, cause)
	}
}

func assertPreInitRefusals(t *testing.T, calls *int) {
	t.Helper()
	b, pub, sig := []byte{1}, make([]byte, ML_DSA_87_PUBKEY_BYTES), make([]byte, ML_DSA_87_SIG_BYTES)
	expectVerify(t, "empty alg", false, "openssl: empty algorithm")(opensslVerifySigOneShot("", b, b, b))
	expectVerify(t, "empty pubkey", false, "openssl: empty pubkey")(opensslVerifySigOneShot("ML-DSA-87", nil, b, b))
	expectVerify(t, "empty sig", false, "openssl: empty signature")(opensslVerifySigOneShot("ML-DSA-87", b, nil, b))
	expectVerify(t, "empty msg", false, "openssl: empty message")(opensslVerifySigOneShot("ML-DSA-87", b, b, nil))
	expectVerify(t, "VerifyMLDSA87Digest32 bad pub len", false, "")(VerifyMLDSA87Digest32(pub[:len(pub)-1], sig, [32]byte{}))
	expectVerify(t, "VerifyMLDSA87Digest32 bad sig len", false, "")(VerifyMLDSA87Digest32(pub, sig[:len(sig)-1], [32]byte{}))
	expectZeroTxErr[bool](t, TX_ERR_SIG_ALG_INVALID, "verify_sig: unsupported suite_id=0xff", TxErrorCauseUnspecified)(verifySig(0xff, b, b, [32]byte{}))
	expectZeroTxErr[bool](t, TX_ERR_SIG_ALG_INVALID, "verify_sig: unsupported suite_id", TxErrorCauseUnspecified)(verifySigWithRegistry(0x7e, pub, sig, [32]byte{}, DefaultSuiteRegistry()))
	orig := defaultRuntimeSuiteRegistryForVerification
	defer func() { defaultRuntimeSuiteRegistryForVerification = orig }()
	defaultRuntimeSuiteRegistryForVerification = func() *SuiteRegistry { return NewSuiteRegistryFromParams(nil) }
	expectZeroTxErr[bool](t, TX_ERR_SIG_ALG_INVALID, "verify_sig: default runtime registry drift", TxErrorCauseLocalCryptoBackendFault)(verifySigWithRegistry(SUITE_ID_ML_DSA_87, pub, sig, [32]byte{}, nil))
	if *calls != 0 {
		t.Fatalf("pre-init refusals invoked init %d times, want 0", *calls)
	}
}

type cvU06Vector struct {
	ID             string
	Height         uint64
	BlockTimestamp uint64   `json:"block_timestamp"`
	ExpectFee      *Uint128 `json:"expect_fee"`
	TxHex          string   `json:"tx_hex"`
	Utxos          []utxoJ
}

func parseCVU06Tuple(t *testing.T, raw []byte, inVal uint64) ([]byte, []byte, [32]byte) {
	t.Helper()
	tx, _, _, n, err := ParseTx(raw)
	if err != nil || n != len(raw) {
		t.Fatalf("ParseTx(CV-U-06) consumed=%d/%d err=%v", n, len(raw), err)
	}
	digest := mustVal[[32]byte](t, "SighashV1DigestWithType(CV-U-06)")(SighashV1DigestWithType(tx, 0, inVal, [32]byte{}, SIGHASH_ALL))
	if len(tx.Witness) != 1 || tx.Witness[0].SuiteID != SUITE_ID_ML_DSA_87 || len(tx.Witness[0].Pubkey) != ML_DSA_87_PUBKEY_BYTES || len(tx.Witness[0].Signature) != ML_DSA_87_SIG_BYTES+1 || tx.Witness[0].Signature[ML_DSA_87_SIG_BYTES] != SIGHASH_ALL {
		t.Fatalf("unexpected CV-U-06 witness count=%d", len(tx.Witness))
	}
	return tx.Witness[0].Pubkey, tx.Witness[0].Signature[:ML_DSA_87_SIG_BYTES], digest
}

func loadCVU06Fixture(t *testing.T) cvU06Fixture {
	t.Helper()
	var doc struct{ Vectors []cvU06Vector }
	mustNoErr(t, "unmarshal CV-UTXO-BASIC.json", json.Unmarshal(mustVal[[]byte](t, "read CV-UTXO-BASIC.json")(os.ReadFile("../../../conformance/fixtures/CV-UTXO-BASIC.json")), &doc))
	idx := slices.IndexFunc(doc.Vectors, func(v cvU06Vector) bool { return v.ID == "CV-U-06" })
	if idx < 0 {
		t.Fatal("CV-U-06 missing from CV-UTXO-BASIC.json")
	}
	v := doc.Vectors[idx]
	txBytes := mustVal[[]byte](t, "decode CV-U-06 tx_hex")(hex.DecodeString(v.TxHex))
	if len(v.Utxos) != 1 || len(txBytes) != 7333 || txBytes[5] != 0x01 || v.ExpectFee == nil || v.ExpectFee.Hi != 0 {
		t.Fatalf("unexpected CV-U-06 shape utxos=%d len=%d", len(v.Utxos), len(txBytes))
	}
	badTx := slices.Clone(txBytes)
	badTx[5] = 0x02
	pub, sig, validDigest := parseCVU06Tuple(t, txBytes, v.Utxos[0].Value)
	_, _, badDigest := parseCVU06Tuple(t, badTx, v.Utxos[0].Value)
	if validDigest == badDigest {
		t.Fatal("CV-U-06 nonce mutation produced identical digest")
	}
	return cvU06Fixture{txBytes: txBytes, badTxBytes: badTx, pub: pub, sig: sig, validDigest: validDigest, badDigest: badDigest, utxos: buildUtxoMapFromVectorJSON(t, v.Utxos), height: v.Height, mtp: v.BlockTimestamp, expectFee: v.ExpectFee.Lo}
}

func resolveOpenSSLBundlePaths(t *testing.T) (string, string) {
	t.Helper()
	prefix := strings.TrimSpace(os.Getenv("OPENSSL_DIR"))
	if _, err := os.Stat(filepath.Join(prefix, "ssl", "openssl-fips.cnf")); prefix == "" || err != nil {
		prefix = filepath.Join(mustVal[string](t, "UserHomeDir")(os.UserHomeDir()), ".cache", "rubin-openssl", "bundle-"+strings.TrimSpace(string(mustVal[[]byte](t, "read VERSION")(os.ReadFile("../../../scripts/crypto/openssl/VERSION")))))
	}
	conf := filepath.Join(prefix, "ssl", "openssl-fips.cnf")
	_ = mustVal[os.FileInfo](t, "stat "+conf)(os.Stat(conf))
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
	path := mustVal[string](t, "abs "+name)(filepath.Abs(filepath.Join(dir, name)))
	if body == "" {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected %s absent, stat err=%v", path, err)
		}
		return path
	}
	mustNoErr(t, "write "+path, os.WriteFile(path, []byte(body), 0o600))
	if got := mustVal[[]byte](t, "read "+path)(os.ReadFile(path)); string(got) != body {
		t.Fatalf("readback mismatch for %s", path)
	}
	return path
}

func runOwnedContextChildProc(t *testing.T, parentName, scName, tokenPfx string, extra []string) {
	t.Helper()
	env := slices.DeleteFunc(os.Environ(), func(kv string) bool {
		return slices.Contains([]string{"RUBIN_OPENSSL_FIPS_MODE", "RUBIN_OPENSSL_CONF", "RUBIN_OPENSSL_MODULES", "OPENSSL_CONF", "OPENSSL_MODULES", "RUBIN_OWNED_CTX_CHILD_CASE", "RUBIN_OWNED_CTX_CHILD_TOKEN"}, strings.SplitN(kv, "=", 2)[0])
	})
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, mustVal[string](t, "os.Executable")(os.Executable()), "-test.run=^"+parentName+"$", "-test.count=1", "-test.v")
	cmd.Env = append(append(env, "RUBIN_OWNED_CTX_CHILD_TOKEN="+tokenPfx+scName), extra...)
	if out, err := cmd.CombinedOutput(); err != nil || strings.Contains(string(out), "--- SKIP:") || !strings.Contains(string(out), "OWNED_CTX_CHILD_DONE="+scName+"\n") {
		t.Fatalf("child %s/%s failed err=%v:\n%s", parentName, scName, err, out)
	}
}

func assertTxErrPrefix(t *testing.T, err error, code ErrorCode, prefix string, cause TxErrorCause) *TxError {
	t.Helper()
	var txErr *TxError
	if !errors.As(err, &txErr) || txErr == nil || !strings.HasPrefix(txErr.Msg, prefix) {
		t.Fatalf("err=%v (%T), want %s prefix %q", err, err, code, prefix)
	}
	mustTxErrorCause(t, err, code, txErr.Msg, cause)
	return txErr
}

func assertConsensusCVU06(t *testing.T, fix cvU06Fixture) {
	t.Helper()
	for i, digest := range [][32]byte{fix.validDigest, fix.badDigest, fix.validDigest} {
		want, cacheLen := i != 1, [3]int{1, 0, 1}[i]
		expectVerify(t, "VerifyMLDSA87Digest32", want, "")(VerifyMLDSA87Digest32(fix.pub, fix.sig, digest))
		expectVerify(t, "verifySig", want, "")(verifySig(SUITE_ID_ML_DSA_87, fix.pub, fix.sig, digest))
		expectVerify(t, "verifySigWithRegistry", want, "")(verifySigWithRegistry(SUITE_ID_ML_DSA_87, fix.pub, fix.sig, digest, nil))
		cache := NewSigCache(4)
		expectVerify(t, "verifySigWithRegistryCache", want, "")(verifySigWithRegistryCache(SUITE_ID_ML_DSA_87, fix.pub, fix.sig, digest, nil, cache))
		if cache.Len() != cacheLen || cache.Misses() != 1 {
			t.Fatalf("cache len=%d misses=%d, want %d and 1", cache.Len(), cache.Misses(), cacheLen)
		}
		if !want {
			expectZeroTxErr[*CheckedTransaction](t, TX_ERR_SIG_INVALID, "CORE_P2PK signature invalid", TxErrorCauseUnspecified)(CheckTransaction(fix.badTxBytes, cloneUtxoSet(fix.utxos), fix.height, fix.mtp, [32]byte{}))
			continue
		}
		if c := mustVal[*CheckedTransaction](t, "CheckTransaction valid")(CheckTransaction(fix.txBytes, cloneUtxoSet(fix.utxos), fix.height, fix.mtp, [32]byte{})); c == nil || c.Fee != (Uint128{Lo: fix.expectFee}) {
			t.Fatalf("CheckTransaction valid=%v, want fee=%d", c, fix.expectFee)
		}
	}
}

func assertOperatorSignTwice(t *testing.T) func() {
	t.Helper()
	kp := mustVal[*MLDSA87Keypair](t, "NewMLDSA87Keypair")(NewMLDSA87Keypair())
	t.Cleanup(kp.Close)
	d1, d2 := [32]byte{0x11}, [32]byte{0x22}
	s1, s2 := mustVal[[]byte](t, "SignDigest32(1)")(kp.SignDigest32(d1)), mustVal[[]byte](t, "SignDigest32(2)")(kp.SignDigest32(d2))
	return func() {
		expectVerify(t, "operator sig1", true, "")(VerifyMLDSA87Digest32(kp.PubkeyBytes(), s1, d1))
		expectVerify(t, "operator sig2", true, "")(VerifyMLDSA87Digest32(kp.PubkeyBytes(), s2, d2))
		kp.Close()
	}
}

func mustKeypairFail(t *testing.T) error {
	t.Helper()
	kp, err := NewMLDSA87Keypair()
	if kp != nil || err == nil {
		kp.Close()
		t.Fatalf("NewMLDSA87Keypair=(%v, %v), want failure", kp, err)
	}
	return err
}

func assertOperatorBootstrapFail(t *testing.T, wantMsg string, cached bool) {
	t.Helper()
	err1, bErr, err2 := mustKeypairFail(t), ensureOpenSSLBootstrap(), mustKeypairFail(t)
	for _, err := range []error{err1, bErr, err2} {
		mustTxErrorCause(t, err, TX_ERR_PARSE, wantMsg, TxErrorCauseUnspecified)
	}
	if cached && (any(bErr) != any(err1) || any(err2) != any(err1)) {
		t.Fatalf("cached bootstrap mismatch: bErr=%v err2=%v want=%v", bErr, err2, err1)
	}
}

func assertOperatorKeygenFail(t *testing.T, wantErr string) {
	t.Helper()
	mustNoErr(t, "ensureOpenSSLBootstrap", ensureOpenSSLBootstrap())
	for range 2 {
		if err := mustKeypairFail(t); errors.As(err, new(*TxError)) || err.Error() != wantErr {
			t.Fatalf("NewMLDSA87Keypair err=%v (%T), want non-TxError %q", err, err, wantErr)
		}
	}
	mustNoErr(t, "ensureOpenSSLBootstrap repeat", ensureOpenSSLBootstrap())
}

func assertConsensusInitCryptoFailureLatched(t *testing.T, fix cvU06Fixture) {
	t.Helper()
	const pfx = "openssl consensus init: OPENSSL_init_crypto failed"
	ok1, err1 := VerifyMLDSA87Digest32(fix.pub, fix.sig, fix.validDigest)
	txErr1 := assertTxErrPrefix(t, err1, TX_ERR_PARSE, pfx, TxErrorCauseLocalCryptoBackendFault)
	if ok1 || (txErr1.Msg != pfx && !strings.HasPrefix(txErr1.Msg, pfx+": ")) {
		t.Fatalf("consensus init=(%v, %q)", ok1, txErr1.Msg)
	}
	ok2, err2 := VerifyMLDSA87Digest32(fix.pub, fix.sig, fix.validDigest)
	checked3, err3 := CheckTransaction(fix.txBytes, cloneUtxoSet(fix.utxos), fix.height, fix.mtp, [32]byte{})
	if ok2 || checked3 != nil || any(err2) != any(err1) || any(err3) != any(err1) {
		t.Fatalf("latched mismatch: verify=(%v, %v) check=(%v, %v) want=%v", ok2, err2, checked3, err3, err1)
	}
	resetOpenSSLBootstrapStateForTests()
	expectZeroTxErr[bool](t, TX_ERR_PARSE, txErr1.Msg, TxErrorCauseLocalCryptoBackendFault)(VerifyMLDSA87Digest32(fix.pub, fix.sig, fix.validDigest))
}
