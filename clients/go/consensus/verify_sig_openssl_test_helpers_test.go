package consensus

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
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

func ensurePathInsideDir(t *testing.T, dir, path string) {
	t.Helper()
	absDir := mustVal[string](t, "abs dir")(filepath.Abs(dir))
	absPath := mustVal[string](t, "abs path")(filepath.Abs(path))
	if strings.ContainsAny(absPath, "\r\n\x00") {
		t.Fatalf("path %q contains control characters", absPath)
	}
	rel := mustVal[string](t, "rel path")(filepath.Rel(absDir, absPath))
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		t.Fatalf("path %q escapes directory %q (rel=%q)", absPath, absDir, rel)
	}
}

func quoteOpenSSLConfValue(t *testing.T, val string) string {
	t.Helper()
	if strings.ContainsAny(val, "\r\n\x00") {
		t.Fatalf("OpenSSL config value %q contains control characters", val)
	}
	escaped := strings.NewReplacer(`\`, `\\`, `"`, `\"`, `$`, `\$`).Replace(val)
	return `"` + escaped + `"`
}

func ownedCtxPath(t *testing.T, dir, name, body string) string {
	t.Helper()
	path := mustVal[string](t, "abs "+name)(filepath.Abs(filepath.Join(dir, name)))
	ensurePathInsideDir(t, dir, path)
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

func mustAsTxError(t *testing.T, label string, err error) *TxError {
	t.Helper()
	var txErr *TxError
	if !errors.As(err, &txErr) || txErr == nil {
		t.Fatalf("%s: errors.As(*TxError) failed for %T: %v", label, err, err)
	}
	return txErr
}

func assertSameTxError(t *testing.T, label string, got, want error) {
	t.Helper()
	wantTx := mustAsTxError(t, label+" want", want)
	gotTx := mustAsTxError(t, label+" got", got)
	if any(got) != any(want) || gotTx != wantTx {
		t.Fatalf("%s: got %p (%v), want latched %p (%v)", label, gotTx, got, wantTx, want)
	}
}

func anchoredSubtestRunPattern(name string) string {
	parts := strings.Split(name, "/")
	for i, part := range parts {
		parts[i] = "^" + regexp.QuoteMeta(part) + "$"
	}
	return strings.Join(parts, "/")
}

func runInIsolatedChild(t *testing.T, fn func(*testing.T)) {
	t.Helper()
	const tokenEnv = "RUBIN_ISOLATED_TEST_CHILD_TOKEN"
	if os.Getenv(tokenEnv) == fmt.Sprintf("%d:%s", os.Getppid(), t.Name()) {
		fn(t)
		t.Logf("ISOLATED_TEST_CHILD_DONE=%s", t.Name())
		return
	}
	env := slices.DeleteFunc(os.Environ(), func(kv string) bool {
		return strings.SplitN(kv, "=", 2)[0] == tokenEnv
	})
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	exe := mustVal[string](t, "os.Executable")(os.Executable())
	cmd := exec.CommandContext(ctx, exe, "-test.run="+anchoredSubtestRunPattern(t.Name()), "-test.count=1", "-test.v")
	cmd.Env = append(env, fmt.Sprintf("%s=%d:%s", tokenEnv, os.Getpid(), t.Name()))
	out, err := cmd.CombinedOutput()
	if err != nil || strings.Contains(string(out), "--- SKIP:") || !strings.Contains(string(out), "ISOLATED_TEST_CHILD_DONE="+t.Name()+"\n") {
		t.Fatalf("isolated child %s failed err=%v:\n%s", t.Name(), err, out)
	}
}

func mustNewMLDSA87Keypair(t *testing.T) *MLDSA87Keypair {
	t.Helper()
	kp, err := NewMLDSA87Keypair()
	if err != nil {
		kp.Close()
		t.Fatalf("NewMLDSA87Keypair: %v", err)
	}
	if kp == nil {
		t.Fatalf("NewMLDSA87Keypair returned nil keypair without error")
	}
	t.Cleanup(kp.Close)
	return kp
}

func singleLineError(err error) string {
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(err.Error())
}

func bootstrapChildEnv(tokenEnv string, stripOpenSSLEnv bool) []string {
	drop := []string{tokenEnv}
	if stripOpenSSLEnv {
		drop = append(drop, "RUBIN_OPENSSL_FIPS_MODE", "RUBIN_OPENSSL_CONF", "RUBIN_OPENSSL_MODULES", "OPENSSL_CONF", "OPENSSL_MODULES")
	}
	return slices.DeleteFunc(os.Environ(), func(kv string) bool {
		return slices.Contains(drop, strings.SplitN(kv, "=", 2)[0])
	})
}

func runBootstrapChildProc(t *testing.T, tokenEnv, markerPrefix string, stripOpenSSLEnv bool) {
	t.Helper()
	env := bootstrapChildEnv(tokenEnv, stripOpenSSLEnv)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	exe := mustVal[string](t, "os.Executable")(os.Executable())
	cmd := exec.CommandContext(ctx, exe, "-test.run="+anchoredSubtestRunPattern(t.Name()), "-test.count=1", "-test.v")
	cmd.Env = append(env, tokenEnv+"="+fmt.Sprintf("%d:%s", os.Getpid(), t.Name()))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("bootstrap child %s failed err=%v:\n%s", t.Name(), err, out)
	}
	s := string(out)
	if strings.Contains(s, "--- SKIP:") {
		t.Fatalf("bootstrap child %s skipped unexpectedly:\n%s", t.Name(), out)
	}
	if strings.Contains(s, markerPrefix+"=PASS\n") {
		return
	}
	if _, after, ok := strings.Cut(s, markerPrefix+"=SKIP:"); ok {
		if reason, _, hasNL := strings.Cut(after, "\n"); hasNL {
			t.Skipf("%s", reason)
			return
		}
	}
	t.Fatalf("bootstrap child %s missing completion marker %s:\n%s", t.Name(), markerPrefix, out)
}

func assertMissingModulesObserved(t *testing.T) {
	t.Helper()
	err := opensslBootstrap(true, "", "")
	if err == nil || !strings.Contains(err.Error(), "OSSL_PROVIDER_load(fips) failed") || !strings.Contains(err.Error(), "could not load the shared library") {
		t.Fatalf("expected missing-modules FIPS load error after non-empty config args, got: %v", err)
	}
}

const missingSectionConf = "config_diagnostics = 1\nopenssl_conf = missing_section\n"

// bundleConfWithMissingDSO returns the text of conf with diagnostics off and one
// more module, listed right after alg_section, whose library path is missingDSO.
func bundleConfWithMissingDSO(t *testing.T, conf, missingDSO string) string {
	t.Helper()
	body := string(mustVal[[]byte](t, "read "+conf)(os.ReadFile(conf)))
	const algSection = "alg_section = algorithm_sect\n"
	for _, edit := range [][2]string{
		{"config_diagnostics = 1\n", "config_diagnostics = 0\n"},
		{algSection, algSection + "unused_module = missing_dso\n"},
	} {
		if n := strings.Count(body, edit[0]); n != 1 {
			t.Fatalf("%s contains %q %d times, want 1", conf, edit[0], n)
		}
		body = strings.Replace(body, edit[0], edit[1], 1)
	}
	return body + "\n[missing_dso]\npath = " + quoteOpenSSLConfValue(t, missingDSO) + "\n"
}

// bundleOwnedCtxEnv returns the only-mode variables added for a child case. The
// RUBIN_* paths are conf and mods; a case other than mode_only also sets both
// native paths, one of them replaced by a missing or faulty one.
func bundleOwnedCtxEnv(t *testing.T, dir, name, conf, mods string) []string {
	t.Helper()
	env := []string{"RUBIN_OPENSSL_FIPS_MODE=only", "RUBIN_OPENSSL_CONF=" + conf, "RUBIN_OPENSSL_MODULES=" + mods}
	switch name {
	case "mode_only":
		return env
	case "missing_openssl_conf", "mode_only_then_ready":
		conf = ownedCtxPath(t, dir, "missing_openssl.cnf", "")
	case "missing_openssl_modules":
		mods = ownedCtxPath(t, dir, "missing_ossl_modules", "")
	case "only_missing_section":
		conf = ownedCtxPath(t, dir, "only_missing_section.cnf", missingSectionConf)
	case "only_missing_dso":
		conf = ownedCtxPath(t, dir, "only_missing_dso.cnf", bundleConfWithMissingDSO(t, conf, ownedCtxPath(t, dir, "missing_only_module.so", "")))
	default:
		t.Fatalf("unknown bundle child case: %s", name)
	}
	return append(env, "OPENSSL_CONF="+conf, "OPENSSL_MODULES="+mods)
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
	kp := mustNewMLDSA87Keypair(t)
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

func wrapBootstrapCallCounter(t *testing.T) *int {
	t.Helper()
	calls := 0
	orig := opensslBootstrapFn
	t.Cleanup(func() { opensslBootstrapFn = orig })
	opensslBootstrapFn = func(requireFIPS bool, rubinConf string, rubinModules string) error {
		calls++
		return orig(requireFIPS, rubinConf, rubinModules)
	}
	return &calls
}

func assertOperatorSignTwiceWithBootstrapCalls(t *testing.T, wantCalls int, between func()) {
	t.Helper()
	calls := wrapBootstrapCallCounter(t)
	verifyOp := assertOperatorSignTwice(t)
	if between != nil {
		between()
	}
	verifyOp()
	mustNoErr(t, "ensureOpenSSLBootstrap", ensureOpenSSLBootstrap())
	if *calls != wantCalls {
		t.Fatalf("operator bootstrap calls=%d, want %d", *calls, wantCalls)
	}
}

func assertOperatorInvalidThenReady(t *testing.T, wantMsg string, onConsensus func()) {
	t.Helper()
	calls := wrapBootstrapCallCounter(t)
	assertOperatorBootstrapFail(t, wantMsg, false)
	if *calls != 0 {
		t.Fatalf("invalid mode bootstrap calls=%d, want 0", *calls)
	}
	if onConsensus != nil {
		onConsensus()
		if *calls != 0 {
			t.Fatalf("consensus verify bootstrap calls=%d, want 0", *calls)
		}
	}
	t.Setenv("RUBIN_OPENSSL_FIPS_MODE", "ready")
	assertOperatorSignTwice(t)()
	if *calls != 1 {
		t.Fatalf("ready retry bootstrap calls=%d, want 1", *calls)
	}
	if onConsensus != nil {
		onConsensus()
	}
}

func operatorBootstrapFailErr(t *testing.T, wantMsg string, cached bool) error {
	t.Helper()
	calls := wrapBootstrapCallCounter(t)
	err1, err2, bErr := mustKeypairFail(t), mustKeypairFail(t), ensureOpenSSLBootstrap()
	for _, err := range []error{err1, err2, bErr} {
		mustTxErrorCause(t, err, TX_ERR_PARSE, wantMsg, TxErrorCauseUnspecified)
	}
	wantCalls := 0
	if cached {
		wantCalls = 1
		assertSameTxError(t, "cached bootstrap repeat keypair", err2, err1)
		assertSameTxError(t, "cached bootstrap ensureOpenSSLBootstrap", bErr, err1)
	}
	if *calls != wantCalls {
		t.Fatalf("operator bootstrap fail calls=%d, want %d", *calls, wantCalls)
	}
	return err1
}

func assertOperatorBootstrapFail(t *testing.T, wantMsg string, cached bool) {
	t.Helper()
	if err := operatorBootstrapFailErr(t, wantMsg, cached); err == nil {
		t.Fatalf("expected operator bootstrap failure %q, got nil", wantMsg)
	}
}

func assertReadyThenOnlyCached(t *testing.T, calls *int) {
	t.Helper()
	if *calls != 1 {
		t.Fatalf("ready bootstrap calls=%d, want 1", *calls)
	}
	dir := t.TempDir()
	missingConf := ownedCtxPath(t, dir, "missing_openssl.cnf", "")
	missingMods := ownedCtxPath(t, dir, "missing_ossl_modules", "")
	t.Setenv("RUBIN_OPENSSL_FIPS_MODE", "only")
	t.Setenv("RUBIN_OPENSSL_CONF", missingConf)
	t.Setenv("RUBIN_OPENSSL_MODULES", missingMods)
	t.Setenv("OPENSSL_CONF", missingConf)
	t.Setenv("OPENSSL_MODULES", missingMods)
	mustNoErr(t, "ensureOpenSSLBootstrap(ready->only)", ensureOpenSSLBootstrap())
	assertOperatorSignTwice(t)()
	if *calls != 1 {
		t.Fatalf("ready->only bootstrap calls=%d, want 1", *calls)
	}
}

func assertOperatorFirstReadyThenOnly(t *testing.T, fix cvU06Fixture) {
	t.Helper()
	calls := wrapBootstrapCallCounter(t)
	verifyOp := assertOperatorSignTwice(t)
	if *calls != 1 {
		t.Fatalf("ready bootstrap calls=%d, want 1", *calls)
	}
	assertConsensusCVU06(t, fix)
	verifyOp()
	assertReadyThenOnlyCached(t, calls)
	assertConsensusCVU06(t, fix)
}

func assertConsensusFirstReadyThenOnly(t *testing.T) {
	t.Helper()
	calls := wrapBootstrapCallCounter(t)
	verifyOp := assertOperatorSignTwice(t)
	if *calls != 1 {
		t.Fatalf("ready bootstrap calls=%d, want 1", *calls)
	}
	verifyOp()
	assertReadyThenOnlyCached(t, calls)
}

func assertOnlyThenReadyCachedFail(t *testing.T, wantMsg string) {
	t.Helper()
	calls := wrapBootstrapCallCounter(t)
	err1 := operatorBootstrapFailErr(t, wantMsg, true)
	if *calls != 1 {
		t.Fatalf("only bootstrap calls=%d, want 1", *calls)
	}
	t.Setenv("RUBIN_OPENSSL_FIPS_MODE", "ready")
	bErr, kErr := ensureOpenSSLBootstrap(), mustKeypairFail(t)
	for _, err := range []error{bErr, kErr} {
		mustTxErrorCause(t, err, TX_ERR_PARSE, wantMsg, TxErrorCauseUnspecified)
		assertSameTxError(t, "only->ready cached bootstrap", err, err1)
	}
	if *calls != 1 {
		t.Fatalf("only->ready bootstrap calls=%d, want 1", *calls)
	}
}

func assertUninitOneShotThenVerify(t *testing.T, fix cvU06Fixture) {
	t.Helper()
	t.Cleanup(resetOpenSSLBootstrapStateForTests)
	opensslConsensusInitFn = func() error { return nil }
	expectZeroTxErr[bool](t, TX_ERR_SIG_INVALID, "verify_sig: EVP_DigestVerify internal error", TxErrorCauseLocalCryptoBackendFault)(VerifyMLDSA87Digest32(fix.pub, fix.sig, fix.validDigest))
	expectVerify(t, "uninit oneshot", false, "openssl verify failed: consensus OSSL_LIB_CTX not initialized")(opensslVerifySigOneShot("ML-DSA-87", fix.pub, fix.sig, fix.validDigest[:]))
	resetOpenSSLBootstrapStateForTests()
	assertConsensusCVU06(t, fix)
}

func assertOperatorKeygenFail(t *testing.T, wantErr string) {
	t.Helper()
	calls := wrapBootstrapCallCounter(t)
	mustNoErr(t, "ensureOpenSSLBootstrap", ensureOpenSSLBootstrap())
	for range 2 {
		if err := mustKeypairFail(t); errors.As(err, new(*TxError)) || err.Error() != wantErr {
			t.Fatalf("NewMLDSA87Keypair err=%v (%T), want non-TxError %q", err, err, wantErr)
		}
	}
	mustNoErr(t, "ensureOpenSSLBootstrap repeat", ensureOpenSSLBootstrap())
	if *calls != 1 {
		t.Fatalf("operator keygen-fail bootstrap calls=%d, want 1", *calls)
	}
}

func assertConsensusInitCryptoFailureLatched(t *testing.T, fix cvU06Fixture) {
	t.Helper()
	const wantMsg = "openssl consensus init: OPENSSL_init_crypto failed"
	calls := 0
	origInit := opensslConsensusInitFn
	t.Cleanup(func() { opensslConsensusInitFn = origInit })
	opensslConsensusInitFn = func() error {
		calls++
		return opensslConsensusInit()
	}
	ok1, err1 := VerifyMLDSA87Digest32(fix.pub, fix.sig, fix.validDigest)
	if ok1 {
		t.Fatalf("VerifyMLDSA87Digest32 succeeded despite failed OPENSSL_init_crypto: err=%v", err1)
	}
	mustTxErrorCause(t, err1, TX_ERR_PARSE, wantMsg, TxErrorCauseLocalCryptoBackendFault)
	ok2, err2 := VerifyMLDSA87Digest32(fix.pub, fix.sig, fix.validDigest)
	checked3, err3 := CheckTransaction(fix.txBytes, cloneUtxoSet(fix.utxos), fix.height, fix.mtp, [32]byte{})
	if ok2 || checked3 != nil || calls != 1 {
		t.Fatalf("latched repeat: verify=%v check=%v calls=%d, want false, nil, 1", ok2, checked3, calls)
	}
	assertSameTxError(t, "latched VerifyMLDSA87Digest32", err2, err1)
	assertSameTxError(t, "latched CheckTransaction", err3, err1)
	resetOpenSSLBootstrapStateForTests()
	expectZeroTxErr[bool](t, TX_ERR_PARSE, wantMsg, TxErrorCauseLocalCryptoBackendFault)(VerifyMLDSA87Digest32(fix.pub, fix.sig, fix.validDigest))
}
