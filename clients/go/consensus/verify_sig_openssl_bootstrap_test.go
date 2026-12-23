//go:build cgo

package consensus

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// localFaultFixture is one signed single-input CORE_P2PK transaction plus the
// utxo set it spends, built while the backend is HEALTHY so every row below
// differs from the accepting baseline only in the fault it injects.
type localFaultFixture struct {
	txBytes []byte
	utxos   map[Outpoint]UtxoEntry
	chainID [32]byte
}

func newLocalFaultFixture(t *testing.T) localFaultFixture {
	t.Helper()
	kp := mustNewMLDSA87Keypair(t)
	covData := P2PKCovenantDataForPubkey(kp.PubkeyBytes())
	var prevTxid [32]byte
	prevTxid[0] = 0xAA
	op := Outpoint{Txid: prevTxid, Vout: 0}
	utxos := map[Outpoint]UtxoEntry{op: {
		Value:             100_000_000,
		CovenantType:      COV_TYPE_P2PK,
		CovenantData:      covData,
		CreationHeight:    1,
		CreatedByCoinbase: true,
	}}
	tx := &Tx{
		Version:  1,
		TxNonce:  1,
		Locktime: 0,
		Inputs:   []TxInput{{PrevTxid: prevTxid, PrevVout: 0, Sequence: 0x7FFFFFFF}},
		Outputs:  []TxOutput{{Value: 90_000_000, CovenantType: COV_TYPE_P2PK, CovenantData: covData}},
	}
	var chainID [32]byte
	chainID[0] = 0x88
	if err := SignTransaction(tx, utxos, chainID, kp); err != nil {
		t.Fatalf("SignTransaction: %v", err)
	}
	txBytes, err := MarshalTx(tx)
	if err != nil {
		t.Fatalf("MarshalTx: %v", err)
	}
	return localFaultFixture{txBytes: txBytes, utxos: utxos, chainID: chainID}
}

// check drives the LIVE consensus validation entry point over the fixture.
func (f localFaultFixture) check(chainID [32]byte) error {
	_, err := CheckTransaction(f.txBytes, f.utxos, 200, 0, chainID)
	return err
}

// mustTxErrorCause pins the whole public surface of a consensus error together
// with the typed cause its producing branch selected: the code, the exact
// message bytes, the exact Error() rendering, and that errors.As to *TxError
// still resolves.
func mustTxErrorCause(t *testing.T, err error, wantCode ErrorCode, wantMsg string, wantCause TxErrorCause) {
	t.Helper()
	txErr := mustAsTxError(t, "TxError", err)
	if txErr.Code != wantCode {
		t.Fatalf("Code=%s, want %s", txErr.Code, wantCode)
	}
	if txErr.Msg != wantMsg {
		t.Fatalf("Msg=%q, want %q", txErr.Msg, wantMsg)
	}
	if want := string(wantCode) + ": " + wantMsg; err.Error() != want || txErr.Error() != want {
		t.Fatalf("Error()=(%q, %q), want %q", err.Error(), txErr.Error(), want)
	}
	if txErr.Cause() != wantCause {
		t.Fatalf("Cause()=%d, want %d", txErr.Cause(), wantCause)
	}
}

// Matrix row 1: an OpenSSL consensus INIT failure keeps TX_ERR_PARSE and its
// exact message, and is typed LOCAL_CRYPTO_BACKEND_FAULT at the branch that
// latched it.
func TestConsensusValidation_OpenSSLInitFaultCarriesLocalCryptoBackendFaultCause(t *testing.T) {
	t.Run("FixedSpend", func(t *testing.T) {
		runInIsolatedChild(t, func(t *testing.T) {
			fix := loadCVU06Fixture(t)
			fixture := localFaultFixture{txBytes: fix.txBytes, utxos: cloneUtxoSet(fix.utxos)}
			mustNoErr(t, "initial fixed spend check", fixture.check(fixture.chainID))
			assertLatchedInitFault(t, fixture)
		})
	})
	t.Run("RandomFixture", func(t *testing.T) {
		runInIsolatedChild(t, func(t *testing.T) {
			assertLatchedInitFault(t, newLocalFaultFixture(t))
		})
	})
}

func assertLatchedInitFault(t *testing.T, fixture localFaultFixture) {
	t.Helper()
	resetOpenSSLBootstrapStateForTests()
	t.Cleanup(resetOpenSSLBootstrapStateForTests)
	calls := 0
	opensslConsensusInitFn = func() error {
		calls++
		return errors.New("synthetic consensus init failure")
	}
	err1 := fixture.check(fixture.chainID)
	mustTxErrorCause(
		t,
		err1,
		TX_ERR_PARSE,
		"openssl consensus init: synthetic consensus init failure",
		TxErrorCauseLocalCryptoBackendFault,
	)
	err2 := fixture.check(fixture.chainID)
	assertSameTxError(t, "repeat CheckTransaction", err2, err1)
	if calls != 1 {
		t.Fatalf("repeat CheckTransaction calls=%d, want 1", calls)
	}
}

// Matrix row 2: the one-shot verifier returning an INTERNAL error keeps
// TX_ERR_SIG_INVALID and its exact message, typed LOCAL_CRYPTO_BACKEND_FAULT.
func TestConsensusValidation_OpenSSLOneShotFaultCarriesLocalCryptoBackendFaultCause(t *testing.T) {
	runInIsolatedChild(t, func(t *testing.T) {
		fixture := newLocalFaultFixture(t)

		resetOpenSSLBootstrapStateForTests()
		t.Cleanup(resetOpenSSLBootstrapStateForTests)
		t.Cleanup(func() { opensslVerifySigOneShotFn = opensslVerifySigOneShot })
		opensslVerifySigOneShotFn = func(string, []byte, []byte, []byte) (bool, error) {
			return false, errors.New("synthetic EVP_DigestVerify failure")
		}

		mustTxErrorCause(
			t,
			fixture.check(fixture.chainID),
			TX_ERR_SIG_INVALID,
			"verify_sig: EVP_DigestVerify internal error",
			TxErrorCauseLocalCryptoBackendFault,
		)
		opensslVerifySigOneShotFn = opensslVerifySigOneShot
		mustNoErr(t, "CheckTransaction after clearing transient one-shot fault", fixture.check(fixture.chainID))
	})
}

// Matrix rows 4 and 5 at the SOURCE: with a healthy backend a
// cryptographically invalid signature and a structurally malformed candidate
// keep their public errors and select NO cause, so no consumer can mistake
// them for a local fault.
func TestConsensusValidation_HealthyBackendCandidateFailuresCarryNoCause(t *testing.T) {
	runInIsolatedChild(t, func(t *testing.T) {
		fixture := newLocalFaultFixture(t)

		// Signed against fixture.chainID, validated against a different chain id:
		// the sighash digest differs, so the backend decides "invalid" with no
		// error of its own.
		var otherChainID [32]byte
		otherChainID[0] = 0x99
		mustTxErrorCause(
			t,
			fixture.check(otherChainID),
			TX_ERR_SIG_INVALID,
			"CORE_P2PK signature invalid",
			TxErrorCauseUnspecified,
		)

		_, err := CheckTransaction([]byte{0xFF, 0x00, 0x13, 0x37}, fixture.utxos, 200, 0, fixture.chainID)
		var txErr *TxError
		if !errors.As(err, &txErr) {
			t.Fatalf("malformed candidate: errors.As(*TxError) failed for %T: %v", err, err)
		}
		if txErr.Code != TX_ERR_PARSE {
			t.Fatalf("malformed candidate Code=%s, want %s", txErr.Code, TX_ERR_PARSE)
		}
		if txErr.Cause() != TxErrorCauseUnspecified {
			t.Fatalf("malformed candidate Cause()=%d, want TxErrorCauseUnspecified", txErr.Cause())
		}
	})
}

func TestEnsureOpenSSLBootstrap_ModeOffNoop(t *testing.T) {
	resetOpenSSLBootstrapStateForTests()
	t.Cleanup(resetOpenSSLBootstrapStateForTests)
	calls := wrapBootstrapCallCounter(t)

	t.Setenv("RUBIN_OPENSSL_FIPS_MODE", "off")
	if err := ensureOpenSSLBootstrap(); err != nil {
		t.Fatalf("ensureOpenSSLBootstrap(off): %v", err)
	}
	if err := ensureOpenSSLBootstrap(); err != nil {
		t.Fatalf("ensureOpenSSLBootstrap(off second call): %v", err)
	}
	if *calls != 0 {
		t.Fatalf("ensureOpenSSLBootstrap(off) calls=%d, want 0", *calls)
	}
}

func TestVerifySig_FIPSReadyModeValid(t *testing.T) {
	runInIsolatedChild(t, func(t *testing.T) {
		resetOpenSSLBootstrapStateForTests()
		t.Cleanup(resetOpenSSLBootstrapStateForTests)

		kp := mustNewMLDSA87Keypair(t)
		var digest [32]byte
		digest[0] = 0x51
		signature, err := kp.SignDigest32(digest)
		if err != nil {
			t.Fatalf("SignDigest32: %v", err)
		}

		// Consensus verify path ignores FIPS env; verification succeeds
		// when FIPS mode is set (the env only affects non-consensus bootstrap).
		t.Setenv("RUBIN_OPENSSL_FIPS_MODE", "ready")
		t.Setenv("RUBIN_OPENSSL_CONF", "")
		t.Setenv("RUBIN_OPENSSL_MODULES", "")

		ok, verifyErr := verifySig(SUITE_ID_ML_DSA_87, kp.PubkeyBytes(), signature, digest)
		if verifyErr != nil {
			t.Fatalf("verifySig(ready env): %v", verifyErr)
		}
		if !ok {
			t.Fatalf("expected verifySig=true regardless of FIPS env")
		}
	})
}

func TestVerifySig_FIPSOnlyModeValidOrSkip(t *testing.T) {
	runInIsolatedChild(t, func(t *testing.T) {
		resetOpenSSLBootstrapStateForTests()
		t.Cleanup(resetOpenSSLBootstrapStateForTests)

		kp := mustNewMLDSA87Keypair(t)
		var digest [32]byte
		digest[0] = 0x77
		signature, err := kp.SignDigest32(digest)
		if err != nil {
			t.Fatalf("SignDigest32: %v", err)
		}

		// Consensus verify path uses ensureOpenSSLConsensusInit (no FIPS),
		// so verification succeeds with FIPS_MODE=only.
		t.Setenv("RUBIN_OPENSSL_FIPS_MODE", "only")
		ok, verifyErr := verifySig(SUITE_ID_ML_DSA_87, kp.PubkeyBytes(), signature, digest)
		if verifyErr != nil {
			t.Fatalf("verifySig(only env): %v", verifyErr)
		}
		if !ok {
			t.Fatalf("expected verifySig=true regardless of FIPS env")
		}
	})
}

// TestEnsureOpenSSLBootstrap_FIPSOnlyOrSkip validates that the non-consensus
// bootstrap path still honors FIPS mode when explicitly requested.
func TestEnsureOpenSSLBootstrap_FIPSOnlyOrSkip(t *testing.T) {
	if os.Getenv("RUBIN_FIPS_ONLY_CHILD_TOKEN") != fmt.Sprintf("%d:%s", os.Getppid(), t.Name()) {
		runBootstrapChildProc(t, "RUBIN_FIPS_ONLY_CHILD_TOKEN", "FIPS_ONLY_CHILD_DONE", false)
		return
	}
	resetOpenSSLBootstrapStateForTests()
	t.Cleanup(resetOpenSSLBootstrapStateForTests)

	t.Setenv("RUBIN_OPENSSL_FIPS_MODE", "only")
	err := ensureOpenSSLBootstrap()
	if err != nil {
		if strings.Contains(err.Error(), "openssl bootstrap") {
			t.Logf("FIPS_ONLY_CHILD_DONE=SKIP:FIPS provider unavailable in local env: %s", singleLineError(err))
			return
		}
		t.Fatalf("ensureOpenSSLBootstrap(only): %v", err)
	}
	t.Logf("FIPS_ONLY_CHILD_DONE=PASS")
}

func TestOpenSSLBootstrap_NonEmptyConfigArgs(t *testing.T) {
	if os.Getenv("RUBIN_NONEMPTY_CONFIG_CHILD_TOKEN") != fmt.Sprintf("%d:%s", os.Getppid(), t.Name()) {
		runBootstrapChildProc(t, "RUBIN_NONEMPTY_CONFIG_CHILD_TOKEN", "NONEMPTY_CONFIG_CHILD_DONE", true)
		return
	}
	resetOpenSSLBootstrapStateForTests()
	t.Cleanup(resetOpenSSLBootstrapStateForTests)
	if os.Getenv("OPENSSL_CONF") != "" || os.Getenv("OPENSSL_MODULES") != "" {
		t.Fatalf("expected stripped OpenSSL env, got OPENSSL_CONF=%q OPENSSL_MODULES=%q", os.Getenv("OPENSSL_CONF"), os.Getenv("OPENSSL_MODULES"))
	}

	dir := t.TempDir()
	missingConf := ownedCtxPath(t, dir, "missing_openssl.cnf", "")
	missingMods := ownedCtxPath(t, dir, "missing_ossl_modules", "")
	if err := opensslBootstrap(false, missingConf, missingMods); err != nil {
		if strings.Contains(err.Error(), "OPENSSL_init_crypto") || strings.Contains(err.Error(), "setenv failed") {
			t.Logf("NONEMPTY_CONFIG_CHILD_DONE=SKIP:local OpenSSL env rejected injected config/modules: %s", singleLineError(err))
			return
		}
		t.Fatalf("opensslBootstrap: %v", err)
	}
	assertMissingModulesObserved(t)
	t.Logf("NONEMPTY_CONFIG_CHILD_DONE=PASS")
}

// TestVerifySig_IgnoresInvalidFIPSMode verifies that the consensus verification
// path does NOT read RUBIN_OPENSSL_FIPS_MODE. Even an invalid mode value must
// not affect consensus signature verification — only non-consensus callers
// (ensureOpenSSLBootstrap) should reject invalid modes.
func TestVerifySig_IgnoresInvalidFIPSMode(t *testing.T) {
	runInIsolatedChild(t, func(t *testing.T) {
		resetOpenSSLBootstrapStateForTests()
		t.Cleanup(resetOpenSSLBootstrapStateForTests)

		kp := mustNewMLDSA87Keypair(t)
		var digest [32]byte
		digest[0] = 0x42
		signature, err := kp.SignDigest32(digest)
		if err != nil {
			t.Fatalf("SignDigest32: %v", err)
		}

		t.Setenv("RUBIN_OPENSSL_FIPS_MODE", "definitely-invalid")

		// Consensus verify path ignores FIPS env.
		ok, verifyErr := verifySig(SUITE_ID_ML_DSA_87, kp.PubkeyBytes(), signature, digest)
		if verifyErr != nil {
			t.Fatalf("consensus verifySig must ignore FIPS env, got error: %v", verifyErr)
		}
		if !ok {
			t.Fatalf("expected verifySig=true (consensus path ignores FIPS env)")
		}
	})
}

func TestVerifySig_IgnoresInheritedOpenSSLConfig(t *testing.T) {
	runInIsolatedChild(t, func(t *testing.T) {
		resetOpenSSLBootstrapStateForTests()
		t.Cleanup(resetOpenSSLBootstrapStateForTests)

		kp := mustNewMLDSA87Keypair(t)
		var digest [32]byte
		digest[0] = 0x6a
		signature, err := kp.SignDigest32(digest)
		if err != nil {
			t.Fatalf("SignDigest32: %v", err)
		}

		dir := t.TempDir()
		t.Setenv("OPENSSL_CONF", ownedCtxPath(t, dir, "invalid-openssl.cnf", ""))
		t.Setenv("OPENSSL_MODULES", ownedCtxPath(t, dir, "invalid-ossl-modules", ""))

		ok, verifyErr := verifySig(SUITE_ID_ML_DSA_87, kp.PubkeyBytes(), signature, digest)
		if verifyErr != nil {
			t.Fatalf("consensus verifySig must ignore inherited OPENSSL_* env, got: %v", verifyErr)
		}
		if !ok {
			t.Fatalf("expected verifySig=true under poisoned inherited OPENSSL_* env")
		}
	})
}

// TestEnsureOpenSSLBootstrap_InvalidFIPSModeRejected confirms that the
// non-consensus bootstrap path still rejects invalid FIPS modes.
func TestEnsureOpenSSLBootstrap_InvalidFIPSModeRejected(t *testing.T) {
	resetOpenSSLBootstrapStateForTests()
	t.Cleanup(resetOpenSSLBootstrapStateForTests)
	calls := wrapBootstrapCallCounter(t)

	t.Setenv("RUBIN_OPENSSL_FIPS_MODE", "definitely-invalid")

	err := ensureOpenSSLBootstrap()
	if err == nil {
		t.Fatalf("expected ensureOpenSSLBootstrap to reject invalid FIPS mode")
	}
	if !strings.Contains(err.Error(), "invalid RUBIN_OPENSSL_FIPS_MODE") {
		t.Fatalf("expected invalid mode context, got: %v", err)
	}
	if *calls != 0 {
		t.Fatalf("invalid FIPS mode invoked bootstrap %d times, want 0", *calls)
	}
}

// TestEnsureOpenSSLConsensusInit_BootstrapError verifies that a bootstrap failure
// in the consensus init path is properly wrapped and cached.
func TestEnsureOpenSSLConsensusInit_BootstrapError(t *testing.T) {
	resetOpenSSLBootstrapStateForTests()
	t.Cleanup(resetOpenSSLBootstrapStateForTests)

	calls := 0
	injectedErr := fmt.Errorf("synthetic openssl failure")
	opensslConsensusInitFn = func() error {
		calls++
		return injectedErr
	}
	assertPreInitRefusals(t, &calls)

	err := ensureOpenSSLConsensusInit()
	if err == nil {
		t.Fatalf("expected error from consensus init with failing bootstrap")
	}
	if !strings.Contains(err.Error(), "openssl consensus init") {
		t.Fatalf("expected wrapped error, got: %v", err)
	}

	// Second call must return same cached error.
	err2 := ensureOpenSSLConsensusInit()
	if err2 == nil || err2.Error() != err.Error() {
		t.Fatalf("expected cached error on second call, got: %v", err2)
	}
	ok, err3 := opensslVerifySigOneShot("ML-DSA-87", []byte{1}, []byte{2}, []byte{3})
	if ok || calls != 1 {
		t.Fatalf("opensslVerifySigOneShot=(%v, %v) calls=%d, want (false, %v) calls=1", ok, err3, calls, err)
	}
	assertSameTxError(t, "opensslVerifySigOneShot latched init", err3, err)
}

func TestParseOpenSSLErrorBuffer_Fallback(t *testing.T) {
	err := parseOpenSSLErrorBuffer(make([]byte, 8), "fallback text")
	if err == nil || err.Error() != "fallback text" {
		t.Fatalf("expected fallback error, got: %v", err)
	}
}

func TestParseOpenSSLErrorBuffer_Message(t *testing.T) {
	buf := append([]byte("consensus failed"), 0)
	err := parseOpenSSLErrorBuffer(buf, "fallback text")
	if err == nil || err.Error() != "consensus failed" {
		t.Fatalf("expected parsed buffer error, got: %v", err)
	}
}

var opBootFailMsg = map[string]string{
	"mode_invalid_then_ready":  "openssl bootstrap: invalid RUBIN_OPENSSL_FIPS_MODE",
	"missing_openssl_conf":     "openssl bootstrap: OSSL_PROVIDER_load(fips) failed: error:1C8000D5:Provider routines::missing config data",
	"missing_openssl_modules":  "openssl bootstrap: OSSL_PROVIDER_load(fips) failed: error:12800067:DSO support routines::could not load the shared library",
	"bad_conf_missing_section": "openssl bootstrap: OPENSSL_init_crypto failed: error:0700007C:configuration file routines::openssl conf references missing section",
	"bad_conf_missing_dso":     "openssl bootstrap: OPENSSL_init_crypto failed: error:12800067:DSO support routines::could not load the shared library",
	"only_missing_section":     "openssl bootstrap: CONF_modules_load_file_ex failed: error:0700007C:configuration file routines::openssl conf references missing section",
	"only_missing_dso":         "openssl bootstrap: CONF_modules_load_file_ex failed: error:12800067:DSO support routines::could not load the shared library",
}

func execOwnedCtxOperatorFirst(t *testing.T, scName string, fix cvU06Fixture) {
	t.Helper()
	switch scName {
	case "mode_unset", "mode_off":
		assertOperatorSignTwiceWithBootstrapCalls(t, 0, func() { assertConsensusCVU06(t, fix) })
	case "mode_ready", "mode_only":
		assertOperatorSignTwiceWithBootstrapCalls(t, 1, func() { assertConsensusCVU06(t, fix) })
	case "mode_ready_then_only":
		assertOperatorFirstReadyThenOnly(t, fix)
	case "mode_invalid_then_ready":
		assertOperatorInvalidThenReady(t, opBootFailMsg[scName], func() { assertConsensusCVU06(t, fix) })
	case "bad_conf_missing_section":
		assertOperatorBootstrapFail(t, opBootFailMsg[scName], true)
		assertConsensusInitCryptoFailureLatched(t, fix)
	default:
		execOwnedCtxOperatorFirstFailThenVerify(t, scName, fix)
	}
}

func execOwnedCtxOperatorFirstFailThenVerify(t *testing.T, scName string, fix cvU06Fixture) {
	t.Helper()
	switch scName {
	case "missing_openssl_conf", "missing_openssl_modules", "bad_conf_missing_dso", "only_missing_section", "only_missing_dso":
		assertOperatorBootstrapFail(t, opBootFailMsg[scName], true)
	case "mode_only_then_ready":
		assertOnlyThenReadyCachedFail(t, opBootFailMsg["missing_openssl_conf"])
	case "default_props_fips_yes":
		assertOperatorKeygenFail(t, "openssl keygen failed: EVP_PKEY_CTX_new_from_name failed: error:0308010C:digital envelope routines::unsupported")
	default:
		t.Fatalf("unknown child case: %s", scName)
	}
	assertConsensusCVU06(t, fix)
}

func execOwnedCtxConsensusFirst(t *testing.T, scName string, fix cvU06Fixture) {
	t.Helper()
	if scName == "uninit_oneshot" {
		assertUninitOneShotThenVerify(t, fix)
		return
	}
	assertConsensusCVU06(t, fix)
	execOwnedCtxConsensusFirstOperatorStep(t, scName)
	assertConsensusCVU06(t, fix)
}

func execOwnedCtxConsensusFirstOperatorStep(t *testing.T, scName string) {
	t.Helper()
	switch scName {
	case "mode_unset", "mode_off":
		assertOperatorSignTwiceWithBootstrapCalls(t, 0, nil)
	case "mode_ready", "mode_only", "bad_conf_missing_section", "bad_conf_missing_dso", "default_props_fips_yes":
		assertOperatorSignTwiceWithBootstrapCalls(t, 1, nil)
	case "mode_ready_then_only":
		assertConsensusFirstReadyThenOnly(t)
	case "missing_openssl_conf", "missing_openssl_modules", "only_missing_section", "only_missing_dso":
		assertOperatorBootstrapFail(t, opBootFailMsg[scName], true)
	case "mode_only_then_ready":
		assertOnlyThenReadyCachedFail(t, opBootFailMsg["missing_openssl_conf"])
	case "mode_invalid_then_ready":
		assertOperatorInvalidThenReady(t, opBootFailMsg[scName], nil)
	default:
		t.Fatalf("unknown child case: %s", scName)
	}
}

func runOwnedContextSuite(t *testing.T, runChild func(*testing.T, string, cvU06Fixture), includeUninit bool) {
	if scName, ok := strings.CutPrefix(os.Getenv("RUBIN_OWNED_CTX_CHILD_TOKEN"), fmt.Sprintf("%d:%s:", os.Getppid(), t.Name())); ok && scName != "" {
		fix := loadCVU06Fixture(t)
		runChild(t, scName, fix)
		if scName == "mode_unset" {
			resetOpenSSLBootstrapStateForTests()
			assertConsensusCVU06(t, fix)
		}
		t.Logf("OWNED_CTX_CHILD_DONE=%s", scName)
		return
	}
	parentName, dir, tokenPfx := t.Name(), t.TempDir(), fmt.Sprintf("%d:%s:", os.Getpid(), t.Name())
	run := func(name string, env ...string) {
		t.Run(name, func(st *testing.T) { runOwnedContextChildProc(st, parentName, name, tokenPfx, env) })
	}
	run("mode_unset")
	run("mode_off", "RUBIN_OPENSSL_FIPS_MODE=off")
	run("mode_ready", "RUBIN_OPENSSL_FIPS_MODE=ready")
	run("mode_ready_then_only", "RUBIN_OPENSSL_FIPS_MODE=ready")
	run("mode_invalid_then_ready", "RUBIN_OPENSSL_FIPS_MODE=invalid-mode")
	run("bad_conf_missing_section", "RUBIN_OPENSSL_FIPS_MODE=ready", "OPENSSL_CONF="+ownedCtxPath(t, dir, "missing_section.cnf", missingSectionConf))
	dsoDir := filepath.Join(dir, "dso#dir")
	ensurePathInsideDir(t, dir, dsoDir)
	mustNoErr(t, "mkdir "+dsoDir, os.Mkdir(dsoDir, 0o700))
	missingDSO := ownedCtxPath(t, dsoDir, "missing#module.so", "")
	ensurePathInsideDir(t, dir, missingDSO)
	run("bad_conf_missing_dso", "RUBIN_OPENSSL_FIPS_MODE=ready", "OPENSSL_CONF="+ownedCtxPath(t, dir, "missing_dso.cnf", "config_diagnostics = 1\nopenssl_conf = init\n\n[init]\nunused_module = missing_dso\n\n[missing_dso]\npath = "+quoteOpenSSLConfValue(t, missingDSO)+"\n"))
	run("default_props_fips_yes", "RUBIN_OPENSSL_FIPS_MODE=ready", "OPENSSL_CONF="+ownedCtxPath(t, dir, "default_props_fips.cnf", "config_diagnostics = 1\nopenssl_conf = openssl_init\n\n[openssl_init]\nproviders = provider_sect\nalg_section = evp_properties\n\n[provider_sect]\ndefault = default_sect\n\n[default_sect]\nactivate = 1\n\n[evp_properties]\ndefault_properties = fips=yes\n"))
	for _, name := range []string{"mode_only", "missing_openssl_conf", "missing_openssl_modules", "mode_only_then_ready", "only_missing_section", "only_missing_dso"} {
		t.Run(name, func(st *testing.T) {
			conf, mods := resolveOpenSSLBundlePaths(st)
			runOwnedContextChildProc(st, parentName, name, tokenPfx, bundleOwnedCtxEnv(st, dir, name, conf, mods))
		})
	}
	if includeUninit {
		run("uninit_oneshot")
	}
}

func TestVerifySig_OwnedContext_OperatorFirst(t *testing.T) {
	runOwnedContextSuite(t, execOwnedCtxOperatorFirst, false)
}

func TestVerifySig_OwnedContext_ConsensusFirst(t *testing.T) {
	runOwnedContextSuite(t, execOwnedCtxConsensusFirst, true)
}
