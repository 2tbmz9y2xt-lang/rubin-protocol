//go:build cgo

package consensus

/*
#cgo pkg-config: openssl

#include <openssl/conf.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/provider.h>
#include <openssl/crypto.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

static void rubin_err(char* out, size_t out_len, const char* prefix) {
	if (out == NULL || out_len == 0) {
		return;
	}
	unsigned long e = ERR_get_error();
	if (e == 0) {
		strncpy(out, prefix, out_len - 1);
		out[out_len - 1] = 0;
		return;
	}
	char buf[256];
	ERR_error_string_n(e, buf, sizeof(buf));
	snprintf(out, out_len, "%s: %s", prefix, buf);
}

static OSSL_PROVIDER* rubin_fips_provider = NULL;
static OSSL_LIB_CTX* rubin_consensus_ctx = NULL;
static OSSL_PROVIDER* rubin_consensus_provider = NULL;
static int rubin_consensus_init_state = 0;
static char rubin_consensus_init_err[512];

static int rubin_fail_consensus_init(OSSL_LIB_CTX* ctx, OSSL_PROVIDER* prov, char* err_buf, size_t err_buf_len) {
	int unload_ok = (prov == NULL || OSSL_PROVIDER_unload(prov) == 1);
	if (ctx != NULL) {
		OSSL_LIB_CTX_free(ctx);
	}
	if (!unload_ok && err_buf != NULL && err_buf_len > 0) {
		size_t n = strlen(err_buf);
		if (n + 1 < err_buf_len) {
			snprintf(err_buf + n, err_buf_len - n, "%sOSSL_PROVIDER_unload(default) failed", n > 0 ? "; " : "");
		}
	}
	ERR_clear_error();
	rubin_consensus_init_state = -1;
	snprintf(rubin_consensus_init_err, sizeof(rubin_consensus_init_err), "%s", (err_buf != NULL && err_buf_len > 0) ? err_buf : "");
	return -1;
}

static int rubin_set_env_if_empty(const char* key, const char* value, char* err_buf, size_t err_buf_len) {
	if (value == NULL || value[0] == '\0') {
		return 1;
	}
	const char* current = getenv(key);
	if (current != NULL && current[0] != '\0') {
		return 1;
	}
	if (setenv(key, value, 1) != 0) {
		rubin_err(err_buf, err_buf_len, "setenv failed");
		return 0;
	}
	return 1;
}

static int rubin_check_sigalg(OSSL_LIB_CTX* libctx, const char* alg, const char* props, char* err_buf, size_t err_buf_len) {
	EVP_SIGNATURE* sig = EVP_SIGNATURE_fetch(libctx, alg, props);
	if (sig == NULL) {
		rubin_err(err_buf, err_buf_len, "EVP_SIGNATURE_fetch failed");
		return 0;
	}
	EVP_SIGNATURE_free(sig);
	return 1;
}

// With require_fips the operator configuration is loaded explicitly on the
// default context: OpenSSL runs its implicit load at most once per process, and
// rubin_openssl_consensus_init may already have disabled it. A positive result
// does not show that the file or its providers loaded; the checks below decide.
//
// Returns:
//  1  -> bootstrap success
// -1  -> bootstrap failure (err_buf populated)
static int rubin_openssl_bootstrap(
	int require_fips,
	const char* rubin_conf,
	const char* rubin_modules,
	char* err_buf,
	size_t err_buf_len
) {
	ERR_clear_error();

	if (!rubin_set_env_if_empty("OPENSSL_CONF", rubin_conf, err_buf, err_buf_len)) {
		return -1;
	}
	if (!rubin_set_env_if_empty("OPENSSL_MODULES", rubin_modules, err_buf, err_buf_len)) {
		return -1;
	}

	if (OPENSSL_init_crypto(require_fips ? OPENSSL_INIT_NO_LOAD_CONFIG : OPENSSL_INIT_LOAD_CONFIG, NULL) != 1) {
		rubin_err(err_buf, err_buf_len, "OPENSSL_init_crypto failed");
		return -1;
	}

	if (!require_fips) {
		return 1;
	}

	if (CONF_modules_load_file_ex(NULL, NULL, NULL, CONF_MFLAGS_IGNORE_MISSING_FILE) <= 0) {
		rubin_err(err_buf, err_buf_len, "CONF_modules_load_file_ex failed");
		return -1;
	}

	if (rubin_fips_provider == NULL) {
		rubin_fips_provider = OSSL_PROVIDER_load(NULL, "fips");
		if (rubin_fips_provider == NULL) {
			rubin_err(err_buf, err_buf_len, "OSSL_PROVIDER_load(fips) failed");
			return -1;
		}
	}

	if (EVP_set_default_properties(NULL, "fips=yes") != 1) {
		rubin_err(err_buf, err_buf_len, "EVP_set_default_properties(fips=yes) failed");
		return -1;
	}

	if (!rubin_check_sigalg(NULL, "ML-DSA-87", "provider=fips", err_buf, err_buf_len)) {
		return -1;
	}
	return 1;
}

static int rubin_openssl_consensus_init(char* err_buf, size_t err_buf_len) {
	if (rubin_consensus_init_state == 1) {
		return 1;
	}
	if (rubin_consensus_init_state < 0) {
		if (err_buf != NULL && err_buf_len > 0) {
			snprintf(err_buf, err_buf_len, "%s", rubin_consensus_init_err);
		}
		return -1;
	}

	ERR_clear_error();

	if (OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL) != 1) {
		rubin_err(err_buf, err_buf_len, "OPENSSL_init_crypto failed");
		return rubin_fail_consensus_init(NULL, NULL, err_buf, err_buf_len);
	}

	OSSL_LIB_CTX* ctx = OSSL_LIB_CTX_new();
	if (ctx == NULL) {
		rubin_err(err_buf, err_buf_len, "OSSL_LIB_CTX_new failed");
		return rubin_fail_consensus_init(NULL, NULL, err_buf, err_buf_len);
	}
	OSSL_PROVIDER* prov = OSSL_PROVIDER_load(ctx, "default");
	if (prov == NULL) {
		rubin_err(err_buf, err_buf_len, "OSSL_PROVIDER_load(default) failed");
		return rubin_fail_consensus_init(ctx, NULL, err_buf, err_buf_len);
	}
	if (!rubin_check_sigalg(ctx, "ML-DSA-87", "provider=default", err_buf, err_buf_len)) {
		return rubin_fail_consensus_init(ctx, prov, err_buf, err_buf_len);
	}

	rubin_consensus_ctx = ctx;
	rubin_consensus_provider = prov;
	rubin_consensus_init_state = 1;
	return 1;
}

// Returns:
//  1  -> signature valid
//  0  -> signature invalid
// -1  -> internal error (err_buf populated)
//
// NOTE: Some PQC signature implementations in OpenSSL do not support the
// EVP_PKEY_{sign,verify}_message_update streaming API. For those, the one-shot
// EVP_DigestVerify() path works (treating msg as raw bytes, mdname=NULL).
static int rubin_verify_sig_oneshot(
	const char* alg,
	const unsigned char* pub,
	size_t pub_len,
	const unsigned char* sig,
	size_t sig_len,
	const unsigned char* msg,
	size_t msg_len,
	char* err_buf,
	size_t err_buf_len
) {
	ERR_clear_error();

	OSSL_LIB_CTX* ctx = rubin_consensus_ctx;
	if (ctx == NULL) {
		rubin_err(err_buf, err_buf_len, "consensus OSSL_LIB_CTX not initialized");
		return -1;
	}
	EVP_PKEY* pkey = EVP_PKEY_new_raw_public_key_ex(ctx, alg, "provider=default", pub, pub_len);
	if (pkey == NULL) {
		rubin_err(err_buf, err_buf_len, "EVP_PKEY_new_raw_public_key_ex failed");
		return -1;
	}

	EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_from_pkey(ctx, pkey, "provider=default");
	if (pctx == NULL) {
		rubin_err(err_buf, err_buf_len, "EVP_PKEY_CTX_new_from_pkey failed");
		EVP_PKEY_free(pkey);
		return -1;
	}
	EVP_MD_CTX* mctx = EVP_MD_CTX_new();
	if (mctx == NULL) {
		rubin_err(err_buf, err_buf_len, "EVP_MD_CTX_new failed");
		EVP_PKEY_CTX_free(pctx);
		EVP_PKEY_free(pkey);
		return -1;
	}

	EVP_MD_CTX_set_pkey_ctx(mctx, pctx);
	if (EVP_DigestVerifyInit_ex(mctx, NULL, NULL, NULL, NULL, pkey, NULL) <= 0) {
		rubin_err(err_buf, err_buf_len, "EVP_DigestVerifyInit_ex failed");
		EVP_MD_CTX_free(mctx);
		EVP_PKEY_CTX_free(pctx);
		EVP_PKEY_free(pkey);
		return -1;
	}

	int rc = EVP_DigestVerify(mctx, sig, sig_len, msg, msg_len);
	if (rc != 1 && rc != 0) {
		rubin_err(err_buf, err_buf_len, "EVP_DigestVerify returned error");
		rc = -1;
	}

	EVP_MD_CTX_free(mctx);
	EVP_PKEY_CTX_free(pctx);
	EVP_PKEY_free(pkey);
	return rc;
}
*/
import "C"

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"unsafe"
)

// Package-level OpenSSL function pointers. The *Fn variants are test hooks
// that tests can swap to substitute mock implementations of the CGO-backed
// verify/bootstrap/init entry points.
//
// These hooks are DELIBERATELY not guarded by a mutex. In production they
// are expected to remain immutable after package initialization, so
// concurrent reads of their values are safe under the Go memory model.
// Tests that reassign them MUST NOT run concurrently with code that reads
// them — in particular, such tests must not call t.Parallel() and must not
// kick off background goroutines that hit the hook while the assignment
// is live, because concurrent assignment + read is a data race.
//
// The sync.Once values below serialize the ensureOpenSSLBootstrap and
// ensureOpenSSLConsensusInit bootstrap paths, but they do NOT cover every
// hook read: opensslVerifySigOneShotFn is read on every verifySig call
// through verifySigWithBinding, outside any sync.Once guard. If concurrent
// hook swapping ever becomes necessary (e.g. to let a t.Parallel() test
// swap backends mid-run), convert all three hooks to sync/atomic.Pointer
// at the same time so every call site loads them through the same safe
// primitive.
var (
	opensslBootstrapOnce       sync.Once
	opensslBootstrapErr        error
	opensslConsensusInitOnce   sync.Once
	opensslConsensusInitErr    error
	defaultRuntimeRegistryOnce sync.Once
	defaultRuntimeRegistry     *SuiteRegistry
	opensslVerifySigOneShotFn  = opensslVerifySigOneShot
	opensslBootstrapFn         = opensslBootstrap
	opensslConsensusInitFn     = opensslConsensusInit
)

func defaultRuntimeSuiteRegistry() *SuiteRegistry {
	defaultRuntimeRegistryOnce.Do(func() {
		defaultRuntimeRegistry = DefaultSuiteRegistry()
	})
	return defaultRuntimeRegistry
}

// ensureOpenSSLConsensusInit performs bare OpenSSL initialization for the consensus
// verification path. It does NOT read any RUBIN_OPENSSL_* environment variables,
// does NOT load the FIPS provider, and does NOT set fips=yes default properties.
//
// This ensures that consensus signature verification is deterministic across all
// nodes regardless of host environment configuration. Two nodes with different
// RUBIN_OPENSSL_FIPS_MODE settings will produce identical verification results.
//
// Non-consensus callers (key generation, signing, CLI tools) should continue to
// use ensureOpenSSLBootstrap() which honors operator-configured FIPS settings.
func ensureOpenSSLConsensusInit() error {
	opensslConsensusInitOnce.Do(func() {
		if err := opensslConsensusInitFn(); err != nil {
			// PROCESS-LOCAL fault, latched by the sync.Once until restart: it
			// is not evidence about any candidate's bytes. The public
			// TX_ERR_PARSE code and this exact message are unchanged; only the
			// typed cause is added, at the branch that owns the decision.
			opensslConsensusInitErr = txerrWithCause(
				TX_ERR_PARSE,
				fmt.Sprintf("openssl consensus init: %v", err),
				TxErrorCauseLocalCryptoBackendFault,
			)
		}
	})
	return opensslConsensusInitErr
}

// ensureOpenSSLBootstrap reads RUBIN_OPENSSL_* process environment once and caches the
// bootstrap result for the lifetime of the process.
//
// This is intentional for production: OpenSSL/FIPS provider selection is treated as
// process-start configuration, not a per-call runtime knob. If bootstrap fails after
// those env vars are misconfigured, the recovery path is process restart. Test code may
// use resetOpenSSLBootstrapStateForTests to re-arm the bootstrap between isolated cases.
//
// Both failure exits below are process-local faults of exactly the same kind as
// ensureOpenSSLConsensusInit's, yet they deliberately select NO TxErrorCause.
// That is correct only because of WHO CALLS THEM: every caller is a keygen,
// signing or conformance-fixture path (openssl_signer.go,
// openssl_signer_conformance_fixture.go), never transaction validation, so no
// error from here can reach relay admission. A new caller on the admission path
// would make these untyped local faults publish as stable terminal rejections
// under TX_ERR_PARSE — add TxErrorCauseLocalCryptoBackendFault here before
// adding such a caller.
func ensureOpenSSLBootstrap() error {
	mode := strings.ToLower(strings.TrimSpace(os.Getenv("RUBIN_OPENSSL_FIPS_MODE")))
	switch mode {
	case "", "off":
		return nil
	case "ready", "only":
	default:
		return txerr(TX_ERR_PARSE, "openssl bootstrap: invalid RUBIN_OPENSSL_FIPS_MODE")
	}

	requireFIPS := mode == "only"
	rubinConf := strings.TrimSpace(os.Getenv("RUBIN_OPENSSL_CONF"))
	rubinModules := strings.TrimSpace(os.Getenv("RUBIN_OPENSSL_MODULES"))

	opensslBootstrapOnce.Do(func() {
		if err := opensslBootstrapFn(requireFIPS, rubinConf, rubinModules); err != nil {
			opensslBootstrapErr = txerr(TX_ERR_PARSE, fmt.Sprintf("openssl bootstrap: %v", err))
		}
	})
	return opensslBootstrapErr
}

func opensslBootstrap(requireFIPS bool, rubinConf string, rubinModules string) error {
	var cConf *C.char
	var cModules *C.char
	if rubinConf != "" {
		cConf = C.CString(rubinConf)
		defer C.free(unsafe.Pointer(cConf))
	}
	if rubinModules != "" {
		cModules = C.CString(rubinModules)
		defer C.free(unsafe.Pointer(cModules))
	}

	errBuf := make([]byte, 512)
	required := C.int(0)
	if requireFIPS {
		required = 1
	}

	rc := C.rubin_openssl_bootstrap(
		required,
		cConf,
		cModules,
		(*C.char)(unsafe.Pointer(&errBuf[0])),
		C.size_t(len(errBuf)),
	)
	if int(rc) == 1 {
		return nil
	}
	return parseOpenSSLErrorBuffer(errBuf, "unknown bootstrap failure")
}

func opensslConsensusInit() error {
	errBuf := make([]byte, 512)
	rc := C.rubin_openssl_consensus_init(
		(*C.char)(unsafe.Pointer(&errBuf[0])),
		C.size_t(len(errBuf)),
	)
	if int(rc) == 1 {
		return nil
	}
	return parseOpenSSLErrorBuffer(errBuf, "unknown consensus init failure")
}

func parseOpenSSLErrorBuffer(errBuf []byte, fallback string) error {
	n := 0
	for n < len(errBuf) && errBuf[n] != 0 {
		n++
	}
	if n == 0 {
		return fmt.Errorf("%s", fallback)
	}
	return fmt.Errorf("%s", string(errBuf[:n]))
}

func opensslVerifySigOneShot(alg string, pubkey []byte, signature []byte, msg []byte) (bool, error) {
	if err := validateOpenSSLVerifySigOneShotInputs(alg, pubkey, signature, msg); err != nil {
		return false, err
	}
	err := ensureOpenSSLConsensusInit()
	if err != nil {
		return false, err
	}

	cAlg := C.CString(alg)
	defer C.free(unsafe.Pointer(cAlg))

	errBuf := make([]byte, 512)
	rc := C.rubin_verify_sig_oneshot(
		cAlg,
		(*C.uchar)(unsafe.Pointer(&pubkey[0])),
		C.size_t(len(pubkey)),
		(*C.uchar)(unsafe.Pointer(&signature[0])),
		C.size_t(len(signature)),
		(*C.uchar)(unsafe.Pointer(&msg[0])),
		C.size_t(len(msg)),
		(*C.char)(unsafe.Pointer(&errBuf[0])),
		C.size_t(len(errBuf)),
	)
	switch int(rc) {
	case 1:
		return true, nil
	case 0:
		return false, nil
	default:
		return false, openSSLVerifySigOneShotError(errBuf)
	}
}

func validateOpenSSLVerifySigOneShotInputs(alg string, pubkey []byte, signature []byte, msg []byte) error {
	if alg == "" {
		return fmt.Errorf("openssl: empty algorithm")
	}
	if len(pubkey) == 0 {
		return fmt.Errorf("openssl: empty pubkey")
	}
	if len(signature) == 0 {
		return fmt.Errorf("openssl: empty signature")
	}
	if len(msg) == 0 {
		return fmt.Errorf("openssl: empty message")
	}
	return nil
}

func openSSLVerifySigOneShotError(errBuf []byte) error {
	n := 0
	for n < len(errBuf) && errBuf[n] != 0 {
		n++
	}
	return fmt.Errorf("openssl verify failed: %s", string(errBuf[:n]))
}

// verifySig is the legacy single-suite dispatcher kept alongside the
// registry-aware verifySigWithRegistry. It is retained because both the test
// suite and the in-package SigCheckQueue fast path still call it directly
// for the hardcoded ML-DSA-87 case; production block validation always goes
// through verifySigWithRegistry. Do not use this function from new code that
// can see a SuiteRegistry — prefer verifySigWithRegistry for rotation-aware
// verification.
func verifySig(suiteID uint8, pubkey []byte, signature []byte, digest32 [32]byte) (bool, error) {
	switch suiteID {
	case SUITE_ID_ML_DSA_87:
		if err := ensureOpenSSLConsensusInit(); err != nil {
			return false, err
		}
		binding, err := resolveSuiteVerifierBinding(
			"ML-DSA-87",
			ML_DSA_87_PUBKEY_BYTES,
			ML_DSA_87_SIG_BYTES,
		)
		if err != nil {
			return false, wrapResolveSuiteVerifierBindingError(suiteID, err)
		}
		return verifySigWithBinding(binding, pubkey, signature, digest32)
	default:
		return false, txerr(TX_ERR_SIG_ALG_INVALID,
			fmt.Sprintf("verify_sig: unsupported suite_id=0x%02x", suiteID))
	}
}

// VerifyMLDSA87Digest32 verifies a raw ML-DSA-87 signature over an already-built
// 32-byte digest using the live ML-DSA-87 backend. It does not append, strip,
// interpret sighash bytes, or dispatch on a suite_id operand.
func VerifyMLDSA87Digest32(pubkey []byte, signature []byte, digest32 [32]byte) (bool, error) {
	if len(pubkey) != ML_DSA_87_PUBKEY_BYTES || len(signature) != ML_DSA_87_SIG_BYTES {
		return false, nil
	}
	if err := ensureOpenSSLConsensusInit(); err != nil {
		return false, err
	}
	binding, err := resolveSuiteVerifierBinding("ML-DSA-87", ML_DSA_87_PUBKEY_BYTES, ML_DSA_87_SIG_BYTES)
	if err != nil {
		return false, err
	}
	return verifySigWithBinding(binding, pubkey, signature, digest32)
}

type suiteVerifierBindingKind uint8

const (
	suiteVerifierBindingOpenSSLDigest32V1 suiteVerifierBindingKind = iota + 1
)

type suiteVerifierBinding struct {
	kind       suiteVerifierBindingKind
	opensslAlg string
	pubkeyLen  int
	sigLen     int
}

// resolveSuiteVerifierBindingUnsupportedError is a LOCAL fault at every call
// site of resolveSuiteVerifierBinding: the (alg, pubkey_len, sig_len) tuple it
// reports comes from this node's own constants or from its configured
// SuiteRegistry entry, never from the candidate. A candidate that selects a
// suite this node does not authorize is rejected EARLIER — by the native
// spend-set check, the registry lookup, or verifySig's suite switch — and those
// exits deliberately select no cause.
func resolveSuiteVerifierBindingUnsupportedError(algName string, pubkeyLen int, sigLen int) error {
	return txerrWithCause(
		TX_ERR_SIG_ALG_INVALID,
		fmt.Sprintf(
			"resolveSuiteVerifierBinding: unsupported alg=%q pubkey_len=%d sig_len=%d",
			algName,
			pubkeyLen,
			sigLen,
		),
		TxErrorCauseLocalCryptoBackendFault,
	)
}

// resolveSuiteVerifierBindingPolicyInvalidError reports that this node's local
// live-binding policy artifact could not be loaded or validated. That is a
// property of the local installation only.
func resolveSuiteVerifierBindingPolicyInvalidError(algName string, pubkeyLen int, sigLen int, err error) error {
	return txerrWithCause(
		TX_ERR_SIG_ALG_INVALID,
		fmt.Sprintf(
			"resolveSuiteVerifierBinding: live binding policy invalid alg=%q pubkey_len=%d sig_len=%d: %v",
			algName,
			pubkeyLen,
			sigLen,
			err,
		),
		TxErrorCauseLocalCryptoBackendFault,
	)
}

// wrapResolveSuiteVerifierBindingError adds the suite_id context to a binding
// resolution failure. It is an OUTER WRAPPER: it CARRIES the inner branch's
// already-selected cause forward unchanged and never selects, overwrites or
// erases one. The non-TxError arm cannot classify what it did not produce, so
// it stays cause-unspecified.
//
// That arm is UNREACHABLE today only because resolveSuiteVerifierBinding
// returns a *TxError on both of its failure exits. If a future exit there
// returns a plain error, this arm becomes live and starts producing an UNCAUSED
// local binding fault — which relay admission would publish as a stable
// terminal rejection. Classify at that new exit, not here.
func wrapResolveSuiteVerifierBindingError(suiteID uint8, err error) error {
	var txErr *TxError
	if errors.As(err, &txErr) {
		return txerrWithCause(
			txErr.Code,
			fmt.Sprintf("suite_id=0x%02x %s", suiteID, txErr.Msg),
			txErr.Cause(),
		)
	}
	return txerr(
		TX_ERR_SIG_ALG_INVALID,
		fmt.Sprintf("resolveSuiteVerifierBinding: suite_id=0x%02x %v", suiteID, err),
	)
}

// v1 keeps the current live verifier contract pinned to the canonical
// ML-DSA-87/OpenSSL-digest32 tuple from the shared live binding artifact.
// Suite admission happens before this helper via verifySig's legacy switch or
// runtimeSuiteParamsForVerification. This helper intentionally does not bring
// back a second hardcoded live-policy switch: the artifact remains the live
// authority, and only callers that advertise the exact canonical tuple can
// reuse the legacy v1 verifier path.
func resolveSuiteVerifierBinding(algName string, pubkeyLen int, sigLen int) (suiteVerifierBinding, error) {
	entry, err := liveBindingPolicyRuntimeEntry(algName, pubkeyLen, sigLen)
	if err != nil {
		var miss liveBindingPolicyRuntimeEntryNotFoundError
		if errors.As(err, &miss) {
			return suiteVerifierBinding{}, resolveSuiteVerifierBindingUnsupportedError(algName, pubkeyLen, sigLen)
		}
		return suiteVerifierBinding{}, resolveSuiteVerifierBindingPolicyInvalidError(algName, pubkeyLen, sigLen, err)
	}
	switch entry.RuntimeBinding {
	case liveBindingPolicyRuntimeOpenSSLDigest32:
		if entry.AlgName != "ML-DSA-87" ||
			entry.OpenSSLAlg != "ML-DSA-87" ||
			entry.PubkeyLen != ML_DSA_87_PUBKEY_BYTES ||
			entry.SigLen != ML_DSA_87_SIG_BYTES {
			return suiteVerifierBinding{}, resolveSuiteVerifierBindingUnsupportedError(algName, pubkeyLen, sigLen)
		}
		return suiteVerifierBinding{
			kind:       suiteVerifierBindingOpenSSLDigest32V1,
			opensslAlg: "ML-DSA-87",
			pubkeyLen:  ML_DSA_87_PUBKEY_BYTES,
			sigLen:     ML_DSA_87_SIG_BYTES,
		}, nil
	}
	return suiteVerifierBinding{}, resolveSuiteVerifierBindingUnsupportedError(algName, pubkeyLen, sigLen)
}

func verifySigWithBinding(binding suiteVerifierBinding, pubkey []byte, signature []byte, digest32 [32]byte) (bool, error) {
	if len(pubkey) != binding.pubkeyLen || len(signature) != binding.sigLen {
		return false, nil
	}
	switch binding.kind {
	case suiteVerifierBindingOpenSSLDigest32V1:
		ok, err := opensslVerifySigOneShotFn(binding.opensslAlg, pubkey, signature, digest32[:])
		if err != nil {
			// The backend could not DECIDE. A false verdict (ok == false, nil
			// err) is the candidate's own invalidity and stays uncaused; this
			// arm is the local runtime fault, with the same public
			// TX_ERR_SIG_INVALID code and the same message as before.
			//
			// Both operands here are CANDIDATE bytes, length-checked only, so
			// this arm is a local fault ONLY while their content cannot make
			// the backend error instead of returning a false verdict. For
			// ML-DSA-87 it cannot, and that premise is pinned by
			// TestVerifyMLDSA87Digest32_CorrectLengthGarbageIsInvalidNotFault.
			return false, txerrWithCause(
				TX_ERR_SIG_INVALID,
				"verify_sig: EVP_DigestVerify internal error",
				TxErrorCauseLocalCryptoBackendFault,
			)
		}
		return ok, nil
	default:
		// Only resolveSuiteVerifierBinding builds a binding, and it returns
		// either the one known kind or an error, so this is a local structural
		// invariant of this build — never a candidate property.
		return false, txerrWithCause(TX_ERR_SIG_ALG_INVALID,
			fmt.Sprintf("verifySigWithBinding: unsupported binding kind=%d alg=%q",
				binding.kind, binding.opensslAlg),
			TxErrorCauseLocalCryptoBackendFault)
	}
}

var defaultRuntimeSuiteRegistryForVerification = defaultRuntimeSuiteRegistry

func runtimeVerificationRegistry(registry *SuiteRegistry) (*SuiteRegistry, error) {
	if registry != nil {
		return registry, nil
	}
	registry = defaultRuntimeSuiteRegistryForVerification()
	if !registry.IsCanonicalDefaultLiveManifest() {
		// The process-cached default registry no longer matches the live
		// manifest: local runtime state, not anything the candidate chose.
		return nil, txerrWithCause(
			TX_ERR_SIG_ALG_INVALID,
			"verify_sig: default runtime registry drift",
			TxErrorCauseLocalCryptoBackendFault,
		)
	}
	return registry, nil
}

func runtimeSuiteParamsForVerification(suiteID uint8, registry *SuiteRegistry) (SuiteParams, error) {
	registry, err := runtimeVerificationRegistry(registry)
	if err != nil {
		return SuiteParams{}, err
	}
	params, ok := registry.Lookup(suiteID)
	if !ok {
		return SuiteParams{}, txerr(TX_ERR_SIG_ALG_INVALID, "verify_sig: unsupported suite_id")
	}
	return params, nil
}

// verifySigWithRegistry dispatches signature verification using the suite
// registry for suite lookup instead of hardcoded suite_id → algorithm mapping.
// A nil registry means "use the canonical default live manifest registry", not
// "silently switch to a separate legacy verifier path". The canonical nil path
// also fail-closes if the cached default registry drifts away from the current
// single-suite ML-DSA-87 live manifest contract.
//
// The registry no longer gets to select the verifier backend implicitly through
// AlgName alone. Runtime verification resolves an explicit v1 binding from
// the suite parameters so existing suites cannot switch backend silently.
func verifySigWithRegistry(suiteID uint8, pubkey []byte, signature []byte, digest32 [32]byte, registry *SuiteRegistry) (bool, error) {
	return verifySigWithRegistryCache(suiteID, pubkey, signature, digest32, registry, nil)
}

// sigCacheVerifierBindingIdentity encodes the RESOLVED verifier binding as
// canonical identity bytes for the live signature-cache key.
//
// Injectivity: every component is either fixed-width (the binding kind byte, the
// suite ID byte, the le64 integers) or length-prefixed (the algorithm names), so
// the buffer parses back into exactly one (binding, params) pair left-to-right.
// Two different resolved bindings — a different binding kind, a different
// backend algorithm, different canonical lengths — and two different registry
// entries behind the same suite ID therefore always produce different identity
// bytes, and hence different cache keys.
func sigCacheVerifierBindingIdentity(params SuiteParams, binding suiteVerifierBinding) []byte {
	buf := make([]byte, 0, 64+len(binding.opensslAlg)+len(params.AlgName))
	buf = append(buf, byte(binding.kind))
	buf = appendSigCacheLenPrefixed(buf, []byte(binding.opensslAlg))
	buf = appendSigCacheInt(buf, binding.pubkeyLen)
	buf = appendSigCacheInt(buf, binding.sigLen)
	buf = append(buf, params.SuiteID)
	buf = appendSigCacheLenPrefixed(buf, []byte(params.AlgName))
	buf = appendSigCacheInt(buf, params.PubkeyLen)
	buf = appendSigCacheInt(buf, params.SigLen)
	var cost [8]byte
	binary.LittleEndian.PutUint64(cost[:], params.VerifyCost)
	return append(buf, cost[:]...)
}

// verifySigWithRegistryCache is verifySigWithRegistry with an optional
// positive-only signature cache.
//
// A nil cache is byte-for-byte the uncached path. With a cache, the ONLY step a
// hit may skip is the verifySigWithBinding backend call, and only after every
// authority check of this run already succeeded on this run:
//
//	registry lookup and runtime-registry drift check -> OpenSSL consensus init
//	-> live verifier-binding resolution -> canonical length check
//	-> binding-inclusive cache lookup -> backend on miss -> insert on success.
//
// Nothing else is cached: an invalid result, a backend error, an unknown suite,
// a registry or binding resolution failure, and a non-canonical length never
// insert, and none of them can be answered from the cache.
func verifySigWithRegistryCache(
	suiteID uint8,
	pubkey []byte,
	signature []byte,
	digest32 [32]byte,
	registry *SuiteRegistry,
	cache *SigCache,
) (bool, error) {
	params, err := runtimeSuiteParamsForVerification(suiteID, registry)
	if err != nil {
		return false, err
	}
	if err := ensureOpenSSLConsensusInit(); err != nil {
		return false, err
	}
	binding, err := resolveSuiteVerifierBinding(params.AlgName, params.PubkeyLen, params.SigLen)
	if err != nil {
		return false, wrapResolveSuiteVerifierBindingError(suiteID, err)
	}
	if cache == nil {
		return verifySigWithBinding(binding, pubkey, signature, digest32)
	}
	// The canonical length check runs BEFORE the cache is consulted, so a
	// non-canonical tuple can never be answered from the cache. This mirrors
	// verifySigWithBinding's own first check, which the miss path repeats.
	if len(pubkey) != binding.pubkeyLen || len(signature) != binding.sigLen {
		return false, nil
	}
	bindingID := sigCacheVerifierBindingIdentity(params, binding)
	if cache.lookupBound(bindingID, suiteID, pubkey, signature, digest32) {
		return true, nil
	}
	ok, err := verifySigWithBinding(binding, pubkey, signature, digest32)
	if err != nil {
		return false, err
	}
	if ok {
		cache.insertBound(bindingID, suiteID, pubkey, signature, digest32)
	}
	return ok, nil
}
