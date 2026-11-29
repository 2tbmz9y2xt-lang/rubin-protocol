package consensus

import (
	"errors"
	"testing"
)

func p2pkEntryForPub(t *testing.T, suiteID uint8, pub []byte) UtxoEntry {
	t.Helper()
	keyID := sha3_256(pub)
	cov := make([]byte, MAX_P2PK_COVENANT_DATA)
	cov[0] = suiteID
	copy(cov[1:33], keyID[:])
	return UtxoEntry{
		Value:             1,
		CovenantType:      COV_TYPE_P2PK,
		CovenantData:      cov,
		CreationHeight:    0,
		CreatedByCoinbase: false,
	}
}

type testSpendSigEnv struct {
	tx          *Tx
	inputIndex  uint32
	inputValue  uint64
	chainID     [32]byte
	blockHeight uint64
	cache       *SighashV1PrehashCache
	rotation    RotationProvider
	registry    *SuiteRegistry
	context     string
}

func testThresholdSigSpendCheck(keys [][32]byte, threshold uint8, ws []WitnessItem, env testSpendSigEnv) thresholdSigSpendCheck {
	return thresholdSigSpendCheck{
		keys:        keys,
		threshold:   threshold,
		witnesses:   ws,
		blockHeight: env.blockHeight,
		rotation:    env.rotation,
		sig: spendSigContext{
			tx:         env.tx,
			inputIndex: env.inputIndex,
			inputValue: env.inputValue,
			chainID:    env.chainID,
			cache:      env.cache,
			registry:   env.registry,
			context:    env.context,
		},
	}
}

func testP2PKSpendCheck(entry UtxoEntry, w WitnessItem, env testSpendSigEnv) p2pkSpendCheck {
	return p2pkSpendCheck{
		entry:       entry,
		witness:     w,
		blockHeight: env.blockHeight,
		rotation:    env.rotation,
		sig: spendSigContext{
			tx:         env.tx,
			inputIndex: env.inputIndex,
			inputValue: env.inputValue,
			chainID:    env.chainID,
			cache:      env.cache,
			registry:   env.registry,
		},
	}
}

func testSpendKeySigContext(env testSpendSigEnv) spendSigContext {
	return spendSigContext{
		tx:         env.tx,
		inputIndex: env.inputIndex,
		inputValue: env.inputValue,
		chainID:    env.chainID,
		cache:      env.cache,
		registry:   env.registry,
		context:    env.context,
	}
}

func TestValidateP2PKSpend_OkAndFailureModes(t *testing.T) {
	kp := mustMLDSA87Keypair(t)
	pub := kp.PubkeyBytes()
	tx, inputIndex, inputValue, chainID := testSighashContextTx()

	sig := signDigestWithSighashType(t, kp, tx, inputIndex, inputValue, chainID, SIGHASH_ALL)

	entry := p2pkEntryForPub(t, SUITE_ID_ML_DSA_87, pub)
	w := WitnessItem{SuiteID: SUITE_ID_ML_DSA_87, Pubkey: pub, Signature: sig}
	if err := validateP2PKSpend(entry, w, tx, inputIndex, inputValue, chainID, 0); err != nil {
		t.Fatalf("expected ok, got %v", err)
	}

	// suite invalid
	wBadSuite := w
	wBadSuite.SuiteID = 0x03
	if err := validateP2PKSpend(entry, wBadSuite, tx, inputIndex, inputValue, chainID, 0); err == nil || mustTxErrCode(t, err) != TX_ERR_SIG_ALG_INVALID {
		t.Fatalf("expected TX_ERR_SIG_ALG_INVALID, got %v", err)
	}

	// covenant_data invalid (len)
	entryBad := entry
	entryBad.CovenantData = entryBad.CovenantData[:32]
	if err := validateP2PKSpend(entryBad, w, tx, inputIndex, inputValue, chainID, 0); err == nil || mustTxErrCode(t, err) != TX_ERR_COVENANT_TYPE_INVALID {
		t.Fatalf("expected TX_ERR_COVENANT_TYPE_INVALID, got %v", err)
	}

	// key binding mismatch
	entryKeyMismatch := entry
	entryKeyMismatch.CovenantData = append([]byte(nil), entry.CovenantData...)
	entryKeyMismatch.CovenantData[1] ^= 0x01
	if err := validateP2PKSpend(entryKeyMismatch, w, tx, inputIndex, inputValue, chainID, 0); err == nil || mustTxErrCode(t, err) != TX_ERR_SIG_INVALID {
		t.Fatalf("expected TX_ERR_SIG_INVALID (binding), got %v", err)
	}

	// signature invalid
	wBadSig := w
	wBadSig.Signature = append([]byte(nil), wBadSig.Signature...)
	wBadSig.Signature[0] ^= 0x01
	if err := validateP2PKSpend(entry, wBadSig, tx, inputIndex, inputValue, chainID, 0); err == nil || mustTxErrCode(t, err) != TX_ERR_SIG_INVALID {
		t.Fatalf("expected TX_ERR_SIG_INVALID (sig), got %v", err)
	}
}

func TestP2PKSuiteErrorOrder(t *testing.T) {
	tx, inputIndex, inputValue, chainID := testSighashContextTx()
	rotation := RotationProvider(&mockRotationProvider{h2: 1})
	params := canonicalDefaultRuntimeSuiteParams()
	params.SuiteID = 0x02
	registry := NewSuiteRegistryFromParams([]SuiteParams{canonicalDefaultRuntimeSuiteParams(), params})
	for _, name := range []string{
		"suite_mismatch", "key_binding", "sighash_type", "length_0", "length_1",
		"length_32", "length_34", "membership", "pubkey_length", "signature_length",
		"signature_oversized", "signature_empty", "matching_suite",
	} {
		t.Run(name, func(t *testing.T) {
			rp := rotation
			w := WitnessItem{SuiteID: 0x02, Pubkey: make([]byte, 2592), Signature: make([]byte, 4628)}
			w.Signature[4627] = 0x01
			switch name {
			case "sighash_type":
				w.Signature[4627] = 0x04
			case "pubkey_length":
				w.Pubkey = w.Pubkey[:2591]
			case "signature_length":
				w.Signature = w.Signature[1:]
			case "signature_oversized":
				w.Signature = append(w.Signature, 0)
			case "signature_empty":
				w.Signature = nil
			}
			entry := p2pkEntryForPub(t, 0x01, w.Pubkey)
			code, message := ErrorCode("TX_ERR_SIG_ALG_INVALID"), "CORE_P2PK covenant_data suite_id mismatch"
			switch name {
			case "key_binding":
				entry.CovenantData[1] ^= 1
			case "matching_suite":
				entry.CovenantData[0] = 0x02
				entry.CovenantData[1] ^= 1
				code, message = "TX_ERR_SIG_INVALID", "CORE_P2PK key binding mismatch"
			case "length_0", "length_1", "length_32", "length_34":
				length := map[string]int{"length_0": 0, "length_1": 1, "length_32": 32, "length_34": 34}[name]
				entry.CovenantData = append(entry.CovenantData, 0)[:length]
				if length == 34 {
					entry.CovenantData[0] = w.SuiteID
				}
				code, message = "TX_ERR_COVENANT_TYPE_INVALID", "CORE_P2PK covenant_data invalid"
			case "membership":
				rp = DefaultRotationProvider{}
				code, message = "TX_ERR_SIG_ALG_INVALID", "CORE_P2PK suite not in native spend set"
			case "pubkey_length", "signature_oversized", "signature_empty":
				code, message = "TX_ERR_SIG_NONCANONICAL", "non-canonical witness item lengths"
			case "signature_length":
				// The parse-permitted short non-genesis signature reaches the
				// covenant-suite comparison before key binding or sighash.
				code, message = "TX_ERR_SIG_ALG_INVALID", "CORE_P2PK covenant_data suite_id mismatch"
			}
			env := testSpendSigEnv{tx: tx, inputIndex: inputIndex, inputValue: inputValue, chainID: chainID, blockHeight: 1, rotation: rp, registry: registry}
			for _, route := range []struct {
				name string
				run  func() error
			}{
				{"direct", func() error { return validateP2PKSpendAtHeight(testP2PKSpendCheck(entry, w, env)) }},
				{"queued", func() error {
					return validateP2PKSpendQ(entry, w, tx, inputIndex, inputValue, chainID, 1, nil, nil, rp, registry)
				}},
			} {
				t.Run(route.name, func(t *testing.T) {
					err := route.run()
					assertTxErrCodeMsg(t, err, code, message)
					var te *TxError
					if !errors.As(err, &te) || te.Cause() != TxErrorCauseUnspecified {
						t.Fatalf("expected plain uncaused TxError, got %T: %v", err, err)
					}
				})
			}
		})
	}
}

// A short signature is parse-permitted for registered native suites other than
// the genesis suite, so P2PK S4 selects the sighash or verification result
// instead of repeating the exact maximum-width refusal.
func TestP2PKShortRegisteredSignatureOrder(t *testing.T) {
	kp := mustMLDSA87Keypair(t)
	pub := kp.PubkeyBytes()
	params := canonicalDefaultRuntimeSuiteParams()
	params.SuiteID, params.VerifyCost = 0x02, 8
	registry := NewSuiteRegistryFromParams([]SuiteParams{canonicalDefaultRuntimeSuiteParams(), params})
	rotation := RotationProvider(&mockRotationProvider{h2: 1})
	tx, inputIndex, inputValue, chainID := testSighashContextTx()
	for _, row := range []struct {
		name      string
		code      ErrorCode
		message   string
		signature []byte
		queued    int
	}{
		{"sighash_type", "TX_ERR_SIGHASH_TYPE_INVALID", "invalid sighash_type", []byte{0x04}, 0},
		{"verification", "TX_ERR_SIG_INVALID", "CORE_P2PK signature invalid", []byte{SIGHASH_ALL}, 1},
	} {
		t.Run(row.name, func(t *testing.T) {
			w := WitnessItem{SuiteID: 0x02, Pubkey: pub, Signature: append([]byte(nil), row.signature...)}
			entry := p2pkEntryForPub(t, 0x02, pub)
			env := testSpendSigEnv{tx: tx, inputIndex: inputIndex, inputValue: inputValue, chainID: chainID, blockHeight: 1, rotation: rotation, registry: registry}
			assertTxErrCodeMsg(t, validateP2PKSpendAtHeight(testP2PKSpendCheck(entry, w, env)), row.code, row.message)
			t.Run("queued", func(t *testing.T) {
				assertQueuedP2PKError(t, entry, w, env, row.queued, row.code, row.message)
			})
		})
	}
}

func assertQueuedP2PKError(t *testing.T, entry UtxoEntry, witness WitnessItem, env testSpendSigEnv, queued int, code ErrorCode, message string) {
	t.Helper()
	queue := NewSigCheckQueue(1).WithRegistry(env.registry)
	err := validateP2PKSpendQ(entry, witness, env.tx, env.inputIndex, env.inputValue, env.chainID, env.blockHeight, nil, queue, env.rotation, env.registry)
	if queued == 0 {
		assertTxErrCodeMsg(t, err, code, message)
	} else if err != nil {
		t.Fatalf("queued S4 returned %v, want deferred verification", err)
	}
	if queue.Len() != queued {
		t.Fatalf("queued tasks %d, want %d", queue.Len(), queued)
	}
	if queued == 0 {
		return
	}
	assertTxErrCodeMsg(t, queue.Flush(), code, message)
	if queue.Len() != 0 {
		t.Fatalf("flush retained %d signature checks", queue.Len())
	}
}

func TestValidateThresholdSigSpend_MismatchAndThresholdLogic(t *testing.T) {
	tx, inputIndex, inputValue, chainID := testSighashContextTx()
	env := testSpendSigEnv{tx: tx, inputIndex: inputIndex, inputValue: inputValue, chainID: chainID, context: "ctx"}

	// witness slot assignment mismatch
	if err := validateThresholdSigSpend(testThresholdSigSpendCheck([][32]byte{}, 0, []WitnessItem{{SuiteID: SUITE_ID_SENTINEL}}, env)); err == nil || mustTxErrCode(t, err) != TX_ERR_PARSE {
		t.Fatalf("expected TX_ERR_PARSE, got %v", err)
	}

	// unknown suite id branch (should be unreachable at wire level, but must be deterministic)
	keys := [][32]byte{hashWithPrefix(0x01)}
	ws := []WitnessItem{{SuiteID: 0x03, Pubkey: []byte{0x01}, Signature: []byte{0x02}}}
	if err := validateThresholdSigSpend(testThresholdSigSpendCheck(keys, 1, ws, env)); err == nil || mustTxErrCode(t, err) != TX_ERR_SIG_ALG_INVALID {
		t.Fatalf("expected TX_ERR_SIG_ALG_INVALID, got %v", err)
	}

	// sentinel witnesses -> threshold not met
	keys2 := [][32]byte{hashWithPrefix(0x02), hashWithPrefix(0x03)}
	ws2 := []WitnessItem{{SuiteID: SUITE_ID_SENTINEL}, {SuiteID: SUITE_ID_SENTINEL}}
	if err := validateThresholdSigSpend(testThresholdSigSpendCheck(keys2, 1, ws2, env)); err == nil || mustTxErrCode(t, err) != TX_ERR_SIG_INVALID {
		t.Fatalf("expected TX_ERR_SIG_INVALID (threshold), got %v", err)
	}
}

func TestValidateThresholdSigSpend_SentinelKeylessEnforcement(t *testing.T) {
	tx, inputIndex, inputValue, chainID := testSighashContextTx()
	env := testSpendSigEnv{tx: tx, inputIndex: inputIndex, inputValue: inputValue, chainID: chainID, context: "ctx"}
	keys := [][32]byte{hashWithPrefix(0x01)}

	// SENTINEL with non-empty pubkey must be rejected
	ws1 := []WitnessItem{{SuiteID: SUITE_ID_SENTINEL, Pubkey: []byte{0x01}}}
	if err := validateThresholdSigSpend(testThresholdSigSpendCheck(keys, 1, ws1, env)); err == nil || mustTxErrCode(t, err) != TX_ERR_PARSE {
		t.Fatalf("expected TX_ERR_PARSE for sentinel with pubkey, got %v", err)
	}

	// SENTINEL with non-empty signature must be rejected
	ws2 := []WitnessItem{{SuiteID: SUITE_ID_SENTINEL, Signature: []byte{0x01}}}
	if err := validateThresholdSigSpend(testThresholdSigSpendCheck(keys, 1, ws2, env)); err == nil || mustTxErrCode(t, err) != TX_ERR_PARSE {
		t.Fatalf("expected TX_ERR_PARSE for sentinel with signature, got %v", err)
	}

	// SENTINEL with both non-empty must be rejected
	ws3 := []WitnessItem{{SuiteID: SUITE_ID_SENTINEL, Pubkey: []byte{0x01}, Signature: []byte{0x02}}}
	if err := validateThresholdSigSpend(testThresholdSigSpendCheck(keys, 1, ws3, env)); err == nil || mustTxErrCode(t, err) != TX_ERR_PARSE {
		t.Fatalf("expected TX_ERR_PARSE for sentinel with pubkey+sig, got %v", err)
	}
}

func TestValidateThresholdSigSpend_OkWithOneValidAndOneSentinel(t *testing.T) {
	kp := mustMLDSA87Keypair(t)
	pub := kp.PubkeyBytes()
	tx, inputIndex, inputValue, chainID := testSighashContextTx()
	env := testSpendSigEnv{tx: tx, inputIndex: inputIndex, inputValue: inputValue, chainID: chainID, context: "ctx"}
	sig := signDigestWithSighashType(t, kp, tx, inputIndex, inputValue, chainID, SIGHASH_ALL)

	key0 := sha3_256(pub)
	keys := [][32]byte{key0, hashWithPrefix(0x99)}
	ws := []WitnessItem{
		{SuiteID: SUITE_ID_ML_DSA_87, Pubkey: pub, Signature: sig},
		{SuiteID: SUITE_ID_SENTINEL},
	}

	if err := validateThresholdSigSpend(testThresholdSigSpendCheck(keys, 1, ws, env)); err != nil {
		t.Fatalf("expected ok, got %v", err)
	}
}

func TestExtractSigAndDigest_LegacyWrapper(t *testing.T) {
	kp := mustMLDSA87Keypair(t)
	tx, inputIndex, inputValue, chainID := testSighashContextTx()
	sig := signDigestWithSighashType(t, kp, tx, inputIndex, inputValue, chainID, SIGHASH_ALL)
	w := WitnessItem{
		SuiteID:   SUITE_ID_ML_DSA_87,
		Pubkey:    kp.PubkeyBytes(),
		Signature: sig,
	}

	cryptoSig, digest, err := extractSigAndDigest(w, tx, inputIndex, inputValue, chainID)
	if err != nil {
		t.Fatalf("extractSigAndDigest: %v", err)
	}
	if len(cryptoSig) != len(sig)-1 {
		t.Fatalf("crypto signature length = %d, want %d", len(cryptoSig), len(sig)-1)
	}
	wantDigest, err := SighashV1DigestWithType(tx, inputIndex, inputValue, chainID, SIGHASH_ALL)
	if err != nil {
		t.Fatalf("SighashV1DigestWithType: %v", err)
	}
	if digest != wantDigest {
		t.Fatalf("digest mismatch")
	}
}

func TestVerifyMLDSAKeyAndSig_LegacyWrapper(t *testing.T) {
	kp := mustMLDSA87Keypair(t)
	tx, inputIndex, inputValue, chainID := testSighashContextTx()
	sig := signDigestWithSighashType(t, kp, tx, inputIndex, inputValue, chainID, SIGHASH_ALL)
	pub := kp.PubkeyBytes()
	w := WitnessItem{
		SuiteID:   SUITE_ID_ML_DSA_87,
		Pubkey:    pub,
		Signature: sig,
	}

	if err := verifyMLDSAKeyAndSig(w, sha3_256(pub), tx, inputIndex, inputValue, chainID, "ctx"); err != nil {
		t.Fatalf("verifyMLDSAKeyAndSig: %v", err)
	}
}
