package mdbx

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"testing"
)

func tiFirstInstallAuthority(t *testing.T, edit func(*TreeAuthorityV1)) []byte {
	t.Helper()
	a := TreeAuthorityV1{
		Authority: StorageAuthorityV1{
			Version: 1, ActiveProfile: StorageProfilePrunedV1, ActiveGenerationID: 1, NextGenerationID: 5,
			Phase: StoragePhaseReplayV1, Lifecycle: StorageLifecycleRecoveryRequiredV1,
			Replay: &ReplayV1{TargetProfile: StorageProfilePrunedV1, TargetGenerationID: 3, Target: RecoveryTargetV1{ChainID: [32]byte{1}, GenesisHash: [32]byte{2}, TipHash: [32]byte{3}, TipHeight: 10, CumulativeChainwork: [40]byte{39: 1}}},
		},
		LagGenerationID: 2, TargetLagGenerationID: 4, SourceKind: TreeSourceImageV1, Progress: TreeProgressV1{Kind: TreeProgressPartialV1, Payload: []byte{1}},
	}
	if edit != nil {
		edit(&a)
	}
	encoded, err := a.Encode()
	if err != nil {
		t.Fatalf("encode first-install Authority: %v", err)
	}
	return encoded
}

func tiMaxSizedFirstInstallAuthority(t *testing.T) []byte {
	t.Helper()
	pad := MaxMetadataBytes - len(tiFirstInstallAuthority(t, nil)) + 1
	encoded := tiFirstInstallAuthority(t, func(a *TreeAuthorityV1) { a.Progress.Payload = bytes.Repeat([]byte{0x42}, pad) })
	if len(encoded) != MaxMetadataBytes {
		t.Fatalf("padded Authority length %d, want %d", len(encoded), MaxMetadataBytes)
	}
	return encoded
}

func tiMetaKey9(prefix byte, gen uint64) []byte {
	var key [9]byte
	key[0] = prefix
	binary.BigEndian.PutUint64(key[1:], gen)
	return key[:]
}

func tiPreGenesisBinding(t *testing.T, dbID, chainID, genesisHash [32]byte) []byte {
	t.Helper()
	digest := sha3.Sum256([]byte("RUBIN_UTXO_TREE_V1\x00"))
	out := append(make([]byte, 0, 133), 1)
	out = append(out, dbID[:]...)
	out = append(out, 1)
	out = append(out, chainID[:]...)
	out = append(out, genesisHash[:]...)
	out = append(out, byte(TreeEndpointPreGenesisV1))
	out = append(out, digest[:]...)
	out = append(out, byte(TreeTopEmptyV1), byte(TreeAssuranceFullHistoryV1))
	if len(out) != 133 {
		t.Fatalf("encoded binding length %d, want 133", len(out))
	}
	return out
}

func tiTestBindingEncode(t *testing.T, dbID [32]byte, ep TreeEndpointV1, as TreeAssuranceV1) []byte {
	t.Helper()
	enc, err := (RootBindingV1{DatabaseID: dbID, ChainID: [32]byte{1}, GenesisHash: [32]byte{2}, CommitmentVersion: 1, Endpoint: ep, RootDigest: sha3.Sum256([]byte("RUBIN_UTXO_TREE_V1\x00")), Assurance: as}).Encode()
	if err != nil {
		t.Fatalf("encode binding: %v", err)
	}
	return enc
}

func tiLawStream(t *testing.T, dbID, chainID, genesisHash [32]byte) [6]treeImageRecordLaw {
	t.Helper()
	meta, zero16 := TreeSchemaV1DBIs()[0], make([]byte, 16)
	binding := tiPreGenesisBinding(t, dbID, chainID, genesisHash)
	row := func(key, lit []byte) treeImageRowLaw {
		return treeImageRowLaw{dbi: meta, key: key, afterKind: treeImageAfterLiteral, literal: lit}
	}
	return [6]treeImageRecordLaw{
		{kind: 4, consulted: treeImageConsultedLaw{dbi: meta, key: []byte{0}}},
		{kind: 4, consulted: treeImageConsultedLaw{dbi: meta, key: []byte{1}}},
		{kind: 4, consulted: treeImageConsultedLaw{dbi: meta, key: []byte{3}}},
		{kind: 1, rows: [4]treeImageRowLaw{row(tiMetaKey9(0x10, 1), zero16), row(tiMetaKey9(0x10, 2), bytes.Clone(zero16))}},
		{kind: 1, rows: [4]treeImageRowLaw{row(tiMetaKey9(0x10, 3), bytes.Clone(zero16)), row(tiMetaKey9(0x10, 4), bytes.Clone(zero16))}},
		{kind: 1, rows: [4]treeImageRowLaw{row(tiMetaKey9(0x11, 1), binding), row(tiMetaKey9(0x11, 2), bytes.Clone(binding))}},
	}
}

type tiEnvelopeRejectionRow struct {
	name string
	raw  []byte
}

func tiEnvelopeRejectionRows(t *testing.T) []tiEnvelopeRejectionRow {
	t.Helper()
	branch := &InvalidBranchV1{FirstInvalidHeight: 1, ExactConsensusError: []byte("BLOCK_ERR_PARSE")}
	return []tiEnvelopeRejectionRow{
		{"next generation 6", tiFirstInstallAuthority(t, func(a *TreeAuthorityV1) { a.Authority.NextGenerationID = 6 })},
		{"swapped roles 3 4 1 2", tiFirstInstallAuthority(t, func(a *TreeAuthorityV1) {
			a.Authority.ActiveGenerationID, a.LagGenerationID, a.Authority.Replay.TargetGenerationID, a.TargetLagGenerationID = 3, 4, 1, 2
		})},
		{"swapped active and lag roles 2 1 3 4", tiFirstInstallAuthority(t, func(a *TreeAuthorityV1) {
			a.Authority.ActiveGenerationID, a.LagGenerationID = 2, 1
		})},
		{"swapped active and target roles 3 2 1 4", tiFirstInstallAuthority(t, func(a *TreeAuthorityV1) {
			a.Authority.ActiveGenerationID, a.Authority.Replay.TargetGenerationID = 3, 1
		})},
		{"swapped active and target lag roles 4 2 3 1", tiFirstInstallAuthority(t, func(a *TreeAuthorityV1) {
			a.Authority.ActiveGenerationID, a.TargetLagGenerationID = 4, 1
		})},
		{"swapped target lag roles 1 4 3 2", tiFirstInstallAuthority(t, func(a *TreeAuthorityV1) {
			a.LagGenerationID, a.TargetLagGenerationID = 4, 2
		})},
		{"swapped target roles 1 2 4 3", tiFirstInstallAuthority(t, func(a *TreeAuthorityV1) {
			a.Authority.Replay.TargetGenerationID, a.TargetLagGenerationID = 4, 3
		})},
		{"swapped lag and target 1 3 2 4", tiFirstInstallAuthority(t, func(a *TreeAuthorityV1) {
			a.LagGenerationID, a.Authority.Replay.TargetGenerationID = 3, 2
		})},
		{"pruned B 0 U 100", tiFirstInstallAuthority(t, func(a *TreeAuthorityV1) { a.Authority.U = 100 })},
		{"pruned B 720 U 14400", tiFirstInstallAuthority(t, func(a *TreeAuthorityV1) { a.Authority.B, a.Authority.U = 720, 14400 })},
		{"archive B 0 U 1", tiFirstInstallAuthority(t, func(a *TreeAuthorityV1) { a.Authority.ActiveProfile, a.Authority.U = StorageProfileArchiveV1, 1 })},
		{"progress complete", tiFirstInstallAuthority(t, func(a *TreeAuthorityV1) { a.Progress.Kind = TreeProgressCompleteV1 })},
		{"genesis replay source", tiFirstInstallAuthority(t, func(a *TreeAuthorityV1) {
			a.SourceKind, a.Authority.Replay.Cursor, a.Progress = TreeSourceGenesisReplayV1, ReplayCursorV1{Kind: ReplayCursorPreGenesisV1}, TreeProgressV1{Kind: TreeProgressNoneV1}
		})},
		{"non-nil excluded invalid branch", tiFirstInstallAuthority(t, func(a *TreeAuthorityV1) { a.Authority.ExcludedInvalidBranch = branch })},
	}
}

type tiRecordRejectionRow struct {
	name    string
	failIdx int
	records []treeImageRecordLaw
}

func tiRecordRejectionRows(t *testing.T, dbID [32]byte) []tiRecordRejectionRow {
	t.Helper()
	meta, utxo, base, c1 := TreeSchemaV1DBIs()[0], TreeSchemaV1DBIs()[1], tiLawStream(t, dbID, [32]byte{1}, [32]byte{2}), LogicalCounterValue(1, 0)
	mut := func(edit func(*[6]treeImageRecordLaw)) []treeImageRecordLaw { cp := base; edit(&cp); return cp[:] }
	applied := tiTestBindingEncode(t, dbID, TreeEndpointV1{Kind: TreeEndpointAppliedV1, Height: 1, BlockHash: [32]byte{1}, CumulativeChainwork: [40]byte{39: 1}}, TreeAssuranceV1{Kind: TreeAssuranceFullHistoryV1})
	imported := tiTestBindingEncode(t, dbID, TreeEndpointV1{}, TreeAssuranceV1{Kind: TreeAssuranceImportedBaseV1, Import: &TreeImportReferenceV1{OriginalDatabaseID: [32]byte{8}, OriginalCurrentID: 1, OriginalLagID: 2, OriginalRole: TreeOriginalCurrentV1}})
	ev, _ := TreeEvidenceV1{OriginalDatabaseID: [32]byte{8}, OriginalCurrentID: 1, OriginalLagID: 2, Payload: []byte{1}}.Encode()
	evHash := sha3.Sum256(ev)
	evKey, badB := append([]byte{0x12}, evHash[:]...), bytes.Clone(base[5].rows[0].literal[:132])
	foreignB := tiPreGenesisBinding(t, [32]byte{99}, [32]byte{1}, [32]byte{2})
	return []tiRecordRejectionRow{
		{"kind 0", 0, mut(func(s *[6]treeImageRecordLaw) { s[0].kind = 0 })},
		{"kind 2", 3, mut(func(s *[6]treeImageRecordLaw) { s[3].kind = 2 })},
		{"kind 3", 3, mut(func(s *[6]treeImageRecordLaw) { s[3].kind = 3 })},
		{"kind 5", 3, mut(func(s *[6]treeImageRecordLaw) { s[3].kind = 5 })},
		{"kind 1 nonzero row 2", 3, mut(func(s *[6]treeImageRecordLaw) { s[3].rows[2].dbi = meta })},
		{"kind 1 row 2 refDBI", 3, mut(func(s *[6]treeImageRecordLaw) { s[3].rows[2].refDBI = meta })},
		{"kind 1 row 3 refDBI", 3, mut(func(s *[6]treeImageRecordLaw) { s[3].rows[3].refDBI = meta })},
		{"kind 1 nonzero row 3 beforePresent", 3, mut(func(s *[6]treeImageRecordLaw) { s[3].rows[3].beforePresent = true })},
		{"kind 1 nonzero row 3 afterKind", 3, mut(func(s *[6]treeImageRecordLaw) { s[3].rows[3].afterKind = 1 })},
		{"kind 1 nonzero consulted", 3, mut(func(s *[6]treeImageRecordLaw) { s[3].consulted = treeImageConsultedLaw{dbi: meta, key: []byte{0}} })},
		{"kind 1 consulted dbi only", 3, mut(func(s *[6]treeImageRecordLaw) { s[3].consulted.dbi = meta })},
		{"kind 4 nonzero row 0", 0, mut(func(s *[6]treeImageRecordLaw) { s[0].rows[0].afterKind = treeImageAfterLiteral })},
		{"kind 4 row 0 refDBI", 0, mut(func(s *[6]treeImageRecordLaw) { s[0].rows[0].refDBI = meta })},
		{"kind 4 row 1 refDBI", 0, mut(func(s *[6]treeImageRecordLaw) { s[0].rows[1].refDBI = meta })},
		{"kind 4 row 2 refDBI", 0, mut(func(s *[6]treeImageRecordLaw) { s[0].rows[2].refDBI = meta })},
		{"kind 4 row 3 refDBI", 0, mut(func(s *[6]treeImageRecordLaw) { s[0].rows[3].refDBI = meta })},
		{"kind 1 empty slice row 2 key", 3, mut(func(s *[6]treeImageRecordLaw) { s[3].rows[2].key = []byte{} })},
		{"kind 1 empty slice row 2 literal", 3, mut(func(s *[6]treeImageRecordLaw) { s[3].rows[2].literal = []byte{} })},
		{"kind 1 empty slice row 2 refKey", 3, mut(func(s *[6]treeImageRecordLaw) { s[3].rows[2].refKey = []byte{} })},
		{"kind 1 empty slice consulted key", 3, mut(func(s *[6]treeImageRecordLaw) { s[3].consulted.key = []byte{} })},
		{"kind 4 empty slice row 0 key", 0, mut(func(s *[6]treeImageRecordLaw) { s[0].rows[0].key = []byte{} })},
		{"kind 1 refDBI set", 3, mut(func(s *[6]treeImageRecordLaw) { s[3].rows[0].refDBI = meta })},
		{"kind 1 row 1 refDBI set", 3, mut(func(s *[6]treeImageRecordLaw) { s[3].rows[1].refDBI = meta })},
		{"kind 1 refKey set", 3, mut(func(s *[6]treeImageRecordLaw) { s[3].rows[0].refKey = []byte{1} })},
		{"kind 1 refKey non-nil empty", 3, mut(func(s *[6]treeImageRecordLaw) { s[3].rows[1].refKey = []byte{} })},
		{"kind 1 beforePresent true", 3, mut(func(s *[6]treeImageRecordLaw) { s[3].rows[0].beforePresent = true })},
		{"kind 1 row 1 beforePresent true", 3, mut(func(s *[6]treeImageRecordLaw) { s[3].rows[1].beforePresent = true })},
		{"kind 1 afterAbsent", 3, mut(func(s *[6]treeImageRecordLaw) { s[3].rows[0].afterKind = 1 })},
		{"kind 1 afterOldValueRef", 3, mut(func(s *[6]treeImageRecordLaw) { s[3].rows[1].afterKind = 3 })},
		{"kind 1 rank 1 utxo", 3, mut(func(s *[6]treeImageRecordLaw) { s[3].rows[0].dbi = utxo })},
		{"kind 4 rank 1 utxo", 0, mut(func(s *[6]treeImageRecordLaw) { s[0].consulted.dbi = utxo })},
		{"kind 4 meta 0x02", 0, mut(func(s *[6]treeImageRecordLaw) { s[0].consulted.key = []byte{2} })},
		{"kind 4 meta 0x04", 2, mut(func(s *[6]treeImageRecordLaw) { s[2].consulted.key = []byte{4} })},
		{"kind 4 two byte key 0x00 0x00", 0, mut(func(s *[6]treeImageRecordLaw) { s[0].consulted.key = []byte{0x00, 0x00} })},
		{"kind 4 two byte key 0x03 0x00", 2, mut(func(s *[6]treeImageRecordLaw) { s[2].consulted.key = []byte{0x03, 0x00} })},
		{"kind 4 empty key", 0, mut(func(s *[6]treeImageRecordLaw) { s[0].consulted.key = []byte{} })},
		{"kind 1 meta 0x12 evidence", 3, mut(func(s *[6]treeImageRecordLaw) {
			s[3].rows[0].key, s[3].rows[0].literal, s[3].rows[1].key, s[3].rows[1].literal = evKey, ev, evKey, ev
		})},
		{"counter gen 5", 3, mut(func(s *[6]treeImageRecordLaw) {
			s[3].rows[0].key, s[3].rows[1].key = tiMetaKey9(0x10, 5), tiMetaKey9(0x10, 6)
		})},
		{"binding gen 3", 5, mut(func(s *[6]treeImageRecordLaw) {
			s[5].rows[0].key, s[5].rows[1].key = tiMetaKey9(0x11, 3), tiMetaKey9(0x11, 4)
		})},
		{"counter lag mismatch 1 and 4", 3, mut(func(s *[6]treeImageRecordLaw) { s[3].rows[1].key = tiMetaKey9(0x10, 4) })},
		{"counter swapped 2 and 1", 3, mut(func(s *[6]treeImageRecordLaw) {
			s[3].rows[0].key, s[3].rows[1].key = tiMetaKey9(0x10, 2), tiMetaKey9(0x10, 1)
		})},
		{"counter lag nonzero literal", 3, mut(func(s *[6]treeImageRecordLaw) { s[3].rows[1].literal = c1 })},
		{"counter both nonzero literal", 3, mut(func(s *[6]treeImageRecordLaw) { s[3].rows[0].literal, s[3].rows[1].literal = c1, c1 })},
		{"binding foreign database", 5, mut(func(s *[6]treeImageRecordLaw) {
			s[5].rows[0].literal, s[5].rows[1].literal = foreignB, bytes.Clone(foreignB)
		})},
		{"binding applied endpoint", 5, mut(func(s *[6]treeImageRecordLaw) {
			s[5].rows[0].literal, s[5].rows[1].literal = applied, bytes.Clone(applied)
		})},
		{"binding imported assurance", 5, mut(func(s *[6]treeImageRecordLaw) {
			s[5].rows[0].literal, s[5].rows[1].literal = imported, bytes.Clone(imported)
		})},
		{"binding undecodable bytes", 5, mut(func(s *[6]treeImageRecordLaw) { s[5].rows[0].literal, s[5].rows[1].literal = badB, bytes.Clone(badB) })},
		{"strict order duplicate 0x00", 1, mut(func(s *[6]treeImageRecordLaw) { s[1].consulted.key = []byte{0} })},
		{"strict order counters 3/4 before 1/2", 4, mut(func(s *[6]treeImageRecordLaw) { s[3], s[4] = s[4], s[3] })},
		{"wrong meta dbi flags", 0, mut(func(s *[6]treeImageRecordLaw) { s[0].consulted.dbi.Flags = 1 })},
	}
}

type tiCompletenessRow struct {
	name    string
	records []treeImageRecordLaw
}

func tiCompletenessRows(t *testing.T, dbID [32]byte) []tiCompletenessRow {
	t.Helper()
	base := tiLawStream(t, dbID, [32]byte{1}, [32]byte{2})
	rows := []tiCompletenessRow{{name: "zero records"}}
	names := [6]string{"omit 0x00", "omit 0x01", "omit 0x03", "omit counters 1/2", "omit counters 3/4", "omit bindings 1/2"}
	for skip := range 6 {
		var partial []treeImageRecordLaw
		for i := range 6 {
			if i != skip {
				partial = append(partial, base[i])
			}
		}
		rows = append(rows, tiCompletenessRow{name: names[skip], records: partial})
	}
	return rows
}

func tiRunLawRecords(t *testing.T, dbID [32]byte, limit uint64, records []treeImageRecordLaw, failIdx int, wantAdmitErr, wantFinishErr error) {
	t.Helper()
	stream := treeImageStreamLaw{databaseID: dbID, origin: treeImageOriginV1{[32]byte{1}, [32]byte{2}}, limit: limit}
	for i, rec := range records {
		err := stream.admitRecord(rec)
		if (failIdx < 0 || i < failIdx) && err != nil {
			t.Fatalf("record %d unexpected error: %v", i, err)
		}
		if i == failIdx {
			if !errors.Is(err, wantAdmitErr) {
				t.Fatalf("record %d error %v, want %v", i, err, wantAdmitErr)
			}
			return
		}
	}
	if failIdx >= 0 {
		t.Fatalf("stream passed through index %d", failIdx)
	}
	if err := stream.finish(); !errors.Is(err, wantFinishErr) {
		t.Fatalf("finish error %v, want %v", err, wantFinishErr)
	}
}

func TestTreeImageLawV1(t *testing.T) {
	dbID := [32]byte{7}
	t.Run("valid envelope and stream", func(t *testing.T) {
		variants := []struct {
			name string
			raw  []byte
		}{
			{"pruned nil intent", tiFirstInstallAuthority(t, nil)},
			{"archive with intent", tiFirstInstallAuthority(t, func(a *TreeAuthorityV1) {
				a.Authority.ActiveProfile, a.Authority.Replay.TargetProfile = StorageProfileArchiveV1, StorageProfilePrunedV1
				a.SourceIntent = &TreeSourceIntentV1{Kind: TreeSourceIntentImageV1, Payload: []byte{9}}
			})},
			{"max metadata bytes", tiMaxSizedFirstInstallAuthority(t)},
		}
		recs := tiLawStream(t, dbID, [32]byte{1}, [32]byte{2})
		for _, v := range variants {
			t.Run(v.name, func(t *testing.T) {
				if decoded, err := DecodeTreeAuthorityV1(v.raw); err != nil || !treeImageAdmitEnvelopeV1(decoded) {
					t.Fatalf("envelope decode=%v admitted=%v", err, treeImageAdmitEnvelopeV1(decoded))
				}
				tiRunLawRecords(t, dbID, 6, recs[:], -1, nil, nil)
			})
		}
	})
	t.Run("envelope refusal", func(t *testing.T) {
		if treeImageAdmitEnvelopeV1(TreeAuthorityV1{}) {
			t.Fatal("zero Authority admitted")
		}
		for _, row := range tiEnvelopeRejectionRows(t) {
			t.Run(row.name, func(t *testing.T) {
				if decoded, err := DecodeTreeAuthorityV1(row.raw); err != nil || treeImageAdmitEnvelopeV1(decoded) {
					t.Fatalf("decode=%v admitted=%v", err, treeImageAdmitEnvelopeV1(decoded))
				}
			})
		}
	})
	t.Run("record rejection", func(t *testing.T) {
		if !treeImageLeadOrdered(0, []byte{1}, 1, []byte{0}) || treeImageLeadOrdered(1, []byte{0}, 0, []byte{1}) {
			t.Fatal("rank ordering mismatch")
		}
		for _, row := range tiRecordRejectionRows(t, dbID) {
			t.Run(row.name, func(t *testing.T) { tiRunLawRecords(t, dbID, 6, row.records, row.failIdx, errTreeImageInvalid, nil) })
		}
	})
	t.Run("completeness", func(t *testing.T) {
		for _, row := range tiCompletenessRows(t, dbID) {
			t.Run(row.name, func(t *testing.T) { tiRunLawRecords(t, dbID, 6, row.records, -1, nil, errTreeImageInvalid) })
		}
	})
	t.Run("record limit", func(t *testing.T) {
		base := tiLawStream(t, dbID, [32]byte{1}, [32]byte{2})
		tiRunLawRecords(t, dbID, 5, base[:], 5, errTreeImageBound, nil)
		bad := base[0]
		bad.kind = 0
		tiRunLawRecords(t, dbID, 0, base[:1], 0, errTreeImageBound, nil)
		tiRunLawRecords(t, dbID, 6, append(append([]treeImageRecordLaw(nil), base[:]...), bad), 6, errTreeImageBound, nil)
		incomplete := treeImageStreamLaw{databaseID: dbID, origin: treeImageOriginV1{[32]byte{1}, [32]byte{2}}, limit: 6}
		if err := incomplete.admitRecord(bad); !errors.Is(err, errTreeImageInvalid) {
			t.Fatalf("first refusal %v", err)
		}
		for i := 1; i < len(base); i++ {
			if err := incomplete.admitRecord(base[i]); err != nil {
				t.Fatalf("remaining record %d unexpected error: %v", i, err)
			}
		}
		if err := incomplete.finish(); !errors.Is(err, errTreeImageInvalid) {
			t.Fatalf("finish after omitted first record %v", err)
		}
	})
}

// Descriptor-side zero never makes an emitted binding a wildcard. A split
// descriptor is now refused earlier by public qualification; isolate the law here.
func TestTreeImageZeroOriginLawV1(t *testing.T) {
	id := [32]byte{7}
	chain, genesis := [32]byte{1}, [32]byte{2}
	records := tiLawStream(t, id, chain, genesis)
	for _, field := range []string{"chain", "genesis"} {
		t.Run(field, func(t *testing.T) {
			o := treeImageOriginV1{chain, genesis}
			if field == "chain" {
				o.chain = [32]byte{}
			} else {
				o.genesis = [32]byte{}
			}
			law := treeImageStreamLaw{databaseID: id, origin: o, limit: 6}
			for _, r := range records[:5] {
				if err := law.admitRecord(r); err != nil {
					t.Fatal(err)
				}
			}
			if err := law.admitRecord(records[5]); !errors.Is(err, errTreeImageInvalid) {
				t.Fatalf("both foreign, descriptor zero: %v", err)
			}
		})
	}
}
