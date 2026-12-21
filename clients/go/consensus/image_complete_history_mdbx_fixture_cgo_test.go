//go:build rubin_mdbx_fixture && cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"math"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

func fixtureHeightKey(t *testing.T, gen, h uint64) []byte {
	t.Helper()
	k, err := mdbx.HeightKey(gen, h)
	logicalMDBXAssert(t, err == nil, "encode height key: %v", err)
	return k
}

func fixtureOwnerKey(t *testing.T, gen uint64, hash [32]byte) []byte {
	t.Helper()
	k, err := mdbx.CanonicalOwnerKey(gen, hash)
	logicalMDBXAssert(t, err == nil, "encode owner key: %v", err)
	return k
}

func assertInspectArchiveBodyRowOrder(t *testing.T) {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "image_complete_history_mdbx_cgo.go", nil, 0)
	logicalMDBXAssert(t, err == nil, "parse history source: %v", err)
	var fn *ast.FuncDecl
	for _, decl := range file.Decls {
		if d, ok := decl.(*ast.FuncDecl); ok && d.Name.Name == "inspectArchiveBodyRow" {
			fn = d
		}
	}
	logicalMDBXAssert(t, fn != nil && fn.Body != nil, "missing inspectArchiveBodyRow declaration")
	var bodyBuf strings.Builder
	logicalMDBXAssert(t, format.Node(&bodyBuf, fset, fn.Body) == nil, "format inspectArchiveBodyRow")
	body := bodyBuf.String()
	logicalMDBXAssert(t, strings.Count(body, "make(") == 1, "unexpected make call count in inspectArchiveBodyRow")
	parts := []string{
		"!row.Present()",
		"bodyLen := row.Length()",
		"bodyLen < mdbx.Initial148HeaderBytes || bodyLen > mdbx.Initial148MaxBlockBytes",
		"s.liveDebit(",
		"make([]byte, bodyLen)",
		"s.readArchiveBodyWindows(",
	}
	pos := -1
	for _, part := range parts {
		next := strings.Index(body, part)
		logicalMDBXAssert(t, next > pos && strings.Count(body, part) == 1, "inspectArchiveBodyRow order drifted at %q", part)
		pos = next
	}
	widthIdx, makeIdx := -1, -1
	for i, stmt := range fn.Body.List {
		var sb strings.Builder
		logicalMDBXAssert(t, format.Node(&sb, fset, stmt) == nil, "format statement %d", i)
		text := sb.String()
		if strings.Contains(text, "bodyLen < mdbx.Initial148HeaderBytes || bodyLen > mdbx.Initial148MaxBlockBytes") {
			if ifStmt, ok := stmt.(*ast.IfStmt); ok && len(ifStmt.Body.List) == 1 {
				if _, isRet := ifStmt.Body.List[0].(*ast.ReturnStmt); isRet {
					widthIdx = i
				}
			}
		}
		if strings.Contains(text, "make([]byte, bodyLen)") {
			makeIdx = i
		}
	}
	logicalMDBXAssert(t, widthIdx >= 0 && makeIdx > widthIdx, "body width return guard must precede allocation: width=%d make=%d", widthIdx, makeIdx)
}

func fixtureAssertEngineErrPtr(t *testing.T, uErr, hErr error) *mdbx.EngineError {
	t.Helper()
	uEE, uOK := any(uErr).(*mdbx.EngineError)
	hEE, hOK := any(hErr).(*mdbx.EngineError)
	logicalMDBXAssert(t, uOK && hOK && uEE != nil && uEE == hEE, "EngineError pointer mismatch: uErr=%T(%v) hErr=%T(%v)", uErr, uErr, hErr, hErr)
	return uEE
}

func fixtureAssertConsumedStore(t *testing.T, w *historyTestWorld, wantErr error) {
	t.Helper()
	entered := false
	opErr := w.owner.WithOperation(mdbx.LaneOperation, func(acc *mdbx.OperationAccount) error {
		tr, st, idx, uErr := w.store.UpdateImageV1(acc, func(*mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
			entered = true
			return mdbx.TreeImagePublicationV1{}, errHistoryTestStop
		})
		logicalMDBXAssert(t, !entered && tr == mdbx.CommitTruthOld && st == mdbx.UpdateStagePrewrite && idx == -1 && any(uErr) == any(wantErr), "consumed store follow-up: entered=%v %v %v %d got=%v want=%v", entered, tr, st, idx, uErr, wantErr)
		return nil
	})
	logicalMDBXAssert(t, opErr == nil, "consumed store op: %v", opErr)
}

func (w *historyTestWorld) runWithProbe(
	t *testing.T, scenario mdbx.SelectedDamageScenario, rank uint8, key []byte,
	grant *ImageCompleteHistoryGrantV1, mutate func(*ImageCompletePlanInputV1),
) (historyRunResult, mdbx.SelectedDamageEvidence) {
	t.Helper()
	var res historyRunResult
	var ev mdbx.SelectedDamageEvidence
	var hErr error
	src := newHistoryTestSource(201, w.hpath.facts)
	opErr := w.owner.WithOperation(mdbx.LaneOperation, func(acc *mdbx.OperationAccount) error {
		ev, hErr = mdbx.FixtureSelectedDamage(w.store, w.owner, scenario, rank, key, func() {
			res.truth, res.stage, res.idx, res.uErr = w.store.UpdateImageV1(acc, func(r *mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
				in := w.planInput(r, acc, uint64(201), src, grant, historyOneRowLimits())
				if mutate != nil {
					mutate(&in)
				}
				res.reader, res.account = r, acc
				res.cov, res.fail, res.err = in.CheckHistoryMDBX(context.Background())
				if res.err != nil {
					return mdbx.TreeImagePublicationV1{}, res.err
				}
				return mdbx.TreeImagePublicationV1{}, errHistoryTestStop
			})
		})
		return nil
	})
	logicalMDBXAssert(t, opErr == nil && hErr == nil, "probe wrapper op=%v hook=%v", opErr, hErr)
	logicalMDBXAssert(t, res.truth == mdbx.CommitTruthOld && res.stage == mdbx.UpdateStagePrewrite && res.idx == -1, "probe tuple: %v %v %d err=%v", res.truth, res.stage, res.idx, res.uErr)
	logicalMDBXAssert(t, ev.BeginWrite == 0 && ev.Commits == 0 && ev.Deletes == 0, "unexpected write evidence: %+v", ev)
	if res.err == nil {
		logicalMDBXAssert(t, res.fail == nil && res.cov.IsValid() && any(res.uErr) == any(errHistoryTestStop), "probe success invariant: fail=%+v valid=%v uErr=%v", res.fail, res.cov.IsValid(), res.uErr)
	} else {
		logicalMDBXAssert(t, res.fail != nil && !res.cov.IsValid() && any(res.uErr) == any(res.err), "probe failure invariant: fail=%+v valid=%v uErr=%v err=%v", res.fail, res.cov.IsValid(), res.uErr, res.err)
	}
	return res, ev
}

func fixtureAltCfgBytes(t *testing.T) []byte {
	t.Helper()
	altCfg := historyDefaultConfig()
	altCfg.MaxReaders = 493
	raw, err := altCfg.Encode()
	logicalMDBXAssert(t, err == nil, "encode alt cfg: %v", err)
	return raw
}

func fixtureReadTreeAuth(t *testing.T, w *historyTestWorld) mdbx.TreeAuthorityV1 {
	t.Helper()
	var tree mdbx.TreeAuthorityV1
	err := w.store.View(func(r *mdbx.Reader) error {
		var ok bool
		var rErr error
		tree, ok, rErr = r.ReadTreeAuthorityV1()
		logicalMDBXAssert(t, rErr == nil && ok, "read tree auth: %v %v", ok, rErr)
		return nil
	})
	logicalMDBXAssert(t, err == nil, "view tree auth: %v", err)
	return tree
}

func TestImageCompleteHistoryMDBXFixtureDamage(t *testing.T) {
	t.Run("controls_0x00_0x01_0x03_and_dual_fault", func(t *testing.T) {
		altCfgBytes := fixtureAltCfgBytes(t)
		altDB := testHashByte(0xee)

		// Wrong 0x00, 0x01, 0x03 values separately with exact read-order count on rank 0.
		for _, tc := range []struct {
			name      string
			key       byte
			val       []byte
			field     ImageCompleteHistoryFieldV1
			wantGets0 uint64
		}{
			{"wrong_schema_0x00", 0x00, []byte{0, 0, 0, 2}, ImageCompleteHistoryFieldSchemaVersionV1, 1},
			{"wrong_config_0x01", 0x01, altCfgBytes, ImageCompleteHistoryFieldOpeningConfigV1, 2},
			{"wrong_dbid_0x03", 0x03, altDB[:], ImageCompleteHistoryFieldDatabaseIDV1, 3},
		} {
			w := cloneHistoryArchiveWorld(t, 720)
			logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.store, 0, []byte{tc.key}, tc.val) == nil, "seed %s", tc.name)
			before := w.captureOld(t)
			res, ev := w.runWithProbe(t, mdbx.SelectedDamageProbeOnly, 0, nil, newHistoryTestGrant(historyGenerousBudget()), nil)
			logicalMDBXAssert(t, !res.cov.IsValid() && res.fail != nil && res.fail.Kind == ImageCompleteHistoryFailureControlDamageV1 && res.fail.Disposition == ImageCompleteHistoryDispositionIntegrityV1 && res.fail.Localization == ImageCompleteHistoryLocalizationNonLocalizableV1 && res.fail.Field == tc.field && bytes.Equal(res.fail.Key, []byte{tc.key}) && ev.OldGets[0] == tc.wantGets0 && ev.OldGets[2] == 0, "%s: fail=%+v ev=%+v", tc.name, res.fail, ev)
			w.assertUnchangedOld(t, before)
		}

		// Missing 0x00, 0x01, 0x03, 0x02 separately in exact lookup order.
		for i, key := range []byte{0x00, 0x01, 0x03, 0x02} {
			w := cloneHistoryArchiveWorld(t, 720)
			logicalMDBXAssert(t, mdbx.FixtureStartupDeleteRow(w.store, 0, []byte{key}) == nil, "delete key %x", key)
			res, ev := w.runWithProbe(t, mdbx.SelectedDamageProbeOnly, 0, nil, newHistoryTestGrant(historyGenerousBudget()), nil)
			logicalMDBXAssert(t, !res.cov.IsValid() && res.fail != nil && res.fail.Kind == ImageCompleteHistoryFailureControlDamageV1 && res.fail.Field == ImageCompleteHistoryFieldMissingRowV1 && bytes.Equal(res.fail.Key, []byte{key}) && ev.OldGets[0] == uint64(i+1) && ev.OldGets[2] == 0, "missing %x: fail=%+v ev=%+v", key, res.fail, ev)
		}

		// Malformed 0x02 bytes.
		wBad2 := cloneHistoryArchiveWorld(t, 720)
		logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(wBad2.store, 0, []byte{0x02}, []byte{0xff, 0x01}) == nil, "seed bad 0x02")
		gBad2 := newHistoryTestGrant(historyGenerousBudget())
		resBad2, evBad2 := wBad2.runWithProbe(t, mdbx.SelectedDamageProbeOnly, 0, nil, gBad2, nil)
		logicalMDBXAssert(t, !resBad2.cov.IsValid() && resBad2.fail != nil && resBad2.fail.Kind == ImageCompleteHistoryFailureControlDamageV1 && resBad2.fail.Field == ImageCompleteHistoryFieldAuthorityV1 && bytes.Equal(resBad2.fail.Key, []byte{0x02}) && evBad2.OldGets[0] == 4 && evBad2.OldGets[2] == 0 && gBad2.Spent().HashBytes == 38, "bad 0x02: fail=%+v ev=%+v spent=%+v", resBad2.fail, evBad2, gBad2.Spent())

		// Dual fault: wrong 0x01 config plus missing CURRENT rank-2 genesis still stops at 0x01.
		wDual2 := cloneHistoryArchiveWorld(t, 720)
		logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(wDual2.store, 0, []byte{0x01}, altCfgBytes) == nil, "seed dual2 0x01")
		hk0 := fixtureHeightKey(t, wDual2.dest.TargetCurrentID, 0)
		logicalMDBXAssert(t, mdbx.FixtureStartupDeleteRow(wDual2.store, 2, hk0) == nil, "del dual2 rank2")
		resD2, evD2 := wDual2.runWithProbe(t, mdbx.SelectedDamageProbeOnly, 0, nil, newHistoryTestGrant(historyGenerousBudget()), nil)
		logicalMDBXAssert(t, !resD2.cov.IsValid() && resD2.fail != nil && resD2.fail.Kind == ImageCompleteHistoryFailureControlDamageV1 && resD2.fail.Field == ImageCompleteHistoryFieldOpeningConfigV1 && bytes.Equal(resD2.fail.Key, []byte{0x01}) && evD2.OldGets[0] == 2 && evD2.OldGets[2] == 0, "dual 0x01+rank2: fail=%+v ev=%+v", resD2.fail, evD2)

		// Stored 0x02 checkpoint DB ID contradicting 0x03 while ExpectedOriginal matches 0x02.
		wDB2 := cloneHistoryArchiveWorld(t, 720)
		treeDB2 := fixtureReadTreeAuth(t, wDB2)
		cpDB2 := wDB2.cp
		cpDB2.OriginalSourceIntent.DatabaseID = altDB
		cpDB2.Destination.DatabaseID = altDB
		rawDB2, eErr := EncodeImageAuthorityEnvelopeV1(treeDB2, cpDB2, true)
		logicalMDBXAssert(t, eErr == nil && mdbx.FixtureSeedRawRow(wDB2.store, 0, []byte{0x02}, rawDB2) == nil, "seed db2: %v", eErr)
		resDB2, evDB2 := wDB2.runWithProbe(t, mdbx.SelectedDamageProbeOnly, 0, nil, newHistoryTestGrant(historyGenerousBudget()), func(in *ImageCompletePlanInputV1) {
			in.ExpectedOriginal.Intent.DatabaseID = altDB
			in.ExpectedOriginal.Destination.DatabaseID = altDB
		})
		logicalMDBXAssert(t, !resDB2.cov.IsValid() && resDB2.fail != nil && resDB2.fail.Kind == ImageCompleteHistoryFailureControlDamageV1 && resDB2.fail.Field == ImageCompleteHistoryFieldDatabaseIDV1 && bytes.Equal(resDB2.fail.Key, []byte{0x02}) && evDB2.OldGets[0] == 4 && evDB2.OldGets[2] == 0, "0x02 db mismatch: fail=%+v ev=%+v", resDB2.fail, evDB2)

		// COMPLETE checkpoint at 0x02 -> AlreadyComplete / RecoveryArtifact.
		wComp := cloneHistoryArchiveWorld(t, 721)
		treeComp := fixtureReadTreeAuth(t, wComp)
		cpComp := wComp.cp
		cpComp.Status = mdbx.TreeProgressCompleteV1
		cpComp.TailCursor = &ImageTailCursorV1{Height: cpComp.OriginalSourceIntent.Base.Height, BlockHash: cpComp.OriginalSourceIntent.Base.BlockHash}
		rawComp, cErr := EncodeImageAuthorityEnvelopeV1(treeComp, cpComp, true)
		logicalMDBXAssert(t, cErr == nil && mdbx.FixtureSeedRawRow(wComp.store, 0, []byte{0x02}, rawComp) == nil, "seed complete: %v", cErr)
		resComp, evComp := wComp.runWithProbe(t, mdbx.SelectedDamageProbeOnly, 0, nil, newHistoryTestGrant(historyGenerousBudget()), nil)
		logicalMDBXAssert(t, !resComp.cov.IsValid() && resComp.fail != nil && resComp.fail.Kind == ImageCompleteHistoryFailureLawV1 && resComp.fail.Disposition == ImageCompleteHistoryDispositionRecoveryArtifactV1 && resComp.fail.LawErr != nil && resComp.fail.LawErr.Kind == ImageCompleteFailureAlreadyCompleteV1 && evComp.OldGets[0] == 4 && evComp.OldGets[2] == 0, "already complete: fail=%+v ev=%+v", resComp.fail, evComp)
	})

	t.Run("dual_fault_0x01_and_0x10", func(t *testing.T) {
		w := cloneHistoryArchiveWorld(t, 720)
		logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.store, 0, []byte{0x01}, fixtureAltCfgBytes(t)) == nil, "seed dual 0x01")
		bad10 := make([]byte, 16)
		bad10[15] = 0x7f
		logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.store, 0, btMeta(0x10, w.dest.TargetCurrentID), bad10) == nil, "seed dual 0x10")
		res, ev := w.runWithProbe(t, mdbx.SelectedDamageProbeOnly, 0, nil, newHistoryTestGrant(historyGenerousBudget()), nil)
		logicalMDBXAssert(t, !res.cov.IsValid() && res.fail != nil && res.fail.Kind == ImageCompleteHistoryFailureControlDamageV1 && res.fail.Field == ImageCompleteHistoryFieldOpeningConfigV1 && bytes.Equal(res.fail.Key, []byte{0x01}) && ev.OldGets[0] == 2 && ev.OldGets[2] == 0, "dual 0x01+0x10: fail=%+v ev=%+v", res.fail, ev)
	})

	t.Run("native_engine_integrity_disposition", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			q       uint64
			rank    uint8
			wantOp  string
			seedRow func(*historyTestWorld) []byte
		}{
			{"invalid_width_0x00_3_bytes", 720, 0, "get", func(w *historyTestWorld) []byte {
				k := []byte{0x00}
				logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.store, 0, k, []byte{0, 0, 3}) == nil, "seed 3-byte 0x00")
				return k
			}},
			{"invalid_width_rank3_147_bytes", 721, 3, "get", func(w *historyTestWorld) []byte {
				k := bytes.Clone(w.hpath.facts[0].Hash[:])
				logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.store, 3, k, w.hpath.facts[0].RawHeader[:147]) == nil, "seed 147-byte rank3")
				return k
			}},
			{"invalid_width_rank2_prefix_page_103_bytes", 720, 2, "prefix-page", func(w *historyTestWorld) []byte {
				k := fixtureHeightKey(t, w.dest.TargetCurrentID, 720)
				logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.store, 2, k, make([]byte, 103)) == nil, "seed 103-byte rank2 h720")
				return binary.BigEndian.AppendUint64(nil, w.dest.TargetCurrentID)
			}},
		} {
			w := cloneHistoryArchiveWorld(t, tc.q)
			wantKey := tc.seedRow(w)
			res, _ := w.runWithProbe(t, mdbx.SelectedDamageProbeOnly, 0, nil, newHistoryTestGrant(historyGenerousBudget()), nil)
			ee := fixtureAssertEngineErrPtr(t, res.uErr, res.err)
			logicalMDBXAssert(t, !res.cov.IsValid() && res.fail != nil && res.fail.Kind == ImageCompleteHistoryFailureNativeReadV1 && res.fail.Disposition == ImageCompleteHistoryDispositionIntegrityV1 && res.fail.Localization == ImageCompleteHistoryLocalizationNonLocalizableV1 && res.fail.Rank == tc.rank && bytes.Equal(res.fail.Key, wantKey) && ee.Class == mdbx.EngineIntegrity && ee.Operation == tc.wantOp, "%s: fail=%+v ee=%+v", tc.name, res.fail, ee)
			fixtureAssertConsumedStore(t, w, ee)
		}
	})

	t.Run("authority_0x02_archive_q_absent_and_722", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			edit func([]byte) []byte
		}{
			{"archive_q_absent", func(p []byte) []byte { return bytes.Clone(p[:len(p)-8]) }},
			{"archive_q_722", func(p []byte) []byte {
				out := bytes.Clone(p)
				binary.BigEndian.PutUint64(out[len(out)-8:], 722)
				return out
			}},
		} {
			w := cloneHistoryArchiveWorld(t, 720)
			tree := fixtureReadTreeAuth(t, w)
			tree.Progress.Payload = tc.edit(tree.Progress.Payload)
			raw, err := tree.Encode()
			logicalMDBXAssert(t, err == nil && mdbx.FixtureSeedRawRow(w.store, 0, []byte{0x02}, raw) == nil, "seed %s: %v", tc.name, err)
			res, ev := w.runWithProbe(t, mdbx.SelectedDamageProbeOnly, 0, nil, newHistoryTestGrant(historyGenerousBudget()), nil)
			var lawErr *ImageCompleteErrorV1
			logicalMDBXAssert(t, !res.cov.IsValid() && res.fail != nil && res.fail.Kind == ImageCompleteHistoryFailureLawV1 && res.fail.Disposition == ImageCompleteHistoryDispositionIntegrityV1 && res.fail.Localization == ImageCompleteHistoryLocalizationNonLocalizableV1 && errors.As(res.err, &lawErr) && lawErr.Kind == ImageCompleteFailureInvalidStoredV1 && lawErr.Source == ImageCompleteSourceStoredCheckpointV1 && lawErr.Field == ImageCompleteFieldCheckpointV1 && ev.OldGets[2] == 0, "%s: fail=%+v law=%+v ev=%+v", tc.name, res.fail, lawErr, ev)
		}
	})

	t.Run("priority_release_pin_logical_bytes_and_surplus_rows", func(t *testing.T) {
		// ReleasePinDigest conflict with missing CURRENT h=0 stops at 0x02 with zero rank 2 Gets.
		wRel := cloneHistoryArchiveWorld(t, 720)
		hk0 := fixtureHeightKey(t, wRel.dest.TargetCurrentID, 0)
		logicalMDBXAssert(t, mdbx.FixtureStartupDeleteRow(wRel.store, 2, hk0) == nil, "del rel h0")
		resRel, evRel := wRel.runWithProbe(t, mdbx.SelectedDamageProbeOnly, 0, nil, newHistoryTestGrant(historyGenerousBudget()), func(in *ImageCompletePlanInputV1) {
			in.ExpectedOriginal.Intent.Context.ReleasePinDigest = testHashByte(0x99)
		})
		var eRel *ImageCompleteErrorV1
		logicalMDBXAssert(t, !resRel.cov.IsValid() && errors.As(resRel.err, &eRel) && eRel.Kind == ImageCompleteFailureContradictionV1 && eRel.Source == ImageCompleteSourceExpectedFactsV1 && eRel.Field == ImageCompleteFieldReleasePinDigestV1 && eRel.Role == 0 && eRel.Cause == nil && evRel.OldGets[2] == 0, "release conflict: %+v ev=%+v", eRel, evRel)

		// Stored LogicalBytes 533 vs independent summary 534 with missing CURRENT h=0 stops at 0x02 before rank 2.
		wLB := cloneHistoryArchiveWorld(t, 720)
		logicalMDBXAssert(t, mdbx.FixtureStartupDeleteRow(wLB.store, 2, hk0) == nil, "del lb h0")
		treeLB := fixtureReadTreeAuth(t, wLB)
		cpLB := wLB.cp
		cpLB.LogicalBytes = 533
		rawLB, eLB := EncodeImageAuthorityEnvelopeV1(treeLB, cpLB, true)
		logicalMDBXAssert(t, eLB == nil && mdbx.FixtureSeedRawRow(wLB.store, 0, []byte{0x02}, rawLB) == nil, "seed lb 533: %v", eLB)
		resLB, evLB := wLB.runWithProbe(t, mdbx.SelectedDamageProbeOnly, 0, nil, newHistoryTestGrant(historyGenerousBudget()), nil)
		var lawLB *ImageCompleteErrorV1
		logicalMDBXAssert(t, !resLB.cov.IsValid() && resLB.fail != nil && resLB.fail.Disposition == ImageCompleteHistoryDispositionIntegrityV1 && resLB.fail.Localization == ImageCompleteHistoryLocalizationNonLocalizableV1 && errors.As(resLB.err, &lawLB) && lawLB.Kind == ImageCompleteFailureContradictionV1 && lawLB.Source == ImageCompleteSourceTerminalSummaryV1 && lawLB.Field == ImageCompleteFieldLogicalBytesV1 && lawLB.Role == 0 && lawLB.Cause == nil && evLB.OldGets[2] == 0, "logical bytes priority: %+v %+v ev=%+v", resLB.fail, lawLB, evLB)

		// Surplus generation rows at q=720 fail prefix exhaustion before unfinished-history.
		cv720 := mdbx.ChainValue(wLB.hpath.facts[720].Hash, wLB.hpath.facts[720].Parent, wLB.hpath.facts[720].CumulativeChainwork)
		for _, tc := range []struct {
			name        string
			rank        uint8
			role        ImageSeedRoleV1
			gen         uint64
			seed        func(*historyTestWorld) []byte
			wantHeight  uint64
			wantObsRows uint64
		}{
			{
				"rank2_cur_surplus_720", 2, ImageSeedRoleCurrentV1, 3,
				func(w *historyTestWorld) []byte {
					k := fixtureHeightKey(t, w.dest.TargetCurrentID, 720)
					logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.store, 2, k, cv720) == nil, "seed r2 cur")
					return k
				}, 720, 721,
			},
			{
				"rank2_lag_surplus_720", 2, ImageSeedRoleLagV1, 4,
				func(w *historyTestWorld) []byte {
					k := fixtureHeightKey(t, w.dest.TargetLagID, 720)
					logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.store, 2, k, cv720) == nil, "seed r2 lag")
					return k
				}, 720, 720 + 721,
			},
			{
				// Zero-filled hash sorts first under rank 7 CUR, so rowH >= q catches it on row 0.
				"rank7_cur_surplus_rowH_720", 7, ImageSeedRoleCurrentV1, 3,
				func(w *historyTestWorld) []byte {
					k := fixtureOwnerKey(t, w.dest.TargetCurrentID, [32]byte{})
					logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.store, 7, k, mdbx.CanonicalOwnerValue(720)) == nil, "seed r7 cur")
					return k
				}, 720, 1440 + 1,
			},
			{
				// Zero-filled hash with rowH=0 < q triggers rank-2 cross-check on row 0 for exact surplus localization.
				"rank7_cur_surplus_zero_hash_h0", 7, ImageSeedRoleCurrentV1, 3,
				func(w *historyTestWorld) []byte {
					k := fixtureOwnerKey(t, w.dest.TargetCurrentID, [32]byte{})
					logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.store, 7, k, mdbx.CanonicalOwnerValue(0)) == nil, "seed r7 cur h0")
					return k
				}, 0, 1440 + 1,
			},
			{
				// High hash with rowH=0 < q forces seen >= q to catch the surplus row on the 721st row.
				"rank7_lag_surplus_seen_h0", 7, ImageSeedRoleLagV1, 4,
				func(w *historyTestWorld) []byte {
					k := fixtureOwnerKey(t, w.dest.TargetLagID, testHashByte(0xff))
					logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.store, 7, k, mdbx.CanonicalOwnerValue(0)) == nil, "seed r7 lag")
					return k
				}, 0, 2160 + 721,
			},
		} {
			w := cloneHistoryArchiveWorld(t, 720)
			wantKey := tc.seed(w)
			g := newHistoryTestGrant(historyGenerousBudget())
			res, ev := w.runWithProbe(t, mdbx.SelectedDamageProbeOnly, 0, nil, g, nil)
			logicalMDBXAssert(t, !res.cov.IsValid() && res.fail != nil && res.fail.Kind == ImageCompleteHistoryFailureIndexDamageV1 && res.fail.Disposition == ImageCompleteHistoryDispositionTargetIndexV1 && res.fail.Localization == ImageCompleteHistoryLocalizationTargetIndexCandidateV1 && res.fail.Field == ImageCompleteHistoryFieldSurplusRowV1 && res.fail.Rank == tc.rank && res.fail.Role == tc.role && res.fail.Generation == tc.gen && res.fail.Height == tc.wantHeight && bytes.Equal(res.fail.Key, wantKey) && g.Observed().CompletedRows == tc.wantObsRows && (tc.name != "rank7_lag_surplus_seen_h0" || (g.Spent().PointReads == 4+720*7+1440 && ev.OldGets[2] == 720*2+1440)), "%s: fail=%+v obs=%+v spent=%+v ev=%+v", tc.name, res.fail, g.Observed(), g.Spent(), ev)
		}
	})

	t.Run("missing_cur_rank2_h0_before_unfinished", func(t *testing.T) {
		w := cloneHistoryArchiveWorld(t, 720)
		hkCur0 := fixtureHeightKey(t, w.dest.TargetCurrentID, 0)
		logicalMDBXAssert(t, mdbx.FixtureStartupDeleteRow(w.store, 2, hkCur0) == nil, "del cur rank2 h0")
		before := w.captureOld(t)
		res, ev := w.runWithProbe(t, mdbx.SelectedDamageProbeOnly, 0, nil, newHistoryTestGrant(historyGenerousBudget()), nil)
		logicalMDBXAssert(t, !res.cov.IsValid() && res.fail != nil && res.fail.Kind == ImageCompleteHistoryFailureIndexDamageV1 && res.fail.Disposition == ImageCompleteHistoryDispositionTargetIndexV1 && res.fail.Localization == ImageCompleteHistoryLocalizationTargetIndexCandidateV1 && res.fail.Field == ImageCompleteHistoryFieldMissingRowV1 && res.fail.Rank == 2 && res.fail.Role == ImageSeedRoleCurrentV1 && res.fail.Generation == 3 && res.fail.Height == 0 && bytes.Equal(res.fail.Key, hkCur0) && ev.OldGets[3] == 0, "del cur r2 h0: %+v ev=%+v", res.fail, ev)
		w.assertUnchangedOld(t, before)
	})

	t.Run("wrong_work_cur_rank2_h0", func(t *testing.T) {
		var workFails [2]ImageCompleteHistoryFailureV1
		for i, delRank3 := range []bool{false, true} {
			w := cloneHistoryArchiveWorld(t, 720)
			hkCur0 := fixtureHeightKey(t, w.dest.TargetCurrentID, 0)
			f0, f1 := w.hpath.facts[0], w.hpath.facts[1]
			logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.store, 2, hkCur0, mdbx.ChainValue(f0.Hash, f0.Parent, f1.CumulativeChainwork)) == nil, "seed bad work")
			if delRank3 {
				logicalMDBXAssert(t, mdbx.FixtureStartupDeleteRow(w.store, 3, f0.Hash[:]) == nil, "del rank3")
			}
			res, ev := w.runWithProbe(t, mdbx.SelectedDamageProbeOnly, 0, nil, newHistoryTestGrant(historyGenerousBudget()), nil)
			logicalMDBXAssert(t, !res.cov.IsValid() && res.fail != nil && res.fail.Kind == ImageCompleteHistoryFailureIndexDamageV1 && res.fail.Disposition == ImageCompleteHistoryDispositionTargetIndexV1 && res.fail.Localization == ImageCompleteHistoryLocalizationTargetIndexCandidateV1 && res.fail.Field == ImageCompleteHistoryFieldIndexWorkV1 && res.fail.Rank == 2 && res.fail.Role == ImageSeedRoleCurrentV1 && res.fail.Height == 0 && ev.OldGets[3] == 0, "bad work delRank3=%v: %+v ev=%+v", delRank3, res.fail, ev)
			workFails[i] = *res.fail
		}
		logicalMDBXAssert(t, workFails[0].Kind == workFails[1].Kind && workFails[0].Field == workFails[1].Field && workFails[0].Rank == workFails[1].Rank && workFails[0].Role == workFails[1].Role && bytes.Equal(workFails[0].Key, workFails[1].Key), "bad work cause diverged with rank 3 deletion")
	})

	t.Run("wrong_parent_cur_rank2_h0", func(t *testing.T) {
		w := cloneHistoryArchiveWorld(t, 720)
		hkCur0 := fixtureHeightKey(t, w.dest.TargetCurrentID, 0)
		f0, f1 := w.hpath.facts[0], w.hpath.facts[1]
		logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.store, 2, hkCur0, mdbx.ChainValue(f0.Hash, f1.Hash, f0.CumulativeChainwork)) == nil, "seed bad parent")
		res, ev := w.runWithProbe(t, mdbx.SelectedDamageProbeOnly, 0, nil, newHistoryTestGrant(historyGenerousBudget()), nil)
		logicalMDBXAssert(t, !res.cov.IsValid() && res.fail != nil && res.fail.Kind == ImageCompleteHistoryFailureIndexDamageV1 && res.fail.Disposition == ImageCompleteHistoryDispositionTargetIndexV1 && res.fail.Field == ImageCompleteHistoryFieldIndexParentV1 && res.fail.Rank == 2 && res.fail.Role == ImageSeedRoleCurrentV1 && res.fail.Height == 0 && bytes.Equal(res.fail.Key, hkCur0) && ev.OldGets[3] == 0, "bad parent: %+v ev=%+v", res.fail, ev)
	})

	t.Run("archive_index_and_inverse_damage", func(t *testing.T) {
		// Wrong CURRENT genesis hash and wrong inverse height.
		for _, tc := range []struct {
			name  string
			rank  uint8
			field ImageCompleteHistoryFieldV1
			seed  func(*historyTestWorld) []byte
		}{
			{"bad_hash_cur_r2_h0", 2, ImageCompleteHistoryFieldIndexHashV1, func(w *historyTestWorld) []byte {
				hkCur0 := fixtureHeightKey(t, w.dest.TargetCurrentID, 0)
				f0, f1 := w.hpath.facts[0], w.hpath.facts[1]
				logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.store, 2, hkCur0, mdbx.ChainValue(f1.Hash, f0.Parent, f0.CumulativeChainwork)) == nil, "seed bad hash")
				return hkCur0
			}},
			{"bad_inverse_cur_r7_h0", 7, ImageCompleteHistoryFieldInverseHeightV1, func(w *historyTestWorld) []byte {
				k := fixtureOwnerKey(t, w.dest.TargetCurrentID, w.hpath.facts[0].Hash)
				logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.store, 7, k, mdbx.CanonicalOwnerValue(1)) == nil, "seed bad inv")
				return k
			}},
		} {
			w := cloneHistoryArchiveWorld(t, 720)
			wantKey := tc.seed(w)
			res, ev := w.runWithProbe(t, mdbx.SelectedDamageProbeOnly, 0, nil, newHistoryTestGrant(historyGenerousBudget()), nil)
			logicalMDBXAssert(t, !res.cov.IsValid() && res.fail != nil && res.fail.Kind == ImageCompleteHistoryFailureIndexDamageV1 && res.fail.Disposition == ImageCompleteHistoryDispositionTargetIndexV1 && res.fail.Field == tc.field && res.fail.Rank == tc.rank && res.fail.Role == ImageSeedRoleCurrentV1 && res.fail.Height == 0 && bytes.Equal(res.fail.Key, wantKey) && ev.OldGets[3] == 0, "%s: %+v ev=%+v", tc.name, res.fail, ev)
		}

		// q=721 missing LAG rank 7 inverse, LAG rank 2, and CURRENT rank 7 inverse separately.
		for _, tc := range []struct {
			name string
			rank uint8
			role ImageSeedRoleV1
			gen  uint64
		}{
			{"del_lag_r7_h0", 7, ImageSeedRoleLagV1, 4},
			{"del_lag_r2_h0", 2, ImageSeedRoleLagV1, 4},
			{"del_cur_r7_h0", 7, ImageSeedRoleCurrentV1, 3},
		} {
			w := cloneHistoryArchiveWorld(t, 721)
			var k []byte
			if tc.rank == 2 {
				k = fixtureHeightKey(t, tc.gen, 0)
			} else {
				k = fixtureOwnerKey(t, tc.gen, w.hpath.facts[0].Hash)
			}
			logicalMDBXAssert(t, mdbx.FixtureStartupDeleteRow(w.store, tc.rank, k) == nil, "del %s", tc.name)
			res, ev := w.runWithProbe(t, mdbx.SelectedDamageProbeOnly, 0, nil, newHistoryTestGrant(historyGenerousBudget()), nil)
			logicalMDBXAssert(t, !res.cov.IsValid() && res.fail != nil && res.fail.Kind == ImageCompleteHistoryFailureIndexDamageV1 && res.fail.Field == ImageCompleteHistoryFieldMissingRowV1 && res.fail.Rank == tc.rank && res.fail.Role == tc.role && res.fail.Generation == tc.gen && bytes.Equal(res.fail.Key, k) && ev.OldGets[3] == 0, "%s: %+v", tc.name, res.fail)
		}
	})

	t.Run("altered_rank4_body_commitments", func(t *testing.T) {
		w := cloneHistoryArchiveWorld(t, 721)
		bad := bytes.Clone(w.hpath.bodies[0])
		bad[len(bad)-1] ^= 0x01
		logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.store, 4, w.hpath.facts[0].Hash[:], bad) == nil, "flip r4")
		before := w.captureOld(t)
		res, _ := w.runWithProbe(t, mdbx.SelectedDamageProbeOnly, 0, nil, newHistoryTestGrant(historyGenerousBudget()), nil)
		logicalMDBXAssert(t, !res.cov.IsValid() && res.fail != nil && res.fail.Kind == ImageCompleteHistoryFailureSharedDamageV1 && res.fail.Disposition == ImageCompleteHistoryDispositionIntegrityV1 && res.fail.Localization == ImageCompleteHistoryLocalizationNonLocalizableV1 && res.fail.Field == ImageCompleteHistoryFieldBodyCommitmentsV1 && res.fail.Rank == 4 && res.fail.Height == 0 && bytes.Equal(res.fail.Key, w.hpath.facts[0].Hash[:]), "altered rank4 body: fail=%+v", res.fail)
		w.assertUnchangedOld(t, before)
	})

	t.Run("archive_shared_header_and_body_damage", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			rank  uint8
			field ImageCompleteHistoryFieldV1
			edit  func(*historyTestWorld)
		}{
			{"del_rank3_h0", 3, ImageCompleteHistoryFieldMissingRowV1, func(w *historyTestWorld) {
				logicalMDBXAssert(t, mdbx.FixtureStartupDeleteRow(w.store, 3, w.hpath.facts[0].Hash[:]) == nil, "del r3")
			}},
			{"sub_rank3_h1_at_h0", 3, ImageCompleteHistoryFieldSharedHeaderBytesV1, func(w *historyTestWorld) {
				logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.store, 3, w.hpath.facts[0].Hash[:], w.hpath.facts[1].RawHeader[:]) == nil, "sub r3")
			}},
			{"del_rank4_h0", 4, ImageCompleteHistoryFieldMissingRowV1, func(w *historyTestWorld) {
				logicalMDBXAssert(t, mdbx.FixtureStartupDeleteRow(w.store, 4, w.hpath.facts[0].Hash[:]) == nil, "del r4")
			}},
			{"sub_consistent_h1_body_at_h0", 4, ImageCompleteHistoryFieldBodyHeaderBindingV1, func(w *historyTestWorld) {
				logicalMDBXAssert(t, ValidateInitial148BlockBodyCommitments(w.hpath.bodies[1]) == nil, "h1 body must pass commitments")
				logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.store, 4, w.hpath.facts[0].Hash[:], w.hpath.bodies[1]) == nil, "sub h1 body")
			}},
			{"header_only_148_rank4_h0", 4, ImageCompleteHistoryFieldBodyCommitmentsV1, func(w *historyTestWorld) {
				logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.store, 4, w.hpath.facts[0].Hash[:], w.hpath.facts[0].RawHeader[:]) == nil, "seed 148")
			}},
			{"trailing_byte_299_rank4_h0", 4, ImageCompleteHistoryFieldBodyCommitmentsV1, func(w *historyTestWorld) {
				bad := append(bytes.Clone(w.hpath.bodies[0]), 0x00)
				logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.store, 4, w.hpath.facts[0].Hash[:], bad) == nil, "seed 299")
			}},
		} {
			w := cloneHistoryArchiveWorld(t, 721)
			tc.edit(w)
			before := w.captureOld(t)
			res, _ := w.runWithProbe(t, mdbx.SelectedDamageProbeOnly, 0, nil, newHistoryTestGrant(historyGenerousBudget()), nil)
			logicalMDBXAssert(t, !res.cov.IsValid() && res.fail != nil && res.fail.Kind == ImageCompleteHistoryFailureSharedDamageV1 && res.fail.Disposition == ImageCompleteHistoryDispositionIntegrityV1 && res.fail.Localization == ImageCompleteHistoryLocalizationNonLocalizableV1 && res.fail.Field == tc.field && res.fail.Rank == tc.rank && res.fail.Height == 0 && bytes.Equal(res.fail.Key, w.hpath.facts[0].Hash[:]), "%s: fail=%+v", tc.name, res.fail)
			w.assertUnchangedOld(t, before)
		}

		// Multi-window body (>65536 bytes) executes open plus two ReadAt calls before commitment refusal.
		wMulti := cloneHistoryArchiveWorld(t, 721)
		multiBody := make([]byte, historyBodyWindowBytes+1)
		copy(multiBody, wMulti.hpath.bodies[0])
		logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(wMulti.store, 4, wMulti.hpath.facts[0].Hash[:], multiBody) == nil, "seed multi-window body")
		gMulti := newHistoryTestGrant(historyGenerousBudget())
		resMulti, evMulti := wMulti.runWithProbe(t, mdbx.SelectedDamageProbeOnly, 0, nil, gMulti, nil)
		logicalMDBXAssert(t, !resMulti.cov.IsValid() && resMulti.fail != nil && resMulti.fail.Kind == ImageCompleteHistoryFailureSharedDamageV1 && resMulti.fail.Field == ImageCompleteHistoryFieldBodyCommitmentsV1 && evMulti.OldGets[4] == 3 && gMulti.Spent().BodyVisits == 1 && gMulti.Spent().BodyBytes == historyBodyWindowBytes+1 && gMulti.Spent().PointReads == 4+5+1+2, "multi-window body: fail=%+v ev=%+v spent=%+v", resMulti.fail, evMulti, gMulti.Spent())

		// Valid 65537-byte ARCHIVE body at h=1 (q=2, b=720) exercises window-1 ReadAt on byte [65536] == 0x42.
		wValid := newHistoryTerminalWorld(t, 0x5d, 6, mdbx.StorageProfileArchiveV1, false, false, ImageReplacementNoneV1)
		const multiPayloadLen = int(historyBodyWindowBytes) + 1 - Initial148HeaderBytes - 1 - 105 - 89
		payload := bytes.Repeat([]byte{0x42}, multiPayloadLen)
		tx1 := blockStepsChunk(testHashByte(0x71), 0, payload, sha3_256(payload))
		tx0 := initial148BlockCoinbase(t, tx1)
		txs := [][]byte{tx0, tx1}
		genHdr, hErr := ParseInitial148HeaderBytes(wValid.hpath.facts[0].RawHeader[:])
		logicalMDBXAssert(t, hErr == nil, "parse genesis header: %v", hErr)
		hdr1Raw := initial148BlockHeaderBytes(initial148BlockHead{
			version: genHdr.Version, parent: wValid.hpath.facts[0].Hash,
			merkle: initial148BlockTaggedRoot(initial148BlockTxIDs(t, txs), 0x00, 0x01),
			target: genHdr.Target, root: wValid.entries.root,
			timestamp: genHdr.Timestamp + 121, nonce: 1,
		})
		hdr1Hash, hErr := Initial148BlockHash(hdr1Raw)
		logicalMDBXAssert(t, hErr == nil && Initial148PowCheck(hdr1Raw, genHdr.Target) == nil, "h1 hash/pow: %v", hErr)
		body1 := append(append(append(bytes.Clone(hdr1Raw), 0x02), tx0...), tx1...)
		logicalMDBXAssert(t, len(body1) == int(historyBodyWindowBytes)+1 && body1[historyBodyWindowBytes] == 0x42 && body1[0] != 0x42 && ValidateInitial148BlockBodyCommitments(body1) == nil, "valid 65537 body setup len=%d last=%#x first=%#x", len(body1), body1[len(body1)-1], body1[0])
		var raw1Arr [mdbx.Initial148HeaderBytes]byte
		copy(raw1Arr[:], hdr1Raw)
		fact1 := ImageCompleteHeaderFactV1{Height: 1, Hash: hdr1Hash, Parent: wValid.hpath.facts[0].Hash, CumulativeChainwork: imageCompleteWork40FromUint64(2), RawHeader: raw1Arr}
		wValid.hpath.facts[1], wValid.hpath.bodies[1] = fact1, body1
		commitHistoryTag3Height(t, wValid.store, wValid.owner, &wValid.cp, wValid.hpath.facts[0], wValid.hpath.bodies[0])
		commitHistoryTag3Height(t, wValid.store, wValid.owner, &wValid.cp, fact1, body1)
		beforeValid := wValid.captureOld(t)
		gIntact := newHistoryTestGrant(historyGenerousBudget())
		resIntact, evIntact := wValid.runWithProbe(t, mdbx.SelectedDamageProbeOnly, 0, nil, gIntact, nil)
		spIntact := gIntact.Spent()
		var lawIntact *ImageCompleteErrorV1
		logicalMDBXAssert(t, !resIntact.cov.IsValid() && resIntact.fail != nil && resIntact.fail.Kind == ImageCompleteHistoryFailureUnfinishedHistoryV1 && resIntact.fail.Disposition == ImageCompleteHistoryDispositionRecoveryArtifactV1 && errors.As(resIntact.err, &lawIntact) && isDeferrableUnfinishedHistory(lawIntact) && evIntact.OldGets[4] == 5 && spIntact.BodyVisits == 2 && spIntact.BodyBytes == 298+historyBodyWindowBytes+1 && spIntact.PointReads == 4+7+8+4 && spIntact.RangePages == 8, "valid 65537 body intact: fail=%+v ev=%+v spent=%+v", resIntact.fail, evIntact, spIntact)
		wValid.assertUnchangedOld(t, beforeValid)

		badBody1 := bytes.Clone(body1)
		badBody1[historyBodyWindowBytes] ^= 0x01
		logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(wValid.store, 4, fact1.Hash[:], badBody1) == nil, "seed flipped 65537 body")
		gFlip := newHistoryTestGrant(historyGenerousBudget())
		resFlip, evFlip := wValid.runWithProbe(t, mdbx.SelectedDamageProbeOnly, 0, nil, gFlip, nil)
		spFlip := gFlip.Spent()
		var txErrFlip *TxError
		logicalMDBXAssert(t, !resFlip.cov.IsValid() && resFlip.fail != nil && resFlip.fail.Kind == ImageCompleteHistoryFailureSharedDamageV1 && resFlip.fail.Disposition == ImageCompleteHistoryDispositionIntegrityV1 && resFlip.fail.Localization == ImageCompleteHistoryLocalizationNonLocalizableV1 && resFlip.fail.Field == ImageCompleteHistoryFieldBodyCommitmentsV1 && resFlip.fail.Rank == 4 && resFlip.fail.Height == 1 && bytes.Equal(resFlip.fail.Key, fact1.Hash[:]) && errors.As(resFlip.fail.Cause, &txErrFlip) && txErrFlip.Code == BLOCK_ERR_WITNESS_COMMITMENT && evFlip.OldGets[4] == 5 && spFlip.BodyVisits == 2 && spFlip.BodyBytes == 298+historyBodyWindowBytes+1 && spFlip.PointReads == 4+7+8 && spFlip.RangePages == 0, "flipped 65537 body: fail=%+v ev=%+v spent=%+v", resFlip.fail, evFlip, spFlip)

		// Invalid body widths (147 bytes and 68000158 bytes) rejected before allocation or ReadAt.
		assertInspectArchiveBodyRowOrder(t)
		for _, badLen := range []int{147, mdbx.Initial148MaxBlockBytes + 1} {
			w := cloneHistoryArchiveWorld(t, 721)
			genKey := bytes.Clone(w.hpath.facts[0].Hash[:])
			{
				raw := make([]byte, badLen)
				copy(raw, w.hpath.bodies[0])
				logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.store, 4, genKey, raw) == nil, "seed len %d", badLen)
			}
			g := newHistoryTestGrant(historyGenerousBudget())
			var res historyRunResult
			gets, fErr := mdbx.FixtureBodySecondGetEIO(w.store, 4, genKey, func() {
				res = w.runInPlanner(t, context.Background(), uint64(220), newHistoryTestSource(220, w.hpath.facts), g, historyOneRowLimits(), nil, nil)
			})
			logicalMDBXAssert(t, fErr == nil && gets == 1 && !res.cov.IsValid() && res.fail != nil && res.fail.Kind == ImageCompleteHistoryFailureSharedDamageV1 && res.fail.Disposition == ImageCompleteHistoryDispositionIntegrityV1 && res.fail.Field == ImageCompleteHistoryFieldRowWidthV1 && res.fail.Rank == 4 && g.Spent().BodyVisits == 1 && g.Spent().BodyBytes == 0, "width %d: gets=%d fErr=%v fail=%+v spent=%+v", badLen, gets, fErr, res.fail, g.Spent())
		}
	})
}

func TestImageCompleteHistoryMDBXFixtureFaults(t *testing.T) {
	t.Run("body_frame_lane_and_aggregate_shortage_then_exact_fit", func(t *testing.T) {
		const (
			laneExactFit uint64 = mdbx.LaneMaxBytes - (imageCompleteHistoryTempHoldV1 + retainedBodyFrameV1)
			aggExactFit  uint64 = mdbx.MinReservationLimit - (imageCompleteHistoryTempHoldV1 + retainedBodyFrameV1)
		)
		logicalMDBXAssert(t, laneExactFit == 9_759_265 && aggExactFit == 660_454_450, "headroom constants %d %d", laneExactFit, aggExactFit)

		// Lane 1 byte short -> zero rank-4 Gets, zero BodyVisits, released holds, then immediate exact-fit retry validates 721 bodies.
		wLane := cloneHistoryArchiveWorld(t, 721)
		genKey := bytes.Clone(wLane.hpath.facts[0].Hash[:])
		step2Hash := historyStep2Hash(historyCheckpointLen(t, wLane.cp))
		gLaneShort := newHistoryTestGrant(historyGenerousBudget())
		var laneRes historyRunResult
		gets, fErr := mdbx.FixtureBodySecondGetEIO(wLane.store, 4, genKey, func() {
			opErr := wLane.owner.WithOperation(mdbx.LaneOperation, func(acc *mdbx.OperationAccount) error {
				return acc.WithReservation(laneExactFit+1, func() error {
					laneRes.truth, laneRes.stage, laneRes.idx, laneRes.uErr = wLane.store.UpdateImageV1(acc, func(r *mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
						in := wLane.planInput(r, acc, uint64(301), newHistoryTestSource(301, wLane.hpath.facts), gLaneShort, historyOneRowLimits())
						laneRes.cov, laneRes.fail, laneRes.err = in.CheckHistoryMDBX(context.Background())
						return mdbx.TreeImagePublicationV1{}, laneRes.err
					})
					return nil
				})
			})
			logicalMDBXAssert(t, opErr == nil, "lane short op: %v", opErr)
		})
		spLane := gLaneShort.Spent()
		logicalMDBXAssert(t, fErr == nil && gets == 0 && !laneRes.cov.IsValid() && laneRes.fail != nil && laneRes.fail.Kind == ImageCompleteHistoryFailureCapacityV1 && laneRes.fail.Disposition == ImageCompleteHistoryDispositionStorageCapacityV1 && laneRes.fail.Rank == 4 && mdbx.IsOperationReservationCapacity(laneRes.err) && laneRes.truth == mdbx.CommitTruthOld && mdbx.FixtureReservationLive(wLane.owner) == 0 && spLane.BodyVisits == 0 && spLane.BodyBytes == 0 && spLane.PointReads == 9 && spLane.HeaderLookups == 1 && spLane.Comparisons == 11 && spLane.Work == 13 && spLane.HashBytes == step2Hash+mdbx.Initial148HeaderBytes, "lane short: gets=%d fErr=%v fail=%+v err=%v live=%d spent=%+v", gets, fErr, laneRes.fail, laneRes.err, mdbx.FixtureReservationLive(wLane.owner), spLane)

		gFit := newHistoryTestGrant(historyGenerousBudget())
		opErr := wLane.owner.WithOperation(mdbx.LaneOperation, func(acc *mdbx.OperationAccount) error {
			return acc.WithReservation(laneExactFit, func() error {
				tr, st, idx, uErr := wLane.store.UpdateImageV1(acc, func(r *mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
					in := wLane.planInput(r, acc, uint64(302), newHistoryTestSource(302, wLane.hpath.facts), gFit, historyOneRowLimits())
					cov, fail, err := in.CheckHistoryMDBX(context.Background())
					logicalMDBXAssert(t, err == nil && fail == nil && cov.IsValid() && cov.Expire(), "lane exact fit: fail=%+v err=%v", fail, err)
					return mdbx.TreeImagePublicationV1{}, errHistoryTestStop
				})
				logicalMDBXAssert(t, tr == mdbx.CommitTruthOld && st == mdbx.UpdateStagePrewrite && idx == -1 && any(uErr) == any(errHistoryTestStop), "lane exact fit tuple")
				return nil
			})
		})
		logicalMDBXAssert(t, opErr == nil && gFit.Spent().BodyVisits == 721 && mdbx.FixtureReservationLive(wLane.owner) == 0, "lane exact fit post: op=%v visits=%d live=%d", opErr, gFit.Spent().BodyVisits, mdbx.FixtureReservationLive(wLane.owner))

		// Aggregate R_MIN 1 byte short via rtCharges -> zero rank-4 Gets, zero BodyVisits, then immediate exact-fit retry validates 721 bodies.
		wAgg := cloneHistoryArchiveWorld(t, 721)
		gAggShort := newHistoryTestGrant(historyGenerousBudget())
		var aggRes historyRunResult
		rtCharges(t, wAgg.owner, aggExactFit+1, func() {
			getsA, fErrA := mdbx.FixtureBodySecondGetEIO(wAgg.store, 4, genKey, func() {
				aggRes = wAgg.runInPlanner(t, context.Background(), uint64(303), newHistoryTestSource(303, wAgg.hpath.facts), gAggShort, historyOneRowLimits(), nil, nil)
			})
			spAgg := gAggShort.Spent()
			logicalMDBXAssert(t, fErrA == nil && getsA == 0 && !aggRes.cov.IsValid() && aggRes.fail != nil && aggRes.fail.Kind == ImageCompleteHistoryFailureCapacityV1 && aggRes.fail.Rank == 4 && mdbx.IsOperationReservationCapacity(aggRes.err) && mdbx.FixtureReservationLive(wAgg.owner) == aggExactFit+1 && spAgg.BodyVisits == 0 && spAgg.BodyBytes == 0 && spAgg.PointReads == 9 && spAgg.HeaderLookups == 1 && spAgg.Comparisons == 11 && spAgg.Work == 13 && spAgg.HashBytes == step2Hash+mdbx.Initial148HeaderBytes, "agg short: gets=%d fErr=%v fail=%+v live=%d spent=%+v", getsA, fErrA, aggRes.fail, mdbx.FixtureReservationLive(wAgg.owner), spAgg)
		})
		logicalMDBXAssert(t, mdbx.FixtureReservationLive(wAgg.owner) == 0, "agg short cleanup live")
		rtCharges(t, wAgg.owner, aggExactFit, func() {
			gAgg := newHistoryTestGrant(historyGenerousBudget())
			wAgg.runInPlanner(t, context.Background(), uint64(304), newHistoryTestSource(304, wAgg.hpath.facts), gAgg, historyOneRowLimits(), nil, func(r historyRunResult) {
				logicalMDBXAssert(t, r.err == nil && r.cov.IsValid() && r.cov.Expire(), "agg exact fit: %+v %v", r.fail, r.err)
			})
			logicalMDBXAssert(t, gAgg.Spent().BodyVisits == 721 && mdbx.FixtureReservationLive(wAgg.owner) == aggExactFit, "agg exact fit post")
		})
		logicalMDBXAssert(t, mdbx.FixtureReservationLive(wAgg.owner) == 0, "agg exact fit cleanup live")
	})

	t.Run("body_bytes_297_stops_before_readat", func(t *testing.T) {
		w := cloneHistoryArchiveWorld(t, 721)
		before := w.captureOld(t)
		b := historyGenerousBudget()
		b.BodyBytes = 297
		g := newHistoryTestGrant(b)
		genKey := bytes.Clone(w.hpath.facts[0].Hash[:])
		var res historyRunResult
		gets, fErr := mdbx.FixtureBodySecondGetEIO(w.store, 4, genKey, func() {
			res = w.runInPlanner(t, context.Background(), uint64(310), newHistoryTestSource(310, w.hpath.facts), g, historyOneRowLimits(), nil, nil)
		})
		logicalMDBXAssert(t, fErr == nil && gets == 1 && !res.cov.IsValid() && res.fail != nil && res.fail.Kind == ImageCompleteHistoryFailureCapacityV1 && g.Spent().BodyVisits == 1 && g.Spent().BodyBytes == 0, "297 body bytes: gets=%d fErr=%v fail=%+v spent=%+v", gets, fErr, res.fail, g.Spent())
		w.assertUnchangedOld(t, before)

		wBV := cloneHistoryArchiveWorld(t, 721)
		bBV := historyGenerousBudget()
		bBV.BodyVisits = 1
		gBV := newHistoryTestGrant(bBV)
		resBV, evBV := wBV.runWithProbe(t, mdbx.SelectedDamageProbeOnly, 0, nil, gBV, nil)
		logicalMDBXAssert(t, !resBV.cov.IsValid() && resBV.fail != nil && resBV.fail.Kind == ImageCompleteHistoryFailureCapacityV1 && gBV.Spent().BodyVisits == 1 && evBV.OldGets[4] == 2, "body visits 1: fail=%+v spent=%+v ev=%+v", resBV.fail, gBV.Spent(), evBV)
	})

	t.Run("body_second_get_eio_preserves_pointer_and_consumes_store", func(t *testing.T) {
		w := cloneHistoryArchiveWorld(t, 721)
		genKey := bytes.Clone(w.hpath.facts[0].Hash[:])
		var res historyRunResult
		gets, fErr := mdbx.FixtureBodySecondGetEIO(w.store, 4, genKey, func() {
			res = w.runInPlanner(t, context.Background(), uint64(311), newHistoryTestSource(311, w.hpath.facts), newHistoryTestGrant(historyGenerousBudget()), historyOneRowLimits(), nil, nil)
		})
		ee := fixtureAssertEngineErrPtr(t, res.uErr, res.err)
		logicalMDBXAssert(t, fErr == nil && gets == 2 && !res.cov.IsValid() && res.fail != nil && res.fail.Kind == ImageCompleteHistoryFailureNativeReadV1 && res.fail.Disposition == ImageCompleteHistoryDispositionIncompleteReadV1 && res.fail.Localization == ImageCompleteHistoryLocalizationNoneV1 && res.fail.Rank == 4 && ee.Operation == "get" && ee.Class == mdbx.EngineIO && ee.Code == 5, "second get EIO: gets=%d fErr=%v fail=%+v ee=%+v", gets, fErr, res.fail, ee)
		fixtureAssertConsumedStore(t, w, ee)
	})

	t.Run("zero_limit_and_overflow_zero_native_reads", func(t *testing.T) {
		w := cloneHistoryArchiveWorld(t, 721)
		before := w.captureOld(t)
		zeroReads := [8]uint64{}

		bZero := historyGenerousBudget()
		bZero.PointReads = 0
		gZero := newHistoryTestGrant(bZero)
		rZero, evZero := w.runWithProbe(t, mdbx.SelectedDamageProbeOnly, 0, nil, gZero, nil)
		logicalMDBXAssert(t, !rZero.cov.IsValid() && rZero.fail != nil && rZero.fail.Kind == ImageCompleteHistoryFailureLimitsV1 && rZero.fail.Disposition == ImageCompleteHistoryDispositionStorageCapacityV1 && rZero.fail.Localization == ImageCompleteHistoryLocalizationNoneV1 && gZero.Spent() == (ImageCompleteHistoryBudgetV1{}) && evZero.OldGets == zeroReads && evZero.OldPulls == zeroReads && evZero.NodeGets == 0 && evZero.NodePulls == 0, "zero limit probe: fail=%+v ev=%+v", rZero.fail, evZero)

		bOv := historyGenerousBudget()
		bOv.PointReads = math.MaxUint64
		gOv := newHistoryTestGrant(bOv)
		gOv.state.spent.PointReads = math.MaxUint64
		rOv, evOv := w.runWithProbe(t, mdbx.SelectedDamageProbeOnly, 0, nil, gOv, nil)
		logicalMDBXAssert(t, !rOv.cov.IsValid() && rOv.fail != nil && rOv.fail.Kind == ImageCompleteHistoryFailureOverflowV1 && rOv.fail.Disposition == ImageCompleteHistoryDispositionStorageCapacityV1 && rOv.fail.Localization == ImageCompleteHistoryLocalizationNoneV1 && gOv.Spent().PointReads == math.MaxUint64 && evOv.OldGets == zeroReads && evOv.OldPulls == zeroReads && evOv.NodeGets == 0 && evOv.NodePulls == 0, "overflow probe: fail=%+v ev=%+v", rOv.fail, evOv)
		w.assertUnchangedOld(t, before)
	})

	t.Run("native_get_eio_and_prefix_pull_eio", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			rank   uint8
			wantPR uint64
			key    func(*historyTestWorld) []byte
		}{
			{"get_eio_rank0", 0, 1, func(*historyTestWorld) []byte { return []byte{0x00} }},
			{"get_eio_rank2", 2, 5, func(w *historyTestWorld) []byte { return fixtureHeightKey(t, w.dest.TargetCurrentID, 0) }},
			{"get_eio_rank3", 3, 9, func(w *historyTestWorld) []byte { return bytes.Clone(w.hpath.facts[0].Hash[:]) }},
			{"get_eio_rank4_visit_open", 4, 10, func(w *historyTestWorld) []byte { return bytes.Clone(w.hpath.facts[0].Hash[:]) }},
		} {
			w := cloneHistoryArchiveWorld(t, 720)
			k := tc.key(w)
			gEIO := newHistoryTestGrant(historyGenerousBudget())
			res, ev := w.runWithProbe(t, mdbx.SelectedDamageGetEIO, tc.rank, k, gEIO, nil)
			ee := fixtureAssertEngineErrPtr(t, res.uErr, res.err)
			logicalMDBXAssert(t, !res.cov.IsValid() && res.fail != nil && res.fail.Kind == ImageCompleteHistoryFailureNativeReadV1 && res.fail.Disposition == ImageCompleteHistoryDispositionIncompleteReadV1 && res.fail.Rank == tc.rank && ev.Faults == 1 && gEIO.Spent().PointReads == tc.wantPR && (tc.rank != 4 || (gEIO.Spent().BodyVisits == 1 && gEIO.Spent().BodyBytes == 0)), "%s: fail=%+v ee=%+v ev=%+v spent=%+v", tc.name, res.fail, ee, ev, gEIO.Spent())
			fixtureAssertConsumedStore(t, w, ee)
		}

		// Native EIO during PrefixPage: bound is charged before call while observed pulls stay zero.
		wPull := cloneHistoryArchiveWorld(t, 720)
		gPull := newHistoryTestGrant(historyGenerousBudget())
		pref := binary.BigEndian.AppendUint64(nil, wPull.dest.TargetCurrentID)
		resPull, evPull := wPull.runWithProbe(t, mdbx.SelectedDamageStartupPullEIO, 2, pref, gPull, nil)
		eePull := fixtureAssertEngineErrPtr(t, resPull.uErr, resPull.err)
		logicalMDBXAssert(t, !resPull.cov.IsValid() && resPull.fail != nil && resPull.fail.Kind == ImageCompleteHistoryFailureNativeReadV1 && resPull.fail.Rank == 2 && evPull.Faults == 1 && gPull.Spent().RangePages == 1 && gPull.Spent().CursorPulls == 2 && gPull.Spent().PageBytes == 120 && gPull.Observed().CompletedRows == 0 && gPull.Observed().ObservedPulls == 0, "pull EIO: fail=%+v spent=%+v obs=%+v", resPull.fail, gPull.Spent(), gPull.Observed())
		fixtureAssertConsumedStore(t, wPull, eePull)
	})

	t.Run("readat_window_and_post_page_cancellation", func(t *testing.T) {
		var ticks atomic.Int64
		clockAt := func(owner *mdbx.OperationReservationOwner, expireTick, bodyFrom int64) func() time.Time {
			ticks.Store(0)
			return func() time.Time {
				n, want := ticks.Add(1), uint64(0)
				if n >= 2 {
					want = imageCompleteHistoryTempHoldV1
				}
				if bodyFrom > 0 && n >= bodyFrom {
					want += retainedBodyFrameV1
				}
				live := mdbx.FixtureReservationLive(owner)
				logicalMDBXAssert(t, live == want, "tick %d live=%d want=%d", n, live, want)
				if n >= expireTick {
					return historyFixedDeadline
				}
				return historyFixedNow
			}
		}

		// Tick 15 stops before window-0 ReadAt inside readArchiveBodyWindows, avoiding the second Get EIO probe.
		wWin0 := cloneHistoryArchiveWorld(t, 720)
		genKey := bytes.Clone(wWin0.hpath.facts[0].Hash[:])
		gWin0 := NewImageCompleteHistoryGrantWithClockV1(historyFixedDeadline, historyGenerousBudget(), clockAt(wWin0.owner, 15, 14))
		var rWin0 historyRunResult
		gets0, fErr0 := mdbx.FixtureBodySecondGetEIO(wWin0.store, 4, genKey, func() {
			rWin0 = wWin0.runInPlanner(t, context.Background(), uint64(320), newHistoryTestSource(320, wWin0.hpath.facts), gWin0, historyOneRowLimits(), nil, nil)
		})
		sp0 := gWin0.Spent()
		logicalMDBXAssert(t, fErr0 == nil && gets0 == 1 && !rWin0.cov.IsValid() && rWin0.fail != nil && rWin0.fail.Kind == ImageCompleteHistoryFailureCanceledV1 && errors.Is(rWin0.err, context.DeadlineExceeded) && sp0.BodyVisits == 1 && sp0.PointReads == 11 && sp0.BodyBytes == 298 && sp0.Work == 15 && ticks.Load() == 15 && mdbx.FixtureReservationLive(wWin0.owner) == 0, "window-0 cancel: gets=%d fErr=%v fail=%+v spent=%+v", gets0, fErr0, rWin0.fail, sp0)

		// Tick 16 cancels between window 0 and window 1 of a 65537-byte body before commitment refusal runs.
		wMulti := cloneHistoryArchiveWorld(t, 721)
		multiBody := make([]byte, historyBodyWindowBytes+1)
		copy(multiBody, wMulti.hpath.bodies[0])
		logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(wMulti.store, 4, wMulti.hpath.facts[0].Hash[:], multiBody) == nil, "seed multi-window cancel body")
		gMulti := NewImageCompleteHistoryGrantWithClockV1(historyFixedDeadline, historyGenerousBudget(), clockAt(wMulti.owner, 16, 14))
		rMulti, evM := wMulti.runWithProbe(t, mdbx.SelectedDamageProbeOnly, 0, nil, gMulti, nil)
		spM := gMulti.Spent()
		logicalMDBXAssert(t, !rMulti.cov.IsValid() && rMulti.fail != nil && rMulti.fail.Kind == ImageCompleteHistoryFailureCanceledV1 && errors.Is(rMulti.err, context.DeadlineExceeded) && any(rMulti.uErr) == any(rMulti.err) && evM.OldGets[4] == 2 && spM.BodyVisits == 1 && spM.PointReads == 12 && spM.BodyBytes == historyBodyWindowBytes+1 && spM.Work == 16 && ticks.Load() == 16 && mdbx.FixtureReservationLive(wMulti.owner) == 0, "window-1 cancel: fail=%+v ev=%+v spent=%+v", rMulti.fail, evM, spM)

		// Tick 7 on q=0 with a surplus rank-2 row stops right after PrefixPage before debit or surplus IndexDamageV1.
		wSurp := newHistoryTerminalWorld(t, 0x5c, 6, mdbx.StorageProfileArchiveV1, false, false, ImageReplacementNoneV1)
		f0 := wSurp.hpath.facts[0]
		surpKey := fixtureHeightKey(t, wSurp.dest.TargetCurrentID, 0)
		logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(wSurp.store, 2, surpKey, mdbx.ChainValue(f0.Hash, f0.Parent, f0.CumulativeChainwork)) == nil, "seed q=0 surplus row")
		gSurp := NewImageCompleteHistoryGrantWithClockV1(historyFixedDeadline, historyGenerousBudget(), clockAt(wSurp.owner, 7, 0))
		rSurp := wSurp.runInPlanner(t, context.Background(), uint64(322), newHistoryTestSource(322, wSurp.hpath.facts), gSurp, historyOneRowLimits(), nil, nil)
		spS, obsS := gSurp.Spent(), gSurp.Observed()
		logicalMDBXAssert(t, !rSurp.cov.IsValid() && rSurp.fail != nil && rSurp.fail.Kind == ImageCompleteHistoryFailureCanceledV1 && errors.Is(rSurp.err, context.DeadlineExceeded) && spS.RangePages == 1 && spS.Comparisons == 5 && spS.Work == 8 && obsS.CompletedRows == 1 && obsS.ObservedPulls == 2 && ticks.Load() == 7 && mdbx.FixtureReservationLive(wSurp.owner) == 0, "post-page surplus cancel: fail=%+v spent=%+v obs=%+v", rSurp.fail, spS, obsS)
	})

	t.Run("prefix_page_budget_denies_before_native_pull", func(t *testing.T) {
		w0 := newHistoryTerminalWorld(t, 0x67, 6, mdbx.StorageProfileArchiveV1, false, false, ImageReplacementNoneV1)
		b0 := historyGenerousBudget()
		b0.CursorPulls = 1
		g0 := newHistoryTestGrant(b0)
		r0, ev0 := w0.runWithProbe(t, mdbx.SelectedDamageProbeOnly, 0, nil, g0, nil)
		logicalMDBXAssert(t, !r0.cov.IsValid() && r0.fail != nil && r0.fail.Kind == ImageCompleteHistoryFailureCapacityV1 && g0.Spent().RangePages == 0 && ev0.OldPulls == ([8]uint64{}), "q=0 1 pull denial: fail=%+v ev=%+v", r0.fail, ev0)

		w720 := cloneHistoryArchiveWorld(t, 720)
		b720 := historyGenerousBudget()
		b720.RangePages = 2879
		g720 := newHistoryTestGrant(b720)
		r1, ev1 := w720.runWithProbe(t, mdbx.SelectedDamageProbeOnly, 0, nil, g720, nil)
		logicalMDBXAssert(t, !r1.cov.IsValid() && r1.fail != nil && r1.fail.Kind == ImageCompleteHistoryFailureCapacityV1 && g720.Spent().RangePages == 2879 && ev1.OldPulls == ([8]uint64{2: 2880, 7: 2878}), "q=720 2879 pages: fail=%+v ev=%+v", r1.fail, ev1)
		r2, ev2 := w720.runWithProbe(t, mdbx.SelectedDamageProbeOnly, 0, nil, g720, nil)
		logicalMDBXAssert(t, !r2.cov.IsValid() && r2.fail != nil && r2.fail.Kind == ImageCompleteHistoryFailureCapacityV1 && g720.Spent().RangePages == 2879 && g720.Spent().BodyVisits == 1440 && ev2.OldPulls == ([8]uint64{}), "q=720 retry 0 pulls: fail=%+v ev=%+v", r2.fail, ev2)
	})
}
