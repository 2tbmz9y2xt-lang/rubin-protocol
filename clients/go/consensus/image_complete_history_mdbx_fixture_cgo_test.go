//go:build rubin_mdbx_fixture && cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"math"
	"slices"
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

func astHas(n ast.Node, pred func(ast.Node) bool) bool {
	if n == nil {
		return false
	}
	for cur := range ast.Preorder(n) {
		if pred(cur) {
			return true
		}
	}
	return false
}

func astNodeAllocates(n ast.Node, funcs map[string][]*ast.FuncDecl, seen map[string]bool) bool {
	return astHas(n, func(cur ast.Node) bool {
		c, ok := cur.(*ast.CallExpr)
		if !ok {
			return false
		}
		name := ""
		if id, ok := c.Fun.(*ast.Ident); ok {
			if id.Name == "make" || id.Name == "new" || id.Name == "append" {
				return true
			}
			name = id.Name
		} else if sel, ok := c.Fun.(*ast.SelectorExpr); ok {
			name = sel.Sel.Name
		}
		if decls := funcs[name]; len(decls) > 0 && !seen[name] {
			seen[name] = true
			return slices.ContainsFunc(decls, func(d *ast.FuncDecl) bool { return astNodeAllocates(d.Body, funcs, seen) })
		}
		return false
	})
}

func astSel(n ast.Node, xName, selName string) bool {
	sel, ok := n.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != selName {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return xName == "" || (ok && id.Name == xName)
}

func assertInspectArchiveBodyRowOrder(t *testing.T) {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "image_complete_history_mdbx_cgo.go", nil, 0)
	logicalMDBXAssert(t, err == nil, "parse history source: %v", err)
	funcs := map[string][]*ast.FuncDecl{}
	for _, decl := range file.Decls {
		if d, ok := decl.(*ast.FuncDecl); ok {
			funcs[d.Name.Name] = append(funcs[d.Name.Name], d)
		}
	}
	decls := funcs["inspectArchiveBodyRow"]
	logicalMDBXAssert(t, len(decls) == 1 && decls[0].Body != nil, "missing inspectArchiveBodyRow declaration")
	isAdmitCall := func(n ast.Node) bool {
		c, ok := n.(*ast.CallExpr)
		return ok && astSel(c.Fun, "", "liveChargeAt") && slices.ContainsFunc(c.Args, func(a ast.Expr) bool { id, ok := a.(*ast.Ident); return ok && id.Name == "false" })
	}
	widthIdx, admitIdx, makeIdx, readIdx, makeCount := -1, -1, -1, -1, 0
	for i, stmt := range decls[0].Body.List {
		if ifStmt, ok := stmt.(*ast.IfStmt); ok && ifStmt.Body != nil && len(ifStmt.Body.List) > 0 {
			if _, isRet := ifStmt.Body.List[len(ifStmt.Body.List)-1].(*ast.ReturnStmt); isRet {
				if astHas(ifStmt.Cond, func(n ast.Node) bool { return astSel(n, "mdbx", "Initial148HeaderBytes") }) && astHas(ifStmt.Cond, func(n ast.Node) bool { return astSel(n, "mdbx", "Initial148MaxBlockBytes") }) {
					widthIdx = i
				}
				if astHas(ifStmt.Init, isAdmitCall) || astHas(ifStmt.Cond, isAdmitCall) {
					admitIdx = i
				}
			}
		}
		for n := range ast.Preorder(stmt) {
			if c, ok := n.(*ast.CallExpr); ok {
				if id, ok := c.Fun.(*ast.Ident); ok && id.Name == "make" && len(c.Args) >= 2 {
					if arr, ok := c.Args[0].(*ast.ArrayType); ok && arr.Len == nil {
						if elt, ok := arr.Elt.(*ast.Ident); ok && elt.Name == "byte" {
							makeCount, makeIdx = makeCount+1, i
						}
					}
				}
				if astSel(c.Fun, "", "readArchiveBodyWindows") {
					readIdx = i
				}
			}
		}
	}
	logicalMDBXAssert(t, widthIdx >= 0 && admitIdx > widthIdx && makeIdx > admitIdx && readIdx > makeIdx && makeCount == 1, "inspectArchiveBodyRow guard order: width=%d admit=%d make=%d read=%d count=%d", widthIdx, admitIdx, makeIdx, readIdx, makeCount)
	for i := 0; i <= admitIdx; i++ {
		logicalMDBXAssert(t, !astNodeAllocates(decls[0].Body.List[i], funcs, map[string]bool{}), "allocation before pre-admission at stmt %d", i)
	}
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

func (w *historyTestWorld) runWithProbe(t *testing.T, scenario mdbx.SelectedDamageScenario, rank uint8, key []byte, grant *ImageCompleteHistoryGrantV1, mutate func(*ImageCompletePlanInputV1)) (res historyRunResult, ev mdbx.SelectedDamageEvidence) {
	t.Helper()
	var hErr error
	src := newHistoryTestSource(201, w.hpath.facts)
	opErr := w.owner.WithOperation(mdbx.LaneOperation, func(acc *mdbx.OperationAccount) error {
		ev, hErr = mdbx.FixtureSelectedDamage(w.store, w.owner, scenario, rank, key, func() {
			res.truth, res.stage, res.idx, res.uErr = w.store.UpdateImageV1(acc, func(r *mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
				in := w.planInput(r, acc, uint64(201), src, grant, historyOneRowLimits())
				if mutate != nil {
					mutate(&in)
				}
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
		logicalMDBXAssert(t, res.fail != nil && res.cov == (ImageCompleteHistoryCoverageV1{}) && any(res.uErr) == any(res.err), "probe failure invariant: fail=%+v cov=%+v uErr=%v err=%v", res.fail, res.cov, res.uErr, res.err)
	}
	return res, ev
}

func (w *historyTestWorld) runProbeUnchanged(t *testing.T, grant *ImageCompleteHistoryGrantV1, mutate func(*ImageCompletePlanInputV1)) (historyRunResult, mdbx.SelectedDamageEvidence) {
	t.Helper()
	before := w.captureOld(t)
	res, ev := w.runWithProbe(t, mdbx.SelectedDamageProbeOnly, 0, nil, grant, mutate)
	w.assertUnchangedOld(t, before)
	return res, ev
}

func historyLiveBackingBytes(t *testing.T, w *historyTestWorld) uint64 {
	t.Helper()
	return uint64(len(w.hpath.facts))*(8+32+32+40+mdbx.Initial148HeaderBytes) + historyCheckpointLen(t, w.cp) + 4096
}

func fixtureGrant(edit func(*ImageCompleteHistoryBudgetV1)) *ImageCompleteHistoryGrantV1 {
	b := historyGenerousBudget()
	edit(&b)
	return newHistoryTestGrant(b)
}

func fixtureAltCfgBytes(t *testing.T) []byte {
	t.Helper()
	altCfg := historyDefaultConfig()
	altCfg.MaxReaders = 493
	raw, err := altCfg.Encode()
	logicalMDBXAssert(t, err == nil, "encode alt cfg: %v", err)
	return raw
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
			res, ev := w.runProbeUnchanged(t, newHistoryTestGrant(historyGenerousBudget()), nil)
			logicalMDBXAssert(t, res.fail.Kind == ImageCompleteHistoryFailureControlDamageV1 && res.fail.Disposition == ImageCompleteHistoryDispositionIntegrityV1 && res.fail.Localization == ImageCompleteHistoryLocalizationNonLocalizableV1 && res.fail.Field == tc.field && bytes.Equal(res.fail.Key, []byte{tc.key}) && ev.OldGets[0] == tc.wantGets0 && ev.OldGets[2] == 0, "%s: fail=%+v ev=%+v", tc.name, res.fail, ev)
		}

		// Missing 0x00, 0x01, 0x03, 0x02 separately in exact lookup order.
		for i, key := range []byte{0x00, 0x01, 0x03, 0x02} {
			w := cloneHistoryArchiveWorld(t, 720)
			logicalMDBXAssert(t, mdbx.FixtureStartupDeleteRow(w.store, 0, []byte{key}) == nil, "delete key %x", key)
			res, ev := w.runProbeUnchanged(t, newHistoryTestGrant(historyGenerousBudget()), nil)
			logicalMDBXAssert(t, res.fail.Kind == ImageCompleteHistoryFailureControlDamageV1 && res.fail.Field == ImageCompleteHistoryFieldMissingRowV1 && bytes.Equal(res.fail.Key, []byte{key}) && ev.OldGets[0] == uint64(i+1) && ev.OldGets[2] == 0, "missing %x: fail=%+v ev=%+v", key, res.fail, ev)
		}

		// Malformed 0x02 bytes with HashBytes=37 proves DecodeTreeAuthorityV1 charges zero hash bytes.
		wBad2 := cloneHistoryArchiveWorld(t, 720)
		logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(wBad2.store, 0, []byte{0x02}, []byte{0xff, 0x01}) == nil, "seed bad 0x02")
		gBad2 := fixtureGrant(func(b *ImageCompleteHistoryBudgetV1) { b.HashBytes = 37 })
		resBad2, evBad2 := wBad2.runProbeUnchanged(t, gBad2, nil)
		logicalMDBXAssert(t, resBad2.fail.Kind == ImageCompleteHistoryFailureControlDamageV1 && resBad2.fail.Disposition == ImageCompleteHistoryDispositionIntegrityV1 && resBad2.fail.Localization == ImageCompleteHistoryLocalizationNonLocalizableV1 && resBad2.fail.Field == ImageCompleteHistoryFieldAuthorityV1 && bytes.Equal(resBad2.fail.Key, []byte{0x02}) && evBad2.OldGets[0] == 4 && evBad2.OldGets[2] == 0 && gBad2.Spent().HashBytes == 0, "bad 0x02: fail=%+v ev=%+v spent=%+v", resBad2.fail, evBad2, gBad2.Spent())

		// Dual fault: wrong 0x01 config plus missing CURRENT rank-2 genesis still stops at 0x01.
		wDual2 := cloneHistoryArchiveWorld(t, 720)
		logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(wDual2.store, 0, []byte{0x01}, altCfgBytes) == nil, "seed dual2 0x01")
		hk0 := fixtureHeightKey(t, wDual2.dest.TargetCurrentID, 0)
		logicalMDBXAssert(t, mdbx.FixtureStartupDeleteRow(wDual2.store, 2, hk0) == nil, "del dual2 rank2")
		resD2, evD2 := wDual2.runProbeUnchanged(t, newHistoryTestGrant(historyGenerousBudget()), nil)
		logicalMDBXAssert(t, resD2.fail.Kind == ImageCompleteHistoryFailureControlDamageV1 && resD2.fail.Field == ImageCompleteHistoryFieldOpeningConfigV1 && bytes.Equal(resD2.fail.Key, []byte{0x01}) && evD2.OldGets[0] == 2 && evD2.OldGets[2] == 0, "dual 0x01+rank2: fail=%+v ev=%+v", resD2.fail, evD2)

		// Stored 0x02 checkpoint DB ID contradicting 0x03 while ExpectedOriginal matches 0x02.
		wDB2 := cloneHistoryArchiveWorld(t, 720)
		treeDB2, cpDB2 := readHistoryTreeAuth(t, wDB2.store), wDB2.cp
		cpDB2.OriginalSourceIntent.DatabaseID, cpDB2.Destination.DatabaseID = altDB, altDB
		rawDB2, eErr := EncodeImageAuthorityEnvelopeV1(treeDB2, cpDB2, true)
		logicalMDBXAssert(t, eErr == nil && mdbx.FixtureSeedRawRow(wDB2.store, 0, []byte{0x02}, rawDB2) == nil, "seed db2: %v", eErr)
		resDB2, evDB2 := wDB2.runProbeUnchanged(t, newHistoryTestGrant(historyGenerousBudget()), func(in *ImageCompletePlanInputV1) {
			in.ExpectedOriginal.Intent.DatabaseID, in.ExpectedOriginal.Destination.DatabaseID = altDB, altDB
		})
		logicalMDBXAssert(t, resDB2.fail.Kind == ImageCompleteHistoryFailureControlDamageV1 && resDB2.fail.Field == ImageCompleteHistoryFieldDatabaseIDV1 && bytes.Equal(resDB2.fail.Key, []byte{0x02}) && evDB2.OldGets[0] == 4 && evDB2.OldGets[2] == 0, "0x02 db mismatch: fail=%+v ev=%+v", resDB2.fail, evDB2)

		// COMPLETE checkpoint at 0x02 -> AlreadyComplete / RecoveryArtifact.
		wComp := cloneHistoryArchiveWorld(t, 721)
		treeComp, cpComp := readHistoryTreeAuth(t, wComp.store), wComp.cp
		cpComp.Status = mdbx.TreeProgressCompleteV1
		cpComp.TailCursor = &ImageTailCursorV1{Height: cpComp.OriginalSourceIntent.Base.Height, BlockHash: cpComp.OriginalSourceIntent.Base.BlockHash}
		rawComp, cErr := EncodeImageAuthorityEnvelopeV1(treeComp, cpComp, true)
		logicalMDBXAssert(t, cErr == nil && mdbx.FixtureSeedRawRow(wComp.store, 0, []byte{0x02}, rawComp) == nil, "seed complete: %v", cErr)
		resComp, evComp := wComp.runProbeUnchanged(t, newHistoryTestGrant(historyGenerousBudget()), nil)
		logicalMDBXAssert(t, resComp.fail.Kind == ImageCompleteHistoryFailureLawV1 && resComp.fail.Disposition == ImageCompleteHistoryDispositionRecoveryArtifactV1 && resComp.fail.LawErr != nil && resComp.fail.LawErr.Kind == ImageCompleteFailureAlreadyCompleteV1 && evComp.OldGets[0] == 4 && evComp.OldGets[2] == 0, "already complete: fail=%+v ev=%+v", resComp.fail, evComp)
	})

	t.Run("dual_fault_0x01_and_0x10", func(t *testing.T) {
		w := cloneHistoryArchiveWorld(t, 720)
		logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.store, 0, []byte{0x01}, fixtureAltCfgBytes(t)) == nil, "seed dual 0x01")
		bad10 := make([]byte, 16)
		bad10[15] = 0x7f
		logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.store, 0, btMeta(0x10, w.dest.TargetCurrentID), bad10) == nil, "seed dual 0x10")
		res, ev := w.runProbeUnchanged(t, newHistoryTestGrant(historyGenerousBudget()), nil)
		logicalMDBXAssert(t, res.fail.Kind == ImageCompleteHistoryFailureControlDamageV1 && res.fail.Field == ImageCompleteHistoryFieldOpeningConfigV1 && bytes.Equal(res.fail.Key, []byte{0x01}) && ev.OldGets[0] == 2 && ev.OldGets[2] == 0, "dual 0x01+0x10: fail=%+v ev=%+v", res.fail, ev)
	})

	t.Run("native_engine_integrity_disposition", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			q       uint64
			rank    uint8
			wantOp  string
			seedRow func(*historyTestWorld) ([]byte, []byte, []byte)
		}{
			{"invalid_width_0x00_3_bytes", 720, 0, "get", func(*historyTestWorld) ([]byte, []byte, []byte) {
				return []byte{0x00}, []byte{0, 0, 3}, []byte{0x00}
			}},
			{"invalid_width_rank3_147_bytes", 721, 3, "get", func(w *historyTestWorld) ([]byte, []byte, []byte) {
				k := bytes.Clone(w.hpath.facts[0].Hash[:])
				return k, w.hpath.facts[0].RawHeader[:147], k
			}},
			{"invalid_width_rank2_prefix_page_103_bytes", 720, 2, "prefix-page", func(w *historyTestWorld) ([]byte, []byte, []byte) {
				return fixtureHeightKey(t, w.dest.TargetCurrentID, 720), make([]byte, 103), binary.BigEndian.AppendUint64(nil, w.dest.TargetCurrentID)
			}},
		} {
			w := cloneHistoryArchiveWorld(t, tc.q)
			seedKey, seedVal, wantKey := tc.seedRow(w)
			logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.store, tc.rank, seedKey, seedVal) == nil, "seed %s", tc.name)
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
			tree := readHistoryTreeAuth(t, w.store)
			tree.Progress.Payload = tc.edit(tree.Progress.Payload)
			raw, err := tree.Encode()
			logicalMDBXAssert(t, err == nil && mdbx.FixtureSeedRawRow(w.store, 0, []byte{0x02}, raw) == nil, "seed %s: %v", tc.name, err)
			res, ev := w.runProbeUnchanged(t, newHistoryTestGrant(historyGenerousBudget()), nil)
			var lawErr *ImageCompleteErrorV1
			logicalMDBXAssert(t, res.fail.Kind == ImageCompleteHistoryFailureLawV1 && res.fail.Disposition == ImageCompleteHistoryDispositionIntegrityV1 && res.fail.Localization == ImageCompleteHistoryLocalizationNonLocalizableV1 && errors.As(res.err, &lawErr) && lawErr.Kind == ImageCompleteFailureInvalidStoredV1 && lawErr.Source == ImageCompleteSourceStoredCheckpointV1 && lawErr.Field == ImageCompleteFieldCheckpointV1 && ev.OldGets[2] == 0, "%s: fail=%+v law=%+v ev=%+v", tc.name, res.fail, lawErr, ev)
		}
	})

	t.Run("priority_release_pin_logical_bytes_and_surplus_rows", func(t *testing.T) {
		// ReleasePinDigest conflict with missing CURRENT h=0 stops at 0x02 with zero rank 2 Gets.
		wRel := cloneHistoryArchiveWorld(t, 720)
		hk0 := fixtureHeightKey(t, wRel.dest.TargetCurrentID, 0)
		logicalMDBXAssert(t, mdbx.FixtureStartupDeleteRow(wRel.store, 2, hk0) == nil, "del rel h0")
		resRel, evRel := wRel.runProbeUnchanged(t, newHistoryTestGrant(historyGenerousBudget()), func(in *ImageCompletePlanInputV1) {
			in.ExpectedOriginal.Intent.Context.ReleasePinDigest = testHashByte(0x99)
		})
		var eRel *ImageCompleteErrorV1
		logicalMDBXAssert(t, errors.As(resRel.err, &eRel) && eRel.Kind == ImageCompleteFailureContradictionV1 && eRel.Source == ImageCompleteSourceExpectedFactsV1 && eRel.Field == ImageCompleteFieldReleasePinDigestV1 && eRel.Role == 0 && eRel.Cause == nil && evRel.OldGets[2] == 0, "release conflict: %+v ev=%+v", eRel, evRel)

		// Stored LogicalBytes 533 vs independent summary 534 with missing CURRENT h=0 stops at 0x02 before rank 2.
		wLB := cloneHistoryArchiveWorld(t, 720)
		logicalMDBXAssert(t, mdbx.FixtureStartupDeleteRow(wLB.store, 2, hk0) == nil, "del lb h0")
		treeLB, cpLB := readHistoryTreeAuth(t, wLB.store), wLB.cp
		cpLB.LogicalBytes = 533
		rawLB, eLB := EncodeImageAuthorityEnvelopeV1(treeLB, cpLB, true)
		logicalMDBXAssert(t, eLB == nil && mdbx.FixtureSeedRawRow(wLB.store, 0, []byte{0x02}, rawLB) == nil, "seed lb 533: %v", eLB)
		resLB, evLB := wLB.runProbeUnchanged(t, newHistoryTestGrant(historyGenerousBudget()), nil)
		var lawLB *ImageCompleteErrorV1
		logicalMDBXAssert(t, resLB.fail.Disposition == ImageCompleteHistoryDispositionIntegrityV1 && resLB.fail.Localization == ImageCompleteHistoryLocalizationNonLocalizableV1 && errors.As(resLB.err, &lawLB) && lawLB.Kind == ImageCompleteFailureContradictionV1 && lawLB.Source == ImageCompleteSourceTerminalSummaryV1 && lawLB.Field == ImageCompleteFieldLogicalBytesV1 && lawLB.Role == 0 && lawLB.Cause == nil && evLB.OldGets[2] == 0, "logical bytes priority: %+v %+v ev=%+v", resLB.fail, lawLB, evLB)

		// Surplus generation rows at q=720 fail prefix exhaustion before unfinished-history;
		// rank-7 zero-filled hash tests rowH >= q and rank-2 cross-check on row 0, high hash tests seen >= q on row 721.
		cv720 := mdbx.ChainValue(wLB.hpath.facts[720].Hash, wLB.hpath.facts[720].Parent, wLB.hpath.facts[720].CumulativeChainwork)
		for _, tc := range []struct {
			name        string
			rank        uint8
			role        ImageSeedRoleV1
			gen         uint64
			hash        [32]byte
			wantHeight  uint64
			wantObsRows uint64
		}{
			{"rank2_cur_surplus_720", 2, ImageSeedRoleCurrentV1, 3, [32]byte{}, 720, 721},
			{"rank2_lag_surplus_720", 2, ImageSeedRoleLagV1, 4, [32]byte{}, 720, 720 + 721},
			{"rank7_cur_surplus_rowH_720", 7, ImageSeedRoleCurrentV1, 3, [32]byte{}, 720, 1440 + 1},
			{"rank7_cur_surplus_zero_hash_h0", 7, ImageSeedRoleCurrentV1, 3, [32]byte{}, 0, 1440 + 1},
			{"rank7_lag_surplus_seen_h0", 7, ImageSeedRoleLagV1, 4, testHashByte(0xff), 0, 2160 + 721},
		} {
			w := cloneHistoryArchiveWorld(t, 720)
			wantKey, val := fixtureHeightKey(t, tc.gen, 720), cv720
			if tc.rank == 7 {
				wantKey, val = fixtureOwnerKey(t, tc.gen, tc.hash), mdbx.CanonicalOwnerValue(tc.wantHeight)
			}
			logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.store, tc.rank, wantKey, val) == nil, "seed %s", tc.name)
			g := newHistoryTestGrant(historyGenerousBudget())
			res, ev := w.runProbeUnchanged(t, g, nil)
			logicalMDBXAssert(t, res.fail.Kind == ImageCompleteHistoryFailureIndexDamageV1 && res.fail.Disposition == ImageCompleteHistoryDispositionTargetIndexV1 && res.fail.Localization == ImageCompleteHistoryLocalizationTargetIndexCandidateV1 && res.fail.Field == ImageCompleteHistoryFieldSurplusRowV1 && res.fail.Rank == tc.rank && res.fail.Role == tc.role && res.fail.Generation == tc.gen && res.fail.Height == tc.wantHeight && bytes.Equal(res.fail.Key, wantKey) && g.Observed().CompletedRows == tc.wantObsRows && (tc.name != "rank7_lag_surplus_seen_h0" || (g.Spent().PointReads == 4+720*7+1440 && ev.OldGets[2] == 720*2+1440)), "%s: fail=%+v obs=%+v spent=%+v ev=%+v", tc.name, res.fail, g.Observed(), g.Spent(), ev)
		}
	})

	t.Run("missing_cur_rank2_h0_before_unfinished", func(t *testing.T) {
		w := cloneHistoryArchiveWorld(t, 720)
		hkCur0 := fixtureHeightKey(t, w.dest.TargetCurrentID, 0)
		logicalMDBXAssert(t, mdbx.FixtureStartupDeleteRow(w.store, 2, hkCur0) == nil, "del cur rank2 h0")
		res, ev := w.runProbeUnchanged(t, newHistoryTestGrant(historyGenerousBudget()), nil)
		logicalMDBXAssert(t, res.fail.Kind == ImageCompleteHistoryFailureIndexDamageV1 && res.fail.Disposition == ImageCompleteHistoryDispositionTargetIndexV1 && res.fail.Localization == ImageCompleteHistoryLocalizationTargetIndexCandidateV1 && res.fail.Field == ImageCompleteHistoryFieldMissingRowV1 && res.fail.Rank == 2 && res.fail.Role == ImageSeedRoleCurrentV1 && res.fail.Generation == 3 && res.fail.HasHeight && res.fail.Height == 0 && bytes.Equal(res.fail.Key, hkCur0) && any(res.fail.Cause) == any(errImageCompleteHistoryIndex) && ev.OldGets[3] == 0, "del cur r2 h0: %+v ev=%+v", res.fail, ev)
	})

	t.Run("wrong_work_cur_rank2_h0", func(t *testing.T) {
		var workFails [2]ImageCompleteHistoryFailureV1
		for i, delRank3 := range []bool{false, true} {
			w := cloneHistoryArchiveWorld(t, 720)
			hkCur0, f0, f1 := fixtureHeightKey(t, w.dest.TargetCurrentID, 0), w.hpath.facts[0], w.hpath.facts[1]
			logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.store, 2, hkCur0, mdbx.ChainValue(f0.Hash, f0.Parent, f1.CumulativeChainwork)) == nil, "seed bad work")
			if delRank3 {
				logicalMDBXAssert(t, mdbx.FixtureStartupDeleteRow(w.store, 3, f0.Hash[:]) == nil, "del rank3")
			}
			res, ev := w.runProbeUnchanged(t, newHistoryTestGrant(historyGenerousBudget()), nil)
			logicalMDBXAssert(t, res.fail.Kind == ImageCompleteHistoryFailureIndexDamageV1 && res.fail.Disposition == ImageCompleteHistoryDispositionTargetIndexV1 && res.fail.Localization == ImageCompleteHistoryLocalizationTargetIndexCandidateV1 && res.fail.Field == ImageCompleteHistoryFieldIndexWorkV1 && res.fail.Rank == 2 && res.fail.Role == ImageSeedRoleCurrentV1 && res.fail.Generation == 3 && res.fail.HasHeight && res.fail.Height == 0 && bytes.Equal(res.fail.Key, hkCur0) && any(res.fail.Cause) == any(errImageCompleteHistoryIndex) && ev.OldGets[3] == 0, "bad work delRank3=%v: %+v ev=%+v", delRank3, res.fail, ev)
			workFails[i] = *res.fail
		}
		logicalMDBXAssert(t, workFails[0].Kind == workFails[1].Kind && workFails[0].Disposition == workFails[1].Disposition && workFails[0].Localization == workFails[1].Localization && workFails[0].Field == workFails[1].Field && workFails[0].Rank == workFails[1].Rank && workFails[0].Role == workFails[1].Role && workFails[0].Generation == workFails[1].Generation && workFails[0].HasHeight == workFails[1].HasHeight && workFails[0].Height == workFails[1].Height && workFails[0].Hash == workFails[1].Hash && bytes.Equal(workFails[0].Key, workFails[1].Key) && workFails[0].LawErr == workFails[1].LawErr && any(workFails[0].Cause) == any(workFails[1].Cause), "bad work cause diverged with rank 3 deletion")
	})

	t.Run("wrong_parent_cur_rank2_h0", func(t *testing.T) {
		w := cloneHistoryArchiveWorld(t, 720)
		hkCur0, f0, f1 := fixtureHeightKey(t, w.dest.TargetCurrentID, 0), w.hpath.facts[0], w.hpath.facts[1]
		logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.store, 2, hkCur0, mdbx.ChainValue(f0.Hash, f1.Hash, f0.CumulativeChainwork)) == nil, "seed bad parent")
		res, ev := w.runProbeUnchanged(t, newHistoryTestGrant(historyGenerousBudget()), nil)
		logicalMDBXAssert(t, res.fail.Kind == ImageCompleteHistoryFailureIndexDamageV1 && res.fail.Disposition == ImageCompleteHistoryDispositionTargetIndexV1 && res.fail.Localization == ImageCompleteHistoryLocalizationTargetIndexCandidateV1 && res.fail.Field == ImageCompleteHistoryFieldIndexParentV1 && res.fail.Rank == 2 && res.fail.Role == ImageSeedRoleCurrentV1 && res.fail.Generation == 3 && res.fail.HasHeight && res.fail.Height == 0 && bytes.Equal(res.fail.Key, hkCur0) && any(res.fail.Cause) == any(errImageCompleteHistoryIndex) && ev.OldGets[3] == 0, "bad parent: %+v ev=%+v", res.fail, ev)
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
				hkCur0, f0, f1 := fixtureHeightKey(t, w.dest.TargetCurrentID, 0), w.hpath.facts[0], w.hpath.facts[1]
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
			res, ev := w.runProbeUnchanged(t, newHistoryTestGrant(historyGenerousBudget()), nil)
			logicalMDBXAssert(t, res.fail.Kind == ImageCompleteHistoryFailureIndexDamageV1 && res.fail.Disposition == ImageCompleteHistoryDispositionTargetIndexV1 && res.fail.Localization == ImageCompleteHistoryLocalizationTargetIndexCandidateV1 && res.fail.Field == tc.field && res.fail.Rank == tc.rank && res.fail.Role == ImageSeedRoleCurrentV1 && res.fail.Generation == 3 && res.fail.HasHeight && res.fail.Height == 0 && bytes.Equal(res.fail.Key, wantKey) && any(res.fail.Cause) == any(errImageCompleteHistoryIndex) && ev.OldGets[3] == 0, "%s: %+v ev=%+v", tc.name, res.fail, ev)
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
			k := fixtureOwnerKey(t, tc.gen, w.hpath.facts[0].Hash)
			if tc.rank == 2 {
				k = fixtureHeightKey(t, tc.gen, 0)
			}
			logicalMDBXAssert(t, mdbx.FixtureStartupDeleteRow(w.store, tc.rank, k) == nil, "del %s", tc.name)
			res, ev := w.runProbeUnchanged(t, newHistoryTestGrant(historyGenerousBudget()), nil)
			logicalMDBXAssert(t, res.fail.Kind == ImageCompleteHistoryFailureIndexDamageV1 && res.fail.Disposition == ImageCompleteHistoryDispositionTargetIndexV1 && res.fail.Localization == ImageCompleteHistoryLocalizationTargetIndexCandidateV1 && res.fail.Field == ImageCompleteHistoryFieldMissingRowV1 && res.fail.Rank == tc.rank && res.fail.Role == tc.role && res.fail.Generation == tc.gen && res.fail.HasHeight && res.fail.Height == 0 && bytes.Equal(res.fail.Key, k) && any(res.fail.Cause) == any(errImageCompleteHistoryIndex) && ev.OldGets[3] == 0, "%s: %+v", tc.name, res.fail)
		}

		// Simultaneous CURRENT and LAG rank-2 genesis deletion reports CURRENT first after one rank-2 Get.
		wBoth := cloneHistoryArchiveWorld(t, 721)
		curKey, lagKey := fixtureHeightKey(t, 3, 0), fixtureHeightKey(t, 4, 0)
		logicalMDBXAssert(t, mdbx.FixtureStartupDeleteRow(wBoth.store, 2, curKey) == nil && mdbx.FixtureStartupDeleteRow(wBoth.store, 2, lagKey) == nil, "del cur+lag r2 h0")
		resBoth, evBoth := wBoth.runProbeUnchanged(t, newHistoryTestGrant(historyGenerousBudget()), nil)
		logicalMDBXAssert(t, resBoth.fail.Kind == ImageCompleteHistoryFailureIndexDamageV1 && resBoth.fail.Disposition == ImageCompleteHistoryDispositionTargetIndexV1 && resBoth.fail.Localization == ImageCompleteHistoryLocalizationTargetIndexCandidateV1 && resBoth.fail.Field == ImageCompleteHistoryFieldMissingRowV1 && resBoth.fail.Rank == 2 && resBoth.fail.Role == ImageSeedRoleCurrentV1 && resBoth.fail.Generation == 3 && resBoth.fail.HasHeight && resBoth.fail.Height == 0 && bytes.Equal(resBoth.fail.Key, curKey) && any(resBoth.fail.Cause) == any(errImageCompleteHistoryIndex) && evBoth.OldGets[2] == 1 && evBoth.OldGets[3] == 0, "del cur+lag r2 h0: %+v ev=%+v", resBoth.fail, evBoth)
	})

	t.Run("altered_rank4_body_commitments", func(t *testing.T) {
		w := cloneHistoryArchiveWorld(t, 721)
		bad := bytes.Clone(w.hpath.bodies[0])
		bad[len(bad)-1] ^= 0x01
		logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.store, 4, w.hpath.facts[0].Hash[:], bad) == nil, "flip r4")
		res, _ := w.runProbeUnchanged(t, newHistoryTestGrant(historyGenerousBudget()), nil)
		logicalMDBXAssert(t, res.fail.Kind == ImageCompleteHistoryFailureSharedDamageV1 && res.fail.Disposition == ImageCompleteHistoryDispositionIntegrityV1 && res.fail.Localization == ImageCompleteHistoryLocalizationNonLocalizableV1 && res.fail.Field == ImageCompleteHistoryFieldBodyCommitmentsV1 && res.fail.Rank == 4 && res.fail.HasHeight && res.fail.Height == 0 && bytes.Equal(res.fail.Key, w.hpath.facts[0].Hash[:]), "altered rank4 body: fail=%+v", res.fail)
	})

	t.Run("archive_shared_header_and_body_damage", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			rank  uint8
			field ImageCompleteHistoryFieldV1
			val   func(*historyTestWorld) []byte
		}{
			{"del_rank3_h0", 3, ImageCompleteHistoryFieldMissingRowV1, nil},
			{"sub_rank3_h1_at_h0", 3, ImageCompleteHistoryFieldSharedHeaderBytesV1, func(w *historyTestWorld) []byte { return w.hpath.facts[1].RawHeader[:] }},
			{"del_rank4_h0", 4, ImageCompleteHistoryFieldMissingRowV1, nil},
			{"sub_consistent_h1_body_at_h0", 4, ImageCompleteHistoryFieldBodyHeaderBindingV1, func(w *historyTestWorld) []byte {
				logicalMDBXAssert(t, ValidateInitial148BlockBodyCommitments(w.hpath.bodies[1]) == nil, "h1 body valid")
				return w.hpath.bodies[1]
			}},
			{"header_only_148_rank4_h0", 4, ImageCompleteHistoryFieldBodyCommitmentsV1, func(w *historyTestWorld) []byte { return w.hpath.facts[0].RawHeader[:] }},
			{"trailing_byte_299_rank4_h0", 4, ImageCompleteHistoryFieldBodyCommitmentsV1, func(w *historyTestWorld) []byte { return append(bytes.Clone(w.hpath.bodies[0]), 0x00) }},
		} {
			w := cloneHistoryArchiveWorld(t, 721)
			if tc.val == nil {
				logicalMDBXAssert(t, mdbx.FixtureStartupDeleteRow(w.store, tc.rank, w.hpath.facts[0].Hash[:]) == nil, "del %s", tc.name)
			} else {
				logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.store, tc.rank, w.hpath.facts[0].Hash[:], tc.val(w)) == nil, "seed %s", tc.name)
			}
			res, _ := w.runProbeUnchanged(t, newHistoryTestGrant(historyGenerousBudget()), nil)
			logicalMDBXAssert(t, res.fail.Kind == ImageCompleteHistoryFailureSharedDamageV1 && res.fail.Disposition == ImageCompleteHistoryDispositionIntegrityV1 && res.fail.Localization == ImageCompleteHistoryLocalizationNonLocalizableV1 && res.fail.Field == tc.field && res.fail.Rank == tc.rank && res.fail.HasHeight && res.fail.Height == 0 && bytes.Equal(res.fail.Key, w.hpath.facts[0].Hash[:]), "%s: fail=%+v", tc.name, res.fail)
		}

		// Multi-window body (>65536 bytes) executes open plus two ReadAt calls before commitment refusal.
		wMulti := cloneHistoryArchiveWorld(t, 721)
		multiBody := make([]byte, historyBodyWindowBytes+1)
		copy(multiBody, wMulti.hpath.bodies[0])
		logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(wMulti.store, 4, wMulti.hpath.facts[0].Hash[:], multiBody) == nil, "seed multi-window body")
		gMulti := newHistoryTestGrant(historyGenerousBudget())
		resMulti, evMulti := wMulti.runProbeUnchanged(t, gMulti, nil)
		logicalMDBXAssert(t, resMulti.fail.Kind == ImageCompleteHistoryFailureSharedDamageV1 && resMulti.fail.Field == ImageCompleteHistoryFieldBodyCommitmentsV1 && evMulti.OldGets[4] == 3 && gMulti.Spent().BodyVisits == 1 && gMulti.Spent().BodyBytes == historyBodyWindowBytes+1 && gMulti.Spent().PointReads == 4+5+1+2, "multi-window body: fail=%+v ev=%+v spent=%+v", resMulti.fail, evMulti, gMulti.Spent())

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
			before, g := w.captureOld(t), newHistoryTestGrant(historyGenerousBudget())
			var res historyRunResult
			gets, fErr := mdbx.FixtureBodySecondGetEIO(w.store, 4, genKey, func() {
				res = w.runInPlanner(t, context.Background(), uint64(220), newHistoryTestSource(220, w.hpath.facts), g, historyOneRowLimits(), nil, nil)
			})
			logicalMDBXAssert(t, fErr == nil && gets == 1 && res.fail.Kind == ImageCompleteHistoryFailureSharedDamageV1 && res.fail.Disposition == ImageCompleteHistoryDispositionIntegrityV1 && res.fail.Field == ImageCompleteHistoryFieldRowWidthV1 && res.fail.Rank == 4 && bytes.Equal(res.fail.Key, genKey) && res.fail.HasHeight && res.fail.Height == 0 && res.fail.Hash == w.hpath.facts[0].Hash && g.Spent().BodyVisits == 1 && g.Spent().BodyBytes == 0, "width %d: gets=%d fErr=%v fail=%+v spent=%+v", badLen, gets, fErr, res.fail, g.Spent())
			w.assertUnchangedOld(t, before)
		}
	})
}

func TestImageCompleteHistoryMDBXFixtureFaults(t *testing.T) {
	t.Run("body_frame_lane_and_aggregate_shortage_then_exact_fit", func(t *testing.T) {
		const laneExactFit, aggExactFit uint64 = mdbx.LaneMaxBytes - (imageCompleteHistoryTempHoldV1 + retainedBodyFrameV1), mdbx.MinReservationLimit - (imageCompleteHistoryTempHoldV1 + retainedBodyFrameV1)
		logicalMDBXAssert(t, laneExactFit == 9_759_265 && aggExactFit == 660_454_450, "headroom constants %d %d", laneExactFit, aggExactFit)
		runHeld := func(w *historyTestWorld, attempt, liveL, extra uint64, g *ImageCompleteHistoryGrantV1, expectOK bool) (res historyRunResult) {
			logicalMDBXAssert(t, w.owner.WithOperation(mdbx.LaneOperation, func(acc *mdbx.OperationAccount) error {
				return acc.WithReservation(liveL, func() error {
					exec := func() error {
						res.truth, res.stage, res.idx, res.uErr = w.store.UpdateImageV1(acc, func(r *mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
							in := w.planInput(r, acc, attempt, newHistoryTestSource(attempt, w.hpath.facts), g, historyOneRowLimits())
							if res.cov, res.fail, res.err = in.CheckHistoryMDBX(context.Background()); expectOK {
								logicalMDBXAssert(t, res.err == nil && res.fail == nil && res.cov.IsValid() && res.cov.Expire(), "exact fit %d: fail=%+v err=%v", attempt, res.fail, res.err)
								return mdbx.TreeImagePublicationV1{}, errHistoryTestStop
							}
							return mdbx.TreeImagePublicationV1{}, res.err
						})
						return nil
					}
					if extra == 0 {
						return exec()
					}
					err := acc.WithReservation(extra, exec)
					logicalMDBXAssert(t, err == nil && mdbx.FixtureReservationLive(w.owner) == liveL, "held live=%d want=%d", mdbx.FixtureReservationLive(w.owner), liveL)
					return err
				})
			}) == nil, "held op %d", attempt)
			return res
		}
		assertShort := func(tag string, w *historyTestWorld, res historyRunResult, g *ImageCompleteHistoryGrantV1, gets uint32, fErr error, genKey []byte, step2Hash, wantLive uint64) {
			sp := g.Spent()
			logicalMDBXAssert(t, fErr == nil && gets == 0 && res.cov == (ImageCompleteHistoryCoverageV1{}) && res.fail != nil && res.fail.Kind == ImageCompleteHistoryFailureCapacityV1 && res.fail.Disposition == ImageCompleteHistoryDispositionStorageCapacityV1 && res.fail.Rank == 4 && bytes.Equal(res.fail.Key, genKey) && res.fail.HasHeight && res.fail.Height == 0 && res.fail.Hash == w.hpath.facts[0].Hash && mdbx.IsOperationReservationCapacity(res.err) && res.truth == mdbx.CommitTruthOld && mdbx.FixtureReservationLive(w.owner) == wantLive && sp.BodyVisits == 0 && sp.BodyBytes == 0 && sp.PointReads == 9 && sp.HeaderLookups == 1 && sp.Comparisons == 11 && sp.Work == 13 && sp.HashBytes == step2Hash+mdbx.Initial148HeaderBytes, "%s: gets=%d fErr=%v fail=%+v err=%v live=%d spent=%+v", tag, gets, fErr, res.fail, res.err, mdbx.FixtureReservationLive(w.owner), sp)
		}

		// Lane 1 byte short (with liveL held on account) -> zero rank-4 Gets, released holds, then immediate exact-fit validates 721 bodies.
		wLane := cloneHistoryArchiveWorld(t, 721)
		beforeLane, genKey := wLane.captureOld(t), bytes.Clone(wLane.hpath.facts[0].Hash[:])
		step2Hash, liveL := historyStep2Hash(historyCheckpointLen(t, wLane.cp)), historyLiveBackingBytes(t, wLane)
		logicalMDBXAssert(t, liveL >= 187_460 && liveL < laneExactFit, "liveL=%d", liveL)
		gLaneShort := newHistoryTestGrant(historyGenerousBudget())
		var laneRes historyRunResult
		gets, fErr := mdbx.FixtureBodySecondGetEIO(wLane.store, 4, genKey, func() {
			laneRes = runHeld(wLane, 301, liveL, laneExactFit-liveL+1, gLaneShort, false)
		})
		assertShort("lane short", wLane, laneRes, gLaneShort, gets, fErr, genKey, step2Hash, 0)
		wLane.assertUnchangedOld(t, beforeLane)
		gFit := newHistoryTestGrant(historyGenerousBudget())
		rFit := runHeld(wLane, 302, liveL, laneExactFit-liveL, gFit, true)
		logicalMDBXAssert(t, rFit.truth == mdbx.CommitTruthOld && rFit.stage == mdbx.UpdateStagePrewrite && rFit.idx == -1 && any(rFit.uErr) == any(errHistoryTestStop) && gFit.Spent().BodyVisits == 721 && mdbx.FixtureReservationLive(wLane.owner) == 0, "lane exact fit post")

		// Aggregate R_MIN 1 byte short (competitor aggExactFit-liveL+1 + caller liveL) -> zero rank-4 Gets, then immediate exact-fit validates 721 bodies.
		wAgg := cloneHistoryArchiveWorld(t, 721)
		beforeAgg, liveAgg := wAgg.captureOld(t), historyLiveBackingBytes(t, wAgg)
		gAggShort := newHistoryTestGrant(historyGenerousBudget())
		var aggRes historyRunResult
		rtCharges(t, wAgg.owner, aggExactFit-liveAgg+1, func() {
			getsA, fErrA := mdbx.FixtureBodySecondGetEIO(wAgg.store, 4, genKey, func() {
				aggRes = runHeld(wAgg, 303, liveAgg, 0, gAggShort, false)
			})
			assertShort("agg short", wAgg, aggRes, gAggShort, getsA, fErrA, genKey, step2Hash, aggExactFit-liveAgg+1)
		})
		logicalMDBXAssert(t, mdbx.FixtureReservationLive(wAgg.owner) == 0, "agg short cleanup live")
		wAgg.assertUnchangedOld(t, beforeAgg)
		rtCharges(t, wAgg.owner, aggExactFit-liveAgg, func() {
			gAgg := newHistoryTestGrant(historyGenerousBudget())
			rAgg := runHeld(wAgg, 304, liveAgg, 0, gAgg, true)
			logicalMDBXAssert(t, rAgg.truth == mdbx.CommitTruthOld && rAgg.stage == mdbx.UpdateStagePrewrite && rAgg.idx == -1 && any(rAgg.uErr) == any(errHistoryTestStop) && gAgg.Spent().BodyVisits == 721 && mdbx.FixtureReservationLive(wAgg.owner) == aggExactFit-liveAgg, "agg exact fit post")
		})
		logicalMDBXAssert(t, mdbx.FixtureReservationLive(wAgg.owner) == 0, "agg exact fit cleanup live")
	})

	t.Run("body_bytes_297_stops_before_readat", func(t *testing.T) {
		w := cloneHistoryArchiveWorld(t, 721)
		before, genKey := w.captureOld(t), bytes.Clone(w.hpath.facts[0].Hash[:])
		g := fixtureGrant(func(b *ImageCompleteHistoryBudgetV1) { b.BodyBytes = 297 })
		var res historyRunResult
		gets, fErr := mdbx.FixtureBodySecondGetEIO(w.store, 4, genKey, func() {
			res = w.runInPlanner(t, context.Background(), uint64(310), newHistoryTestSource(310, w.hpath.facts), g, historyOneRowLimits(), nil, nil)
		})
		logicalMDBXAssert(t, fErr == nil && gets == 1 && res.fail.Kind == ImageCompleteHistoryFailureCapacityV1 && res.fail.Rank == 4 && bytes.Equal(res.fail.Key, genKey) && res.fail.HasHeight && res.fail.Height == 0 && res.fail.Hash == w.hpath.facts[0].Hash && res.fail.Cause != nil && g.Spent().PointReads == 10 && g.Spent().BodyVisits == 1 && g.Spent().BodyBytes == 0, "297 body bytes: gets=%d fErr=%v fail=%+v spent=%+v", gets, fErr, res.fail, g.Spent())
		w.assertUnchangedOld(t, before)

		wBV, gBV := cloneHistoryArchiveWorld(t, 721), fixtureGrant(func(b *ImageCompleteHistoryBudgetV1) { b.BodyVisits = 1 })
		resBV, evBV := wBV.runProbeUnchanged(t, gBV, nil)
		logicalMDBXAssert(t, resBV.fail.Kind == ImageCompleteHistoryFailureCapacityV1 && resBV.fail.Rank == 4 && bytes.Equal(resBV.fail.Key, wBV.hpath.facts[1].Hash[:]) && resBV.fail.HasHeight && resBV.fail.Height == 1 && resBV.fail.Hash == wBV.hpath.facts[1].Hash && gBV.Spent().BodyVisits == 1 && evBV.OldGets[4] == 2, "body visits 1: fail=%+v spent=%+v ev=%+v", resBV.fail, gBV.Spent(), evBV)
	})

	t.Run("body_second_get_eio_preserves_pointer_and_consumes_store", func(t *testing.T) {
		w := cloneHistoryArchiveWorld(t, 721)
		genKey, step2Hash := bytes.Clone(w.hpath.facts[0].Hash[:]), historyStep2Hash(historyCheckpointLen(t, w.cp))
		g := newHistoryTestGrant(historyGenerousBudget())
		var res historyRunResult
		gets, fErr := mdbx.FixtureBodySecondGetEIO(w.store, 4, genKey, func() {
			res = w.runInPlanner(t, context.Background(), uint64(311), newHistoryTestSource(311, w.hpath.facts), g, historyOneRowLimits(), nil, nil)
		})
		ee, sp := fixtureAssertEngineErrPtr(t, res.uErr, res.err), g.Spent()
		logicalMDBXAssert(t, fErr == nil && gets == 2 && res.fail.Kind == ImageCompleteHistoryFailureNativeReadV1 && res.fail.Disposition == ImageCompleteHistoryDispositionIncompleteReadV1 && res.fail.Localization == ImageCompleteHistoryLocalizationNoneV1 && res.fail.Rank == 4 && bytes.Equal(res.fail.Key, genKey) && res.fail.HasHeight && res.fail.Height == 0 && res.fail.Hash == w.hpath.facts[0].Hash && any(res.fail.Cause) == any(error(ee)) && ee.Operation == "get" && ee.Class == mdbx.EngineIO && ee.Code == 5 && sp.BodyVisits == 1 && sp.PointReads == 11 && sp.BodyBytes == 298 && sp.HashBytes == step2Hash+mdbx.Initial148HeaderBytes && sp.HeaderLookups == 1 && sp.Work == 15, "second get EIO: gets=%d fErr=%v fail=%+v ee=%+v spent=%+v", gets, fErr, res.fail, ee, sp)
		fixtureAssertConsumedStore(t, w, ee)
	})

	t.Run("zero_limit_and_overflow_zero_native_reads", func(t *testing.T) {
		w, zeroReads := cloneHistoryArchiveWorld(t, 721), [8]uint64{}
		gZero := fixtureGrant(func(b *ImageCompleteHistoryBudgetV1) { b.PointReads = 0 })
		rZero, evZero := w.runProbeUnchanged(t, gZero, nil)
		logicalMDBXAssert(t, rZero.fail.Kind == ImageCompleteHistoryFailureLimitsV1 && rZero.fail.Disposition == ImageCompleteHistoryDispositionStorageCapacityV1 && rZero.fail.Localization == ImageCompleteHistoryLocalizationNoneV1 && gZero.Spent() == (ImageCompleteHistoryBudgetV1{}) && evZero.OldGets == zeroReads && evZero.OldPulls == zeroReads && evZero.NodeGets == 0 && evZero.NodePulls == 0, "zero limit probe: fail=%+v ev=%+v", rZero.fail, evZero)

		gOv := fixtureGrant(func(b *ImageCompleteHistoryBudgetV1) { b.PointReads = math.MaxUint64 })
		gOv.state.spent.PointReads = math.MaxUint64
		rOv, evOv := w.runProbeUnchanged(t, gOv, nil)
		logicalMDBXAssert(t, rOv.fail.Kind == ImageCompleteHistoryFailureOverflowV1 && rOv.fail.Disposition == ImageCompleteHistoryDispositionStorageCapacityV1 && rOv.fail.Localization == ImageCompleteHistoryLocalizationNoneV1 && bytes.Equal(rOv.fail.Key, []byte{0x00}) && gOv.Spent().PointReads == math.MaxUint64 && evOv.OldGets == zeroReads && evOv.OldPulls == zeroReads && evOv.NodeGets == 0 && evOv.NodePulls == 0, "overflow probe: fail=%+v ev=%+v", rOv.fail, evOv)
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
			k, gEIO := tc.key(w), newHistoryTestGrant(historyGenerousBudget())
			res, ev := w.runWithProbe(t, mdbx.SelectedDamageGetEIO, tc.rank, k, gEIO, nil)
			ee := fixtureAssertEngineErrPtr(t, res.uErr, res.err)
			logicalMDBXAssert(t, res.fail.Kind == ImageCompleteHistoryFailureNativeReadV1 && res.fail.Disposition == ImageCompleteHistoryDispositionIncompleteReadV1 && res.fail.Rank == tc.rank && ev.Faults == 1 && gEIO.Spent().PointReads == tc.wantPR && (tc.rank != 4 || (gEIO.Spent().BodyVisits == 1 && gEIO.Spent().BodyBytes == 0)), "%s: fail=%+v ee=%+v ev=%+v spent=%+v", tc.name, res.fail, ee, ev, gEIO.Spent())
			fixtureAssertConsumedStore(t, w, ee)
		}

		// Native EIO during PrefixPage: bound is charged before call while observed pulls stay zero.
		wPull := cloneHistoryArchiveWorld(t, 720)
		gPull, pref := newHistoryTestGrant(historyGenerousBudget()), binary.BigEndian.AppendUint64(nil, wPull.dest.TargetCurrentID)
		resPull, evPull := wPull.runWithProbe(t, mdbx.SelectedDamageStartupPullEIO, 2, pref, gPull, nil)
		eePull := fixtureAssertEngineErrPtr(t, resPull.uErr, resPull.err)
		logicalMDBXAssert(t, resPull.fail.Kind == ImageCompleteHistoryFailureNativeReadV1 && resPull.fail.Rank == 2 && evPull.Faults == 1 && gPull.Spent().RangePages == 1 && gPull.Spent().CursorPulls == 2 && gPull.Spent().PageBytes == 120 && gPull.Observed().CompletedRows == 0 && gPull.Observed().ObservedPulls == 0, "pull EIO: fail=%+v spent=%+v obs=%+v", resPull.fail, gPull.Spent(), gPull.Observed())
		fixtureAssertConsumedStore(t, wPull, eePull)
	})

	t.Run("readat_window_and_post_page_cancellation", func(t *testing.T) {
		var ticks atomic.Int64
		clockAt := func(owner *mdbx.OperationReservationOwner, expireTick, bodyFrom int64) func() time.Time {
			ticks.Store(0)
			return func() time.Time {
				n, want := ticks.Add(1), imageCompleteHistoryTempHoldV1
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

		// Tick 27 stops after retainedBodyFrameV1 hold before VisitLargeImageV1; tick 31 stops before window-0 debit and ReadAt.
		var genKey []byte
		for _, tc := range []struct {
			name                     string
			tick                     int64
			wantGets                 uint32
			wantBV, wantPR, wantWork uint64
		}{
			{"post-body-hold", 27, 0, 0, 9, 13},
			{"window-0", 31, 1, 1, 10, 14},
		} {
			w := cloneHistoryArchiveWorld(t, 720)
			before, k := w.captureOld(t), bytes.Clone(w.hpath.facts[0].Hash[:])
			genKey = k
			g := NewImageCompleteHistoryGrantWithClockV1(historyFixedDeadline, historyGenerousBudget(), clockAt(w.owner, tc.tick, 27))
			var r historyRunResult
			gets, fErr := mdbx.FixtureBodySecondGetEIO(w.store, 4, genKey, func() {
				r = w.runInPlanner(t, context.Background(), uint64(319), newHistoryTestSource(319, w.hpath.facts), g, historyOneRowLimits(), nil, nil)
			})
			sp := g.Spent()
			logicalMDBXAssert(t, fErr == nil && gets == tc.wantGets && r.fail.Kind == ImageCompleteHistoryFailureCanceledV1 && errors.Is(r.err, context.DeadlineExceeded) && r.fail.Rank == 4 && bytes.Equal(r.fail.Key, genKey) && sp.BodyVisits == tc.wantBV && sp.PointReads == tc.wantPR && sp.BodyBytes == 0 && sp.Work == tc.wantWork && ticks.Load() == tc.tick && mdbx.FixtureReservationLive(w.owner) == 0, "%s cancel: gets=%d fErr=%v fail=%+v spent=%+v", tc.name, gets, fErr, r.fail, sp)
			w.assertUnchangedOld(t, before)
		}

		// Tick 33 cancels between window 0 and window 1 of a 65537-byte body before window-1 debit and ReadAt.
		wMulti := cloneHistoryArchiveWorld(t, 721)
		multiBody := append(bytes.Clone(wMulti.hpath.bodies[0]), make([]byte, int(historyBodyWindowBytes)+1-len(wMulti.hpath.bodies[0]))...)
		logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(wMulti.store, 4, wMulti.hpath.facts[0].Hash[:], multiBody) == nil, "seed multi-window cancel body")
		gMulti := NewImageCompleteHistoryGrantWithClockV1(historyFixedDeadline, historyGenerousBudget(), clockAt(wMulti.owner, 33, 27))
		rMulti, evM := wMulti.runProbeUnchanged(t, gMulti, nil)
		spM := gMulti.Spent()
		logicalMDBXAssert(t, rMulti.fail.Kind == ImageCompleteHistoryFailureCanceledV1 && errors.Is(rMulti.err, context.DeadlineExceeded) && rMulti.fail.Rank == 4 && bytes.Equal(rMulti.fail.Key, genKey) && evM.OldGets[4] == 2 && spM.BodyVisits == 1 && spM.PointReads == 11 && spM.BodyBytes == historyBodyWindowBytes && spM.Work == 15 && ticks.Load() == 33 && mdbx.FixtureReservationLive(wMulti.owner) == 0, "window-1 cancel: fail=%+v ev=%+v spent=%+v", rMulti.fail, evM, spM)

		// Tick 13 on q=0 with a surplus rank-2 row stops right after PrefixPage before debit or surplus IndexDamageV1.
		wSurp := newHistoryTerminalWorld(t, 0x5c, 6, mdbx.StorageProfileArchiveV1, false, false, ImageReplacementNoneV1)
		f0, surpKey := wSurp.hpath.facts[0], fixtureHeightKey(t, wSurp.dest.TargetCurrentID, 0)
		logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(wSurp.store, 2, surpKey, mdbx.ChainValue(f0.Hash, f0.Parent, f0.CumulativeChainwork)) == nil, "seed q=0 surplus row")
		beforeS, gSurp := wSurp.captureOld(t), NewImageCompleteHistoryGrantWithClockV1(historyFixedDeadline, historyGenerousBudget(), clockAt(wSurp.owner, 13, 0))
		rSurp := wSurp.runInPlanner(t, context.Background(), uint64(322), newHistoryTestSource(322, wSurp.hpath.facts), gSurp, historyOneRowLimits(), nil, nil)
		spS, obsS := gSurp.Spent(), gSurp.Observed()
		logicalMDBXAssert(t, rSurp.fail.Kind == ImageCompleteHistoryFailureCanceledV1 && errors.Is(rSurp.err, context.DeadlineExceeded) && rSurp.fail.Rank == 2 && rSurp.fail.Role == ImageSeedRoleCurrentV1 && rSurp.fail.Generation == 3 && spS.RangePages == 1 && spS.Comparisons == 5 && spS.Work == 8 && obsS.CompletedRows == 1 && obsS.ObservedPulls == 2 && ticks.Load() == 13 && mdbx.FixtureReservationLive(wSurp.owner) == 0, "post-page surplus cancel: fail=%+v spent=%+v obs=%+v", rSurp.fail, spS, obsS)
		wSurp.assertUnchangedOld(t, beforeS)
	})

	t.Run("prefix_page_budget_denies_before_native_pull", func(t *testing.T) {
		w0, g0 := newHistoryTerminalWorld(t, 0x67, 6, mdbx.StorageProfileArchiveV1, false, false, ImageReplacementNoneV1), fixtureGrant(func(b *ImageCompleteHistoryBudgetV1) { b.CursorPulls = 1 })
		r0, ev0 := w0.runProbeUnchanged(t, g0, nil)
		logicalMDBXAssert(t, r0.fail.Kind == ImageCompleteHistoryFailureCapacityV1 && r0.fail.Rank == 2 && r0.fail.Role == ImageSeedRoleCurrentV1 && g0.Spent().RangePages == 0 && ev0.OldPulls == ([8]uint64{}), "q=0 1 pull denial: fail=%+v ev=%+v", r0.fail, ev0)

		w720, g720 := cloneHistoryArchiveWorld(t, 720), fixtureGrant(func(b *ImageCompleteHistoryBudgetV1) { b.RangePages = 2879 })
		r1, ev1 := w720.runProbeUnchanged(t, g720, nil)
		logicalMDBXAssert(t, r1.fail.Kind == ImageCompleteHistoryFailureCapacityV1 && r1.fail.Rank == 7 && r1.fail.Role == ImageSeedRoleLagV1 && g720.Spent().RangePages == 2879 && ev1.OldPulls == ([8]uint64{2: 2880, 7: 2878}), "q=720 2879 pages: fail=%+v ev=%+v", r1.fail, ev1)
		r2, ev2 := w720.runProbeUnchanged(t, g720, nil)
		logicalMDBXAssert(t, r2.fail.Kind == ImageCompleteHistoryFailureCapacityV1 && r2.fail.Rank == 2 && r2.fail.Role == ImageSeedRoleCurrentV1 && g720.Spent().RangePages == 2879 && g720.Spent().BodyVisits == 1440 && ev2.OldPulls == ([8]uint64{}), "q=720 retry 0 pulls: fail=%+v ev=%+v", r2.fail, ev2)
	})
}
