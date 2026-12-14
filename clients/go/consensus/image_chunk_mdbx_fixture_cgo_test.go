//go:build rubin_mdbx_fixture && cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

func TestImageChunkFixtureRetainedIdentity(t *testing.T) {
	w := newImageEntryWorld(t, 0x71)
	intent := imageEntryIntentFor(testHashByte(0x99), mdbx.StorageProfilePrunedV1, false, 0)
	imageEntrySeedPending(t, w, intent.Profile, intent.Profile, 5, logicalMDBXMust(intent.Encode()), nil)
	logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.store, 0, []byte{3}, intent.DatabaseID[:]) == nil, "foreign identity")
	checkImageEntryRead(t, w, t.Context(), imageEntryConfigFor(nil, 1), 1, btMeta(0x10, 1), nil, selectedSideIntegrity, errImageEntryDatabaseMismatch, 0)
}

type chunkSite struct {
	name string
	role mdbx.TreeRoleSelectorV1
	rank uint8
	key  []byte
}

func chunkSites(e UTXOImageEntry) []chunkSite {
	sites := make([]chunkSite, 10)
	sites[0].key, sites[1].key = []byte{2}, []byte{3}
	for i, g := range []uint64{3, 4} {
		role, key := mdbx.TreeRoleSelectorV1(g), btUTXOKey(g, e.Outpoint)
		sites[2+i] = chunkSite{"binding", role, 0, btMeta(0x11, g)}
		sites[4+i] = chunkSite{"counter", role, 0, btMeta(0x10, g)}
		sites[6+i] = chunkSite{"entry", role, 1, key}
		sites[8+i] = chunkSite{"leaf", role, 8, binary.BigEndian.AppendUint16(bytes.Clone(key), 0)}
	}
	return sites
}

func (w *chunkWorld) raw(t *testing.T, s chunkSite, value []byte) {
	t.Helper()
	var err error
	if value == nil {
		err = mdbx.FixtureStartupDeleteRow(w.store, s.rank, s.key)
	} else {
		err = mdbx.FixtureSeedRawRow(w.store, s.rank, s.key, value)
	}
	logicalMDBXAssert(t, err == nil, "seed %x %v", s.key, err)
}

func (w *chunkWorld) retained(t *testing.T, alias ImagePrefixSessionV1, cp ImageCheckpointV1, live, open bool, want error, abort ...uint32) {
	t.Helper()
	one, two := w.cfg.Session.IsValid(), alias.IsValid()
	match, copyMatch := w.cfg.Session.MatchesLineage(w.store, cp), alias.MatchesLineage(w.store, cp)
	calls := 0
	view := func(*mdbx.Reader) error { calls++; return nil }
	next := w.store.View(view)
	logicalMDBXAssert(t, one == live && two == live && (match == nil) == live && (copyMatch == nil) == live, "live %t %t lineage %v %v", one, two, match, copyMatch)
	logicalMDBXAssert(t, live || any(match) == any(errImageSessionInvalid) && any(copyMatch) == any(errImageSessionInvalid), "lineage cause")
	if len(abort) != 0 && want == nil {
		btfAbortResult(t, next, abort[0], nil)
		want = w.store.View(view)
	}
	released := open && next == nil || !open && any(want) == any(next)
	logicalMDBXAssert(t, open == w.store.IsOpenV1() && calls == int(boolByte(open)) && released, "next view calls %d %v want %v", calls, next, want)
}

type chunkRead struct {
	site, armed      chunkSite
	result, decision string
	cause            error
	scenario         mdbx.SelectedDamageScenario
	width            []byte
	excluded         bool
}

// Raw checks avoid reading through a recorded native width failure.
func (w *chunkWorld) damagedImage(t *testing.T, tc chunkRead, original chunkSnapshot) {
	t.Helper()
	omit := map[uint8][]byte{0: tc.site.key}[tc.site.rank]
	logicalMDBXAssert(t, reflect.DeepEqual(original.meta, w.snapshot(t, omit)), "metadata or row count changed")
	for i, rows := range original.rows {
		for _, row := range rows {
			rank := []uint8{1, 8}[i%2]
			if rank == tc.site.rank && bytes.Equal(row.Key, tc.site.key) {
				row.Value = tc.width
			}
			ok, err := mdbx.FixtureRawRowEqual(w.store, rank, row.Key, row.Value)
			logicalMDBXAssert(t, ok && err == nil, "damaged role %d key %x changed %v", i, row.Key, err)
		}
	}
	ok, err := mdbx.FixtureRawRowEqual(w.store, tc.site.rank, tc.site.key, tc.width)
	logicalMDBXAssert(t, ok && err == nil, "damaged value %x %v", tc.site.key, err)
}

func (w *chunkWorld) readFailure(t *testing.T, lo int, tc chunkRead) {
	t.Helper()
	in := w.input(t, lo, lo+1, true)
	cp, _, _ := w.expected(lo)
	pre, alias := w.image(t), *w.cfg.Session
	if tc.width != nil {
		w.raw(t, tc.site, tc.width)
		if tc.site.rank == 0 {
			pre.meta = w.snapshot(t, tc.site.key)
		}
		w.damagedImage(t, tc, pre)
	}
	before, lookups := w.view.viewReadCalls.Load(), 0
	p, r := w.view.counts()
	w.cfg.Rotation = testImageRotation{createFn: func(uint64) *NativeSuiteSet { lookups++; return NewNativeSuiteSet(1) }}
	w.view.version++
	if tc.excluded {
		prior, bad := newChunkInput(t, w.entries, "pruned", 1, true)
		bad.interval.Entries[0].Entry.Value = 0
		prior.reject(t, t.Context(), bad, chunkOld, "image_semantics", 1)
		w.cfg.Choice = prior.cfg.Choice
	}
	if tc.excluded || tc.site.name == "entry" || (tc.site.key == nil && tc.armed.name == "entry") {
		in.interval.Entries[0].Entry.CreationHeight = 721
	}
	scenario := cmp.Or(tc.scenario, map[bool]mdbx.SelectedDamageScenario{false: mdbx.SelectedDamageProbeOnly, true: mdbx.SelectedDamageGetEIO}[tc.armed.key != nil])
	var out ImageChunkOutcomeV1
	ev, err := mdbx.FixtureSelectedDamage(w.store, w.owner, scenario, tc.armed.rank, tc.armed.key, func() { out = w.attempt(t.Context(), in) })
	clean := tc.scenario == 0 && tc.width == nil
	w.retained(t, alias, cp, clean, clean, out.Err)
	checkChunkOld(t, out, tc.result, "")
	logicalMDBXAssert(t, out.Site == tc.site.name && out.Role == tc.site.role && out.Decision == tc.decision, "read disposition %+v", out)
	logicalMDBXAssert(t, tc.cause == nil || any(out.Cause) == any(tc.cause), "read cause %v want %v", out.Cause, tc.cause)
	logicalMDBXAssert(t, any(tc.cause) != any(errImageEnvelopeInvalid) || out.Err.Error() == "IMAGE chunk planner decision" && any(out.Err) != any(out.Cause), "envelope refusal %+v", out)
	logicalMDBXAssert(t, any(tc.cause) != any(errImageChunkPhase) || out.Cause.Error() == "store phase not eligible for IMAGE Tag 2 append", "chunk phase %v", out.Cause)
	p2, r2 := w.view.counts()
	logicalMDBXAssert(t, ev.BeginOld == 1 && ev.OldAborts == 1 && ev.BeginWrite == 0 && ev.Commits == 0 && p == p2 && r == r2 && before == w.view.viewReadCalls.Load() && lookups == 0 && w.cfg.Choice.Excluded() == tc.excluded && mdbx.FixtureReservationLive(w.owner) == 0, "later effects %+v calls %d", ev, lookups)
	if tc.scenario == 0 && tc.armed.key != nil {
		logicalMDBXAssert(t, ev.Faults == 0 && err != nil && err.Error() == "selected damage fixture site was not reached exactly as armed", "later get %x %+v %v", tc.armed.key, ev, err)
	} else {
		logicalMDBXAssert(t, err == nil, "native evidence %+v %v", ev, err)
	}
	if !clean {
		parts := genesisMDBXCauses(out.Err)
		if tc.scenario == mdbx.SelectedDamageAbortEIO || tc.scenario == mdbx.SelectedDamageGetAbortEIO {
			logicalMDBXAssert(t, len(parts) == 2 && out.Decision == "", "joined abort %v", parts)
			_ = chunkEngine(t, parts[1], mdbx.EngineIO, "abort", 5)
		} else {
			logicalMDBXAssert(t, len(parts) == 1, "unexpected cleanup %v", parts)
		}
		switch {
		case tc.width != nil:
			_ = chunkEngine(t, parts[0], mdbx.EngineIntegrity, "get", -30796)
		case tc.scenario == mdbx.SelectedDamageAbortEIO:
			logicalMDBXAssert(t, parts[0].Error() == "IMAGE chunk planner decision", "lost planner stop")
		default:
			_ = chunkEngine(t, parts[0], mdbx.EngineIO, "get", 5)
		}
		logicalMDBXAssert(t, tc.site.role == 0 || tc.scenario == mdbx.SelectedDamageAbortEIO || any(parts[0]) == any(out.Cause), "private read cause")
		if bytes.Equal(tc.site.key, []byte{3}) && tc.width != nil {
			w.assertClosedCorruptReopen(t, "identity width")
			return
		}
		w.reopenClosed(t)
	}
	if tc.width != nil {
		w.damagedImage(t, tc, pre)
	} else {
		logicalMDBXAssert(t, reflect.DeepEqual(pre, w.image(t)), "read changed stored tuple")
	}
}

func TestImageChunkFixtureControl(t *testing.T) {
	for _, name := range []string{"foreign", "both foreign", "checkpoint", "missing", "zero", "width", "role", "carrier", "no carrier", "replacement carrier", "pending mismatch", "authority first", "completed", "history", "early history", "empty", "complete route", "other route", "digest", "choice base", "choice law"} {
		t.Run(name, func(t *testing.T) {
			w := newChunk(t, chunkSeed(), map[bool]string{true: "replacement", false: "archive"}[name == "replacement carrier"])
			keys := chunkSites(w.entries[0])
			tc := chunkRead{armed: keys[2], result: chunkCorrupt, cause: errImageEntryDatabaseMismatch}
			cp, tree, id := w.initial, w.base, testHashByte(0x99)
			seed := func() { w.raw(t, keys[0], logicalMDBXMust(EncodeImageAuthorityEnvelopeV1(tree, cp, true))) }
			switch name {
			case "foreign", "both foreign", "checkpoint":
				if name != "checkpoint" {
					w.raw(t, keys[1], id[:])
				}
				if name != "foreign" {
					cp.Destination.DatabaseID, cp.OriginalSourceIntent.DatabaseID = id, id
					seed()
				}
			case "missing", "zero":
				w.raw(t, keys[1], map[string][]byte{"zero": make([]byte, 32)}[name])
				tc.cause = errImageEntryMissingDBID
			case "width":
				tc.site, tc.width, tc.cause = keys[1], make([]byte, 31), nil
			case "role", "carrier", "no carrier", "replacement carrier", "pending mismatch", "authority first", "early history":
				tc.cause, tc.armed = errImageEnvelopeInvalid, keys[1]
				switch name {
				case "role":
					tree.LagGenerationID, tree.TargetLagGenerationID = 4, 2
				case "carrier":
					tree.SourceIntent.Payload[104]++
				case "no carrier":
					tree.SourceIntent = nil
				case "replacement carrier":
					tree.SourceIntent = &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: logicalMDBXMust(cp.OriginalSourceIntent.Encode())}
				case "pending mismatch":
					tree = imageEntryPruneRecoveryEnv(w.base.SourceIntent.Payload)
				case "authority first":
					tree.Progress.Payload[0]++
					w.raw(t, keys[1], id[:])
					tc.cause = errImageCheckpointInvalid
				case "early history":
					tree.Progress.Payload[len(tree.Progress.Payload)-1]++
					tc.cause = errImageCheckpointInvalid
				}
				w.raw(t, keys[0], logicalMDBXMust(tree.Encode()))
			case "completed", "history", "complete route":
				cp, _, _ = w.expected(3)
				q := map[string]uint64{"history": 1, "complete route": 721}[name]
				cp.ArchiveBodyCount, tc.result, tc.cause = &q, chunkStale, errImageChunkComplete
				if name == "complete route" {
					cp.Status = mdbx.TreeProgressCompleteV1
					cp.TailCursor = &ImageTailCursorV1{Height: 720, BlockHash: cp.OriginalSourceIntent.Base.BlockHash}
					tc.cause = errImageChunkPhase
				}
				seed()
			case "empty":
				for _, key := range [][]byte{{2}, btMeta(0x10, 1), btMeta(0x10, 2), btMeta(0x10, 3), btMeta(0x10, 4), btMeta(0x11, 1), btMeta(0x11, 2)} {
					w.raw(t, chunkSite{key: key}, nil)
				}
				tc.result, tc.cause = chunkStale, errImageChunkPhase
			case "other route":
				w.raw(t, keys[0], logicalMDBXMust(imageEntryGenReplayEnv(cp.OriginalSourceIntent.Target).Encode()))
				tc.result, tc.cause = chunkStale, errImageChunkPhase
			case "digest", "choice base", "choice law":
				if name == "digest" {
					cp, _, _ = w.expected(1)
					seed()
				} else {
					origin := cp.OriginalSourceIntent
					origin.Base.BlockHash[0] += boolByte(name == "choice base")
					origin.Context.LawPinDigest[0] += boolByte(name == "choice law")
					w.cfg.Choice = NewImageChunkChoiceV1(origin.Base, origin.Context)
				}
				tc.result, tc.cause = chunkStale, errImageSessionInvalid
			}
			w.readFailure(t, 0, tc)
		})
	}
}

func TestImageChunkFixtureReads(t *testing.T) {
	sites := chunkSites(chunkEntry(5))
	const saved = 512 + 4*65596
	grants := [][2]uint64{{5242880, 8192}, {33, 2}, {512, 1}, {512, 1}, {512, 1}, {512, 1}, {saved, 5}, {saved, 5}, {512, 1}, {512, 1}}
	var size, work uint64
	for i, site := range sites {
		t.Run(fmt.Sprintf("read %d", i), func(t *testing.T) {
			w := seededChunk(t, 1, false)
			result := map[bool]string{true: entryReadIO, false: chunkOld}[i < 2]
			if i != 0 {
				w.fundThrough(t, size, work, grants[i][0], grants[i][1], func(t *testing.T) {
					w.readFailure(t, 1, chunkRead{armed: site, result: chunkCap, cause: errImageChunkCapacity})
					w.view.version--
				})
			}
			w.readFailure(t, 1, chunkRead{site: site, armed: site, result: result, scenario: mdbx.SelectedDamageGetEIO})
		})
		size, work = size+grants[i][0], work+grants[i][1]
		if i < 2 {
			continue
		}
		t.Run(fmt.Sprintf("width %d", i), func(t *testing.T) {
			w := seededChunk(t, 1, false)
			result := map[bool]string{true: chunkCorrupt, false: chunkOld}[site.name == "binding"]
			w.readFailure(t, 1, chunkRead{site: site, width: []byte{1}, result: result, decision: map[string]string{chunkOld: "target local"}[result]})
		})
	}
	w := seededChunk(t, 1, false)
	w.readFailure(t, 1, chunkRead{site: sites[6], width: []byte{1}, scenario: mdbx.SelectedDamageAbortEIO, result: chunkCorrupt})
	for _, scenario := range []mdbx.SelectedDamageScenario{mdbx.SelectedDamageGetAbortEIO, mdbx.SelectedDamageAbortEIO} {
		w := seededChunk(t, 1, false)
		tc := chunkRead{site: sites[6], armed: sites[6], result: chunkOld, scenario: scenario}
		if scenario == mdbx.SelectedDamageAbortEIO {
			w.raw(t, sites[6], nil)
			tc.cause = errImageChunkMissing
		}
		w.readFailure(t, 1, tc)
	}
}

func TestImageChunkFixtureDamage(t *testing.T) {
	for lo, indices := range [][]int{{2, 3, 4, 5}, {2, 3, 4, 5, 6, 7, 8, 9}, {6, 7}} {
		sites := chunkSites(chunkSeed()[max(0, lo-1)])
		for _, i := range indices {
			site := sites[i]
			for _, bad := range []string{"wrong", "missing", "both", "absent pair", "malformed", "excluded", "count"} {
				if site.name == "binding" && bad != "wrong" || (bad == "both" || bad == "absent pair") && i%2 != 0 || bad == "malformed" && site.rank != 1 || bad == "excluded" && i != 6 || bad == "count" && site.name != "counter" {
					continue
				}
				t.Run(fmt.Sprintf("%d %s %d %s", lo, site.name, site.role, bad), func(t *testing.T) {
					w := seededChunk(t, lo, false)
					tc := chunkRead{site: site, decision: "target local", result: chunkOld, excluded: bad == "excluded"}
					if i+1 < len(sites) && (lo != 0 || i != 5) {
						tc.armed = sites[i+1]
					}
					var val []byte
					switch site.name {
					case "binding":
						tc.result, tc.cause, tc.decision, val = chunkCorrupt, errImageChunkBinding, "", make([]byte, 133)
					case "counter":
						tc.cause, val = errImageChunkCounter, make([]byte, 16)
						binary.BigEndian.PutUint64(val, uint64(89*lo)+uint64(boolByte(bad != "count")))
						binary.BigEndian.PutUint64(val[8:], uint64(lo)+uint64(boolByte(bad == "count")))
					case "entry":
						tc.cause, val = errImageChunkEntry, chunkBytes(w.entries[lo-1])[36:]
						val[0]++
						if bad == "malformed" {
							val[len(val)-1] = 2
							_, tc.cause = mdbx.DecodeUTXOValue(val)
						}
					case "leaf":
						tc.cause, val = errImageChunkLeaf, make([]byte, 32)
					}
					if bad == "missing" || bad == "absent pair" {
						tc.cause, val = errImageChunkMissing, nil
					}
					if site.rank == 8 && val == nil {
						before := w.image(t)
						var pair []mdbx.Mutation
						for _, k := range sites[8:] {
							pair = append(pair, mdbx.Mutation{DBI: mdbx.TreeSchemaV1DBIs()[8], Key: k.key, BeforePresent: true, AfterKind: mdbx.AfterAbsent})
						}
						ctr := imagePairRecord(mdbx.TreeSchemaV1DBIs()[0], 0x10, 3, 4, before.meta[9][1:])
						ctr.Rows[0].BeforePresent, ctr.Rows[1].BeforePresent = true, true
						publication := mdbx.TreeImagePublicationV1{Tag: 2, RecordLimit: 2, Authority: before.meta[3][1:], Replay: func(_ *mdbx.Reader, yield func(mdbx.TreeImageRecordV1) error) error {
							if err := yield(ctr); err != nil {
								return err
							}
							return yield(mdbx.TreeImageRecordV1{Kind: 1, Rows: [4]mdbx.Mutation{pair[0], pair[1]}})
						}}
						err := w.owner.WithOperation(mdbx.LaneOperation, func(a *mdbx.OperationAccount) error {
							truth, _, _, e := w.store.UpdateImageV1(a, func(*mdbx.Reader) (mdbx.TreeImagePublicationV1, error) { return publication, nil })
							logicalMDBXAssert(t, e == nil && truth == mdbx.CommitTruthNew, "leaf deletion %v %v", truth, e)
							return e
						})
						logicalMDBXAssert(t, err == nil, "paired leaf deletion %v", err)
						other := i ^ 1
						if bad != "absent pair" {
							w.raw(t, sites[other], before.rows[(other-8)*2+1][lo-1].Value)
						}
					} else {
						w.raw(t, site, val)
						if bad == "both" || bad == "absent pair" {
							w.raw(t, sites[i+1], val)
						}
					}
					w.readFailure(t, lo, tc)
				})
			}
		}
	}
}

func (w *chunkWorld) checkChoice(t *testing.T, copied ImageChunkChoiceV1) {
	t.Helper()
	logicalMDBXAssert(t, copied == w.cfg.Choice && !copied.Excluded() && !w.cfg.Choice.Excluded(), "choice changed or excluded after storage failure")
	fresh := newChunk(t, w.entries, "retry")
	fresh.cfg.Choice = copied
	fresh.commit(t, fresh.input(t, 0, 1, true))
}

func TestImageChunkFixtureCrossing(t *testing.T) {
	for _, hi := range []int{2, 3} {
		control := seededChunk(t, 1, false)
		control.commit(t, control.input(t, 1, hi, true))
		post := control.image(t)
		for _, tc := range []struct {
			name              string
			scenario          mdbx.SelectedDamageScenario
			truth             mdbx.CommitTruth
			result, canonical string
		}{
			{"old", mdbx.SelectedDamageCommitOld, mdbx.CommitTruthOld, "TERMINAL_PERSISTENCE(old)", "OLD"},
			{"new", mdbx.SelectedDamageCommitNew, mdbx.CommitTruthNew, "TERMINAL_PERSISTENCE(new)", "NEW"},
			{"unreadable", mdbx.SelectedDamageCommitUnreadable, mdbx.CommitTruthUnknown, "TERMINAL_PERSISTENCE(neither_or_unreadable)", "UNKNOWN"},
			{"third", mdbx.SelectedDamageCommitThird, mdbx.CommitTruthUnknown, "TERMINAL_PERSISTENCE(neither_or_unreadable)", "UNKNOWN"},
		} {
			t.Run(fmt.Sprint(tc.name, hi), func(t *testing.T) {
				w := newChunk(t, chunkSeed(), "pruned")
				cp := *w.commit(t, w.input(t, 0, 1, false)).Checkpoint
				pre, alias, choice := w.image(t), *w.cfg.Session, w.cfg.Choice
				in := w.input(t, 1, hi, true)
				var out, outer ImageChunkOutcomeV1
				var err, armErr error
				ev, obs := mdbx.SelectedDamageEvidence{}, mdbx.PairReadObservation{}
				protected, written, calls := true, false, 0
				var gets, atWrite uint64
				run := func() {
					calls++
					ev, err = mdbx.FixtureSelectedDamage(w.store, w.owner, tc.scenario, 0, []byte{2}, func() {
						obs, armErr = mdbx.FixturePairReadObservation(w.store, func(site uint32) {
							if site == 3 {
								written, atWrite = true, gets
							}
							gets += uint64(boolByte(site == 1))
							protected = protected && (!written || w.view.held.Load() && !alias.IsValid())
						}, func() { out = w.attempt(t.Context(), in) })
					})
				}
				cached := tc.name == "new" || tc.name == "unreadable"
				if cached {
					outer = w.attempt(chunkOuterContext{t.Context(), run}, in)
				} else {
					run()
				}
				w.retained(t, alias, cp, false, false, out.Err)
				w.checkChoice(t, choice)
				spent := w.attempt(t.Context(), in)
				logicalMDBXAssert(t, calls == 1 && err == nil && ev.Commits == 1 && ev.BeginRead == 1 && ev.ReadGets > 0 && armErr == nil && obs.Gets == gets && gets-atWrite >= ev.ReadGets && written && protected && w.view.released(2) && mdbx.FixtureReservationLive(w.owner) == 0, "crossing %+v %v probe %v", ev, err, armErr)
				logicalMDBXAssert(t, out.Truth == tc.truth && out.Index == -1 && out.Stage == mdbx.UpdateStageCommitMayHaveCrossed && out.CanonicalTruth == tc.canonical && out.Result == tc.result && out.Decision == "" && out.Diagnostic == "" && out.Session == nil, "crossing %+v", out)
				replayCrossedErr(t, out.Err, tc.truth, tc.name == "unreadable")
				parts := genesisMDBXCauses(out.Err)
				_ = btfEngine(t, parts[0], "update", mdbx.EngineCapacity, 28, "error 28")
				if tc.name == "unreadable" {
					_ = btfEngine(t, parts[1], "update", mdbx.EngineIO, 5, "error 5")
				}
				logicalMDBXAssert(t, !cached || outer.Stage == mdbx.UpdateStagePrewrite && outer.Index == -1 && outer.Truth == tc.truth && outer.CanonicalTruth == "OLD" && outer.Result == chunkCap && replaySameErr(outer.Err, out.Err) && outer.Session == nil && outer.Checkpoint == nil && !outer.Terminal && outer.AfterBaseSupply == nil && w.view.viewReadCalls.Load() == 4, "retained prewrite %+v", outer)
				checkChunkOld(t, spent, chunkStale, "")
				logicalMDBXAssert(t, tc.name == "new" || out.Checkpoint == nil && !out.Terminal && out.AfterBaseSupply == nil, "unproved effects")
				if tc.name == "third" {
					w.assertClosedCorruptReopen(t, tc.name)
					return
				}
				w.reopenClosed(t)
				want := map[string]chunkSnapshot{"old": pre, "new": post, "unreadable": post}[tc.name]
				logicalMDBXAssert(t, reflect.DeepEqual(want, w.image(t)), "crossed tuple")
				if tc.name == "new" {
					w.checkNew(t, out, hi)
				}
			})
		}
	}
}

func TestImageChunkFixturePoll(t *testing.T) {
	w := seededChunk(t, 1, true)
	cp, _, _ := w.expected(1)
	in, calls, canceled := w.input(t, 1, 2, true), 0, false
	w.cfg.Rotation = testImageRotation{createFn: func(uint64) *NativeSuiteSet { calls++; return NewNativeSuiteSet(1) }}
	before, alias, left := w.image(t), *w.cfg.Session, w.cfg.Window.state.left
	var stop error
	obs, arm := mdbx.FixturePairReadObservation(w.store, func(uint32) {}, func() {
		stop = w.withPlan(t, in, func(c *imageChunkCall) error {
			cancelChunkGrant(c)
			err := w.store.View(c.authority)
			canceled = any(err) == any(c.sentinel) && c.out.Result == wantImageEntryCancellation && c.out.Cause == nil
			return err
		})
	})
	w.retained(t, alias, cp, true, true, nil)
	logicalMDBXAssert(t, arm == nil && obs.Gets == 1, "reads across grant %d %v", obs.Gets, arm)
	logicalMDBXAssert(t, stop != nil && canceled && left.Bytes-w.cfg.Window.state.left.Bytes == 5242913 && left.Work-w.cfg.Window.state.left.Work == 8194 && mdbx.FixtureReservationLive(w.owner) == 0 && !w.cfg.Choice.Excluded() && reflect.DeepEqual(before, w.image(t)), "identity grant %v", stop)
	for at := 1; at <= 10; at++ {
		before, alias, left := w.image(t), *w.cfg.Session, w.cfg.Window.state.left
		ctx, cancel := context.WithCancel(t.Context())
		out, n := ImageChunkOutcomeV1{}, 0
		_, err := mdbx.FixturePairReadObservation(w.store, func(site uint32) {
			n += int(boolByte(site == 1))
			if site == 1 && n == at {
				cancel()
			}
		}, func() { out = w.attempt(ctx, in) })
		cancel()
		w.retained(t, alias, cp, true, true, nil)
		logicalMDBXAssert(t, at != 1 || left.Bytes-w.cfg.Window.state.left.Bytes == 5242880, "identity debit after cancellation")
		checkChunkOld(t, out, wantImageEntryCancellation, "")
		logicalMDBXAssert(t, err == nil && n == at && errors.Is(out.Cause, context.Canceled) && w.view.released(1) && calls == 0 && !w.cfg.Choice.Excluded() && reflect.DeepEqual(before, w.image(t)), "cancel at read %d reached %d cause %v", at, n, out.Cause)
	}
	w.commit(t, in)
}

func TestImageChunkFixtureNativeFailure(t *testing.T) {
	for _, tc := range []struct {
		name       string
		key        []byte
		scenario   mdbx.SelectedDamageScenario
		stage      mdbx.UpdateStage
		result     string
		class      mdbx.EngineClass
		code       int
		diagnostic string
	}{
		{"begin", []byte{2}, mdbx.SelectedDamageBeginEIO, 1, entryReadIO, mdbx.EngineIO, 5, "error 5"},
		{"writer", []byte{2}, mdbx.SelectedDamageWriteBeginTxnFull, 1, "LOCAL_RESOURCE_UNAVAILABLE(storage_transaction)", mdbx.EngineTransaction, -30788, "MDBX_TXN_FULL: Transaction has too many dirty pages, i.e transaction is too big"},
		{"authority", []byte{2}, mdbx.SelectedDamagePutEIO, 2, "LOCAL_PERSISTENCE_ERROR(precommit)", mdbx.EngineIO, 5, "error 5"},
		{"lag", btMeta(0x10, 4), mdbx.SelectedDamagePutEIO, 2, "LOCAL_PERSISTENCE_ERROR(precommit)", mdbx.EngineIO, 5, "error 5"},
		{"drift", []byte{2}, 0, 1, chunkStale, mdbx.EngineStateMismatch, -30779, "OLD/write snapshot mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, in := newChunkInput(t, chunkSeed(), "archive", 2, true)
			pre, alias, choice := w.image(t), *w.cfg.Session, w.cfg.Choice
			var out ImageChunkOutcomeV1
			run := func() { out = w.attempt(t.Context(), in) }
			var err error
			ev, drift := mdbx.SelectedDamageEvidence{}, uint32(0)
			if tc.scenario == 0 {
				drift, err = mdbx.FixtureWriteSnapshotDrift(w.store, 0, tc.key, run)
			} else {
				ev, err = mdbx.FixtureSelectedDamage(w.store, w.owner, tc.scenario, 0, tc.key, run)
			}
			w.retained(t, alias, w.initial, false, false, out.Err)
			w.checkChoice(t, choice)
			logicalMDBXAssert(t, err == nil && ev.Faults+uint64(drift) == 1 && ev.Commits == 0 && w.view.released(int(boolByte(tc.name != "begin"))) && mdbx.FixtureReservationLive(w.owner) == 0, "fault %+v %v", ev, err)
			logicalMDBXAssert(t, out.Stage == tc.stage && out.Index == -1 && out.Truth == mdbx.CommitTruthOld && out.CanonicalTruth == "OLD" && out.Result == tc.result && out.Checkpoint == nil && out.Session == nil && out.Diagnostic == "" && !out.Terminal && out.AfterBaseSupply == nil, "definite failure %+v", out)
			_ = btfEngine(t, out.Err, "update", tc.class, tc.code, tc.diagnostic)
			if tc.scenario == 0 {
				w.assertClosedCorruptReopen(t, tc.name)
				return
			}
			w.reopenClosed(t)
			logicalMDBXAssert(t, reflect.DeepEqual(pre, w.image(t)), "failed write changed tuple")
		})
	}
}

func TestImageChunkFixtureLifetime(t *testing.T) {
	for _, tc := range []struct {
		mode          uint32
		busy          bool
		state, reason string
	}{
		{0, true, "CLOSE_BLOCKED", ""}, {9, false, "CLOSED", ""},
		{9, true, "CLOSE_BLOCKED", ""}, {10, false, "POISONED_THREAD", ""},
		{9, false, "CLOSED", "image_semantics"}, {9, false, "CLOSED", "image_root"},
		{9, false, "CLOSED", "panic"}, {9, false, "CLOSED", "Goexit"},
		{10, false, "POISONED_THREAD", "panic"}, {10, false, "POISONED_THREAD", "Goexit"},
	} {
		t.Run(fmt.Sprint(tc.mode, tc.busy, tc.reason), func(t *testing.T) {
			w, first := newChunkInput(t, chunkSeed(), "archive", 1, false)
			cp := *w.commit(t, first).Checkpoint
			in, cause := w.input(t, 1, 3, true), errImageChunkInput
			switch tc.reason {
			case "image_semantics":
				in.interval.Entries[0].Entry.CreationHeight, cause = 721, errImageEntrySemantics
			case "image_root":
				in.interval.Entries[0].Entry.Value++
				cause = errImageFrontierInvalid
			case "":
				in.interval = nil
			}
			pre, alias, choice := w.image(t), *w.cfg.Session, w.cfg.Choice
			out, observed := ImageChunkOutcomeV1{}, false
			var arm error
			var check func()
			probe := func(site uint32) {
				if site == 4 {
					observed = w.store.IsOpenV1() && w.view.held.Load() && !alias.IsValid() && !w.cfg.Session.IsValid()
				}
			}
			state, _, err := mdbx.FixtureStartupCleanup(w.store, tc.mode, tc.busy, func() {
				if tc.mode == 0 {
					out.Err = w.store.Close()
				} else if tc.reason == "panic" || tc.reason == "Goexit" {
					check = w.unwind(t, in, "lookup", tc.reason == "Goexit")
				} else if tc.reason != "" {
					_, arm = mdbx.FixturePairReadObservation(w.store, probe, func() { out = w.attempt(t.Context(), in) })
				} else {
					out = w.attempt(t.Context(), in)
				}
			})
			original := w.store
			release := sync.OnceValue(func() error { return mdbx.FixtureStartupRelease(original) })
			dispose := func() { logicalMDBXAssert(t, state == "CLOSED" || release() == nil, "release retained owner") }
			t.Cleanup(dispose)
			w.retained(t, alias, cp, false, false, out.Err, tc.mode)
			logicalMDBXAssert(t, err == nil && state == tc.state && choice == w.cfg.Choice && choice.Excluded() == (tc.reason == "image_semantics") && w.cfg.Choice.Excluded() == choice.Excluded() && w.view.released(1+int(boolByte(tc.reason != "" && check == nil))) && mdbx.FixtureReservationLive(w.owner) == 0, "native lifetime %s %v", state, err)
			raw, result := out.Err, chunkOld
			if tc.busy {
				busy := chunkEngine(t, raw, mdbx.EngineConcurrency, "close", -30778)
				logicalMDBXAssert(t, !busy.ReopenRequired && busy.Diagnostic == "MDBX_BUSY: Another write transaction is running, or environment is already used while opening with MDBX_EXCLUSIVE flag" && (busy.Cause == nil) == (tc.mode == 0), "busy primary %v", busy.Cause)
				raw, result = busy.Cause, chunkBusy
			}
			switch {
			case check != nil:
				check()
			case tc.mode == 9:
				checkChunkOld(t, out, result, tc.reason)
				parts := genesisMDBXCauses(raw)
				logicalMDBXAssert(t, arm == nil && observed == (tc.reason != ""), "abort claim %t %v", observed, arm)
				logicalMDBXAssert(t, len(parts) == 2 && parts[0].Error() == "IMAGE chunk planner decision" && any(out.Cause) == any(cause) && out.Decision == "", "joined abort %v", parts)
				btfAbortResult(t, raw, 9, parts[0])
			case tc.mode == 10:
				checkChunkOld(t, out, chunkBad, "")
				abort := chunkEngine(t, out.Err, mdbx.EngineLocalInvariant, "abort", -30416)
				logicalMDBXAssert(t, abort.Cause != nil && abort.Cause.Error() == "IMAGE chunk planner decision" && errors.Is(out.Cause, errImageChunkInput), "retained primary %v", abort.Cause)
				btfAbortResult(t, out.Err, 10, abort.Cause)
			}
			dispose()
			w.reopenClosed(t)
			logicalMDBXAssert(t, !alias.IsValid() && reflect.DeepEqual(pre, w.image(t)), "lifetime changed image")
		})
	}
}

func TestImageChunkFixtureClaim(t *testing.T) {
	holds := map[string]uint64{"funding": 154611183 - chunkOneBytes}
	for _, name := range []string{"commit", "read", "funding", "panic", "cancel", "stale"} {
		t.Run(name, func(t *testing.T) {
			w, in := newChunkInput(t, chunkSeed()[:1], "pruned", 1, true)
			pre, alias, choice := w.image(t), *w.cfg.Session, w.cfg.Choice
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			gctx := &imageEntryGuardCtx{Context: ctx, held: &w.view.held}
			reads, protected, writes, aborts, polls := 0, 0, 0, 0, 0
			var projected uint64
			if name == "cancel" {
				w.view.onProt = cancel
				gctx.onErr = func() {
					polls++
					if aborts == 2 && !w.view.held.Load() {
						projected = mdbx.FixtureReservationLive(w.owner)
					}
				}
			}
			w.view.refuse = name == "stale"
			var raised any
			var arm error
			out, ok, claim := ImageChunkOutcomeV1{}, true, name != "cancel" && name != "stale"
			probe := func(site uint32) {
				h := w.view.held.Load()
				if site == 1 && !h {
					reads++
					ok = ok && alias.IsValid() && w.cfg.Session.IsValid()
					return
				}
				protected += int(boolByte(site == 1))
				aborts += int(boolByte(site == 4 || site == 5))
				ok = ok && h && alias.IsValid() != claim && w.cfg.Session.IsValid() != claim && w.store.IsOpenV1() && mdbx.FixtureReservationLive(w.owner) >= chunkOneBytes
				if name == "read" && site == 1 && protected == 1 || name == "commit" && site == 3 {
					ok = ok && (name == "commit" || writes == 0)
					cancel()
				}
				if site == 3 {
					writes++
					if name == "panic" {
						panic("write interrupted")
					}
				}
			}
			func() {
				defer func() { raised = recover() }()
				_, arm = mdbx.FixturePairReadObservation(w.store, probe, func() { out = w.attempt(gctx, in, holds[name]) })
			}()
			w.retained(t, alias, w.initial, !claim, true, nil)
			logicalMDBXAssert(t, reads == 6 && (protected > 0) == claim && aborts == 2 && choice == w.cfg.Choice && !choice.Excluded() && !w.cfg.Choice.Excluded() && ok && w.view.released(1) && !gctx.errUnderHold.Load() && mdbx.FixtureReservationLive(w.owner) == 0, "claim reads %d protected %d abort %d lifetime %t", reads, protected, aborts, ok)
			logicalMDBXAssert(t, arm == nil && (raised != nil) == (name == "panic"), "unwind %v arm %v", raised, arm)
			switch name {
			case "commit", "read":
				logicalMDBXAssert(t, writes > 0 && errors.Is(ctx.Err(), context.Canceled) && out.Err == nil && out.Cause == nil, "late cancellation")
				w.checkNew(t, out, 1)
			case "funding":
				checkChunkOld(t, out, chunkCap, "")
				_ = chunkEngine(t, out.Err, mdbx.EngineCapacity, "update", -30417)
			case "panic":
				logicalMDBXAssert(t, raised == "write interrupted" && writes == 1, "panic %v", raised)
			case "cancel":
				checkChunkOld(t, out, wantImageEntryCancellation, "")
				logicalMDBXAssert(t, polls == 2 && projected == chunkOneBytes && out.Err.Error() == "IMAGE chunk planner decision" && any(out.Err) != any(out.Cause) && any(out.Cause) == any(context.Canceled), "cancel projection calls %d live %d outcome %+v", polls, projected, out)
			case "stale":
				checkChunkOld(t, out, chunkStale, "")
			}
			logicalMDBXAssert(t, name == "commit" || name == "read" || reflect.DeepEqual(pre, w.image(t)) && (name == "panic" || writes == 0), "unexpected write")
			if claim {
				checkChunkOld(t, w.attempt(t.Context(), in), chunkStale, "")
			} else {
				w.view = chunkVersionView{imageReleaseView: imageReleaseView{imageEntryView: &imageEntryView{version: 7}}}
				w.commit(t, in)
			}
		})
	}
}

func TestImageChunkFixtureNativeGrant(t *testing.T) {
	t.Run("low owner", func(t *testing.T) {
		w := newChunk(t, chunkSeed()[:1], "pruned")
		owner := w.owner
		w.owner, _ = mdbx.NewOperationReservationOwner(805306367)
		out := w.reject(t, t.Context(), w.input(t, 0, 1, true), chunkCap, "", 0)
		logicalMDBXAssert(t, mdbx.IsOperationReservationCapacity(out.Err) && mdbx.FixtureReservationLive(w.owner) == 0, "aggregate refusal %v", out.Err)
		w.owner = owner
		w.commit(t, w.input(t, 0, 1, true))
	})
	for _, n := range []int{1, 2} {
		old, next := uint64(6*n-2), uint64(6*(n+1)-2)
		g, normal := chunkGrant(3, old, next), chunkCredit()
		const full = math.MaxUint64
		for _, tc := range []struct {
			name                           string
			old, next, passes, work, bytes uint64
		}{
			{"credit", old, next, 5, g, normal.NativeBytes},
			{"passes", old, next, 4, g, normal.NativeBytes},
			{"work", old, next, normal.Passes, g - 1, normal.NativeBytes},
			{"refusal", old, next, normal.Passes, g, normal.NativeBytes},
			{"old", old - 1, next, normal.Passes, g, normal.NativeBytes},
			{"candidate", old, next - 1, normal.Passes, g, normal.NativeBytes},
			{"large old", full - 10, full, normal.Passes, full, normal.NativeBytes},
			{"sum", old, full, normal.Passes, full, full},
			{"grant", old, full / 3, normal.Passes, full, full},
			{"scaled", 1 << 46, 1 << 47, normal.Passes, full, full},
		} {
			t.Run(fmt.Sprint(n, tc.name), func(t *testing.T) {
				w := newChunk(t, []UTXOImageEntry{chunkEntry(0), chunkEntry(4), chunkEntry(6), chunkEntry(7)}, "pruned")
				cp := *w.commit(t, w.input(t, 0, n, true)).Checkpoint
				in := w.input(t, n, n+1, false)
				_, rows, nodes := w.expected(n + 1)
				logicalMDBXAssert(t, len(rows) == n+1 && len(nodes) == n+1, "single leaf expected")
				b := normal
				b.Passes, b.NativeWork, b.NativeBytes = tc.passes, tc.work, tc.bytes
				w.cfg.Limits.OldRows, w.cfg.Limits.CandidateRows = tc.old, tc.next
				w.cfg.Window = NewImageChunkWindowV1(time.Now().Add(time.Hour), b)
				if tc.next > 23431220815239 {
					w.invalidLimits(t, in)
					logicalMDBXAssert(t, mdbx.FixtureReservationLive(w.owner) == 0, "preflight reservation")
					w.cfg.Limits.OldRows, w.cfg.Limits.CandidateRows = old, next
					w.commit(t, in)
					return
				}
				if tc.name == "refusal" {
					w.view.refuse = true
					w.reject(t, t.Context(), in, chunkStale, "", 1)
					w.view.refuse = false
				}
				if tc.name != "credit" {
					before, reads := w.cfg.Window.state.left, w.view.viewReadCalls.Load()
					out := w.reject(t, t.Context(), in, chunkCap, "", 0)
					left := w.cfg.Window.state.left
					logicalMDBXAssert(t, errors.Is(out.Cause, errImageChunkCapacity) && w.view.viewReadCalls.Load() == reads+1 && mdbx.FixtureReservationLive(w.owner) == 0, "native refusal %v", out.Cause)
					logicalMDBXAssert(t, left.NativeWork == before.NativeWork && left.NativeBytes == before.NativeBytes && left.Passes == before.Passes && left.Retention == before.Retention, "partial grant %+v", left)
					return
				}
				var out ImageChunkOutcomeV1
				alias := *w.cfg.Session
				ev, err := mdbx.FixtureSelectedDamage(w.store, w.owner, mdbx.SelectedDamageCommitNew, 0, []byte{2}, func() { out = w.attempt(t.Context(), in) })
				w.retained(t, alias, cp, false, false, out.Err)
				logicalMDBXAssert(t, err == nil && ev.BeginRead == 1 && ev.ReadGets > 0 && ev.Commits == 1 && out.Result == "TERMINAL_PERSISTENCE(new)" && w.cfg.Window.state.left.NativeWork == 0 && w.cfg.Window.state.left.Passes == 0, "crossing debit %v %+v %+v", err, ev, out)
				replayCrossedErr(t, out.Err, mdbx.CommitTruthNew, false)
				w.reopenClosed(t)
				w.checkNew(t, out, n+1)
			})
		}
	}
}
