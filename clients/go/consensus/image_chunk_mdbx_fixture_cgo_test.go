//go:build rubin_mdbx_fixture && cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"reflect"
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
	sites := []chunkSite{{"", 0, 0, []byte{2}}, {"", 0, 0, []byte{3}}}
	k := chunkKey(e)
	for _, site := range []string{"binding", "counter", "entry", "leaf"} {
		for _, g := range []uint64{3, 4} {
			p := chunkSite{name: site, role: mdbx.TreeRoleSelectorV1(g)}
			switch site {
			case "binding":
				p.key = btMeta(0x11, g)
			case "counter":
				p.key = btMeta(0x10, g)
			case "entry":
				p.rank, p.key = 1, append(binary.BigEndian.AppendUint64(nil, g), k[:]...)
			case "leaf":
				p.rank, p.key = 8, binary.BigEndian.AppendUint16(append(binary.BigEndian.AppendUint64(nil, g), k[:]...), 0)
			}
			sites = append(sites, p)
		}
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

func (w *chunkWorld) retained(t *testing.T, alias ImagePrefixSessionV1, cp ImageCheckpointV1, live, open bool, want error) {
	t.Helper()
	one, two := w.cfg.Session.IsValid(), alias.IsValid()
	match, copyMatch := w.cfg.Session.MatchesLineage(w.store, cp), alias.MatchesLineage(w.store, cp)
	calls := 0
	next := w.store.View(func(*mdbx.Reader) error { calls++; return nil })
	logicalMDBXAssert(t, one == live && two == live && (match == nil) == live && (copyMatch == nil) == live, "live %t %t lineage %v %v", one, two, match, copyMatch)
	if !live {
		logicalMDBXAssert(t, errors.Is(match, errImageSessionInvalid) && errors.Is(copyMatch, errImageSessionInvalid), "lineage cause")
	}
	logicalMDBXAssert(t, open == w.store.IsOpenV1() && calls == int(boolByte(open)) && any(want) == any(next), "next view calls %d %v want %v", calls, next, want)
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
	omit := []byte(nil)
	if tc.site.rank == 0 {
		omit = tc.site.key
	}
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
	if lo == 0 {
		cp = w.initial
	}
	pre, alias := w.image(t), *w.cfg.Session
	if tc.width != nil {
		w.raw(t, tc.site, tc.width)
		if tc.site.rank == 0 {
			pre.meta = w.snapshot(t, tc.site.key)
		}
		w.damagedImage(t, tc, pre)
	}
	before := w.view.viewReadCalls.Load()
	p, r := w.view.counts()
	lookups := 0
	w.cfg.Rotation = testImageRotation{createFn: func(uint64) *NativeSuiteSet { lookups++; return NewNativeSuiteSet(1) }}
	w.view.version++
	if tc.excluded {
		prior := newChunk(t, w.entries, "pruned")
		bad := prior.input(t, 0, 1, true)
		bad.interval.Entries[0].Entry.Value = 0
		prior.reject(t, t.Context(), bad, chunkOld, "image_semantics", 1)
		w.cfg.Choice = prior.cfg.Choice
	}
	if tc.excluded || tc.site.name == "entry" || (tc.site.key == nil && tc.armed.name == "entry") {
		in.interval.Entries[0].Entry.CreationHeight = 721
	}
	scenario := tc.scenario
	if scenario == 0 {
		scenario = mdbx.SelectedDamageProbeOnly
		if tc.armed.key != nil {
			scenario = mdbx.SelectedDamageGetEIO
		}
	}
	var out ImageChunkOutcomeV1
	ev, err := mdbx.FixtureSelectedDamage(w.store, w.owner, scenario, tc.armed.rank, tc.armed.key, func() { out = w.attempt(t.Context(), in) })
	clean := tc.scenario == 0 && tc.width == nil
	var terminal error
	if !clean {
		terminal = out.Err
	}
	w.retained(t, alias, cp, clean, clean, terminal)
	checkChunkOld(t, out, tc.result, "")
	logicalMDBXAssert(t, out.Site == tc.site.name && out.Role == tc.site.role && out.Decision == tc.decision, "read disposition %+v", out)
	if tc.cause != nil {
		logicalMDBXAssert(t, any(out.Cause) == any(tc.cause), "read cause %v want %v", out.Cause, tc.cause)
	}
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
		if tc.site.role != 0 && tc.scenario != mdbx.SelectedDamageAbortEIO {
			logicalMDBXAssert(t, any(parts[0]) == any(out.Cause), "private read cause")
		}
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
	for _, name := range []string{"foreign", "both foreign", "checkpoint", "missing", "zero", "width", "role", "carrier", "no carrier", "pending mismatch", "authority first", "completed", "history", "early history", "empty", "complete route", "other route", "digest", "choice base", "choice law"} {
		t.Run(name, func(t *testing.T) {
			w := newChunk(t, chunkSeed(), "archive")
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
				var b []byte
				if name == "zero" {
					b = make([]byte, 32)
				}
				w.raw(t, keys[1], b)
				tc.cause = errImageEntryMissingDBID
			case "width":
				tc.site, tc.width, tc.cause = keys[1], make([]byte, 31), nil
			case "role", "carrier", "no carrier", "pending mismatch":
				switch name {
				case "role":
					tree.LagGenerationID, tree.TargetLagGenerationID = 4, 2
				case "carrier":
					tree.SourceIntent.Payload[104]++
				case "no carrier":
					tree.SourceIntent = nil
				case "pending mismatch":
					tree = imageEntryPruneRecoveryEnv(w.base.SourceIntent.Payload)
				}
				w.raw(t, keys[0], logicalMDBXMust(tree.Encode()))
				tc.cause, tc.armed = errImageEnvelopeInvalid, keys[1]
			case "authority first", "early history":
				if name == "authority first" {
					tree.Progress.Payload[0]++
					w.raw(t, keys[1], id[:])
				} else {
					tree.Progress.Payload[len(tree.Progress.Payload)-1]++
				}
				w.raw(t, keys[0], logicalMDBXMust(tree.Encode()))
				tc.cause, tc.armed = errImageCheckpointInvalid, keys[1]
			case "completed", "history":
				cp, _, _ = w.expected(3)
				if name == "history" {
					q := uint64(1)
					cp.ArchiveBodyCount = &q
				}
				seed()
				tc.result, tc.cause = chunkStale, errImageChunkComplete
			case "empty":
				for _, key := range [][]byte{{2}, btMeta(0x10, 1), btMeta(0x10, 2), btMeta(0x10, 3), btMeta(0x10, 4), btMeta(0x11, 1), btMeta(0x11, 2)} {
					w.raw(t, chunkSite{key: key}, nil)
				}
				tc.result, tc.cause = chunkStale, errImageEntryPhaseIllegal
			case "complete route":
				cp, _, _ = w.expected(3)
				q := uint64(721)
				cp.ArchiveBodyCount, cp.Status = &q, mdbx.TreeProgressCompleteV1
				cp.TailCursor = &ImageTailCursorV1{Height: 720, BlockHash: cp.OriginalSourceIntent.Base.BlockHash}
				seed()
				tc.result, tc.cause = chunkStale, errImageEntryPhaseIllegal
			case "other route":
				w.raw(t, keys[0], logicalMDBXMust(imageEntryGenReplayEnv(cp.OriginalSourceIntent.Target).Encode()))
				tc.result, tc.cause = chunkStale, errImageEntryPhaseIllegal
			case "digest", "choice base", "choice law":
				switch name {
				case "digest":
					cp, _, _ = w.expected(1)
					seed()
				case "choice base":
					a := cp.OriginalSourceIntent.Base
					a.BlockHash[0]++
					w.cfg.Choice = NewImageChunkChoiceV1(a, cp.OriginalSourceIntent.Context)
				case "choice law":
					ctx := cp.OriginalSourceIntent.Context
					ctx.LawPinDigest[0]++
					w.cfg.Choice = NewImageChunkChoiceV1(cp.OriginalSourceIntent.Base, ctx)
				}
				tc.result, tc.cause = chunkStale, errImageSessionInvalid
			}
			w.readFailure(t, 0, tc)
		})
	}
}

func TestImageChunkFixtureReads(t *testing.T) {
	sites := chunkSites(chunkEntry(5))
	for i, site := range sites {
		t.Run(fmt.Sprintf("read %d", i), func(t *testing.T) {
			w := newChunk(t, chunkSeed(), "pruned")
			w.commit(t, 0, 1, false)
			result := chunkOld
			if i < 2 {
				result = entryReadIO
			}
			if site.name == "entry" {
				n := uint64(i - 6)
				w.fundThrough(t, chunkPrefixBytes+n*(512+4*65596), chunkPrefixWork+n*5, 512+4*65596, 5, func(t *testing.T) {
					w.readFailure(t, 1, chunkRead{armed: site, result: chunkCap, cause: errImageChunkCapacity})
					w.view.version--
				})
			}
			w.readFailure(t, 1, chunkRead{site: site, armed: site, result: result, scenario: mdbx.SelectedDamageGetEIO})
		})
		if i < 2 {
			continue
		}
		t.Run(fmt.Sprintf("width %d", i), func(t *testing.T) {
			w := newChunk(t, chunkSeed(), "pruned")
			w.commit(t, 0, 1, false)
			tc := chunkRead{site: site, width: []byte{1}, decision: "target local", result: chunkOld}
			if site.name == "binding" {
				tc.decision, tc.result = "", chunkCorrupt
			}
			w.readFailure(t, 1, tc)
		})
	}
	w := newChunk(t, chunkSeed(), "pruned")
	w.commit(t, 0, 1, false)
	w.readFailure(t, 1, chunkRead{site: sites[6], width: []byte{1}, scenario: mdbx.SelectedDamageAbortEIO, result: chunkCorrupt})
	for _, scenario := range []mdbx.SelectedDamageScenario{mdbx.SelectedDamageGetAbortEIO, mdbx.SelectedDamageAbortEIO} {
		w := newChunk(t, chunkSeed(), "pruned")
		w.commit(t, 0, 1, false)
		tc := chunkRead{site: sites[6], armed: sites[6], result: chunkOld, scenario: scenario}
		if scenario == mdbx.SelectedDamageAbortEIO {
			w.raw(t, sites[6], nil)
			tc.cause = errImageChunkMissing
		}
		w.readFailure(t, 1, tc)
	}
}

func TestImageChunkFixtureDamage(t *testing.T) {
	for _, lo := range []int{0, 1, 2} {
		for i, site := range chunkSites(chunkSeed()[max(0, lo-1)]) {
			if i < 2 || lo == 0 && i > 5 || lo == 2 && site.rank != 1 {
				continue
			}
			for _, bad := range []string{"wrong", "missing", "both", "absent pair", "malformed", "excluded", "count"} {
				if site.name == "binding" && bad != "wrong" || (bad == "both" || bad == "absent pair") && i%2 != 0 || bad == "malformed" && site.rank != 1 || bad == "excluded" && i != 6 || bad == "count" && site.name != "counter" {
					continue
				}
				t.Run(fmt.Sprintf("%d %s %d %s", lo, site.name, site.role, bad), func(t *testing.T) {
					w := newChunk(t, chunkSeed(), "pruned")
					if lo > 0 {
						w.commit(t, 0, lo, false)
					}
					sites := chunkSites(w.entries[max(0, lo-1)])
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
							if e == nil && truth != mdbx.CommitTruthNew {
								return errors.New("leaf deletion refused")
							}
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

type chunkOuterContext struct {
	context.Context
	run func()
}

func (c chunkOuterContext) Done() <-chan struct{} { c.run(); return make(chan struct{}) }

func TestImageChunkFixtureCrossing(t *testing.T) {
	for _, hi := range []int{2, 3} {
		control := newChunk(t, chunkSeed(), "pruned")
		control.commit(t, 0, 1, false)
		control.commit(t, 1, hi, true)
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
				cp := *w.commit(t, 0, 1, false).Checkpoint
				pre, alias := w.image(t), *w.cfg.Session
				in := w.input(t, 1, hi, true)
				var out, outer ImageChunkOutcomeV1
				var ev mdbx.SelectedDamageEvidence
				var err error
				protected, written := true, false
				var gets, atWrite, observed uint64
				calls := 0
				run := func() {
					calls++
					ev, err = mdbx.FixtureSelectedDamage(w.store, w.owner, tc.scenario, 0, []byte{2}, func() {
						obs, armErr := mdbx.FixturePairReadObservation(w.store, func(site uint32) {
							if site == 3 {
								written, atWrite = true, gets
							}
							if site == 1 {
								gets++
							}
							if written {
								protected = protected && w.view.held.Load() && !alias.IsValid()
							}
						}, func() { out = w.attempt(t.Context(), in) })
						if armErr != nil {
							panic(armErr)
						}
						observed = obs.Gets
					})
				}
				cached := tc.name == "new" || tc.name == "unreadable"
				if cached {
					outer = w.attempt(chunkOuterContext{t.Context(), run}, in)
				} else {
					run()
				}
				w.retained(t, alias, cp, false, false, out.Err)
				spent := w.attempt(t.Context(), in)
				p, r := w.view.counts()
				logicalMDBXAssert(t, calls == 1 && err == nil && ev.Commits == 1 && ev.BeginRead == 1 && ev.ReadGets > 0 && observed == gets && gets-atWrite >= ev.ReadGets && written && protected && p == 2 && r == 2 && !w.view.held.Load() && mdbx.FixtureReservationLive(w.owner) == 0, "crossing %+v %v", ev, err)
				logicalMDBXAssert(t, out.Truth == tc.truth && out.Index == -1 && out.Stage == mdbx.UpdateStageCommitMayHaveCrossed && out.CanonicalTruth == tc.canonical && out.Result == tc.result && out.Decision == "" && out.Diagnostic == "" && out.Session == nil, "crossing %+v", out)
				replayCrossedErr(t, out.Err, tc.truth, tc.name == "unreadable")
				parts := genesisMDBXCauses(out.Err)
				_ = btfEngine(t, parts[0], "update", mdbx.EngineCapacity, 28, "error 28")
				if tc.name == "unreadable" {
					_ = btfEngine(t, parts[1], "update", mdbx.EngineIO, 5, "error 5")
				}
				if cached {
					logicalMDBXAssert(t, outer.Stage == mdbx.UpdateStagePrewrite && outer.Index == -1 && outer.Truth == tc.truth && outer.CanonicalTruth == "OLD" && outer.Result == chunkCap && replaySameErr(outer.Err, out.Err) && outer.Session == nil && outer.Checkpoint == nil && !outer.Terminal && outer.AfterBaseSupply == nil && w.view.viewReadCalls.Load() == 4, "retained prewrite %+v", outer)
				}
				checkChunkOld(t, spent, chunkStale, "")
				if tc.name != "new" {
					logicalMDBXAssert(t, out.Checkpoint == nil && !out.Terminal && out.AfterBaseSupply == nil, "unproved effects")
				}
				if tc.name == "third" {
					w.assertClosedCorruptReopen(t, tc.name)
					return
				}
				w.reopenClosed(t)
				want := post
				if tc.name == "old" {
					want = pre
				}
				logicalMDBXAssert(t, reflect.DeepEqual(want, w.image(t)), "crossed tuple")
				if tc.name == "new" {
					w.checkNew(t, out, hi)
				}
			})
		}
	}
}

func TestImageChunkFixturePoll(t *testing.T) {
	w := newChunk(t, chunkSeed(), "pruned")
	w.commit(t, 0, 1, true)
	cp, _, _ := w.expected(1)
	in := w.input(t, 1, 2, true)
	calls := 0
	w.cfg.Rotation = testImageRotation{createFn: func(uint64) *NativeSuiteSet { calls++; return NewNativeSuiteSet(1) }}
	for at := 1; at <= 10; at++ {
		before, alias := w.image(t), *w.cfg.Session
		ctx, cancel := context.WithCancel(t.Context())
		var out ImageChunkOutcomeV1
		n := 0
		_, err := mdbx.FixturePairReadObservation(w.store, func(site uint32) {
			if site == 1 {
				n++
				if n == at {
					cancel()
				}
			}
		}, func() { out = w.attempt(ctx, in) })
		cancel()
		w.retained(t, alias, cp, true, true, nil)
		checkChunkOld(t, out, chunkCancelled, "")
		p, r := w.view.counts()
		logicalMDBXAssert(t, err == nil && n == at && errors.Is(out.Cause, context.Canceled) && p == 1 && r == 1 && calls == 0 && !w.cfg.Choice.Excluded() && reflect.DeepEqual(before, w.image(t)), "cancel at read %d reached %d cause %v", at, n, out.Cause)
	}
	w.commit(t, 1, 2, true)
}

func TestImageChunkFixtureNativeFailure(t *testing.T) {
	for _, tc := range []struct {
		name       string
		scenario   mdbx.SelectedDamageScenario
		stage      mdbx.UpdateStage
		result     string
		class      mdbx.EngineClass
		code       int
		diagnostic string
	}{
		{"begin", mdbx.SelectedDamageBeginEIO, 1, entryReadIO, mdbx.EngineIO, 5, "error 5"},
		{"writer", mdbx.SelectedDamageWriteBeginTxnFull, 1, "LOCAL_RESOURCE_UNAVAILABLE(storage_transaction)", mdbx.EngineTransaction, -30788, "MDBX_TXN_FULL: Transaction has too many dirty pages, i.e transaction is too big"},
		{"authority", mdbx.SelectedDamagePutEIO, 2, "LOCAL_PERSISTENCE_ERROR(precommit)", mdbx.EngineIO, 5, "error 5"},
		{"lag", mdbx.SelectedDamagePutEIO, 2, "LOCAL_PERSISTENCE_ERROR(precommit)", mdbx.EngineIO, 5, "error 5"},
		{"drift", 0, 1, chunkStale, mdbx.EngineStateMismatch, -30779, "OLD/write snapshot mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newChunk(t, chunkSeed(), "archive")
			pre, alias := w.image(t), *w.cfg.Session
			in := w.input(t, 0, 2, true)
			var out ImageChunkOutcomeV1
			run := func() { out = w.attempt(t.Context(), in) }
			var err error
			var ev mdbx.SelectedDamageEvidence
			var drift uint32
			if tc.scenario == 0 {
				drift, err = mdbx.FixtureWriteSnapshotDrift(w.store, 0, []byte{2}, run)
			} else {
				key := []byte{2}
				if tc.name == "lag" {
					key = btMeta(0x10, 4)
				}
				ev, err = mdbx.FixtureSelectedDamage(w.store, w.owner, tc.scenario, 0, key, run)
			}
			w.retained(t, alias, w.initial, false, false, out.Err)
			p, r := w.view.counts()
			logicalMDBXAssert(t, err == nil && ev.Faults+uint64(drift) == 1 && ev.Commits == 0 && p == int(boolByte(tc.name != "begin")) && r == p && !w.view.held.Load() && mdbx.FixtureReservationLive(w.owner) == 0, "fault %+v %v", ev, err)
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
		mode  uint32
		busy  bool
		state string
	}{
		{0, true, "CLOSE_BLOCKED"}, {9, false, "CLOSED"}, {9, true, "CLOSE_BLOCKED"}, {10, false, "POISONED_THREAD"},
	} {
		t.Run(fmt.Sprint(tc.mode, tc.busy), func(t *testing.T) {
			w := newChunk(t, chunkSeed(), "archive")
			cp := *w.commit(t, 0, 1, false).Checkpoint
			in := w.input(t, 1, 2, true)
			in.interval = nil
			pre, alias := w.image(t), *w.cfg.Session
			var out ImageChunkOutcomeV1
			state, _, err := mdbx.FixtureStartupCleanup(w.store, tc.mode, tc.busy, func() {
				if tc.mode == 0 {
					out.Err = w.store.Close()
				} else {
					out = w.attempt(t.Context(), in)
				}
			})
			w.retained(t, alias, cp, false, false, out.Err)
			logicalMDBXAssert(t, err == nil && state == tc.state && mdbx.FixtureReservationLive(w.owner) == 0, "native lifetime %s %v", state, err)
			raw, result := out.Err, chunkOld
			if tc.busy {
				busy := chunkEngine(t, raw, mdbx.EngineConcurrency, "close", -30778)
				logicalMDBXAssert(t, !busy.ReopenRequired && busy.Diagnostic == "MDBX_BUSY: Another write transaction is running, or environment is already used while opening with MDBX_EXCLUSIVE flag" && (busy.Cause == nil) == (tc.mode == 0), "busy primary %v", busy.Cause)
				raw, result = busy.Cause, chunkBusy
			}
			switch tc.mode {
			case 9:
				checkChunkOld(t, out, result, "")
				parts := genesisMDBXCauses(raw)
				logicalMDBXAssert(t, len(parts) == 2 && parts[0].Error() == "IMAGE chunk planner decision" && errors.Is(out.Cause, errImageChunkInput), "joined abort %v", parts)
				btfAbortResult(t, raw, 9, parts[0])
			case 10:
				checkChunkOld(t, out, chunkBad, "")
				abort := chunkEngine(t, out.Err, mdbx.EngineLocalInvariant, "abort", -30416)
				logicalMDBXAssert(t, abort.Cause != nil && abort.Cause.Error() == "IMAGE chunk planner decision" && errors.Is(out.Cause, errImageChunkInput), "retained primary %v", abort.Cause)
				btfAbortResult(t, out.Err, 10, abort.Cause)
			}
			if state != "CLOSED" {
				logicalMDBXAssert(t, mdbx.FixtureStartupRelease(w.store) == nil, "release retained owner")
			}
			w.reopenClosed(t)
			logicalMDBXAssert(t, !alias.IsValid() && reflect.DeepEqual(pre, w.image(t)), "lifetime changed image")
		})
	}
}

func TestImageChunkFixtureClaim(t *testing.T) {
	for _, name := range []string{"commit", "funding", "panic", "cancel", "stale"} {
		t.Run(name, func(t *testing.T) {
			w := newChunk(t, chunkSeed()[:1], "pruned")
			pre, alias := w.image(t), *w.cfg.Session
			in := w.input(t, 0, 1, true)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			gctx := &imageEntryGuardCtx{Context: ctx, held: &w.view.held}
			if name == "cancel" {
				w.view.onProt = cancel
			}
			if name == "stale" {
				w.view.refuse = true
			}
			var out ImageChunkOutcomeV1
			var raised any
			var arm, accountErr error
			reads, protected, writes, aborts := 0, 0, 0, 0
			ok := true
			claim := name != "cancel" && name != "stale"
			probe := func(site uint32) {
				h := w.view.held.Load()
				if site == 1 && !h {
					reads++
					ok = ok && alias.IsValid() && w.cfg.Session.IsValid()
					return
				}
				if site == 1 {
					protected++
				}
				if site == 4 || site == 5 {
					aborts++
				}
				ok = ok && h && alias.IsValid() != claim && w.cfg.Session.IsValid() != claim && w.store.IsOpenV1() && mdbx.FixtureReservationLive(w.owner) >= chunkOneBytes
				if site == 3 {
					writes++
					if name == "panic" {
						panic("write interrupted")
					}
					cancel()
				}
			}
			func() {
				defer func() { raised = recover() }()
				_, arm = mdbx.FixturePairReadObservation(w.store, probe, func() {
					accountErr = w.owner.WithOperation(mdbx.LaneOperation, func(a *mdbx.OperationAccount) error {
						run := func() error { out = w.invoke(gctx, a, in); return nil }
						if name == "funding" {
							return a.WithReservation(154611183-chunkOneBytes, run)
						}
						return run()
					})
				})
			}()
			w.retained(t, alias, w.initial, !claim, true, nil)
			p, r := w.view.counts()
			logicalMDBXAssert(t, reads == 6 && (protected > 0) == claim && aborts == 2 && ok && p == 1 && r == 1 && !w.view.held.Load() && !gctx.errUnderHold.Load() && mdbx.FixtureReservationLive(w.owner) == 0, "claim reads %d protected %d abort %d lifetime %t", reads, protected, aborts, ok)
			logicalMDBXAssert(t, arm == nil && accountErr == nil && (raised != nil) == (name == "panic"), "unwind %v arm %v account %v", raised, arm, accountErr)
			switch name {
			case "commit":
				logicalMDBXAssert(t, writes > 0 && errors.Is(ctx.Err(), context.Canceled) && out.Err == nil, "late cancellation")
				w.checkNew(t, out, 1)
			case "funding":
				checkChunkOld(t, out, chunkCap, "")
				_ = chunkEngine(t, out.Err, mdbx.EngineCapacity, "update", -30417)
			case "panic":
				logicalMDBXAssert(t, raised == "write interrupted" && writes == 1, "panic %v", raised)
			case "cancel":
				checkChunkOld(t, out, chunkCancelled, "")
			case "stale":
				checkChunkOld(t, out, chunkStale, "")
			}
			if name != "commit" {
				logicalMDBXAssert(t, reflect.DeepEqual(pre, w.image(t)) && (name == "panic" || writes == 0), "unexpected write")
			}
			if claim {
				checkChunkOld(t, w.attempt(t.Context(), in), chunkStale, "")
			} else {
				w.view = chunkVersionView{imageReleaseView: imageReleaseView{imageEntryView: &imageEntryView{version: 7}}}
				w.commit(t, 0, 1, true)
			}
		})
	}
}

func TestImageChunkFixtureNativeGrant(t *testing.T) {
	for _, n := range []int{1, 2} {
		for _, test := range []string{"credit", "passes", "work", "refusal", "old", "candidate", "large old", "sum", "grant", "scaled"} {
			t.Run(fmt.Sprint(n, test), func(t *testing.T) {
				w := newChunk(t, []UTXOImageEntry{chunkEntry(0), chunkEntry(4), chunkEntry(6), chunkEntry(7)}, "pruned")
				cp := *w.commit(t, 0, n, true).Checkpoint
				in := w.input(t, n, n+1, false)
				_, rows, nodes := w.expected(n + 1)
				logicalMDBXAssert(t, len(rows) == n+1 && len(nodes) == n+1, "single leaf expected")
				old, next := uint64(6*n-2), uint64(6*(n+1)-2)
				g := chunkGrant(3, old, next)
				b := chunkCredit()
				b.NativeWork = g
				switch test {
				case "passes":
					b.Passes = 4
				case "work":
					b.NativeWork--
				case "old":
					old--
				case "candidate":
					next--
				case "refusal":
					w.view.refuse = true
				case "large old":
					old, next, b.NativeWork = math.MaxUint64-10, math.MaxUint64, math.MaxUint64
				case "sum":
					next, b.NativeWork, b.NativeBytes = math.MaxUint64, math.MaxUint64, math.MaxUint64
				case "grant":
					next, b.NativeWork, b.NativeBytes = math.MaxUint64/3, math.MaxUint64, math.MaxUint64
				case "scaled":
					old, next, b.NativeWork, b.NativeBytes = 1<<46, 1<<47, math.MaxUint64, math.MaxUint64
				}
				w.cfg.Limits.OldRows, w.cfg.Limits.CandidateRows = old, next
				window := NewImageChunkWindowV1(time.Now().Add(time.Hour), b)
				w.cfg.Window = window
				if test != "credit" {
					if w.view.refuse {
						w.reject(t, t.Context(), in, chunkStale, "", 1)
						w.view.refuse = false
						w.cfg.Window = window
					}
					before, reads := window.state.left, w.view.viewReadCalls.Load()
					out := w.reject(t, t.Context(), in, chunkCap, "", 0)
					left := window.state.left
					logicalMDBXAssert(t, errors.Is(out.Cause, errImageChunkCapacity) && w.view.viewReadCalls.Load() == reads+1 && mdbx.FixtureReservationLive(w.owner) == 0, "native refusal %v", out.Cause)
					logicalMDBXAssert(t, left.NativeWork == before.NativeWork && left.NativeBytes == before.NativeBytes && left.Passes == before.Passes && left.Retention == before.Retention, "partial grant %+v", left)
					return
				}
				b.Passes = 5
				w.cfg.Window = NewImageChunkWindowV1(time.Now().Add(time.Hour), b)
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
