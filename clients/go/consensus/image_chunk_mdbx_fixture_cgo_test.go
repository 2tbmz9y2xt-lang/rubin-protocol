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
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

func TestImageChunkFixtureRetainedIdentity(t *testing.T) {
	w, intent := newImageEntryWorld(t, 0x71), imageEntryIntentFor(testHashByte(0x99), mdbx.StorageProfilePrunedV1, false, 0)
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
	sites := [10]chunkSite{{key: []byte{2}}, {key: []byte{3}}}
	for i, g := range []uint64{3, 4} {
		role, key := mdbx.TreeRoleSelectorV1(g), btUTXOKey(g, e.Outpoint)
		sites[2+i], sites[4+i] = chunkSite{"binding", role, 0, btMeta(0x11, g)}, chunkSite{"counter", role, 0, btMeta(0x10, g)}
		sites[6+i], sites[8+i] = chunkSite{"entry", role, 1, key}, chunkSite{"leaf", role, 8, binary.BigEndian.AppendUint16(bytes.Clone(key), 0)}
	}
	return sites[:]
}

func (w *chunkWorld) raw(t *testing.T, s chunkSite, value []byte) {
	t.Helper()
	err := map[bool]func() error{true: func() error { return mdbx.FixtureStartupDeleteRow(w.store, s.rank, s.key) }, false: func() error { return mdbx.FixtureSeedRawRow(w.store, s.rank, s.key, value) }}[value == nil]()
	logicalMDBXAssert(t, err == nil, "seed %x %v", s.key, err)
}

func (w *chunkWorld) retained(t *testing.T, alias ImagePrefixSessionV1, cp ImageCheckpointV1, live, open bool, want error, abort ...uint32) {
	t.Helper()
	one, two, calls := w.cfg.Session.IsValid(), alias.IsValid(), 0
	match, copyMatch := w.cfg.Session.MatchesLineage(w.store, cp), alias.MatchesLineage(w.store, cp)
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
	lane, aggregate  uint64
}

// Raw checks avoid reading through a recorded native width failure.
func (w *chunkWorld) damagedImage(t *testing.T, tc chunkRead, original chunkSnapshot) {
	t.Helper()
	omit := map[uint8][]byte{0: tc.site.key}[tc.site.rank]
	logicalMDBXAssert(t, reflect.DeepEqual(original.meta, w.snapshot(t, omit)), "metadata or row count changed")
	for i, rows := range original.rows {
		for _, row := range rows {
			rank := []uint8{1, 8}[i%2]
			value := map[bool][]byte{true: tc.width, false: row.Value}[rank == tc.site.rank && bytes.Equal(row.Key, tc.site.key)]
			ok, err := mdbx.FixtureRawRowEqual(w.store, rank, row.Key, value)
			logicalMDBXAssert(t, ok && err == nil, "damaged role %d key %x changed %v", i, row.Key, err)
		}
	}
	ok, err := mdbx.FixtureRawRowEqual(w.store, tc.site.rank, tc.site.key, tc.width)
	logicalMDBXAssert(t, ok && err == nil, "damaged value %x %v", tc.site.key, err)
}

func (w *chunkWorld) readFailure(t *testing.T, lo int, tc chunkRead) {
	t.Helper()
	in, alias, pre, out := w.input(t, lo, lo+1, true), *w.cfg.Session, w.image(t), ImageChunkOutcomeV1{}
	cp, _, _ := w.expected(lo)
	if tc.width != nil {
		w.raw(t, tc.site, tc.width)
		if tc.site.rank == 0 {
			pre.meta = w.snapshot(t, tc.site.key)
		}
		w.damagedImage(t, tc, pre)
	}
	before, lookups := w.view.viewReadCalls.Load(), 0
	p, r := w.view.counts()
	w.cfg.Rotation, w.view.version = testImageRotation{createFn: func(uint64) *NativeSuiteSet { lookups++; return NewNativeSuiteSet(1) }}, w.cfg.ExpectedViewVersion+1
	if tc.excluded {
		prior, bad := newChunkInput(t, w.entries, "pruned", 1, true)
		bad.interval.Entries[0].Entry.Value = 0
		prior.reject(t, t.Context(), bad, chunkOld, "image_semantics", 1)
		w.cfg.Choice = prior.cfg.Choice
	}
	future := tc.excluded || tc.site.name == "entry" || (tc.site.key == nil && tc.armed.name == "entry")
	in.interval.Entries[0].Entry.CreationHeight = map[bool]uint64{true: 721, false: 100}[future]
	scenario := cmp.Or(tc.scenario, map[bool]mdbx.SelectedDamageScenario{false: mdbx.SelectedDamageProbeOnly, true: mdbx.SelectedDamageGetEIO}[tc.armed.key != nil])
	run := func() { out = w.attempt(t.Context(), in, tc.lane) }
	ev, err := mdbx.FixtureSelectedDamage(w.store, w.owner, scenario, tc.armed.rank, tc.armed.key, func() { rtCharges(t, w.owner, tc.aggregate, run) })
	clean, unreached, growth := tc.scenario == 0 && tc.width == nil, tc.scenario == 0 && tc.armed.key != nil, tc.scenario == 0 && tc.lane+tc.aggregate != 0
	w.retained(t, alias, cp, clean, clean, out.Err)
	checkChunkOld(t, out, tc.result, "")
	logicalMDBXAssert(t, out.Site == tc.site.name && out.Role == tc.site.role && out.Decision == tc.decision, "read disposition %+v", out)
	logicalMDBXAssert(t, growth && mdbx.IsOperationReservationCapacity(out.Cause) || !growth && (tc.site.role != 0 && tc.cause == nil || any(out.Cause) == any(tc.cause)), "read cause %v want %v", out.Cause, tc.cause)
	logicalMDBXAssert(t, !clean || out.Cause != nil && out.Err.Error() == "IMAGE chunk planner decision" && any(out.Err) != any(out.Cause), "planner refusal %+v", out)
	logicalMDBXAssert(t, any(tc.cause) != any(errImageChunkPhase) || out.Cause.Error() == "store phase not eligible for IMAGE Tag 2 append", "chunk phase %v", out.Cause)
	p2, r2 := w.view.counts()
	logicalMDBXAssert(t, ev.BeginOld == 1 && ev.OldAborts == 1 && ev.BeginWrite == 0 && ev.Commits == 0 && p == p2 && r == r2 && before == w.view.viewReadCalls.Load() && lookups == 0 && w.cfg.Choice.Excluded() == tc.excluded && mdbx.FixtureReservationLive(w.owner) == 0, "later effects %+v calls %d", ev, lookups)
	logicalMDBXAssert(t, !unreached && err == nil || unreached && ev.Faults == 0 && err != nil && err.Error() == "selected damage fixture site was not reached exactly as armed", "native evidence for %x %+v %v", tc.armed.key, ev, err)
	if !clean {
		parts, width, joined := genesisMDBXCauses(out.Err), tc.width != nil, tc.scenario == mdbx.SelectedDamageAbortEIO || tc.scenario == mdbx.SelectedDamageGetAbortEIO
		logicalMDBXAssert(t, len(parts) == 1+int(boolByte(joined)) && (!joined || out.Decision == ""), "cleanup causes %v", parts)
		if joined {
			_ = chunkEngine(t, parts[1], mdbx.EngineIO, "abort", 5)
		}
		if !width && tc.scenario == mdbx.SelectedDamageAbortEIO {
			logicalMDBXAssert(t, parts[0].Error() == "IMAGE chunk planner decision", "lost planner stop")
		} else {
			_ = chunkEngine(t, parts[0], map[bool]mdbx.EngineClass{true: mdbx.EngineIntegrity, false: mdbx.EngineIO}[width], "get", map[bool]int{true: -30796, false: 5}[width])
			logicalMDBXAssert(t, tc.site.role == 0 || any(parts[0]) == any(out.Cause), "private read cause")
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
	retained := []string{"intact", "foreign", "both foreign", "checkpoint", "missing", "zero", "work of no chain"}
	ordinary := []string{"foreign", "both foreign", "checkpoint", "missing", "zero", "width", "role", "carrier", "no carrier", "replacement carrier", "pending mismatch", "authority first", "work of no chain", "completed", "history", "early history", "empty", "complete route", "other route", "digest", "choice base", "choice law", "choice height", "choice root", "choice version", "choice width", "choice chain", "choice genesis", "choice release", "choice pin", "choice block", "choice work"}
	for route, cases := range [][]string{ordinary, retained, retained} {
		for _, name := range cases {
			t.Run([]string{"", "prune ", "none "}[route]+name, func(t *testing.T) {
				w := newChunk(t, chunkSeed(), map[bool]string{true: "replacement", false: []string{"archive", "pruned", "pruned"}[route]}[name == "replacement carrier"])
				keys, cp, tree, id := chunkSites(w.entries[0]), w.initial, w.base, testHashByte(0x99)
				tc := chunkRead{armed: keys[2], result: chunkCorrupt, cause: errImageEntryDatabaseMismatch}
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
				case "role", "carrier", "no carrier", "replacement carrier", "pending mismatch", "authority first", "work of no chain", "early history":
					tc.cause, tc.armed = errImageEnvelopeInvalid, keys[1]
					carrier := func() {
						tree.SourceIntent = &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: logicalMDBXMust(cp.OriginalSourceIntent.Encode())}
					}
					authority := func() { tree.Progress.Payload[0]++; w.raw(t, keys[1], id[:]); tc.cause = errImageCheckpointInvalid }
					impossible := func() { // all three copies agree
						tree.Progress.Payload[393], tree.SourceIntent.Payload[390], tree.Authority.Replay.Target.CumulativeChainwork[38] = 0, 0, 0
						tc.cause = errImageCheckpointInvalid
					}
					map[string]func(){"role": func() {
						cp.Destination.ActiveLagID, cp.Destination.TargetLagID = 4, 2
						tree.Progress.Payload = logicalMDBXMust(cp.Encode())
					}, "carrier": func() { tree.SourceIntent.Payload[104]++ }, "no carrier": func() { tree.SourceIntent = nil }, "replacement carrier": carrier, "pending mismatch": func() { tree = imageEntryPruneRecoveryEnv(w.base.SourceIntent.Payload) }, "authority first": authority, "early history": func() { tree.Progress.Payload[len(tree.Progress.Payload)-1]++; tc.cause = errImageCheckpointInvalid }, "work of no chain": impossible}[name]()
					w.raw(t, keys[0], logicalMDBXMust(tree.Encode()))
				case "digest", "completed", "history", "complete route":
					cp, _, _ = w.expected(map[bool]int{true: 1, false: 3}[name == "digest"])
					q := map[string]uint64{"history": 1, "complete route": 721}[name]
					cp.ArchiveBodyCount, tc.result, tc.cause = &q, chunkStale, map[bool]error{true: errImageSessionInvalid, false: errImageChunkComplete}[name == "digest"]
					if name == "complete route" {
						cp.Status, tc.cause, cp.TailCursor = mdbx.TreeProgressCompleteV1, errImageChunkPhase, &ImageTailCursorV1{Height: 720, BlockHash: cp.OriginalSourceIntent.Base.BlockHash}
					}
					seed()
				case "empty":
					for _, key := range [][]byte{{2}, btMeta(0x10, 1), btMeta(0x10, 2), btMeta(0x10, 3), btMeta(0x10, 4), btMeta(0x11, 1), btMeta(0x11, 2)} {
						w.raw(t, chunkSite{key: key}, nil)
					}
					fallthrough
				case "intact":
					tc.result, tc.cause = chunkStale, errImageChunkPhase
				case "other route":
					w.raw(t, keys[0], logicalMDBXMust(imageEntryGenReplayEnv(cp.OriginalSourceIntent.Target).Encode()))
					tc.result, tc.cause, tc.armed = chunkStale, errImageChunkPhase, keys[1]
				default:
					b, c := cp.OriginalSourceIntent.Base, cp.OriginalSourceIntent.Context
					fields := map[string]any{"choice base": &b.BlockHash[0], "choice height": &b.Height, "choice root": &b.UTXORoot[0], "choice version": &c.CommitmentVersion, "choice width": &c.HeaderBytes, "choice chain": &c.ChainID[0], "choice genesis": &c.GenesisHash[0], "choice law": &c.LawPinDigest[0], "choice release": &c.ReleasePinDigest[0], "choice pin": &c.PinHeight, "choice block": &c.PinBlockHash[0], "choice work": &c.MinChainWork[39]}
					field := reflect.ValueOf(fields[name]).Elem()
					field.SetUint(field.Uint() + 1)
					w.cfg.Choice, tc.result, tc.cause = NewImageChunkChoiceV1(b, c), chunkStale, errImageSessionInvalid
				}
				if route != 0 {
					tree = imageEntryPruneRecoveryEnv(logicalMDBXMust(cp.OriginalSourceIntent.Encode()))
					if route == 2 {
						tree.Authority.Phase, tree.Authority.Cleanup = mdbx.StoragePhaseNoneV1, nil
					}
					if name == "work of no chain" {
						tree.SourceIntent.Payload[390], tc.cause = 0, errImageEnvelopeInvalid
					}
					w.raw(t, keys[0], logicalMDBXMust(tree.Encode()))
				}
				w.readFailure(t, 0, tc)
			})
		}
	}
}

func TestImageChunkFixtureReads(t *testing.T) {
	sites, size, work := chunkSites(chunkEntry(5)), uint64(0), uint64(0)
	const saved = 512 + 4*65596
	for _, aggregate := range []bool{false, true} {
		t.Run(fmt.Sprint("saved hold ", aggregate), func(t *testing.T) {
			w := seededChunk(t, chunkSeed(), "pruned", 1, false)
			win, need, site := w.cfg.Window, uint64(chunkPrefixBytes+saved), sites[6]
			for i, tc := range []chunkRead{{armed: site, result: chunkCap}, {site: site, armed: site, result: chunkOld, scenario: mdbx.SelectedDamageGetEIO}} {
				free, left := need-1+uint64(i), win.state.left
				tc.lane, tc.aggregate = (154611183-free)*uint64(boolByte(!aggregate)), (805306368-free)*uint64(boolByte(aggregate))
				w.readFailure(t, 1, tc)
				left.Attempts, left.Bytes, left.Work = left.Attempts-1, left.Bytes-need, left.Work-chunkPrefixWork-5
				logicalMDBXAssert(t, w.cfg.Window == win && win.state.left == left, "saved read balance %+v want %+v", win.state.left, left)
			}
		})
	}
	grants := [][2]uint64{{5242880, 8192}, {33, 2}, {512, 1}, {512, 1}, {512, 1}, {512, 1}, {saved, 5}, {saved, 5}, {512, 1}, {512, 1}}
	for i, site := range sites {
		t.Run(fmt.Sprintf("read %d", i), func(t *testing.T) {
			w, result := seededChunk(t, chunkSeed(), "pruned", 1, false), map[bool]string{true: entryReadIO, false: chunkOld}[i < 2]
			if i != 0 {
				w.fundThrough(t, size, work, grants[i][0], grants[i][1], func(t *testing.T) {
					w.readFailure(t, 1, chunkRead{armed: site, result: chunkCap, cause: errImageChunkCapacity})
				})
			}
			w.readFailure(t, 1, chunkRead{site: site, armed: site, result: result, scenario: mdbx.SelectedDamageGetEIO})
		})
		size, work = size+grants[i][0], work+grants[i][1]
	}
	for i := 2; i < len(sites); i++ {
		site := sites[i]
		t.Run(fmt.Sprintf("width %d", i), func(t *testing.T) {
			w, result := seededChunk(t, chunkSeed(), "pruned", 1, false), map[bool]string{true: chunkCorrupt, false: chunkOld}[site.name == "binding"]
			w.readFailure(t, 1, chunkRead{site: site, width: []byte{1}, result: result, decision: map[string]string{chunkOld: "target local"}[result]})
		})
	}
	seededChunk(t, chunkSeed(), "pruned", 1, false).readFailure(t, 1, chunkRead{site: sites[6], width: []byte{1}, scenario: mdbx.SelectedDamageAbortEIO, result: chunkCorrupt})
	for _, scenario := range []mdbx.SelectedDamageScenario{mdbx.SelectedDamageGetAbortEIO, mdbx.SelectedDamageAbortEIO} {
		w, tc := seededChunk(t, chunkSeed(), "pruned", 1, false), chunkRead{site: sites[6], armed: sites[6], result: chunkOld, scenario: scenario}
		if scenario == mdbx.SelectedDamageAbortEIO {
			w.raw(t, sites[6], nil)
			tc.cause = errImageChunkMissing
		}
		w.readFailure(t, 1, tc)
	}
}

func TestImageChunkFixtureDamage(t *testing.T) {
	for lo, indices := range [][]int{{2, 3, 4, 5}, {2, 3, 4, 5, 6, 7, 8, 9}, {4, 5, 6, 7}} {
		sites := chunkSites(chunkSeed()[max(0, lo-1)])
		later := append(slices.Clone(sites[1:[]int{6, 10, 10}[lo]]), chunkSite{})
		counters := map[bool][]string{false: {"wrong", "missing", "both", "absent pair", "count"}, true: {"count", "count pair"}}[lo == 2]
		changes := map[string][]string{"binding": {"wrong"}, "counter": counters, "entry": {"wrong", "missing", "both", "absent pair", "malformed", "excluded", "coinbase"}, "leaf": {"wrong", "missing", "both", "absent pair", "nonzero", "nonzero pair"}}
		for _, i := range indices {
			site := sites[i]
			for _, bad := range changes[site.name] {
				paired := bad == "both" || strings.HasSuffix(bad, " pair")
				if paired && i%2 != 0 || bad == "excluded" && i != 6 || bad == "coinbase" && i != 7 {
					continue
				}
				t.Run(fmt.Sprintf("%d %s %d %s", lo, site.name, site.role, bad), func(t *testing.T) {
					w, val, tc := seededChunk(t, chunkSeed(), "pruned", lo, false), []byte(nil), chunkRead{site: site, armed: later[i], decision: "target local", result: chunkOld, excluded: bad == "excluded"}
					switch site.name {
					case "binding":
						tc.result, tc.cause, tc.decision, val = chunkCorrupt, errImageChunkBinding, "", make([]byte, 133)
					case "counter":
						n, count := map[string]int{"count": []int{1, 2, 1}[lo], "count pair": 1}[bad]
						tc.cause, val = errImageChunkCounter, binary.BigEndian.AppendUint64(nil, uint64(89*lo)+uint64(boolByte(!count)))
						val = binary.BigEndian.AppendUint64(val, uint64(cmp.Or(n, lo)))
					case "entry":
						tc.cause, val = errImageChunkEntry, chunkBytes(w.entries[lo-1])[36:]
						val[0], val[len(val)-1] = val[0]+boolByte(bad != "coinbase"), boolByte(bad == "coinbase")
						if bad == "malformed" {
							val[len(val)-1] = 2
							_, tc.cause = mdbx.DecodeUTXOValue(val)
							logicalMDBXAssert(t, tc.cause != nil, "invalid coinbase flag accepted")
						}
					case "leaf":
						tc.cause, val = errImageChunkLeaf, append(make([]byte, 31), boolByte(strings.HasPrefix(bad, "nonzero")))
					}
					if bad == "missing" || bad == "absent pair" {
						tc.cause, val = errImageChunkMissing, nil
					}
					if site.rank == 8 && val == nil {
						before, pair := w.image(t), []mdbx.Mutation(nil)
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
						if other := i ^ 1; bad != "absent pair" {
							w.raw(t, sites[other], before.rows[(other-8)*2+1][lo-1].Value)
						}
					} else {
						for _, target := range sites[i : i+1+int(boolByte(paired))] {
							w.raw(t, target, val)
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

// A failed begin or an outer prewrite refusal adds one debit outside protection.
func (w *chunkWorld) nativeBalance(t *testing.T, initialDebit bool) func() {
	window, want := w.cfg.Window, w.cfg.Window.state.left
	w.view.onProt = func() { want = window.state.left }
	return func() {
		t.Helper()
		if initialDebit {
			want.Attempts, want.Bytes, want.Work = want.Attempts-1, want.Bytes-5242880, want.Work-8192
		}
		logicalMDBXAssert(t, w.cfg.Window == window && window.state.left == want, "native balance %+v want %+v", window.state.left, want)
	}
}

func TestImageChunkFixtureCrossing(t *testing.T) {
	for _, hi := range []int{2, 3} {
		control := seededChunk(t, chunkSeed(), "pruned", 1, false)
		control.commit(t, control.input(t, 1, hi, true))
		post := control.image(t)
		cross := func(name string, scenario mdbx.SelectedDamageScenario, truth mdbx.CommitTruth, result, canonical string) {
			t.Run(fmt.Sprint(name, hi), func(t *testing.T) {
				w := newChunk(t, chunkSeed(), "pruned")
				cp := *w.commit(t, w.input(t, 0, 1, false)).Checkpoint
				pre, alias, choice, in := w.image(t), *w.cfg.Session, w.cfg.Choice, w.input(t, 1, hi, true)
				out, outer, err, armErr := ImageChunkOutcomeV1{}, ImageChunkOutcomeV1{}, error(nil), error(nil)
				ev, obs, gets, atWrite := mdbx.SelectedDamageEvidence{}, mdbx.PairReadObservation{}, uint64(0), uint64(0)
				protected, written, calls, cached := true, false, 0, name == "new" || name == "unreadable"
				checkBalance := w.nativeBalance(t, cached)
				run := func() {
					calls++
					ev, err = mdbx.FixtureSelectedDamage(w.store, w.owner, scenario, 0, []byte{2}, func() {
						obs, armErr = mdbx.FixturePairReadObservation(w.store, func(site uint32) {
							if site == 3 {
								written, atWrite = true, gets
							}
							gets += uint64(boolByte(site == 1))
							protected = protected && (!written || w.view.held.Load() && !alias.IsValid())
						}, func() { out = w.attempt(t.Context(), in) })
					})
				}
				map[bool]func(){true: func() { outer = w.attempt(chunkOuterContext{t.Context(), run}, in) }, false: run}[cached]()
				w.retained(t, alias, cp, false, false, out.Err)
				checkBalance()
				w.checkChoice(t, choice)
				spent := w.attempt(t.Context(), in)
				logicalMDBXAssert(t, calls == 1 && err == nil && ev.Commits == 1 && ev.BeginRead == 1 && ev.ReadGets > 0 && armErr == nil && obs.Gets == gets && gets-atWrite >= ev.ReadGets && written && protected && w.view.released(2) && mdbx.FixtureReservationLive(w.owner) == 0, "crossing %+v %v probe %v", ev, err, armErr)
				logicalMDBXAssert(t, out.Truth == truth && out.Index == -1 && out.Stage == mdbx.UpdateStageCommitMayHaveCrossed && out.CanonicalTruth == canonical && out.Result == result && out.Decision == "" && out.Diagnostic == "" && out.Session == nil, "crossing %+v", out)
				replayCrossedErr(t, out.Err, truth, name == "unreadable")
				parts := genesisMDBXCauses(out.Err)
				_ = btfEngine(t, parts[0], "update", mdbx.EngineCapacity, 28, "error 28")
				if name == "unreadable" {
					_ = btfEngine(t, parts[1], "update", mdbx.EngineIO, 5, "error 5")
				}
				logicalMDBXAssert(t, !cached || outer.Stage == mdbx.UpdateStagePrewrite && outer.Index == -1 && outer.Truth == truth && outer.CanonicalTruth == "OLD" && outer.Result == chunkCap && replaySameErr(outer.Err, out.Err) && outer.Session == nil && outer.Checkpoint == nil && !outer.Terminal && outer.AfterBaseSupply == nil && w.view.viewReadCalls.Load() == 4, "retained prewrite %+v", outer)
				checkChunkOld(t, spent, chunkStale, "")
				logicalMDBXAssert(t, name == "new" || out.Checkpoint == nil && !out.Terminal && out.AfterBaseSupply == nil, "unproved effects")
				if name == "third" {
					w.assertClosedCorruptReopen(t, name)
					return
				}
				w.reopenClosed(t)
				want := map[string]chunkSnapshot{"old": pre, "new": post, "unreadable": post}[name]
				logicalMDBXAssert(t, reflect.DeepEqual(want, w.image(t)), "crossed tuple")
				if name == "new" {
					w.checkNew(t, out, hi)
				}
			})
		}
		cross("old", mdbx.SelectedDamageCommitOld, mdbx.CommitTruthOld, "TERMINAL_PERSISTENCE(old)", "OLD")
		cross("new", mdbx.SelectedDamageCommitNew, mdbx.CommitTruthNew, "TERMINAL_PERSISTENCE(new)", "NEW")
		cross("unreadable", mdbx.SelectedDamageCommitUnreadable, mdbx.CommitTruthUnknown, "TERMINAL_PERSISTENCE(neither_or_unreadable)", "UNKNOWN")
		cross("third", mdbx.SelectedDamageCommitThird, mdbx.CommitTruthUnknown, "TERMINAL_PERSISTENCE(neither_or_unreadable)", "UNKNOWN")
	}
}

func TestImageChunkFixturePoll(t *testing.T) {
	w := seededChunk(t, chunkSeed(), "pruned", 1, true)
	cp, _, _ := w.expected(1)
	in, calls, canceled, stop := w.input(t, 1, 2, true), 0, false, error(nil)
	w.cfg.Rotation = testImageRotation{createFn: func(uint64) *NativeSuiteSet { calls++; return NewNativeSuiteSet(1) }}
	before, alias, left := w.image(t), *w.cfg.Session, w.cfg.Window.state.left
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
	for at := 0; at <= 10; at++ {
		w, in, cp, rotation := w, in, cp, w.cfg.Rotation
		if at == 0 {
			w = seededChunk(t, chunkSeed(), "pruned", 1, true)
			cp, _, _ = w.expected(1)
			in, w.cfg.Rotation = w.input(t, 1, 2, true), rotation
			raw := chunkBytes(w.entries[0])[36:]
			raw[0]++
			w.raw(t, chunkSites(w.entries[0])[6], raw)
		}
		before, alias, left := w.image(t), *w.cfg.Session, w.cfg.Window.state.left
		ctx, cancel := context.WithCancel(t.Context())
		out, n := ImageChunkOutcomeV1{}, 0
		_, err := mdbx.FixturePairReadObservation(w.store, func(site uint32) {
			n += int(boolByte(site == 1))
			if site == 1 && n == cmp.Or(at, 7) {
				cancel()
			}
		}, func() { out = w.attempt(ctx, in) })
		cancel()
		w.retained(t, alias, cp, true, true, nil)
		logicalMDBXAssert(t, at != 1 || left.Bytes-w.cfg.Window.state.left.Bytes == 5242880, "identity debit after cancellation")
		checkChunkOld(t, out, map[bool]string{true: chunkOld, false: wantImageEntryCancellation}[at == 0], "")
		logicalMDBXAssert(t, out.Err.Error() == "IMAGE chunk planner decision" && any(out.Err) != any(out.Cause) && (at != 0 || out.Decision == "target local" && out.Site == "entry" && out.Role == mdbx.TreeRoleTargetCurrentV1 && any(out.Cause) == any(errImageChunkEntry)), "planner refusal at read %d %+v", at, out)
		logicalMDBXAssert(t, err == nil && n == cmp.Or(at, 7) && (at == 0 || any(out.Cause) == any(context.Canceled) && out.Decision == "") && w.view.released(1) && calls == 0 && !w.cfg.Choice.Excluded() && mdbx.FixtureReservationLive(w.owner) == 0 && reflect.DeepEqual(before, w.image(t)), "cancel at read %d reached %d cause %v", at, n, out.Cause)
	}
	w.commit(t, in)
}

func TestImageChunkFixtureNativeFailure(t *testing.T) {
	fault := func(name string, key []byte, scenario mdbx.SelectedDamageScenario, stage mdbx.UpdateStage, result string, class mdbx.EngineClass, code int, diagnostic string) {
		t.Run(name, func(t *testing.T) {
			w, in := newChunkInput(t, chunkSeed(), "archive", 2, true)
			pre, alias, choice, out := w.image(t), *w.cfg.Session, w.cfg.Choice, ImageChunkOutcomeV1{}
			run := func() { out = w.attempt(t.Context(), in) }
			err, ev, drift := error(nil), mdbx.SelectedDamageEvidence{}, uint32(0)
			checkBalance := w.nativeBalance(t, name == "begin")
			if scenario == 0 {
				drift, err = mdbx.FixtureWriteSnapshotDrift(w.store, 0, key, run)
			} else {
				ev, err = mdbx.FixtureSelectedDamage(w.store, w.owner, scenario, 0, key, run)
			}
			w.retained(t, alias, w.initial, false, false, out.Err)
			checkBalance()
			w.checkChoice(t, choice)
			logicalMDBXAssert(t, err == nil && ev.Faults+uint64(drift) == 1 && ev.Commits == 0 && w.view.released(int(boolByte(name != "begin"))) && mdbx.FixtureReservationLive(w.owner) == 0, "fault %+v %v", ev, err)
			logicalMDBXAssert(t, out.Stage == stage && out.Index == -1 && out.Truth == mdbx.CommitTruthOld && out.CanonicalTruth == "OLD" && out.Result == result && out.Checkpoint == nil && out.Session == nil && out.Diagnostic == "" && !out.Terminal && out.AfterBaseSupply == nil, "definite failure %+v", out)
			_ = btfEngine(t, out.Err, "update", class, code, diagnostic)
			if scenario == 0 {
				w.assertClosedCorruptReopen(t, name)
				return
			}
			w.reopenClosed(t)
			logicalMDBXAssert(t, reflect.DeepEqual(pre, w.image(t)), "failed write changed tuple")
		})
	}
	fault("begin", []byte{2}, mdbx.SelectedDamageBeginEIO, 1, entryReadIO, mdbx.EngineIO, 5, "error 5")
	fault("writer", []byte{2}, mdbx.SelectedDamageWriteBeginTxnFull, 1, "LOCAL_RESOURCE_UNAVAILABLE(storage_transaction)", mdbx.EngineTransaction, -30788, "MDBX_TXN_FULL: Transaction has too many dirty pages, i.e transaction is too big")
	fault("authority", []byte{2}, mdbx.SelectedDamagePutEIO, 2, "LOCAL_PERSISTENCE_ERROR(precommit)", mdbx.EngineIO, 5, "error 5")
	fault("lag", btMeta(0x10, 4), mdbx.SelectedDamagePutEIO, 2, "LOCAL_PERSISTENCE_ERROR(precommit)", mdbx.EngineIO, 5, "error 5")
	fault("drift", []byte{2}, 0, 1, chunkStale, mdbx.EngineStateMismatch, -30779, "OLD/write snapshot mismatch")
}

func TestImageChunkFixtureLifetime(t *testing.T) {
	lifetime := func(mode uint32, blocked bool, want, reason string) {
		t.Run(fmt.Sprint(mode, blocked, reason), func(t *testing.T) {
			w, first := newChunkInput(t, chunkSeed(), "archive", 1, false)
			cp := *w.commit(t, first).Checkpoint
			in, pre, alias, choice, original := w.input(t, 1, 3, true), w.image(t), *w.cfg.Session, w.cfg.Choice, w.store
			verify := func() { logicalMDBXAssert(t, reflect.DeepEqual(pre, w.image(t)), "lifetime changed image") }
			out, arm, check, active := ImageChunkOutcomeV1{}, error(nil), (func())(nil), t.Context()
			cancelled, polls, aborts, resolved, observed := reason == "cancel", 0, 0, false, false
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			guard := &imageEntryGuardCtx{Context: ctx, held: &w.view.held, onErr: func() { polls, resolved = polls+1, observed && !original.IsOpenV1() }}
			probe := func(site uint32) {
				if site == 4 {
					aborts, observed = aborts+1, aborts == 0 && w.store.IsOpenV1() && w.view.held.Load() && alias.IsValid() == cancelled && w.cfg.Session.IsValid() == cancelled && choice.Excluded() == (reason == "image_semantics")
				}
			}
			attempt, cause := func() { out = w.attempt(active, in) }, errImageChunkInput
			run, guarded := attempt, func() { _, arm = mdbx.FixturePairReadObservation(original, probe, attempt) }
			switch {
			case reason == "width":
				tc := chunkRead{site: chunkSites(w.entries[0])[6], width: []byte{1}}
				w.raw(t, tc.site, tc.width)
				verify = func() { w.damagedImage(t, tc, pre) }
				verify()
			case reason == "":
				in.interval, run = nil, map[bool]func(){true: func() { out.Err = original.Close() }, false: attempt}[mode == 0]
			case reason == "panic" || reason == "Goexit":
				run = func() { check = w.unwind(t, in, "lookup", reason == "Goexit") }
			case cancelled:
				active, w.view.onProt, cause, run = guard, cancel, context.Canceled, guarded
			case reason == "image_semantics":
				in.interval.Entries[0].Entry.CreationHeight, cause, run = 721, errImageEntrySemantics, guarded
			case reason == "image_root":
				in.interval.Entries[0].Entry.Value, cause, run = in.interval.Entries[0].Entry.Value+1, errImageFrontierInvalid, guarded
			}
			state, _, err := mdbx.FixtureStartupCleanup(w.store, mode, blocked, run)
			raw, result, release := out.Err, chunkOld, sync.OnceValue(func() error { return mdbx.FixtureStartupRelease(original) })
			dispose := func() { logicalMDBXAssert(t, state == "CLOSED" || release() == nil, "release retained owner") }
			t.Cleanup(dispose)
			w.retained(t, alias, cp, false, false, out.Err, mode)
			logicalMDBXAssert(t, err == nil && state == want && choice == w.cfg.Choice && choice.Excluded() == (reason == "image_semantics") && w.cfg.Choice.Excluded() == choice.Excluded() && w.view.released(1+int(boolByte(reason != "" && reason != "width" && check == nil))) && mdbx.FixtureReservationLive(w.owner) == 0, "native lifetime %s %v", state, err)
			logicalMDBXAssert(t, !cancelled || arm == nil && observed && polls == 2 && resolved && !guard.errUnderHold.Load() && any(out.Cause) == any(context.Canceled) && out.Decision == "", "cancellation after abort %d polls %d resolved %t cause %v", mode, polls, resolved, out.Cause)
			if blocked {
				busy := chunkEngine(t, raw, mdbx.EngineConcurrency, "close", -30778)
				logicalMDBXAssert(t, !busy.ReopenRequired && busy.TreeObservation == nil && busy.Diagnostic == "MDBX_BUSY: Another write transaction is running, or environment is already used while opening with MDBX_EXCLUSIVE flag" && (busy.Cause == nil) == (mode == 0 && reason == ""), "busy primary %v", busy.Cause)
				raw, result = busy.Cause, chunkBusy
			}
			switch {
			case reason == "width":
				checkChunkOld(t, out, chunkBusy, "")
				get := chunkEngine(t, raw, mdbx.EngineIntegrity, "get", -30796)
				logicalMDBXAssert(t, any(out.Cause) == any(get) && get.Diagnostic == "invalid tree native representation" && get.Cause != nil && get.TreeObservation == nil && !get.ReopenRequired && out.Site == "entry" && out.Role == mdbx.TreeRoleTargetCurrentV1 && out.Decision == "", "busy read %+v", out)
			case check != nil:
				check()
			case mode == 9:
				checkChunkOld(t, out, map[bool]string{true: wantImageEntryCancellation, false: result}[cancelled], map[bool]string{false: reason}[cancelled])
				parts := genesisMDBXCauses(raw)
				logicalMDBXAssert(t, arm == nil && observed == (reason != "") && len(parts) == 2 && parts[0].Error() == "IMAGE chunk planner decision" && any(out.Cause) == any(cause) && out.Decision == "", "joined abort %v observed %t arm %v", parts, observed, arm)
				btfAbortResult(t, raw, 9, parts[0])
			case mode == 10:
				checkChunkOld(t, out, chunkBad, "")
				abort := chunkEngine(t, out.Err, mdbx.EngineLocalInvariant, "abort", -30416)
				logicalMDBXAssert(t, abort.Cause != nil && abort.Cause.Error() == "IMAGE chunk planner decision" && any(out.Cause) == any(cause), "retained primary %v", abort.Cause)
				btfAbortResult(t, out.Err, 10, abort.Cause)
			}
			dispose()
			w.reopenClosed(t)
			logicalMDBXAssert(t, !alias.IsValid() && !w.cfg.Session.IsValid(), "session revived")
			verify()
		})
	}
	lifetime(0, true, "CLOSE_BLOCKED", "")
	lifetime(0, true, "CLOSE_BLOCKED", "width")
	lifetime(9, true, "CLOSE_BLOCKED", "")
	lifetime(9, false, "CLOSED", "image_semantics")
	lifetime(9, false, "CLOSED", "image_root")
	for _, reason := range []string{"", "panic", "Goexit", "cancel"} {
		lifetime(9, false, "CLOSED", reason)
		lifetime(10, false, "POISONED_THREAD", reason)
	}
}

func TestImageChunkFixtureClaim(t *testing.T) {
	for _, name := range []string{"commit", "read", "funding", "presence", "panic", "cancel", "stale", "commit prefix", "read prefix"} {
		t.Run(name, func(t *testing.T) {
			name, _, prefix := strings.Cut(name, " ")
			w, in := newChunkInput(t, chunkSeed()[:map[bool]int{true: 3, false: 1}[prefix]], "pruned", 1, true)
			if name == "presence" {
				w.raw(t, chunkSites(w.entries[0])[6], chunkBytes(w.entries[0])[36:])
			}
			pre, alias, choice, window, hold := w.image(t), *w.cfg.Session, w.cfg.Choice, w.cfg.Window, map[string]uint64{"funding": 154611183 - chunkOneBytes}[name]
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			gctx, reads, protected, writes, aborts, polls, projected := &imageEntryGuardCtx{Context: ctx, held: &w.view.held}, 0, 0, 0, 0, 0, uint64(0)
			during, stop := ImageChunkCreditV1{}, map[bool]func(){true: cancel, false: func() {}}[name == "cancel"]
			w.view.refuse, w.view.onProt = name == "stale", func() { during = window.state.left; stop() }
			gctx.onErr = func() {
				polls++
				if aborts == 2 && !w.view.held.Load() {
					projected = mdbx.FixtureReservationLive(w.owner)
				}
			}
			raised, arm, out, ok, claim := any(nil), error(nil), ImageChunkOutcomeV1{}, true, name != "cancel" && name != "stale"
			probe := func(site uint32) {
				h := w.view.held.Load()
				if site == 1 && !h {
					reads, ok = reads+1, ok && alias.IsValid() && w.cfg.Session.IsValid()
					return
				}
				protected, aborts = protected+int(boolByte(site == 1)), aborts+int(boolByte(site == 4 || site == 5))
				ok = ok && h && alias.IsValid() != claim && w.cfg.Session.IsValid() != claim && w.store.IsOpenV1() && mdbx.FixtureReservationLive(w.owner) >= chunkOneBytes
				if name == "read" && site == 1 && protected == 1 || name == "commit" && site == 3 && writes == 0 {
					ok = ok && writes == 0
					cancel()
				}
				writes += int(boolByte(site == 3))
				if site == 3 && name == "panic" {
					panic("write interrupted")
				}
			}
			func() {
				defer func() { raised = recover() }()
				_, arm = mdbx.FixturePairReadObservation(w.store, probe, func() { out = w.attempt(gctx, in, hold) })
			}()
			w.retained(t, alias, w.initial, !claim, true, nil)
			logicalMDBXAssert(t, reads == 6 && (protected > 0) == claim && aborts == 2 && choice == w.cfg.Choice && !choice.Excluded() && !w.cfg.Choice.Excluded() && ok && w.view.released(1) && !gctx.errUnderHold.Load() && mdbx.FixtureReservationLive(w.owner) == 0, "claim reads %d protected %d abort %d lifetime %t", reads, protected, aborts, ok)
			logicalMDBXAssert(t, arm == nil && (raised != nil) == (name == "panic"), "unwind %v arm %v", raised, arm)
			logicalMDBXAssert(t, w.cfg.Window == window && window.state.left == during && during == w.guardCredit(1, 1, true, true), "guard credit %+v after %+v", during, window.state.left)
			switch name {
			case "commit", "read":
				logicalMDBXAssert(t, writes > 0 && errors.Is(ctx.Err(), context.Canceled) && out.Result == "" && out.Err == nil && out.Cause == nil, "late cancellation")
				w.checkNew(t, out, 1)
			case "funding":
				checkChunkOld(t, out, chunkCap, "")
				_ = chunkEngine(t, out.Err, mdbx.EngineCapacity, "update", -30417)
			case "presence":
				checkChunkOld(t, out, chunkBad, "")
				engine := btfEngine(t, out.Err, "update", mdbx.EngineStateMismatch, -30799, "MDBX_KEYEXIST: Key/data pair already exists")
				logicalMDBXAssert(t, engine.TreeObservation == nil && out.Cause == nil && out.Decision == "" && len(pre.rows[0]) == 1 && bytes.Equal(pre.rows[0][0].Value, chunkBytes(w.entries[0])[36:]), "presence mismatch %+v", out)
			case "panic":
				logicalMDBXAssert(t, raised == "write interrupted" && writes == 1, "panic %v", raised)
			case "cancel", "stale":
				checkChunkOld(t, out, map[string]string{"cancel": wantImageEntryCancellation, "stale": chunkStale}[name], "")
				logicalMDBXAssert(t, name != "cancel" || polls == 2 && projected == chunkOneBytes, "cancel projection calls %d live %d outcome %+v", polls, projected, out)
				logicalMDBXAssert(t, out.Err.Error() == "IMAGE chunk planner decision" && any(out.Err) != any(out.Cause) && any(out.Cause) == any(map[string]error{"cancel": context.Canceled, "stale": errImageEntryStaleView}[name]) && out.Decision == "", "guard refusal %+v", out)
			}
			logicalMDBXAssert(t, name == "commit" || name == "read" || reflect.DeepEqual(pre, w.image(t)) && (name == "panic" || writes == 0), "unexpected write")
			if claim {
				checkChunkOld(t, w.attempt(t.Context(), in), chunkStale, "")
				logicalMDBXAssert(t, w.cfg.Window == window && window.state.left == during, "spent claim changed credit")
				if prefix {
					logicalMDBXAssert(t, w.cfg.Window == window && out.Session.MatchesLineage(w.store, *out.Checkpoint) == nil, "successor after cancellation")
					w.cfg.Session = out.Session
					w.commit(t, w.input(t, 1, 3, true))
					logicalMDBXAssert(t, w.cfg.Window == window && window.state.left.Attempts == 126, "adjacent attempt window")
				}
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
		g, normal, full := chunkGrant(3, old, next), chunkCredit(), uint64(math.MaxUint64)
		type grant struct {
			name                                           string
			oldBound, nextBound, passes, work, nativeBytes uint64
		}
		for _, tc := range slices.Concat(
			[]grant{{"credit", old, next, 5, g, normal.NativeBytes}, {"passes", old, next, 4, g, normal.NativeBytes}, {"work", old, next, normal.Passes, g - 1, normal.NativeBytes}},
			[]grant{{"refusal", old, next, normal.Passes, g, normal.NativeBytes}, {"retry", old, next, normal.Passes, g, normal.NativeBytes}, {"old", old - 1, next, normal.Passes, g, normal.NativeBytes}, {"candidate", old, next - 1, normal.Passes, g, normal.NativeBytes}},
			[]grant{{"large old", full - 10, full, normal.Passes, full, normal.NativeBytes}, {"sum", old, full, normal.Passes, full, full}, {"grant", old, full / 3, normal.Passes, full, full}, {"scaled", 1 << 46, 1 << 47, normal.Passes, full, full}},
			[]grant{{"backed", old + 2, next, 5, g + 18, normal.NativeBytes}, {"backed short", old + 2, next, 5, g + 17, normal.NativeBytes}, {"growth", old + 3, next, 5, normal.NativeWork, normal.NativeBytes}},
		) {
			t.Run(fmt.Sprint(n, tc.name), func(t *testing.T) {
				w := newChunk(t, []UTXOImageEntry{chunkEntry(0), chunkEntry(4), chunkEntry(6), chunkEntry(7)}, map[bool]string{true: "archive", false: "pruned"}[tc.name == "retry"])
				cp := *w.commit(t, w.input(t, 0, n, true)).Checkpoint
				in, b, deadline, choice := w.input(t, n, n+1, false), normal, time.Now().Add(time.Hour), w.cfg.Choice
				after, rows, nodes := w.expected(n + 1)
				logicalMDBXAssert(t, len(rows) == n+1 && len(nodes) == n+1, "single leaf expected")
				b.Passes, b.NativeWork, b.NativeBytes = tc.passes, tc.work, tc.nativeBytes
				window := NewImageChunkWindowV1(deadline, b)
				w.cfg.Window, w.cfg.Limits.OldRows, w.cfg.Limits.CandidateRows = window, tc.oldBound, tc.nextBound
				if tc.nextBound > 23431220815239 {
					w.invalidLimits(t, in)
					logicalMDBXAssert(t, mdbx.FixtureReservationLive(w.owner) == 0, "preflight reservation")
					w.cfg.Limits.OldRows, w.cfg.Limits.CandidateRows = old, next
					w.commit(t, in)
					return
				}
				if tc.name != "credit" && tc.name != "backed" {
					pre, alias, refused, held, first := w.image(t), *w.cfg.Session, tc.name == "refusal" || tc.name == "retry", ImageChunkCreditV1{}, ImageChunkOutcomeV1{}
					if refused {
						w.view.refuse, w.view.onProt = true, func() { held = w.cfg.Window.state.left }
						first, w.view.refuse = w.attempt(t.Context(), in), false
					}
					before, reads := window.state.left, w.view.viewReadCalls.Load()
					live := w.cfg.Session.state == alias.state && !alias.state.invalidated.Load() && !choice.Excluded() && w.view.released(1+int(boolByte(refused))) && mdbx.FixtureReservationLive(w.owner) == 0
					out := w.attempt(t.Context(), in)
					w.retained(t, alias, cp, true, true, nil)
					if refused {
						checkChunkOld(t, first, chunkStale, "")
						logicalMDBXAssert(t, first.Err.Error() == "IMAGE chunk planner decision" && any(first.Err) != any(first.Cause) && any(first.Cause) == any(errImageEntryStaleView) && first.Decision == "" && live, "stale protection %+v", first)
						retained := uint64(len(logicalMDBXMust(EncodeImageAuthorityEnvelopeV1(w.base, after, true)))) + 2*(25+89+8+186)
						logicalMDBXAssert(t, held == before && b.Passes-held.Passes == 5 && b.NativeWork-held.NativeWork == g && b.NativeBytes-held.NativeBytes == 4*65606*g+32*1048576 && b.Retention-held.Retention == retained, "refunded grant %+v", held)
					}
					checkChunkOld(t, out, chunkCap, "")
					logicalMDBXAssert(t, out.Err.Error() == "IMAGE chunk planner decision" && any(out.Err) != any(out.Cause) && out.Decision == "" && w.view.released(1+int(boolByte(refused))) && w.cfg.Window == window && w.cfg.Choice == choice && !choice.Excluded() && reflect.DeepEqual(pre, w.image(t)), "capacity retry %+v", out)
					left := window.state.left
					logicalMDBXAssert(t, any(out.Cause) == any(errImageChunkCapacity) && w.view.viewReadCalls.Load() == reads+1 && mdbx.FixtureReservationLive(w.owner) == 0, "native refusal %v", out.Cause)
					logicalMDBXAssert(t, left.NativeWork == before.NativeWork && left.NativeBytes == before.NativeBytes && left.Passes == before.Passes && left.Retention == before.Retention, "partial grant %+v", left)
					if tc.name == "retry" {
						fresh, first := newChunkInput(t, w.entries, "retry", 1, true)
						fresh.cfg.Choice, fresh.cfg.Window, fresh.cfg.Limits = choice, window, w.cfg.Limits
						logicalMDBXAssert(t, fresh.initial.OriginalSourceIntent == w.initial.OriginalSourceIntent && fresh.initial.EntryCount == 0 && w.cfg.Choice == choice && w.cfg.Window == window && left.NativeWork == 0, "retry generation")
						refused := fresh.reject(t, t.Context(), first, chunkCap, "", 0)
						left.Attempts, left.Bytes, left.Work = left.Attempts-1, left.Bytes-chunkOneBytes-40, left.Work-chunkOneWork
						logicalMDBXAssert(t, any(refused.Cause) == any(errImageChunkCapacity) && fresh.view.viewReadCalls.Load() == 1 && mdbx.FixtureReservationLive(fresh.owner) == 0, "retry refusal %+v", refused)
						logicalMDBXAssert(t, fresh.cfg.Choice == choice && !choice.Excluded() && fresh.cfg.Window == window && window.state.deadline == deadline && window.state.left == left, "retry window %+v want %+v", window.state.left, left)
					}
					return
				}
				alias, out := *w.cfg.Session, ImageChunkOutcomeV1{}
				checkBalance := w.nativeBalance(t, false)
				ev, err := mdbx.FixtureSelectedDamage(w.store, w.owner, mdbx.SelectedDamageCommitNew, 0, []byte{2}, func() { out = w.attempt(t.Context(), in) })
				w.retained(t, alias, cp, false, false, out.Err)
				checkBalance()
				logicalMDBXAssert(t, err == nil && ev.BeginRead == 1 && ev.ReadGets > 0 && ev.Commits == 1 && out.Result == "TERMINAL_PERSISTENCE(new)" && w.cfg.Window.state.left.NativeWork == 0 && w.cfg.Window.state.left.Passes == 0, "crossing debit %v %+v %+v", err, ev, out)
				replayCrossedErr(t, out.Err, mdbx.CommitTruthNew, false)
				w.reopenClosed(t)
				w.checkNew(t, out, n+1)
			})
		}
	}
}
