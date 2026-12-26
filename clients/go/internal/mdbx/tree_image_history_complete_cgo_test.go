//go:build cgo && (darwin || linux) && (amd64 || arm64)

package mdbx

import (
	"bytes"
	"crypto/sha3"
	"errors"
	"runtime"
	"slices"
	"testing"
)

func thcSeedStore(t *testing.T, profile StorageProfileV1, payload []byte, intent *TreeSourceIntentV1, extra []Mutation) (*Store, string, *OperationReservationOwner, []byte) {
	t.Helper()
	return thcSeedStoreWithAuthority(t, thcReplayAuthority(profile, TreeProgressPartialV1, payload, intent), extra)
}

func thcSortMuts(muts []Mutation) []Mutation {
	slices.SortFunc(muts, func(a, b Mutation) int {
		if a.DBI.Rank != b.DBI.Rank {
			return int(a.DBI.Rank) - int(b.DBI.Rank)
		}
		return bytes.Compare(a.Key, b.Key)
	})
	return muts
}

func thcSeedStoreWithAuthority(t *testing.T, auth TreeAuthorityV1, extra []Mutation) (*Store, string, *OperationReservationOwner, []byte) {
	t.Helper()
	s, path, _ := treeNativeStore(t)
	o := reservationOwner(t, 805_306_368)
	raw := thcEncodeAuthority(t, auth)
	zero16 := make([]byte, 16)
	muts := thcSortMuts(append([]Mutation{
		{DBI: TreeSchemaV1DBIs()[0], Key: []byte{2}, AfterKind: AfterLiteral, Literal: raw},
		{DBI: TreeSchemaV1DBIs()[0], Key: thcMetaKey(0x10, 3), AfterKind: AfterLiteral, Literal: zero16},
		{DBI: TreeSchemaV1DBIs()[0], Key: thcMetaKey(0x10, 4), AfterKind: AfterLiteral, Literal: zero16},
	}, extra...))
	r := tsRun(t, s, o, TreeOperation, TreeOperationV1{Pair: TreePairV1{Mutations: muts}})
	r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
	mustEnvironment(t, r.err)
	return s, path, o, raw
}

func thcPub(tag uint8, auth []byte, limit uint64, replay func(*Reader, func(TreeImageRecordV1) error) error) TreeImagePublicationV1 {
	return TreeImagePublicationV1{Tag: tag, Authority: auth, RecordLimit: limit, Replay: replay}
}

func thcRunImage(s *Store, o *OperationReservationOwner, tag uint8, auth []byte, limit uint64, recs []treeImageRecordLaw, replays *int) tiOutcome {
	return thcRunImageWithHold(s, o, 0, tag, auth, limit, recs, replays)
}

func thcYieldRecs(recs []treeImageRecordLaw, replays *int) func(*Reader, func(TreeImageRecordV1) error) error {
	return func(_ *Reader, yield func(TreeImageRecordV1) error) error {
		if replays != nil {
			*replays++
		}
		for _, lr := range recs {
			if err := yield(tiLawToCgoRecord(lr)); err != nil {
				return err
			}
		}
		return nil
	}
}

func thcRunImageWithHold(s *Store, o *OperationReservationOwner, hold uint64, tag uint8, auth []byte, limit uint64, recs []treeImageRecordLaw, replays *int) tiOutcome {
	return tiCall(s, o, LaneOperation, hold, func(*Reader) (TreeImagePublicationV1, error) {
		return thcPub(tag, auth, limit, thcYieldRecs(recs, replays)), nil
	})
}

func thcQuartetMuts(rows [4]treeImageRowLaw) []Mutation {
	out := make([]Mutation, 4)
	for i, r := range rows {
		out[i] = Mutation{DBI: r.dbi, Key: r.key, AfterKind: AfterLiteral, Literal: r.literal}
	}
	return out
}

func thcRunYieldFailIdx(s *Store, o *OperationReservationOwner, tag uint8, auth []byte, limit uint64, recs []treeImageRecordLaw, replays *int) (tiOutcome, int, error) {
	failIdx := -1
	var yieldErr error
	out := tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) {
		return thcPub(tag, auth, limit, func(_ *Reader, yield func(TreeImageRecordV1) error) error {
			if replays != nil {
				*replays++
			}
			for i, lr := range recs {
				if err := yield(tiLawToCgoRecord(lr)); err != nil {
					failIdx, yieldErr = i, err
					return err
				}
			}
			return nil
		}), nil
	})
	return out, failIdx, yieldErr
}

func thcPrunedSeedMuts(recs []treeImageRecordLaw, which []int) []Mutation {
	var out []Mutation
	for _, idx := range which {
		out = append(out, thcQuartetMuts(recs[idx].rows)...)
	}
	return out
}

func thcCommitValid(t *testing.T, s *Store, o *OperationReservationOwner, tag uint8, auth []byte, recs []treeImageRecordLaw) {
	t.Helper()
	tiRequireOpen(t, s)
	out := thcRunImage(s, o, tag, auth, 16, recs, nil)
	out.r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
	mustEnvironment(t, out.r.err)
}

func thcSeedNew(t *testing.T, extra []Mutation, kind TreeProgressKindV1) (*Store, *OperationReservationOwner, []byte) {
	t.Helper()
	return thcSeedNewProfile(t, StorageProfileArchiveV1, extra, kind)
}

func thcSeedNewProfile(t *testing.T, profile StorageProfileV1, extra []Mutation, kind TreeProgressKindV1) (*Store, *OperationReservationOwner, []byte) {
	t.Helper()
	s, _, o, _ := thcSeedStore(t, profile, []byte{1}, nil, extra)
	return s, o, thcAuthRaw(t, profile, kind, []byte{2}, nil)
}

func thcCommitValidTag3(t *testing.T, s *Store, o *OperationReservationOwner, auth []byte, salt byte) {
	t.Helper()
	thcCommitValid(t, s, o, 3, auth, thcTag3Records(salt, 4, false))
}

func thcCommitValidTag4(t *testing.T, s *Store, o *OperationReservationOwner, auth []byte, recs []treeImageRecordLaw) {
	t.Helper()
	thcCommitValid(t, s, o, 4, auth, recs)
}

type thcTag4Base struct {
	s          *Store
	path       string
	o          *OperationReservationOwner
	oldRaw     []byte
	newRaw     []byte
	recs       []treeImageRecordLaw
	limit      uint64
	utxoKeys   [2][]byte
	utxoVal    []byte
	leafKeys   [2][]byte
	leafVal    []byte
	tag3Recs   []treeImageRecordLaw
	archiveHdr []byte
	archiveBdy []byte
	archiveHsh [32]byte
	populated  bool
	profile    StorageProfileV1
}

type thcRowSnapshot struct {
	dbi     DBI
	key     []byte
	present bool
	value   []byte
}

func thcNewTag4Base(t *testing.T, profile StorageProfileV1, populated bool) thcTag4Base {
	t.Helper()
	dbID := [32]byte{7}
	s, path, o, oldRaw := thcSeedStore(t, profile, []byte{1}, nil, nil)
	newRaw := thcAuthRaw(t, profile, TreeProgressCompleteV1, []byte{2}, nil)
	var recs []treeImageRecordLaw
	if profile == StorageProfileArchiveV1 {
		recs = thcTag4ArchiveRecords(t, dbID, 0x22)
	} else {
		recs = thcTag4PrunedRecords(t, dbID, 0x22, []bool{false}, false)
	}
	txid := [32]byte{1}
	utxoKey3, err := UTXOKey(3, txid, 0)
	mustEnvironment(t, err)
	utxoKey4, err := UTXOKey(4, txid, 0)
	mustEnvironment(t, err)
	utxoVal, err := (UTXOValue{Value: 10, CreationHeight: 1, CovenantData: make([]byte, 69)}).Encode()
	mustEnvironment(t, err)
	leafID := TreeNodeIDV1{Kind: TreeNodeLeafV1, Depth: 288, RoutingKey: [36]byte{1}}
	leafKey3, err := TreeNodeKey(3, leafID)
	mustEnvironment(t, err)
	leafKey4, err := TreeNodeKey(4, leafID)
	mustEnvironment(t, err)
	leafVal := bytes.Repeat([]byte{0x41}, 32)
	tag3Recs := thcTag3Records(0x22, 65456, false)
	var archiveHsh [32]byte
	copy(archiveHsh[:], tag3Recs[2].rows[0].key)
	b := thcTag4Base{
		s:          s,
		path:       path,
		o:          o,
		oldRaw:     bytes.Clone(oldRaw),
		newRaw:     bytes.Clone(newRaw),
		recs:       recs,
		limit:      uint64(len(recs)),
		utxoKeys:   [2][]byte{utxoKey3, utxoKey4},
		utxoVal:    utxoVal,
		leafKeys:   [2][]byte{leafKey3, leafKey4},
		leafVal:    leafVal,
		tag3Recs:   tag3Recs,
		archiveHdr: bytes.Clone(tag3Recs[2].rows[0].literal),
		archiveBdy: bytes.Clone(tag3Recs[3].rows[0].literal),
		archiveHsh: archiveHsh,
		populated:  populated,
		profile:    profile,
	}
	if populated {
		thcPopulateTag4Base(t, &b)
	}
	return b
}

func thcPopulateTag4Base(t *testing.T, b *thcTag4Base) {
	t.Helper()
	dbis := TreeSchemaV1DBIs()
	zero16 := make([]byte, 16)
	chunkRecs := []treeImageRecordLaw{
		{kind: 1, rows: [4]treeImageRowLaw{
			{dbi: dbis[0], key: thcMetaKey(0x10, 3), beforePresent: true, afterKind: treeImageAfterLiteral, literal: zero16},
			{dbi: dbis[0], key: thcMetaKey(0x10, 4), beforePresent: true, afterKind: treeImageAfterLiteral, literal: zero16},
		}},
		{kind: 1, rows: [4]treeImageRowLaw{
			{dbi: dbis[1], key: bytes.Clone(b.utxoKeys[0]), beforePresent: false, afterKind: treeImageAfterLiteral, literal: bytes.Clone(b.utxoVal)},
			{dbi: dbis[1], key: bytes.Clone(b.utxoKeys[1]), beforePresent: false, afterKind: treeImageAfterLiteral, literal: bytes.Clone(b.utxoVal)},
		}},
		{kind: 1, rows: [4]treeImageRowLaw{
			{dbi: dbis[8], key: bytes.Clone(b.leafKeys[0]), beforePresent: false, afterKind: treeImageAfterLiteral, literal: bytes.Clone(b.leafVal)},
			{dbi: dbis[8], key: bytes.Clone(b.leafKeys[1]), beforePresent: false, afterKind: treeImageAfterLiteral, literal: bytes.Clone(b.leafVal)},
		}},
	}
	seedOut := thcRunImage(b.s, b.o, 2, b.oldRaw, 3, chunkRecs, nil)
	seedOut.r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
	mustEnvironment(t, seedOut.r.err)
	if b.profile == StorageProfileArchiveV1 {
		histOut := thcRunImage(b.s, b.o, 3, b.oldRaw, 4, b.tag3Recs, nil)
		histOut.r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
		mustEnvironment(t, histOut.r.err)
	}
}

func thcAssertOpenSentinel(t *testing.T, s *Store, o *OperationReservationOwner) {
	t.Helper()
	sentinel := errors.New("sentinel open planner")
	calls := 0
	next := tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) {
		calls++
		return TreeImagePublicationV1{}, sentinel
	})
	next.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
	if calls != 1 || any(next.r.err) != any(sentinel) || next.live != 0 {
		t.Fatalf("open sentinel call = (calls=%d, err=%v, live=%d), want (1, %v, 0)", calls, next.r.err, next.live, sentinel)
	}
}

func thcAssertConsumedSentinel(t *testing.T, s *Store, o *OperationReservationOwner, truth CommitTruth, terminal error) {
	t.Helper()
	sentinel := errors.New("sentinel consumed planner")
	calls := 0
	next := tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) {
		calls++
		return TreeImagePublicationV1{}, sentinel
	})
	next.r.tuple(t, truth, UpdateStagePrewrite, -1)
	if calls != 0 || any(next.r.err) != any(terminal) || next.live != 0 {
		t.Fatalf("consumed sentinel call = (calls=%d, err=%v, live=%d), want (0, %v, 0)", calls, next.r.err, next.live, terminal)
	}
	tsConsumed(t, s, o, truth, terminal)
}

func thcCaptureUntouchedSnapshot(t *testing.T, b *thcTag4Base) []thcRowSnapshot {
	t.Helper()
	dbis := TreeSchemaV1DBIs()
	var rows []thcRowSnapshot
	for i, gen := range [2]uint64{3, 4} {
		absentUTXO, err := UTXOKey(gen, [32]byte{2}, 0)
		mustEnvironment(t, err)
		absentLeaf, err := TreeNodeKey(gen, TreeNodeIDV1{Kind: TreeNodeLeafV1, Depth: 288, RoutingKey: [36]byte{2}})
		mustEnvironment(t, err)
		rows = append(rows,
			thcRowSnapshot{dbi: dbis[1], key: bytes.Clone(b.utxoKeys[i])},
			thcRowSnapshot{dbi: dbis[1], key: absentUTXO},
			thcRowSnapshot{dbi: dbis[8], key: bytes.Clone(b.leafKeys[i])},
			thcRowSnapshot{dbi: dbis[8], key: absentLeaf},
		)
		if b.profile == StorageProfileArchiveV1 {
			rows = append(rows,
				thcRowSnapshot{dbi: dbis[2], key: bytes.Clone(b.tag3Recs[1].rows[i].key)},
				thcRowSnapshot{dbi: dbis[2], key: thcRank2Key(gen, 9)},
				thcRowSnapshot{dbi: dbis[7], key: bytes.Clone(b.tag3Recs[1].rows[2+i].key)},
				thcRowSnapshot{dbi: dbis[7], key: thcRank7Key(gen, [32]byte{0x99})},
			)
		}
	}
	if b.profile == StorageProfileArchiveV1 {
		rows = append(rows,
			thcRowSnapshot{dbi: dbis[3], key: bytes.Clone(b.archiveHsh[:])},
			thcRowSnapshot{dbi: dbis[4], key: bytes.Clone(b.archiveHsh[:])},
			thcRowSnapshot{dbi: dbis[4], key: bytes.Repeat([]byte{0x99}, 32)},
		)
	} else {
		_, genHash := thcGenesisHeader()
		if !bytes.Equal(b.recs[5].rows[0].key, genHash[:]) {
			t.Fatalf("PRUNED genesis header key = %x, want %x", b.recs[5].rows[0].key, genHash[:])
		}
		rows = append(rows,
			thcRowSnapshot{dbi: dbis[4], key: bytes.Clone(b.recs[5].rows[0].key)},
			thcRowSnapshot{dbi: dbis[4], key: bytes.Clone(b.archiveHsh[:])},
		)
	}
	mustEnvironment(t, b.s.View(func(r *Reader) error {
		for i := range rows {
			got, present, err := r.Get(rows[i].dbi, rows[i].key)
			if err != nil {
				return err
			}
			rows[i].present = present
			if present {
				rows[i].value = bytes.Clone(got)
			}
		}
		return nil
	}))
	return rows
}

func thcVerifyUntouchedSnapshot(t *testing.T, s *Store, snap []thcRowSnapshot) {
	t.Helper()
	for _, row := range snap {
		want := row.value
		if !row.present {
			want = nil
		}
		tsRead(t, s, row.dbi, row.key, want)
	}
}

func TestTreeImageHistoryCompleteTag3HappyAndReopen(t *testing.T) {
	intent := &TreeSourceIntentV1{Kind: TreeSourceIntentImageV1, Payload: []byte{0x55}}
	unrelatedHdr, unrelatedHash := thcHeaderAndHash(0xee)
	s, path, o, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, intent, []Mutation{
		{DBI: TreeSchemaV1DBIs()[3], Key: unrelatedHash[:], AfterKind: AfterLiteral, Literal: unrelatedHdr},
	})
	newRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, intent))
	recs := thcTag3Records(0x11, 8, false)
	replays := 0
	out := thcRunImage(s, o, 3, newRaw, 8, recs, &replays)
	out.r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
	mustEnvironment(t, out.r.err)
	if replays == 0 {
		t.Fatal("expected Replay calls on Tag 3 commit")
	}
	reopened := tsReopen(t, s, path)
	tsRead(t, reopened, TreeSchemaV1DBIs()[0], []byte{2}, newRaw)
	for i := range 4 {
		tsRead(t, reopened, recs[1].rows[i].dbi, recs[1].rows[i].key, recs[1].rows[i].literal)
	}
	tsRead(t, reopened, TreeSchemaV1DBIs()[3], recs[2].rows[0].key, recs[2].rows[0].literal)
	tsRead(t, reopened, TreeSchemaV1DBIs()[4], recs[3].rows[0].key, recs[3].rows[0].literal)
	tsRead(t, reopened, TreeSchemaV1DBIs()[3], unrelatedHash[:], unrelatedHdr)
}

func TestTreeImageHistoryCompleteTag4ArchiveAndPruned(t *testing.T) {
	dbID := [32]byte{7}
	for _, tc := range []struct {
		name     string
		profile  StorageProfileV1
		quartets []bool
		hdrPres  bool
		seedIdx  []int
	}{
		{"archive absent evidence", StorageProfileArchiveV1, nil, false, nil},
		{"pruned b=0 absent quartet", StorageProfilePrunedV1, []bool{false}, false, nil},
		{"pruned b=0 present identical quartet", StorageProfilePrunedV1, []bool{true}, true, []int{4}},
		{"pruned b=1 multi-quartet absent", StorageProfilePrunedV1, []bool{false, false}, false, nil},
		{"pruned b=2 multi-quartet mixed", StorageProfilePrunedV1, []bool{true, false, true}, false, []int{4, 6}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var recs []treeImageRecordLaw
			if tc.profile == StorageProfileArchiveV1 {
				recs = thcTag4ArchiveRecords(t, dbID, 0x22)
			} else {
				recs = thcTag4PrunedRecords(t, dbID, 0x22, tc.quartets, tc.hdrPres)
			}
			extra := thcPrunedSeedMuts(recs, tc.seedIdx)
			if tc.hdrPres {
				for _, r := range recs[4+len(tc.quartets):] {
					row := r.rows[0]
					extra = append(extra, Mutation{DBI: row.dbi, Key: row.key, AfterKind: AfterLiteral, Literal: row.literal})
				}
			}
			s, path, o, _ := thcSeedStore(t, tc.profile, []byte{1}, nil, extra)
			newRaw := thcEncodeAuthority(t, thcReplayAuthority(tc.profile, TreeProgressCompleteV1, []byte{9}, nil))
			thcCommitValidTag4(t, s, o, newRaw, recs)
			reopened := tsReopen(t, s, path)
			tsRead(t, reopened, TreeSchemaV1DBIs()[0], []byte{2}, newRaw)
			for i := range 2 {
				tsRead(t, reopened, recs[1].rows[i].dbi, recs[1].rows[i].key, recs[1].rows[i].literal)
				tsRead(t, reopened, recs[2].rows[i].dbi, recs[2].rows[i].key, recs[2].rows[i].literal)
			}
			tsRead(t, reopened, recs[3].rows[0].dbi, recs[3].rows[0].key, recs[3].rows[0].literal)
			for _, rec := range recs[4:] {
				n := hcRecordRowCount(rec.kind)
				for i := range n {
					tsRead(t, reopened, rec.rows[i].dbi, rec.rows[i].key, rec.rows[i].literal)
				}
			}
		})
	}

	for _, tc := range []struct {
		name      string
		profile   StorageProfileV1
		populated bool
	}{
		{"archive empty target clean four passes", StorageProfileArchiveV1, false},
		{"archive populated target clean four passes", StorageProfileArchiveV1, true},
		{"pruned empty target clean four passes", StorageProfilePrunedV1, false},
		{"pruned populated target clean four passes", StorageProfilePrunedV1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := thcNewTag4Base(t, tc.profile, tc.populated)
			preSnap := thcCaptureUntouchedSnapshot(t, &b)
			replays := 0
			out := thcRunImage(b.s, b.o, 4, b.newRaw, b.limit, b.recs, &replays)
			out.r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
			mustEnvironment(t, out.r.err)
			thcAssertOpenSentinel(t, b.s, b.o)
			if replays != 4 || out.live != 0 {
				t.Fatalf("clean Tag 4 commit = (replays=%d, live=%d), want (4, 0)", replays, out.live)
			}
			thcVerifyUntouchedSnapshot(t, b.s, preSnap)
			reopened := tsReopen(t, b.s, b.path)
			thcVerifyUntouchedSnapshot(t, reopened, preSnap)
			tsRead(t, reopened, TreeSchemaV1DBIs()[0], []byte{2}, b.newRaw)
			for i := range 2 {
				tsRead(t, reopened, b.recs[1].rows[i].dbi, b.recs[1].rows[i].key, b.recs[1].rows[i].literal)
				tsRead(t, reopened, b.recs[2].rows[i].dbi, b.recs[2].rows[i].key, b.recs[2].rows[i].literal)
			}
			tsRead(t, reopened, b.recs[3].rows[0].dbi, b.recs[3].rows[0].key, b.recs[3].rows[0].literal)
			for _, rec := range b.recs[4:] {
				for i := range hcRecordRowCount(rec.kind) {
					tsRead(t, reopened, rec.rows[i].dbi, rec.rows[i].key, rec.rows[i].literal)
				}
			}
		})
	}
}

func TestTreeImageHistoryCompleteLargeSharedBody(t *testing.T) {
	// 68MB shared block body fits window n <= LaneMaxBytes while 2n overflows LaneMaxBytes.
	hdr, hash := thcHeaderAndHash(0x77)
	largeBody := thcBodyForHeader(hdr, int(Initial148MaxBlockBytes)-len(hdr)-1)
	s, _, o, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, []Mutation{
		{DBI: TreeSchemaV1DBIs()[3], Key: hash[:], AfterKind: AfterLiteral, Literal: hdr},
		{DBI: TreeSchemaV1DBIs()[4], Key: hash[:], AfterKind: AfterLiteral, Literal: largeBody},
	})
	newRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, nil))
	recs := []treeImageRecordLaw{
		{kind: 4, consulted: treeImageConsultedLaw{dbi: TreeSchemaV1DBIs()[0], key: []byte{0}}},
		thcQuartetRecord(1, hash, false),
		{kind: 3, rows: [4]treeImageRowLaw{{dbi: TreeSchemaV1DBIs()[3], key: hash[:], beforePresent: true, afterKind: treeImageAfterLiteral, literal: hdr}}},
		{kind: 3, rows: [4]treeImageRowLaw{{dbi: TreeSchemaV1DBIs()[4], key: hash[:], beforePresent: true, afterKind: treeImageAfterLiteral, literal: largeBody}}},
	}
	hold := LaneMaxBytes - uint64(len(largeBody)) - 1<<20
	out := thcRunImageWithHold(s, o, hold, 3, newRaw, 8, recs, nil)
	out.r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
	mustEnvironment(t, out.r.err)
}

func TestTreeImageHistoryCompleteRefusalsAndRetry(t *testing.T) {
	dbID := [32]byte{7}
	t.Run("missing no-rewrite row yields NOTFOUND then retry succeeds", func(t *testing.T) {
		s, o, newRaw := thcSeedNewProfile(t, StorageProfilePrunedV1, nil, TreeProgressCompleteV1)
		out := thcRunImage(s, o, 4, newRaw, 8, thcTag4PrunedRecords(t, dbID, 0x33, []bool{true}, false), nil)
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		treeNativeError(t, out.r.err, operationUpdate, EngineStateMismatch, codeNotFound, nativeDiagnostic(codeNotFound), nil)
		thcCommitValidTag4(t, s, o, newRaw, thcTag4PrunedRecords(t, dbID, 0x34, []bool{false}, false))
	})

	t.Run("present absent-only row yields KEYEXIST then retry succeeds", func(t *testing.T) {
		recs := thcTag3Records(0x41, 4, false)
		s, o, newRaw := thcSeedNew(t, thcQuartetMuts(recs[1].rows), TreeProgressPartialV1)
		out := thcRunImage(s, o, 3, newRaw, 8, recs, nil)
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		treeNativeError(t, out.r.err, operationUpdate, EngineStateMismatch, codeKeyExist, nativeDiagnostic(codeKeyExist), nil)
		retryRecs := thcTag3Records(0x42, 4, false)
		_, h42 := thcHeaderAndHash(0x42)
		retryRecs[1] = thcQuartetRecord(2, h42, false)
		thcCommitValid(t, s, o, 3, newRaw, retryRecs)
	})

	t.Run("mismatched shared row yields KEYEXIST then retry succeeds", func(t *testing.T) {
		recs := thcTag3Records(0x51, 4, true)
		badBody := bytes.Clone(recs[3].rows[0].literal)
		badBody[len(badBody)-1] ^= 0xff
		s, o, newRaw := thcSeedNew(t, []Mutation{
			{DBI: recs[2].rows[0].dbi, Key: recs[2].rows[0].key, AfterKind: AfterLiteral, Literal: recs[2].rows[0].literal},
			{DBI: recs[3].rows[0].dbi, Key: recs[3].rows[0].key, AfterKind: AfterLiteral, Literal: badBody},
		}, TreeProgressPartialV1)
		out := thcRunImage(s, o, 3, newRaw, 8, recs, nil)
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		treeNativeError(t, out.r.err, operationUpdate, EngineStateMismatch, codeKeyExist, nativeDiagnostic(codeKeyExist), nil)
		thcCommitValidTag3(t, s, o, newRaw, 0x5a)
	})

	t.Run("strict BeforePresent checks on Kind 3 and Tag 4 PRUNED Kind 2", func(t *testing.T) {
		recs3Absent, recs3Present := thcTag3Records(0x55, 4, false), thcTag3Records(0x56, 4, true)
		recs4Absent, recs4Present := thcTag4PrunedRecords(t, dbID, 0x57, []bool{false}, false), thcTag4PrunedRecords(t, dbID, 0x58, []bool{true}, false)
		for _, tc := range []struct {
			name    string
			tag     uint8
			profile StorageProfileV1
			extra   []Mutation
			recs    []treeImageRecordLaw
			code    int
			salt    byte
		}{
			{"Kind 3 present yields KEYEXIST", 3, StorageProfileArchiveV1, []Mutation{{DBI: recs3Absent[2].rows[0].dbi, Key: recs3Absent[2].rows[0].key, AfterKind: AfterLiteral, Literal: recs3Absent[2].rows[0].literal}}, recs3Absent, codeKeyExist, 0x5b},
			{"Kind 3 absent yields NOTFOUND", 3, StorageProfileArchiveV1, nil, recs3Present, codeNotFound, 0x5c},
			{"Tag 4 PRUNED Kind 2 present yields KEYEXIST", 4, StorageProfilePrunedV1, thcQuartetMuts(recs4Absent[4].rows), recs4Absent, codeKeyExist, 0x5d},
			{"Tag 4 PRUNED Kind 2 absent yields NOTFOUND", 4, StorageProfilePrunedV1, nil, recs4Present, codeNotFound, 0x5e},
		} {
			t.Run(tc.name, func(t *testing.T) {
				s, _, o, _ := thcSeedStore(t, tc.profile, []byte{1}, nil, tc.extra)
				kind := TreeProgressPartialV1
				if tc.tag == 4 {
					kind = TreeProgressCompleteV1
				}
				newRaw := thcEncodeAuthority(t, thcReplayAuthority(tc.profile, kind, []byte{2}, nil))
				out := thcRunImage(s, o, tc.tag, newRaw, 8, tc.recs, nil)
				out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
				treeNativeError(t, out.r.err, operationUpdate, EngineStateMismatch, tc.code, nativeDiagnostic(tc.code), nil)
				if tc.tag == 3 {
					thcCommitValidTag3(t, s, o, newRaw, tc.salt)
					return
				}
				retryRecs := thcTag4PrunedRecords(t, dbID, tc.salt, []bool{false}, false)
				if tc.code == codeKeyExist {
					thcCommitValidTag4(t, s, o, newRaw, thcTag4PrunedRecords(t, dbID, 0x57, []bool{true}, false))
					return
				}
				thcCommitValidTag4(t, s, o, newRaw, retryRecs)
			})
		}
	})

	t.Run("Tag 4 PRUNED duplicate rank 7 hash across heights refused in preflight with Store OPEN", func(t *testing.T) {
		s, path, o, _ := thcSeedStore(t, StorageProfilePrunedV1, []byte{1}, nil, nil)
		newRaw := thcAuthRaw(t, StorageProfilePrunedV1, TreeProgressCompleteV1, []byte{2}, nil)
		genHdr, genHash := thcGenesisHeader()
		hdr1, h1 := thcHeaderAndHash(0x5f + 1)
		hA, hB := thcHeaderPair(genHdr, hdr1, genHash, h1)
		recs := append(thcTag4PrefixRecords(t, dbID, genHash, 1, false),
			thcQuartetRecordWith(0, genHash, [32]byte{}, thcWork(1), false),
			thcQuartetRecordWith(1, genHash, genHash, thcWork(2), false), hA, hB)
		out := thcRunImage(s, o, 4, newRaw, 16, recs, nil)
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		tiInvalidBatch(t, out.r.err)
		thcCommitValidTag4(t, s, o, newRaw, thcTag4PrunedRecords(t, dbID, 0x5e, []bool{false, false}, false))
		reopened := tsReopen(t, s, path)
		tsRead(t, reopened, TreeSchemaV1DBIs()[0], []byte{2}, newRaw)
	})

	t.Run("Tag 4 stream law refusals keep Store OPEN and retry succeeds", func(t *testing.T) {
		dbis := TreeSchemaV1DBIs()
		genHdr, genHash := thcGenesisHeader()
		hdr22, h22 := thcHeaderAndHash(0x22)
		hdr33, h33 := thcHeaderAndHash(0x33)
		_, evID := thcEvidenceLit(t, dbID)
		mutArchive := func(add treeImageRecordLaw) []treeImageRecordLaw {
			return append(thcTag4ArchiveRecords(t, dbID, 0x22), add)
		}
		mutBindings := func(edit func(*RootBindingV1)) []treeImageRecordLaw {
			r := thcTag4ArchiveRecords(t, dbID, 0x22)
			for idx, role := range [2]TreeOriginalRoleV1{TreeOriginalCurrentV1, TreeOriginalLagV1} {
				b := thcBindingStruct(dbID, h22, 1, role, evID)
				edit(&b)
				r[2].rows[idx].literal = thcEncodeBinding(t, b)
			}
			return r
		}
		for _, tc := range []struct {
			name    string
			profile StorageProfileV1
			recs    []treeImageRecordLaw
			failIdx int
		}{
			{"archive rejects absent quartet", StorageProfileArchiveV1, append(thcTag4PrefixRecords(t, dbID, genHash, 0, false), thcQuartetRecordWith(0, genHash, [32]byte{}, thcWork(1), false)), 4},
			{"archive rejects present quartet", StorageProfileArchiveV1, append(thcTag4PrefixRecords(t, dbID, genHash, 0, false), thcQuartetRecordWith(0, genHash, [32]byte{}, thcWork(1), true)), 4},
			{"archive rejects rank 3 header", StorageProfileArchiveV1, mutArchive(treeImageRecordLaw{kind: 3, rows: [4]treeImageRowLaw{{dbi: dbis[3], key: h22[:], afterKind: treeImageAfterLiteral, literal: hdr22}}}), 4},
			{"0x11 chainID mismatch", StorageProfileArchiveV1, mutBindings(func(b *RootBindingV1) { b.ChainID = [32]byte{88} }), 2},
			{"0x11 original database mismatch", StorageProfileArchiveV1, mutBindings(func(b *RootBindingV1) { b.Assurance.Import.OriginalDatabaseID = [32]byte{88} }), 2},
			{"0x11 original ids swapped", StorageProfileArchiveV1, mutBindings(func(b *RootBindingV1) { b.Assurance.Import.OriginalCurrentID, b.Assurance.Import.OriginalLagID = 4, 3 }), 2},
			{"0x11 height 0 wrong genesis blockHash", StorageProfilePrunedV1, thcTag4PrefixRecords(t, dbID, h22, 0, false), 2},
			{"pruned hole in 0..b", StorageProfilePrunedV1, func() []treeImageRecordLaw {
				r := thcTag4PrunedRecords(t, dbID, 0x33, []bool{false, false, false}, false)
				hdr2, h2 := thcHeaderAndHash(0x33 + 2)
				q2 := thcQuartetRecordWith(2, h2, genHash, thcWork(3), false)
				hdrA, hdrB := thcHeaderPair(genHdr, hdr2, genHash, h2)
				return append(r[:5], q2, hdrA, hdrB)
			}(), 5},
			{"pruned height exceeds b", StorageProfilePrunedV1, append(thcTag4PrunedRecords(t, dbID, 0x33, []bool{false}, false)[:5], thcQuartetRecordWith(1, h33, genHash, thcWork(2), false)), 5},
			{"pruned duplicate height", StorageProfilePrunedV1, func() []treeImageRecordLaw {
				r := thcTag4PrunedRecords(t, dbID, 0x33, []bool{false, false}, false)
				r[5] = thcQuartetRecordWith(0, genHash, [32]byte{}, thcWork(1), false)
				return r
			}(), 5},
			{"pruned missing tail at finish", StorageProfilePrunedV1, append(thcTag4PrunedRecords(t, dbID, 0x33, []bool{false, false}, false)[:5], thcHdrRow(genHash, false, genHdr)), -1},
			{"pruned missing rank 3 header", StorageProfilePrunedV1, thcTag4PrunedRecords(t, dbID, 0x33, []bool{false}, false)[:5], -1},
			{"pruned extra rank 3 header", StorageProfilePrunedV1, func() []treeImageRecordLaw {
				r := thcTag4PrunedRecords(t, dbID, 0x33, []bool{false}, false)
				extra := treeImageRecordLaw{kind: 3, rows: [4]treeImageRowLaw{{dbi: dbis[3], key: h33[:], afterKind: treeImageAfterLiteral, literal: hdr33}}}
				if bytes.Compare(h33[:], genHash[:]) < 0 {
					return []treeImageRecordLaw{r[0], r[1], r[2], r[3], r[4], extra, r[5]}
				}
				return append(r, extra)
			}(), 6},
			{"pruned unrelated rank 3 header hash", StorageProfilePrunedV1, func() []treeImageRecordLaw {
				r := thcTag4PrunedRecords(t, dbID, 0x33, []bool{false}, false)
				r[5] = treeImageRecordLaw{kind: 3, rows: [4]treeImageRowLaw{{dbi: dbis[3], key: h22[:], afterKind: treeImageAfterLiteral, literal: hdr22}}}
				return r
			}(), -1},
			{"pruned broken parent linkage", StorageProfilePrunedV1, func() []treeImageRecordLaw {
				r := thcTag4PrunedRecords(t, dbID, 0x33, []bool{false, false}, false)
				_, h1 := thcHeaderAndHash(0x33 + 1)
				r[5] = thcQuartetRecordWith(1, h1, [32]byte{0x99}, thcWork(2), false)
				return r
			}(), 5},
			{"pruned non-increasing work", StorageProfilePrunedV1, func() []treeImageRecordLaw {
				r := thcTag4PrunedRecords(t, dbID, 0x33, []bool{false, false}, false)
				_, h1 := thcHeaderAndHash(0x33 + 1)
				r[5] = thcQuartetRecordWith(1, h1, genHash, thcWork(1), false)
				return r
			}(), 5},
			{"pruned endpoint work mismatch at b", StorageProfilePrunedV1, func() []treeImageRecordLaw {
				r := thcTag4PrunedRecords(t, dbID, 0x33, []bool{false}, false)
				for idx, role := range [2]TreeOriginalRoleV1{TreeOriginalCurrentV1, TreeOriginalLagV1} {
					b := thcBindingStruct(dbID, genHash, 0, role, evID)
					b.Endpoint.CumulativeChainwork = thcWork(9)
					r[2].rows[idx].literal = thcEncodeBinding(t, b)
				}
				return r
			}(), 4},
		} {
			t.Run(tc.name, func(t *testing.T) {
				s, _, o, _ := thcSeedStore(t, tc.profile, []byte{1}, nil, nil)
				newRaw := thcEncodeAuthority(t, thcReplayAuthority(tc.profile, TreeProgressCompleteV1, []byte{2}, nil))
				out, failIdx, _ := thcRunYieldFailIdx(s, o, 4, newRaw, 16, tc.recs, nil)
				out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
				tiInvalidBatch(t, out.r.err)
				if failIdx != tc.failIdx {
					t.Fatalf("failIdx = %d, want %d", failIdx, tc.failIdx)
				}
				retryRecs := thcTag4ArchiveRecords(t, dbID, 0x29)
				if tc.profile == StorageProfilePrunedV1 {
					retryRecs = thcTag4PrunedRecords(t, dbID, 0x39, []bool{false}, false)
				}
				thcCommitValidTag4(t, s, o, newRaw, retryRecs)
			})
		}
	})

	t.Run("borrowed admission rejects mismatched SourceIntent before clone then retry succeeds", func(t *testing.T) {
		intent := &TreeSourceIntentV1{Kind: TreeSourceIntentImageV1, Payload: []byte{0x55}}
		s, _, o, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, intent, nil)
		badRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, &TreeSourceIntentV1{Kind: TreeSourceIntentImageV1, Payload: []byte{0x66}}))
		replays := 0
		out := thcRunImage(s, o, 3, badRaw, 8, thcTag3Records(0x52, 4, false), &replays)
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		tiInvalidBatch(t, out.r.err)
		if replays != 0 {
			t.Fatalf("replays %d, want 0", replays)
		}
		thcCommitValidTag3(t, s, o, thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, intent)), 0x53)
	})

	t.Run("mismatched ExactConsensusError precedes fixed hold capacity", func(t *testing.T) {
		oldAuth := thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{1}, nil)
		oldAuth.Authority.ExcludedInvalidBranch = &InvalidBranchV1{FirstInvalidHeight: 5, FirstInvalidBlockHash: [32]byte{1}, ExactConsensusError: []byte("TX_ERR_PARSE")}
		s, _, o, oldRaw := thcSeedStoreWithAuthority(t, oldAuth, nil)
		badNew := thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, nil)
		badNew.Authority.ExcludedInvalidBranch = &InvalidBranchV1{FirstInvalidHeight: 5, FirstInvalidBlockHash: [32]byte{1}, ExactConsensusError: []byte("TX_ERR_SIG_INVALID")}
		goodNew := thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, nil)
		goodNew.Authority.ExcludedInvalidBranch = oldAuth.Authority.ExcludedInvalidBranch
		replays := 0
		out := thcRunImageWithHold(s, o, LaneMaxBytes-uint64(len(oldRaw))-100, 3, thcEncodeAuthority(t, badNew), 8, thcTag3Records(0x5f, 4, false), &replays)
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		tiInvalidBatch(t, out.r.err)
		if replays != 0 {
			t.Fatalf("replays %d, want 0", replays)
		}
		thcCommitValidTag3(t, s, o, thcEncodeAuthority(t, goodNew), 0x60)
	})

	t.Run("stream record rejections surface yield error at ordinal and keep Store OPEN", func(t *testing.T) {
		badKind := thcTag3Records(0x65, 4, false)
		badKind[1] = treeImageRecordLaw{kind: 5}
		outOfOrder := thcTag3Records(0x66, 4, false)
		outOfOrder[2], outOfOrder[3] = outOfOrder[3], outOfOrder[2]
		tag3Recs, tag4Recs := thcTag3Records(0x67, 4, false), thcTag4ArchiveRecords(t, dbID, 0x68)
		for _, tc := range []struct {
			name    string
			tag     uint8
			limit   uint64
			recs    []treeImageRecordLaw
			failIdx int
			wantCap bool
		}{
			{"tag 3 unknown record kind at ordinal 1", 3, 8, badKind, 1, false},
			{"tag 3 out of order record at ordinal 3", 3, 8, outOfOrder, 3, false},
			{"tag 3 record limit exceeded at ordinal 2", 3, 2, tag3Recs, 2, true},
			{"tag 4 record limit exceeded at ordinal 3", 4, 3, tag4Recs, 3, true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				profile, kind := StorageProfileArchiveV1, TreeProgressPartialV1
				if tc.tag == 4 {
					kind = TreeProgressCompleteV1
				}
				s, _, o, _ := thcSeedStore(t, profile, []byte{1}, nil, nil)
				newRaw := thcEncodeAuthority(t, thcReplayAuthority(profile, kind, []byte{2}, nil))
				replays := 0
				out, failIdx, yieldErr := thcRunYieldFailIdx(s, o, tc.tag, newRaw, tc.limit, tc.recs, &replays)
				out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
				if replays != 1 || failIdx != tc.failIdx || any(yieldErr) != any(out.r.err) {
					t.Fatalf("replays=%d failIdx=%d yield=%v public=%v", replays, failIdx, yieldErr, out.r.err)
				}
				if tc.wantCap {
					tircAssertEngineErr(t, out.r.err, EngineCapacity, -30417)
				} else {
					tiInvalidBatch(t, out.r.err)
				}
				if tc.tag == 3 {
					thcCommitValidTag3(t, s, o, newRaw, 0x69)
				} else {
					thcCommitValidTag4(t, s, o, newRaw, thcTag4ArchiveRecords(t, dbID, 0x6a))
				}
			})
		}
	})
}

func TestTreeImageHistoryCompleteSinkExpiryAndBudget(t *testing.T) {
	dbID := [32]byte{7}

	t.Run("yield after Replay exit returns inactive error", func(t *testing.T) {
		s, _, o, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, nil)
		newRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, nil))
		recs := thcTag3Records(0x61, 4, false)
		var escaped func(TreeImageRecordV1) error
		out := tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) {
			return thcPub(3, newRaw, 8, func(r *Reader, yield func(TreeImageRecordV1) error) error {
				escaped = yield
				return thcYieldRecs(recs, nil)(r, yield)
			}), nil
		})
		out.r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
		mustEnvironment(t, out.r.err)
		if escaped == nil {
			t.Fatal("yield callback not captured")
		}
		treeNativeError(t, escaped(TreeImageRecordV1{}), operationUpdate, EngineInvalidInput, codeEINVAL, "image yield is not active", nil)
	})

	t.Run("authority budget covers 2*len(OLD_0x02) above range window", func(t *testing.T) {
		bigPayload := bytes.Repeat([]byte{0xab}, 70*1024)
		s, _, o, _ := thcSeedStore(t, StorageProfileArchiveV1, bigPayload, nil, nil)
		smallRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{1}, nil))
		thcCommitValidTag3(t, s, o, smallRaw, 0x62)
	})

	t.Run("authority budget covers len(NEW_0x02) above 2*len(OLD_0x02) and range window", func(t *testing.T) {
		s, _, o, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, nil)
		largeNewRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, bytes.Repeat([]byte{0xcd}, 160*1024), nil))
		fixed, _ := imageFixedBytesV1(uint64(len(largeNewRaw)))
		shortHold := LaneMaxBytes - fixed - uint64(len(largeNewRaw)-1)
		out := thcRunImageWithHold(s, o, shortHold, 3, largeNewRaw, 8, thcTag3Records(0x6a, 4, false), nil)
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		tircAssertEngineErr(t, out.r.err, EngineCapacity, -30417)
		exactHold := LaneMaxBytes - fixed - uint64(len(largeNewRaw))
		out = thcRunImageWithHold(s, o, exactHold, 3, largeNewRaw, 8, thcTag3Records(0x6b, 4, false), nil)
		out.r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
		mustEnvironment(t, out.r.err)
	})

	t.Run("shrink old 0x02 hold releases bytes before preflight window", func(t *testing.T) {
		oldPayload := bytes.Repeat([]byte{0xab}, 70*1024)
		s, _, o, old02 := thcSeedStore(t, StorageProfileArchiveV1, oldPayload, nil, nil)
		smallRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, nil))
		fixed, _ := imageFixedBytesV1(uint64(len(smallRaw)))
		wantW := 2 * uint64(len(old02))
		hold := LaneMaxBytes - fixed - wantW
		out := thcRunImageWithHold(s, o, hold, 3, smallRaw, 8, thcTag3Records(0x6c, 4, false), nil)
		out.r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
		mustEnvironment(t, out.r.err)
	})

	t.Run("admit error clears publication.Authority before abort", func(t *testing.T) {
		s, _, o, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, nil)
		badRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressCompleteV1, []byte{2}, nil))
		pub := thcPub(3, badRaw, 8, thcYieldRecs(thcTag3Records(0x6d, 4, false), nil))
		fingerprint := sha3.Sum256(pub.Authority)
		mustEnvironment(t, o.WithOperation(LaneOperation, func(a *OperationAccount) error {
			s.operations.Lock()
			defer s.operations.Unlock()
			_, _, _, _, err := s.treeOriginalOldV1(func(e *treePublicEntryV1) (CommitTruth, UpdateStage, int, treeUnwindV1, error) {
				return e.withAccountHoldV1(a, false, func(saved error) (CommitTruth, UpdateStage, int, treeUnwindV1, error) {
					mustEnvironment(t, saved)
					oldRaw, _, readErr := e.imageOldAuthorityRawV1()
					mustEnvironment(t, readErr)
					return e.dispatchHistoryCompleteV1(oldRaw, fingerprint, &pub)
				})
			})
			tiInvalidBatch(t, err)
			return nil
		}))
		if pub.Authority != nil {
			t.Fatalf("publication.Authority not cleared after admit error: len=%d", len(pub.Authority))
		}
		thcCommitValidTag3(t, s, o, thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{3}, nil)), 0x6e)
	})

	t.Run("old authority, fixed hold, record row, and authority budget capacity refusals keep Store OPEN", func(t *testing.T) {
		bigPayload := bytes.Repeat([]byte{0xab}, 70*1024)
		smallPartial := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{1}, nil))
		smallComplete := thcEncodeAuthority(t, thcReplayAuthority(StorageProfilePrunedV1, TreeProgressCompleteV1, []byte{1}, nil))
		tag3Recs, tag4Recs := thcTag3Records(0x63, 4, false), thcTag4PrunedRecords(t, dbID, 0x6b, []bool{false}, false)
		fixed3, _ := imageFixedBytesV1(uint64(len(smallPartial)))
		fixed4, _ := imageFixedBytesV1(uint64(len(smallComplete)))
		for _, tc := range []struct {
			name        string
			tag         uint8
			profile     StorageProfileV1
			oldPayload  []byte
			auth        []byte
			recs        []treeImageRecordLaw
			hold        func(oldLen uint64) uint64
			wantReplays int
		}{
			{"tag 3 old 0x02 grow capacity", 3, StorageProfileArchiveV1, bigPayload, smallPartial, tag3Recs, func(uint64) uint64 { return LaneMaxBytes - 100 }, 0},
			{"tag 3 fixed hold grow capacity", 3, StorageProfileArchiveV1, bigPayload, smallPartial, tag3Recs, func(oldLen uint64) uint64 { return LaneMaxBytes - oldLen - 100 }, 0},
			{"tag 3 authority budget capacity", 3, StorageProfileArchiveV1, bigPayload, smallPartial, tag3Recs, func(uint64) uint64 { return LaneMaxBytes - fixed3 - 135*1024 }, 1},
			{"tag 3 record row literal budget capacity", 3, StorageProfileArchiveV1, []byte{1}, smallPartial, thcTag3Records(0x92, 4096, false), func(uint64) uint64 { return LaneMaxBytes - fixed3 - 1024 }, 1},
			{"tag 4 fixed hold grow capacity", 4, StorageProfilePrunedV1, bigPayload, smallComplete, tag4Recs, func(oldLen uint64) uint64 { return LaneMaxBytes - oldLen - 100 }, 0},
			{"tag 4 authority budget capacity", 4, StorageProfilePrunedV1, bigPayload, smallComplete, tag4Recs, func(uint64) uint64 { return LaneMaxBytes - fixed4 - 135*1024 }, 1},
		} {
			t.Run(tc.name, func(t *testing.T) {
				s, _, o, old02 := thcSeedStore(t, tc.profile, tc.oldPayload, nil, nil)
				replays := 0
				out := thcRunImageWithHold(s, o, tc.hold(uint64(len(old02))), tc.tag, tc.auth, 8, tc.recs, &replays)
				out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
				tircAssertEngineErr(t, out.r.err, EngineCapacity, -30417)
				if replays != tc.wantReplays {
					t.Fatalf("replays=%d, want %d", replays, tc.wantReplays)
				}
				if tc.tag == 3 {
					thcCommitValidTag3(t, s, o, tc.auth, 0x6c)
				} else {
					thcCommitValidTag4(t, s, o, tc.auth, thcTag4PrunedRecords(t, dbID, 0x6d, []bool{false}, false))
				}
			})
		}
	})

	t.Run("Tag 4 ARCHIVE and PRUNED exact preflight seals, one-byte short capacity refusal, and unobstructed retry", func(t *testing.T) {
		archiveWindow, err := treePairReadSizeV1(Initial148MaxBlockBytes, imageRangeWindowBytesV1, true)
		mustEnvironment(t, err)
		fixed, err := imageFixedBytesV1(222)
		mustEnvironment(t, err)
		if archiveWindow != 136_131_522 || fixed != 5502 {
			t.Fatalf("tag 4 bounds = (archiveWindow=%d, fixed=%d), want (136131522, 5502)", archiveWindow, fixed)
		}
		if _, capErr := treePairReadSizeV1(1<<63, imageRangeWindowBytesV1, true); !errors.Is(capErr, errOperationReservationCapacity) {
			t.Fatalf("doubling 2^63 err = %v, want %v", capErr, errOperationReservationCapacity)
		}
		if _, capErr := hcSharedReadLimitV1(47, make([]byte, 8), make([]byte, 40)); !errors.Is(capErr, errOperationReservationCapacity) {
			t.Fatalf("tight shared read limit err = %v, want %v", capErr, errOperationReservationCapacity)
		}
		archiveCompetitor := LaneMaxBytes - (fixed + archiveWindow)
		prunedCompetitor := LaneMaxBytes - (fixed + imageRangeWindowBytesV1)
		for _, tc := range []struct {
			name       string
			profile    StorageProfileV1
			populated  bool
			competitor uint64
		}{
			{"archive empty exact and one short", StorageProfileArchiveV1, false, archiveCompetitor},
			{"archive populated exact and one short", StorageProfileArchiveV1, true, archiveCompetitor},
			{"pruned empty exact and one short", StorageProfilePrunedV1, false, prunedCompetitor},
			{"pruned populated exact and one short", StorageProfilePrunedV1, true, prunedCompetitor},
		} {
			t.Run(tc.name, func(t *testing.T) {
				bExact := thcNewTag4Base(t, tc.profile, tc.populated)
				replaysExact := 0
				outExact := thcRunImageWithHold(bExact.s, bExact.o, tc.competitor, 4, bExact.newRaw, bExact.limit, bExact.recs, &replaysExact)
				outExact.r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
				mustEnvironment(t, outExact.r.err)
				thcAssertOpenSentinel(t, bExact.s, bExact.o)
				if replaysExact != 4 || outExact.live != tc.competitor || reservationLive(bExact.o) != 0 {
					t.Fatalf("exact competitor commit = (replays=%d, live=%d, final=%d), want (4, %d, 0)", replaysExact, outExact.live, reservationLive(bExact.o), tc.competitor)
				}

				bShort := thcNewTag4Base(t, tc.profile, tc.populated)
				replaysShort := 0
				outShort := thcRunImageWithHold(bShort.s, bShort.o, tc.competitor+1, 4, bShort.newRaw, bShort.limit, bShort.recs, &replaysShort)
				outShort.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
				treeNativeError(t, outShort.r.err, operationUpdate, EngineCapacity, codeTooLarge, "Update Batch exceeds bound", nil)
				retryReplays := 0
				outRetry := thcRunImage(bShort.s, bShort.o, 4, bShort.newRaw, bShort.limit, bShort.recs, &retryReplays)
				outRetry.r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
				mustEnvironment(t, outRetry.r.err)
				thcAssertOpenSentinel(t, bShort.s, bShort.o)
				if replaysShort != 1 || outShort.live != tc.competitor+1 || retryReplays != 4 || outRetry.live != 0 || reservationLive(bShort.o) != 0 {
					t.Fatalf("one-short refusal and retry = (shortReplays=%d, shortLive=%d, retryReplays=%d, retryLive=%d, final=%d), want (1, %d, 4, 0, 0)",
						replaysShort, outShort.live, retryReplays, outRetry.live, reservationLive(bShort.o), tc.competitor+1)
				}
			})
		}
	})

	t.Run("Replay panic and Goexit in preflight and write unwind cleanly", func(t *testing.T) {
		tag3Raw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, nil))
		tag4Raw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfilePrunedV1, TreeProgressCompleteV1, []byte{2}, nil))
		for _, tc := range []struct {
			name        string
			tag         uint8
			unwindPass  int
			afterRecord int
			useGoexit   bool
			panicMsg    string
		}{
			{"tag 3 preflight panic", 3, 1, -1, false, "preflight boom"},
			{"tag 3 write pre-put panic", 3, 3, -1, false, "write boom"},
			{"tag 3 preflight Goexit", 3, 1, -1, true, ""},
			{"tag 3 write pre-put Goexit", 3, 3, 0, true, ""},
			{"tag 3 write post-put Goexit", 3, 3, 1, true, ""},
			{"tag 4 write post-put Goexit", 4, 3, 2, true, ""},
		} {
			t.Run(tc.name, func(t *testing.T) {
				profile, auth, recs, retryRecs := StorageProfileArchiveV1, tag3Raw, thcTag3Records(0x64, 4, false), thcTag3Records(0x6e, 4, false)
				if tc.tag == 4 {
					profile, auth, recs, retryRecs = StorageProfilePrunedV1, tag4Raw, thcTag4PrunedRecords(t, dbID, 0x6f, []bool{false}, false), thcTag4PrunedRecords(t, dbID, 0x70, []bool{false}, false)
				}
				s, _, o, _ := thcSeedStore(t, profile, []byte{1}, nil, nil)
				pass := 0
				unwind := func() {
					if tc.useGoexit {
						runtime.Goexit()
					}
					panic(tc.panicMsg)
				}
				out := tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) {
					return thcPub(tc.tag, auth, 8, func(_ *Reader, yield func(TreeImageRecordV1) error) error {
						pass++
						if pass == tc.unwindPass && tc.afterRecord < 0 {
							unwind()
						}
						for i, lr := range recs {
							if err := yield(tiLawToCgoRecord(lr)); err != nil {
								return err
							}
							if pass == tc.unwindPass && i == tc.afterRecord {
								unwind()
							}
						}
						return nil
					}), nil
				})
				out.wantCharged = true
				if out.returned || (tc.useGoexit && out.recovered != nil) || (!tc.useGoexit && out.recovered != tc.panicMsg) {
					t.Fatalf("returned=%v recovered=%v, want unwind=%v", out.returned, out.recovered, tc.panicMsg)
				}
				tiAccountKept(t, out)
				thcCommitValid(t, s, o, tc.tag, auth, retryRecs)
			})
		}
	})
}

func TestTreeImageHistoryCompleteAllocBounds(t *testing.T) {
	dbID := [32]byte{7}
	basePartial := thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{1}, nil)
	baseLen := len(thcEncodeAuthority(t, basePartial))
	pad := bytes.Repeat([]byte{0x42}, MaxMetadataBytes-baseLen+1)
	maxPartial := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, pad, nil))
	maxComplete := thcEncodeAuthority(t, thcReplayAuthority(StorageProfilePrunedV1, TreeProgressCompleteV1, pad, nil))
	badPartial := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressCompleteV1, pad, nil))
	badComplete := thcEncodeAuthority(t, thcReplayAuthority(StorageProfilePrunedV1, TreeProgressPartialV1, pad, nil))
	if len(maxPartial) != MaxMetadataBytes || len(maxComplete) != MaxMetadataBytes || len(badPartial) != MaxMetadataBytes || len(badComplete) != MaxMetadataBytes {
		t.Fatalf("max authority lengths = (%d,%d,%d,%d), want %d", len(maxPartial), len(maxComplete), len(badPartial), len(badComplete), MaxMetadataBytes)
	}

	maxEvRaw, evKey, maxEvRecs := thcMaxEvRecs(t, dbID)
	smallComplete := thcEncodeAuthority(t, thcReplayAuthority(StorageProfilePrunedV1, TreeProgressCompleteV1, []byte{2}, nil))
	fixedSmall, _ := imageFixedBytesV1(uint64(len(smallComplete)))

	if allocs := testing.AllocsPerRun(20, func() {
		if admitted, err := treeImageAdmitHistoryCompleteRawPairV1(3, maxPartial, badPartial); admitted || err != nil {
			t.Fatalf("raw pair unexpected result = (%v, %v)", admitted, err)
		}
		if err := validateTreeEvidenceRow(evKey[1:], maxEvRaw); err != nil {
			t.Fatalf("validateTreeEvidenceRow: %v", err)
		}
	}); allocs != 0 {
		t.Fatalf("1 MiB raw inspect allocs = %v, want 0", allocs)
	}

	_, sharedHash := thcHeaderAndHash(0x22)
	sharedKey := thcRank7Key(3, sharedHash)
	sharedPrefix := sharedKey[:8]
	sharedErr := errors.New("unexpected shared hash arguments")
	wantSharedDBIs := [2]DBI{TreeSchemaV1DBIs()[3], TreeSchemaV1DBIs()[4]}
	sharedCalls := 0
	var gotSharedDBIs [2]DBI
	sharedEq := func(dbi DBI, h []byte, avail uint64) (bool, error) {
		if len(h) != 32 || cap(h) != 32 || !bytes.Equal(h, sharedHash[:]) || avail != 1024-48 {
			return false, sharedErr
		}
		if sharedCalls < 2 {
			gotSharedDBIs[sharedCalls] = dbi
		}
		sharedCalls++
		return true, nil
	}
	if allocs := testing.AllocsPerRun(20, func() {
		sharedCalls = 0
		ok, err := compareTag4SharedHashV1(sharedPrefix, sharedPrefix, sharedKey, 1024, sharedEq)
		if !ok || err != nil || sharedCalls != 2 || gotSharedDBIs != wantSharedDBIs {
			t.Fatalf("compareTag4SharedHashV1 = (%v, %v, calls=%d, dbis=%v)", ok, err, sharedCalls, gotSharedDBIs)
		}
	}); allocs != 0 {
		t.Fatalf("compareTag4SharedHashV1 allocs = %v, want 0", allocs)
	}

	for _, bc := range []struct {
		name     string
		tag      uint8
		profile  StorageProfileV1
		auth     []byte
		recs     []treeImageRecordLaw
		holdFrom func(oldLen uint64) uint64
		wantCap  bool
	}{
		{"tag 3 max envelope refusal", 3, StorageProfileArchiveV1, badPartial, nil, func(uint64) uint64 { return 0 }, false},
		{"tag 3 max fixed hold refusal", 3, StorageProfileArchiveV1, maxPartial, nil, func(oldLen uint64) uint64 { return LaneMaxBytes - oldLen - 100 }, true},
		{"tag 4 max envelope refusal", 4, StorageProfilePrunedV1, badComplete, nil, func(uint64) uint64 { return 0 }, false},
		{"tag 4 max fixed hold refusal", 4, StorageProfilePrunedV1, maxComplete, nil, func(oldLen uint64) uint64 { return LaneMaxBytes - oldLen - 100 }, true},
		{"tag 4 1 MiB evidence tight hold refusal", 4, StorageProfilePrunedV1, smallComplete, maxEvRecs, func(uint64) uint64 { return LaneMaxBytes - fixedSmall - 1024 }, true},
	} {
		t.Run(bc.name, func(t *testing.T) {
			s, _, o, old02 := thcSeedStore(t, bc.profile, []byte{1}, nil, nil)
			hold := bc.holdFrom(uint64(len(old02)))
			var opErr, lastErr error
			called := 0
			res := testing.Benchmark(func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					err := o.WithOperation(LaneOperation, func(a *OperationAccount) error {
						call := func() error {
							called++
							_, _, _, lastErr = s.UpdateImageV1(a, func(*Reader) (TreeImagePublicationV1, error) {
								return thcPub(bc.tag, bc.auth, 8, thcYieldRecs(bc.recs, nil)), nil
							})
							return nil
						}
						if hold == 0 {
							return call()
						}
						return a.WithReservation(hold, call)
					})
					if err != nil && opErr == nil {
						opErr = err
					}
				}
			})
			if opErr != nil || called == 0 || res.N == 0 || res.AllocsPerOp() > 64 || res.AllocedBytesPerOp() >= 1<<16 {
				t.Fatalf("alloc check %s = (opErr=%v, called=%d, N=%d, allocs=%d, bytes=%d)", bc.name, opErr, called, res.N, res.AllocsPerOp(), res.AllocedBytesPerOp())
			}
			if bc.wantCap {
				tircAssertEngineErr(t, lastErr, EngineCapacity, -30417)
			} else {
				tiInvalidBatch(t, lastErr)
			}
		})
	}
}
