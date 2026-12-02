//go:build cgo && rubin_mdbx_fixture && (darwin || linux) && (amd64 || arm64)

package mdbx

import "testing"

func TestTreeImageRetryChunkFixtureTruthV1(t *testing.T) {
	oldRetry := tircRetryOld(5)
	nextRetry := tircRetryNext(oldRetry)
	retryAuth := tircEncode(t, nextRetry)
	zero16 := make([]byte, 16)
	one16 := []byte{0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1}
	utxoVal := tircValidUTXOVal()

	t.Run("retry pre-commit uncertain selects old", func(t *testing.T) {
		s, _, o := tircSeedRetryStore(t, oldRetry)
		var out tiOutcome
		_, err := fixtureLargeFault(s, 7, 0, []byte{2}, func() {
			out = tircRunPub(s, o, 0, 1, retryAuth, 1, []treeImageRecordLaw{tircCounterRec(5, 6, false, zero16)})
		})
		mustEnvironment(t, err)
		out.r.tuple(t, CommitTruthOld, UpdateStageCommitMayHaveCrossed, -1)
	})

	t.Run("chunk crossed commit selects new", func(t *testing.T) {
		s, _, o := tircSeedRetryStore(t, oldRetry)
		if out := tircRunPub(s, o, 0, 1, retryAuth, 1, []treeImageRecordLaw{tircCounterRec(5, 6, false, zero16)}); out.r.err != nil {
			t.Fatalf("seed retry: %v", out.r.err)
		}
		chunk := nextRetry
		chunk.Progress.Payload = []byte("c1")
		chunkAuth := tircEncode(t, chunk)
		var out tiOutcome
		_, err := fixtureLargeFault(s, 12, 0, []byte{2}, func() {
			out = tircRunPub(s, o, 0, 2, chunkAuth, 4, []treeImageRecordLaw{
				tircCounterRec(5, 6, true, one16),
				tircUTXORec(5, 6, 1, false, treeImageAfterLiteral, utxoVal),
			})
		})
		mustEnvironment(t, err)
		out.r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
	})

	t.Run("zero-entry identical chunk selects old first", func(t *testing.T) {
		s, _, o := tircSeedRetryStore(t, oldRetry)
		if out := tircRunPub(s, o, 0, 1, retryAuth, 1, []treeImageRecordLaw{tircCounterRec(5, 6, false, zero16)}); out.r.err != nil {
			t.Fatalf("seed retry: %v", out.r.err)
		}
		var out tiOutcome
		_, err := fixtureLargeFault(s, 12, 0, []byte{2}, func() {
			out = tircRunPub(s, o, 0, 2, retryAuth, 1, []treeImageRecordLaw{tircCounterRec(5, 6, true, zero16)})
		})
		mustEnvironment(t, err)
		out.r.tuple(t, CommitTruthOld, UpdateStageCommitMayHaveCrossed, -1)
	})

	t.Run("chunk unannounced rank 1 key drift selects unknown", func(t *testing.T) {
		s, _, o := tircSeedRetryStore(t, oldRetry)
		if out := tircRunPub(s, o, 0, 1, retryAuth, 1, []treeImageRecordLaw{tircCounterRec(5, 6, false, zero16)}); out.r.err != nil {
			t.Fatalf("seed retry: %v", out.r.err)
		}
		chunk := nextRetry
		chunk.Progress.Payload = []byte("c2")
		chunkAuth := tircEncode(t, chunk)
		var out tiOutcome
		_, err := fixtureLargeFault(s, 6, 1, tircUTXOKey(5, 9), func() {
			out = tircRunPub(s, o, 0, 2, chunkAuth, 4, []treeImageRecordLaw{
				tircCounterRec(5, 6, true, one16),
				tircUTXORec(5, 6, 1, false, treeImageAfterLiteral, utxoVal),
			})
		})
		mustEnvironment(t, err)
		out.r.tuple(t, CommitTruthUnknown, UpdateStageCommitMayHaveCrossed, -1)
	})
}
