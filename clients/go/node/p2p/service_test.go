package p2p

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"go/ast"
	"go/types"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/consensus"
	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/node"
)

type testHarness struct {
	dataDir     string
	peerManager *node.PeerManager
	chainState  *node.ChainState
	blockStore  *node.BlockStore
	syncCfg     node.SyncConfig
	syncEngine  *node.SyncEngine
	mempool     *node.Mempool
	service     *Service
	timestamp   uint64
}

func unclaimedServiceConfig(t *testing.T) ServiceConfig {
	_, cfg := unclaimedServiceSink(t)
	return cfg
}

// unclaimedServiceSink returns a fresh SyncEngine with no Service, as the sink the
// detached-reorg observation drives, and a ServiceConfig over it.
func unclaimedServiceSink(t *testing.T) (*testHarness, ServiceConfig) {
	h := newTestHarness(t, 1, "127.0.0.1:0", nil)
	engine, err := node.NewSyncEngine(h.chainState, h.blockStore, h.syncCfg)
	if err != nil {
		t.Fatalf("NewSyncEngine: %v", err)
	}
	mempool, err := node.NewMempool(h.chainState, h.blockStore, node.DevnetGenesisChainID())
	if err != nil {
		t.Fatalf("NewMempool: %v", err)
	}
	engine.SetMempool(mempool)
	cfg := freePeerManager(h.service.cfg)
	cfg.SyncEngine = engine
	return &testHarness{chainState: h.chainState, blockStore: h.blockStore, syncEngine: engine}, cfg
}

// freePeerManager returns cfg with a fresh PeerManager that no Service holds.
func freePeerManager(cfg ServiceConfig) ServiceConfig {
	cfg.PeerManager = node.NewPeerManager(cfg.PeerRuntimeConfig)
	return cfg
}

func TestNewServiceAfterCloseBindsFreshService(t *testing.T) {
	h := newTestHarness(t, 0, "127.0.0.1:0", nil)
	want := h.syncEngine.DARelayState()
	if want == nil || h.service.daRelay != want {
		t.Fatalf("first service relay=%p engine relay=%p", h.service.daRelay, want)
	}
	if err := h.service.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	fresh, err := NewService(h.service.cfg)
	require(t, err == nil && fresh.daRelay == want && h.syncEngine.DATTLBindingService() == node.DATTLMutationService(fresh), "NewService after Close: service=%p err=%v", fresh, err)
	if err := fresh.Close(); err != nil {
		t.Fatalf("Close(fresh): %v", err)
	}
}

func TestNewServiceBindsDetachedReorgAdmission(t *testing.T) {
	t.Run("complete service is published once", func(t *testing.T) {
		cfg := unclaimedServiceConfig(t)
		cfg.BootstrapPeers = []string{"127.0.0.9:19119"}
		service, err := NewService(cfg)
		require(t, err == nil, "NewService: %v", err)
		require(t, service != nil && service.daRelay != nil && service.daRelay == cfg.SyncEngine.DARelayState() && service.cfg.Now != nil && service.addrMgr != nil && service.peers != nil && service.peerQuotaLocks != nil && service.inFlightDial != nil && service.reconnectState != nil && service.handshakeSlots != nil && service.blockSeen != nil && service.txSeen != nil && service.orphans != nil, "published incomplete Service: %+v", service)
		require(t, cfg.SyncEngine.DATTLBindingService() == node.DATTLMutationService(service), "first construction is not the binding")
		later, err := NewService(freePeerManager(cfg))
		require(t, err == nil && later.daRelay == service.daRelay && cfg.SyncEngine.DATTLBindingService() == node.DATTLMutationService(later), "later NewService=(%p,%v)", later, err)
		err = service.Close()
		require(t, err == nil, "Close: %v", err)
		require(t, cfg.SyncEngine.DATTLBindingService() == node.DATTLMutationService(later), "Close moved the binding")
		postClose, err := NewService(cfg)
		require(t, err == nil && postClose.daRelay == service.daRelay && cfg.SyncEngine.DATTLBindingService() == node.DATTLMutationService(postClose), "post-Close NewService=(%p,%v)", postClose, err)
		require(t, later.Close() == nil && postClose.Close() == nil, "Close later Services")
	})

	t.Run("constructor panic consumes no claim", func(t *testing.T) {
		sink, cfg := unclaimedServiceSink(t)
		cfg.BootstrapPeers = []string{"127.0.0.9:19119"}
		sentinel := &struct{}{}
		cfg.Now = func() time.Time { panic(sentinel) }
		func() {
			defer func() {
				got := recover()
				require(t, got == sentinel, "constructor panic=%v, want original %v", got, sentinel)
			}()
			_, _ = NewService(cfg)
		}()
		require(t, cfg.SyncEngine.DATTLBindingService() == nil, "panicking construction published a binding")
		cfg.Now = time.Now
		service, err := NewService(cfg)
		require(t, err == nil && cfg.SyncEngine.DATTLBindingService() == node.DATTLMutationService(service), "NewService after panic: %v", err)
		// The panicking construction claimed nothing, so this Service is the first claimant.
		requireFirstClaimant(t, sink, cfg, service)
	})

	t.Run("nil getter racing first binding fails mismatch", func(t *testing.T) {
		base := newTestHarness(t, 1, "127.0.0.1:0", nil)
		engine, err := node.NewSyncEngine(base.chainState, base.blockStore, base.syncCfg)
		require(t, err == nil, "NewSyncEngine: %v", err)
		cfg := freePeerManager(base.service.cfg)
		cfg.SyncEngine = engine
		cfg.BootstrapPeers = []string{"127.0.0.9:19119"}
		entered, release := make(chan struct{}), make(chan struct{})
		var enteredOnce, releaseOnce sync.Once
		releaseConstructor := func() { releaseOnce.Do(func() { close(release) }) }
		cfg.Now = func() time.Time { enteredOnce.Do(func() { close(entered) }); <-release; return time.Unix(1, 0) }
		result, constructionDone := make(chan error, 1), make(chan struct{})
		go func() {
			defer close(constructionDone)
			_, err := NewService(cfg)
			result <- err
		}()
		t.Cleanup(func() {
			releaseConstructor()
			select {
			case <-constructionDone:
			case <-time.After(lifecycleWatchdog):
				t.Errorf("racing NewService cleanup did not return within %s", lifecycleWatchdog)
			}
		})
		select {
		case <-entered:
		case <-time.After(lifecycleWatchdog):
			t.Fatalf("reorg claim binding mismatch: NewService clock barrier did not enter within %s", lifecycleWatchdog)
		}
		mempool, err := node.NewMempool(base.chainState, base.blockStore, node.DevnetGenesisChainID())
		require(t, err == nil, "NewMempool: %v", err)
		engine.SetMempool(mempool)
		releaseConstructor()
		var raceErr error
		select {
		case raceErr = <-result:
		case <-time.After(lifecycleWatchdog):
			t.Fatalf("reorg claim binding mismatch: racing NewService did not return within %s", lifecycleWatchdog)
		}
		require(t, raceErr != nil && raceErr.Error() == "sync engine DA relay state binding mismatch", "racing NewService error=%v", raceErr)
		// The refused construction published no binding; requireAbsentBindingDecreasesNothing then requires a commit
		// retained after three publications under no binding and two after the next construction, and absent after the sixth.
		require(t, engine.DATTLBindingService() == nil, "refused construction published a binding")
		sink := &testHarness{chainState: base.chainState, blockStore: base.blockStore, syncEngine: engine, service: &Service{daRelay: engine.DARelayState()}}
		cfg.Now = time.Now
		service := requireAbsentBindingDecreasesNothing(t, sink, cfg)
		requireFirstClaimant(t, &testHarness{chainState: base.chainState, blockStore: base.blockStore, syncEngine: engine}, cfg, service)
	})

	t.Run("concurrent constructions both succeed", func(t *testing.T) {
		cfg := unclaimedServiceConfig(t)
		start := make(chan struct{})
		type constructionResult struct {
			service *Service
			err     error
		}
		results := make(chan constructionResult, 2)
		for range 2 {
			go func() {
				<-start
				service, err := NewService(freePeerManager(cfg))
				results <- constructionResult{service, err}
			}()
		}
		close(start)
		winners, built := 0, map[node.DATTLMutationService]bool{}
		for range 2 {
			var result constructionResult
			select {
			case result = <-results:
			case <-time.After(lifecycleWatchdog):
				t.Fatalf("reorg claim binding mismatch: concurrent NewService did not return within %s", lifecycleWatchdog)
			}
			require(t, result.err == nil && result.service != nil && result.service.daRelay == cfg.SyncEngine.DARelayState(), "construction=(%p,%v)", result.service, result.err)
			winners++
			built[result.service] = true
			t.Cleanup(func() { _, exit := startClose(result.service); joinWithin(t, "Close in cleanup", exit) })
		}
		require(t, winners == 2 && built[cfg.SyncEngine.DATTLBindingService()], "constructions=%d, binding outside them", winners)
	})
}

func TestNewServiceRejectsUninitializedEngineAfterConfigValidation(t *testing.T) {
	h := newTestHarness(t, 0, "127.0.0.1:0", nil)
	uninitialized, err := node.NewSyncEngine(h.chainState, h.blockStore, h.syncCfg)
	if err != nil {
		t.Fatalf("NewSyncEngine: %v", err)
	}
	cfg := freePeerManager(h.service.cfg)
	cfg.SyncEngine = uninitialized
	if _, err := NewService(cfg); err == nil || err.Error() != "sync engine DA relay state is not initialized" {
		t.Fatalf("uninitialized engine error=%v", err)
	}
	cfg.TxMetadataFunc = nil
	if _, err := NewService(cfg); err == nil || !strings.Contains(err.Error(), "tx metadata") {
		t.Fatalf("pre-existing config error lost priority: %v", err)
	}
}

func TestHandshakeValid(t *testing.T) {
	localConn, remoteConn := net.Pipe()
	defer localConn.Close()
	defer remoteConn.Close()

	cfg := node.DefaultPeerRuntimeConfig("devnet", 8)
	cfg.HandshakeTimeout = time.Second
	localVersion := testVersionPayload(node.DevnetGenesisChainID(), node.DevnetGenesisBlockHash(), "local", 7)
	remoteVersion := testVersionPayload(node.DevnetGenesisChainID(), node.DevnetGenesisBlockHash(), "remote", 11)

	errCh := make(chan error, 1)
	go func() {
		errCh <- completeRemoteHandshake(remoteConn, cfg, remoteVersion)
	}()

	state, err := performHandshake(
		context.Background(),
		localConn,
		cfg,
		localVersion,
		localVersion.ChainID,
		localVersion.GenesisHash,
	)
	if err != nil {
		t.Fatalf("performHandshake: %v", err)
	}
	if !state.HandshakeComplete {
		t.Fatalf("expected complete handshake: %+v", state)
	}
	if state.RemoteVersion.BestHeight != remoteVersion.BestHeight {
		t.Fatalf("best_height=%d, want %d", state.RemoteVersion.BestHeight, remoteVersion.BestHeight)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("remote handshake failed: %v", err)
	}
}

func TestHandshakeChainIDMismatch(t *testing.T) {
	localConn, remoteConn := net.Pipe()
	defer localConn.Close()
	defer remoteConn.Close()

	cfg := node.DefaultPeerRuntimeConfig("devnet", 8)
	cfg.HandshakeTimeout = time.Second
	localVersion := testVersionPayload(node.DevnetGenesisChainID(), node.DevnetGenesisBlockHash(), "local", 0)
	var wrongChainID [32]byte
	wrongChainID[0] = 0x42
	remoteVersion := testVersionPayload(wrongChainID, node.DevnetGenesisBlockHash(), "remote", 0)

	go func() {
		_ = sendRemoteVersionOnly(remoteConn, cfg, remoteVersion)
	}()

	state, err := performHandshake(
		context.Background(),
		localConn,
		cfg,
		localVersion,
		localVersion.ChainID,
		localVersion.GenesisHash,
	)
	if err == nil {
		t.Fatalf("expected handshake failure")
	}
	if state.BanScore != cfg.BanThreshold {
		t.Fatalf("ban_score=%d, want %d", state.BanScore, cfg.BanThreshold)
	}
	if state.LastError != "chain_id mismatch" {
		t.Fatalf("last_error=%q, want chain_id mismatch", state.LastError)
	}
}

func TestHandshakeProtocolVersionMismatch(t *testing.T) {
	localConn, remoteConn := net.Pipe()
	defer localConn.Close()
	defer remoteConn.Close()

	cfg := node.DefaultPeerRuntimeConfig("devnet", 8)
	cfg.HandshakeTimeout = time.Second
	localVersion := testVersionPayload(node.DevnetGenesisChainID(), node.DevnetGenesisBlockHash(), "local", 0)
	remoteVersion := testVersionPayload(node.DevnetGenesisChainID(), node.DevnetGenesisBlockHash(), "remote", 0)
	remoteVersion.ProtocolVersion += 2

	go func() {
		_ = sendRemoteVersionOnly(remoteConn, cfg, remoteVersion)
	}()

	state, err := performHandshake(
		context.Background(),
		localConn,
		cfg,
		localVersion,
		localVersion.ChainID,
		localVersion.GenesisHash,
	)
	if err == nil {
		t.Fatalf("expected handshake failure")
	}
	want := fmt.Sprintf("protocol_version mismatch: local=%d remote=%d", localVersion.ProtocolVersion, remoteVersion.ProtocolVersion)
	if state.LastError != want {
		t.Fatalf("last_error=%q, want %q", state.LastError, want)
	}
	if state.BanScore != 0 {
		t.Fatalf("ban_score=%d, want 0", state.BanScore)
	}
}

func TestHandshakeGenesisHashMismatch(t *testing.T) {
	localConn, remoteConn := net.Pipe()
	defer localConn.Close()
	defer remoteConn.Close()

	cfg := node.DefaultPeerRuntimeConfig("devnet", 8)
	cfg.HandshakeTimeout = time.Second
	localVersion := testVersionPayload(node.DevnetGenesisChainID(), node.DevnetGenesisBlockHash(), "local", 0)
	var wrongGenesis [32]byte
	wrongGenesis[0] = 0x24
	remoteVersion := testVersionPayload(node.DevnetGenesisChainID(), wrongGenesis, "remote", 0)

	go func() {
		_ = sendRemoteVersionOnly(remoteConn, cfg, remoteVersion)
	}()

	state, err := performHandshake(
		context.Background(),
		localConn,
		cfg,
		localVersion,
		localVersion.ChainID,
		localVersion.GenesisHash,
	)
	if err == nil {
		t.Fatalf("expected handshake failure")
	}
	if state.LastError != "genesis_hash mismatch" {
		t.Fatalf("last_error=%q, want genesis_hash mismatch", state.LastError)
	}
	if state.BanScore != cfg.BanThreshold {
		t.Fatalf("ban_score=%d, want %d", state.BanScore, cfg.BanThreshold)
	}
}

func TestBlockRelay(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	source := newTestHarness(t, 1, "127.0.0.1:0", nil)
	if err := source.service.Start(ctx); err != nil {
		t.Fatalf("source.Start: %v", err)
	}
	defer source.service.Close()

	sink := newTestHarness(t, 1, "127.0.0.1:0", []string{source.service.Addr()})
	if err := sink.service.Start(ctx); err != nil {
		t.Fatalf("sink.Start: %v", err)
	}
	defer sink.service.Close()

	waitFor(t, 5*time.Second, func() bool {
		return source.peerManager.Count() == 1 && sink.peerManager.Count() == 1
	})

	blockBytes := source.mineNextBlockBytes(t)
	if err := source.service.AnnounceBlock(blockBytes); err != nil {
		t.Fatalf("AnnounceBlock: %v", err)
	}

	waitFor(t, 5*time.Second, func() bool {
		height, _, ok, err := sink.blockStore.Tip()
		return err == nil && ok && height == 1
	})

	sourceHeight, sourceHash, sourceOK, err := source.blockStore.Tip()
	if err != nil {
		t.Fatalf("source tip: %v", err)
	}
	sinkHeight, sinkHash, sinkOK, err := sink.blockStore.Tip()
	if err != nil {
		t.Fatalf("sink tip: %v", err)
	}
	if !sourceOK || !sinkOK {
		t.Fatalf("expected both peers to have tips")
	}
	if sourceHeight != 1 || sinkHeight != 1 {
		t.Fatalf("source_height=%d sink_height=%d, want 1/1", sourceHeight, sinkHeight)
	}
	if sourceHash != sinkHash {
		t.Fatalf("tip hash mismatch: source=%x sink=%x", sourceHash, sinkHash)
	}
}

func TestIBDSync(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	source := newTestHarness(t, 2, "127.0.0.1:0", nil)
	if err := source.service.Start(ctx); err != nil {
		t.Fatalf("source.Start: %v", err)
	}
	defer source.service.Close()

	sink := newTestHarness(t, 0, "127.0.0.1:0", []string{source.service.Addr()})
	if err := sink.service.Start(ctx); err != nil {
		t.Fatalf("sink.Start: %v", err)
	}
	defer sink.service.Close()

	waitFor(t, 5*time.Second, func() bool {
		height, _, ok, err := sink.blockStore.Tip()
		return err == nil && ok && height == 1
	})

	sourceHeight, sourceHash, sourceOK, err := source.blockStore.Tip()
	if err != nil {
		t.Fatalf("source tip: %v", err)
	}
	sinkHeight, sinkHash, sinkOK, err := sink.blockStore.Tip()
	if err != nil {
		t.Fatalf("sink tip: %v", err)
	}
	if !sourceOK || !sinkOK {
		t.Fatalf("expected both peers to have tips")
	}
	if sourceHeight != 1 || sinkHeight != 1 {
		t.Fatalf("source_height=%d sink_height=%d, want 1/1", sourceHeight, sinkHeight)
	}
	if sourceHash != sinkHash {
		t.Fatalf("tip hash mismatch: source=%x sink=%x", sourceHash, sinkHash)
	}
}

func TestOrphanResolution(t *testing.T) {
	source := newTestHarness(t, 3, "127.0.0.1:0", nil)
	sink := newTestHarness(t, 0, "127.0.0.1:0", nil)

	genesisBytes := node.DevnetGenesisBlockBytes()
	_, block1Bytes := testHarnessBlockAtHeight(t, source, 1)
	height2Hash, block2Bytes := testHarnessBlockAtHeight(t, source, 2)
	peer := testPeerForService(sink.service, "remote", 2)

	assertRelayedBlockIsOrphan(t, peer, block2Bytes, "block2")
	assertRelayedBlockIsOrphan(t, peer, block1Bytes, "block1")
	assertOrphanPoolLen(t, sink.service, 2)
	assertBlockInventoryKnown(t, peer, height2Hash, "orphan height2")

	summary, err := peer.processRelayedBlock(genesisBytes)
	if err != nil {
		t.Fatalf("processRelayedBlock(genesis): %v", err)
	}
	if summary == nil || summary.BlockHeight != 0 {
		t.Fatalf("genesis summary=%v, want height 0", summary)
	}
	assertOrphanPoolLen(t, sink.service, 0)
	assertHarnessTip(t, sink, 2, height2Hash)
}

// TestProcessRelayedBlockDropsRetainedDAOrphanNotValidAgainstC1 pins where
// retained-DA cleanup now happens for a relayed block: INSIDE the canonical
// transition, not in a post-return loop.
//
// The retained commit spends a fixture output the next canonical transition no
// longer finds in C1, so the record is not final_chain_valid and D1 removes it:
// the SAME commit readmits afterwards, once its input is restored.
func TestProcessRelayedBlockDropsRetainedDAOrphanNotValidAgainstC1(t *testing.T) {
	source := newTestHarness(t, 2, "127.0.0.1:0", nil)
	sink := newTestHarness(t, 1, "127.0.0.1:0", nil)
	sink.service.cfg.Now = func() time.Time { return time.Unix(0, 0) }
	f := newDAIngressFixture(t, sink)
	commit := f.commit(daRelayTestID(100), 2)
	must(t, daRelayTestPeer(sink, "127.0.0.1:19111", "127.0.0.1:19111").handleTx(commit), "handleTx")
	f.requireRetained(commit, "before any block was applied")
	input, entry := f.lastOp, sink.chainState.Utxos[f.lastOp]
	delete(sink.chainState.Utxos, input)
	peer := testPeerForService(sink.service, "remote", 2)
	// Exactly ONE block, against an owner-ready TTL of 3: TTL expiry cannot be the
	// reason the record left, so the readmission below can only be explained by
	// the canonical transition's own D validation.
	if _, err := peer.processRelayedBlock(blockAtHeight(t, source, 1)); err != nil {
		t.Fatalf("process relayed block: %v", err)
	}
	sink.chainState.Utxos[input] = entry
	f.requireAbsent(commit, "the record the canonical transition could not validate against C1")
}

// TestAnnounceBlockMakesNoDARelayTTLDecrease: a record is retained after two accepted remote blocks with their post-return
// effects and absent after a mined block; a later record is retained after that block and its AnnounceBlock and absent after the next.
func TestAnnounceBlockMakesNoDARelayTTLDecrease(t *testing.T) {
	source := newTestHarness(t, 3, "127.0.0.1:0", nil)
	h := newTestHarness(t, 1, "127.0.0.1:0", nil)
	f := newDAIngressFixture(t, h)
	first := f.commit(daRelayTestID(101), 2)
	must(t, daRelayTestPeer(h, "127.0.0.1:19111", "127.0.0.1:19111").handleTx(first), "handleTx(first)")
	remote := testPeerForService(h.service, "remote", 2)
	holdWorkLease(t, h.service)
	relay := func(height uint64) {
		t.Helper()
		if _, err := remote.processRelayedBlock(blockAtHeight(t, source, height)); err != nil {
			t.Fatalf("processRelayedBlock(%d): %v", height, err)
		}
	}
	relay(1)
	second := f.commit(daRelayTestID(102), 2)
	must(t, daRelayTestPeer(h, "127.0.0.1:19112", "127.0.0.1:19112").handleTx(second), "handleTx(second)")
	relay(2)
	f.requireRetained(first, "retained after two accepted remote blocks and their post-return effects")
	mine := newEngineMiner(t, h)
	mined := mine()
	f.requireAbsent(first, "absent after the block mined on the engine")
	must(t, h.service.AnnounceBlock(mined), "AnnounceBlock of the block just mined")
	f.requireRetained(second, "retained after the first mined block and its AnnounceBlock")
	mine()
	f.requireAbsent(second, "absent after the second mined block")
}

// The four TestUnregisterPeer rows read the retained image through the replay
// probe: a removed member readmits RETAINED, a preserved one is DUPLICATE.
func TestUnregisterPeerReleasesDAChunkPeerAccountingAndDropsOwnedChunk(t *testing.T) {
	h := newTestHarness(t, 1, "127.0.0.1:0", nil)
	f := newDAIngressFixture(t, h)
	ownedID, otherID := daRelayTestID(106), daRelayTestID(128)
	p := daRelayTestPeer(h, "127.0.0.1:19111", "127.0.0.1:19111")
	must(t, h.service.registerPeer(p), "register peer")
	commit, chunk, other := f.commit(ownedID, 2), f.chunk(ownedID, 0, []byte("owned")), f.commit(otherID, 2)
	f.admit(commit, "127.0.0.2:19112")
	must(t, p.handleTx(chunk), "owned chunk")
	f.admit(other, "127.0.0.3:19113")
	h.service.unregisterPeer(p)
	f.requireAbsent(chunk, "the owned chunk after the release")
	f.requireRetained(commit, "the other peer's commit of the same record")
	f.requireRetained(other, "the other peer's record")
}

// A record whose commit belongs to the departing peer and whose other chunk is
// another PEER member carries no peerless member, so the owner-aware release
// retires the whole record (a peerless chunk would protect it: the frozen
// STATE_B_PEER_COMMIT_CLEANUP_PROTECTED row).
func TestUnregisterPeerReleasesDACommitPeerAccountingAndRetiresPeerOnlyRecord(t *testing.T) {
	h := newTestHarness(t, 1, "127.0.0.1:0", nil)
	f := newDAIngressFixture(t, h)
	daID := daRelayTestID(109)
	p := daRelayTestPeer(h, "127.0.0.1:19111", "127.0.0.1:19111")
	must(t, h.service.registerPeer(p), "register peer")
	commit, chunk := f.commit(daID, 2), f.chunk(daID, 0, []byte("other"))
	must(t, p.handleTx(commit), "owned commit")
	must(t, daRelayTestPeer(h, "127.0.0.2:19112", "127.0.0.2:19112").handleTx(chunk), "other peer chunk")
	h.service.unregisterPeer(p)
	f.requireAbsent(commit, "the owned commit after the whole-record release")
	f.requireAbsent(chunk, "the other peer's chunk after the whole-record release")
	third := f.commit(daRelayTestID(110), 2)
	must(t, daRelayTestPeer(h, "127.0.0.3:19113", "127.0.0.3:19113").handleTx(third), "a third peer's commit after the release")
	f.requireRetained(third, "the third peer's commit")
}

func TestUnregisterPeerKeepsDAAccountingForActiveQuotaKey(t *testing.T) {
	h := newTestHarness(t, 1, "127.0.0.1:0", nil)
	f := newDAIngressFixture(t, h)
	oldPeer, activePeer := daRelayTestPeer(h, "127.0.0.1:19111", "127.0.0.1:19111"), daRelayTestPeer(h, "127.0.0.1:19112", "127.0.0.1:19112")
	for _, peer := range []*peer{oldPeer, activePeer} {
		must(t, h.service.registerPeer(peer), "register peer")
	}
	chunk := f.chunk(daRelayTestID(107), 0, []byte("active"))
	must(t, activePeer.handleTx(chunk), "active peer chunk")
	h.service.unregisterPeer(oldPeer)
	f.requireRetained(chunk, "the active session's chunk")
	// H2: configured names that differ from the sockets; a stale IPv4 session exits (twice) while
	// its IPv4-mapped replacement holds the same socket key "127.0.0.3" and a State B record.
	stale := daRelayTestPeer(h, "configured-stale.example:19121", "127.0.0.3:19121")
	replacement := daRelayTestPeer(h, "configured-replacement.example:19122", "[::ffff:127.0.0.3]:19122")
	for _, peer := range []*peer{stale, replacement} {
		must(t, h.service.registerPeer(peer), "register same-key peer")
	}
	stagedID := daRelayTestID(108)
	commit, staged := f.commit(stagedID, 2), f.chunk(stagedID, 0, []byte("staged"))
	must(t, replacement.handleTx(commit), "replacement commit")
	must(t, replacement.handleTx(staged), "replacement chunk")
	exits := h.service.PeerLifecycleExits()
	h.service.unregisterPeer(stale)
	h.service.unregisterPeer(stale)
	require(t, h.service.PeerLifecycleExits() == exits+1, "stale exits=%d, want exactly one more than %d", h.service.PeerLifecycleExits(), exits)
	f.requireRetained(commit, "the replacement's State B commit after the stale exit")
	f.requireRetained(staged, "the replacement's State B chunk after the stale exit")
	f.requireRetained(chunk, "the distinct key's chunk after the stale exit")
	h.service.unregisterPeer(replacement)
	f.requireAbsent(commit, "the final same-key exit's commit")
	f.requireAbsent(staged, "the final same-key exit's chunk")
	f.requireRetained(chunk, "the distinct key's chunk after the final same-key exit")
	h.service.unregisterPeer(replacement)
	h.service.unregisterPeer(stale)
	require(t, h.service.PeerLifecycleExits() == exits+2, "repeated exits=%d, want %d", h.service.PeerLifecycleExits(), exits+2)
	f.requireRetained(chunk, "the distinct key's chunk after repeated cleanup")
}

func TestUnregisterPeerHoldsQuotaLockThroughPeerManagerRemoval(t *testing.T) {
	h := newTestHarness(t, 1, "127.0.0.1:0", nil)
	f := newDAIngressFixture(t, h)
	runtimeCfg := node.DefaultPeerRuntimeConfig("devnet", 1)
	h.peerManager = node.NewPeerManager(runtimeCfg)
	h.service.cfg.PeerManager, h.service.cfg.PeerRuntimeConfig = h.peerManager, runtimeCfg
	// Configured names differ from the sockets; the replacement reaches the IPv4 host over an
	// IPv4-mapped socket, so both sessions share the canonical socket key "127.0.0.1".
	oldPeer := daRelayTestPeer(h, "configured-old.example:19111", "127.0.0.1:19111")
	newPeer := daRelayTestPeer(h, "configured-new.example:19112", "[::ffff:127.0.0.1]:19112")
	if err := h.service.registerPeer(oldPeer); err != nil {
		t.Fatalf("register old peer: %v", err)
	}
	chunk := f.chunk(daRelayTestID(112), 0, []byte("old"))
	must(t, oldPeer.handleTx(chunk), "old peer chunk")
	key := "127.0.0.1"
	unlock := h.service.lockPeerQuotaKey(key)
	unregistered := make(chan struct{})
	go func() { h.service.unregisterPeer(oldPeer); close(unregistered) }()
	waitForPeerQuotaLockRefs(t, h.service, key, 2)
	registered := make(chan error, 1)
	go func() { registered <- h.service.registerPeer(newPeer) }()
	waitForPeerQuotaLockRefs(t, h.service, key, 3)
	select {
	case err := <-unregistered:
		unlock()
		t.Fatalf("unregister completed while peers barrier held: %v", err)
	case err := <-registered:
		unlock()
		t.Fatalf("replacement completed while quota locked: %v", err)
	default:
	}
	if got := h.service.cfg.PeerManager.Count(); got != 1 {
		unlock()
		t.Fatalf("peer manager count while quota locked = %d, want 1", got)
	}
	unlock()
	<-unregistered
	if err := <-registered; err != nil {
		if err.Error() != "max peers reached" || h.service.registerPeer(newPeer) != nil {
			t.Fatalf("replacement register: %v", err)
		}
	}
	f.requireAbsent(chunk, "cleanup raced replacement")
	// H2 under the barrier: the key lock is held from unregister's entry through peer-map removal,
	// PeerManager removal and the inactive-key decision. With peersMu held, a stale IPv4 exit owns
	// the socket key while parked at peer-map removal; its mapped-IPv6 replacement's ingress then
	// parks on the same key, and the replacement's State B record survives the stale exit.
	h2 := newTestHarness(t, 1, "127.0.0.1:0", nil)
	f2 := newDAIngressFixture(t, h2)
	stale := daRelayTestPeer(h2, "configured-stale.example:19131", "127.0.0.4:19131")
	replacement := daRelayTestPeer(h2, "configured-replacement.example:19132", "[::ffff:127.0.0.4]:19132")
	for _, peer := range []*peer{stale, replacement} {
		must(t, h2.service.registerPeer(peer), "register same-key peer")
	}
	stagedID := daRelayTestID(113)
	commit, staged, late := f2.commit(stagedID, 3), f2.chunk(stagedID, 0, []byte("staged")), f2.chunk(stagedID, 1, []byte("late"))
	must(t, replacement.handleTx(commit), "replacement commit")
	must(t, replacement.handleTx(staged), "replacement chunk")
	keyHeld := func() bool { // the socket key's mutex is owned by someone other than this probe
		h2.service.peerQuotaLocksMu.Lock()
		defer h2.service.peerQuotaLocksMu.Unlock()
		quotaLock := h2.service.peerQuotaLocks["127.0.0.4"]
		if quotaLock == nil || !quotaLock.mu.TryLock() {
			return quotaLock != nil
		}
		quotaLock.mu.Unlock()
		return false
	}
	h2.service.peersMu.Lock()
	staleDone := make(chan error, 1)
	go func() { h2.service.unregisterPeer(stale); staleDone <- nil }()
	held := false
	for deadline := time.Now().Add(5 * time.Second); !held && time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		held = keyHeld()
	}
	if !held {
		h2.service.peersMu.Unlock()
		t.Fatal("the stale exit did not hold its socket key while parked at peer-map removal")
	}
	ingress := make(chan error, 1)
	go func() { ingress <- replacement.handleTx(late) }()
	waitForPeerQuotaLockRefs(t, h2.service, "127.0.0.4", 2)
	requireStillBlocked(t, ingress, "replacement ingress while the stale exit holds the socket key")
	h2.service.peersMu.Unlock()
	requireReturned(t, staleDone, "the stale exit")
	requireReturned(t, ingress, "the replacement ingress after the stale exit")
	f2.requireRetained(commit, "the replacement's State B commit after the raced stale exit")
	f2.requireRetained(staged, "the replacement's State B chunk after the raced stale exit")
	f2.requireRetained(late, "the replacement's chunk admitted after the stale exit")
	h2.service.unregisterPeer(replacement)
	f2.requireAbsent(commit, "the final same-key exit's commit")
}

// TestHandleConnInitializesPeerQualityPerSession: a peer handleConn constructs starts at 50 anchored
// at the local tip (1, while the remote advertises 9999), and a reconnect from the same address starts over.
func TestHandleConnInitializesPeerQualityPerSession(t *testing.T) {
	h := newTestHarness(t, 2, "127.0.0.1:0", nil)
	h.service.ctx = context.Background()
	h.service.cfg.PeerRuntimeConfig.ReadDeadline, h.service.cfg.PeerRuntimeConfig.WriteDeadline = 0, 0
	addr := "127.0.0.1:19111"
	connect := func() (*peer, net.Conn, chan struct{}) {
		t.Helper()
		local, remote := net.Pipe()
		done := make(chan struct{})
		go func() { defer close(done); _ = h.service.handleConn(local, addr) }()
		must(t, completeRemoteHandshake(remote, h.service.cfg.PeerRuntimeConfig, testVersionPayload(node.DevnetGenesisChainID(), node.DevnetGenesisBlockHash(), "remote", 9999)), "remote handshake")
		go func() { _, _ = io.Copy(io.Discard, remote) }()
		var current *peer
		waitFor(t, 5*time.Second, func() bool {
			h.service.peersMu.RLock()
			defer h.service.peersMu.RUnlock()
			current = h.service.peers[addr]
			return current != nil
		})
		return current, remote, done
	}
	h.service.cfg.SyncEngine.RecordBestKnownHeight(9999) // before the first session, so BestKnownHeight already differs from the tip
	first, remote, done := connect()
	score, anchor := peerQuality(first)
	require(t, score == 50 && anchor == 1, "session score=%d anchor=%d, want 50 at the local tip 1, not the advertised 9999", score, anchor)
	first.stateMu.Lock()
	first.qualityScore = 7
	first.stateMu.Unlock()
	_ = remote.Close()
	<-done
	second, remote, done := connect()
	defer func() { _ = remote.Close(); <-done }()
	score, anchor = peerQuality(second)
	require(t, second != first && score == 50 && anchor == 1, "reconnect peer same=%v score=%d anchor=%d, want a fresh session at 50", second == first, score, anchor)
}

// serviceWithBoundDACapacity binds an engine enforcing relayCap (zero selects the CAP default)
// into a Service whose own SyncConfig copy carries serviceCopy instead.
func serviceWithBoundDACapacity(t *testing.T, relayCap, serviceCopy uint64) *Service {
	t.Helper()
	h := newTestHarness(t, 0, "127.0.0.1:0", nil)
	syncCfg := h.syncCfg
	syncCfg.DAMempoolSize = relayCap
	engine, err := node.NewSyncEngine(h.chainState, h.blockStore, syncCfg)
	must(t, err, "NewSyncEngine")
	mempool, err := node.NewMempool(h.chainState, h.blockStore, node.DevnetGenesisChainID())
	must(t, err, "NewMempool")
	engine.SetMempool(mempool)
	cfg := freePeerManager(h.service.cfg)
	cfg.SyncEngine, cfg.SyncConfig.DAMempoolSize = engine, serviceCopy
	service, err := NewService(cfg)
	must(t, err, "NewService")
	t.Cleanup(func() { _ = service.Close() })
	return service
}

// TestLocalVersionAdvertisesEffectiveDAMempoolSize: localVersion and the real handshake advertise
// the bound relay's capacity, never the Service-side SyncConfig copy, and an unavailable observation
// stops handleConn before any Version frame or peer registration (RUB-1415 A1-A3, A5, R1).
func TestLocalVersionAdvertisesEffectiveDAMempoolSize(t *testing.T) {
	// sentDAMempoolSize reads the first frame of a real handshake: an 89-byte Version whose other
	// fields are unchanged and whose da_mempool_size is not the Service's own configuration copy.
	sentDAMempoolSize := func(t *testing.T, service *Service) uint32 {
		t.Helper()
		local, remote := net.Pipe()
		must(t, remote.SetDeadline(time.Now().Add(lifecycleWatchdog)), "SetDeadline")
		done := make(chan error, 1)
		go func() { done <- service.handleConn(local, "") }()
		frame, err := readFrame(remote, networkMagic(service.cfg.PeerRuntimeConfig.Network), service.cfg.PeerRuntimeConfig.MaxMessageSize)
		must(t, err, "readFrame(version)")
		_ = remote.Close()
		<-done
		require(t, frame.Command == messageVersion && len(frame.Payload) == 89, "first frame=%q len=%d, want version of 89 bytes", frame.Command, len(frame.Payload))
		sent, err := decodeVersionPayload(frame.Payload)
		must(t, err, "decodeVersionPayload")
		require(t, uint64(sent.DaMempoolSize) != service.cfg.SyncConfig.DAMempoolSize, "Service configuration copy advertised instead of bound relay cap")
		want := testVersionPayload(node.DevnetGenesisChainID(), node.DevnetGenesisBlockHash(), "", 0)
		want.DaMempoolSize = sent.DaMempoolSize
		require(t, sent == want, "version=%+v, want every other field unchanged: %+v", sent, want)
		return sent.DaMempoolSize
	}
	unconfigured := serviceWithBoundDACapacity(t, 0, 1073741824)
	t.Run("unconfigured", func(t *testing.T) {
		got := sentDAMempoolSize(t, unconfigured)
		require(t, got == 536870912, "da_mempool_size=%d want bound relay capacity", got)
	})
	for _, tc := range []struct {
		name                  string
		relayCap, serviceCopy uint64
	}{{"interior", 1073741824, 4294967295}, {"maximum", 4294967295, 0}} {
		t.Run(tc.name, func(t *testing.T) {
			got := sentDAMempoolSize(t, serviceWithBoundDACapacity(t, tc.relayCap, tc.serviceCopy))
			require(t, uint64(got) == tc.relayCap, "da_mempool_size=%d want configured non-default capacity", got)
		})
	}
	t.Run("unbound relay", func(t *testing.T) {
		unbound, err := node.NewSyncEngine(node.NewChainState(), nil, node.DefaultSyncConfig(nil, node.DevnetGenesisChainID(), ""))
		must(t, err, "NewSyncEngine(unbound)")
		unconfigured.cfg.SyncEngine = unbound
		version, err := unconfigured.localVersion()
		require(t, err != nil && version == (node.VersionPayloadV1{}), "localVersion swallowed observation error: %+v", version)
		local, remote := net.Pipe()
		written := make(chan int64, 1)
		go func() { n, _ := io.Copy(io.Discard, remote); written <- n }()
		require(t, unconfigured.handleConn(local, "") != nil, "handleConn returned success after observation error")
		require(t, <-written == 0, "Version frame sent after observation error")
		unconfigured.peersMu.RLock()
		registered := len(unconfigured.peers)
		unconfigured.peersMu.RUnlock()
		require(t, registered == 0 && unconfigured.cfg.PeerManager.Count() == 0, "peer registered after observation error")
	})
}

// TestRemoteVersionDAMempoolSizeIsAdvisory: a remote da_mempool_size from every u32 class is kept
// only as RemoteVersion metadata; the peer stays registered, answering and unpenalized, and neither
// the local Version nor the bound relay capacity changes (RUB-1415 A4/R2).
func TestRemoteVersionDAMempoolSizeIsAdvisory(t *testing.T) {
	// The local cap differs from the CAP default, from the Service copy and from every remote value below.
	const addr, localCap = "127.0.0.1:19115", 2147483648
	service := serviceWithBoundDACapacity(t, localCap, 0)
	service.ctx = context.Background()
	service.cfg.PeerRuntimeConfig.ReadDeadline, service.cfg.PeerRuntimeConfig.WriteDeadline = 0, 0
	magic, maxMessage := networkMagic(service.cfg.PeerRuntimeConfig.Network), service.cfg.PeerRuntimeConfig.MaxMessageSize
	for _, remoteSize := range []uint32{0, 1, 536870911, 1073741824, 4294967295} {
		local, remote := net.Pipe()
		must(t, remote.SetDeadline(time.Now().Add(lifecycleWatchdog)), "SetDeadline")
		done := make(chan struct{})
		go func() { defer close(done); _ = service.handleConn(local, addr) }()
		advertised := testVersionPayload(node.DevnetGenesisChainID(), node.DevnetGenesisBlockHash(), "remote", 0)
		advertised.DaMempoolSize = remoteSize
		err := completeRemoteHandshake(remote, service.cfg.PeerRuntimeConfig, advertised)
		require(t, err == nil, "remote %d: remote advertisement changed peer handling: handshake failed: %v", remoteSize, err)
		frames := make(chan message, 16)
		go func() {
			defer close(frames)
			for {
				frame, readErr := readFrame(remote, magic, maxMessage)
				if readErr != nil {
					return
				}
				frames <- frame
			}
		}()
		// Only a registered peer with a running session answers getaddr; closure or the watchdog deadline ends the stream.
		_ = writeFrame(remote, magic, message{Command: messageGetAddr}, maxMessage)
		answered := false
		for frame := range frames {
			if answered = frame.Command == messageAddr; answered {
				break
			}
		}
		service.peersMu.RLock()
		current := service.peers[addr]
		service.peersMu.RUnlock()
		require(t, answered && current != nil, "remote %d: remote advertisement changed peer handling: answered=%v registered=%v", remoteSize, answered, current != nil)
		state := current.snapshotState()
		score, _ := peerQuality(current)
		require(t, state.HandshakeComplete && state.RemoteVersion.DaMempoolSize == remoteSize && state.BanScore == 0 && state.LastError == "" && score == 50, "remote %d: remote advertisement changed peer handling: state=%+v score=%d", remoteSize, state, score)
		version, err := service.localVersion()
		require(t, err == nil && version.DaMempoolSize == localCap, "remote %d: remote advertisement changed local Version: %d %v", remoteSize, version.DaMempoolSize, err)
		bound, err := service.cfg.SyncEngine.EffectiveDAMempoolSize()
		require(t, err == nil && bound == localCap, "remote %d: remote advertisement changed bound relay cap: %d %v", remoteSize, bound, err)
		_ = remote.Close()
		for range frames { // drain until the reader exits, so no send blocks past this iteration
		}
		<-done
	}
}

func blockAtHeight(t *testing.T, h *testHarness, height uint64) []byte {
	_, block := testHarnessBlockAtHeight(t, h, height)
	return block
}

func TestLockPeerQuotaKeyInitializesNilMap(t *testing.T) {
	s := &Service{}
	unlock := s.lockPeerQuotaKey("127.0.0.1")
	unlock()
	if s.peerQuotaLocks == nil {
		t.Fatalf("peer quota locks map was not initialized")
	}
	if got := len(s.peerQuotaLocks); got != 0 {
		t.Fatalf("peer quota locks after unlock = %d, want 0", got)
	}
}

func TestReleaseDAQuotaIfInactiveHandlesNilRelay(t *testing.T) {
	s := &Service{}
	if err := s.releaseDAQuotaIfInactive("127.0.0.1"); err != nil {
		t.Fatalf("release DA quota with nil relay: %v", err)
	}
	if s.peerQuotaLocks == nil {
		t.Fatalf("peer quota locks map was not initialized")
	}
	if got := len(s.peerQuotaLocks); got != 0 {
		t.Fatalf("peer quota locks after release = %d, want 0", got)
	}
}

func TestHandleBlockRequestsMoreBlocksAfterAccept(t *testing.T) {
	sink := newTestHarness(t, 0, "127.0.0.1:0", nil)
	peer := &peer{
		service: sink.service,
		state: node.PeerState{
			RemoteVersion: testVersionPayload(node.DevnetGenesisChainID(), node.DevnetGenesisBlockHash(), "remote", 2),
		},
	}

	local, remote := net.Pipe()
	defer local.Close()
	defer remote.Close()
	peer.conn = local

	done := make(chan message, 1)
	go func() {
		frame, err := readFrame(remote, networkMagic(peer.service.cfg.PeerRuntimeConfig.Network), peer.service.cfg.PeerRuntimeConfig.MaxMessageSize)
		if err != nil {
			t.Errorf("readFrame(remote): %v", err)
			return
		}
		done <- frame
	}()

	if err := peer.handleBlock(node.DevnetGenesisBlockBytes()); err != nil {
		t.Fatalf("handleBlock(genesis): %v", err)
	}

	frame := <-done
	if frame.Command != messageGetBlk {
		t.Fatalf("frame.Command=%q, want %q", frame.Command, messageGetBlk)
	}
}

func TestProcessRelayedBlockExistingBlockIsNoop(t *testing.T) {
	h := newTestHarness(t, 1, "127.0.0.1:0", nil)
	peer := &peer{
		service: h.service,
		state: node.PeerState{
			RemoteVersion: testVersionPayload(node.DevnetGenesisChainID(), node.DevnetGenesisBlockHash(), "remote", 0),
		},
	}

	summary, err := peer.processRelayedBlock(node.DevnetGenesisBlockBytes())
	if err != nil {
		t.Fatalf("processRelayedBlock(existing genesis): %v", err)
	}
	if summary != nil {
		t.Fatalf("summary=%v, want nil for existing block", summary)
	}
}

func TestResolveOrphansDropsInvalidChildBytes(t *testing.T) {
	h := newTestHarness(t, 0, "127.0.0.1:0", nil)
	var parentHash [32]byte
	parentHash[31] = 0x11
	var childHash [32]byte
	childHash[31] = 0x22
	if added, _ := h.service.orphans.Add(childHash, parentHash, []byte{0x00}, ""); !added {
		t.Fatalf("expected orphan add")
	}

	h.service.resolveOrphans(nil, parentHash)

	if got := h.service.orphans.Len(); got != 0 {
		t.Fatalf("orphans.Len()=%d, want 0 after invalid child drop", got)
	}
}

func TestResolveOrphansRequeuesStillMissingChild(t *testing.T) {
	source := newTestHarness(t, 3, "127.0.0.1:0", nil)
	sink := newTestHarness(t, 0, "127.0.0.1:0", nil)

	height1Hash, ok, err := source.blockStore.CanonicalHash(1)
	if err != nil || !ok {
		t.Fatalf("CanonicalHash(1): ok=%v err=%v", ok, err)
	}
	height2Hash, ok, err := source.blockStore.CanonicalHash(2)
	if err != nil || !ok {
		t.Fatalf("CanonicalHash(2): ok=%v err=%v", ok, err)
	}
	block2Bytes, err := source.blockStore.GetBlockByHash(height2Hash)
	if err != nil {
		t.Fatalf("GetBlockByHash(height2): %v", err)
	}

	var wrongParent [32]byte
	wrongParent[31] = 0x44
	if added, _ := sink.service.orphans.Add(height2Hash, wrongParent, block2Bytes, ""); !added {
		t.Fatalf("expected orphan add")
	}

	sink.service.resolveOrphans(nil, wrongParent)

	if got := sink.service.orphans.Len(); got != 1 {
		t.Fatalf("orphans.Len()=%d, want 1 after requeue", got)
	}
	if !sink.service.blockSeen.Has(height2Hash) {
		t.Fatalf("expected child hash to stay marked in blockSeen")
	}
	children := sink.service.orphans.TakeChildren(height1Hash)
	if len(children) != 1 || children[0].blockHash != height2Hash {
		t.Fatalf("children=%v, want requeued child under actual parent", children)
	}
}

func TestProcessRelayedBlockDoesNotMarkSeenWhenOrphanIsRejected(t *testing.T) {
	source := newTestHarness(t, 3, "127.0.0.1:0", nil)
	sink := newTestHarness(t, 0, "127.0.0.1:0", nil)

	height2Hash, ok, err := source.blockStore.CanonicalHash(2)
	if err != nil || !ok {
		t.Fatalf("CanonicalHash(2): ok=%v err=%v", ok, err)
	}
	block2Bytes, err := source.blockStore.GetBlockByHash(height2Hash)
	if err != nil {
		t.Fatalf("GetBlockByHash(height2): %v", err)
	}
	sink.service.orphans.byteLimit = 1

	peer := &peer{
		service: sink.service,
		state: node.PeerState{
			RemoteVersion: testVersionPayload(node.DevnetGenesisChainID(), node.DevnetGenesisBlockHash(), "remote", 2),
		},
	}

	summary, err := peer.processRelayedBlock(block2Bytes)
	if err != nil {
		t.Fatalf("processRelayedBlock(rejected orphan): %v", err)
	}
	if summary != nil {
		t.Fatalf("summary=%v, want nil when orphan is not retained", summary)
	}
	if sink.service.orphans.Len() != 0 {
		t.Fatalf("orphans.Len()=%d, want 0", sink.service.orphans.Len())
	}
	// Rejected orphans must NOT be added to blockSeen: blockSeen is
	// consulted by needsInventory(), so poisoning it would suppress
	// valid block announcements from other peers.
	if sink.service.blockSeen.Has(height2Hash) {
		t.Fatalf("blockSeen must not be set for rejected orphans")
	}
}

func TestProcessRelayedBlockRejectsInvalidOrphanPoWBeforeRetention(t *testing.T) {
	source := newTestHarness(t, 3, "127.0.0.1:0", nil)
	sink := newTestHarness(t, 0, "127.0.0.1:0", nil)

	height2Hash, ok, err := source.blockStore.CanonicalHash(2)
	if err != nil || !ok {
		t.Fatalf("CanonicalHash(2): ok=%v err=%v", ok, err)
	}
	block2Bytes, err := source.blockStore.GetBlockByHash(height2Hash)
	if err != nil {
		t.Fatalf("GetBlockByHash(height2): %v", err)
	}
	invalid := append([]byte(nil), block2Bytes...)
	for i := 76; i < 108; i++ {
		invalid[i] = 0
	}

	peer := &peer{
		service: sink.service,
		state: node.PeerState{
			Addr:          "127.0.0.1:39001",
			RemoteVersion: testVersionPayload(node.DevnetGenesisChainID(), node.DevnetGenesisBlockHash(), "remote", 2),
		},
	}

	summary, err := peer.processRelayedBlock(invalid)
	if err == nil {
		t.Fatalf("processRelayedBlock(invalid orphan pow) unexpectedly succeeded")
	}
	if summary != nil {
		t.Fatalf("summary=%v, want nil", summary)
	}
	if sink.service.orphans.Len() != 0 {
		t.Fatalf("orphans.Len()=%d, want 0", sink.service.orphans.Len())
	}
	if state := peer.snapshotState(); state.BanScore < 100 {
		t.Fatalf("ban_score=%d, want >= 100", state.BanScore)
	}
}

func TestAcceptedRelayedBlockBroadcastsResolvedOrphans(t *testing.T) {
	source := newTestHarness(t, 3, "127.0.0.1:0", nil)
	sink := newTestHarness(t, 1, "127.0.0.1:0", nil)
	sink.service.cfg.Now = func() time.Time { return time.Unix(0, 0) }

	height1Hash, block1Bytes := testHarnessBlockAtHeight(t, source, 1)
	height2Hash, block2Bytes := testHarnessBlockAtHeight(t, source, 2)

	if added, _ := sink.service.orphans.Add(height2Hash, height1Hash, block2Bytes, ""); !added {
		t.Fatalf("expected orphan add")
	}
	sink.service.blockSeen.Add(height2Hash)

	readFrames := registerRelayFrameSink(t, sink.service, "relay-peer", 2)
	sink.service.peersMu.RLock()
	relayPeer := sink.service.peers["relay-peer"]
	sink.service.peersMu.RUnlock()
	relayPeer.stateMu.Lock()
	relayPeer.state.HandshakeComplete = true
	relayPeer.stateMu.Unlock()

	originPeer := testPeerForService(sink.service, "origin", 2)
	originConn := &scriptedConn{}
	originPeer.conn = originConn
	originPeer.state.Addr = "origin"
	originPeer.state.HandshakeComplete = true
	sink.service.peersMu.Lock()
	sink.service.peers[originPeer.addr()] = originPeer
	sink.service.peersMu.Unlock()

	summary, err := originPeer.processRelayedBlock(block1Bytes)
	if err != nil {
		t.Fatalf("processRelayedBlock(block1): %v", err)
	}
	if summary == nil || summary.BlockHeight != 1 {
		t.Fatalf("summary=%v, want block height 1", summary)
	}

	assertInventoryFrameHashes(t, readFrames(), []InventoryVector{
		{Type: MSG_BLOCK, Hash: height1Hash},
		{Type: MSG_BLOCK, Hash: height2Hash},
	})
	if originConn.Len() != 57 {
		t.Fatalf("source relay bytes=%d, want one child frame", originConn.Len())
	}
	items, err := decodeInventoryVectors(originConn.Bytes()[wireHeaderSize:])
	if err != nil || len(items) != 1 || items[0] != (InventoryVector{Type: MSG_BLOCK, Hash: height2Hash}) {
		t.Fatalf("source inventory=%+v err=%v, want child only", items, err)
	}
}

func TestProcessRelayedBlockRejectsSideBranchTimestampBeforeAcceptedInventory(t *testing.T) {
	sink := newTestHarness(t, 3, "127.0.0.1:0", nil)
	_, block1Bytes := testHarnessBlockAtHeight(t, sink, 1)
	genesisParsed, err := consensus.ParseBlockBytes(node.DevnetGenesisBlockBytes())
	if err != nil {
		t.Fatalf("ParseBlockBytes(genesis): %v", err)
	}
	sideBlock := blockWithHeaderTimestamp(t, block1Bytes, genesisParsed.Header.Timestamp)
	_, sideHash, err := parseRelayedBlock(sideBlock)
	if err != nil {
		t.Fatalf("parseRelayedBlock(side): %v", err)
	}

	readFrames, closeProbe := registerRelayFrameProbe(t, sink.service, "relay-peer")
	defer closeProbe()

	peer := testPeerForService(sink.service, "remote", 3)
	before := sink.syncEngine.BlockApplyCounts()
	summary, err := peer.processRelayedBlock(sideBlock)
	if err == nil {
		t.Fatalf("expected timestamp-invalid side block rejection")
	}
	if summary != nil {
		t.Fatalf("summary=%v, want nil", summary)
	}
	requireP2PConsensusTxErrCode(t, err, consensus.BLOCK_ERR_TIMESTAMP_OLD)
	if after := sink.syncEngine.BlockApplyCounts(); after != before {
		t.Fatalf("timestamp-invalid side block changed BlockApplyCounts from %+v to %+v", before, after)
	}
	if sink.service.blockSeen.Has(sideHash) {
		t.Fatalf("timestamp-invalid side block must not be marked seen")
	}
	assertNoRelayFrame(t, readFrames, "timestamp-invalid side block")
	if _, err := sink.blockStore.GetBlockByHash(sideHash); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("GetBlockByHash(timestamp-invalid side) err=%v, want not-exist", err)
	}
}

func TestHandshakeSlotNilServiceAndChannel(t *testing.T) {
	var nilSvc *Service
	if !nilSvc.tryAcquireHandshakeSlot() {
		t.Fatal("nil service should return true")
	}
	nilSvc.releaseHandshakeSlot()

	svc := &Service{}
	if !svc.tryAcquireHandshakeSlot() {
		t.Fatal("nil channel should return true")
	}
	svc.releaseHandshakeSlot()
}

func TestHandshakeSlotHelpersBoundCapacity(t *testing.T) {
	h := newTestHarness(t, 0, "127.0.0.1:0", nil)
	limit := h.service.cfg.PeerRuntimeConfig.MaxPeers
	for i := 0; i < limit; i++ {
		if !h.service.tryAcquireHandshakeSlot() {
			t.Fatalf("tryAcquireHandshakeSlot() failed at slot %d/%d", i+1, limit)
		}
	}
	if h.service.tryAcquireHandshakeSlot() {
		t.Fatalf("tryAcquireHandshakeSlot() succeeded past max peers")
	}
	for i := 0; i < limit; i++ {
		h.service.releaseHandshakeSlot()
	}
	if !h.service.tryAcquireHandshakeSlot() {
		t.Fatalf("expected released slot to be reusable")
	}
	h.service.releaseHandshakeSlot()
}

func TestRetainOrResolveOrphanImmediatelyResolvesWhenParentAlreadyExists(t *testing.T) {
	source := newTestHarness(t, 2, "127.0.0.1:0", nil)
	sink := newTestHarness(t, 1, "127.0.0.1:0", nil)

	height1Hash, ok, err := source.blockStore.CanonicalHash(1)
	if err != nil || !ok {
		t.Fatalf("CanonicalHash(1): ok=%v err=%v", ok, err)
	}
	block1Bytes, err := source.blockStore.GetBlockByHash(height1Hash)
	if err != nil {
		t.Fatalf("GetBlockByHash(height1): %v", err)
	}

	sink.service.retainOrResolveOrphan(nil, height1Hash, node.DevnetGenesisBlockHash(), block1Bytes)

	if got := sink.service.orphans.Len(); got != 0 {
		t.Fatalf("orphans.Len()=%d, want 0 after immediate resolve", got)
	}
	if !sink.service.blockSeen.Has(height1Hash) {
		t.Fatalf("expected block hash to remain marked as seen")
	}
	height, tipHash, ok, err := sink.blockStore.Tip()
	if err != nil {
		t.Fatalf("sink tip: %v", err)
	}
	if !ok || height != 1 || tipHash != height1Hash {
		t.Fatalf("tip=(%d,%x,%v), want (1,%x,true)", height, tipHash, ok, height1Hash)
	}
}

// testHarnessDefaultTxMetadata is the TxMetadataFunc wired by newTestHarness
// and newPeerRuntimeTestPeer so tests that do not exercise fee/size specifics
// still satisfy the NewService non-nil-provider contract. Tests that need a
// specific provider override the field after construction.
func testHarnessDefaultTxMetadata(b []byte) (node.RelayTxMetadata, error) {
	return node.RelayTxMetadata{Fee: consensus.Uint128FromU64(0), Size: len(b)}, nil
}

func newTestHarness(t *testing.T, blockCount int, bindAddr string, bootstrapPeers []string) *testHarness {
	t.Helper()

	dir := t.TempDir()
	chainStatePath := node.ChainStatePath(dir)
	chainState := node.NewChainState()
	blockStore, err := node.CreateBlockStore(node.BlockStorePath(dir))
	if err != nil {
		t.Fatalf("CreateBlockStore: %v", err)
	}
	target := consensus.POW_LIMIT
	syncCfg := node.DefaultSyncConfig(&target, node.DevnetGenesisChainID(), chainStatePath)
	syncEngine, err := node.NewSyncEngine(chainState, blockStore, syncCfg)
	if err != nil {
		t.Fatalf("NewSyncEngine: %v", err)
	}

	h := &testHarness{
		dataDir:     dir,
		peerManager: node.NewPeerManager(node.DefaultPeerRuntimeConfig("devnet", 8)),
		chainState:  chainState,
		blockStore:  blockStore,
		syncCfg:     syncCfg,
		syncEngine:  syncEngine,
		timestamp:   1_777_000_000,
	}

	if blockCount > 0 {
		if _, err := h.syncEngine.ApplyBlock(node.DevnetGenesisBlockBytes(), nil); err != nil {
			t.Fatalf("ApplyBlock(genesis): %v", err)
		}
	}
	for i := 1; i < blockCount; i++ {
		_ = h.mineNextBlockBytes(t)
	}
	mempool, err := node.NewMempool(chainState, blockStore, node.DevnetGenesisChainID())
	if err != nil {
		t.Fatalf("NewMempool: %v", err)
	}
	syncEngine.SetMempool(mempool)
	if syncEngine.DARelayState() == nil {
		t.Fatal("SetMempool did not initialize DA relay state")
	}
	h.mempool = mempool

	runtimeCfg := node.DefaultPeerRuntimeConfig("devnet", 8)
	runtimeCfg.ReadDeadline = time.Second
	runtimeCfg.WriteDeadline = time.Second
	runtimeCfg.HandshakeTimeout = time.Second

	service, err := NewService(ServiceConfig{
		BindAddr:          bindAddr,
		BootstrapPeers:    bootstrapPeers,
		UserAgent:         "rubin-go/test",
		GenesisHash:       node.DevnetGenesisBlockHash(),
		PeerRuntimeConfig: runtimeCfg,
		PeerManager:       h.peerManager,
		SyncConfig:        syncCfg,
		SyncEngine:        syncEngine,
		BlockStore:        blockStore,
		TxMetadataFunc:    testHarnessDefaultTxMetadata,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	h.service = service
	return h
}

func (h *testHarness) mineNextBlockBytes(t *testing.T) []byte {
	t.Helper()

	minerCfg := node.DefaultMinerConfig()
	minerCfg.TimestampSource = func() uint64 {
		h.timestamp++
		return h.timestamp
	}
	miner, err := node.NewMiner(h.chainState, h.blockStore, h.syncEngine, minerCfg)
	if err != nil {
		t.Fatalf("NewMiner: %v", err)
	}
	mined, err := miner.MineOne(context.Background(), nil)
	if err != nil {
		t.Fatalf("MineOne: %v", err)
	}
	blockBytes, err := h.blockStore.GetBlockByHash(mined.Hash)
	if err != nil {
		t.Fatalf("GetBlockByHash: %v", err)
	}
	return blockBytes
}

func testHarnessBlockAtHeight(t *testing.T, h *testHarness, height uint64) ([32]byte, []byte) {
	t.Helper()

	hash, ok, err := h.blockStore.CanonicalHash(height)
	if err != nil || !ok {
		t.Fatalf("CanonicalHash(%d): ok=%v err=%v", height, ok, err)
	}
	blockBytes, err := h.blockStore.GetBlockByHash(hash)
	if err != nil {
		t.Fatalf("GetBlockByHash(height %d): %v", height, err)
	}
	return hash, blockBytes
}

func blockWithHeaderTimestamp(t *testing.T, block []byte, timestamp uint64) []byte {
	t.Helper()
	const timestampOffset = 4 + 32 + 32
	if len(block) < consensus.BLOCK_HEADER_BYTES {
		t.Fatalf("block length=%d, want at least header length %d", len(block), consensus.BLOCK_HEADER_BYTES)
	}
	out := append([]byte(nil), block...)
	binary.LittleEndian.PutUint64(out[timestampOffset:timestampOffset+8], timestamp)
	return out
}

func requireP2PConsensusTxErrCode(t *testing.T, err error, want consensus.ErrorCode) {
	t.Helper()
	var txErr *consensus.TxError
	if !errors.As(err, &txErr) {
		t.Fatalf("err=%T %v, want consensus.TxError code %s", err, err, want)
	}
	if txErr.Code != want {
		t.Fatalf("err code=%s, want %s", txErr.Code, want)
	}
}

// registerRelayFrameProbe registers a peer whose connection a goroutine drains until cleanup closes the
// pipe or its 4-slot forwarding channel is full; at a full buffer the goroutine exits and the producing send fails on its write deadline.
func registerRelayFrameProbe(t *testing.T, svc *Service, addr string) (<-chan message, func()) {
	t.Helper()

	remotePeer := newPeerRuntimeTestPeer(t)
	remotePeer.service = svc
	remotePeer.state.Addr = addr
	local, remote := net.Pipe()
	remotePeer.conn = local
	closeBoth := func() {
		_ = local.Close()
		_ = remote.Close()
	}
	t.Cleanup(closeBoth)

	svc.peersMu.Lock()
	svc.peers[remotePeer.addr()] = remotePeer
	svc.peersMu.Unlock()

	frames := make(chan message, 4)
	go func() {
		for len(frames) < cap(frames) {
			frame, err := readFrame(remote, networkMagic(svc.cfg.PeerRuntimeConfig.Network), svc.cfg.PeerRuntimeConfig.MaxMessageSize)
			if err != nil {
				return
			}
			frames <- frame
		}
	}()
	return frames, closeBoth
}

func assertNoRelayFrame(t *testing.T, frames <-chan message, label string) {
	t.Helper()
	select {
	case frame := <-frames:
		t.Fatalf("unexpected relay frame for %s: command=%q", label, frame.Command)
	case <-time.After(100 * time.Millisecond):
		return
	}
}

func testPeerForService(svc *Service, userAgent string, bestHeight uint64) *peer {
	return &peer{
		service: svc,
		state: node.PeerState{
			RemoteVersion: testVersionPayload(
				node.DevnetGenesisChainID(),
				node.DevnetGenesisBlockHash(),
				userAgent,
				bestHeight,
			),
		},
		qualityScore:  50,
		qualityHeight: svc.cfg.SyncEngine.LocalTipHeight(),
	}
}

func assertRelayedBlockIsOrphan(t *testing.T, p *peer, blockBytes []byte, label string) {
	t.Helper()
	summary, err := p.processRelayedBlock(blockBytes)
	if err != nil {
		t.Fatalf("processRelayedBlock(%s): %v", label, err)
	}
	if summary != nil {
		t.Fatalf("expected nil summary for orphan %s", label)
	}
}

func assertOrphanPoolLen(t *testing.T, svc *Service, want int) {
	t.Helper()
	if got := svc.orphans.Len(); got != want {
		t.Fatalf("orphans.Len()=%d, want %d", got, want)
	}
}

func assertBlockInventoryKnown(t *testing.T, p *peer, hash [32]byte, label string) {
	t.Helper()
	missing, err := p.needsInventory(InventoryVector{Type: MSG_BLOCK, Hash: hash})
	if err != nil || missing {
		t.Fatalf("needsInventory(%s)=%v err=%v, want false,nil", label, missing, err)
	}
}

func assertHarnessTip(t *testing.T, h *testHarness, wantHeight uint64, wantHash [32]byte) {
	t.Helper()
	height, tipHash, ok, err := h.blockStore.Tip()
	if err != nil {
		t.Fatalf("tip: %v", err)
	}
	if !ok || height != wantHeight {
		t.Fatalf("height=%d ok=%v, want %d/true", height, ok, wantHeight)
	}
	if tipHash != wantHash {
		t.Fatalf("tip hash=%x, want %x", tipHash, wantHash)
	}
}

func registerRelayFrameSink(t *testing.T, svc *Service, addr string, frameCount int) func() []message {
	t.Helper()

	remotePeer := newPeerRuntimeTestPeer(t)
	remotePeer.service = svc
	remotePeer.state.Addr = addr
	local, remote := net.Pipe()
	remotePeer.conn = local
	t.Cleanup(func() {
		_ = local.Close()
		_ = remote.Close()
	})

	svc.peersMu.Lock()
	svc.peers[remotePeer.addr()] = remotePeer
	svc.peersMu.Unlock()

	frames := make(chan message, frameCount)
	errs := make(chan error, 1)
	go func() {
		for i := 0; i < frameCount; i++ {
			frame, readErr := readFrame(remote, networkMagic(svc.cfg.PeerRuntimeConfig.Network), svc.cfg.PeerRuntimeConfig.MaxMessageSize)
			if readErr != nil {
				errs <- readErr
				return
			}
			frames <- frame
		}
	}()

	return func() []message {
		t.Helper()
		out := make([]message, 0, frameCount)
		timeout := time.After(5 * time.Second)
		for len(out) < frameCount {
			select {
			case frame := <-frames:
				out = append(out, frame)
			case err := <-errs:
				t.Fatalf("readFrame(remote): %v", err)
			case <-timeout:
				t.Fatalf("timed out reading %d relay frames; got %d", frameCount, len(out))
			}
		}
		return out
	}
}

func assertInventoryFrameHashes(t *testing.T, frames []message, want []InventoryVector) {
	t.Helper()
	if len(frames) != len(want) {
		t.Fatalf("frames=%d, want %d", len(frames), len(want))
	}
	for i, frame := range frames {
		if frame.Command != messageInv {
			t.Fatalf("frame %d command=%q, want %q", i, frame.Command, messageInv)
		}
		items, err := decodeInventoryVectors(frame.Payload)
		if err != nil {
			t.Fatalf("decodeInventoryVectors(frame %d): %v", i, err)
		}
		if len(items) != 1 {
			t.Fatalf("frame %d inventory length=%d, want 1", i, len(items))
		}
		if items[0] != want[i] {
			t.Fatalf("frame %d inventory=%+v, want %+v", i, items[0], want[i])
		}
	}
}

func testVersionPayload(chainID, genesisHash [32]byte, userAgent string, bestHeight uint64) node.VersionPayloadV1 {
	return node.VersionPayloadV1{
		ProtocolVersion:   ProtocolVersion,
		TxRelay:           true,
		PrunedBelowHeight: 0,
		DaMempoolSize:     0,
		ChainID:           chainID,
		GenesisHash:       genesisHash,
		BestHeight:        bestHeight,
		UserAgent:         userAgent,
	}
}

func sendRemoteVersionOnly(conn net.Conn, cfg node.PeerRuntimeConfig, remoteVersion node.VersionPayloadV1) error {
	frame, err := readFrame(conn, networkMagic(cfg.Network), cfg.MaxMessageSize)
	if err != nil {
		return err
	}
	if frame.Command != messageVersion {
		return fmt.Errorf("unexpected message kind: %s", frame.Command)
	}
	payload, err := encodeVersionPayload(remoteVersion)
	if err != nil {
		return err
	}
	return writeFrame(conn, networkMagic(cfg.Network), message{Command: messageVersion, Payload: payload}, cfg.MaxMessageSize)
}

func completeRemoteHandshake(conn net.Conn, cfg node.PeerRuntimeConfig, remoteVersion node.VersionPayloadV1) error {
	if err := sendRemoteVersionOnly(conn, cfg, remoteVersion); err != nil {
		return err
	}
	frame, err := readFrame(conn, networkMagic(cfg.Network), cfg.MaxMessageSize)
	if err != nil {
		return err
	}
	if frame.Command != messageVerAck {
		return fmt.Errorf("unexpected message kind: %s", frame.Command)
	}
	return writeFrame(conn, networkMagic(cfg.Network), message{Command: messageVerAck}, cfg.MaxMessageSize)
}

func waitFor(t *testing.T, timeout time.Duration, predicate func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if predicate() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("condition not met within %s", timeout)
}

func waitForPeerQuotaLockRefs(t *testing.T, s *Service, quotaKey string, want int) {
	t.Helper()
	waitFor(t, time.Second, func() bool {
		s.peerQuotaLocksMu.Lock()
		defer s.peerQuotaLocksMu.Unlock()
		quotaLock := s.peerQuotaLocks[quotaKey]
		return quotaLock != nil && quotaLock.refs == want
	})
}

func TestRetainOrResolveOrphanClearsSeenForEvictedOrphan(t *testing.T) {
	source := newTestHarness(t, 3, "127.0.0.1:0", nil)
	sink := newTestHarness(t, 0, "127.0.0.1:0", nil)

	height1Hash, ok, err := source.blockStore.CanonicalHash(1)
	if err != nil || !ok {
		t.Fatalf("CanonicalHash(1): ok=%v err=%v", ok, err)
	}
	height2Hash, ok, err := source.blockStore.CanonicalHash(2)
	if err != nil || !ok {
		t.Fatalf("CanonicalHash(2): ok=%v err=%v", ok, err)
	}
	block1Bytes, err := source.blockStore.GetBlockByHash(height1Hash)
	if err != nil {
		t.Fatalf("GetBlockByHash(height1): %v", err)
	}
	block2Bytes, err := source.blockStore.GetBlockByHash(height2Hash)
	if err != nil {
		t.Fatalf("GetBlockByHash(height2): %v", err)
	}

	sink.service.orphans.limit = 1

	peer := &peer{service: sink.service}
	if _, err := peer.processRelayedBlock(block1Bytes); err != nil {
		t.Fatalf("processRelayedBlock(block1): %v", err)
	}
	if !sink.service.blockSeen.Has(height1Hash) {
		t.Fatalf("expected first orphan in blockSeen")
	}
	if _, err := peer.processRelayedBlock(block2Bytes); err != nil {
		t.Fatalf("processRelayedBlock(block2): %v", err)
	}
	if sink.service.orphans.Len() != 1 {
		t.Fatalf("orphans.Len()=%d, want 1", sink.service.orphans.Len())
	}
	if sink.service.blockSeen.Has(height1Hash) {
		t.Fatalf("expected evicted orphan hash to be removed from blockSeen")
	}
	if !sink.service.blockSeen.Has(height2Hash) {
		t.Fatalf("expected latest orphan hash to remain in blockSeen")
	}
}

// TestFaultAttributionSplitConsensusVsIO verifies that consensus-invalid blocks
// still result in a hard ban (100 points) after ApplyBlockWithReorg fault
// attribution is split between peer-invalid and local/runtime failures.
func TestFaultAttributionSplitConsensusVsIO(t *testing.T) {
	// Source has genesis+block1. Sink has genesis only.
	source := newTestHarness(t, 2, "127.0.0.1:0", nil)
	sink := newTestHarness(t, 1, "127.0.0.1:0", nil)

	height1Hash, ok, err := source.blockStore.CanonicalHash(1)
	if err != nil || !ok {
		t.Fatalf("CanonicalHash(1): ok=%v err=%v", ok, err)
	}
	block1Bytes, err := source.blockStore.GetBlockByHash(height1Hash)
	if err != nil {
		t.Fatalf("GetBlockByHash(height1): %v", err)
	}

	// Corrupt the merkle root (bytes 36..68 in the header) so consensus
	// validation fails.  Parent (genesis) exists in sink, so
	// ApplyBlockWithReorg is reached and should return a TxError.
	corrupted := append([]byte(nil), block1Bytes...)
	for i := 36; i < 68; i++ {
		corrupted[i] = 0xFF
	}

	peer := &peer{
		service: sink.service,
		state: node.PeerState{
			Addr:          "127.0.0.1:41001",
			RemoteVersion: testVersionPayload(node.DevnetGenesisChainID(), node.DevnetGenesisBlockHash(), "remote", 2),
		},
	}

	_, applyErr := peer.processRelayedBlock(corrupted)
	if applyErr == nil {
		t.Fatalf("expected error for corrupted block")
	}
	// The error should be a consensus TxError (hard ban path).
	var txErr *consensus.TxError
	if !errors.As(applyErr, &txErr) {
		t.Fatalf("expected TxError, got %T: %v", applyErr, applyErr)
	}
	if state := peer.snapshotState(); state.BanScore < 100 {
		t.Fatalf("ban_score=%d, want >= 100 for consensus error", state.BanScore)
	}
}

func TestRelayedCandidateWithCorruptStoredAncestorIsPeerNeutral(t *testing.T) {
	// An honest relay with a corrupt local parent must stay peer-neutral.
	source := newTestHarness(t, 3, "127.0.0.1:0", nil)
	sink := newTestHarness(t, 1, "127.0.0.1:0", nil)
	b1Hash, _ := testHarnessBlockAtHeight(t, source, 1)
	_, b2Bytes := testHarnessBlockAtHeight(t, source, 2)
	b2Parsed, b2Hash, err := parseRelayedBlock(b2Bytes)
	if err != nil || b2Parsed == nil {
		t.Fatalf("parseRelayedBlock(B2): parsed=%v err=%v", b2Parsed, err)
	}

	storePath := filepath.Join(node.BlockStorePath(sink.dataDir), "blocks", hex.EncodeToString(b1Hash[:])+".bin")
	if err := os.WriteFile(storePath, []byte("corrupt stored parent"), 0o600); err != nil {
		t.Fatalf("WriteFile(corrupt parent): %v", err)
	}
	peer := testPeerForService(sink.service, "remote", 2)
	beforeHeight, beforeTip, beforeOK, err := sink.blockStore.Tip()
	if err != nil || !beforeOK {
		t.Fatalf("sink tip before: height=%d hash=%x ok=%v err=%v", beforeHeight, beforeTip, beforeOK, err)
	}

	summary, err := peer.processRelayedBlock(b2Bytes)
	if err == nil || summary != nil {
		t.Fatalf("processRelayedBlock(corrupt stored parent): summary=%v err=%v", summary, err)
	}
	var txErr *consensus.TxError
	if errors.As(err, &txErr) {
		t.Fatalf("local stored corruption leaked consensus error: %v", err)
	}
	if state := peer.snapshotState(); state.BanScore != 0 || state.LastError == "" {
		t.Fatalf("peer state=%+v, want peer-neutral local diagnostic", state)
	}
	if sink.service.blockSeen.Has(b2Hash) {
		t.Fatal("locally failed relayed candidate must not be marked seen")
	}
	afterHeight, afterTip, afterOK, err := sink.blockStore.Tip()
	if err != nil || afterOK != beforeOK || afterHeight != beforeHeight || afterTip != beforeTip {
		t.Fatalf("sink tip after: height=%d hash=%x ok=%v err=%v", afterHeight, afterTip, afterOK, err)
	}
}

func TestRelayedHeavierCandidateWithCorruptStoredChainWorkHeaderIsPeerNeutral(t *testing.T) {
	// The source's B2 is an honest two-block branch above the genesis common
	// ancestor. Sink stores the valid B1 body/header as a side ancestor so the
	// P2P relay reaches fork-choice, where the corrupted canonical genesis
	// HEADER (not its full block body) is consumed by ChainWork.
	source := newTestHarness(t, 3, "127.0.0.1:0", nil)
	sink := newTestHarness(t, 1, "127.0.0.1:0", nil)
	b1Hash, b1Bytes := testHarnessBlockAtHeight(t, source, 1)
	_, b2Bytes := testHarnessBlockAtHeight(t, source, 2)
	_, b2Hash, err := parseRelayedBlock(b2Bytes)
	if err != nil {
		t.Fatalf("parseRelayedBlock(B2): %v", err)
	}
	candidateWork, err := source.blockStore.ChainWork(b2Hash)
	if err != nil {
		t.Fatalf("source ChainWork(B2): %v", err)
	}
	genesisWork, err := source.blockStore.ChainWork(node.DevnetGenesisBlockHash())
	if err != nil || candidateWork.Cmp(genesisWork) <= 0 {
		t.Fatalf("honest candidate work=%v genesis work=%v err=%v, want heavier branch", candidateWork, genesisWork, err)
	}
	b1Header, err := source.blockStore.GetHeaderByHash(b1Hash)
	if err != nil {
		t.Fatalf("GetHeaderByHash(B1): %v", err)
	}
	if err := sink.blockStore.StoreBlock(b1Hash, b1Header, b1Bytes); err != nil {
		t.Fatalf("StoreBlock(side B1): %v", err)
	}

	genesisHash := node.DevnetGenesisBlockHash()
	storedGenesis, err := sink.blockStore.GetBlockByHash(genesisHash)
	if err != nil {
		t.Fatalf("GetBlockByHash(genesis): %v", err)
	}
	parsedGenesis, err := consensus.ParseBlockBytes(storedGenesis)
	if err != nil {
		t.Fatalf("ParseBlockBytes(stored genesis): %v", err)
	}
	if bodyHash, err := consensus.BlockHash(parsedGenesis.HeaderBytes); err != nil || bodyHash != genesisHash {
		t.Fatalf("stored genesis body identity=(%x,%v), want %x,nil", bodyHash, err, genesisHash)
	}
	headerPath := filepath.Join(node.BlockStorePath(sink.dataDir), "headers", hex.EncodeToString(genesisHash[:])+".bin")
	if err := os.WriteFile(headerPath, b1Header, 0o600); err != nil {
		t.Fatalf("WriteFile(substituted canonical header): %v", err)
	}

	peer := testPeerForService(sink.service, "remote", 2)
	beforeHeight, beforeTip, beforeOK, err := sink.blockStore.Tip()
	if err != nil || !beforeOK {
		t.Fatalf("sink tip before: height=%d hash=%x ok=%v err=%v", beforeHeight, beforeTip, beforeOK, err)
	}
	summary, err := peer.processRelayedBlock(b2Bytes)
	if err == nil || summary != nil || !strings.Contains(err.Error(), "stored header") {
		t.Fatalf("processRelayedBlock(corrupt ChainWork header): summary=%v err=%v", summary, err)
	}
	var txErr *consensus.TxError
	if errors.As(err, &txErr) {
		t.Fatalf("local ChainWork header corruption leaked consensus.TxError: %v", err)
	}
	if state := peer.snapshotState(); state.BanScore != 0 || state.LastError == "" {
		t.Fatalf("peer state=%+v, want peer-neutral local diagnostic", state)
	}
	if sink.service.blockSeen.Has(b2Hash) {
		t.Fatal("locally failed relayed candidate must not be marked seen")
	}
	afterHeight, afterTip, afterOK, err := sink.blockStore.Tip()
	if err != nil || afterOK != beforeOK || afterHeight != beforeHeight || afterTip != beforeTip {
		t.Fatalf("sink tip after: height=%d hash=%x ok=%v err=%v", afterHeight, afterTip, afterOK, err)
	}
}

func TestFaultAttributionSplitLocalApplyErrorDoesNotHardBan(t *testing.T) {
	// Source has genesis+block1. Sink has genesis only, but we replace the
	// sync engine with an uninitialized zero-value to force a local/runtime
	// ApplyBlockWithReorg failure after parent discovery succeeds.
	source := newTestHarness(t, 2, "127.0.0.1:0", nil)
	sink := newTestHarness(t, 1, "127.0.0.1:0", nil)

	height1Hash, ok, err := source.blockStore.CanonicalHash(1)
	if err != nil || !ok {
		t.Fatalf("CanonicalHash(1): ok=%v err=%v", ok, err)
	}
	block1Bytes, err := source.blockStore.GetBlockByHash(height1Hash)
	if err != nil {
		t.Fatalf("GetBlockByHash(height1): %v", err)
	}

	sink.service.cfg.SyncEngine = &node.SyncEngine{}

	peer := &peer{
		service: sink.service,
		state: node.PeerState{
			Addr:          "127.0.0.1:41002",
			RemoteVersion: testVersionPayload(node.DevnetGenesisChainID(), node.DevnetGenesisBlockHash(), "remote", 2),
		},
	}

	_, applyErr := peer.processRelayedBlock(block1Bytes)
	if applyErr == nil {
		t.Fatalf("expected local/runtime error")
	}
	if state := peer.snapshotState(); state.BanScore != 0 {
		t.Fatalf("ban_score=%d, want 0 for local/runtime error", state.BanScore)
	}
	if state := peer.snapshotState(); state.LastError == "" {
		t.Fatalf("expected local/runtime error to be recorded in LastError")
	}
}

func TestIsConsensusApplyBlockError(t *testing.T) {
	if isConsensusApplyBlockError(nil) {
		t.Fatalf("nil error must not be treated as consensus error")
	}
	if isConsensusApplyBlockError(errors.New("local runtime failure")) {
		t.Fatalf("plain runtime error must not be treated as consensus error")
	}
	if !isConsensusApplyBlockError(&consensus.TxError{Code: consensus.TX_ERR_PARSE, Msg: "bad block"}) {
		t.Fatalf("consensus TxError must be treated as consensus error")
	}
}

// B1 parity matrix rows 14-16: the Go behavioral reference for block presence.
// Absence is only reported when a healthy lookup proves it; a local store fault
// is an error, never absence. Rust mirror: `has_block_local_store_rows`.
func TestServiceHasBlockLocalStoreRows(t *testing.T) {
	h := newTestHarness(t, 1, "127.0.0.1:0", nil)
	tip, _, ok, err := h.blockStore.Tip()
	if err != nil || !ok {
		t.Fatalf("tip = %d ok=%v err=%v", tip, ok, err)
	}
	_, tipHash, _, err := h.blockStore.Tip()
	if err != nil {
		t.Fatalf("tip hash: %v", err)
	}

	// Row 14: readable header -> present.
	if have, err := h.service.hasBlock(tipHash); err != nil || !have {
		t.Fatalf("readable header: have=%v err=%v, want true/nil", have, err)
	}
	// Row 15: healthy missing header -> absent, NOT an error.
	if have, err := h.service.hasBlock([32]byte{0xab}); err != nil || have {
		t.Fatalf("missing header: have=%v err=%v, want false/nil", have, err)
	}
	// Row 16: the header path exists but cannot be read -> error, not absence.
	var unreadable [32]byte
	unreadable[0] = 0x5a
	leaf := filepath.Join(node.BlockStorePath(h.dataDir), "headers", hex.EncodeToString(unreadable[:])+".bin")
	if err := os.Mkdir(leaf, 0o700); err != nil {
		t.Fatalf("header leaf as directory: %v", err)
	}
	have, err := h.service.hasBlock(unreadable)
	if err == nil {
		t.Fatalf("a failed header read must not read as absence (have=%v)", have)
	}
	if os.IsNotExist(err) {
		t.Fatalf("read failure must not be classified as NotFound: %v", err)
	}
}

// lockedBuffer is an io.Writer safe for the engine's concurrent diagnostic writes.
type lockedBuffer struct {
	sync.Mutex
	strings.Builder
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.Lock()
	defer b.Unlock()
	return b.Builder.Write(p)
}

func (b *lockedBuffer) String() string { b.Lock(); defer b.Unlock(); return b.Builder.String() }

// requireFirstClaimant observes through a real reorganization that the detached-reorg hook is service's: with service
// CLOSED and a later Service bound, the commit is not retained and the diagnostics carry the closed refusal.
func requireFirstClaimant(t *testing.T, sink *testHarness, cfg ServiceConfig, service *Service) {
	t.Helper()
	diag := &lockedBuffer{}
	cfg.SyncEngine.SetStderr(diag)
	later := newBoundService(t, freePeerManager(cfg))
	require(t, cfg.SyncEngine.DATTLBindingService() == node.DATTLMutationService(later) && service.Close() == nil, "later binding and close of the first claimant")
	retained := detachedReorgHookRetains(t, newTestHarness(t, 1, "127.0.0.1:0", nil), sink)
	require(t, !retained && strings.Contains(diag.String(), errServiceClosed.Error()), "retained=%v diagnostics=%q: the hook is not the closed first claimant's", retained, diag.String())
}

func TestTxRequestWireQualification(t *testing.T) {
	session := func(local uint32, localRelay bool, complete bool, remote uint32, remoteRelay bool) txRelaySession {
		return newTxRelaySession(node.VersionPayloadV1{ProtocolVersion: local, TxRelay: localRelay},
			node.PeerState{HandshakeComplete: complete, RemoteVersion: node.VersionPayloadV1{ProtocolVersion: remote, TxRelay: remoteRelay}})
	}
	for _, tc := range []struct {
		local, remote uint32
		complete      bool
		qualified     bool
	}{
		{3, 3, true, true},
		{3, 4, true, true},
		{3, 2, true, false},
		{3, 5, true, false},
		{1, 1, true, false},
		{1, 2, true, false},
		{4, 3, true, false},
		{4, 4, true, false},
		{3, 3, false, false},
		{3, 4, false, false},
	} {
		for _, flags := range [][2]bool{{false, false}, {false, true}, {true, false}, {true, true}} {
			got := session(tc.local, flags[0], tc.complete, tc.remote, flags[1])
			want := txRelaySession{qualified: tc.qualified, enabled: tc.qualified && flags[0] && flags[1]}
			if got.qualified != want.qualified || got.enabled != want.enabled || got.lastGetTxID != 0 {
				t.Fatalf("local=%d remote=%d complete=%v flags=%v: got %+v", tc.local, tc.remote, tc.complete, flags, got)
			}
		}
	}

	cfg := node.DefaultPeerRuntimeConfig("devnet", 8)
	cfg.HandshakeTimeout = 10 * time.Second
	handshake := func(local, remote node.VersionPayloadV1, chainID [32]byte) (node.PeerState, error) {
		localConn, remoteConn := net.Pipe()
		defer localConn.Close()
		defer remoteConn.Close()
		go func() { _ = completeRemoteHandshake(remoteConn, cfg, remote) }()
		return performHandshake(context.Background(), localConn, cfg, local, chainID, local.GenesisHash)
	}
	for _, tc := range []struct {
		remote      uint32
		remoteRelay bool
		qualified   bool
		enabled     bool
	}{{3, true, true, true}, {4, true, true, true}, {4, false, true, false}} {
		local := testVersionPayload(node.DevnetGenesisChainID(), node.DevnetGenesisBlockHash(), "local", 0)
		local.ProtocolVersion = 3
		remote := local
		remote.ProtocolVersion, remote.TxRelay = tc.remote, tc.remoteRelay
		state, err := handshake(local, remote, local.ChainID)
		if err != nil {
			t.Fatalf("remote %d handshake: %v", tc.remote, err)
		}
		got := newTxRelaySession(local, state)
		if got.qualified != tc.qualified || got.enabled != tc.enabled {
			t.Fatalf("remote %d relay %v: got %+v", tc.remote, tc.remoteRelay, got)
		}
	}
	local := testVersionPayload(node.DevnetGenesisChainID(), node.DevnetGenesisBlockHash(), "local", 0)
	local.ProtocolVersion = 3
	var otherChain [32]byte
	otherChain[0] = 0x42
	remote := local
	remote.ChainID = otherChain
	state, err := handshake(local, remote, local.ChainID)
	if got := newTxRelaySession(local, state); err == nil || state.LastError != "chain_id mismatch" || got.qualified || got.enabled {
		t.Fatalf("failed handshake: err=%v last_error=%q session=%+v", err, state.LastError, got)
	}

	preLocal, preRemote := net.Pipe()
	defer preLocal.Close()
	defer preRemote.Close()
	go func() {
		_, _ = readFrame(preRemote, networkMagic(cfg.Network), cfg.MaxMessageSize)
		_, _ = preRemote.Write(append(transportBuildHeader("devnet", "txreply", 10, nil, false), make([]byte, 10)...))
	}()
	_, err = performHandshake(context.Background(), preLocal, cfg, local, local.ChainID, local.GenesisHash)
	var preCap commandPayloadCapError
	if !errors.As(err, &preCap) || preCap.command != "txreply" {
		t.Fatalf("pre-handshake txreply: err=%v", err)
	}

	chainID, genesis := node.DevnetGenesisChainID(), node.DevnetGenesisBlockHash()
	payload := append(append(append([]byte{3, 0, 0, 0, 2}, make([]byte, 12)...), chainID[:]...), genesis[:]...)
	payload = append(payload, make([]byte, 8)...)
	decoded, err := decodeVersionPayload(payload)
	if err != nil || len(payload) != 89 || decoded.TxRelay {
		t.Fatalf("tx_relay byte 2: decoded=%+v err=%v", decoded, err)
	}
	got := newTxRelaySession(node.VersionPayloadV1{ProtocolVersion: 3, TxRelay: true}, node.PeerState{HandshakeComplete: true, RemoteVersion: decoded})
	if !got.qualified || got.enabled {
		t.Fatalf("tx_relay byte 2 session: %+v", got)
	}

	advertised, err := newPeerRuntimeTestPeer(t).service.localVersion()
	if err != nil || advertised.ProtocolVersion != 1 || !advertised.TxRelay {
		t.Fatalf("advertised version=%+v err=%v, want protocol_version 1 with tx_relay", advertised, err)
	}
	for _, remote := range []uint32{1, 2, 3, 4} {
		if got := newTxRelaySession(advertised, node.PeerState{HandshakeComplete: true, RemoteVersion: node.VersionPayloadV1{ProtocolVersion: remote, TxRelay: true}}); got.qualified || got.enabled {
			t.Fatalf("advertised version qualified against remote %d: %+v", remote, got)
		}
	}

	installed, reassigned, registered, currentAssigns, sentAssigns := false, false, false, 0, 0
	ast.Inspect(p2pFunction(t, "service_peer_lifecycle.go", "handleConn").Body, func(n ast.Node) bool {
		if as, ok := n.(*ast.AssignStmt); ok && len(as.Lhs) == 1 && types.ExprString(as.Lhs[0]) == "current" {
			currentAssigns++
			ast.Inspect(as.Rhs[0], func(m ast.Node) bool {
				if kv, ok := m.(*ast.KeyValueExpr); ok && types.ExprString(kv.Key) == "txRelay" && types.ExprString(kv.Value) == "newTxRelaySession(localVersion, state)" {
					installed = true
				}
				return true
			})
		}
		if call, ok := n.(*ast.CallExpr); ok && types.ExprString(call.Fun) == "s.registerPeer" && len(call.Args) == 1 && types.ExprString(call.Args[0]) == "current" {
			registered = true
		}
		if as, ok := n.(*ast.AssignStmt); ok {
			for _, lhs := range as.Lhs {
				name := types.ExprString(lhs)
				reassigned = reassigned || strings.Contains(name, "txRelay")
				for _, sent := range []string{"localVersion", "state"} {
					if name == sent || strings.HasPrefix(name, sent+".") {
						sentAssigns++
					}
				}
			}
		}
		return true
	})
	if !installed || reassigned || !registered || currentAssigns != 1 || sentAssigns != 2 {
		t.Fatal("handleConn's peer literal does not derive txRelay from the sent local version and the handshake state")
	}
}
