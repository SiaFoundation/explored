package api_test

import (
	"context"
	"math"
	"net"
	"net/http"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"go.sia.tech/core/consensus"
	"go.sia.tech/core/types"
	"go.sia.tech/coreutils"
	"go.sia.tech/coreutils/chain"
	"go.sia.tech/coreutils/syncer"
	ctestutil "go.sia.tech/coreutils/testutil"
	"go.sia.tech/explored/api"
	"go.sia.tech/explored/build"
	"go.sia.tech/explored/config"
	"go.sia.tech/explored/exchangerates"
	"go.sia.tech/explored/explorer"
	"go.sia.tech/explored/internal/testutil"
	"go.sia.tech/explored/persist/sqlite"
	"go.uber.org/zap/zaptest"
)

const testPassword = "password"

// checkFC checks the retrieved file contract with the source file contract in
// addition to checking the resolved and valid fields.
func checkFC(t *testing.T, revision, resolved, valid bool, expected types.FileContract, got explorer.ExtendedFileContract) {
	t.Helper()

	testutil.Equal(t, "resolved state", resolved, got.Resolved)
	testutil.Equal(t, "valid state", valid, got.Valid)

	testutil.Equal(t, "filesize", expected.Filesize, got.Filesize)
	testutil.Equal(t, "file merkle root", expected.FileMerkleRoot, got.FileMerkleRoot)
	testutil.Equal(t, "window start", expected.WindowStart, got.WindowStart)
	testutil.Equal(t, "window end", expected.WindowEnd, got.WindowEnd)
	if !revision {
		testutil.Equal(t, "payout", expected.Payout, got.Payout)
	}
	testutil.Equal(t, "unlock hash", expected.UnlockHash, got.UnlockHash)
	testutil.Equal(t, "revision number", expected.RevisionNumber, got.RevisionNumber)
	testutil.Equal(t, "valid proof outputs", len(expected.ValidProofOutputs), len(got.ValidProofOutputs))
	for i := range expected.ValidProofOutputs {
		testutil.Equal(t, "valid proof output address", expected.ValidProofOutputs[i].Address, got.ValidProofOutputs[i].Address)
		testutil.Equal(t, "valid proof output value", expected.ValidProofOutputs[i].Value, got.ValidProofOutputs[i].Value)
	}
	testutil.Equal(t, "missed proof outputs", len(expected.MissedProofOutputs), len(got.MissedProofOutputs))
	for i := range expected.MissedProofOutputs {
		testutil.Equal(t, "missed proof output address", expected.MissedProofOutputs[i].Address, got.MissedProofOutputs[i].Address)
		testutil.Equal(t, "missed proof output value", expected.MissedProofOutputs[i].Value, got.MissedProofOutputs[i].Value)
	}
}

func newExplorer(t *testing.T, network *consensus.Network, genesisBlock types.Block, scanCfg config.Scanner) (*explorer.Explorer, *chain.Manager, error) {
	log := zaptest.NewLogger(t)
	dir := t.TempDir()

	db, err := sqlite.OpenDatabase(filepath.Join(dir, "explored.sqlite3"), log.Named("sqlite3"))
	if err != nil {
		t.Fatal(err)
	}

	bdb, err := coreutils.OpenBoltChainDB(filepath.Join(dir, "consensus.db"))
	if err != nil {
		t.Fatal(err)
	}

	store, err := chain.NewDBStore(bdb, network, genesisBlock, chain.NewZapMigrationLogger(log.Named("chaindb")))
	if err != nil {
		t.Fatal(err)
	}

	cm := chain.NewManager(store)

	e, err := explorer.NewExplorer(cm, db, config.Index{
		BatchSize: 1000,
	}, scanCfg, log)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		e.Shutdown(ctx)

		db.Close()
		bdb.Close()
	})

	return e, cm, nil
}

func newServer(t *testing.T, cm *chain.Manager, e *explorer.Explorer, listenAddr string) (*http.Server, error) {
	ctx, cancel := context.WithCancel(context.Background())
	ex := exchangerates.NewKraken(map[string]string{
		exchangerates.CurrencyUSD: exchangerates.KrakenPairSiacoinUSD}, time.Second)
	go ex.Start(ctx)

	api := api.NewServer(e, cm, &syncer.Syncer{}, ex, testPassword)
	server := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/api") {
				r.URL.Path = strings.TrimPrefix(r.URL.Path, "/api")
				api.ServeHTTP(w, r)
				return
			}
			http.NotFound(w, r)
		}),
		ReadTimeout: 15 * time.Second,
	}

	httpListener, err := net.Listen("tcp", listenAddr)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		server.Close()
		httpListener.Close()
		cancel()
	})
	go func() {
		server.Serve(httpListener)
	}()

	return server, nil
}

func TestAPI(t *testing.T) {
	const netAddr1 = "127.0.0.1:1234"
	pk1 := types.GeneratePrivateKey()
	addr1 := types.StandardUnlockHash(pk1.PublicKey())

	pk2 := types.GeneratePrivateKey()
	addr2 := types.StandardUnlockHash(pk2.PublicKey())

	renterPrivateKey := types.GeneratePrivateKey()
	renterPublicKey := renterPrivateKey.PublicKey()

	hostPrivateKey := types.GeneratePrivateKey()
	hostPublicKey := hostPrivateKey.PublicKey()

	contractFilesize := uint64(10)

	network, genesisBlock := ctestutil.Network()
	genesisBlock.Transactions[0].SiacoinOutputs[0].Address = addr1
	genesisBlock.Transactions[0].SiafundOutputs[0].Address = addr1
	giftSC := genesisBlock.Transactions[0].SiacoinOutputs[0].Value
	giftSF := genesisBlock.Transactions[0].SiafundOutputs[0].Value

	scanCfg := config.Scanner{
		NumThreads:          100,
		ScanTimeout:         30 * time.Second,
		ScanFrequency:       100 * time.Millisecond,
		ScanInterval:        3 * time.Hour,
		MinLastAnnouncement: 90 * 24 * time.Hour,
	}
	e, cm, err := newExplorer(t, network, genesisBlock, scanCfg)
	if err != nil {
		t.Fatal(err)
	}

	listenAddr := "127.0.0.1:9999"
	_, err = newServer(t, cm, e, listenAddr)
	if err != nil {
		t.Fatal(err)
	}

	scOutputID := genesisBlock.Transactions[0].SiacoinOutputID(0)
	sfOutputID := genesisBlock.Transactions[0].SiafundOutputID(0)
	unlockConditions := types.StandardUnlockConditions(pk1.PublicKey())

	windowStart := cm.Tip().Height + 10
	windowEnd := windowStart + 10
	fc := testutil.PrepareContractFormation(renterPublicKey, hostPublicKey, types.Siacoins(1), types.Siacoins(1), windowStart, windowEnd, types.VoidAddress)
	txn1 := types.Transaction{
		SiacoinInputs: []types.SiacoinInput{{
			ParentID:         scOutputID,
			UnlockConditions: unlockConditions,
		}},
		SiacoinOutputs: []types.SiacoinOutput{{
			Address: addr1,
			Value:   giftSC.Sub(fc.Payout),
		}},
		FileContracts: []types.FileContract{fc},
	}
	testutil.SignTransactionWithContracts(cm.TipState(), pk1, renterPrivateKey, hostPrivateKey, &txn1)

	b1 := testutil.MineBlock(cm.TipState(), []types.Transaction{txn1}, types.VoidAddress)
	if err := cm.AddBlocks([]types.Block{b1}); err != nil {
		t.Fatal(err)
	}

	txn2 := types.Transaction{
		SiafundInputs: []types.SiafundInput{{
			ParentID:         sfOutputID,
			UnlockConditions: unlockConditions,
		}},
		SiafundOutputs: []types.SiafundOutput{
			{
				Address: addr2,
				Value:   giftSF - 1,
			},
			{
				Address: addr1,
				Value:   1,
			},
		},
		ArbitraryData: [][]byte{
			testutil.CreateAnnouncement(pk1, netAddr1),
		},
	}
	testutil.SignTransaction(cm.TipState(), pk1, &txn2)

	fcID := txn1.FileContractID(0)
	uc := types.UnlockConditions{
		PublicKeys: []types.UnlockKey{
			renterPublicKey.UnlockKey(),
			hostPublicKey.UnlockKey(),
		},
		SignaturesRequired: 2,
	}
	revFC := fc
	revFC.RevisionNumber++
	reviseTxn := types.Transaction{
		FileContractRevisions: []types.FileContractRevision{{
			ParentID:         fcID,
			UnlockConditions: uc,
			FileContract:     revFC,
		}},
	}
	testutil.SignTransactionWithContracts(cm.TipState(), pk1, renterPrivateKey, hostPrivateKey, &reviseTxn)

	b2 := testutil.MineBlock(cm.TipState(), []types.Transaction{txn2, reviseTxn}, types.VoidAddress)
	if err := cm.AddBlocks([]types.Block{b2}); err != nil {
		t.Fatal(err)
	}

	// Unconfirmed transaction relevant to addr1
	txn3 := types.Transaction{
		SiacoinInputs: []types.SiacoinInput{{
			ParentID:         txn1.SiacoinOutputID(0),
			UnlockConditions: unlockConditions,
		}},
		SiacoinOutputs: []types.SiacoinOutput{{
			Address: types.VoidAddress,
			Value:   txn1.SiacoinOutputs[0].Value,
		}},
	}
	testutil.SignTransaction(cm.TipState(), pk1, &txn3)

	// Other unconfirmed transaction
	txn4 := types.Transaction{}
	if _, err := cm.AddPoolTransactions([]types.Transaction{txn3, txn4}); err != nil {
		t.Fatal(err)
	}

	// Ensure explorer has time to add blocks
	time.Sleep(2 * time.Second)

	client := api.NewClient("http://"+listenAddr+"/api", testPassword)
	badAuthClient := api.NewClient("http://"+listenAddr+"/api", "")

	subtests := []struct {
		name string
		test func(t *testing.T)
	}{
		{"State", func(t *testing.T) {
			resp, err := client.State()
			if err != nil {
				t.Fatal(err)
			}
			testutil.Equal(t, "Version", build.Version(), resp.Version)
			testutil.Equal(t, "Commit", build.Commit(), resp.Commit)
			testutil.Equal(t, "OS", runtime.GOOS, resp.OS)
			testutil.Equal(t, "BuildTime", build.Time().UTC(), resp.BuildTime.UTC())
		}},
		{"ConsensusTip", func(t *testing.T) {
			resp, err := client.ConsensusTip()
			if err != nil {
				t.Fatal(err)
			}
			testutil.Equal(t, "tip", cm.Tip(), resp)
		}},
		{"BestIndex", func(t *testing.T) {
			for i := uint64(0); i < cm.Tip().Height; i++ {
				resp, err := client.BestIndex(i)
				if err != nil {
					t.Fatal(err)
				}
				tip, err := e.BestTip(i)
				if err != nil {
					t.Fatal(err)
				}
				testutil.Equal(t, "tip", tip, resp)
			}
		}},
		{"ConsensusNetwork", func(t *testing.T) {
			resp, err := client.ConsensusNetwork()
			if err != nil {
				t.Fatal(err)
			}

			// fix because reflect.DeepEqual can't compare timestamps
			n := cm.TipState().Network
			n.HardforkOak.GenesisTimestamp = n.HardforkOak.GenesisTimestamp.UTC()
			resp.HardforkOak.GenesisTimestamp = resp.HardforkOak.GenesisTimestamp.UTC()

			testutil.Equal(t, "network", n, resp)
		}},
		{"ConsensusState", func(t *testing.T) {
			resp, err := client.ConsensusState()
			if err != nil {
				t.Fatal(err)
			}
			cs := cm.TipState()
			testutil.Equal(t, "index", cs.Index, resp.Index)

			// fix timestamps again
			for i := range cs.PrevTimestamps {
				cs.PrevTimestamps[i] = cs.PrevTimestamps[i].UTC()
			}
			for i := range resp.PrevTimestamps {
				resp.PrevTimestamps[i] = resp.PrevTimestamps[i].UTC()
			}

			testutil.Equal(t, "previous timestamps", cs.PrevTimestamps, resp.PrevTimestamps)
			testutil.Equal(t, "depth", cs.Depth, resp.Depth)
			testutil.Equal(t, "child target", cs.ChildTarget, resp.ChildTarget)
			testutil.Equal(t, "siafund tax revenue", cs.SiafundTaxRevenue, resp.SiafundTaxRevenue)
		}},
		{"Tip", func(t *testing.T) {
			resp, err := client.Tip()
			if err != nil {
				t.Fatal(err)
			}
			tip, err := e.Tip()
			if err != nil {
				t.Fatal(err)
			}
			testutil.Equal(t, "tip", tip, resp)
		}},
		{"BlockMetrics", func(t *testing.T) {
			resp, err := client.BlockMetrics()
			if err != nil {
				t.Fatal(err)
			}
			cs := cm.TipState()
			testutil.Equal(t, "index", cs.Index, resp.Index)
			testutil.Equal(t, "difficulty", cs.Difficulty, resp.Difficulty)
			testutil.Equal(t, "siafund tax revenue", cs.SiafundTaxRevenue, resp.SiafundTaxRevenue)
			testutil.Equal(t, "total hosts", 1, resp.TotalHosts)
			testutil.Equal(t, "active contracts", 1, resp.ActiveContracts)
			testutil.Equal(t, "failed contracts", 0, resp.FailedContracts)
			testutil.Equal(t, "failed contracts", 0, resp.SuccessfulContracts)
			testutil.Equal(t, "storage utilization", contractFilesize, resp.StorageUtilization)
			testutil.Equal(t, "contract revenue", types.ZeroCurrency, resp.ContractRevenue)
		}},
		{"BlockMetricsID", func(t *testing.T) {
			// block before revision and host announcement
			tip, err := e.BestTip(1)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := client.BlockMetricsID(tip.ID)
			if err != nil {
				t.Fatal(err)
			}
			cs := cm.TipState()
			testutil.Equal(t, "index", tip, resp.Index)
			testutil.Equal(t, "difficulty", cs.Difficulty, resp.Difficulty)
			testutil.Equal(t, "siafund tax revenue", cs.SiafundTaxRevenue, resp.SiafundTaxRevenue)
			testutil.Equal(t, "total hosts", 0, resp.TotalHosts)
			testutil.Equal(t, "active contracts", 1, resp.ActiveContracts)
			testutil.Equal(t, "failed contracts", 0, resp.FailedContracts)
			testutil.Equal(t, "failed contracts", 0, resp.SuccessfulContracts)
			testutil.Equal(t, "storage utilization", contractFilesize, resp.StorageUtilization)
			testutil.Equal(t, "contract revenue", types.ZeroCurrency, resp.ContractRevenue)
		}},
		{"DifficultyMetrics", func(t *testing.T) {
			resp, err := client.DifficultyMetrics(1, 3)
			if err != nil {
				t.Fatal(err)
			}
			difficulties := make([]consensus.Work, 2)
			blockTimes := make([]time.Duration, 2)
			drifts := make([]time.Duration, 2)
			for i, height := range []uint64{1, 2} {
				index, _ := cm.BestIndex(height)
				cs, _ := cm.State(index.ID)
				difficulties[i] = cs.Difficulty
				blockTimes[i] = cs.PrevTimestamps[0].Sub(cs.PrevTimestamps[1])
				drifts[i] = cs.PrevTimestamps[0].Sub(network.HardforkOak.GenesisTimestamp.Add(time.Duration(height) * network.BlockInterval))
			}
			testutil.Equal(t, "blocks per step", 1, resp.BlocksPerStep)
			testutil.Equal(t, "difficulties", difficulties, resp.Difficulties)
			testutil.Equal(t, "block times", blockTimes, resp.BlockTimes)
		}},
		{"DifficultyMetrics2BlocksPerStep", func(t *testing.T) {
			resp, err := client.DifficultyMetrics(0, 150*2)
			if err != nil {
				t.Fatal(err)
			}
			difficulties := make([]consensus.Work, 2)
			blockTimes := make([]time.Duration, 2)
			drifts := make([]time.Duration, 2)
			for i, height := range []uint64{0, 2} {
				index, _ := cm.BestIndex(height)
				cs, _ := cm.State(index.ID)
				difficulties[i] = cs.Difficulty
				if i > 0 {
					blockTimes[i] = cs.PrevTimestamps[0].Sub(cs.PrevTimestamps[2]) / 2
				}
				drifts[i] = cs.PrevTimestamps[0].Sub(network.HardforkOak.GenesisTimestamp.Add(time.Duration(height) * network.BlockInterval))
			}
			testutil.Equal(t, "blocks per step", 2, resp.BlocksPerStep)
			testutil.Equal(t, "difficulties", difficulties, resp.Difficulties)
			testutil.Equal(t, "block times", blockTimes, resp.BlockTimes)
			testutil.Equal(t, "drifts", drifts, resp.Drifts)
		}},
		{"Block", func(t *testing.T) {
			tip := cm.Tip()
			parentIndex, err := e.BestTip(tip.Height - 1)
			if err != nil {
				t.Fatal(err)
			}

			resp, err := client.Block(tip.ID)
			if err != nil {
				t.Fatal(err)
			}
			testutil.Equal(t, "height", tip.Height, resp.Height)
			testutil.Equal(t, "parent ID", parentIndex.ID, resp.ParentID)
			testutil.Equal(t, "nonce", b2.Nonce, resp.Nonce)
			testutil.Equal(t, "timestamp", b2.Timestamp.UTC(), resp.Timestamp.UTC())
			testutil.Equal(t, "miner payout address", b2.MinerPayouts[0].Address, resp.MinerPayouts[0].SiacoinOutput.Address)
			testutil.Equal(t, "miner payout value", b2.MinerPayouts[0].Value, resp.MinerPayouts[0].SiacoinOutput.Value)
			testutil.Equal(t, "miner payout source", explorer.SourceMinerPayout, resp.MinerPayouts[0].Source)
			testutil.Equal(t, "miner payout spent index", nil, resp.MinerPayouts[0].SpentIndex)

			testutil.Equal(t, "len(transactions)", len(b2.Transactions), len(resp.Transactions))
			for i := range b2.Transactions {
				testutil.CheckTransaction(t, b2.Transactions[i], resp.Transactions[i])
			}
		}},
		{"Transaction", func(t *testing.T) {
			resp, err := client.Transaction(txn1.ID())
			if err != nil {
				t.Fatal(err)
			}
			testutil.CheckTransaction(t, txn1, resp)
		}},
		{"Transactions", func(t *testing.T) {
			resp, err := client.Transactions([]types.TransactionID{txn2.ID()})
			if err != nil {
				t.Fatal(err)
			}
			testutil.CheckTransaction(t, txn2, resp[0])
		}},
		{"TransactionConfirmed", func(t *testing.T) {
			resp, err := client.Transaction(txn1.ID())
			if err != nil {
				t.Fatal(err)
			}
			testutil.Equal(t, "unconfirmed", false, resp.Unconfirmed)
		}},
		{"TransactionUnconfirmed", func(t *testing.T) {
			resp, err := client.Transaction(txn3.ID())
			if err != nil {
				t.Fatal(err)
			}
			testutil.Equal(t, "unconfirmed", true, resp.Unconfirmed)
			testutil.Equal(t, "id", txn3.ID(), resp.ID)
		}},
		{"TransactionChainIndices", func(t *testing.T) {
			resp, err := client.TransactionChainIndices(txn2.ID(), 0, 500)
			if err != nil {
				t.Fatal(err)
			}
			testutil.Equal(t, "len(chainIndices)", 1, len(resp))
			testutil.Equal(t, "chain index", cm.Tip(), resp[0])
		}},
		{"AddressSiacoinUTXOs", func(t *testing.T) {
			resp, err := client.AddressSiacoinUTXOs(addr1, 0, 500)
			if err != nil {
				t.Fatal(err)
			}
			testutil.Equal(t, "len(scos)", 1, len(resp))
			testutil.Equal(t, "output source", explorer.SourceTransaction, resp[0].Source)
			testutil.Equal(t, "output spent index", nil, resp[0].SpentIndex)
			testutil.Equal(t, "output address", txn1.SiacoinOutputs[0].Address, resp[0].SiacoinOutput.Address)
			testutil.Equal(t, "output value", txn1.SiacoinOutputs[0].Value, resp[0].SiacoinOutput.Value)
		}},
		{"AddressSiacoinUTXOs offset", func(t *testing.T) {
			resp, err := client.AddressSiacoinUTXOs(addr1, 1, 500)
			if err != nil {
				t.Fatal(err)
			}
			testutil.Equal(t, "len(scos)", 0, len(resp))
		}},
		{"AddressSiacoinUTXOs limit", func(t *testing.T) {
			resp, err := client.AddressSiacoinUTXOs(addr1, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			testutil.Equal(t, "len(scos)", 0, len(resp))
		}},
		{"AddressSiafundUTXOs", func(t *testing.T) {
			resp, err := client.AddressSiafundUTXOs(addr1, 0, 500)
			if err != nil {
				t.Fatal(err)
			}
			testutil.Equal(t, "len(sfos)", 1, len(resp))
			testutil.Equal(t, "output spent index", nil, resp[0].SpentIndex)
			testutil.Equal(t, "output address", txn2.SiafundOutputs[1].Address, resp[0].SiafundOutput.Address)
			testutil.Equal(t, "output value", txn2.SiafundOutputs[1].Value, resp[0].SiafundOutput.Value)
		}},
		{"AddressBalance", func(t *testing.T) {
			resp, err := client.AddressBalance(addr1)
			if err != nil {
				t.Fatal(err)
			}
			testutil.Equal(t, "unspent siacoins", txn1.SiacoinOutputs[0].Value, resp.UnspentSiacoins)
			testutil.Equal(t, "immature siacoins", types.ZeroCurrency, resp.ImmatureSiacoins)
			testutil.Equal(t, "unspent siafunds", txn2.SiafundOutputs[1].Value, resp.UnspentSiafunds)
		}},
		{"AddressEvents", func(t *testing.T) {
			resp, err := client.AddressEvents(addr1, 0, 500)
			if err != nil {
				t.Fatal(err)
			}
			testutil.Equal(t, "events", 3, len(resp))

			ev0 := resp[0].Data.(explorer.EventV1Transaction)
			testutil.CheckTransaction(t, txn2, ev0.Transaction)

			ev1 := resp[1].Data.(explorer.EventV1Transaction)
			testutil.CheckTransaction(t, txn1, ev1.Transaction)

			ev2 := resp[2].Data.(explorer.EventV1Transaction)
			testutil.CheckTransaction(t, genesisBlock.Transactions[0], ev2.Transaction)
		}},
		{"Event", func(t *testing.T) {
			resp, err := client.Event(types.Hash256(txn2.ID()))
			if err != nil {
				t.Fatal(err)
			}

			ev := resp.Data.(explorer.EventV1Transaction)
			testutil.CheckTransaction(t, txn2, ev.Transaction)
		}},
		{"Event unconfirmed", func(t *testing.T) {
			resp, err := client.Event(types.Hash256(txn3.ID()))
			if err != nil {
				t.Fatal(err)
			}

			ev := resp.Data.(explorer.EventV1Transaction)
			ev.Transaction.SiacoinOutputs[0].Source = explorer.SourceTransaction
			testutil.CheckTransaction(t, txn3, ev.Transaction, true)
		}},
		{"Address event unconfirmed", func(t *testing.T) {
			resp, err := client.AddressUnconfirmedEvents(addr1)
			if err != nil {
				t.Fatal(err)
			}
			testutil.Equal(t, "events", 1, len(resp))

			ev := resp[0].Data.(explorer.EventV1Transaction)
			ev.Transaction.SiacoinOutputs[0].Source = explorer.SourceTransaction
			testutil.CheckTransaction(t, txn3, ev.Transaction, true)
		}},
		{"Contract", func(t *testing.T) {
			resp, err := client.Contract(txn1.FileContractID(0))
			if err != nil {
				t.Fatal(err)
			}
			checkFC(t, true, false, false, revFC, resp)
		}},
		{"Contracts", func(t *testing.T) {
			resp, err := client.Contracts([]types.FileContractID{txn1.FileContractID(0)})
			if err != nil {
				t.Fatal(err)
			}
			testutil.Equal(t, "len(contracts)", 1, len(resp))
			checkFC(t, true, false, false, revFC, resp[0])
		}},
		{"ContractsKey", func(t *testing.T) {
			resp, err := client.ContractsKey(renterPublicKey, 0, 100)
			if err != nil {
				t.Fatal(err)
			}
			testutil.Equal(t, "len(contracts)", 1, len(resp))
			checkFC(t, true, false, false, revFC, resp[0])
		}},
		{"Search siacoin", func(t *testing.T) {
			resp, err := client.Search(txn1.SiacoinOutputID(0).String())
			if err != nil {
				t.Fatal(err)
			}
			testutil.Equal(t, "search type", explorer.SearchTypeSiacoinElement, resp)
		}},
		{"Search siafund", func(t *testing.T) {
			resp, err := client.Search(txn2.SiafundOutputID(1).String())
			if err != nil {
				t.Fatal(err)
			}
			testutil.Equal(t, "search type", explorer.SearchTypeSiafundElement, resp)
		}},
		{"Search contract", func(t *testing.T) {
			resp, err := client.Search(txn1.FileContractID(0).String())
			if err != nil {
				t.Fatal(err)
			}
			testutil.Equal(t, "search type", explorer.SearchTypeContract, resp)
		}},
		{"Search contract prefixed", func(t *testing.T) {
			resp, err := client.Search("fcid:" + txn1.FileContractID(0).String())
			if err != nil {
				t.Fatal(err)
			}
			testutil.Equal(t, "search type", explorer.SearchTypeContract, resp)
		}},
		{"Search invalid", func(t *testing.T) {
			if _, err := client.Search(":"); err == nil || !strings.Contains(err.Error(), explorer.ErrSearchParse.Error()) {
				t.Fatal("unparsable search should have failed")
			}
			if _, err := client.Search("nbcbsfdhjf"); err == nil || !strings.Contains(err.Error(), explorer.ErrSearchParse.Error()) {
				t.Fatal("non hex search should have failed")
			}
		}},
		{"Search host", func(t *testing.T) {
			resp, err := client.Search(pk1.PublicKey().String())
			if err != nil {
				t.Fatal(err)
			}
			testutil.Equal(t, "search type", explorer.SearchTypeHost, resp)
		}},
		{"Search unconfirmed transaction", func(t *testing.T) {
			resp, err := client.Search(txn3.ID().String())
			if err != nil {
				t.Fatal(err)
			}
			testutil.Equal(t, "search type", explorer.SearchTypeTransaction, resp)
		}},
		{"Exchange rate", func(t *testing.T) {
			resp, err := client.ExchangeRate("USD")
			if err != nil {
				t.Fatal(err)
			}
			if resp <= 0 {
				t.Fatal("exchange rate should be positive")
			}
			t.Logf("Exchange rate: %f", resp)
		}},
		{"Search host by pubkey", func(t *testing.T) {
			pubkey := pk1.PublicKey()
			host, err := client.Host(pubkey)
			if err != nil {
				t.Fatal(err)
			}

			testutil.Equal(t, "pubkey", pubkey, host.PublicKey)
			testutil.Equal(t, "net address", netAddr1, host.NetAddress)
		}},
		{"Search host by net address", func(t *testing.T) {
			pubkey := pk1.PublicKey()
			hosts, err := client.HostsList(explorer.HostQuery{
				NetAddresses: []string{netAddr1},
			}, explorer.HostSortPublicKey, explorer.HostSortAsc, 0, math.MaxInt64)
			if err != nil {
				t.Fatal(err)
			}

			testutil.Equal(t, "len(hosts)", 1, len(hosts))

			host := hosts[0]
			testutil.Equal(t, "pubkey", pubkey, host.PublicKey)
			testutil.Equal(t, "net address", netAddr1, host.NetAddress)
		}},
		{"Manual scan", func(t *testing.T) {
			pubkey := pk1.PublicKey()
			scan, err := client.ScanHost(pubkey)
			if err != nil {
				t.Fatal(err)
			}

			testutil.Equal(t, "pubkey", pubkey, scan.PublicKey)
			testutil.Equal(t, "success", false, scan.Success)
			if scan.Error == nil {
				t.Fatal("got no error when scannning an invalid host")
			}
		}},
		{"Manual scan with invalid credential", func(t *testing.T) {
			pubkey := pk1.PublicKey()
			_, err := badAuthClient.ScanHost(pubkey)
			if err == nil || !strings.Contains(err.Error(), api.ErrBadCredentials.Error()) {
				t.Fatal("got wrong error when trying to use manual scan with bad auth", err)
			}
		}},
		{"Syncer connect with invalid credential", func(t *testing.T) {
			err := badAuthClient.SyncerConnect("127.0.0.0.1:65535")
			if err == nil || !strings.Contains(err.Error(), api.ErrBadCredentials.Error()) {
				t.Fatal("got no error when trying to use syncer connect with bad auth", err)
			}
		}},
	}

	for _, subtest := range subtests {
		t.Run(subtest.name, subtest.test)
	}
}

func TestDifficultyMetrics(t *testing.T) {
	network, genesisBlock := ctestutil.Network()
	pk := types.GeneratePrivateKey()
	addr := types.StandardUnlockHash(pk.PublicKey())
	genesisBlock.Transactions[0].SiacoinOutputs[0].Address = addr

	scanCfg := config.Scanner{
		NumThreads:          100,
		ScanTimeout:         30 * time.Second,
		ScanFrequency:       100 * time.Millisecond,
		ScanInterval:        3 * time.Hour,
		MinLastAnnouncement: 90 * 24 * time.Hour,
	}
	e, cm, err := newExplorer(t, network, genesisBlock, scanCfg)
	if err != nil {
		t.Fatal(err)
	}

	listenAddr := "127.0.0.1:9998"
	_, err = newServer(t, cm, e, listenAddr)
	if err != nil {
		t.Fatal(err)
	}

	// Mine 450 blocks to ensure we have enough data for our test range (150-450)
	for range 450 {
		cs := cm.TipState()
		b := types.Block{
			ParentID:     cs.Index.ID,
			Timestamp:    genesisBlock.Timestamp.Add(time.Duration(cs.Index.Height+1) * network.BlockInterval),
			MinerPayouts: []types.SiacoinOutput{{Value: cs.BlockReward()}},
		}
		if height := cs.Index.Height + 1; height >= network.HardforkV2.AllowHeight {
			b.V2 = &types.V2BlockData{
				Height:     height,
				Commitment: cs.Commitment(b.MinerPayouts[0].Address, nil, nil),
			}
		}
		if !coreutils.FindBlockNonce(cs, &b, time.Second) {
			panic("failed to mine test block quickly enough")
		}
		if err := cm.AddBlocks([]types.Block{b}); err != nil {
			t.Fatal(err)
		}
	}
	for {
		tip, _ := e.Tip()
		if tip.Height == 450 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}

	client := api.NewClient("http://"+listenAddr+"/api", testPassword)

	const (
		startHeight = 150
		endHeight   = 450
	)

	resp, err := client.DifficultyMetrics(startHeight, endHeight)
	if err != nil {
		t.Fatal(err)
	}

	testutil.Equal(t, "blocks per step", 2, resp.BlocksPerStep)
	testutil.Equal(t, "difficulties length", 150, len(resp.Difficulties))
	testutil.Equal(t, "block times length", 150, len(resp.BlockTimes))
	testutil.Equal(t, "drifts length", 150, len(resp.Drifts))

	// Verify response starts at height 150
	index, _ := cm.BestIndex(startHeight)
	cs, _ := cm.State(index.ID)
	testutil.Equal(t, "first difficulty is for height 150", cs.Difficulty, resp.Difficulties[0])

	// Verify first block time is calculated from height 148 to 150
	testutil.Equal(t, "first block time", cs.PrevTimestamps[0].Sub(cs.PrevTimestamps[2])/2, resp.BlockTimes[0])

	expectedDrifts := make([]time.Duration, len(resp.Drifts))
	step := resp.BlocksPerStep
	for i := range expectedDrifts {
		height := startHeight + uint64(i)*step
		index, _ := cm.BestIndex(height)
		cs, _ := cm.State(index.ID)
		timestamp := cs.PrevTimestamps[0]
		expected := network.HardforkOak.GenesisTimestamp.Add(time.Duration(height) * network.BlockInterval)
		expectedDrifts[i] = timestamp.Sub(expected)
	}
	testutil.Equal(t, "drifts", expectedDrifts, resp.Drifts)
}
