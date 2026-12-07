package stats

import (
	"testing"

	"dns-block/internal/config"
)

func TestStatsRecordingClientsAndPersistence(t *testing.T) {
	dir := t.TempDir()
	store, err := config.NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	e := NewEngine(store)

	e.RecordQuery("ads.example.com", "192.168.1.10", 1, QSBlockedList, 1)
	e.RecordQuery("example.com", "192.168.1.10", 1, QSCached, 0)
	e.RecordQuery("google.com", "192.168.1.20", 1, QSAllowed, 12)

	e.SetDiscoveredClientName("192.168.1.10", "iPhone-Joao.local.")
	e.SetCustomClientName("192.168.1.20", "TV Sala", 3)
	// Discovered name must never override custom name
	e.SetDiscoveredClientName("192.168.1.20", "tizen-tv.lan")

	dash := e.DashboardSnapshot()
	if dash.TotalQueries != 3 || dash.BlockedQueries != 1 {
		t.Fatalf("unexpected totals: total=%d blocked=%d", dash.TotalQueries, dash.BlockedQueries)
	}
	if len(dash.TopClients) != 2 {
		t.Fatalf("expected 2 top clients, got %d", len(dash.TopClients))
	}
	if dash.TopClients[0].Name != "iPhone-Joao" {
		t.Fatalf("expected cleaned discovered name iPhone-Joao, got %q", dash.TopClients[0].Name)
	}
	if dash.TopClients[1].Name != "TV Sala" || dash.TopClients[1].Icon != 3 {
		t.Fatalf("expected custom name TV Sala icon 3, got %q icon %d", dash.TopClients[1].Name, dash.TopClients[1].Icon)
	}

	blkCnt, allLogs, blkLogs := e.QueryLogs("")
	if blkCnt != 1 || len(allLogs) != 3 || len(blkLogs) != 1 {
		t.Fatalf("unexpected logs: blkCnt=%d all=%d blk=%d", blkCnt, len(allLogs), len(blkLogs))
	}

	// Persist and reload
	e.SaveToDisk()
	e2 := NewEngine(store)
	dash2 := e2.DashboardSnapshot()
	if dash2.TotalQueries != 3 || dash2.BlockedQueries != 1 {
		t.Fatalf("reloaded stats mismatch: total=%d blocked=%d", dash2.TotalQueries, dash2.BlockedQueries)
	}
}
