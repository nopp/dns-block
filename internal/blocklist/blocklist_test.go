package blocklist

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dns-block/internal/config"
	"dns-block/internal/stats"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestExtractDomainFromLine(t *testing.T) {
	tests := []struct {
		line string
		want string
		ok   bool
	}{
		{"||ads.example.com^", "ads.example.com", true},
		{"||tracker.example.org^$important", "tracker.example.org", true},
		{"||bad.com/path^", "", false},
		{"0.0.0.0 doubleclick.net", "doubleclick.net", true},
		{"127.0.0.1\tmetrics.test.com # inline", "metrics.test.com", true},
		{"::1 spy.example.net", "spy.example.net", true},
		{"# comment line", "", false},
		{"! adguard comment", "", false},
		{"@@||allowed.com^", "", false},
		{"plain.domain.io", "plain.domain.io", true},
	}
	for _, tc := range tests {
		got, ok := ExtractDomainFromLine(tc.line)
		if ok != tc.ok || got != tc.want {
			t.Errorf("ExtractDomainFromLine(%q) = (%q, %v), want (%q, %v)", tc.line, got, ok, tc.want, tc.ok)
		}
	}
}

func TestPriorityAndBedtime(t *testing.T) {
	store, err := config.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	_ = store.Update(func(c *config.AppConfig) {
		c.NativeTrackersMask = 1 << 0 // Xiaomi
		c.CategoriesMask = 1 << 1     // Gambling
		c.BlockedAppsMask = 1 << 0    // TikTok
		c.BedtimeEnabled = true
		c.BedtimeStartHour = 22
		c.BedtimeEndHour = 7
		c.TzOffsetHours = 0
	})

	bl := NewEngine(store)
	bl.SetNowFunc(func() time.Time { return time.Date(2026, 5, 1, 23, 0, 0, 0, time.UTC) })

	if got := bl.CheckDomain("sub.tracking.miui.com"); got != stats.QSBlockedNative {
		t.Fatalf("expected QSBlockedNative, got %d", got)
	}
	if got := bl.CheckDomain("www.bet365.com"); got != stats.QSBlockedCategory {
		t.Fatalf("expected QSBlockedCategory, got %d", got)
	}
	if got := bl.CheckDomain("api.tiktok.com"); got != stats.QSBlockedApp {
		t.Fatalf("expected QSBlockedApp, got %d", got)
	}
	if got := bl.CheckDomain("www.youtube.com"); got != stats.QSBlockedBedtime {
		t.Fatalf("expected QSBlockedBedtime, got %d", got)
	}

	if !bl.AddCustomDomain(false, "custom-bad.org") {
		t.Fatal("AddCustomDomain deny failed")
	}
	if got := bl.CheckDomain("a.b.custom-bad.org"); got != stats.QSBlockedCustom {
		t.Fatalf("expected QSBlockedCustom, got %d", got)
	}

	if !bl.AddCustomDomain(true, "bet365.com") {
		t.Fatal("AddCustomDomain allow failed")
	}
	if got := bl.CheckDomain("www.bet365.com"); got != stats.QSWhitelisted {
		t.Fatalf("expected QSWhitelisted, got %d", got)
	}

	bl.SetNowFunc(func() time.Time { return time.Date(2026, 5, 1, 14, 0, 0, 0, time.UTC) })
	if got := bl.CheckDomain("www.youtube.com"); got != stats.QSAllowed {
		t.Fatalf("expected QSAllowed outside bedtime, got %d", got)
	}
}

func TestSyncPipelineAndPlainTextReload(t *testing.T) {
	mockClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			var body string
			status := http.StatusOK
			switch r.URL.Path {
			case "/list1.txt":
				body = "! Test list 1\n||ads.example.com^\n0.0.0.0 tracker.bad.net\nads.example.com\n"
			case "/list2.txt":
				body = "malware.evil.org\n"
			default:
				status = http.StatusNotFound
			}
			return &http.Response{
				StatusCode: status,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader(body)),
			}, nil
		}),
	}

	dir := t.TempDir()
	store, err := config.NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	_ = store.Update(func(c *config.AppConfig) {
		c.Lists = []config.BlocklistSource{
			{Name: "List 1", URL: "https://lists.example.org/list1.txt", Enabled: true},
		}
	})

	bl := NewEngine(store)
	bl.SetHTTPClient(mockClient)
	if !bl.StartSyncAsync(true) {
		t.Fatal("StartSyncAsync returned false")
	}
	waitSyncDone(t, bl)

	if bl.TotalDomains() != 2 {
		t.Fatalf("expected 2 unique domains, got %d", bl.TotalDomains())
	}
	if got := bl.CheckDomain("sub.ads.example.com"); got != stats.QSBlockedList {
		t.Fatalf("expected QSBlockedList for subdomain, got %d", got)
	}
	if got := bl.CheckDomain("clean.example.com"); got != stats.QSAllowed {
		t.Fatalf("expected QSAllowed, got %d", got)
	}

	// Verify plain-text file on disk contains actual domain strings (not binary hashes)
	raw, err := os.ReadFile(filepath.Join(dir, "blocklist.txt"))
	if err != nil {
		t.Fatalf("expected plain blocklist.txt on disk: %v", err)
	}
	if !strings.Contains(string(raw), "ads.example.com") || !strings.Contains(string(raw), "tracker.bad.net") {
		t.Fatalf("unexpected blocklist.txt contents: %q", string(raw))
	}

	// Incremental merge adding list 2
	_ = store.Update(func(c *config.AppConfig) {
		c.Lists = append(c.Lists, config.BlocklistSource{Name: "List 2", URL: "https://lists.example.org/list2.txt", Enabled: true})
	})
	bl.RequestBackgroundSync(false)
	waitSyncDone(t, bl)

	if bl.TotalDomains() != 3 {
		t.Fatalf("expected 3 unique domains after incremental sync, got %d", bl.TotalDomains())
	}
	if got := bl.CheckDomain("malware.evil.org"); got != stats.QSBlockedList {
		t.Fatalf("expected QSBlockedList for incremental domain, got %d", got)
	}

	// Reload from disk in a fresh Engine
	bl2 := NewEngine(store)
	if bl2.TotalDomains() != 3 {
		t.Fatalf("expected 3 domains loaded from disk, got %d", bl2.TotalDomains())
	}
	if got := bl2.CheckDomain("tracker.bad.net"); got != stats.QSBlockedList {
		t.Fatalf("expected QSBlockedList after reload, got %d", got)
	}
}

func waitSyncDone(t *testing.T, bl *Engine) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if !bl.IsSyncRunning() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatal("timed out waiting for blocklist sync")
}
