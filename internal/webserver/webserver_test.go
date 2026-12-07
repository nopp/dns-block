package webserver

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"dns-block/internal/blocklist"
	"dns-block/internal/config"
	"dns-block/internal/dnsserver"
	"dns-block/internal/localdns"
	"dns-block/internal/stats"
)

func newTestServer(t *testing.T) *Server {
	t.Helper()
	dir := t.TempDir()
	store, err := config.NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	lstore, err := localdns.NewStore(dir)
	if err != nil {
		t.Fatalf("localdns.NewStore: %v", err)
	}
	sessions := config.NewSessionStore()
	st := stats.NewEngine(store)
	bl := blocklist.NewEngine(store)
	ds := dnsserver.NewServer(store, bl, st, "127.0.0.1:0", func() net.IP { return net.IPv4(192, 168, 1, 53) })
	ds.SetLocalDNS(lstore)

	return NewServer(store, sessions, st, bl, ds, Options{
		LocalIPFn:   func() net.IP { return net.IPv4(192, 168, 1, 53) },
		LocalDNS:    lstore,
		WebhookAddr: ":8888",
		APSetupMode: true,
		OnFinish:    func() {},
		OnReboot:    func() {},
	})
}

func doReq(t *testing.T, srv *Server, method, path string, form url.Values, cookie *http.Cookie, csrf bool) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	var body *strings.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	} else {
		body = strings.NewReader("")
	}
	req := httptest.NewRequest(method, path, body)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if csrf {
		req.Header.Set("X-Requested-With", "dns-block")
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	var data map[string]any
	if strings.Contains(rec.Header().Get("Content-Type"), "application/json") {
		_ = json.NewDecoder(rec.Body).Decode(&data)
	}
	return rec, data
}

func TestStaticAssetsAndSecurityHeaders(t *testing.T) {
	srv := newTestServer(t)

	for _, tc := range []struct {
		path string
		ct   string
	}{
		{"/", "text/html"},
		{"/logo-full.png", "image/png"},
		{"/logo-icon.png", "image/png"},
		{"/favicon.ico", "image/png"},
	} {
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s status = %d", tc.path, rec.Code)
		}
		if !strings.Contains(rec.Header().Get("Content-Type"), tc.ct) {
			t.Errorf("GET %s content-type = %q, want %q", tc.path, rec.Header().Get("Content-Type"), tc.ct)
		}
		if rec.Header().Get("X-Frame-Options") != "DENY" {
			t.Errorf("GET %s missing X-Frame-Options", tc.path)
		}
	}
}

func TestFullSetupAuthAndApiFlow(t *testing.T) {
	srv := newTestServer(t)

	// 1. CSRF rejected on POST without header
	rec, _ := doReq(t, srv, http.MethodPost, "/api/setup/account", url.Values{"user": {"admin"}, "pass": {"1234"}}, nil, false)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 CSRF error, got %d", rec.Code)
	}

	// 2. Setup account
	rec, data := doReq(t, srv, http.MethodPost, "/api/setup/account", url.Values{"user": {"admin"}, "pass": {"pass1234"}}, nil, true)
	if rec.Code != http.StatusOK || data["ok"] != true {
		t.Fatalf("setup account failed: status=%d data=%v", rec.Code, data)
	}
	var sid *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == "sid" {
			sid = c
		}
	}
	if sid == nil || len(sid.Value) != 32 {
		t.Fatalf("expected valid sid cookie, got %v", sid)
	}

	// 3. Wi-Fi scan + setup + finish (stubs)
	rec, data = doReq(t, srv, http.MethodGet, "/api/wifi/scan", nil, sid, false)
	if rec.Code != http.StatusOK || data["ok"] != true {
		t.Fatalf("wifi scan failed: %v", data)
	}
	rec, data = doReq(t, srv, http.MethodPost, "/api/setup/wifi", url.Values{"ssid": {"CasaWiFi"}, "pass": {"senha123"}}, sid, true)
	if rec.Code != http.StatusOK || data["ip"] != "192.168.1.53" {
		t.Fatalf("setup wifi failed: %v", data)
	}
	rec, data = doReq(t, srv, http.MethodPost, "/api/setup/finish", nil, sid, true)
	if rec.Code != http.StatusOK || data["ok"] != true {
		t.Fatalf("setup finish failed: %v", data)
	}

	// 4. Dashboard, Protection, Rules, Parental, Filters, Settings
	rec, data = doReq(t, srv, http.MethodGet, "/api/dashboard", nil, sid, false)
	if rec.Code != http.StatusOK || data["hostname"] != "dns-block" {
		t.Fatalf("dashboard failed: %v", data)
	}

	rec, data = doReq(t, srv, http.MethodPost, "/api/protection", url.Values{"mode": {"pause5"}}, sid, true)
	if rec.Code != http.StatusOK || data["ok"] != true {
		t.Fatalf("protection pause5 failed: %v", data)
	}
	_, dash := doReq(t, srv, http.MethodGet, "/api/dashboard", nil, sid, false)
	if dash["protectionMode"] != "pause5" {
		t.Fatalf("expected protectionMode=pause5, got %v", dash["protectionMode"])
	}

	// Parental & Filters & Custom Rules
	_, data = doReq(t, srv, http.MethodPost, "/api/parental", url.Values{"ytMode": {"2"}, "safeSearch": {"1"}, "bedEnabled": {"1"}, "bedStart": {"22"}, "bedEnd": {"7"}}, sid, true)
	if data["ok"] != true {
		t.Fatalf("parental save failed: %v", data)
	}
	_, data = doReq(t, srv, http.MethodPost, "/api/filters/toggle", url.Values{"group": {"app"}, "bit": {"0"}, "enabled": {"1"}}, sid, true)
	if data["ok"] != true {
		t.Fatalf("filter toggle failed: %v", data)
	}
	_, data = doReq(t, srv, http.MethodPost, "/api/rules/add", url.Values{"type": {"deny"}, "domain": {"ads.test.com"}}, sid, true)
	if data["ok"] != true {
		t.Fatalf("rule add failed: %v", data)
	}
	_, rules := doReq(t, srv, http.MethodGet, "/api/rules", nil, sid, false)
	if rules["youtubeRestrict"] != float64(2) || rules["safeSearch"] != true {
		t.Fatalf("unexpected rules payload: %v", rules)
	}

	// SSRF protection on list add & DNS DoH settings
	rec, _ = doReq(t, srv, http.MethodPost, "/api/lists/add", url.Values{"name": {"Bad"}, "url": {"http://127.0.0.1/evil.txt"}}, sid, true)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 SSRF on list add, got %d", rec.Code)
	}
	rec, _ = doReq(t, srv, http.MethodPost, "/api/settings/dns", url.Values{"upmode": {"0"}, "doh1": {"https://localhost/dns-query"}}, sid, true)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 SSRF on DoH settings, got %d", rec.Code)
	}

	// Local DNS & Kubernetes webhook config API
	rec, data = doReq(t, srv, http.MethodPost, "/api/localdns/add", url.Values{
		"dnsName":    {"grafana.home.arpa"},
		"recordType": {"A"},
		"target":     {"192.168.1.90"},
		"ttl":        {"120"},
	}, sid, true)
	if rec.Code != http.StatusOK || data["ok"] != true {
		t.Fatalf("localdns add failed: status=%d data=%v", rec.Code, data)
	}
	rec, data = doReq(t, srv, http.MethodPost, "/api/localdns/webhook-config", url.Values{"domains": {"k8s.home.arpa, home.arpa"}}, sid, true)
	if rec.Code != http.StatusOK || data["ok"] != true {
		t.Fatalf("webhook config save failed: %v", data)
	}
	rec, ldnsData := doReq(t, srv, http.MethodGet, "/api/localdns", nil, sid, false)
	if rec.Code != http.StatusOK || ldnsData["webhookEnabled"] != true {
		t.Fatalf("GET /api/localdns failed: %v", ldnsData)
	}
	if recs, ok := ldnsData["records"].([]any); !ok || len(recs) != 1 {
		t.Fatalf("expected 1 localdns record, got %v", ldnsData["records"])
	}
	rec, data = doReq(t, srv, http.MethodPost, "/api/localdns/delete", url.Values{"dnsName": {"grafana.home.arpa"}, "recordType": {"A"}}, sid, true)
	if rec.Code != http.StatusOK || data["ok"] != true {
		t.Fatalf("localdns delete failed: %v", data)
	}

	// Conditional Forwarding API
	rec, data = doReq(t, srv, http.MethodPost, "/api/forwarding/add", url.Values{"domain": {"ts.net"}, "upstream": {"100.100.100.100"}}, sid, true)
	if rec.Code != http.StatusOK || data["ok"] != true {
		t.Fatalf("forwarding add failed: %v", data)
	}
	rec, fwData := doReq(t, srv, http.MethodGet, "/api/forwarding", nil, sid, false)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/forwarding failed: %d", rec.Code)
	}
	if rules, ok := fwData["rules"].([]any); !ok || len(rules) != 1 {
		t.Fatalf("expected 1 forwarding rule, got %v", fwData["rules"])
	}

	// Device profile API
	rec, data = doReq(t, srv, http.MethodPost, "/api/clients/rename", url.Values{
		"ip":     {"192.168.1.88"},
		"name":   {"Tablet Infantil"},
		"icon":   {"5"},
		"policy": {"kids"},
	}, sid, true)
	if rec.Code != http.StatusOK || data["ok"] != true {
		t.Fatalf("client policy save failed: %v", data)
	}

	// Prometheus /metrics endpoint (public by default)
	mRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(mRec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if mRec.Code != http.StatusOK || !strings.Contains(mRec.Body.String(), "dns_block_queries_total") || !strings.Contains(mRec.Body.String(), "dns_block_cache_capacity 4096") {
		t.Fatalf("unexpected /metrics response: status=%d body=%s", mRec.Code, mRec.Body.String())
	}

	// Prometheus /metrics optional Bearer token protection
	srv.metricsToken = "prom-secret-123"
	mUnauth := httptest.NewRecorder()
	srv.Handler().ServeHTTP(mUnauth, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if mUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on /metrics without token, got %d", mUnauth.Code)
	}
	mAuthReq := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	mAuthReq.Header.Set("Authorization", "Bearer prom-secret-123")
	mAuthRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(mAuthRec, mAuthReq)
	if mAuthRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /metrics with valid Bearer token, got %d", mAuthRec.Code)
	}
	srv.metricsToken = ""

	// Backup export -> mutate -> restore -> verify state & login preserved
	_ = srv.localDNS.Upsert(localdns.Record{DNSName: "nas.home.arpa", RecordType: "A", Targets: []string{"192.168.1.10"}})
	bRec := httptest.NewRecorder()
	bReq := httptest.NewRequest(http.MethodGet, "/api/system/backup", nil)
	bReq.AddCookie(sid)
	srv.Handler().ServeHTTP(bRec, bReq)
	if bRec.Code != http.StatusOK {
		t.Fatalf("GET /api/system/backup status = %d", bRec.Code)
	}
	backupJSON := bRec.Body.String()
	if strings.Contains(backupJSON, "pass1234") {
		t.Fatal("backup must never contain plaintext passwords")
	}

	// Wipe local DNS & forwarding before restoring
	_ = srv.localDNS.Clear()
	_, _ = doReq(t, srv, http.MethodPost, "/api/forwarding/delete", url.Values{"domain": {"ts.net"}}, sid, true)

	rReq := httptest.NewRequest(http.MethodPost, "/api/system/restore", strings.NewReader(backupJSON))
	rReq.Header.Set("Content-Type", "application/json")
	rReq.Header.Set("X-Requested-With", "dns-block")
	rReq.AddCookie(sid)
	rRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rRec, rReq)
	if rRec.Code != http.StatusOK {
		t.Fatalf("POST /api/system/restore failed: %d %s", rRec.Code, rRec.Body.String())
	}
	if !srv.localDNS.Resolve("nas.home.arpa", 1).Found {
		t.Fatal("expected nas.home.arpa to be restored from backup")
	}
	if srv.stats.GetClientPolicy("192.168.1.88") != stats.PolicyKids {
		t.Fatalf("expected client policy kids to be restored, got %s", srv.stats.GetClientPolicy("192.168.1.88"))
	}

	// Logout -> Unauthorized -> Login (must still work with original credentials after restore!)
	_, data = doReq(t, srv, http.MethodPost, "/api/logout", nil, sid, true)
	if data["ok"] != true {
		t.Fatalf("logout failed: %v", data)
	}
	rec, _ = doReq(t, srv, http.MethodGet, "/api/dashboard", nil, sid, false)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after logout, got %d", rec.Code)
	}
	rec, data = doReq(t, srv, http.MethodPost, "/api/login", url.Values{"user": {"admin"}, "pass": {"pass1234"}}, nil, true)
	if rec.Code != http.StatusOK || data["ok"] != true {
		t.Fatalf("login failed: %v", data)
	}
}
