package externaldns

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"dns-block/internal/localdns"
)

func TestWebhookProviderFullLifecycle(t *testing.T) {
	store, err := localdns.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	// Pre-populate a manual record outside the external-dns filter zone
	_ = store.Upsert(localdns.Record{DNSName: "nas.lan", RecordType: "A", Targets: []string{"192.168.1.10"}, ManagedBy: "manual"})

	var changesCount atomic.Int32
	wh := NewWebhookServer(
		store,
		func() []string { return []string{"k8s.home.arpa"} },
		"secret-token",
		func() { changesCount.Add(1) },
	)

	// 1. /healthz does not require auth
	rec := httptest.NewRecorder()
	wh.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "ok" {
		t.Fatalf("/healthz = %d %q", rec.Code, rec.Body.String())
	}

	// 2. Unauthorized without Bearer token
	rec = httptest.NewRecorder()
	wh.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rec.Code)
	}

	authReq := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Authorization", "Bearer secret-token")
		req.Header.Set("Accept", MediaTypeVersion1)
		if body != nil {
			req.Header.Set("Content-Type", MediaTypeVersion1)
		}
		rr := httptest.NewRecorder()
		wh.Handler().ServeHTTP(rr, req)
		return rr
	}

	// 3. GET / negotiates DomainFilter
	rec = authReq(http.MethodGet, "/", nil)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != MediaTypeVersion1 {
		t.Fatalf("negotiate failed: %d ct=%q", rec.Code, rec.Header().Get("Content-Type"))
	}
	var df DomainFilter
	if err := json.NewDecoder(rec.Body).Decode(&df); err != nil {
		t.Fatalf("decode DomainFilter: %v", err)
	}
	if len(df.Filters) != 1 || df.Filters[0] != "k8s.home.arpa" {
		t.Fatalf("unexpected filters: %+v", df.Filters)
	}

	// 4. POST /adjustendpoints normalizes & filters unsupported types
	rec = authReq(http.MethodPost, "/adjustendpoints", []Endpoint{
		{DNSName: "App.k8s.home.arpa.", RecordType: "A", Targets: []string{"192.168.1.70"}},
		{DNSName: "srv.k8s.home.arpa", RecordType: "SRV", Targets: []string{"0 5 80 app"}},
		{DNSName: "outside.example.com", RecordType: "A", Targets: []string{"1.1.1.1"}},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("adjustendpoints status = %d", rec.Code)
	}
	var adjusted []Endpoint
	_ = json.NewDecoder(rec.Body).Decode(&adjusted)
	if len(adjusted) != 1 || adjusted[0].DNSName != "app.k8s.home.arpa" || adjusted[0].RecordTTL != 300 {
		t.Fatalf("unexpected adjusted endpoints: %+v", adjusted)
	}

	// 5. POST /records (Create A + TXT ownership record)
	txtVal := `"heritage=external-dns,external-dns/owner=homelab,external-dns/resource=ingress/default/app"`
	rec = authReq(http.MethodPost, "/records", Changes{
		Create: []Endpoint{
			{DNSName: "app.k8s.home.arpa", RecordType: "A", Targets: []string{"192.168.1.70"}, RecordTTL: 120},
			{DNSName: "a-app.k8s.home.arpa", RecordType: "TXT", Targets: []string{txtVal}, RecordTTL: 120},
		},
	})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("POST /records create status = %d body=%s", rec.Code, rec.Body.String())
	}
	if changesCount.Load() != 1 {
		t.Fatalf("expected onChange to fire once, got %d", changesCount.Load())
	}

	// 6. GET /records returns only k8s.home.arpa records (NOT nas.lan!) and preserves exact TXT quotes
	rec = authReq(http.MethodGet, "/records", nil)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != MediaTypeVersion1 {
		t.Fatalf("GET /records failed: %d ct=%q", rec.Code, rec.Header().Get("Content-Type"))
	}
	var eps []Endpoint
	_ = json.NewDecoder(rec.Body).Decode(&eps)
	if len(eps) != 2 {
		t.Fatalf("expected 2 endpoints in zone, got %d: %+v", len(eps), eps)
	}
	if eps[0].RecordType != "TXT" || eps[0].Targets[0] != txtVal {
		t.Fatalf("TXT record mismatch: %+v", eps[0])
	}

	// 7. POST /records (Update A IP + Delete TXT)
	rec = authReq(http.MethodPost, "/records", Changes{
		UpdateOld: []Endpoint{{DNSName: "app.k8s.home.arpa", RecordType: "A", Targets: []string{"192.168.1.70"}}},
		UpdateNew: []Endpoint{{DNSName: "app.k8s.home.arpa", RecordType: "A", Targets: []string{"192.168.1.75"}, RecordTTL: 60}},
		Delete:    []Endpoint{{DNSName: "a-app.k8s.home.arpa", RecordType: "TXT", Targets: []string{txtVal}}},
	})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("POST /records update/delete status = %d", rec.Code)
	}

	rec = authReq(http.MethodGet, "/records", nil)
	eps = nil
	_ = json.NewDecoder(rec.Body).Decode(&eps)
	if len(eps) != 1 || eps[0].Targets[0] != "192.168.1.75" || eps[0].RecordTTL != 60 {
		t.Fatalf("unexpected endpoints after update/delete: %+v", eps)
	}

	// Manual record outside zone must remain untouched
	if r := store.Resolve("nas.lan", 1); !r.Found || r.Targets[0] != "192.168.1.10" {
		t.Fatalf("manual record nas.lan was affected: %+v", r)
	}
}
