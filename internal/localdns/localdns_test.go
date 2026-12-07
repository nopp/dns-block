package localdns

import "testing"

func TestLocalDNSStoreAndResolution(t *testing.T) {
	dir := t.TempDir()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	// Upsert A, AAAA, CNAME, TXT, and wildcard
	if err := store.Upsert(Record{DNSName: "app.home.arpa.", RecordType: "A", Targets: []string{"192.168.1.50", "192.168.1.51"}, TTL: 120}); err != nil {
		t.Fatalf("Upsert A: %v", err)
	}
	if err := store.Upsert(Record{DNSName: "v6.home.arpa", RecordType: "AAAA", Targets: []string{"fd00::50"}}); err != nil {
		t.Fatalf("Upsert AAAA: %v", err)
	}
	if err := store.Upsert(Record{DNSName: "www.home.arpa", RecordType: "CNAME", Targets: []string{"app.home.arpa"}}); err != nil {
		t.Fatalf("Upsert CNAME: %v", err)
	}
	if err := store.Upsert(Record{DNSName: "a-app.home.arpa", RecordType: "TXT", Targets: []string{`"heritage=external-dns,external-dns/owner=k8s"`}}); err != nil {
		t.Fatalf("Upsert TXT: %v", err)
	}
	if err := store.Upsert(Record{DNSName: "*.k8s.home.arpa", RecordType: "A", Targets: []string{"192.168.1.200"}}); err != nil {
		t.Fatalf("Upsert wildcard: %v", err)
	}

	// Invalid targets rejected
	if err := store.Upsert(Record{DNSName: "bad.home.arpa", RecordType: "A", Targets: []string{"not-an-ip"}}); err == nil {
		t.Fatal("expected error for invalid IPv4")
	}
	if err := store.Upsert(Record{DNSName: "bad.home.arpa", RecordType: "MX", Targets: []string{"mail.home.arpa"}}); err == nil {
		t.Fatal("expected error for unsupported MX type")
	}

	// Exact A lookup
	res := store.Resolve("app.home.arpa", 1)
	if !res.Found || res.RecordType != "A" || len(res.Targets) != 2 || res.TTL != 120 {
		t.Fatalf("unexpected A resolve: %+v", res)
	}

	// NODATA for AAAA on A-only domain (must NOT return Found=false)
	res = store.Resolve("app.home.arpa", 28)
	if !res.Found || res.RecordType != "" || len(res.Targets) != 0 {
		t.Fatalf("expected NODATA for app.home.arpa AAAA, got %+v", res)
	}

	// CNAME with local A chain
	res = store.Resolve("www.home.arpa", 1)
	if !res.Found || res.RecordType != "CNAME" || res.Targets[0] != "app.home.arpa" || len(res.CNAMEChain) != 2 {
		t.Fatalf("unexpected CNAME chain resolve: %+v", res)
	}

	// Wildcard match
	res = store.Resolve("grafana.k8s.home.arpa", 1)
	if !res.Found || res.RecordType != "A" || res.Targets[0] != "192.168.1.200" {
		t.Fatalf("unexpected wildcard resolve: %+v", res)
	}

	// Reload from disk
	reloaded, err := NewStore(dir)
	if err != nil {
		t.Fatalf("reload NewStore: %v", err)
	}
	if len(reloaded.List()) != 5 {
		t.Fatalf("expected 5 records after reload, got %d", len(reloaded.List()))
	}
}
