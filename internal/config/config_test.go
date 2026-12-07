package config

import "testing"

func TestNormalizeDomain(t *testing.T) {
	tests := []struct {
		in   string
		want string
		ok   bool
	}{
		{"  Example.COM. ", "example.com", true},
		{"ads.tracker.net^$third-party", "ads.tracker.net", true},
		{"sub.domain.org # comment", "sub.domain.org", true},
		{".leading.dot.com.", "leading.dot.com", true},
		{"localhost", "", false},
		{"localhost.localdomain", "", false},
		{"127.0.0.1", "", false},
		{"192.168.1.1", "", false},
		{"no-dot", "", false},
		{"bad*wild.com", "", false},
	}
	for _, tc := range tests {
		got, ok := NormalizeDomain(tc.in)
		if ok != tc.ok || got != tc.want {
			t.Errorf("NormalizeDomain(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestIsSafePublicURL(t *testing.T) {
	tests := []struct {
		url          string
		requireHTTPS bool
		want         bool
	}{
		{"https://dns.adguard-dns.com/dns-query", true, true},
		{"http://example.com/list.txt", false, true},
		{"http://example.com/list.txt", true, false},
		{"https://localhost/dns-query", true, false},
		{"https://127.0.0.1/list.txt", false, false},
		{"https://10.0.0.1/list.txt", false, false},
		{"https://192.168.1.1/list.txt", false, false},
		{"https://172.16.0.1/list.txt", false, false},
		{"https://172.32.0.1/list.txt", false, true},
		{"https://[::1]/list.txt", false, false},
		{"https://user@example.com/list.txt", false, false},
	}
	for _, tc := range tests {
		if got := IsSafePublicURL(tc.url, tc.requireHTTPS); got != tc.want {
			t.Errorf("IsSafePublicURL(%q, %v) = %v, want %v", tc.url, tc.requireHTTPS, got, tc.want)
		}
	}
}

func TestStorePersistenceAndAuth(t *testing.T) {
	dir := t.TempDir()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	if err := store.SetAdminCredentials("admin", "secret123"); err != nil {
		t.Fatalf("SetAdminCredentials: %v", err)
	}
	if !store.VerifyPassword("admin", "secret123") {
		t.Fatal("VerifyPassword expected true")
	}
	if store.VerifyPassword("admin", "wrong") {
		t.Fatal("VerifyPassword expected false")
	}

	// Reload from disk
	reloaded, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore reload: %v", err)
	}
	if !reloaded.VerifyPassword("admin", "secret123") {
		t.Fatal("reloaded VerifyPassword expected true")
	}

	// Factory reset
	if err := reloaded.FactoryReset(); err != nil {
		t.Fatalf("FactoryReset: %v", err)
	}
	if reloaded.Snapshot().AccountCreated {
		t.Fatal("expected AccountCreated=false after FactoryReset")
	}
}

func TestSessionsAndRateLimiter(t *testing.T) {
	ss := NewSessionStore()
	tok := ss.Create()
	if len(tok) != 32 || !ss.IsValid(tok) {
		t.Fatalf("invalid session token: %q", tok)
	}
	ss.Invalidate(tok)
	if ss.IsValid(tok) {
		t.Fatal("expected invalidated session to be invalid")
	}

	rl := NewLoginRateLimiter()
	for i := 0; i < 4; i++ {
		if rl.RecordFailure() {
			t.Fatalf("locked out too early at failure %d", i+1)
		}
	}
	if !rl.RecordFailure() {
		t.Fatal("expected lockout on 5th failure")
	}
	if locked, rem := rl.CheckLocked(); !locked || rem == 0 {
		t.Fatalf("expected locked=true, rem>0, got (%v, %d)", locked, rem)
	}
	rl.Reset()
	if locked, _ := rl.CheckLocked(); locked {
		t.Fatal("expected unlocked after Reset")
	}
}
