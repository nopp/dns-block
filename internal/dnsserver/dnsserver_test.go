package dnsserver

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"dns-block/internal/blocklist"
	"dns-block/internal/config"
	"dns-block/internal/localdns"
	"dns-block/internal/stats"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func buildTestQuery(txID uint16, domain string, qtype uint16) []byte {
	buf := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(buf[0:2], txID)
	buf[2] = 0x01 // RD
	binary.BigEndian.PutUint16(buf[4:6], 1)
	for _, label := range strings.Split(domain, ".") {
		buf = append(buf, byte(len(label)))
		buf = append(buf, []byte(label)...)
	}
	buf = append(buf, 0x00)
	buf = append(buf, byte(qtype>>8), byte(qtype), 0x00, 0x01)
	return buf
}

func TestDNSServerBlockRedirectCacheAndDoH(t *testing.T) {
	store, err := config.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	var dohHits atomic.Int32
	var dohFail atomic.Bool
	mockDoHClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if dohFail.Load() {
				return nil, errors.New("simulated doh outage")
			}
			body, _ := io.ReadAll(r.Body)
			dohHits.Add(1)
			_, qtype, _, qEnd, ok := ParseQuestion(body)
			if !ok {
				return &http.Response{StatusCode: http.StatusBadRequest, Body: io.NopCloser(bytes.NewReader(nil))}, nil
			}
			resp := BuildIPv4Reply(body, qEnd, qtype, net.IPv4(1, 2, 3, 4), 300)
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/dns-message"}},
				Body:       io.NopCloser(bytes.NewReader(resp)),
			}, nil
		}),
	}

	_ = store.Update(func(c *config.AppConfig) {
		c.Hostname = "dns-block"
		c.UpstreamMode = 0 // DoH
		c.DohURL1 = "https://dns.example.org/dns-query"
		c.DohURL2 = ""
		c.YoutubeRestrictMode = 2 // Strict
		c.SafeSearchEnabled = true
	})

	st := stats.NewEngine(store)
	bl := blocklist.NewEngine(store)
	bl.AddCustomDomain(false, "blocked.test")

	var udpHits atomic.Int32
	srv := NewServer(store, bl, st, "127.0.0.1:0", func() net.IP { return net.IPv4(192, 168, 1, 53) })
	srv.SetDoHClient(mockDoHClient)
	srv.udpForwardFn = func(query []byte, up1, up2 string) ([]byte, error) {
		udpHits.Add(1)
		_, qtype, _, qEnd, ok := ParseQuestion(query)
		if !ok {
			return nil, errors.New("bad query")
		}
		return BuildIPv4Reply(query, qEnd, qtype, net.IPv4(93, 184, 216, 34), 120), nil
	}

	lanClient := net.IPv4(192, 168, 1, 100)

	// 0. Non-LAN public IP must be silently dropped (amplification protection)
	if resp := srv.ProcessQuery(net.IPv4(8, 8, 8, 8), buildTestQuery(0x0001, "example.com", 1)); resp != nil {
		t.Fatalf("expected public IP query to be dropped, got %d bytes", len(resp))
	}

	// 1. Local hostname.local -> 192.168.1.53
	resp := srv.ProcessQuery(lanClient, buildTestQuery(0x1111, "dns-block.local", 1))
	if gotIP := net.IP(resp[len(resp)-4:]).String(); gotIP != "192.168.1.53" {
		t.Fatalf("local hostname IP = %s, want 192.168.1.53", gotIP)
	}

	// 2. Blocked A query -> 0.0.0.0
	resp = srv.ProcessQuery(lanClient, buildTestQuery(0x2222, "ads.blocked.test", 1))
	if gotIP := net.IP(resp[len(resp)-4:]).String(); gotIP != "0.0.0.0" {
		t.Fatalf("blocked A IP = %s, want 0.0.0.0", gotIP)
	}

	// 3. Blocked AAAA query -> ::
	resp = srv.ProcessQuery(lanClient, buildTestQuery(0x2223, "ads.blocked.test", 28))
	if gotIP := net.IP(resp[len(resp)-16:]).String(); gotIP != "::" {
		t.Fatalf("blocked AAAA IP = %s, want ::", gotIP)
	}

	// 4. YouTube Restricted Mode Strict -> 216.239.38.120 & Bing SafeSearch -> 204.79.197.220
	resp = srv.ProcessQuery(lanClient, buildTestQuery(0x3333, "www.youtube.com", 1))
	if gotIP := net.IP(resp[len(resp)-4:]).String(); gotIP != "216.239.38.120" {
		t.Fatalf("youtube strict IP = %s, want 216.239.38.120", gotIP)
	}
	resp = srv.ProcessQuery(lanClient, buildTestQuery(0x3334, "www.bing.com", 1))
	if gotIP := net.IP(resp[len(resp)-4:]).String(); gotIP != "204.79.197.220" {
		t.Fatalf("bing safesearch IP = %s, want 204.79.197.220", gotIP)
	}

	// 5. DoH query -> 1.2.3.4, then cache hit on second query!
	resp1 := srv.ProcessQuery(lanClient, buildTestQuery(0x4444, "example.com", 1))
	if gotIP := net.IP(resp1[len(resp1)-4:]).String(); gotIP != "1.2.3.4" {
		t.Fatalf("DoH IP = %s, want 1.2.3.4", gotIP)
	}
	resp2 := srv.ProcessQuery(lanClient, buildTestQuery(0x5555, "example.com", 1))
	if binary.BigEndian.Uint16(resp2[0:2]) != 0x5555 {
		t.Fatalf("cache hit did not preserve TXID")
	}
	if dohHits.Load() != 1 {
		t.Fatalf("expected 1 DoH hit due to cache, got %d", dohHits.Load())
	}

	// 6. Pause protection -> blocked.test resolves upstream instead of 0.0.0.0
	srv.SetPauseSeconds(300)
	resp = srv.ProcessQuery(lanClient, buildTestQuery(0x6666, "ads.blocked.test", 1))
	if gotIP := net.IP(resp[len(resp)-4:]).String(); gotIP != "1.2.3.4" {
		t.Fatalf("paused blocked.test IP = %s, want 1.2.3.4", gotIP)
	}

	// 7. DoH failure failover -> UDP upstream (93.184.216.34)
	dohFail.Store(true)
	srv.ClearCache()
	resp = srv.ProcessQuery(lanClient, buildTestQuery(0x7777, "failover.example.com", 1))
	if gotIP := net.IP(resp[len(resp)-4:]).String(); gotIP != "93.184.216.34" {
		t.Fatalf("UDP failover IP = %s, want 93.184.216.34", gotIP)
	}
	if udpHits.Load() != 1 {
		t.Fatalf("expected 1 UDP failover hit, got %d", udpHits.Load())
	}

	// 8. Local DNS (A, AAAA, CNAME chain, TXT, wildcard, NODATA) takes precedence without leaking upstream
	lstore, err := localdns.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("localdns.NewStore: %v", err)
	}
	_ = lstore.Upsert(localdns.Record{DNSName: "argocd.k8s.home.arpa", RecordType: "A", Targets: []string{"192.168.1.240"}, TTL: 120})
	_ = lstore.Upsert(localdns.Record{DNSName: "alias.k8s.home.arpa", RecordType: "CNAME", Targets: []string{"argocd.k8s.home.arpa"}, TTL: 120})
	_ = lstore.Upsert(localdns.Record{DNSName: "a-argocd.k8s.home.arpa", RecordType: "TXT", Targets: []string{`"heritage=external-dns"`}, TTL: 120})
	srv.SetLocalDNS(lstore)

	// A query -> authoritative 192.168.1.240
	resp = srv.ProcessQuery(lanClient, buildTestQuery(0x8881, "argocd.k8s.home.arpa", 1))
	if resp[2]&0x04 == 0 {
		t.Fatal("expected AA (authoritative) flag on local DNS response")
	}
	if gotIP := net.IP(resp[len(resp)-4:]).String(); gotIP != "192.168.1.240" {
		t.Fatalf("local A IP = %s, want 192.168.1.240", gotIP)
	}

	// CNAME query with local A chain -> ANCOUNT == 2 (CNAME + A)
	resp = srv.ProcessQuery(lanClient, buildTestQuery(0x8882, "alias.k8s.home.arpa", 1))
	if an := binary.BigEndian.Uint16(resp[6:8]); an != 2 {
		t.Fatalf("expected 2 answers (CNAME + chained A), got %d", an)
	}
	if gotIP := net.IP(resp[len(resp)-4:]).String(); gotIP != "192.168.1.240" {
		t.Fatalf("chained CNAME->A IP = %s, want 192.168.1.240", gotIP)
	}

	// TXT query -> unquoted wire string "heritage=external-dns"
	resp = srv.ProcessQuery(lanClient, buildTestQuery(0x8883, "a-argocd.k8s.home.arpa", 16))
	if !bytes.Contains(resp, []byte("heritage=external-dns")) || bytes.Contains(resp, []byte(`"heritage=external-dns"`)) {
		t.Fatalf("unexpected TXT wire encoding: %q", string(resp))
	}

	// AAAA on A-only local domain -> NODATA (ANCOUNT=0) and NO upstream hit!
	prevUdp := udpHits.Load()
	resp = srv.ProcessQuery(lanClient, buildTestQuery(0x8884, "argocd.k8s.home.arpa", 28))
	if an := binary.BigEndian.Uint16(resp[6:8]); an != 0 {
		t.Fatalf("expected NODATA (0 answers) for AAAA on A-only local domain, got %d", an)
	}
	if udpHits.Load() != prevUdp {
		t.Fatal("local domain AAAA leaked to upstream UDP!")
	}
}

func TestTCPDNSServFailTCUpgradeAndIPv6CIDR(t *testing.T) {
	store, err := config.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	_ = store.Update(func(c *config.AppConfig) {
		c.UpstreamMode = 1 // UDP/TCP mode
	})

	st := stats.NewEngine(store)
	bl := blocklist.NewEngine(store)
	lstore, err := localdns.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("localdns.NewStore: %v", err)
	}
	_ = lstore.Upsert(localdns.Record{DNSName: "k8s.home.arpa", RecordType: "A", Targets: []string{"192.168.1.99"}, TTL: 120})

	srv := NewServer(store, bl, st, "127.0.0.1:0", func() net.IP { return net.IPv4(192, 168, 1, 53) })
	srv.SetLocalDNS(lstore)

	// 1. ISP IPv6 GUA CIDR allowlist test
	ipv6Client := net.ParseIP("2804:14c:1234::55")
	if srv.IsAllowedClientIP(ipv6Client) {
		t.Fatal("expected unrelated IPv6 GUA to be rejected before AddAllowedCIDRs")
	}
	if err := srv.AddAllowedCIDRs([]string{"2804:14c:1234::/64"}); err != nil {
		t.Fatalf("AddAllowedCIDRs: %v", err)
	}
	if !srv.IsAllowedClientIP(ipv6Client) {
		t.Fatal("expected configured IPv6 /64 client to be allowed")
	}
	if srv.IsAllowedClientIP(net.ParseIP("2001:4860:4860::8888")) {
		t.Fatal("expected external public IPv6 to stay rejected")
	}

	// 2. Truncated UDP response (TC=1) transparently upgrades to TCP upstream
	var tcpHits atomic.Int32
	srv.udpForwardFn = func(query []byte, up1, up2 string) ([]byte, error) {
		_, qtype, _, qEnd, _ := ParseQuestion(query)
		r := BuildIPv4Reply(query, qEnd, qtype, net.IPv4(10, 0, 0, 1), 60)
		r[2] |= 0x02 // Set TC=1 (Truncated)
		return r, nil
	}
	srv.tcpForwardFn = func(query []byte, up1, up2 string) ([]byte, error) {
		tcpHits.Add(1)
		_, qtype, _, qEnd, _ := ParseQuestion(query)
		return BuildIPv4Reply(query, qEnd, qtype, net.IPv4(5, 6, 7, 8), 300), nil
	}
	resp := srv.ProcessQuery(ipv6Client, buildTestQuery(0x9001, "bigtxt.example.com", 1))
	if tcpHits.Load() != 1 {
		t.Fatalf("expected TC=1 UDP reply to trigger 1 TCP upstream call, got %d", tcpHits.Load())
	}
	if gotIP := net.IP(resp[len(resp)-4:]).String(); gotIP != "5.6.7.8" {
		t.Fatalf("expected TCP upgraded IP 5.6.7.8, got %s", gotIP)
	}

	// 3. SERVFAIL (RCODE=2) when all upstreams fail
	srv.ClearCache()
	srv.udpForwardFn = func(query []byte, up1, up2 string) ([]byte, error) {
		return nil, errors.New("upstream unreachable")
	}
	srv.tcpForwardFn = func(query []byte, up1, up2 string) ([]byte, error) {
		return nil, errors.New("tcp upstream unreachable")
	}
	sfResp := srv.ProcessQuery(ipv6Client, buildTestQuery(0x9002, "down.example.com", 1))
	if len(sfResp) < 12 || (sfResp[3]&0x0F) != 2 {
		t.Fatalf("expected SERVFAIL (RCODE=2), got len=%d rcode=%d", len(sfResp), sfResp[3]&0x0F)
	}

	// 4. RFC 1035 TCP DNS framing (2-byte length prefix) over net.Pipe()
	cConn, sConn := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.handleTCPConn(sConn, net.IPv4(192, 168, 1, 10))
	}()

	q := buildTestQuery(0xABCD, "k8s.home.arpa", 1)
	frame := make([]byte, 2+len(q))
	binary.BigEndian.PutUint16(frame[0:2], uint16(len(q)))
	copy(frame[2:], q)
	if _, err := cConn.Write(frame); err != nil {
		t.Fatalf("tcp write: %v", err)
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(cConn, lenBuf[:]); err != nil {
		t.Fatalf("tcp read len: %v", err)
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	tcpResp := make([]byte, respLen)
	if _, err := io.ReadFull(cConn, tcpResp); err != nil {
		t.Fatalf("tcp read body: %v", err)
	}
	_ = cConn.Close()
	<-done

	if binary.BigEndian.Uint16(tcpResp[0:2]) != 0xABCD {
		t.Fatalf("TCP response TXID mismatch")
	}
	if gotIP := net.IP(tcpResp[len(tcpResp)-4:]).String(); gotIP != "192.168.1.99" {
		t.Fatalf("TCP local DNS IP = %s, want 192.168.1.99", gotIP)
	}
}

func TestConditionalForwardingAndPerDevicePolicies(t *testing.T) {
	store, err := config.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	_ = store.Update(func(c *config.AppConfig) {
		c.UpstreamMode = 1 // UDP
		c.Upstream1 = "1.1.1.1"
		c.YoutubeRestrictMode = 2 // Global strict
		c.SafeSearchEnabled = true
		c.BlockedAppsMask = 1 << 0 // TikTok blocked globally
		c.ConditionalForwards = []config.ConditionalForward{
			{Domain: "ts.net", Upstream: "100.100.100.100"},
			{Domain: "lab.ts.net", Upstream: "100.100.100.200:5353"},
		}
	})

	st := stats.NewEngine(store)
	bl := blocklist.NewEngine(store)
	bl.AddCustomDomain(false, "ads.example.com")

	srv := NewServer(store, bl, st, "127.0.0.1:0", func() net.IP { return net.IPv4(192, 168, 1, 53) })
	var lastUp string
	srv.udpForwardFn = func(query []byte, up1, up2 string) ([]byte, error) {
		lastUp = up1
		_, qtype, _, qEnd, _ := ParseQuestion(query)
		if up1 == "100.100.100.100" {
			return BuildIPv4Reply(query, qEnd, qtype, net.IPv4(100, 64, 0, 10), 60), nil
		}
		if up1 == "100.100.100.200:5353" {
			return BuildIPv4Reply(query, qEnd, qtype, net.IPv4(100, 64, 0, 20), 60), nil
		}
		return BuildIPv4Reply(query, qEnd, qtype, net.IPv4(93, 184, 216, 34), 60), nil
	}

	// 1. Conditional forwarding: longest suffix wins
	lan := net.IPv4(192, 168, 1, 10)
	resp := srv.ProcessQuery(lan, buildTestQuery(0x1001, "box.ts.net", 1))
	if lastUp != "100.100.100.100" || net.IP(resp[len(resp)-4:]).String() != "100.64.0.10" {
		t.Fatalf("ts.net forwarding failed: up=%s ip=%s", lastUp, net.IP(resp[len(resp)-4:]))
	}
	resp = srv.ProcessQuery(lan, buildTestQuery(0x1002, "node.lab.ts.net", 1))
	if lastUp != "100.100.100.200:5353" || net.IP(resp[len(resp)-4:]).String() != "100.64.0.20" {
		t.Fatalf("lab.ts.net longest-suffix forwarding failed: up=%s ip=%s", lastUp, net.IP(resp[len(resp)-4:]))
	}

	// 2. Per-device policies:
	// - 192.168.1.20 = bypass (no adblock, no parental)
	// - 192.168.1.30 = adblock_only (blocks ads, skips parental apps & YouTube restrict)
	// - 192.168.1.40 = kids (forces adult category block + YouTube strict even if global is off)
	st.SetClientSettings("192.168.1.20", "Servidor", 2, string(stats.PolicyBypass))
	st.SetClientSettings("192.168.1.30", "Celular Adulto", 1, string(stats.PolicyAdblockOnly))
	st.SetClientSettings("192.168.1.40", "Tablet Criancas", 5, string(stats.PolicyKids))

	// Bypass resolves ads.example.com upstream instead of 0.0.0.0
	resp = srv.ProcessQuery(net.IPv4(192, 168, 1, 20), buildTestQuery(0x2001, "ads.example.com", 1))
	if got := net.IP(resp[len(resp)-4:]).String(); got != "93.184.216.34" {
		t.Fatalf("bypass client got %s for ads.example.com, want upstream 93.184.216.34", got)
	}

	// Adblock-only still blocks ads.example.com, but allows tiktok.com & normal www.youtube.com
	resp = srv.ProcessQuery(net.IPv4(192, 168, 1, 30), buildTestQuery(0x2002, "ads.example.com", 1))
	if got := net.IP(resp[len(resp)-4:]).String(); got != "0.0.0.0" {
		t.Fatalf("adblock_only client should block ads, got %s", got)
	}
	srv.ClearCache()
	resp = srv.ProcessQuery(net.IPv4(192, 168, 1, 30), buildTestQuery(0x2003, "www.tiktok.com", 1))
	if got := net.IP(resp[len(resp)-4:]).String(); got != "93.184.216.34" {
		t.Fatalf("adblock_only client should allow tiktok, got %s", got)
	}
	srv.ClearCache()
	resp = srv.ProcessQuery(net.IPv4(192, 168, 1, 30), buildTestQuery(0x2004, "www.youtube.com", 1))
	if got := net.IP(resp[len(resp)-4:]).String(); got != "93.184.216.34" {
		t.Fatalf("adblock_only client should skip YouTube restrict, got %s", got)
	}

	// Turn off global YouTube restrict & categories: kids profile must STILL enforce both!
	_ = store.Update(func(c *config.AppConfig) {
		c.YoutubeRestrictMode = 0
		c.SafeSearchEnabled = false
		c.CategoriesMask = 0
	})
	srv.ClearCache()
	resp = srv.ProcessQuery(net.IPv4(192, 168, 1, 40), buildTestQuery(0x2005, "www.youtube.com", 1))
	if got := net.IP(resp[len(resp)-4:]).String(); got != "216.239.38.120" {
		t.Fatalf("kids client should force YouTube strict 216.239.38.120, got %s", got)
	}
	resp = srv.ProcessQuery(net.IPv4(192, 168, 1, 40), buildTestQuery(0x2006, "pornhub.com", 1))
	if got := net.IP(resp[len(resp)-4:]).String(); got != "0.0.0.0" {
		t.Fatalf("kids client should block adult category, got %s", got)
	}
}
