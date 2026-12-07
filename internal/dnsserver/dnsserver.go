package dnsserver

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"dns-block/internal/blocklist"
	"dns-block/internal/config"
	"dns-block/internal/localdns"
	"dns-block/internal/stats"
)

const (
	MaxDNSPacket         = 4096
	DNSCacheSlots        = 4096
	DNSCacheMaxSz        = 4096
	maxConcurrentQueries = 512
)

// ParseDohURL validates a DoH endpoint URL with SSRF protection.
func ParseDohURL(raw string) (*url.URL, bool) {
	if !config.IsSafePublicURL(raw, true) {
		return nil, false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return nil, false
	}
	return u, true
}

// IsPrivateLanIP checks whether ip belongs to standard private/link-local/loopback ranges.
func IsPrivateLanIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		if v4[0] == 192 && v4[1] == 168 {
			return true
		}
		if v4[0] == 10 {
			return true
		}
		if v4[0] == 172 && v4[1] >= 16 && v4[1] <= 31 {
			return true
		}
		if v4[0] == 169 && v4[1] == 254 {
			return true
		}
		if v4[0] == 127 {
			return true
		}
	}
	return false
}

// detectLocalInterfaceNets collects active non-loopback subnets (including ISP IPv6 /64 prefixes)
// so LAN clients using IPv6 GUA on the same local subnet are allowed without opening the resolver to the WAN.
func detectLocalInterfaceNets() []*net.IPNet {
	var nets []*net.IPNet
	ifaces, err := net.Interfaces()
	if err != nil {
		return nets
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP != nil {
				nets = append(nets, ipNet)
			}
		}
	}
	return nets
}

type cacheKey struct {
	domain string
	qtype  uint16
}

type cacheEntry struct {
	expires  time.Time
	lastUsed time.Time
	payload  []byte
}

// Server is the concurrent UDP+TCP DNS server with DoH/UDP/TCP upstream, caching, filtering, local DNS, and LAN discovery.
type Server struct {
	cfg       *config.Store
	blocklist *blocklist.Engine
	stats     *stats.Engine
	localDNS  *localdns.Store

	listenAddr string
	localIPFn  func() net.IP

	allowMu     sync.RWMutex
	allowedNets []*net.IPNet

	connMu  sync.Mutex
	udpConn *net.UDPConn
	tcpLn   *net.TCPListener
	cancel  context.CancelFunc
	wg      sync.WaitGroup

	sem chan struct{}

	captiveMode atomic.Bool

	pauseMu    sync.RWMutex
	pauseUntil time.Time

	cacheMu sync.Mutex
	cache   map[cacheKey]*cacheEntry

	dohClientMu      sync.RWMutex
	dohClient        *http.Client
	udpForwardFn     func(query []byte, up1, up2 string) ([]byte, error)
	tcpForwardFn     func(query []byte, up1, up2 string) ([]byte, error)
	dohQueriesServed atomic.Uint32
	dohErrors        atomic.Uint32
	servFailCount    atomic.Uint32
}

// NewServer constructs a DNS Server bound to listenAddr (e.g. ":53").
func NewServer(cfg *config.Store, bl *blocklist.Engine, st *stats.Engine, listenAddr string, localIPFn func() net.IP) *Server {
	s := &Server{
		cfg:         cfg,
		blocklist:   bl,
		stats:       st,
		listenAddr:  listenAddr,
		localIPFn:   localIPFn,
		allowedNets: detectLocalInterfaceNets(),
		sem:         make(chan struct{}, maxConcurrentQueries),
		cache:       make(map[cacheKey]*cacheEntry, 256),
	}
	s.udpForwardFn = s.forwardUDP
	s.tcpForwardFn = s.forwardTCP
	s.rebuildDoHClient()
	return s
}

// AddAllowedCIDRs adds extra client subnets (e.g. Kubernetes pod CIDRs or VLAN IPv6 prefixes).
func (s *Server) AddAllowedCIDRs(cidrs []string) error {
	var parsed []*net.IPNet
	for _, raw := range cidrs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		_, ipNet, err := net.ParseCIDR(raw)
		if err != nil {
			return fmt.Errorf("CIDR invalido %q: %w", raw, err)
		}
		parsed = append(parsed, ipNet)
	}
	s.allowMu.Lock()
	s.allowedNets = append(s.allowedNets, parsed...)
	s.allowMu.Unlock()
	return nil
}

// IsAllowedClientIP enforces LAN / local-subnet / configured-CIDR access control.
func (s *Server) IsAllowedClientIP(ip net.IP) bool {
	if IsPrivateLanIP(ip) {
		return true
	}
	if ip == nil {
		return false
	}
	s.allowMu.RLock()
	defer s.allowMu.RUnlock()
	for _, n := range s.allowedNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func (s *Server) rebuildDoHClient() {
	snap := s.cfg.Snapshot()
	bootstrap := snap.Upstream1
	if net.ParseIP(bootstrap) == nil {
		bootstrap = "1.1.1.1"
	}
	localIP := s.getLocalIP()
	if localIP != nil && bootstrap == localIP.String() {
		bootstrap = "1.1.1.1"
	}

	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: 2 * time.Second}
			return d.DialContext(ctx, "udp", net.JoinHostPort(bootstrap, "53"))
		},
	}
	dialer := &net.Dialer{
		Timeout:   3 * time.Second,
		KeepAlive: 30 * time.Second,
		Resolver:  resolver,
	}
	transport := &http.Transport{
		DialContext:         dialer.DialContext,
		MaxIdleConns:        16,
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     60 * time.Second,
		TLSHandshakeTimeout: 3 * time.Second,
		ForceAttemptHTTP2:   true,
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   4 * time.Second,
	}

	s.dohClientMu.Lock()
	if s.dohClient != nil {
		if tr, ok := s.dohClient.Transport.(*http.Transport); ok {
			tr.CloseIdleConnections()
		}
	}
	s.dohClient = client
	s.dohClientMu.Unlock()
}

// SetLocalDNS attaches a local DNS record store (used for manual records & Kubernetes external-dns).
func (s *Server) SetLocalDNS(store *localdns.Store) {
	s.localDNS = store
}

// SetDoHClient overrides the DoH HTTP client (useful for tests).
func (s *Server) SetDoHClient(c *http.Client) {
	s.dohClientMu.Lock()
	s.dohClient = c
	s.dohClientMu.Unlock()
}

// SetCaptiveMode enables or disables captive portal DNS replies.
func (s *Server) SetCaptiveMode(enabled bool) {
	s.captiveMode.Store(enabled)
}

// Start binds both UDP and TCP sockets on listenAddr and begins serving DNS queries and LAN discovery.
func (s *Server) Start(ctx context.Context) error {
	udpAddr, err := net.ResolveUDPAddr("udp", s.listenAddr)
	if err != nil {
		return err
	}
	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return err
	}

	// Bind TCP on the exact same port (resolving :0 if ephemeral)
	tcpBindAddr := s.listenAddr
	if udpAddr.Port == 0 {
		tcpBindAddr = udpConn.LocalAddr().String()
	}
	tcpAddr, err := net.ResolveTCPAddr("tcp", tcpBindAddr)
	if err != nil {
		_ = udpConn.Close()
		return err
	}
	tcpLn, err := net.ListenTCP("tcp", tcpAddr)
	if err != nil {
		_ = udpConn.Close()
		return err
	}

	runCtx, cancel := context.WithCancel(ctx)
	s.connMu.Lock()
	s.udpConn = udpConn
	s.tcpLn = tcpLn
	s.cancel = cancel
	s.connMu.Unlock()

	s.wg.Add(3)
	go s.serveUDPLoop(runCtx, udpConn)
	go s.serveTCPLoop(runCtx, tcpLn)
	go s.discoveryLoop(runCtx)

	log.Printf("[DNS] Servidor DNS UDP+TCP escutando em %s (cache=%d, maxConcorrencia=%d)",
		udpConn.LocalAddr().String(), DNSCacheSlots, maxConcurrentQueries)
	return nil
}

// LocalAddr returns the actual bound UDP address (useful when listening on ":0" in tests).
func (s *Server) LocalAddr() string {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	if s.udpConn == nil {
		return s.listenAddr
	}
	return s.udpConn.LocalAddr().String()
}

// Stop shuts down UDP and TCP listeners and waits for worker goroutines to exit.
func (s *Server) Stop() {
	s.connMu.Lock()
	cancel := s.cancel
	udpConn := s.udpConn
	tcpLn := s.tcpLn
	s.udpConn = nil
	s.tcpLn = nil
	s.cancel = nil
	s.connMu.Unlock()

	if cancel != nil {
		cancel()
	}
	if udpConn != nil {
		_ = udpConn.Close()
	}
	if tcpLn != nil {
		_ = tcpLn.Close()
	}
	s.wg.Wait()
}

// NotifyUpstreamConfigChanged resets DoH connections and clears DNS cache.
func (s *Server) NotifyUpstreamConfigChanged() {
	s.rebuildDoHClient()
	s.ClearCache()
}

// ClearCache flushes all cached DNS entries.
func (s *Server) ClearCache() {
	s.cacheMu.Lock()
	clear(s.cache)
	s.cacheMu.Unlock()
}

// CacheUsedCount returns the number of unexpired entries currently in cache.
func (s *Server) CacheUsedCount() int {
	now := time.Now()
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	cnt := 0
	for k, e := range s.cache {
		if now.Before(e.expires) {
			cnt++
		} else {
			delete(s.cache, k)
		}
	}
	return cnt
}

// DoHQueriesServed returns the total number of queries answered via encrypted DoH.
func (s *Server) DoHQueriesServed() uint32 {
	return s.dohQueriesServed.Load()
}

// DoHErrors returns the total number of failed DoH upstream attempts.
func (s *Server) DoHErrors() uint32 {
	return s.dohErrors.Load()
}

// ServFailCount returns the total number of SERVFAIL replies sent to clients.
func (s *Server) ServFailCount() uint32 {
	return s.servFailCount.Load()
}

// SetPauseSeconds pauses DNS filtering for the specified duration (0 resumes immediately).
func (s *Server) SetPauseSeconds(seconds uint32) {
	s.pauseMu.Lock()
	if seconds == 0 {
		s.pauseUntil = time.Time{}
	} else {
		s.pauseUntil = time.Now().Add(time.Duration(seconds) * time.Second)
	}
	s.pauseMu.Unlock()
}

// GetPauseRemainingSec returns remaining pause duration in seconds.
func (s *Server) GetPauseRemainingSec() uint32 {
	if !s.cfg.Snapshot().ProtectionEnabled {
		return 0
	}
	s.pauseMu.Lock()
	defer s.pauseMu.Unlock()
	if s.pauseUntil.IsZero() {
		return 0
	}
	rem := time.Until(s.pauseUntil)
	if rem <= 0 {
		s.pauseUntil = time.Time{}
		return 0
	}
	return uint32((rem + time.Second - 1) / time.Second)
}

// IsProtectionActiveNow reports whether ad/tracker/parental blocking is currently active.
func (s *Server) IsProtectionActiveNow() bool {
	if !s.cfg.Snapshot().ProtectionEnabled {
		return false
	}
	s.pauseMu.Lock()
	defer s.pauseMu.Unlock()
	if !s.pauseUntil.IsZero() {
		if time.Now().Before(s.pauseUntil) {
			return false
		}
		s.pauseUntil = time.Time{}
	}
	return true
}

func (s *Server) getLocalIP() net.IP {
	if s.localIPFn != nil {
		if ip := s.localIPFn(); ip != nil {
			return ip
		}
	}
	return net.IPv4(127, 0, 0, 1)
}

func (s *Server) serveUDPLoop(ctx context.Context, conn *net.UDPConn) {
	defer s.wg.Done()
	buf := make([]byte, MaxDNSPacket)
	for {
		n, remoteAddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if n < 12 {
			continue
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])

		select {
		case s.sem <- struct{}{}:
			go func(addr *net.UDPAddr, query []byte) {
				defer func() { <-s.sem }()
				if resp := s.ProcessQuery(addr.IP, query); len(resp) > 0 {
					_, _ = conn.WriteToUDP(resp, addr)
				}
			}(remoteAddr, pkt)
		default:
			// Concurrency cap reached: respond SERVFAIL immediately instead of piling up goroutines
			if s.captiveMode.Load() || s.IsAllowedClientIP(remoteAddr.IP) {
				if _, _, _, qEnd, ok := ParseQuestion(pkt); ok {
					s.servFailCount.Add(1)
					_, _ = conn.WriteToUDP(BuildServFailReply(pkt, qEnd), remoteAddr)
				}
			}
		}
	}
}

func (s *Server) serveTCPLoop(ctx context.Context, ln *net.TCPListener) {
	defer s.wg.Done()
	for {
		conn, err := ln.AcceptTCP()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		var remoteIP net.IP
		if addr, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
			remoteIP = addr.IP
		}
		if !s.captiveMode.Load() && !s.IsAllowedClientIP(remoteIP) {
			_ = conn.Close()
			continue
		}
		select {
		case s.sem <- struct{}{}:
			go func(c net.Conn, ip net.IP) {
				defer func() {
					_ = c.Close()
					<-s.sem
				}()
				s.handleTCPConn(c, ip)
			}(conn, remoteIP)
		default:
			_ = conn.Close()
		}
	}
}

// handleTCPConn serves RFC 1035 TCP DNS framing (2-byte big-endian length prefix + message).
func (s *Server) handleTCPConn(conn net.Conn, clientIP net.IP) {
	var lenBuf [2]byte
	for {
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return
		}
		msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if msgLen < 12 || msgLen > MaxDNSPacket {
			return
		}
		pkt := make([]byte, msgLen)
		if _, err := io.ReadFull(conn, pkt); err != nil {
			return
		}

		resp := s.processQueryInternal(clientIP, pkt, true)
		if len(resp) == 0 || len(resp) > 65535 {
			return
		}
		frame := make([]byte, 2+len(resp))
		binary.BigEndian.PutUint16(frame[0:2], uint16(len(resp)))
		copy(frame[2:], resp)
		_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Write(frame); err != nil {
			return
		}
	}
}

// ProcessQuery evaluates a raw DNS query packet and returns the wire-format response (or nil to drop).
func (s *Server) ProcessQuery(clientIP net.IP, pkt []byte) []byte {
	return s.processQueryInternal(clientIP, pkt, false)
}

func (s *Server) processQueryInternal(clientIP net.IP, pkt []byte, viaTCP bool) []byte {
	if len(pkt) < 12 {
		return nil
	}
	// Ignore DNS responses (QR bit == 1)
	if pkt[2]&0x80 != 0 {
		return nil
	}

	captive := s.captiveMode.Load()
	if !captive && !s.IsAllowedClientIP(clientIP) {
		return nil
	}

	domain, qtype, _, qEndOffset, ok := ParseQuestion(pkt)
	if !ok {
		return nil
	}

	if captive {
		return BuildIPv4Reply(pkt, qEndOffset, qtype, s.getLocalIP(), 30)
	}

	start := time.Now()
	clientIPStr := clientIP.String()
	snap := s.cfg.Snapshot()

	// 1. Local DNS records (manual & Kubernetes external-dns) take priority over adblock & upstream
	if s.localDNS != nil {
		if res := s.localDNS.Resolve(domain, qtype); res.Found {
			resp := BuildLocalReply(pkt, qEndOffset, res)
			s.stats.RecordQuery(domain, clientIPStr, qtype, stats.QSAllowed, elapsedMs(start))
			return resp
		}
	}

	// 2. Resolve local hostname & <hostname>.local directly to this host's IP
	localFQDN := strings.ToLower(snap.Hostname) + ".local"
	if domain == localFQDN || domain == strings.ToLower(snap.Hostname) {
		resp := BuildIPv4Reply(pkt, qEndOffset, qtype, s.getLocalIP(), 30)
		s.stats.RecordQuery(domain, clientIPStr, qtype, stats.QSAllowed, elapsedMs(start))
		return resp
	}

	// 3. Conditional Forwarding (e.g. Tailscale *.ts.net, VPN zones, router reverse PTR)
	if fwdUpstream, matched := matchConditionalForward(domain, snap.ConditionalForwards); matched {
		origTxID := binary.BigEndian.Uint16(pkt[0:2])
		var resp []byte
		var err error
		if viaTCP {
			resp, err = s.tcpForwardFn(pkt, fwdUpstream, fwdUpstream)
		} else {
			resp, err = s.udpForwardFn(pkt, fwdUpstream, fwdUpstream)
			if err == nil && len(resp) >= 12 && resp[2]&0x02 != 0 {
				if tcpResp, tcpErr := s.tcpForwardFn(pkt, fwdUpstream, fwdUpstream); tcpErr == nil && len(tcpResp) >= 12 {
					resp = tcpResp
				}
			}
		}
		if err != nil || len(resp) < 12 {
			s.servFailCount.Add(1)
			return BuildServFailReply(pkt, qEndOffset)
		}
		binary.BigEndian.PutUint16(resp[0:2], origTxID)
		s.stats.RecordQuery(domain, clientIPStr, qtype, stats.QSAllowed, elapsedMs(start))
		return resp
	}

	// 4. Per-device policy + Global protection check
	clientPolicy := s.stats.GetClientPolicy(clientIPStr)
	protActive := s.IsProtectionActiveNow() && clientPolicy != stats.PolicyBypass
	matchResult := stats.QSAllowed
	if protActive {
		opts := blocklist.FilterOptions{
			IncludeParental:     clientPolicy != stats.PolicyAdblockOnly,
			ForceKidsCategories: clientPolicy == stats.PolicyKids,
		}
		matchResult = s.blocklist.CheckDomainWithOptions(domain, opts)
	}

	if stats.IsBlockedStatus(matchResult) {
		resp := BuildBlockedReply(pkt, qEndOffset, qtype, snap.BlockMode, snap.BlockIPv6Ads)
		s.stats.RecordQuery(domain, clientIPStr, qtype, matchResult, elapsedMs(start))
		return resp
	}

	if protActive && matchResult != stats.QSWhitelisted && clientPolicy != stats.PolicyAdblockOnly {
		ytMode := snap.YoutubeRestrictMode
		safeSearch := snap.SafeSearchEnabled
		if clientPolicy == stats.PolicyKids {
			ytMode = 2
			safeSearch = true
		}
		if safeIP, ok := GetSafeRedirectIP(domain, ytMode, safeSearch); ok {
			resp := BuildIPv4Reply(pkt, qEndOffset, qtype, safeIP, 60)
			s.stats.RecordQuery(domain, clientIPStr, qtype, stats.QSSafeRedirect, elapsedMs(start))
			return resp
		}
	}

	origTxID := binary.BigEndian.Uint16(pkt[0:2])
	if snap.CacheEnabled {
		if cached, ok := s.lookupCache(domain, qtype, origTxID); ok {
			s.stats.RecordQuery(domain, clientIPStr, qtype, stats.QSCached, elapsedMs(start))
			return cached
		}
	}

	var resp []byte
	var err error
	if snap.UpstreamMode == 0 && snap.DohURL1 != "" {
		resp, err = s.forwardDoH(pkt, snap.DohURL1, snap.DohURL2)
		if err == nil && len(resp) >= 12 {
			s.dohQueriesServed.Add(1)
		} else {
			s.dohErrors.Add(1)
			if viaTCP {
				resp, err = s.tcpForwardFn(pkt, snap.Upstream1, snap.Upstream2)
			} else {
				resp, err = s.udpForwardFn(pkt, snap.Upstream1, snap.Upstream2)
			}
		}
	} else if viaTCP {
		resp, err = s.tcpForwardFn(pkt, snap.Upstream1, snap.Upstream2)
	} else {
		resp, err = s.udpForwardFn(pkt, snap.Upstream1, snap.Upstream2)
		// If UDP response was truncated (TC=1), transparently upgrade upstream to TCP
		if err == nil && len(resp) >= 12 && resp[2]&0x02 != 0 {
			if tcpResp, tcpErr := s.tcpForwardFn(pkt, snap.Upstream1, snap.Upstream2); tcpErr == nil && len(tcpResp) >= 12 {
				resp = tcpResp
			}
		}
	}

	if err != nil || len(resp) < 12 {
		// Return RFC 1035 SERVFAIL promptly so clients fail over cleanly instead of stalling
		s.servFailCount.Add(1)
		return BuildServFailReply(pkt, qEndOffset)
	}

	if snap.CacheEnabled {
		s.storeCache(domain, qtype, resp)
	}
	binary.BigEndian.PutUint16(resp[0:2], origTxID)

	status := stats.QSAllowed
	if matchResult == stats.QSWhitelisted {
		status = stats.QSWhitelisted
	}
	s.stats.RecordQuery(domain, clientIPStr, qtype, status, elapsedMs(start))
	return resp
}

func matchConditionalForward(domain string, rules []config.ConditionalForward) (string, bool) {
	if len(rules) == 0 {
		return "", false
	}
	name := strings.ToLower(strings.TrimRight(domain, "."))
	bestLen := -1
	var bestUpstream string
	for _, r := range rules {
		d := strings.ToLower(strings.Trim(strings.TrimSpace(r.Domain), "."))
		u := strings.TrimSpace(r.Upstream)
		if d == "" || u == "" {
			continue
		}
		if name == d || strings.HasSuffix(name, "."+d) {
			if len(d) > bestLen {
				bestLen = len(d)
				bestUpstream = u
			}
		}
	}
	if bestLen >= 0 {
		return bestUpstream, true
	}
	return "", false
}

func elapsedMs(start time.Time) uint16 {
	ms := time.Since(start).Milliseconds()
	if ms < 0 {
		return 0
	}
	if ms > 65535 {
		return 65535
	}
	return uint16(ms)
}

func (s *Server) forwardDoH(query []byte, url1, url2 string) ([]byte, error) {
	s.dohClientMu.RLock()
	client := s.dohClient
	s.dohClientMu.RUnlock()

	wire := make([]byte, len(query))
	copy(wire, query)
	wire[0] = 0
	wire[1] = 0

	var lastErr error
	for _, target := range []string{url1, url2} {
		if target == "" {
			continue
		}
		req, err := http.NewRequest(http.MethodPost, target, bytes.NewReader(wire))
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")

		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, MaxDNSPacket))
		_ = resp.Body.Close()
		if readErr != nil {
			lastErr = readErr
			continue
		}
		if resp.StatusCode == http.StatusOK && len(body) >= 12 {
			return body, nil
		}
		lastErr = fmt.Errorf("doh http %d", resp.StatusCode)
	}
	if lastErr == nil {
		lastErr = errors.New("no doh upstream configured")
	}
	return nil, lastErr
}

func (s *Server) forwardUDP(query []byte, up1, up2 string) ([]byte, error) {
	localIP := s.getLocalIP()
	localStr := ""
	if localIP != nil {
		localStr = localIP.String()
	}

	resolveAddr := func(raw, fallback string) string {
		if raw == "" || raw == localStr {
			raw = fallback
		}
		if _, _, err := net.SplitHostPort(raw); err == nil {
			return raw
		}
		if net.ParseIP(raw) == nil {
			raw = fallback
		}
		return net.JoinHostPort(raw, "53")
	}

	targets := []struct {
		addr    string
		timeout time.Duration
	}{
		{addr: resolveAddr(up1, "1.1.1.1"), timeout: 800 * time.Millisecond},
		{addr: resolveAddr(up2, "9.9.9.9"), timeout: 1800 * time.Millisecond},
	}

	var lastErr error
	for _, t := range targets {
		c, err := net.DialTimeout("udp", t.addr, t.timeout)
		if err != nil {
			lastErr = err
			continue
		}
		_ = c.SetDeadline(time.Now().Add(t.timeout))
		if _, err := c.Write(query); err != nil {
			_ = c.Close()
			lastErr = err
			continue
		}
		resp := make([]byte, MaxDNSPacket)
		n, err := c.Read(resp)
		_ = c.Close()
		if err == nil && n >= 12 {
			return resp[:n], nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func (s *Server) forwardTCP(query []byte, up1, up2 string) ([]byte, error) {
	localIP := s.getLocalIP()
	localStr := ""
	if localIP != nil {
		localStr = localIP.String()
	}

	resolveAddr := func(raw, fallback string) string {
		if raw == "" || raw == localStr {
			raw = fallback
		}
		if _, _, err := net.SplitHostPort(raw); err == nil {
			return raw
		}
		if net.ParseIP(raw) == nil {
			raw = fallback
		}
		return net.JoinHostPort(raw, "53")
	}

	targets := []struct {
		addr    string
		timeout time.Duration
	}{
		{addr: resolveAddr(up1, "1.1.1.1"), timeout: 1500 * time.Millisecond},
		{addr: resolveAddr(up2, "9.9.9.9"), timeout: 2500 * time.Millisecond},
	}

	frame := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(frame[0:2], uint16(len(query)))
	copy(frame[2:], query)

	var lastErr error
	for _, t := range targets {
		c, err := net.DialTimeout("tcp", t.addr, t.timeout)
		if err != nil {
			lastErr = err
			continue
		}
		_ = c.SetDeadline(time.Now().Add(t.timeout))
		if _, err := c.Write(frame); err != nil {
			_ = c.Close()
			lastErr = err
			continue
		}
		var lenBuf [2]byte
		if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
			_ = c.Close()
			lastErr = err
			continue
		}
		respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if respLen < 12 || respLen > MaxDNSPacket {
			_ = c.Close()
			lastErr = errors.New("invalid tcp dns response length")
			continue
		}
		resp := make([]byte, respLen)
		if _, err := io.ReadFull(c, resp); err != nil {
			_ = c.Close()
			lastErr = err
			continue
		}
		_ = c.Close()
		return resp, nil
	}
	return nil, lastErr
}

// BuildServFailReply constructs a standard RFC 1035 SERVFAIL (RCODE=2) response.
func BuildServFailReply(query []byte, qEndOffset int) []byte {
	if qEndOffset > len(query) || qEndOffset < 12 {
		qEndOffset = len(query)
	}
	resp := make([]byte, qEndOffset)
	copy(resp, query[:qEndOffset])
	resp[2] = 0x80 | (query[2] & 0x01) // QR=1, preserve RD
	resp[3] = 0x82                     // RA=1, RCODE=2 (SERVFAIL)
	resp[6], resp[7] = 0x00, 0x00      // ANCOUNT=0
	resp[8], resp[9] = 0x00, 0x00      // NSCOUNT=0
	resp[10], resp[11] = 0x00, 0x00    // ARCOUNT=0
	return resp
}

// ============================================================================
// DNS Wire Protocol Helpers
// ============================================================================

// ParseQuestion extracts the first DNS question domain (lowercased), QTYPE, QCLASS, and end offset.
func ParseQuestion(buf []byte) (domain string, qtype uint16, qclass uint16, qEndOffset int, ok bool) {
	if len(buf) < 17 {
		return "", 0, 0, 0, false
	}
	qdCount := binary.BigEndian.Uint16(buf[4:6])
	if qdCount == 0 {
		return "", 0, 0, 0, false
	}

	pos := 12
	var b strings.Builder
	first := true
	for pos < len(buf) {
		labelLen := int(buf[pos])
		pos++
		if labelLen == 0 {
			break
		}
		if labelLen&0xC0 != 0 || labelLen > 63 || pos+labelLen > len(buf) {
			return "", 0, 0, 0, false
		}
		if !first {
			b.WriteByte('.')
		}
		first = false
		for i := 0; i < labelLen; i++ {
			c := buf[pos]
			pos++
			if c >= 'A' && c <= 'Z' {
				c += 32
			}
			b.WriteByte(c)
		}
	}
	if b.Len() == 0 || pos+4 > len(buf) {
		return "", 0, 0, 0, false
	}
	qtype = binary.BigEndian.Uint16(buf[pos : pos+2])
	qclass = binary.BigEndian.Uint16(buf[pos+2 : pos+4])
	qEndOffset = pos + 4
	return b.String(), qtype, qclass, qEndOffset, true
}

// BuildLocalReply builds an authoritative DNS response for Local DNS / external-dns records.
func BuildLocalReply(query []byte, qEndOffset int, res localdns.ResolveResult) []byte {
	resp := make([]byte, qEndOffset, qEndOffset+128)
	copy(resp, query[:qEndOffset])
	resp[2] = 0x85 // QR=1, AA=1, RD=1
	resp[3] = 0x80 // RA=1, NOERROR
	resp[4], resp[5] = 0x00, 0x01
	resp[8], resp[9] = 0x00, 0x00
	resp[10], resp[11] = 0x00, 0x00

	var anCount uint16
	appendRR := func(ownerWire []byte, rtype uint16, ttl uint32, rdata []byte) {
		if len(resp)+len(ownerWire)+10+len(rdata) > MaxDNSPacket {
			return
		}
		resp = append(resp, ownerWire...)
		resp = append(resp,
			byte(rtype>>8), byte(rtype),
			0x00, 0x01, // IN
			byte(ttl>>24), byte(ttl>>16), byte(ttl>>8), byte(ttl),
			byte(len(rdata)>>8), byte(len(rdata)),
		)
		resp = append(resp, rdata...)
		anCount++
	}

	qNamePtr := []byte{0xC0, 0x0C}

	switch res.RecordType {
	case "A":
		for _, t := range res.Targets {
			if ip := net.ParseIP(t).To4(); ip != nil {
				appendRR(qNamePtr, 1, res.TTL, ip)
			}
		}
	case "AAAA":
		for _, t := range res.Targets {
			if ip := net.ParseIP(t).To16(); ip != nil && net.ParseIP(t).To4() == nil {
				appendRR(qNamePtr, 28, res.TTL, ip)
			}
		}
	case "CNAME":
		if len(res.Targets) > 0 {
			cnameWire := encodeDNSName(res.Targets[0])
			appendRR(qNamePtr, 5, res.TTL, cnameWire)
			// Chain local A/AAAA answers if target is also defined in Local DNS
			for _, t := range res.CNAMEChain {
				if res.CNAMEQType == 1 {
					if ip := net.ParseIP(t).To4(); ip != nil {
						appendRR(cnameWire, 1, res.CNAMEChainT, ip)
					}
				} else if res.CNAMEQType == 28 {
					if ip := net.ParseIP(t).To16(); ip != nil && net.ParseIP(t).To4() == nil {
						appendRR(cnameWire, 28, res.CNAMEChainT, ip)
					}
				}
			}
		}
	case "TXT":
		for _, t := range res.Targets {
			txtVal := t
			if len(txtVal) >= 2 && txtVal[0] == '"' && txtVal[len(txtVal)-1] == '"' {
				txtVal = txtVal[1 : len(txtVal)-1]
			}
			rdata := encodeTXTRData(txtVal)
			appendRR(qNamePtr, 16, res.TTL, rdata)
		}
	}

	binary.BigEndian.PutUint16(resp[6:8], anCount)
	return resp
}

func encodeDNSName(name string) []byte {
	name = strings.TrimRight(strings.ToLower(strings.TrimSpace(name)), ".")
	if name == "" {
		return []byte{0x00}
	}
	parts := strings.Split(name, ".")
	out := make([]byte, 0, len(name)+2)
	for _, p := range parts {
		if len(p) == 0 || len(p) > 63 {
			continue
		}
		out = append(out, byte(len(p)))
		out = append(out, []byte(p)...)
	}
	out = append(out, 0x00)
	return out
}

func encodeTXTRData(s string) []byte {
	b := []byte(s)
	if len(b) == 0 {
		return []byte{0x00}
	}
	out := make([]byte, 0, len(b)+(len(b)/255)+1)
	for len(b) > 0 {
		chunk := len(b)
		if chunk > 255 {
			chunk = 255
		}
		out = append(out, byte(chunk))
		out = append(out, b[:chunk]...)
		b = b[chunk:]
	}
	return out
}

// BuildIPv4Reply constructs a DNS response returning an A record with targetIP (or NODATA for non-A).
func BuildIPv4Reply(query []byte, qEndOffset int, qtype uint16, targetIP net.IP, ttl uint32) []byte {
	v4 := targetIP.To4()
	resp := make([]byte, qEndOffset, qEndOffset+16)
	copy(resp, query[:qEndOffset])
	resp[2] = 0x81
	resp[3] = 0x80
	resp[4], resp[5] = 0x00, 0x01
	resp[8], resp[9] = 0x00, 0x00
	resp[10], resp[11] = 0x00, 0x00

	if qtype == 1 && v4 != nil {
		resp[6], resp[7] = 0x00, 0x01
		rr := [16]byte{
			0xC0, 0x0C,
			0x00, 0x01,
			0x00, 0x01,
			byte(ttl >> 24), byte(ttl >> 16), byte(ttl >> 8), byte(ttl),
			0x00, 0x04,
			v4[0], v4[1], v4[2], v4[3],
		}
		resp = append(resp, rr[:]...)
	} else {
		resp[6], resp[7] = 0x00, 0x00
	}
	return resp
}

// BuildBlockedReply constructs a DNS blocked response (NXDOMAIN or 0.0.0.0 / :: / NODATA).
func BuildBlockedReply(query []byte, qEndOffset int, qtype uint16, blockMode uint8, blockIPv6 bool) []byte {
	resp := make([]byte, qEndOffset, qEndOffset+28)
	copy(resp, query[:qEndOffset])
	resp[2] = 0x81
	resp[4], resp[5] = 0x00, 0x01
	resp[8], resp[9] = 0x00, 0x00
	resp[10], resp[11] = 0x00, 0x00

	if blockMode == 1 {
		resp[3] = 0x83 // NXDOMAIN
		resp[6], resp[7] = 0x00, 0x00
		return resp
	}

	resp[3] = 0x80
	if qtype == 1 {
		resp[6], resp[7] = 0x00, 0x01
		rr := [16]byte{
			0xC0, 0x0C,
			0x00, 0x01,
			0x00, 0x01,
			0x00, 0x00, 0x00, 0x1E,
			0x00, 0x04,
			0, 0, 0, 0,
		}
		resp = append(resp, rr[:]...)
	} else if qtype == 28 && blockIPv6 {
		resp[6], resp[7] = 0x00, 0x01
		rr := [28]byte{
			0xC0, 0x0C,
			0x00, 0x1C,
			0x00, 0x01,
			0x00, 0x00, 0x00, 0x1E,
			0x00, 0x10,
		}
		resp = append(resp, rr[:]...)
	} else {
		resp[6], resp[7] = 0x00, 0x00
	}
	return resp
}

// GetSafeRedirectIP returns the SafeSearch / YouTube Restricted Mode IPv4 target if applicable.
func GetSafeRedirectIP(domain string, ytMode uint8, safeSearch bool) (net.IP, bool) {
	if ytMode > 0 {
		switch domain {
		case "www.youtube.com", "m.youtube.com", "youtubei.googleapis.com", "youtube.googleapis.com", "www.youtube-nocookie.com":
			if ytMode == 2 {
				return net.IPv4(216, 239, 38, 120), true
			}
			return net.IPv4(216, 239, 38, 119), true
		}
	}
	if safeSearch {
		switch domain {
		case "www.google.com", "google.com", "www.google.com.br", "google.com.br":
			return net.IPv4(216, 239, 38, 120), true
		case "www.bing.com", "bing.com":
			return net.IPv4(204, 79, 197, 220), true
		}
	}
	return nil, false
}

// ============================================================================
// LRU TTL DNS Cache
// ============================================================================

func (s *Server) lookupCache(domain string, qtype uint16, origTxID uint16) ([]byte, bool) {
	key := cacheKey{domain: domain, qtype: qtype}
	now := time.Now()

	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()

	entry, ok := s.cache[key]
	if !ok {
		return nil, false
	}
	if !now.Before(entry.expires) {
		delete(s.cache, key)
		return nil, false
	}
	entry.lastUsed = now
	out := make([]byte, len(entry.payload))
	copy(out, entry.payload)
	binary.BigEndian.PutUint16(out[0:2], origTxID)
	return out, true
}

func (s *Server) storeCache(domain string, qtype uint16, resp []byte) {
	if len(resp) <= 12 || len(resp) > DNSCacheMaxSz {
		return
	}
	rcode := resp[3] & 0x0F
	anCount := binary.BigEndian.Uint16(resp[6:8])
	if rcode != 0 || anCount == 0 {
		return
	}

	ttlSec := extractMinTTL(resp)
	key := cacheKey{domain: domain, qtype: qtype}
	now := time.Now()
	payload := make([]byte, len(resp))
	copy(payload, resp)

	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()

	if _, exists := s.cache[key]; !exists && len(s.cache) >= DNSCacheSlots {
		var victimKey cacheKey
		var oldest time.Time
		for k, e := range s.cache {
			if !now.Before(e.expires) {
				victimKey = k
				break
			}
			if oldest.IsZero() || e.lastUsed.Before(oldest) {
				oldest = e.lastUsed
				victimKey = k
			}
		}
		delete(s.cache, victimKey)
	}
	s.cache[key] = &cacheEntry{
		expires:  now.Add(time.Duration(ttlSec) * time.Second),
		lastUsed: now,
		payload:  payload,
	}
}

func extractMinTTL(buf []byte) uint32 {
	if len(buf) < 12 {
		return 60
	}
	qd := int(binary.BigEndian.Uint16(buf[4:6]))
	an := int(binary.BigEndian.Uint16(buf[6:8]))
	if an == 0 {
		return 30
	}

	pos := 12
	for q := 0; q < qd && pos < len(buf); q++ {
		pos = skipDNSName(buf, pos)
		pos += 4
	}

	var minTTL uint32 = 300
	found := false
	for a := 0; a < an && pos < len(buf); a++ {
		pos = skipDNSName(buf, pos)
		if pos+10 > len(buf) {
			break
		}
		ttl := binary.BigEndian.Uint32(buf[pos+4 : pos+8])
		rdlen := int(binary.BigEndian.Uint16(buf[pos+8 : pos+10]))
		if !found || ttl < minTTL {
			minTTL = ttl
			found = true
		}
		pos += 10 + rdlen
	}
	if !found {
		return 60
	}
	if minTTL < 30 {
		return 30
	}
	if minTTL > 1800 {
		return 1800
	}
	return minTTL
}

func skipDNSName(buf []byte, pos int) int {
	for pos < len(buf) {
		l := int(buf[pos])
		if l == 0 {
			return pos + 1
		}
		if l&0xC0 == 0xC0 {
			return pos + 2
		}
		pos += l + 1
	}
	return pos
}

// ============================================================================
// LAN Device Discovery (NetBIOS NBSTAT + Reverse PTR / OS Lookup)
// ============================================================================

func (s *Server) discoveryLoop(ctx context.Context) {
	defer s.wg.Done()
	ticker := time.NewTicker(2500 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if s.captiveMode.Load() {
				continue
			}
			ipStr := s.stats.PopNextClientToProbe()
			if ipStr == "" {
				continue
			}
			go s.probeClientName(ctx, ipStr)
		}
	}
}

func (s *Server) probeClientName(ctx context.Context, ipStr string) {
	if name := probeNetBIOS(ipStr); name != "" {
		s.stats.SetDiscoveredClientName(ipStr, name)
		return
	}
	lookupCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	names, err := net.DefaultResolver.LookupAddr(lookupCtx, ipStr)
	if err == nil && len(names) > 0 {
		s.stats.SetDiscoveredClientName(ipStr, names[0])
	}
}

func probeNetBIOS(ipStr string) string {
	ip := net.ParseIP(ipStr).To4()
	if ip == nil {
		return ""
	}
	c, err := net.DialTimeout("udp4", net.JoinHostPort(ipStr, "137"), 600*time.Millisecond)
	if err != nil {
		return ""
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(600 * time.Millisecond))

	nbstat := []byte{
		0xA5, 0x5A, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x20, 0x43, 0x4B, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
		0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
		0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x00,
		0x00, 0x21, 0x00, 0x01,
	}
	if _, err := c.Write(nbstat); err != nil {
		return ""
	}
	buf := make([]byte, 300)
	n, err := c.Read(buf)
	if err != nil || n < 75 || buf[0] != 0xA5 || buf[1] != 0x5A {
		return ""
	}
	numNames := int(buf[56])
	for k := 0; k < numNames && 57+(k+1)*18 <= n; k++ {
		entry := buf[57+k*18 : 57+(k+1)*18]
		suffix := entry[15]
		flags := binary.BigEndian.Uint16(entry[16:18])
		isGroup := (flags & 0x8000) != 0
		if !isGroup && (suffix == 0x00 || suffix == 0x20) {
			name := strings.TrimSpace(string(entry[:15]))
			if name != "" {
				return name
			}
		}
	}
	return ""
}
