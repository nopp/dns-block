package dnsserver

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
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

// IsPrivateLanIP reports whether ip is loopback, RFC1918/ULA private, or link-local.
func IsPrivateLanIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
}

// detectLocalInterfaceNets collects active non-loopback subnets (including ISP IPv6 /64 prefixes)
// so LAN clients using IPv6 GUA on the same local subnet are allowed without exposing an open resolver.
func detectLocalInterfaceNets() []*net.IPNet {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var nets []*net.IPNet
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

	sem         chan struct{}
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

func (s *Server) AddAllowedCIDRs(cidrs []string) error {
	var parsed []*net.IPNet
	for _, raw := range cidrs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		_, ipNet, err := net.ParseCIDR(raw)
		if err != nil {
			return fmt.Errorf("invalid CIDR %q: %w", raw, err)
		}
		parsed = append(parsed, ipNet)
	}
	s.allowMu.Lock()
	s.allowedNets = append(s.allowedNets, parsed...)
	s.allowMu.Unlock()
	return nil
}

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

func (s *Server) SetLocalDNS(store *localdns.Store) { s.localDNS = store }
func (s *Server) SetCaptiveMode(enabled bool)       { s.captiveMode.Store(enabled) }
func (s *Server) DoHQueriesServed() uint32          { return s.dohQueriesServed.Load() }
func (s *Server) DoHErrors() uint32                 { return s.dohErrors.Load() }
func (s *Server) ServFailCount() uint32             { return s.servFailCount.Load() }

func (s *Server) SetDoHClient(c *http.Client) {
	s.dohClientMu.Lock()
	s.dohClient = c
	s.dohClientMu.Unlock()
}

func (s *Server) NotifyUpstreamConfigChanged() {
	s.rebuildDoHClient()
	s.ClearCache()
}

func (s *Server) Start(ctx context.Context) error {
	udpAddr, err := net.ResolveUDPAddr("udp", s.listenAddr)
	if err != nil {
		return err
	}
	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return err
	}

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

	log.Printf("[dns] listening on %s (udp+tcp, cache=%d, maxConcurrency=%d)",
		udpConn.LocalAddr().String(), DNSCacheSlots, maxConcurrentQueries)
	return nil
}

func (s *Server) LocalAddr() string {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	if s.udpConn == nil {
		return s.listenAddr
	}
	return s.udpConn.LocalAddr().String()
}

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

func (s *Server) SetPauseSeconds(seconds uint32) {
	s.pauseMu.Lock()
	if seconds == 0 {
		s.pauseUntil = time.Time{}
	} else {
		s.pauseUntil = time.Now().Add(time.Duration(seconds) * time.Second)
	}
	s.pauseMu.Unlock()
}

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
		if n < dnsHeaderSize {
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

func (s *Server) handleTCPConn(conn net.Conn, clientIP net.IP) {
	var lenBuf [2]byte
	for {
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return
		}
		msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if msgLen < dnsHeaderSize || msgLen > MaxDNSPacket {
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

func (s *Server) ProcessQuery(clientIP net.IP, pkt []byte) []byte {
	return s.processQueryInternal(clientIP, pkt, false)
}

func (s *Server) processQueryInternal(clientIP net.IP, pkt []byte, viaTCP bool) []byte {
	if len(pkt) < dnsHeaderSize || pkt[2]&flagQR != 0 {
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

	// 1. Local DNS records (manual & Kubernetes external-dns)
	if s.localDNS != nil {
		if res := s.localDNS.Resolve(domain, qtype); res.Found {
			resp := BuildLocalReply(pkt, qEndOffset, res)
			s.stats.RecordQuery(domain, clientIPStr, qtype, stats.QSAllowed, elapsedMs(start))
			return resp
		}
	}

	// 2. Hostname & <hostname>.local shortcut
	hostLower := strings.ToLower(snap.Hostname)
	if domain == hostLower || domain == hostLower+".local" {
		resp := BuildIPv4Reply(pkt, qEndOffset, qtype, s.getLocalIP(), 30)
		s.stats.RecordQuery(domain, clientIPStr, qtype, stats.QSAllowed, elapsedMs(start))
		return resp
	}

	// 3. Conditional Forwarding (e.g. Tailscale, corporate VPN, LAN reverse PTR)
	origTxID := binary.BigEndian.Uint16(pkt[0:2])
	if fwdUpstream, matched := matchConditionalForward(domain, snap.ConditionalForwards); matched {
		resp, err := s.forwardPlain(pkt, fwdUpstream, fwdUpstream, viaTCP)
		if err != nil || len(resp) < dnsHeaderSize {
			s.servFailCount.Add(1)
			return BuildServFailReply(pkt, qEndOffset)
		}
		binary.BigEndian.PutUint16(resp[0:2], origTxID)
		s.stats.RecordQuery(domain, clientIPStr, qtype, stats.QSAllowed, elapsedMs(start))
		return resp
	}

	// 4. Filtering & per-device policy enforcement
	clientPolicy := s.stats.GetClientPolicy(clientIPStr)
	protActive := s.IsProtectionActiveNow() && clientPolicy != stats.PolicyBypass
	matchResult := stats.QSAllowed
	if protActive {
		matchResult = s.blocklist.CheckDomainWithOptions(domain, blocklist.FilterOptions{
			IncludeParental:     clientPolicy != stats.PolicyAdblockOnly,
			ForceKidsCategories: clientPolicy == stats.PolicyKids,
		})
	}
	if stats.IsBlockedStatus(matchResult) {
		resp := BuildBlockedReply(pkt, qEndOffset, qtype, snap.BlockMode, snap.BlockIPv6Ads)
		s.stats.RecordQuery(domain, clientIPStr, qtype, matchResult, elapsedMs(start))
		return resp
	}

	if protActive && matchResult != stats.QSWhitelisted && clientPolicy != stats.PolicyAdblockOnly {
		ytMode, safeSearch := snap.YoutubeRestrictMode, snap.SafeSearchEnabled
		if clientPolicy == stats.PolicyKids {
			ytMode, safeSearch = 2, true
		}
		if safeIP, ok := GetSafeRedirectIP(domain, ytMode, safeSearch); ok {
			resp := BuildIPv4Reply(pkt, qEndOffset, qtype, safeIP, 60)
			s.stats.RecordQuery(domain, clientIPStr, qtype, stats.QSSafeRedirect, elapsedMs(start))
			return resp
		}
	}

	// 5. Cache lookup
	if snap.CacheEnabled {
		if cached, ok := s.lookupCache(domain, qtype, origTxID); ok {
			s.stats.RecordQuery(domain, clientIPStr, qtype, stats.QSCached, elapsedMs(start))
			return cached
		}
	}

	// 6. Upstream resolution (DoH with plain fallback, or plain UDP/TCP)
	resp, err := s.resolveUpstream(pkt, snap, viaTCP)
	if err != nil || len(resp) < dnsHeaderSize {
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
		if (name == d || strings.HasSuffix(name, "."+d)) && len(d) > bestLen {
			bestLen = len(d)
			bestUpstream = u
		}
	}
	return bestUpstream, bestLen >= 0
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
