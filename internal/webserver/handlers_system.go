package webserver

import (
	"encoding/json"
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"time"

	"dns-block/internal/config"
	"dns-block/internal/dnsserver"
	"dns-block/internal/localdns"
	"dns-block/internal/stats"
)

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if s.metricsToken != "" {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || !config.ConstantTimeEqual(strings.TrimSpace(token), s.metricsToken) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
	}

	ms := s.stats.MetricsSnapshot()
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)

	nonAllowed := ms.BlockedQueries + ms.CachedQueries + ms.WhitelistedQueries + ms.SafeRedirectCount
	var allowedDirect uint32
	if ms.TotalQueries >= nonAllowed {
		allowedDirect = ms.TotalQueries - nonAllowed
	}

	localRecords := 0
	if s.localDNS != nil {
		localRecords = len(s.localDNS.List())
	}
	protActive := 0
	if s.dns.IsProtectionActiveNow() {
		protActive = 1
	}

	var b strings.Builder
	b.Grow(1536)
	fmt.Fprintf(&b,
		"# HELP dns_block_queries_total Total DNS queries processed by status.\n"+
			"# TYPE dns_block_queries_total counter\n"+
			"dns_block_queries_total{status=\"allowed\"} %d\n"+
			"dns_block_queries_total{status=\"blocked\"} %d\n"+
			"dns_block_queries_total{status=\"cached\"} %d\n"+
			"dns_block_queries_total{status=\"whitelisted\"} %d\n"+
			"dns_block_queries_total{status=\"safe_redirect\"} %d\n"+
			"# HELP dns_block_blocked_queries_total Blocked DNS queries by reason.\n"+
			"# TYPE dns_block_blocked_queries_total counter\n"+
			"dns_block_blocked_queries_total{reason=\"list\"} %d\n"+
			"dns_block_blocked_queries_total{reason=\"custom\"} %d\n"+
			"dns_block_blocked_queries_total{reason=\"app\"} %d\n"+
			"dns_block_blocked_queries_total{reason=\"native\"} %d\n"+
			"dns_block_blocked_queries_total{reason=\"category\"} %d\n"+
			"dns_block_blocked_queries_total{reason=\"bedtime\"} %d\n"+
			"# HELP dns_block_upstream_doh_queries_total Queries answered by encrypted DoH upstream.\n"+
			"# TYPE dns_block_upstream_doh_queries_total counter\n"+
			"dns_block_upstream_doh_queries_total %d\n"+
			"# HELP dns_block_upstream_doh_errors_total Failed DoH upstream attempts.\n"+
			"# TYPE dns_block_upstream_doh_errors_total counter\n"+
			"dns_block_upstream_doh_errors_total %d\n"+
			"# HELP dns_block_servfail_total SERVFAIL responses sent to clients.\n"+
			"# TYPE dns_block_servfail_total counter\n"+
			"dns_block_servfail_total %d\n"+
			"# HELP dns_block_avg_latency_ms Average DNS query latency in milliseconds.\n"+
			"# TYPE dns_block_avg_latency_ms gauge\n"+
			"dns_block_avg_latency_ms %.3f\n"+
			"# HELP dns_block_cache_entries Current number of active entries in DNS cache.\n"+
			"# TYPE dns_block_cache_entries gauge\n"+
			"dns_block_cache_entries %d\n"+
			"# HELP dns_block_cache_capacity Maximum DNS cache capacity.\n"+
			"# TYPE dns_block_cache_capacity gauge\n"+
			"dns_block_cache_capacity %d\n"+
			"# HELP dns_block_blocklist_domains Total unique domains loaded from blocklists.\n"+
			"# TYPE dns_block_blocklist_domains gauge\n"+
			"dns_block_blocklist_domains %d\n"+
			"# HELP dns_block_local_dns_records Total local DNS records (manual and external-dns).\n"+
			"# TYPE dns_block_local_dns_records gauge\n"+
			"dns_block_local_dns_records %d\n"+
			"# HELP dns_block_protection_active Whether DNS filtering is currently active (1=yes, 0=no).\n"+
			"# TYPE dns_block_protection_active gauge\n"+
			"dns_block_protection_active %d\n"+
			"# HELP dns_block_uptime_seconds Server uptime in seconds.\n"+
			"# TYPE dns_block_uptime_seconds gauge\n"+
			"dns_block_uptime_seconds %d\n"+
			"# HELP dns_block_mem_alloc_bytes Current Go heap bytes allocated.\n"+
			"# TYPE dns_block_mem_alloc_bytes gauge\n"+
			"dns_block_mem_alloc_bytes %d\n"+
			"# HELP dns_block_goroutines Current number of active goroutines.\n"+
			"# TYPE dns_block_goroutines gauge\n"+
			"dns_block_goroutines %d\n",
		allowedDirect,
		ms.BlockedQueries,
		ms.CachedQueries,
		ms.WhitelistedQueries,
		ms.SafeRedirectCount,
		ms.BlockedByReason[stats.QSBlockedList],
		ms.BlockedByReason[stats.QSBlockedCustom],
		ms.BlockedByReason[stats.QSBlockedApp],
		ms.BlockedByReason[stats.QSBlockedNative],
		ms.BlockedByReason[stats.QSBlockedCategory],
		ms.BlockedByReason[stats.QSBlockedBedtime],
		s.dns.DoHQueriesServed(),
		s.dns.DoHErrors(),
		s.dns.ServFailCount(),
		ms.AvgLatencyMs,
		s.dns.CacheUsedCount(),
		dnsserver.DNSCacheSlots,
		s.blocklist.TotalDomains(),
		localRecords,
		protActive,
		s.uptimeSec(),
		mem.Alloc,
		runtime.NumGoroutine(),
	)

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(b.String()))
}

type backupBundle struct {
	Version      int                 `json:"version"`
	ExportedAt   string              `json:"exportedAt"`
	Config       config.AppConfig    `json:"config"`
	LocalRecords []localdns.Record   `json:"localRecords"`
	AllowDomains []string            `json:"allowDomains"`
	DenyDomains  []string            `json:"denyDomains"`
	Clients      []stats.KnownClient `json:"clients"`
}

func (s *Server) handleSystemBackup(w http.ResponseWriter, _ *http.Request) {
	cfgSnap := s.cfg.Snapshot()
	// Strip secrets so backup files can be stored or copied to secondary nodes safely
	cfgSnap.PassSalt = ""
	cfgSnap.PassHash = ""
	cfgSnap.WifiPass = ""
	cfgSnap.APPass = ""

	localRecs := []localdns.Record{}
	if s.localDNS != nil {
		localRecs = s.localDNS.List()
	}

	bundle := backupBundle{
		Version:      1,
		ExportedAt:   time.Now().UTC().Format(time.RFC3339),
		Config:       cfgSnap,
		LocalRecords: localRecs,
		AllowDomains: s.blocklist.ReadCustomDomains(true),
		DenyDomains:  s.blocklist.ReadCustomDomains(false),
		Clients:      s.stats.ListKnownClients(),
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="dns-block-backup.json"`)
	w.WriteHeader(http.StatusOK)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(bundle)
}

func (s *Server) handleSystemRestore(w http.ResponseWriter, r *http.Request) {
	var bundle backupBundle
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&bundle); err != nil {
		writeJSONErr(w, http.StatusBadRequest, "Arquivo de backup JSON invalido")
		return
	}
	if bundle.Version != 1 {
		writeJSONErr(w, http.StatusBadRequest, "Versao de backup nao suportada")
		return
	}

	if bundle.Config.UpstreamMode == 0 {
		if _, ok := dnsserver.ParseDohURL(bundle.Config.DohURL1); !ok {
			writeJSONErr(w, http.StatusBadRequest, "URL DoH Primaria invalida no backup")
			return
		}
		if bundle.Config.DohURL2 != "" {
			if _, ok := dnsserver.ParseDohURL(bundle.Config.DohURL2); !ok {
				writeJSONErr(w, http.StatusBadRequest, "URL DoH Secundaria invalida no backup")
				return
			}
		}
	}

	validLists := make([]config.BlocklistSource, 0, len(bundle.Config.Lists))
	for _, l := range bundle.Config.Lists {
		if len(validLists) >= config.MaxBlocklists {
			break
		}
		if strings.TrimSpace(l.Name) != "" && config.IsSafePublicURL(l.URL, false) {
			l.DomainCount = 0
			l.LastUpdated = 0
			validLists = append(validLists, l)
		}
	}

	validForwards := make([]config.ConditionalForward, 0, len(bundle.Config.ConditionalForwards))
	for _, f := range bundle.Config.ConditionalForwards {
		dom, okD := localdns.NormalizeDNSName(f.Domain)
		up, okU := validateForwardUpstream(f.Upstream)
		if okD && !strings.HasPrefix(dom, "*.") && okU {
			validForwards = append(validForwards, config.ConditionalForward{Domain: dom, Upstream: up})
		}
	}

	// Restore settings while preserving current admin credentials
	_ = s.cfg.Update(func(c *config.AppConfig) {
		savedAcc, savedUser := c.AccountCreated, c.AdminUser
		savedSalt, savedHash := c.PassSalt, c.PassHash
		savedWifiPass, savedAPPass := c.WifiPass, c.APPass

		*c = bundle.Config
		c.AccountCreated, c.AdminUser = savedAcc, savedUser
		c.PassSalt, c.PassHash = savedSalt, savedHash
		c.WifiPass, c.APPass = savedWifiPass, savedAPPass
		c.WifiConfigured = true
		c.Lists = validLists
		c.ConditionalForwards = validForwards
		c.LastSyncEpoch = 0
	})

	_ = s.blocklist.ReplaceCustomDomains(true, bundle.AllowDomains)
	_ = s.blocklist.ReplaceCustomDomains(false, bundle.DenyDomains)
	s.blocklist.RebuildBuiltinDomains()

	if s.localDNS != nil {
		_ = s.localDNS.Clear()
		for _, rec := range bundle.LocalRecords {
			_ = s.localDNS.Upsert(rec)
		}
	}
	if bundle.Clients != nil {
		s.stats.RestoreKnownClients(bundle.Clients)
	}

	s.dns.NotifyUpstreamConfigChanged()
	s.blocklist.RequestBackgroundSync(true)
	writeJSONOk(w, nil)
}

func (s *Server) handleResetStats(w http.ResponseWriter, _ *http.Request) {
	s.stats.ResetAll()
	writeJSONOk(w, nil)
}

func (s *Server) handleReboot(w http.ResponseWriter, _ *http.Request) {
	s.stats.SaveToDisk()
	if s.onReboot != nil {
		go s.onReboot()
	}
	writeJSONOk(w, nil)
}

func (s *Server) handleFactoryReset(w http.ResponseWriter, _ *http.Request) {
	_ = s.cfg.FactoryReset()
	s.stats.ResetAll()
	s.stats.ResetClients()
	s.blocklist.ResetMemory()
	if s.localDNS != nil {
		_ = s.localDNS.Clear()
	}
	s.dns.ClearCache()
	s.dns.SetPauseSeconds(0)
	s.sessions.InvalidateAll()
	s.apSetupMode.Store(true)
	s.dns.SetCaptiveMode(true)
	setSessionCookie(w, "", 0)
	writeJSONOk(w, nil)
}
