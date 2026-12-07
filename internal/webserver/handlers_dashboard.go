package webserver

import (
	"math"
	"net"
	"net/http"
	"runtime"
	"strconv"
	"strings"

	"dns-block/internal/config"
	"dns-block/internal/dnsserver"
)

func (s *Server) handleDashboard(w http.ResponseWriter, _ *http.Request) {
	snap := s.cfg.Snapshot()
	st := s.stats.DashboardSnapshot()

	protActive := s.dns.IsProtectionActiveNow()
	pauseRem := s.dns.GetPauseRemainingSec()
	pmode := "on"
	switch {
	case !snap.ProtectionEnabled:
		pmode = "off"
	case pauseRem > 300:
		pmode = "pause30"
	case pauseRem > 0:
		pmode = "pause5"
	}

	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	fsUsed, fsTotal, fsFree := getStorageStats(s.cfg.DataDir())

	ssid := snap.WifiSSID
	if ssid == "" {
		ssid = "Rede Local"
	}

	activeLists := 0
	for _, l := range snap.Lists {
		if l.Enabled {
			activeLists++
		}
	}
	localRecords := 0
	if s.localDNS != nil {
		localRecords = len(s.localDNS.List())
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ip":                s.getLocalIPStr(),
		"hostname":          snap.Hostname,
		"ssid":              ssid,
		"upstreamMode":      snap.UpstreamMode,
		"retentionDays":     snap.RetentionDays,
		"dohServed":         s.dns.DoHQueriesServed(),
		"youtubeRestrict":   snap.YoutubeRestrictMode,
		"safeSearch":        snap.SafeSearchEnabled,
		"bedtimeActive":     s.blocklist.IsBedtimeNow(),
		"protectionActive":  protActive,
		"protectionMode":    pmode,
		"pauseRemainingSec": pauseRem,
		"totalQueries":      st.TotalQueries,
		"blockedQueries":    st.BlockedQueries,
		"blockedPct":        round2(st.BlockedPct),
		"avgLatencyMs":      round2(st.AvgLatencyMs),
		"cacheHitPct":       round2(st.CacheHitPct),
		"totalDomains":      s.blocklist.TotalDomains(),
		"listBytes":         s.blocklist.ListBytes(),
		"activeLists":       activeLists,
		"localRecords":      localRecords,
		"syncRunning":       s.blocklist.IsSyncRunning(),
		"uptimeSec":         s.uptimeSec(),
		"memAlloc":          mem.Alloc,
		"memSys":            mem.Sys,
		"fsUsed":            fsUsed,
		"fsTotal":           fsTotal,
		"fsFree":            fsFree,
		"cacheUsed":         s.dns.CacheUsedCount(),
		"cacheMax":          dnsserver.DNSCacheSlots,
		"hourlyAllowed":     st.HourlyAllowed[:],
		"hourlyBlocked":     st.HourlyBlocked[:],
		"dailyHistory":      st.DailyHistory,
		"topBlocked":        st.TopBlocked,
		"topQueried":        st.TopQueried,
		"topClients":        st.TopClients,
	})
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

func (s *Server) handleRenameClient(w http.ResponseWriter, r *http.Request) {
	ipS := strings.TrimSpace(r.FormValue("ip"))
	if net.ParseIP(ipS) == nil {
		writeJSONErr(w, http.StatusBadRequest, "IP invalido")
		return
	}

	icon := uint8(255)
	if rawIcon := r.FormValue("icon"); rawIcon != "" {
		if v, err := strconv.Atoi(rawIcon); err == nil && v >= 0 && v <= 5 {
			icon = uint8(v)
		}
	}
	policy := strings.TrimSpace(r.FormValue("policy"))
	s.stats.SetClientSettings(ipS, strings.TrimSpace(r.FormValue("name")), icon, policy)
	if policy != "" {
		s.dns.ClearCache()
	}
	writeJSONOk(w, nil)
}

func (s *Server) handleProtection(w http.ResponseWriter, r *http.Request) {
	switch r.FormValue("mode") {
	case "on":
		_ = s.cfg.Update(func(c *config.AppConfig) { c.ProtectionEnabled = true })
		s.dns.SetPauseSeconds(0)
	case "pause5":
		s.cfg.UpdateInMemory(func(c *config.AppConfig) { c.ProtectionEnabled = true })
		s.dns.SetPauseSeconds(300)
	case "pause30":
		s.cfg.UpdateInMemory(func(c *config.AppConfig) { c.ProtectionEnabled = true })
		s.dns.SetPauseSeconds(1800)
	case "off":
		_ = s.cfg.Update(func(c *config.AppConfig) { c.ProtectionEnabled = false })
		s.dns.SetPauseSeconds(0)
	}
	writeJSONOk(w, nil)
}

func (s *Server) handleQueryLog(w http.ResponseWriter, r *http.Request) {
	blkCnt, entries, blockedEntries := s.stats.QueryLogs(r.URL.Query().Get("view"))
	resp := map[string]any{"blockedCount": blkCnt}
	if entries != nil {
		resp["entries"] = entries
	}
	if blockedEntries != nil {
		resp["blockedEntries"] = blockedEntries
	}
	writeJSON(w, http.StatusOK, resp)
}
