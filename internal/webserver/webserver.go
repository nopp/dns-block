package webserver

import (
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"dns-block/internal/blocklist"
	"dns-block/internal/config"
	"dns-block/internal/dnsserver"
	"dns-block/internal/localdns"
	"dns-block/internal/stats"
)

// Server serves the embedded dns-block web UI and REST API.
type Server struct {
	cfg       *config.Store
	sessions  *config.SessionStore
	limiter   *config.LoginRateLimiter
	stats     *stats.Engine
	blocklist *blocklist.Engine
	dns       *dnsserver.Server
	localDNS  *localdns.Store

	startTime    time.Time
	localIPFn    func() net.IP
	webhookAddr  string
	metricsToken string
	apSetupMode  atomic.Bool
	onFinish     func()
	onReboot     func()

	mux *http.ServeMux
}

// Options configures optional callbacks for Server.
type Options struct {
	LocalIPFn    func() net.IP
	LocalDNS     *localdns.Store
	WebhookAddr  string
	MetricsToken string
	APSetupMode  bool
	OnFinish     func()
	OnReboot     func()
}

// NewServer creates and wires all HTTP routes for the web UI and REST API.
func NewServer(
	cfg *config.Store,
	sessions *config.SessionStore,
	st *stats.Engine,
	bl *blocklist.Engine,
	ds *dnsserver.Server,
	opts Options,
) *Server {
	s := &Server{
		cfg:         cfg,
		sessions:    sessions,
		limiter:     config.NewLoginRateLimiter(),
		stats:       st,
		blocklist:   bl,
		dns:         ds,
		localDNS:    opts.LocalDNS,
		startTime:   time.Now(),
		localIPFn:    opts.LocalIPFn,
		webhookAddr:  opts.WebhookAddr,
		metricsToken: strings.TrimSpace(opts.MetricsToken),
		onFinish:     opts.OnFinish,
		onReboot:  opts.OnReboot,
		mux:       http.NewServeMux(),
	}
	s.apSetupMode.Store(opts.APSetupMode)
	s.registerRoutes()
	return s
}

// SetAPSetupMode updates whether the server is currently in onboarding/setup mode.
func (s *Server) SetAPSetupMode(v bool) {
	s.apSetupMode.Store(v)
}

// Handler returns the root http.Handler.
func (s *Server) Handler() http.Handler {
	return s.mux
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("/", s.handleRootOrNotFound)
	s.mux.HandleFunc("/metrics", s.onlyMethod(http.MethodGet, s.handleMetrics))
	s.mux.HandleFunc("/logo-full.png", s.handleLogoFull)
	s.mux.HandleFunc("/logo-icon.png", s.handleLogoIcon)
	s.mux.HandleFunc("/favicon.ico", s.handleLogoIcon)
	s.mux.HandleFunc("/generate_204", s.handleNotFound)
	s.mux.HandleFunc("/hotspot-detect.html", s.handleNotFound)
	s.mux.HandleFunc("/ncsi.txt", s.handleNotFound)
	s.mux.HandleFunc("/connecttest.txt", s.handleNotFound)

	s.mux.HandleFunc("/api/status", s.onlyMethod(http.MethodGet, s.handleAPIStatus))
	s.mux.HandleFunc("/api/setup/account", s.onlyMethod(http.MethodPost, s.handleSetupAccount))
	s.mux.HandleFunc("/api/setup/wifi", s.onlyMethod(http.MethodPost, s.handleSetupWifi))
	s.mux.HandleFunc("/api/setup/finish", s.onlyMethod(http.MethodPost, s.handleSetupFinish))
	s.mux.HandleFunc("/api/login", s.onlyMethod(http.MethodPost, s.handleLogin))
	s.mux.HandleFunc("/api/logout", s.onlyMethod(http.MethodPost, s.handleLogout))

	s.mux.HandleFunc("/api/wifi/scan", s.onlyMethod(http.MethodGet, s.handleWifiScan))
	s.mux.HandleFunc("/api/dashboard", s.onlyMethod(http.MethodGet, s.handleDashboard))
	s.mux.HandleFunc("/api/clients/rename", s.onlyMethod(http.MethodPost, s.handleRenameClient))
	s.mux.HandleFunc("/api/protection", s.onlyMethod(http.MethodPost, s.handleProtection))
	s.mux.HandleFunc("/api/querylog", s.onlyMethod(http.MethodGet, s.handleQueryLog))

	s.mux.HandleFunc("/api/lists", s.onlyMethod(http.MethodGet, s.handleGetLists))
	s.mux.HandleFunc("/api/lists/toggle", s.onlyMethod(http.MethodPost, s.handleListToggle))
	s.mux.HandleFunc("/api/lists/add", s.onlyMethod(http.MethodPost, s.handleListAdd))
	s.mux.HandleFunc("/api/lists/delete", s.onlyMethod(http.MethodPost, s.handleListDelete))
	s.mux.HandleFunc("/api/lists/schedule", s.onlyMethod(http.MethodPost, s.handleListSchedule))
	s.mux.HandleFunc("/api/sync/start", s.onlyMethod(http.MethodPost, s.handleSyncStart))
	s.mux.HandleFunc("/api/sync/status", s.onlyMethod(http.MethodGet, s.handleSyncStatus))

	s.mux.HandleFunc("/api/rules", s.onlyMethod(http.MethodGet, s.handleGetRules))
	s.mux.HandleFunc("/api/parental", s.onlyMethod(http.MethodPost, s.handleSaveParental))
	s.mux.HandleFunc("/api/filters/toggle", s.onlyMethod(http.MethodPost, s.handleFilterToggle))
	s.mux.HandleFunc("/api/rules/add", s.onlyMethod(http.MethodPost, s.handleRuleAdd))
	s.mux.HandleFunc("/api/rules/remove", s.onlyMethod(http.MethodPost, s.handleRuleRemove))

	s.mux.HandleFunc("/api/settings", s.onlyMethod(http.MethodGet, s.handleGetSettings))
	s.mux.HandleFunc("/api/settings/dns", s.onlyMethod(http.MethodPost, s.handleSaveDNSSettings))
	s.mux.HandleFunc("/api/settings/retention", s.onlyMethod(http.MethodPost, s.handleSaveRetention))
	s.mux.HandleFunc("/api/settings/ap", s.onlyMethod(http.MethodPost, s.handleSaveAPSecurity))
	s.mux.HandleFunc("/api/cache/clear", s.onlyMethod(http.MethodPost, s.handleClearCache))
	s.mux.HandleFunc("/api/settings/network", s.onlyMethod(http.MethodPost, s.handleSaveNetworkSettings))
	s.mux.HandleFunc("/api/settings/account", s.onlyMethod(http.MethodPost, s.handleSaveAccountSettings))

	s.mux.HandleFunc("/api/localdns", s.onlyMethod(http.MethodGet, s.handleGetLocalDNS))
	s.mux.HandleFunc("/api/localdns/add", s.onlyMethod(http.MethodPost, s.handleLocalDNSAdd))
	s.mux.HandleFunc("/api/localdns/delete", s.onlyMethod(http.MethodPost, s.handleLocalDNSDelete))
	s.mux.HandleFunc("/api/localdns/webhook-config", s.onlyMethod(http.MethodPost, s.handleSaveWebhookConfig))

	s.mux.HandleFunc("/api/forwarding", s.onlyMethod(http.MethodGet, s.handleGetForwarding))
	s.mux.HandleFunc("/api/forwarding/add", s.onlyMethod(http.MethodPost, s.handleForwardingAdd))
	s.mux.HandleFunc("/api/forwarding/delete", s.onlyMethod(http.MethodPost, s.handleForwardingDelete))

	s.mux.HandleFunc("/api/system/backup", s.onlyMethod(http.MethodGet, s.handleSystemBackup))
	s.mux.HandleFunc("/api/system/restore", s.onlyMethod(http.MethodPost, s.handleSystemRestore))
	s.mux.HandleFunc("/api/system/reset-stats", s.onlyMethod(http.MethodPost, s.handleResetStats))
	s.mux.HandleFunc("/api/system/reboot", s.onlyMethod(http.MethodPost, s.handleReboot))
	s.mux.HandleFunc("/api/system/factory-reset", s.onlyMethod(http.MethodPost, s.handleFactoryReset))
}

func (s *Server) onlyMethod(method string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != method {
			addSecurityHeaders(w)
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		h(w, r)
	}
}

func addSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
}

func requireCSRF(w http.ResponseWriter, r *http.Request) bool {
	if r.Header.Get("X-Requested-With") != "dns-block" {
		writeJSONErr(w, http.StatusForbidden, "Requisicao bloqueada (protecao CSRF)")
		return false
	}
	return true
}

func extractSessionCookie(r *http.Request) string {
	c, err := r.Cookie("sid")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(c.Value)
}

func (s *Server) isAuthenticated(r *http.Request) bool {
	return s.sessions.IsValid(extractSessionCookie(r))
}

func (s *Server) requireAuth(w http.ResponseWriter, r *http.Request, checkCSRF bool) bool {
	if checkCSRF && !requireCSRF(w, r) {
		return false
	}
	if !s.isAuthenticated(r) {
		writeJSONErr(w, http.StatusUnauthorized, "Nao autorizado")
		return false
	}
	return true
}

func setSessionCookie(w http.ResponseWriter, tok string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     "sid",
		Value:    tok,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   maxAge,
	})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	addSecurityHeaders(w)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeJSONOk(w http.ResponseWriter, extra map[string]any) {
	out := map[string]any{"ok": true}
	for k, v := range extra {
		out[k] = v
	}
	writeJSON(w, http.StatusOK, out)
}

func writeJSONErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{
		"ok":    false,
		"error": msg,
	})
}

func (s *Server) getLocalIPStr() string {
	if s.localIPFn != nil {
		if ip := s.localIPFn(); ip != nil {
			return ip.String()
		}
	}
	return "127.0.0.1"
}

func (s *Server) uptimeSec() uint64 {
	return uint64(time.Since(s.startTime).Seconds())
}

// ============================================================================
// Static & Logo Handlers
// ============================================================================

func (s *Server) handleRootOrNotFound(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		s.handleNotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		addSecurityHeaders(w)
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	addSecurityHeaders(w)
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(webUIHTML)
	}
}

func (s *Server) handleLogoFull(w http.ResponseWriter, r *http.Request) {
	addSecurityHeaders(w)
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.Header().Set("Content-Type", "image/png")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(logoFullPNG)
	}
}

func (s *Server) handleLogoIcon(w http.ResponseWriter, r *http.Request) {
	addSecurityHeaders(w)
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.Header().Set("Content-Type", "image/png")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(logoIconPNG)
	}
}

func (s *Server) handleNotFound(w http.ResponseWriter, r *http.Request) {
	if s.apSetupMode.Load() {
		http.Redirect(w, r, "http://"+s.getLocalIPStr()+"/", http.StatusFound)
		return
	}
	addSecurityHeaders(w)
	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte("404 Not Found"))
}

// ============================================================================
// Auth & Setup Handlers (100% parity including Wi-Fi / AP stubs)
// ============================================================================

func (s *Server) handleAPIStatus(w http.ResponseWriter, r *http.Request) {
	snap := s.cfg.Snapshot()
	writeJSON(w, http.StatusOK, map[string]any{
		"accountCreated": snap.AccountCreated,
		"wifiConfigured": snap.WifiConfigured,
		"apMode":         s.apSetupMode.Load(),
		"authenticated":  s.isAuthenticated(r),
		"ip":             s.getLocalIPStr(),
		"resetReason":    1,
		"uptimeSec":      s.uptimeSec(),
		"syncRunning":    s.blocklist.IsSyncRunning(),
		"totalDomains":   s.blocklist.TotalDomains(),
		"hostname":       snap.Hostname,
	})
}

func (s *Server) handleSetupAccount(w http.ResponseWriter, r *http.Request) {
	if !requireCSRF(w, r) {
		return
	}
	if s.cfg.Snapshot().AccountCreated {
		writeJSONErr(w, http.StatusForbidden, "Conta ja foi criada")
		return
	}
	u := strings.TrimSpace(r.FormValue("user"))
	p := r.FormValue("pass")
	if len(u) < 3 || len(u) > 30 {
		writeJSONErr(w, http.StatusBadRequest, "Usuario deve ter entre 3 e 30 caracteres")
		return
	}
	if len(p) < 4 || len(p) > 64 {
		writeJSONErr(w, http.StatusBadRequest, "Senha deve ter entre 4 e 64 caracteres")
		return
	}
	if err := s.cfg.SetAdminCredentials(u, p); err != nil {
		writeJSONErr(w, http.StatusInternalServerError, "Erro ao salvar conta")
		return
	}
	tok := s.sessions.Create()
	setSessionCookie(w, tok, 86400)
	writeJSONOk(w, nil)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !requireCSRF(w, r) {
		return
	}
	if locked, rem := s.limiter.CheckLocked(); locked {
		writeJSONErr(w, http.StatusTooManyRequests, fmt.Sprintf("Muitas tentativas. Aguarde %ds para tentar novamente.", rem))
		return
	}

	u := strings.TrimSpace(r.FormValue("user"))
	p := r.FormValue("pass")
	if !s.cfg.VerifyPassword(u, p) {
		if s.limiter.RecordFailure() {
			writeJSONErr(w, http.StatusTooManyRequests, "5 tentativas incorretas. Login bloqueado por 60 segundos.")
			return
		}
		writeJSONErr(w, http.StatusOK, "Usuario ou senha invalidos")
		return
	}

	s.limiter.Reset()
	tok := s.sessions.Create()
	setSessionCookie(w, tok, 86400)
	writeJSONOk(w, nil)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if !requireCSRF(w, r) {
		return
	}
	s.sessions.Invalidate(extractSessionCookie(r))
	setSessionCookie(w, "", 0)
	writeJSONOk(w, nil)
}

func (s *Server) handleWifiScan(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r, false) {
		return
	}
	type netInfo struct {
		SSID string `json:"ssid"`
		RSSI int    `json:"rssi"`
		Open bool   `json:"open"`
	}
	snap := s.cfg.Snapshot()
	nets := []netInfo{}
	if snap.WifiSSID != "" {
		nets = append(nets, netInfo{SSID: snap.WifiSSID, RSSI: -42, Open: false})
	}
	// Stubbed network scan list for server environments without Wi-Fi radio
	stubNames := []netInfo{
		{SSID: "Rede-Local (Host)", RSSI: -45, Open: false},
		{SSID: "Ethernet / LAN", RSSI: -40, Open: true},
	}
	for _, st := range stubNames {
		if st.SSID != snap.WifiSSID {
			nets = append(nets, st)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"networks": nets,
	})
}

func (s *Server) handleSetupWifi(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r, true) {
		return
	}
	ssid := strings.TrimSpace(r.FormValue("ssid"))
	pass := r.FormValue("pass")
	useStatic := r.FormValue("useStatic") == "1"
	ipS := strings.TrimSpace(r.FormValue("ip"))
	gwS := strings.TrimSpace(r.FormValue("gw"))
	snS := strings.TrimSpace(r.FormValue("sn"))

	if len(ssid) == 0 || len(ssid) > 32 {
		writeJSONErr(w, http.StatusBadRequest, "SSID invalido")
		return
	}
	if useStatic {
		if net.ParseIP(ipS) == nil || net.ParseIP(gwS) == nil || net.ParseIP(snS) == nil {
			writeJSONErr(w, http.StatusBadRequest, "IP Estatico, Gateway ou Mascara invalidos")
			return
		}
	}

	_ = s.cfg.Update(func(c *config.AppConfig) {
		c.WifiSSID = config.TruncateString(ssid, 32)
		c.WifiPass = config.TruncateString(pass, 64)
		c.UseStaticIP = useStatic
		if useStatic {
			c.StaticIP = ipS
			c.Gateway = gwS
			c.Subnet = snS
		}
		c.WifiConfigured = true
	})

	snap := s.cfg.Snapshot()
	writeJSONOk(w, map[string]any{
		"ip":       s.getLocalIPStr(),
		"hostname": snap.Hostname,
	})
}

func (s *Server) handleSetupFinish(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r, true) {
		return
	}
	s.apSetupMode.Store(false)
	s.dns.SetCaptiveMode(false)
	if s.onFinish != nil {
		go s.onFinish()
	} else if s.blocklist.TotalDomains() == 0 {
		s.blocklist.StartSyncAsync(true)
	}
	writeJSONOk(w, nil)
}

// ============================================================================
// Dashboard, Protection & Clients
// ============================================================================

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r, false) {
		return
	}
	snap := s.cfg.Snapshot()
	st := s.stats.DashboardSnapshot()

	protActive := s.dns.IsProtectionActiveNow()
	pauseRem := s.dns.GetPauseRemainingSec()
	pmode := "on"
	if !snap.ProtectionEnabled {
		pmode = "off"
	} else if pauseRem > 300 {
		pmode = "pause30"
	} else if pauseRem > 0 {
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
	if !s.requireAuth(w, r, true) {
		return
	}
	ipS := strings.TrimSpace(r.FormValue("ip"))
	nm := strings.TrimSpace(r.FormValue("name"))
	policy := strings.TrimSpace(r.FormValue("policy"))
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
	s.stats.SetClientSettings(ipS, nm, icon, policy)
	if policy != "" {
		s.dns.ClearCache()
	}
	writeJSONOk(w, nil)
}

func (s *Server) handleProtection(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r, true) {
		return
	}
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

// ============================================================================
// Query Log, Lists, Rules, Parental & Settings
// ============================================================================

func (s *Server) handleQueryLog(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r, false) {
		return
	}
	view := r.URL.Query().Get("view")
	blkCnt, entries, blockedEntries := s.stats.QueryLogs(view)
	resp := map[string]any{
		"blockedCount": blkCnt,
	}
	if entries != nil {
		resp["entries"] = entries
	}
	if blockedEntries != nil {
		resp["blockedEntries"] = blockedEntries
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleGetLists(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r, false) {
		return
	}
	snap := s.cfg.Snapshot()
	_, fsTotal, fsFree := getStorageStats(s.cfg.DataDir())

	type listItem struct {
		Name     string `json:"name"`
		URL      string `json:"url"`
		Enabled  bool   `json:"enabled"`
		Count    uint32 `json:"count"`
		HTTPCode int16  `json:"httpCode"`
	}
	items := make([]listItem, 0, len(snap.Lists))
	for i, l := range snap.Lists {
		items = append(items, listItem{
			Name:     l.Name,
			URL:      l.URL,
			Enabled:  l.Enabled,
			Count:    l.DomainCount,
			HTTPCode: s.cfg.GetListStatus(i),
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"totalDomains":   s.blocklist.TotalDomains(),
		"listBytes":      s.blocklist.ListBytes(),
		"fsTotal":        fsTotal,
		"fsFree":         fsFree,
		"autoUpdateMode": snap.AutoUpdateMode,
		"lists":          items,
	})
}

func (s *Server) handleListToggle(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r, true) {
		return
	}
	idx, err := strconv.Atoi(r.FormValue("idx"))
	en := r.FormValue("enabled") == "1"
	snap := s.cfg.Snapshot()
	if err != nil || idx < 0 || idx >= len(snap.Lists) {
		writeJSONErr(w, http.StatusBadRequest, "Indice invalido")
		return
	}
	_ = s.cfg.Update(func(c *config.AppConfig) {
		if idx < len(c.Lists) {
			c.Lists[idx].Enabled = en
			if !en {
				c.Lists[idx].DomainCount = 0
				c.Lists[idx].LastUpdated = 0
			}
		}
	})
	if !en {
		s.cfg.SetListStatus(idx, 0)
	}
	s.blocklist.RequestBackgroundSync(!en)
	writeJSONOk(w, nil)
}

func (s *Server) handleListAdd(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r, true) {
		return
	}
	snap := s.cfg.Snapshot()
	if len(snap.Lists) >= config.MaxBlocklists {
		writeJSONErr(w, http.StatusBadRequest, "Limite maximo de 16 listas atingido")
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	rawURL := strings.TrimSpace(r.FormValue("url"))
	if name == "" || !config.IsSafePublicURL(rawURL, false) {
		writeJSONErr(w, http.StatusBadRequest, "URL invalida ou bloqueada por seguranca (use URL publica https://)")
		return
	}

	duplicate := false
	_ = s.cfg.Update(func(c *config.AppConfig) {
		for i := range c.Lists {
			if strings.EqualFold(c.Lists[i].URL, rawURL) {
				c.Lists[i].Enabled = true
				duplicate = true
				return
			}
		}
		if len(c.Lists) < config.MaxBlocklists {
			c.Lists = append(c.Lists, config.BlocklistSource{
				Name:    config.TruncateString(name, 39),
				URL:     config.TruncateString(rawURL, 191),
				Enabled: true,
			})
			s.cfg.SetListStatus(len(c.Lists)-1, 0)
		}
	})
	_ = duplicate
	s.blocklist.RequestBackgroundSync(false)
	writeJSONOk(w, nil)
}

func (s *Server) handleListDelete(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r, true) {
		return
	}
	idx, err := strconv.Atoi(r.FormValue("idx"))
	snap := s.cfg.Snapshot()
	if err != nil || idx < 0 || idx >= len(snap.Lists) {
		writeJSONErr(w, http.StatusBadRequest, "Indice invalido")
		return
	}
	_ = s.cfg.Update(func(c *config.AppConfig) {
		if idx < len(c.Lists) {
			c.Lists = append(c.Lists[:idx], c.Lists[idx+1:]...)
		}
	})
	s.cfg.ShiftListStatusOnDelete(idx)
	s.blocklist.RequestBackgroundSync(true)
	writeJSONOk(w, nil)
}

func (s *Server) handleListSchedule(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r, true) {
		return
	}
	m, _ := strconv.Atoi(r.FormValue("mode"))
	if m < 0 || m > 2 {
		m = 0
	}
	_ = s.cfg.Update(func(c *config.AppConfig) {
		c.AutoUpdateMode = uint8(m)
	})
	writeJSONOk(w, nil)
}

func (s *Server) handleSyncStart(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r, true) {
		return
	}
	if s.blocklist.StartSyncAsync(true) {
		s.dns.ClearCache()
		writeJSONOk(w, nil)
		return
	}
	writeJSONErr(w, http.StatusOK, s.blocklist.SyncStatus().Message)
}

func (s *Server) handleSyncStatus(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r, false) {
		return
	}
	writeJSON(w, http.StatusOK, s.blocklist.SyncStatus())
}

func (s *Server) handleGetRules(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r, false) {
		return
	}
	snap := s.cfg.Snapshot()
	writeJSON(w, http.StatusOK, map[string]any{
		"nativeMask":      snap.NativeTrackersMask,
		"categoriesMask":  snap.CategoriesMask,
		"appsMask":        snap.BlockedAppsMask,
		"youtubeRestrict": snap.YoutubeRestrictMode,
		"safeSearch":      snap.SafeSearchEnabled,
		"bedtimeEnabled":  snap.BedtimeEnabled,
		"bedtimeStart":    snap.BedtimeStartHour,
		"bedtimeEnd":      snap.BedtimeEndHour,
		"bedtimeActive":   s.blocklist.IsBedtimeNow(),
		"deny":            s.blocklist.ReadCustomDomains(false),
		"allow":           s.blocklist.ReadCustomDomains(true),
	})
}

func (s *Server) handleSaveParental(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r, true) {
		return
	}
	_ = r.ParseForm()
	_ = s.cfg.Update(func(c *config.AppConfig) {
		if r.Form.Has("ytMode") {
			m, _ := strconv.Atoi(r.Form.Get("ytMode"))
			if m < 0 || m > 2 {
				m = 0
			}
			c.YoutubeRestrictMode = uint8(m)
		}
		if r.Form.Has("safeSearch") {
			c.SafeSearchEnabled = r.Form.Get("safeSearch") == "1"
		}
		if r.Form.Has("bedEnabled") {
			c.BedtimeEnabled = r.Form.Get("bedEnabled") == "1"
		}
		if r.Form.Has("bedStart") {
			if h, err := strconv.Atoi(r.Form.Get("bedStart")); err == nil && h >= 0 && h <= 23 {
				c.BedtimeStartHour = uint8(h)
			}
		}
		if r.Form.Has("bedEnd") {
			if h, err := strconv.Atoi(r.Form.Get("bedEnd")); err == nil && h >= 0 && h <= 23 {
				c.BedtimeEndHour = uint8(h)
			}
		}
	})
	s.dns.ClearCache()
	writeJSONOk(w, nil)
}

func (s *Server) handleFilterToggle(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r, true) {
		return
	}
	grp := r.FormValue("group")
	bit, err := strconv.Atoi(r.FormValue("bit"))
	en := r.FormValue("enabled") == "1"
	if err != nil {
		writeJSONErr(w, http.StatusBadRequest, "Filtro invalido")
		return
	}

	valid := false
	_ = s.cfg.Update(func(c *config.AppConfig) {
		switch {
		case grp == "native" && bit >= 0 && bit < config.MaxNativeTrackers:
			valid = true
			if en {
				c.NativeTrackersMask |= uint16(1 << uint(bit))
			} else {
				c.NativeTrackersMask &^= uint16(1 << uint(bit))
			}
		case grp == "category" && bit >= 0 && bit < config.MaxCategories:
			valid = true
			if en {
				c.CategoriesMask |= uint16(1 << uint(bit))
			} else {
				c.CategoriesMask &^= uint16(1 << uint(bit))
			}
		case grp == "app" && bit >= 0 && bit < config.MaxAppsGames:
			valid = true
			if en {
				c.BlockedAppsMask |= uint32(1 << uint(bit))
			} else {
				c.BlockedAppsMask &^= uint32(1 << uint(bit))
			}
		}
	})
	if !valid {
		writeJSONErr(w, http.StatusBadRequest, "Filtro invalido")
		return
	}

	s.blocklist.RebuildBuiltinDomains()
	s.dns.ClearCache()
	if grp == "native" || (grp == "category" && bit < 3) {
		s.blocklist.RequestBackgroundSync(!en)
	}
	writeJSONOk(w, nil)
}

func (s *Server) handleRuleAdd(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r, true) {
		return
	}
	isAllow := r.FormValue("type") == "allow"
	dom := r.FormValue("domain")
	if s.blocklist.AddCustomDomain(isAllow, dom) {
		s.dns.ClearCache()
		writeJSONOk(w, nil)
		return
	}
	writeJSONErr(w, http.StatusOK, "Dominio invalido ou limite de regras atingido")
}

func (s *Server) handleRuleRemove(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r, true) {
		return
	}
	isAllow := r.FormValue("type") == "allow"
	dom := r.FormValue("domain")
	s.blocklist.RemoveCustomDomain(isAllow, dom)
	s.dns.ClearCache()
	writeJSONOk(w, nil)
}

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r, false) {
		return
	}
	snap := s.cfg.Snapshot()
	writeJSON(w, http.StatusOK, map[string]any{
		"upstreamMode":      snap.UpstreamMode,
		"dohUrl1":           snap.DohURL1,
		"dohUrl2":           snap.DohURL2,
		"upstream1":         snap.Upstream1,
		"upstream2":         snap.Upstream2,
		"blockMode":         snap.BlockMode,
		"cacheEnabled":      snap.CacheEnabled,
		"blockIPv6Ads":      snap.BlockIPv6Ads,
		"retentionDays":     snap.RetentionDays,
		"apSsid":            snap.APSSID,
		"apHidden":          snap.APHidden,
		"recoveryApEnabled": snap.RecoveryAPEnabled,
		"wifiSsid":          snap.WifiSSID,
		"hostname":          snap.Hostname,
		"useStaticIp":       snap.UseStaticIP,
		"staticIp":          snap.StaticIP,
		"gateway":           snap.Gateway,
		"subnet":            snap.Subnet,
		"adminUser":         snap.AdminUser,
	})
}

func (s *Server) handleSaveDNSSettings(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r, true) {
		return
	}
	mode := uint8(0)
	if r.FormValue("upmode") == "1" {
		mode = 1
	}
	doh1 := strings.TrimSpace(r.FormValue("doh1"))
	doh2 := strings.TrimSpace(r.FormValue("doh2"))
	up1 := strings.TrimSpace(r.FormValue("up1"))
	up2 := strings.TrimSpace(r.FormValue("up2"))

	if mode == 0 {
		if _, ok := dnsserver.ParseDohURL(doh1); !ok {
			writeJSONErr(w, http.StatusBadRequest, "URL DoH Primaria invalida (use URL publica https://.../dns-query)")
			return
		}
		if doh2 != "" {
			if _, ok := dnsserver.ParseDohURL(doh2); !ok {
				writeJSONErr(w, http.StatusBadRequest, "URL DoH Secundaria invalida (use URL publica https://...)")
				return
			}
		}
	}

	bmode := uint8(0)
	if r.FormValue("bmode") == "1" {
		bmode = 1
	}
	cacheEn := r.FormValue("cache") == "1"
	ipv6En := r.FormValue("ipv6") == "1"

	_ = s.cfg.Update(func(c *config.AppConfig) {
		c.UpstreamMode = mode
		c.DohURL1 = config.TruncateString(doh1, 159)
		c.DohURL2 = config.TruncateString(doh2, 159)
		if net.ParseIP(up1) != nil {
			c.Upstream1 = up1
		}
		if net.ParseIP(up2) != nil {
			c.Upstream2 = up2
		}
		c.BlockMode = bmode
		c.CacheEnabled = cacheEn
		c.BlockIPv6Ads = ipv6En
	})
	s.dns.NotifyUpstreamConfigChanged()
	writeJSONOk(w, nil)
}

func (s *Server) handleSaveRetention(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r, true) {
		return
	}
	d, _ := strconv.Atoi(r.FormValue("days"))
	if d < 1 {
		d = 1
	}
	if d > config.MaxHistoryDays {
		d = config.MaxHistoryDays
	}
	_ = s.cfg.Update(func(c *config.AppConfig) {
		c.RetentionDays = uint16(d)
	})
	s.stats.ApplyRetentionPruning()
	s.stats.SaveToDisk()
	writeJSONOk(w, nil)
}

func (s *Server) handleSaveAPSecurity(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r, true) {
		return
	}
	ssid := strings.TrimSpace(r.FormValue("apSsid"))
	pass := r.FormValue("apPass")
	hidden := r.FormValue("apHidden") == "1"
	recAP := r.FormValue("recAp") == "1"

	if len(ssid) < 1 || len(ssid) > 32 {
		writeJSONErr(w, http.StatusBadRequest, "Nome do AP deve ter entre 1 e 32 caracteres")
		return
	}
	if len(pass) > 0 && (len(pass) < 8 || len(pass) > 63) {
		writeJSONErr(w, http.StatusBadRequest, "Senha WPA2 deve ter entre 8 e 63 caracteres")
		return
	}

	_ = s.cfg.Update(func(c *config.AppConfig) {
		c.APSSID = ssid
		if len(pass) >= 8 {
			c.APPass = pass
		}
		c.APHidden = hidden
		c.RecoveryAPEnabled = recAP
	})
	writeJSONOk(w, nil)
}

func (s *Server) handleClearCache(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r, true) {
		return
	}
	s.dns.ClearCache()
	writeJSONOk(w, nil)
}

func (s *Server) handleSaveNetworkSettings(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r, true) {
		return
	}
	ssid := strings.TrimSpace(r.FormValue("ssid"))
	pass := r.FormValue("pass")
	host := strings.TrimSpace(r.FormValue("host"))
	useStatic := r.FormValue("useStatic") == "1"
	ipS := strings.TrimSpace(r.FormValue("ip"))
	gwS := strings.TrimSpace(r.FormValue("gw"))
	snS := strings.TrimSpace(r.FormValue("sn"))

	if host != "" {
		if len(host) > 30 {
			writeJSONErr(w, http.StatusBadRequest, "Hostname invalido (maximo 30 caracteres)")
			return
		}
		for i := 0; i < len(host); i++ {
			c := host[i]
			isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
			if !isAlphaNum && c != '-' {
				writeJSONErr(w, http.StatusBadRequest, "Hostname invalido (use apenas letras, numeros e hifen)")
				return
			}
		}
	}
	if useStatic {
		if net.ParseIP(ipS) == nil || net.ParseIP(gwS) == nil || net.ParseIP(snS) == nil {
			writeJSONErr(w, http.StatusBadRequest, "IP estatico, Gateway ou Mascara invalidos")
			return
		}
	}

	_ = s.cfg.Update(func(c *config.AppConfig) {
		if ssid != "" {
			c.WifiSSID = config.TruncateString(ssid, 32)
		}
		if pass != "" {
			c.WifiPass = config.TruncateString(pass, 64)
		}
		if host != "" {
			c.Hostname = host
		}
		c.UseStaticIP = useStatic
		if useStatic {
			c.StaticIP = ipS
			c.Gateway = gwS
			c.Subnet = snS
		}
		c.WifiConfigured = true
	})
	s.stats.SaveToDisk()
	if s.onReboot != nil {
		go s.onReboot()
	}
	writeJSONOk(w, nil)
}

func (s *Server) handleSaveAccountSettings(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r, true) {
		return
	}
	u := strings.TrimSpace(r.FormValue("user"))
	p := r.FormValue("pass")
	if len(u) < 3 || len(p) < 4 {
		writeJSONErr(w, http.StatusBadRequest, "Usuario >= 3 e senha >= 4 caracteres")
		return
	}
	if err := s.cfg.SetAdminCredentials(u, p); err != nil {
		writeJSONErr(w, http.StatusInternalServerError, "Erro ao atualizar credenciais")
		return
	}
	s.sessions.InvalidateAll()
	tok := s.sessions.Create()
	setSessionCookie(w, tok, 86400)
	writeJSONOk(w, nil)
}

func (s *Server) handleGetLocalDNS(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r, false) {
		return
	}
	records := []localdns.Record{}
	if s.localDNS != nil {
		records = s.localDNS.List()
	}
	domains := s.cfg.Snapshot().WebhookDomains
	if domains == nil {
		domains = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"webhookAddr":    s.webhookAddr,
		"webhookEnabled": s.webhookAddr != "",
		"webhookDomains": domains,
		"records":        records,
	})
}

func (s *Server) handleLocalDNSAdd(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r, true) {
		return
	}
	if s.localDNS == nil {
		writeJSONErr(w, http.StatusServiceUnavailable, "DNS local indisponivel")
		return
	}
	dnsName := strings.TrimSpace(r.FormValue("dnsName"))
	rtype := strings.ToUpper(strings.TrimSpace(r.FormValue("recordType")))
	rawTarget := strings.TrimSpace(r.FormValue("target"))
	ttl := localdns.DefaultTTL
	if rawTTL := strings.TrimSpace(r.FormValue("ttl")); rawTTL != "" {
		if v, err := strconv.Atoi(rawTTL); err == nil && v >= 10 && v <= 86400 {
			ttl = uint32(v)
		}
	}

	var targets []string
	if rtype == "TXT" {
		if rawTarget != "" {
			targets = []string{rawTarget}
		}
	} else {
		for _, part := range strings.Split(rawTarget, ",") {
			if t := strings.TrimSpace(part); t != "" {
				targets = append(targets, t)
			}
		}
	}

	err := s.localDNS.Upsert(localdns.Record{
		DNSName:    dnsName,
		RecordType: rtype,
		Targets:    targets,
		TTL:        ttl,
		ManagedBy:  "manual",
	})
	if err != nil {
		writeJSONErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.dns.ClearCache()
	writeJSONOk(w, nil)
}

func (s *Server) handleLocalDNSDelete(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r, true) {
		return
	}
	if s.localDNS == nil {
		writeJSONErr(w, http.StatusServiceUnavailable, "DNS local indisponivel")
		return
	}
	dnsName := strings.TrimSpace(r.FormValue("dnsName"))
	rtype := strings.TrimSpace(r.FormValue("recordType"))
	setID := strings.TrimSpace(r.FormValue("setIdentifier"))
	if err := s.localDNS.Delete(dnsName, rtype, setID); err != nil {
		writeJSONErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.dns.ClearCache()
	writeJSONOk(w, nil)
}

func (s *Server) handleSaveWebhookConfig(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r, true) {
		return
	}
	raw := r.FormValue("domains")
	var domains []string
	for _, part := range strings.Split(raw, ",") {
		d := strings.ToLower(strings.Trim(strings.TrimSpace(part), "."))
		if d != "" {
			domains = append(domains, d)
		}
	}
	_ = s.cfg.Update(func(c *config.AppConfig) {
		c.WebhookDomains = domains
	})
	writeJSONOk(w, nil)
}

// ============================================================================
// Prometheus /metrics, Conditional Forwarding, and Backup & Restore
// ============================================================================

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if s.metricsToken != "" {
		auth := r.Header.Get("Authorization")
		const prefix = "Bearer "
		if !strings.HasPrefix(auth, prefix) || !config.ConstantTimeEqual(strings.TrimSpace(auth[len(prefix):]), s.metricsToken) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
	}
	ms := s.stats.MetricsSnapshot()
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)

	allowedNonSpecial := uint32(0)
	nonAllowed := ms.BlockedQueries + ms.CachedQueries + ms.WhitelistedQueries + ms.SafeRedirectCount
	if ms.TotalQueries >= nonAllowed {
		allowedNonSpecial = ms.TotalQueries - nonAllowed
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
	b.WriteString("# HELP dns_block_queries_total Total DNS queries processed by status.\n")
	b.WriteString("# TYPE dns_block_queries_total counter\n")
	fmt.Fprintf(&b, "dns_block_queries_total{status=\"allowed\"} %d\n", allowedNonSpecial)
	fmt.Fprintf(&b, "dns_block_queries_total{status=\"blocked\"} %d\n", ms.BlockedQueries)
	fmt.Fprintf(&b, "dns_block_queries_total{status=\"cached\"} %d\n", ms.CachedQueries)
	fmt.Fprintf(&b, "dns_block_queries_total{status=\"whitelisted\"} %d\n", ms.WhitelistedQueries)
	fmt.Fprintf(&b, "dns_block_queries_total{status=\"safe_redirect\"} %d\n", ms.SafeRedirectCount)

	b.WriteString("# HELP dns_block_blocked_queries_total Blocked DNS queries by reason.\n")
	b.WriteString("# TYPE dns_block_blocked_queries_total counter\n")
	fmt.Fprintf(&b, "dns_block_blocked_queries_total{reason=\"list\"} %d\n", ms.BlockedByReason[stats.QSBlockedList])
	fmt.Fprintf(&b, "dns_block_blocked_queries_total{reason=\"custom\"} %d\n", ms.BlockedByReason[stats.QSBlockedCustom])
	fmt.Fprintf(&b, "dns_block_blocked_queries_total{reason=\"app\"} %d\n", ms.BlockedByReason[stats.QSBlockedApp])
	fmt.Fprintf(&b, "dns_block_blocked_queries_total{reason=\"native\"} %d\n", ms.BlockedByReason[stats.QSBlockedNative])
	fmt.Fprintf(&b, "dns_block_blocked_queries_total{reason=\"category\"} %d\n", ms.BlockedByReason[stats.QSBlockedCategory])
	fmt.Fprintf(&b, "dns_block_blocked_queries_total{reason=\"bedtime\"} %d\n", ms.BlockedByReason[stats.QSBlockedBedtime])

	b.WriteString("# HELP dns_block_upstream_doh_queries_total Queries answered by encrypted DoH upstream.\n")
	b.WriteString("# TYPE dns_block_upstream_doh_queries_total counter\n")
	fmt.Fprintf(&b, "dns_block_upstream_doh_queries_total %d\n", s.dns.DoHQueriesServed())

	b.WriteString("# HELP dns_block_upstream_doh_errors_total Failed DoH upstream attempts.\n")
	b.WriteString("# TYPE dns_block_upstream_doh_errors_total counter\n")
	fmt.Fprintf(&b, "dns_block_upstream_doh_errors_total %d\n", s.dns.DoHErrors())

	b.WriteString("# HELP dns_block_servfail_total SERVFAIL responses sent to clients.\n")
	b.WriteString("# TYPE dns_block_servfail_total counter\n")
	fmt.Fprintf(&b, "dns_block_servfail_total %d\n", s.dns.ServFailCount())

	b.WriteString("# HELP dns_block_avg_latency_ms Average DNS query latency in milliseconds.\n")
	b.WriteString("# TYPE dns_block_avg_latency_ms gauge\n")
	fmt.Fprintf(&b, "dns_block_avg_latency_ms %.3f\n", ms.AvgLatencyMs)

	b.WriteString("# HELP dns_block_cache_entries Current number of active entries in DNS cache.\n")
	b.WriteString("# TYPE dns_block_cache_entries gauge\n")
	fmt.Fprintf(&b, "dns_block_cache_entries %d\n", s.dns.CacheUsedCount())

	b.WriteString("# HELP dns_block_cache_capacity Maximum DNS cache capacity.\n")
	b.WriteString("# TYPE dns_block_cache_capacity gauge\n")
	fmt.Fprintf(&b, "dns_block_cache_capacity %d\n", dnsserver.DNSCacheSlots)

	b.WriteString("# HELP dns_block_blocklist_domains Total unique domains loaded from blocklists.\n")
	b.WriteString("# TYPE dns_block_blocklist_domains gauge\n")
	fmt.Fprintf(&b, "dns_block_blocklist_domains %d\n", s.blocklist.TotalDomains())

	b.WriteString("# HELP dns_block_local_dns_records Total local DNS records (manual and external-dns).\n")
	b.WriteString("# TYPE dns_block_local_dns_records gauge\n")
	fmt.Fprintf(&b, "dns_block_local_dns_records %d\n", localRecords)

	b.WriteString("# HELP dns_block_protection_active Whether DNS filtering is currently active (1=yes, 0=no).\n")
	b.WriteString("# TYPE dns_block_protection_active gauge\n")
	fmt.Fprintf(&b, "dns_block_protection_active %d\n", protActive)

	b.WriteString("# HELP dns_block_uptime_seconds Server uptime in seconds.\n")
	b.WriteString("# TYPE dns_block_uptime_seconds gauge\n")
	fmt.Fprintf(&b, "dns_block_uptime_seconds %d\n", s.uptimeSec())

	b.WriteString("# HELP dns_block_mem_alloc_bytes Current Go heap bytes allocated.\n")
	b.WriteString("# TYPE dns_block_mem_alloc_bytes gauge\n")
	fmt.Fprintf(&b, "dns_block_mem_alloc_bytes %d\n", mem.Alloc)

	b.WriteString("# HELP dns_block_goroutines Current number of active goroutines.\n")
	b.WriteString("# TYPE dns_block_goroutines gauge\n")
	fmt.Fprintf(&b, "dns_block_goroutines %d\n", runtime.NumGoroutine())

	addSecurityHeaders(w)
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(b.String()))
}

func validateForwardUpstream(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false
	}
	if ip := net.ParseIP(raw); ip != nil {
		return ip.String(), true
	}
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil {
		return "", false
	}
	if net.ParseIP(host) == nil {
		return "", false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", false
	}
	return net.JoinHostPort(host, portStr), true
}

func (s *Server) handleGetForwarding(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r, false) {
		return
	}
	rules := s.cfg.Snapshot().ConditionalForwards
	if rules == nil {
		rules = []config.ConditionalForward{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"rules": rules,
	})
}

func (s *Server) handleForwardingAdd(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r, true) {
		return
	}
	dom, ok := localdns.NormalizeDNSName(r.FormValue("domain"))
	if !ok || strings.HasPrefix(dom, "*.") {
		writeJSONErr(w, http.StatusBadRequest, "Dominio/zona invalido (ex: ts.net ou 168.192.in-addr.arpa)")
		return
	}
	up, ok := validateForwardUpstream(r.FormValue("upstream"))
	if !ok {
		writeJSONErr(w, http.StatusBadRequest, "Servidor DNS invalido (use IP ou IP:porta, ex: 100.100.100.100)")
		return
	}

	_ = s.cfg.Update(func(c *config.AppConfig) {
		for i := range c.ConditionalForwards {
			if strings.EqualFold(c.ConditionalForwards[i].Domain, dom) {
				c.ConditionalForwards[i].Upstream = up
				return
			}
		}
		c.ConditionalForwards = append(c.ConditionalForwards, config.ConditionalForward{
			Domain:   dom,
			Upstream: up,
		})
	})
	s.dns.ClearCache()
	writeJSONOk(w, nil)
}

func (s *Server) handleForwardingDelete(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r, true) {
		return
	}
	dom := strings.ToLower(strings.Trim(strings.TrimSpace(r.FormValue("domain")), "."))
	_ = s.cfg.Update(func(c *config.AppConfig) {
		kept := c.ConditionalForwards[:0]
		for _, rule := range c.ConditionalForwards {
			if !strings.EqualFold(rule.Domain, dom) {
				kept = append(kept, rule)
			}
		}
		c.ConditionalForwards = kept
	})
	s.dns.ClearCache()
	writeJSONOk(w, nil)
}

type backupBundle struct {
	Version      int                   `json:"version"`
	ExportedAt   string                `json:"exportedAt"`
	Config       config.AppConfig      `json:"config"`
	LocalRecords []localdns.Record     `json:"localRecords"`
	AllowDomains []string              `json:"allowDomains"`
	DenyDomains  []string              `json:"denyDomains"`
	Clients      []stats.KnownClient   `json:"clients"`
}

func (s *Server) handleSystemBackup(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r, false) {
		return
	}
	cfgSnap := s.cfg.Snapshot()
	// Strip sensitive credentials so backup files are safe to store/share across replicas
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

	addSecurityHeaders(w)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="dns-block-backup.json"`)
	w.WriteHeader(http.StatusOK)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(bundle)
}

func (s *Server) handleSystemRestore(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r, true) {
		return
	}
	var bundle backupBundle
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&bundle); err != nil {
		writeJSONErr(w, http.StatusBadRequest, "Arquivo de backup JSON invalido")
		return
	}
	if bundle.Version != 1 {
		writeJSONErr(w, http.StatusBadRequest, "Versao de backup nao suportada")
		return
	}

	// Validate DoH URLs and blocklist URLs for SSRF safety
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

	// Restore config while preserving current admin credentials & setup state
	_ = s.cfg.Update(func(c *config.AppConfig) {
		savedAcc := c.AccountCreated
		savedUser := c.AdminUser
		savedSalt := c.PassSalt
		savedHash := c.PassHash
		savedWifiPass := c.WifiPass
		savedAPPass := c.APPass

		*c = bundle.Config
		c.AccountCreated = savedAcc
		c.AdminUser = savedUser
		c.PassSalt = savedSalt
		c.PassHash = savedHash
		c.WifiPass = savedWifiPass
		c.APPass = savedAPPass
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

func (s *Server) handleResetStats(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r, true) {
		return
	}
	s.stats.ResetAll()
	writeJSONOk(w, nil)
}

func (s *Server) handleReboot(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r, true) {
		return
	}
	s.stats.SaveToDisk()
	if s.onReboot != nil {
		go s.onReboot()
	}
	writeJSONOk(w, nil)
}

func (s *Server) handleFactoryReset(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r, true) {
		return
	}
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
