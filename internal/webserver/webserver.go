package webserver

import (
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"dns-block/internal/blocklist"
	"dns-block/internal/config"
	"dns-block/internal/dnsserver"
	"dns-block/internal/localdns"
	"dns-block/internal/stats"
)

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

type Options struct {
	LocalIPFn    func() net.IP
	LocalDNS     *localdns.Store
	WebhookAddr  string
	MetricsToken string
	APSetupMode  bool
	OnFinish     func()
	OnReboot     func()
}

func NewServer(
	cfg *config.Store,
	sessions *config.SessionStore,
	st *stats.Engine,
	bl *blocklist.Engine,
	ds *dnsserver.Server,
	opts Options,
) *Server {
	s := &Server{
		cfg:          cfg,
		sessions:     sessions,
		limiter:      config.NewLoginRateLimiter(),
		stats:        st,
		blocklist:    bl,
		dns:          ds,
		localDNS:     opts.LocalDNS,
		startTime:    time.Now(),
		localIPFn:    opts.LocalIPFn,
		webhookAddr:  opts.WebhookAddr,
		metricsToken: strings.TrimSpace(opts.MetricsToken),
		onFinish:     opts.OnFinish,
		onReboot:     opts.OnReboot,
		mux:          http.NewServeMux(),
	}
	s.apSetupMode.Store(opts.APSetupMode)
	s.registerRoutes()
	return s
}

func (s *Server) SetAPSetupMode(v bool) { s.apSetupMode.Store(v) }

func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		s.mux.ServeHTTP(w, r)
	})
}

func (s *Server) registerRoutes() {
	// Static assets & captive-portal probe paths
	s.mux.HandleFunc("/", s.handleRootOrNotFound)
	s.mux.HandleFunc("/logo-full.png", serveStaticPNG(logoFullPNG))
	s.mux.HandleFunc("/logo-icon.png", serveStaticPNG(logoIconPNG))
	s.mux.HandleFunc("/favicon.ico", serveStaticPNG(logoIconPNG))
	s.mux.HandleFunc("/generate_204", s.handleNotFound)
	s.mux.HandleFunc("/hotspot-detect.html", s.handleNotFound)
	s.mux.HandleFunc("/ncsi.txt", s.handleNotFound)
	s.mux.HandleFunc("/connecttest.txt", s.handleNotFound)

	// Prometheus metrics (optional Bearer token auth inside handler)
	s.mux.HandleFunc("/metrics", onlyMethod(http.MethodGet, s.handleMetrics))

	// Public / onboarding / session routes
	s.mux.HandleFunc("/api/status", onlyMethod(http.MethodGet, s.handleAPIStatus))
	s.mux.HandleFunc("/api/setup/account", s.csrfPOST(s.handleSetupAccount))
	s.mux.HandleFunc("/api/login", s.csrfPOST(s.handleLogin))
	s.mux.HandleFunc("/api/logout", s.csrfPOST(s.handleLogout))
	s.mux.HandleFunc("/api/setup/wifi", s.authPOST(s.handleSetupWifi))
	s.mux.HandleFunc("/api/setup/finish", s.authPOST(s.handleSetupFinish))
	s.mux.HandleFunc("/api/wifi/scan", s.authGET(s.handleWifiScan))

	// Dashboard, devices & query log
	s.mux.HandleFunc("/api/dashboard", s.authGET(s.handleDashboard))
	s.mux.HandleFunc("/api/clients/rename", s.authPOST(s.handleRenameClient))
	s.mux.HandleFunc("/api/protection", s.authPOST(s.handleProtection))
	s.mux.HandleFunc("/api/querylog", s.authGET(s.handleQueryLog))

	// Blocklists, sync, parental controls & rules
	s.mux.HandleFunc("/api/lists", s.authGET(s.handleGetLists))
	s.mux.HandleFunc("/api/lists/toggle", s.authPOST(s.handleListToggle))
	s.mux.HandleFunc("/api/lists/add", s.authPOST(s.handleListAdd))
	s.mux.HandleFunc("/api/lists/delete", s.authPOST(s.handleListDelete))
	s.mux.HandleFunc("/api/lists/schedule", s.authPOST(s.handleListSchedule))
	s.mux.HandleFunc("/api/sync/start", s.authPOST(s.handleSyncStart))
	s.mux.HandleFunc("/api/sync/status", s.authGET(s.handleSyncStatus))
	s.mux.HandleFunc("/api/rules", s.authGET(s.handleGetRules))
	s.mux.HandleFunc("/api/parental", s.authPOST(s.handleSaveParental))
	s.mux.HandleFunc("/api/filters/toggle", s.authPOST(s.handleFilterToggle))
	s.mux.HandleFunc("/api/rules/add", s.authPOST(s.handleRuleAdd))
	s.mux.HandleFunc("/api/rules/remove", s.authPOST(s.handleRuleRemove))

	// Settings, local DNS & conditional forwarding
	s.mux.HandleFunc("/api/settings", s.authGET(s.handleGetSettings))
	s.mux.HandleFunc("/api/settings/dns", s.authPOST(s.handleSaveDNSSettings))
	s.mux.HandleFunc("/api/settings/retention", s.authPOST(s.handleSaveRetention))
	s.mux.HandleFunc("/api/settings/ap", s.authPOST(s.handleSaveAPSecurity))
	s.mux.HandleFunc("/api/cache/clear", s.authPOST(s.handleClearCache))
	s.mux.HandleFunc("/api/settings/network", s.authPOST(s.handleSaveNetworkSettings))
	s.mux.HandleFunc("/api/settings/account", s.authPOST(s.handleSaveAccountSettings))
	s.mux.HandleFunc("/api/localdns", s.authGET(s.handleGetLocalDNS))
	s.mux.HandleFunc("/api/localdns/add", s.authPOST(s.handleLocalDNSAdd))
	s.mux.HandleFunc("/api/localdns/delete", s.authPOST(s.handleLocalDNSDelete))
	s.mux.HandleFunc("/api/localdns/webhook-config", s.authPOST(s.handleSaveWebhookConfig))
	s.mux.HandleFunc("/api/forwarding", s.authGET(s.handleGetForwarding))
	s.mux.HandleFunc("/api/forwarding/add", s.authPOST(s.handleForwardingAdd))
	s.mux.HandleFunc("/api/forwarding/delete", s.authPOST(s.handleForwardingDelete))

	// System maintenance & backup/restore
	s.mux.HandleFunc("/api/system/backup", s.authGET(s.handleSystemBackup))
	s.mux.HandleFunc("/api/system/restore", s.authPOST(s.handleSystemRestore))
	s.mux.HandleFunc("/api/system/reset-stats", s.authPOST(s.handleResetStats))
	s.mux.HandleFunc("/api/system/reboot", s.authPOST(s.handleReboot))
	s.mux.HandleFunc("/api/system/factory-reset", s.authPOST(s.handleFactoryReset))
}

func onlyMethod(method string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != method {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		h(w, r)
	}
}

func (s *Server) csrfPOST(h http.HandlerFunc) http.HandlerFunc {
	return onlyMethod(http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Requested-With") != "dns-block" {
			writeJSONErr(w, http.StatusForbidden, "Requisicao bloqueada (protecao CSRF)")
			return
		}
		h(w, r)
	})
}

func (s *Server) authGET(h http.HandlerFunc) http.HandlerFunc {
	return onlyMethod(http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
		if !s.isAuthenticated(r) {
			writeJSONErr(w, http.StatusUnauthorized, "Nao autorizado")
			return
		}
		h(w, r)
	})
}

func (s *Server) authPOST(h http.HandlerFunc) http.HandlerFunc {
	return s.csrfPOST(func(w http.ResponseWriter, r *http.Request) {
		if !s.isAuthenticated(r) {
			writeJSONErr(w, http.StatusUnauthorized, "Nao autorizado")
			return
		}
		h(w, r)
	})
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

func (s *Server) handleRootOrNotFound(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		s.handleNotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(webUIHTML)
	}
}

func serveStaticPNG(data []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Header().Set("Content-Type", "image/png")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write(data)
		}
	}
}

func (s *Server) handleNotFound(w http.ResponseWriter, r *http.Request) {
	if s.apSetupMode.Load() {
		http.Redirect(w, r, "http://"+s.getLocalIPStr()+"/", http.StatusFound)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte("404 Not Found"))
}
