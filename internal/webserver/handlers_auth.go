package webserver

import (
	"fmt"
	"net"
	"net/http"
	"strings"

	"dns-block/internal/config"
)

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
	setSessionCookie(w, s.sessions.Create(), 86400)
	writeJSONOk(w, nil)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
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
	setSessionCookie(w, s.sessions.Create(), 86400)
	writeJSONOk(w, nil)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	s.sessions.Invalidate(extractSessionCookie(r))
	setSessionCookie(w, "", 0)
	writeJSONOk(w, nil)
}

func (s *Server) handleWifiScan(w http.ResponseWriter, _ *http.Request) {
	type netInfo struct {
		SSID string `json:"ssid"`
		RSSI int    `json:"rssi"`
		Open bool   `json:"open"`
	}
	snap := s.cfg.Snapshot()
	var nets []netInfo
	if snap.WifiSSID != "" {
		nets = append(nets, netInfo{SSID: snap.WifiSSID, RSSI: -42})
	}
	for _, fallback := range []netInfo{
		{SSID: "Rede-Local (Host)", RSSI: -45},
		{SSID: "Ethernet / LAN", RSSI: -40, Open: true},
	} {
		if fallback.SSID != snap.WifiSSID {
			nets = append(nets, fallback)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"networks": nets,
	})
}

func (s *Server) handleSetupWifi(w http.ResponseWriter, r *http.Request) {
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
	if useStatic && (net.ParseIP(ipS) == nil || net.ParseIP(gwS) == nil || net.ParseIP(snS) == nil) {
		writeJSONErr(w, http.StatusBadRequest, "IP Estatico, Gateway ou Mascara invalidos")
		return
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

	writeJSONOk(w, map[string]any{
		"ip":       s.getLocalIPStr(),
		"hostname": s.cfg.Snapshot().Hostname,
	})
}

func (s *Server) handleSetupFinish(w http.ResponseWriter, _ *http.Request) {
	s.apSetupMode.Store(false)
	s.dns.SetCaptiveMode(false)
	if s.onFinish != nil {
		go s.onFinish()
	} else if s.blocklist.TotalDomains() == 0 {
		s.blocklist.StartSyncAsync(true)
	}
	writeJSONOk(w, nil)
}
