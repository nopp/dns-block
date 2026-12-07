package webserver

import (
	"net"
	"net/http"
	"strconv"
	"strings"

	"dns-block/internal/config"
	"dns-block/internal/dnsserver"
	"dns-block/internal/localdns"
)

func (s *Server) handleGetSettings(w http.ResponseWriter, _ *http.Request) {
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
		c.CacheEnabled = r.FormValue("cache") == "1"
		c.BlockIPv6Ads = r.FormValue("ipv6") == "1"
	})
	s.dns.NotifyUpstreamConfigChanged()
	writeJSONOk(w, nil)
}

func (s *Server) handleSaveRetention(w http.ResponseWriter, r *http.Request) {
	d, _ := strconv.Atoi(r.FormValue("days"))
	d = min(max(d, 1), config.MaxHistoryDays)

	_ = s.cfg.Update(func(c *config.AppConfig) { c.RetentionDays = uint16(d) })
	s.stats.ApplyRetentionPruning()
	s.stats.SaveToDisk()
	writeJSONOk(w, nil)
}

func (s *Server) handleSaveAPSecurity(w http.ResponseWriter, r *http.Request) {
	ssid := strings.TrimSpace(r.FormValue("apSsid"))
	pass := r.FormValue("apPass")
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
		c.APHidden = r.FormValue("apHidden") == "1"
		c.RecoveryAPEnabled = r.FormValue("recAp") == "1"
	})
	writeJSONOk(w, nil)
}

func (s *Server) handleClearCache(w http.ResponseWriter, _ *http.Request) {
	s.dns.ClearCache()
	writeJSONOk(w, nil)
}

func (s *Server) handleSaveNetworkSettings(w http.ResponseWriter, r *http.Request) {
	ssid := strings.TrimSpace(r.FormValue("ssid"))
	pass := r.FormValue("pass")
	host := strings.TrimSpace(r.FormValue("host"))
	useStatic := r.FormValue("useStatic") == "1"
	ipS := strings.TrimSpace(r.FormValue("ip"))
	gwS := strings.TrimSpace(r.FormValue("gw"))
	snS := strings.TrimSpace(r.FormValue("sn"))

	if host != "" && !isValidHostname(host) {
		writeJSONErr(w, http.StatusBadRequest, "Hostname invalido (use apenas letras, numeros e hifen, max 30 caracteres)")
		return
	}
	if useStatic && (net.ParseIP(ipS) == nil || net.ParseIP(gwS) == nil || net.ParseIP(snS) == nil) {
		writeJSONErr(w, http.StatusBadRequest, "IP estatico, Gateway ou Mascara invalidos")
		return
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

func isValidHostname(host string) bool {
	if len(host) > 30 {
		return false
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

func (s *Server) handleSaveAccountSettings(w http.ResponseWriter, r *http.Request) {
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
	setSessionCookie(w, s.sessions.Create(), 86400)
	writeJSONOk(w, nil)
}

func (s *Server) handleGetLocalDNS(w http.ResponseWriter, _ *http.Request) {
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
	if s.localDNS == nil {
		writeJSONErr(w, http.StatusServiceUnavailable, "DNS local indisponivel")
		return
	}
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
		DNSName:    strings.TrimSpace(r.FormValue("dnsName")),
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
	if s.localDNS == nil {
		writeJSONErr(w, http.StatusServiceUnavailable, "DNS local indisponivel")
		return
	}
	err := s.localDNS.Delete(
		strings.TrimSpace(r.FormValue("dnsName")),
		strings.TrimSpace(r.FormValue("recordType")),
		strings.TrimSpace(r.FormValue("setIdentifier")),
	)
	if err != nil {
		writeJSONErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.dns.ClearCache()
	writeJSONOk(w, nil)
}

func (s *Server) handleSaveWebhookConfig(w http.ResponseWriter, r *http.Request) {
	var domains []string
	for _, part := range strings.Split(r.FormValue("domains"), ",") {
		if d := strings.ToLower(strings.Trim(strings.TrimSpace(part), ".")); d != "" {
			domains = append(domains, d)
		}
	}
	_ = s.cfg.Update(func(c *config.AppConfig) { c.WebhookDomains = domains })
	writeJSONOk(w, nil)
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
	if err != nil || net.ParseIP(host) == nil {
		return "", false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", false
	}
	return net.JoinHostPort(host, portStr), true
}

func (s *Server) handleGetForwarding(w http.ResponseWriter, _ *http.Request) {
	rules := s.cfg.Snapshot().ConditionalForwards
	if rules == nil {
		rules = []config.ConditionalForward{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": rules})
}

func (s *Server) handleForwardingAdd(w http.ResponseWriter, r *http.Request) {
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
