package webserver

import (
	"net/http"
	"strconv"
	"strings"

	"dns-block/internal/config"
)

func (s *Server) handleGetLists(w http.ResponseWriter, _ *http.Request) {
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
	idx, err := strconv.Atoi(r.FormValue("idx"))
	en := r.FormValue("enabled") == "1"
	if err != nil || idx < 0 || idx >= len(s.cfg.Snapshot().Lists) {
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
	if len(s.cfg.Snapshot().Lists) >= config.MaxBlocklists {
		writeJSONErr(w, http.StatusBadRequest, "Limite maximo de 16 listas atingido")
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	rawURL := strings.TrimSpace(r.FormValue("url"))
	if name == "" || !config.IsSafePublicURL(rawURL, false) {
		writeJSONErr(w, http.StatusBadRequest, "URL invalida ou bloqueada por seguranca (use URL publica https://)")
		return
	}

	_ = s.cfg.Update(func(c *config.AppConfig) {
		for i := range c.Lists {
			if strings.EqualFold(c.Lists[i].URL, rawURL) {
				c.Lists[i].Enabled = true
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
	s.blocklist.RequestBackgroundSync(false)
	writeJSONOk(w, nil)
}

func (s *Server) handleListDelete(w http.ResponseWriter, r *http.Request) {
	idx, err := strconv.Atoi(r.FormValue("idx"))
	if err != nil || idx < 0 || idx >= len(s.cfg.Snapshot().Lists) {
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
	m, _ := strconv.Atoi(r.FormValue("mode"))
	if m < 0 || m > 2 {
		m = 0
	}
	_ = s.cfg.Update(func(c *config.AppConfig) { c.AutoUpdateMode = uint8(m) })
	writeJSONOk(w, nil)
}

func (s *Server) handleSyncStart(w http.ResponseWriter, _ *http.Request) {
	if s.blocklist.StartSyncAsync(true) {
		s.dns.ClearCache()
		writeJSONOk(w, nil)
		return
	}
	writeJSONErr(w, http.StatusOK, s.blocklist.SyncStatus().Message)
}

func (s *Server) handleSyncStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.blocklist.SyncStatus())
}

func (s *Server) handleGetRules(w http.ResponseWriter, _ *http.Request) {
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
			setBit16(&c.NativeTrackersMask, uint(bit), en)
		case grp == "category" && bit >= 0 && bit < config.MaxCategories:
			valid = true
			setBit16(&c.CategoriesMask, uint(bit), en)
		case grp == "app" && bit >= 0 && bit < config.MaxAppsGames:
			valid = true
			setBit32(&c.BlockedAppsMask, uint(bit), en)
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

func setBit16(mask *uint16, bit uint, on bool) {
	if on {
		*mask |= 1 << bit
	} else {
		*mask &^= 1 << bit
	}
}

func setBit32(mask *uint32, bit uint, on bool) {
	if on {
		*mask |= 1 << bit
	} else {
		*mask &^= 1 << bit
	}
}

func (s *Server) handleRuleAdd(w http.ResponseWriter, r *http.Request) {
	isAllow := r.FormValue("type") == "allow"
	if s.blocklist.AddCustomDomain(isAllow, r.FormValue("domain")) {
		s.dns.ClearCache()
		writeJSONOk(w, nil)
		return
	}
	writeJSONErr(w, http.StatusOK, "Dominio invalido ou limite de regras atingido")
}

func (s *Server) handleRuleRemove(w http.ResponseWriter, r *http.Request) {
	s.blocklist.RemoveCustomDomain(r.FormValue("type") == "allow", r.FormValue("domain"))
	s.dns.ClearCache()
	writeJSONOk(w, nil)
}
