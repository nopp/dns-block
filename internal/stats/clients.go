package stats

import (
	"bufio"
	"cmp"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"dns-block/internal/config"
)

type ClientPolicy string

const (
	PolicyDefault     ClientPolicy = "default"
	PolicyAdblockOnly ClientPolicy = "adblock_only"
	PolicyKids        ClientPolicy = "kids"
	PolicyBypass      ClientPolicy = "bypass"
)

func NormalizeClientPolicy(raw string) ClientPolicy {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case string(PolicyAdblockOnly):
		return PolicyAdblockOnly
	case string(PolicyKids):
		return PolicyKids
	case string(PolicyBypass):
		return PolicyBypass
	default:
		return PolicyDefault
	}
}

type KnownClient struct {
	IP             string       `json:"ip"`
	Name           string       `json:"name"`
	Icon           uint8        `json:"icon"` // 0=Generic, 1=Phone, 2=PC, 3=SmartTV, 4=Console, 5=Tablet
	Policy         ClientPolicy `json:"policy,omitempty"`
	CustomName     bool         `json:"customName"`
	ProbeAttempted bool         `json:"-"`
	LastSeen       uint32       `json:"lastSeen,omitempty"`
}

func (e *Engine) findOrCreateClientLocked(ip string) *KnownClient {
	if ip == "" {
		return nil
	}
	if c, ok := e.knownClients[ip]; ok {
		return c
	}
	if len(e.knownClients) >= MaxKnownClients {
		var oldestKey string
		var oldestSeen uint32 = ^uint32(0)
		for k, v := range e.knownClients {
			if !v.CustomName && v.LastSeen < oldestSeen {
				oldestSeen = v.LastSeen
				oldestKey = k
			}
		}
		if oldestKey != "" {
			delete(e.knownClients, oldestKey)
		}
	}
	c := &KnownClient{
		IP:       ip,
		LastSeen: uint32(time.Now().Unix()),
	}
	e.knownClients[ip] = c
	return c
}

func (e *Engine) touchKnownClientLocked(ip string) {
	if c := e.findOrCreateClientLocked(ip); c != nil {
		c.LastSeen = uint32(time.Now().Unix())
	}
}

func (e *Engine) SetDiscoveredClientName(ip, discoveredName string) {
	clean := cleanDiscoveredName(discoveredName)
	if clean == "" {
		return
	}
	e.mu.Lock()
	c := e.findOrCreateClientLocked(ip)
	if c == nil || c.CustomName || c.Name == clean {
		e.mu.Unlock()
		return
	}
	c.Name = clean
	e.mu.Unlock()
	e.SaveClientNames()
}

func cleanDiscoveredName(name string) string {
	clean := strings.TrimRight(strings.TrimSpace(name), ". ")
	lower := strings.ToLower(clean)
	for _, suffix := range []string{".local", ".lan", ".home"} {
		if idx := strings.Index(lower, suffix); idx >= 0 {
			clean = clean[:idx]
			lower = lower[:idx]
		}
	}
	return config.TruncateString(strings.TrimRight(clean, ". "), 31)
}

func (e *Engine) SetCustomClientName(ip, customName string, icon uint8) {
	e.SetClientSettings(ip, customName, icon, "")
}

// SetClientSettings updates a device's custom name, icon (0..5; 255=keep), and policy (""=keep).
func (e *Engine) SetClientSettings(ip, customName string, icon uint8, policy string) {
	e.mu.Lock()
	if c := e.findOrCreateClientLocked(ip); c != nil {
		c.Name = config.TruncateString(strings.TrimSpace(customName), 31)
		c.CustomName = c.Name != ""
		if icon <= 5 {
			c.Icon = icon
		}
		if policy != "" {
			c.Policy = NormalizeClientPolicy(policy)
		}
		c.ProbeAttempted = true
	}
	e.mu.Unlock()
	e.SaveClientNames()
}

func (e *Engine) GetClientPolicy(ip string) ClientPolicy {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if c, ok := e.knownClients[ip]; ok && c.Policy != "" {
		return c.Policy
	}
	return PolicyDefault
}

func (e *Engine) ListKnownClients() []KnownClient {
	e.mu.RLock()
	out := make([]KnownClient, 0, len(e.knownClients))
	for _, c := range e.knownClients {
		cp := *c
		if cp.Policy == "" {
			cp.Policy = PolicyDefault
		}
		out = append(out, cp)
	}
	e.mu.RUnlock()

	slices.SortFunc(out, func(a, b KnownClient) int { return cmp.Compare(a.IP, b.IP) })
	return out
}

func (e *Engine) RestoreKnownClients(clients []KnownClient) {
	e.mu.Lock()
	e.knownClients = make(map[string]*KnownClient, len(clients))
	for _, c := range clients {
		if net.ParseIP(c.IP) == nil {
			continue
		}
		cp := c
		cp.Name = config.TruncateString(strings.TrimSpace(cp.Name), 31)
		cp.Policy = NormalizeClientPolicy(string(cp.Policy))
		cp.ProbeAttempted = cp.CustomName
		e.knownClients[cp.IP] = &cp
	}
	e.mu.Unlock()
	e.SaveClientNames()
}

func (e *Engine) PopNextClientToProbe() string {
	e.mu.Lock()
	defer e.mu.Unlock()

	for _, c := range e.knownClients {
		if c.IP != "" && !c.ProbeAttempted && c.Name == "" {
			c.ProbeAttempted = true
			return c.IP
		}
	}
	return ""
}

func (e *Engine) buildClientReportsLocked() []ClientReport {
	clients := make([]ClientReport, 0, len(e.topClients))
	seen := make(map[string]bool, len(e.topClients))

	for _, tc := range e.topClients {
		if tc.Count == 0 {
			continue
		}
		seen[tc.IP] = true
		rep := ClientReport{
			IP:      tc.IP,
			Policy:  string(PolicyDefault),
			Count:   tc.Count,
			Blocked: tc.Blocked,
		}
		if kc, ok := e.knownClients[tc.IP]; ok {
			rep.Name = kc.Name
			rep.Icon = kc.Icon
			if kc.Policy != "" {
				rep.Policy = string(kc.Policy)
			}
		}
		clients = append(clients, rep)
	}

	// Include manually configured devices even before they send queries
	for _, kc := range e.knownClients {
		if seen[kc.IP] {
			continue
		}
		if !kc.CustomName && (kc.Policy == "" || kc.Policy == PolicyDefault) {
			continue
		}
		pol := kc.Policy
		if pol == "" {
			pol = PolicyDefault
		}
		clients = append(clients, ClientReport{
			IP:     kc.IP,
			Name:   kc.Name,
			Icon:   kc.Icon,
			Policy: string(pol),
		})
	}

	slices.SortFunc(clients, func(a, b ClientReport) int {
		if c := cmp.Compare(b.Count, a.Count); c != 0 {
			return c
		}
		return cmp.Compare(a.IP, b.IP)
	})
	if len(clients) > MaxKnownClients {
		clients = clients[:MaxKnownClients]
	}
	return clients
}

func (e *Engine) SaveClientNames() {
	e.mu.RLock()
	list := make([]KnownClient, 0, len(e.knownClients))
	for _, c := range e.knownClients {
		if c.IP == "" {
			continue
		}
		if c.Name == "" && c.Icon == 0 && (c.Policy == "" || c.Policy == PolicyDefault) {
			continue
		}
		cp := *c
		if cp.Policy == "" {
			cp.Policy = PolicyDefault
		}
		list = append(list, cp)
	}
	e.mu.RUnlock()

	slices.SortFunc(list, func(a, b KnownClient) int { return cmp.Compare(a.IP, b.IP) })
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return
	}
	_ = config.WriteFileAtomic(filepath.Join(e.dataDir, "clients.json"), raw, 0o644)
}

func (e *Engine) loadClientNames() {
	if raw, err := os.ReadFile(filepath.Join(e.dataDir, "clients.json")); err == nil {
		var list []KnownClient
		if json.Unmarshal(raw, &list) == nil {
			for _, c := range list {
				if net.ParseIP(c.IP) == nil {
					continue
				}
				cp := c
				cp.Policy = NormalizeClientPolicy(string(cp.Policy))
				cp.ProbeAttempted = cp.CustomName
				e.knownClients[cp.IP] = &cp
			}
			return
		}
	}

	// Migrate legacy pipe-delimited clients.txt if present
	f, err := os.Open(filepath.Join(e.dataDir, "clients.txt"))
	if err != nil {
		return
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		parts := strings.SplitN(strings.TrimSpace(sc.Text()), "|", 4)
		if len(parts) < 3 || net.ParseIP(parts[0]) == nil {
			continue
		}
		custom := parts[1] == "1"
		var icon uint8
		name := config.TruncateString(parts[2], 31)
		if len(parts) == 4 {
			if v, err := strconv.Atoi(parts[2]); err == nil && v >= 0 && v <= 5 {
				icon = uint8(v)
			}
			name = config.TruncateString(parts[3], 31)
		}
		e.knownClients[parts[0]] = &KnownClient{
			IP:             parts[0],
			Name:           name,
			Icon:           icon,
			Policy:         PolicyDefault,
			CustomName:     custom,
			ProbeAttempted: custom,
		}
	}
}

func (e *Engine) ResetClients() {
	e.mu.Lock()
	clear(e.knownClients)
	e.mu.Unlock()
}
