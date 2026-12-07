package stats

import (
	"bufio"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"dns-block/internal/config"
)

const (
	QueryLogSize    = 200
	BlockedLogSize  = 200
	TopTableSize    = 64
	TopReportCount  = 10
	MaxHistoryDays  = config.MaxHistoryDays
	MaxKnownClients = 64
)

// QueryStatus mirrors the exact numeric status codes expected by the web UI.
type QueryStatus uint8

const (
	QSAllowed         QueryStatus = 0
	QSBlockedList     QueryStatus = 1
	QSBlockedCustom   QueryStatus = 2
	QSBlockedApp      QueryStatus = 3
	QSWhitelisted     QueryStatus = 4
	QSCached          QueryStatus = 5
	QSBlockedNative   QueryStatus = 6
	QSBlockedCategory QueryStatus = 7
	QSSafeRedirect    QueryStatus = 8 // YouTube Restricted Mode / SafeSearch Forced
	QSBlockedBedtime  QueryStatus = 9 // Bedtime / Study Schedule Block
)

// IsBlockedStatus returns true if s represents a blocked DNS response.
func IsBlockedStatus(s QueryStatus) bool {
	switch s {
	case QSBlockedList, QSBlockedCustom, QSBlockedApp, QSBlockedNative, QSBlockedCategory, QSBlockedBedtime:
		return true
	default:
		return false
	}
}

// QueryLogEntry represents a single logged DNS query.
type QueryLogEntry struct {
	Domain    string
	ClientIP  string
	Timestamp uint32
	QType     uint16
	LatencyMs uint16
	Status    QueryStatus
	Valid     bool
}

// TopDomainEntry represents a ranked domain counter.
type TopDomainEntry struct {
	Domain string `json:"name"`
	Count  uint32 `json:"count"`
}

// TopClientEntry represents a ranked client IP counter.
type TopClientEntry struct {
	IP      string
	Count   uint32
	Blocked uint32
}

// DailyStatEntry tracks daily allowed vs blocked totals.
type DailyStatEntry struct {
	DayIndex int32  `json:"d"`
	Allowed  uint32 `json:"a"`
	Blocked  uint32 `json:"b"`
}

// ClientPolicy controls per-device filtering behavior.
type ClientPolicy string

const (
	PolicyDefault     ClientPolicy = "default"
	PolicyAdblockOnly ClientPolicy = "adblock_only"
	PolicyKids        ClientPolicy = "kids"
	PolicyBypass      ClientPolicy = "bypass"
)

// NormalizeClientPolicy validates and normalizes a client policy value.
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

// KnownClient tracks discovered or user-customized LAN device names, icons & filtering policy.
type KnownClient struct {
	IP             string       `json:"ip"`
	Name           string       `json:"name"`
	Icon           uint8        `json:"icon"` // 0=Generic, 1=Phone, 2=PC, 3=SmartTV, 4=Console, 5=Tablet
	Policy         ClientPolicy `json:"policy,omitempty"`
	CustomName     bool         `json:"customName"`
	ProbeAttempted bool         `json:"-"`
	LastSeen       uint32       `json:"lastSeen,omitempty"`
}

// PersistentStats is serialized atomically to stats.json.
type PersistentStats struct {
	TotalQueries       uint32           `json:"totalQueries"`
	BlockedQueries     uint32           `json:"blockedQueries"`
	CachedQueries      uint32           `json:"cachedQueries"`
	WhitelistedQueries uint32           `json:"whitelistedQueries"`
	SafeRedirectCount  uint32           `json:"safeRedirectCount"`
	BlockedByReason    [10]uint32       `json:"blockedByReason"`
	TotalLatencyMs     uint64           `json:"totalLatencyMs"`
	HourlyAllowed      [24]uint32       `json:"hourlyAllowed"`
	HourlyBlocked      [24]uint32       `json:"hourlyBlocked"`
	LastHourIndex      int32            `json:"lastHourIndex"`
	DailyHistory       []DailyStatEntry `json:"dailyHistory"`
}

// MetricsSnapshot provides atomic counters for Prometheus /metrics exposition.
type MetricsSnapshot struct {
	TotalQueries       uint32
	BlockedQueries     uint32
	CachedQueries      uint32
	WhitelistedQueries uint32
	SafeRedirectCount  uint32
	BlockedByReason    [10]uint32
	AvgLatencyMs       float64
}

// DashboardStatsSnapshot is a consistent read-only snapshot for the dashboard API.
type DashboardStatsSnapshot struct {
	TotalQueries   uint32
	BlockedQueries uint32
	BlockedPct     float64
	AvgLatencyMs   float64
	CacheHitPct    float64
	HourlyAllowed  [24]uint32
	HourlyBlocked  [24]uint32
	DailyHistory   []DailyStatEntry
	TopBlocked     []TopDomainEntry
	TopQueried     []TopDomainEntry
	TopClients     []ClientReport
}

// ClientReport represents a device row in the dashboard / devices view.
type ClientReport struct {
	IP      string `json:"ip"`
	Name    string `json:"name"`
	Icon    uint8  `json:"icon"`
	Policy  string `json:"policy"`
	Count   uint32 `json:"count"`
	Blocked uint32 `json:"blocked"`
}

// QueryLogRow is the JSON shape returned by /api/querylog.
type QueryLogRow struct {
	TS         uint32 `json:"ts"`
	Domain     string `json:"domain"`
	Client     string `json:"client"`
	ClientName string `json:"clientName"`
	QType      uint16 `json:"qtype"`
	Status     uint8  `json:"status"`
	Lat        uint16 `json:"lat"`
}

// Engine tracks DNS statistics, ring logs, top lists, and known LAN clients.
type Engine struct {
	mu      sync.RWMutex
	cfg     *config.Store
	dataDir string

	data PersistentStats

	logRing     [QueryLogSize]QueryLogEntry
	logHead     int
	blockedRing [BlockedLogSize]QueryLogEntry
	blockedHead int

	topQueried map[string]uint32
	topBlocked map[string]uint32
	topClients map[string]*TopClientEntry

	knownClients map[string]*KnownClient

	dirty    bool
	lastSave time.Time
}

// NewEngine initializes a Stats Engine and loads persisted stats & client names.
func NewEngine(cfg *config.Store) *Engine {
	e := &Engine{
		cfg:          cfg,
		dataDir:      cfg.DataDir(),
		topQueried:   make(map[string]uint32),
		topBlocked:   make(map[string]uint32),
		topClients:   make(map[string]*TopClientEntry),
		knownClients: make(map[string]*KnownClient),
		lastSave:     time.Now(),
	}
	e.data.LastHourIndex = -1
	e.loadFromDisk()
	e.loadClientNames()
	e.ApplyRetentionPruning()
	return e
}

func (e *Engine) tzOffsetSec() int64 {
	return int64(e.cfg.Snapshot().TzOffsetHours) * 3600
}

func (e *Engine) currentHourBucket() int32 {
	now := time.Now().Unix() + e.tzOffsetSec()
	return int32(now / 3600)
}

func (e *Engine) currentDayBucket() int32 {
	now := time.Now().Unix() + e.tzOffsetSec()
	return int32(now / 86400)
}

// RotateHourlyIfNeeded shifts the 24-hour buckets when hours advance.
func (e *Engine) RotateHourlyIfNeeded() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.rotateHourlyLocked()
}

func (e *Engine) rotateHourlyLocked() {
	curHour := e.currentHourBucket()
	if e.data.LastHourIndex < 0 {
		e.data.LastHourIndex = curHour
		return
	}
	if curHour > e.data.LastHourIndex {
		diff := int(curHour - e.data.LastHourIndex)
		if diff >= 24 {
			e.data.HourlyAllowed = [24]uint32{}
			e.data.HourlyBlocked = [24]uint32{}
		} else {
			for i := 0; i < 24-diff; i++ {
				e.data.HourlyAllowed[i] = e.data.HourlyAllowed[i+diff]
				e.data.HourlyBlocked[i] = e.data.HourlyBlocked[i+diff]
			}
			for i := 24 - diff; i < 24; i++ {
				e.data.HourlyAllowed[i] = 0
				e.data.HourlyBlocked[i] = 0
			}
		}
		e.data.LastHourIndex = curHour
		e.applyRetentionPruningLocked()
		e.dirty = true
	}
}

// ApplyRetentionPruning prunes daily history and query logs older than retentionDays.
func (e *Engine) ApplyRetentionPruning() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.applyRetentionPruningLocked()
}

func (e *Engine) applyRetentionPruningLocked() {
	keepDays := int(e.cfg.Snapshot().RetentionDays)
	if keepDays < 1 {
		keepDays = 1
	}
	if keepDays > MaxHistoryDays {
		keepDays = MaxHistoryDays
	}

	curDay := e.currentDayBucket()
	minDay := curDay - int32(keepDays) + 1

	kept := e.data.DailyHistory[:0]
	for _, d := range e.data.DailyHistory {
		if d.DayIndex >= minDay {
			kept = append(kept, d)
		} else {
			e.dirty = true
		}
	}
	e.data.DailyHistory = kept

	now := time.Now().Unix()
	cutoff := uint32(now - int64(keepDays)*86400)
	for i := range e.logRing {
		if e.logRing[i].Valid && e.logRing[i].Timestamp < cutoff {
			e.logRing[i].Valid = false
		}
	}
	for i := range e.blockedRing {
		if e.blockedRing[i].Valid && e.blockedRing[i].Timestamp < cutoff {
			e.blockedRing[i].Valid = false
		}
	}
}

func (e *Engine) recordDailyStatLocked(isBlocked bool) {
	curDay := e.currentDayBucket()
	for i := range e.data.DailyHistory {
		if e.data.DailyHistory[i].DayIndex == curDay {
			if isBlocked {
				e.data.DailyHistory[i].Blocked++
			} else {
				e.data.DailyHistory[i].Allowed++
			}
			return
		}
	}
	entry := DailyStatEntry{DayIndex: curDay}
	if isBlocked {
		entry.Blocked = 1
	} else {
		entry.Allowed = 1
	}
	e.data.DailyHistory = append(e.data.DailyHistory, entry)
	if len(e.data.DailyHistory) > MaxHistoryDays {
		sort.Slice(e.data.DailyHistory, func(i, j int) bool {
			return e.data.DailyHistory[i].DayIndex < e.data.DailyHistory[j].DayIndex
		})
		e.data.DailyHistory = e.data.DailyHistory[len(e.data.DailyHistory)-MaxHistoryDays:]
	}
}

// RecordQuery records a processed DNS query into counters, rings, and top tables.
func (e *Engine) RecordQuery(domain, clientIP string, qtype uint16, status QueryStatus, latencyMs uint16) {
	e.mu.Lock()
	defer e.mu.Unlock()

	e.rotateHourlyLocked()
	e.touchKnownClientLocked(clientIP)

	e.data.TotalQueries++
	e.data.TotalLatencyMs += uint64(latencyMs)

	isBlocked := IsBlockedStatus(status)
	e.recordDailyStatLocked(isBlocked)

	ts := uint32(time.Now().Unix())
	entry := QueryLogEntry{
		Domain:    config.TruncateString(domain, 128),
		ClientIP:  clientIP,
		Timestamp: ts,
		QType:     qtype,
		LatencyMs: latencyMs,
		Status:    status,
		Valid:     true,
	}

	if isBlocked {
		e.data.BlockedQueries++
		if int(status) < len(e.data.BlockedByReason) {
			e.data.BlockedByReason[status]++
		}
		e.data.HourlyBlocked[23]++
		e.incrementTopMapLocked(e.topBlocked, domain)

		e.blockedRing[e.blockedHead] = entry
		e.blockedHead = (e.blockedHead + 1) % BlockedLogSize
	} else {
		e.data.HourlyAllowed[23]++
		if status == QSCached {
			e.data.CachedQueries++
		}
		if status == QSWhitelisted {
			e.data.WhitelistedQueries++
		}
		if status == QSSafeRedirect {
			e.data.SafeRedirectCount++
		}
	}

	e.incrementTopMapLocked(e.topQueried, domain)
	e.incrementTopClientLocked(clientIP, isBlocked)

	e.logRing[e.logHead] = entry
	e.logHead = (e.logHead + 1) % QueryLogSize

	e.dirty = true
}

func (e *Engine) incrementTopMapLocked(m map[string]uint32, domain string) {
	if _, ok := m[domain]; ok {
		m[domain]++
		return
	}
	if len(m) >= TopTableSize*4 {
		// Evict lowest count entry to keep memory strictly bounded
		var minKey string
		var minVal uint32 = ^uint32(0)
		for k, v := range m {
			if v < minVal {
				minVal = v
				minKey = k
			}
		}
		if minKey != "" {
			delete(m, minKey)
		}
	}
	m[domain] = 1
}

func (e *Engine) incrementTopClientLocked(ip string, isBlocked bool) {
	if ip == "" {
		return
	}
	c, ok := e.topClients[ip]
	if !ok {
		if len(e.topClients) >= TopTableSize*2 {
			var minKey string
			var minVal uint32 = ^uint32(0)
			for k, v := range e.topClients {
				if v.Count < minVal {
					minVal = v.Count
					minKey = k
				}
			}
			if minKey != "" {
				delete(e.topClients, minKey)
			}
		}
		c = &TopClientEntry{IP: ip}
		e.topClients[ip] = c
	}
	c.Count++
	if isBlocked {
		c.Blocked++
	}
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

// SetDiscoveredClientName saves an auto-discovered LAN hostname without overriding custom names.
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
	clean := strings.TrimSpace(name)
	clean = strings.TrimRight(clean, ". ")
	for _, suffix := range []string{".local", ".lan", ".home"} {
		if idx := strings.Index(strings.ToLower(clean), suffix); idx >= 0 {
			clean = clean[:idx]
		}
	}
	clean = strings.TrimRight(clean, ". ")
	return config.TruncateString(clean, 31)
}

// SetCustomClientName sets a user-defined device name and icon (0..5; 255 = unchanged).
func (e *Engine) SetCustomClientName(ip, customName string, icon uint8) {
	e.SetClientSettings(ip, customName, icon, "")
}

// SetClientSettings updates a client's custom name, icon (0..5; 255=unchanged), and filtering policy (empty=unchanged).
func (e *Engine) SetClientSettings(ip, customName string, icon uint8, policy string) {
	e.mu.Lock()
	c := e.findOrCreateClientLocked(ip)
	if c != nil {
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

// GetClientPolicy returns the active filtering policy for clientIP (defaults to PolicyDefault).
func (e *Engine) GetClientPolicy(ip string) ClientPolicy {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if c, ok := e.knownClients[ip]; ok && c.Policy != "" {
		return c.Policy
	}
	return PolicyDefault
}

// ListKnownClients returns all known/configured LAN clients for backup/UI display.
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
	sort.Slice(out, func(i, j int) bool { return out[i].IP < out[j].IP })
	return out
}

// RestoreKnownClients replaces known clients from a backup and persists them.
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

// MetricsSnapshot returns current counters for Prometheus /metrics.
func (e *Engine) MetricsSnapshot() MetricsSnapshot {
	e.mu.RLock()
	defer e.mu.RUnlock()
	var avgLat float64
	if e.data.TotalQueries > 0 {
		avgLat = float64(e.data.TotalLatencyMs) / float64(e.data.TotalQueries)
	}
	return MetricsSnapshot{
		TotalQueries:       e.data.TotalQueries,
		BlockedQueries:     e.data.BlockedQueries,
		CachedQueries:      e.data.CachedQueries,
		WhitelistedQueries: e.data.WhitelistedQueries,
		SafeRedirectCount:  e.data.SafeRedirectCount,
		BlockedByReason:    e.data.BlockedByReason,
		AvgLatencyMs:       avgLat,
	}
}

// PopNextClientToProbe returns an unnamed LAN client IP that hasn't been probed yet.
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

// DashboardSnapshot produces a consistent snapshot for /api/dashboard.
func (e *Engine) DashboardSnapshot() DashboardStatsSnapshot {
	e.mu.Lock()
	e.rotateHourlyLocked()
	defer e.mu.Unlock()

	var avgLat float64
	if e.data.TotalQueries > 0 {
		avgLat = float64(e.data.TotalLatencyMs) / float64(e.data.TotalQueries)
	}
	var blockedPct float64
	if e.data.TotalQueries > 0 {
		blockedPct = (100.0 * float64(e.data.BlockedQueries)) / float64(e.data.TotalQueries)
	}
	var cacheHitPct float64
	allowed := e.data.TotalQueries - e.data.BlockedQueries
	if allowed > 0 {
		cacheHitPct = (100.0 * float64(e.data.CachedQueries)) / float64(allowed)
	}

	daily := make([]DailyStatEntry, len(e.data.DailyHistory))
	copy(daily, e.data.DailyHistory)
	sort.Slice(daily, func(i, j int) bool { return daily[i].DayIndex < daily[j].DayIndex })
	if len(daily) > 30 {
		daily = daily[len(daily)-30:]
	}

	topB := topNFromMap(e.topBlocked, TopReportCount)
	topQ := topNFromMap(e.topQueried, TopReportCount)

	clients := make([]ClientReport, 0, len(e.topClients))
	seenIP := make(map[string]bool, len(e.topClients))
	for _, tc := range e.topClients {
		if tc.Count == 0 {
			continue
		}
		seenIP[tc.IP] = true
		var name string
		var icon uint8
		policy := string(PolicyDefault)
		if kc, ok := e.knownClients[tc.IP]; ok {
			name = kc.Name
			icon = kc.Icon
			if kc.Policy != "" {
				policy = string(kc.Policy)
			}
		}
		clients = append(clients, ClientReport{
			IP:      tc.IP,
			Name:    name,
			Icon:    icon,
			Policy:  policy,
			Count:   tc.Count,
			Blocked: tc.Blocked,
		})
	}
	// Also surface manually configured clients with custom policies/names even before they query
	for _, kc := range e.knownClients {
		if seenIP[kc.IP] {
			continue
		}
		if kc.CustomName || (kc.Policy != "" && kc.Policy != PolicyDefault) {
			pol := string(kc.Policy)
			if pol == "" {
				pol = string(PolicyDefault)
			}
			clients = append(clients, ClientReport{
				IP:     kc.IP,
				Name:   kc.Name,
				Icon:   kc.Icon,
				Policy: pol,
			})
		}
	}
	sort.Slice(clients, func(i, j int) bool {
		if clients[i].Count != clients[j].Count {
			return clients[i].Count > clients[j].Count
		}
		return clients[i].IP < clients[j].IP
	})
	if len(clients) > MaxKnownClients {
		clients = clients[:MaxKnownClients]
	}

	return DashboardStatsSnapshot{
		TotalQueries:   e.data.TotalQueries,
		BlockedQueries: e.data.BlockedQueries,
		BlockedPct:     blockedPct,
		AvgLatencyMs:   avgLat,
		CacheHitPct:    cacheHitPct,
		HourlyAllowed:  e.data.HourlyAllowed,
		HourlyBlocked:  e.data.HourlyBlocked,
		DailyHistory:   daily,
		TopBlocked:     topB,
		TopQueried:     topQ,
		TopClients:     clients,
	}
}

func topNFromMap(m map[string]uint32, limit int) []TopDomainEntry {
	out := make([]TopDomainEntry, 0, len(m))
	for k, v := range m {
		if v > 0 {
			out = append(out, TopDomainEntry{Domain: k, Count: v})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Domain < out[j].Domain
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

// QueryLogs returns the recent query log and/or blocked query log (newest first).
func (e *Engine) QueryLogs(view string) (blockedCount int, entries []QueryLogRow, blockedEntries []QueryLogRow) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	for i := range e.blockedRing {
		if e.blockedRing[i].Valid {
			blockedCount++
		}
	}
	if view == "blocked" {
		blockedEntries = e.extractRingLocked(e.blockedRing[:], e.blockedHead)
		return blockedCount, nil, blockedEntries
	}
	if view == "all" {
		entries = e.extractRingLocked(e.logRing[:], e.logHead)
		return blockedCount, entries, nil
	}
	entries = e.extractRingLocked(e.logRing[:], e.logHead)
	blockedEntries = e.extractRingLocked(e.blockedRing[:], e.blockedHead)
	return blockedCount, entries, blockedEntries
}

func (e *Engine) extractRingLocked(ring []QueryLogEntry, head int) []QueryLogRow {
	n := len(ring)
	out := make([]QueryLogRow, 0, n)
	for i := 0; i < n; i++ {
		idx := (head - 1 - i + n) % n
		row := ring[idx]
		if !row.Valid {
			continue
		}
		var cname string
		if kc, ok := e.knownClients[row.ClientIP]; ok {
			cname = kc.Name
		}
		out = append(out, QueryLogRow{
			TS:         row.Timestamp,
			Domain:     row.Domain,
			Client:     row.ClientIP,
			ClientName: cname,
			QType:      row.QType,
			Status:     uint8(row.Status),
			Lat:        row.LatencyMs,
		})
	}
	return out
}

// PeriodicSave persists stats to disk every 30 minutes if modified.
func (e *Engine) PeriodicSave() {
	e.mu.RLock()
	shouldSave := e.dirty && time.Since(e.lastSave) >= 30*time.Minute
	e.mu.RUnlock()
	if shouldSave {
		e.SaveToDisk()
	}
}

// SaveToDisk atomically writes stats.json.
func (e *Engine) SaveToDisk() {
	e.mu.Lock()
	dataCopy := e.data
	dataCopy.DailyHistory = append([]DailyStatEntry(nil), e.data.DailyHistory...)
	e.dirty = false
	e.lastSave = time.Now()
	e.mu.Unlock()

	raw, err := json.MarshalIndent(dataCopy, "", "  ")
	if err != nil {
		return
	}
	tmpPath := filepath.Join(e.dataDir, "stats.json.tmp")
	finalPath := filepath.Join(e.dataDir, "stats.json")
	if err := os.WriteFile(tmpPath, raw, 0o644); err == nil {
		_ = os.Rename(tmpPath, finalPath)
	}
}

func (e *Engine) loadFromDisk() {
	path := filepath.Join(e.dataDir, "stats.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var loaded PersistentStats
	if err := json.Unmarshal(raw, &loaded); err == nil {
		e.data = loaded
	}
}

// SaveClientNames persists known client names, icons, and policies to clients.json (and keeps clients.txt compatibility).
func (e *Engine) SaveClientNames() {
	e.mu.RLock()
	list := make([]KnownClient, 0, len(e.knownClients))
	for _, c := range e.knownClients {
		if c.IP != "" && (c.Name != "" || c.Icon > 0 || (c.Policy != "" && c.Policy != PolicyDefault)) {
			cp := *c
			if cp.Policy == "" {
				cp.Policy = PolicyDefault
			}
			list = append(list, cp)
		}
	}
	e.mu.RUnlock()

	sort.Slice(list, func(i, j int) bool { return list[i].IP < list[j].IP })
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return
	}
	tmpPath := filepath.Join(e.dataDir, "clients.json.tmp")
	finalPath := filepath.Join(e.dataDir, "clients.json")
	if err := os.WriteFile(tmpPath, raw, 0o644); err == nil {
		_ = os.Rename(tmpPath, finalPath)
	}
}

func (e *Engine) loadClientNames() {
	jsonPath := filepath.Join(e.dataDir, "clients.json")
	if raw, err := os.ReadFile(jsonPath); err == nil {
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

	// Fallback migration from legacy clients.txt
	path := filepath.Join(e.dataDir, "clients.txt")
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		parts := strings.SplitN(line, "|", 4)
		if len(parts) < 3 {
			continue
		}
		ipStr := parts[0]
		if net.ParseIP(ipStr) == nil {
			continue
		}
		custom := parts[1] == "1"
		var icon uint8
		var name string
		if len(parts) == 4 {
			if v, err := strconv.Atoi(parts[2]); err == nil && v >= 0 && v <= 5 {
				icon = uint8(v)
			}
			name = config.TruncateString(parts[3], 31)
		} else {
			name = config.TruncateString(parts[2], 31)
		}
		e.knownClients[ipStr] = &KnownClient{
			IP:             ipStr,
			Name:           name,
			Icon:           icon,
			Policy:         PolicyDefault,
			CustomName:     custom,
			ProbeAttempted: custom,
		}
	}
}

// ResetAll clears all counters, query logs, top tables, and persists zeroed stats.
func (e *Engine) ResetAll() {
	e.mu.Lock()
	e.data = PersistentStats{
		LastHourIndex: e.currentHourBucket(),
	}
	e.logRing = [QueryLogSize]QueryLogEntry{}
	e.blockedRing = [BlockedLogSize]QueryLogEntry{}
	e.logHead = 0
	e.blockedHead = 0
	e.topQueried = make(map[string]uint32)
	e.topBlocked = make(map[string]uint32)
	e.topClients = make(map[string]*TopClientEntry)
	e.mu.Unlock()

	e.SaveToDisk()
}

// ResetClients clears all known client names in memory (used during factory reset).
func (e *Engine) ResetClients() {
	e.mu.Lock()
	e.knownClients = make(map[string]*KnownClient)
	e.mu.Unlock()
}
