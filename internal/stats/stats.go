package stats

import (
	"cmp"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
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

// QueryStatus mirrors the numeric status codes expected by the web UI.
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
	QSSafeRedirect    QueryStatus = 8
	QSBlockedBedtime  QueryStatus = 9
)

func IsBlockedStatus(s QueryStatus) bool {
	switch s {
	case QSBlockedList, QSBlockedCustom, QSBlockedApp, QSBlockedNative, QSBlockedCategory, QSBlockedBedtime:
		return true
	default:
		return false
	}
}

type QueryLogEntry struct {
	Domain    string
	ClientIP  string
	Timestamp uint32
	QType     uint16
	LatencyMs uint16
	Status    QueryStatus
	Valid     bool
}

type TopDomainEntry struct {
	Domain string `json:"name"`
	Count  uint32 `json:"count"`
}

type TopClientEntry struct {
	IP      string
	Count   uint32
	Blocked uint32
}

type DailyStatEntry struct {
	DayIndex int32  `json:"d"`
	Allowed  uint32 `json:"a"`
	Blocked  uint32 `json:"b"`
}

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

type MetricsSnapshot struct {
	TotalQueries       uint32
	BlockedQueries     uint32
	CachedQueries      uint32
	WhitelistedQueries uint32
	SafeRedirectCount  uint32
	BlockedByReason    [10]uint32
	AvgLatencyMs       float64
}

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

type ClientReport struct {
	IP      string `json:"ip"`
	Name    string `json:"name"`
	Icon    uint8  `json:"icon"`
	Policy  string `json:"policy"`
	Count   uint32 `json:"count"`
	Blocked uint32 `json:"blocked"`
}

type QueryLogRow struct {
	TS         uint32 `json:"ts"`
	Domain     string `json:"domain"`
	Client     string `json:"client"`
	ClientName string `json:"clientName"`
	QType      uint16 `json:"qtype"`
	Status     uint8  `json:"status"`
	Lat        uint16 `json:"lat"`
}

type Engine struct {
	mu      sync.RWMutex
	cfg     *config.Store
	dataDir string

	data PersistentStats

	logRing     [QueryLogSize]QueryLogEntry
	logHead     int
	blockedRing [BlockedLogSize]QueryLogEntry
	blockedHead int

	topQueried   map[string]uint32
	topBlocked   map[string]uint32
	topClients   map[string]*TopClientEntry
	knownClients map[string]*KnownClient

	dirty    bool
	lastSave time.Time
}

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

func (e *Engine) localUnixNow() int64 {
	return time.Now().Unix() + int64(e.cfg.Snapshot().TzOffsetHours)*3600
}

func (e *Engine) currentHourBucket() int32 { return int32(e.localUnixNow() / 3600) }
func (e *Engine) currentDayBucket() int32  { return int32(e.localUnixNow() / 86400) }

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
	if curHour <= e.data.LastHourIndex {
		return
	}

	diff := int(curHour - e.data.LastHourIndex)
	if diff >= 24 {
		e.data.HourlyAllowed = [24]uint32{}
		e.data.HourlyBlocked = [24]uint32{}
	} else {
		copy(e.data.HourlyAllowed[:], e.data.HourlyAllowed[diff:])
		copy(e.data.HourlyBlocked[:], e.data.HourlyBlocked[diff:])
		clear(e.data.HourlyAllowed[24-diff:])
		clear(e.data.HourlyBlocked[24-diff:])
	}
	e.data.LastHourIndex = curHour
	e.applyRetentionPruningLocked()
	e.dirty = true
}

func (e *Engine) ApplyRetentionPruning() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.applyRetentionPruningLocked()
}

func (e *Engine) applyRetentionPruningLocked() {
	keepDays := min(max(int(e.cfg.Snapshot().RetentionDays), 1), MaxHistoryDays)
	minDay := e.currentDayBucket() - int32(keepDays) + 1

	kept := e.data.DailyHistory[:0]
	for _, d := range e.data.DailyHistory {
		if d.DayIndex >= minDay {
			kept = append(kept, d)
		} else {
			e.dirty = true
		}
	}
	e.data.DailyHistory = kept

	cutoff := uint32(time.Now().Unix() - int64(keepDays)*86400)
	pruneRing(e.logRing[:], cutoff)
	pruneRing(e.blockedRing[:], cutoff)
}

func pruneRing(ring []QueryLogEntry, cutoff uint32) {
	for i := range ring {
		if ring[i].Valid && ring[i].Timestamp < cutoff {
			ring[i].Valid = false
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
		slices.SortFunc(e.data.DailyHistory, func(a, b DailyStatEntry) int {
			return cmp.Compare(a.DayIndex, b.DayIndex)
		})
		e.data.DailyHistory = e.data.DailyHistory[len(e.data.DailyHistory)-MaxHistoryDays:]
	}
}

func (e *Engine) RecordQuery(domain, clientIP string, qtype uint16, status QueryStatus, latencyMs uint16) {
	e.mu.Lock()
	defer e.mu.Unlock()

	e.rotateHourlyLocked()
	e.touchKnownClientLocked(clientIP)

	e.data.TotalQueries++
	e.data.TotalLatencyMs += uint64(latencyMs)

	isBlocked := IsBlockedStatus(status)
	e.recordDailyStatLocked(isBlocked)

	entry := QueryLogEntry{
		Domain:    config.TruncateString(domain, 128),
		ClientIP:  clientIP,
		Timestamp: uint32(time.Now().Unix()),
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
		incrementBoundedMap(e.topBlocked, domain, TopTableSize*4)

		e.blockedRing[e.blockedHead] = entry
		e.blockedHead = (e.blockedHead + 1) % BlockedLogSize
	} else {
		e.data.HourlyAllowed[23]++
		switch status {
		case QSCached:
			e.data.CachedQueries++
		case QSWhitelisted:
			e.data.WhitelistedQueries++
		case QSSafeRedirect:
			e.data.SafeRedirectCount++
		}
	}

	incrementBoundedMap(e.topQueried, domain, TopTableSize*4)
	e.incrementTopClientLocked(clientIP, isBlocked)

	e.logRing[e.logHead] = entry
	e.logHead = (e.logHead + 1) % QueryLogSize
	e.dirty = true
}

func incrementBoundedMap(m map[string]uint32, key string, maxEntries int) {
	if _, ok := m[key]; ok {
		m[key]++
		return
	}
	if len(m) >= maxEntries {
		var victim string
		var lowest uint32 = ^uint32(0)
		for k, v := range m {
			if v < lowest {
				lowest = v
				victim = k
			}
		}
		if victim != "" {
			delete(m, victim)
		}
	}
	m[key] = 1
}

func (e *Engine) incrementTopClientLocked(ip string, isBlocked bool) {
	if ip == "" {
		return
	}
	c, ok := e.topClients[ip]
	if !ok {
		if len(e.topClients) >= TopTableSize*2 {
			var victim string
			var lowest uint32 = ^uint32(0)
			for k, v := range e.topClients {
				if v.Count < lowest {
					lowest = v.Count
					victim = k
				}
			}
			if victim != "" {
				delete(e.topClients, victim)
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

func (e *Engine) DashboardSnapshot() DashboardStatsSnapshot {
	e.mu.Lock()
	defer e.mu.Unlock()

	e.rotateHourlyLocked()

	var avgLat, blockedPct, cacheHitPct float64
	if e.data.TotalQueries > 0 {
		total := float64(e.data.TotalQueries)
		avgLat = float64(e.data.TotalLatencyMs) / total
		blockedPct = (100.0 * float64(e.data.BlockedQueries)) / total
	}
	if allowed := e.data.TotalQueries - e.data.BlockedQueries; allowed > 0 {
		cacheHitPct = (100.0 * float64(e.data.CachedQueries)) / float64(allowed)
	}

	daily := slices.Clone(e.data.DailyHistory)
	slices.SortFunc(daily, func(a, b DailyStatEntry) int {
		return cmp.Compare(a.DayIndex, b.DayIndex)
	})
	if len(daily) > 30 {
		daily = daily[len(daily)-30:]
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
		TopBlocked:     topDomains(e.topBlocked, TopReportCount),
		TopQueried:     topDomains(e.topQueried, TopReportCount),
		TopClients:     e.buildClientReportsLocked(),
	}
}

func topDomains(m map[string]uint32, limit int) []TopDomainEntry {
	out := make([]TopDomainEntry, 0, len(m))
	for k, v := range m {
		if v > 0 {
			out = append(out, TopDomainEntry{Domain: k, Count: v})
		}
	}
	slices.SortFunc(out, func(a, b TopDomainEntry) int {
		if c := cmp.Compare(b.Count, a.Count); c != 0 {
			return c
		}
		return cmp.Compare(a.Domain, b.Domain)
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func (e *Engine) QueryLogs(view string) (blockedCount int, entries, blockedEntries []QueryLogRow) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	for i := range e.blockedRing {
		if e.blockedRing[i].Valid {
			blockedCount++
		}
	}
	switch view {
	case "blocked":
		return blockedCount, nil, e.extractRingLocked(e.blockedRing[:], e.blockedHead)
	case "all":
		return blockedCount, e.extractRingLocked(e.logRing[:], e.logHead), nil
	default:
		return blockedCount,
			e.extractRingLocked(e.logRing[:], e.logHead),
			e.extractRingLocked(e.blockedRing[:], e.blockedHead)
	}
}

func (e *Engine) extractRingLocked(ring []QueryLogEntry, head int) []QueryLogRow {
	n := len(ring)
	out := make([]QueryLogRow, 0, n)
	for i := 0; i < n; i++ {
		row := ring[(head-1-i+n)%n]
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

func (e *Engine) PeriodicSave() {
	e.mu.RLock()
	shouldSave := e.dirty && time.Since(e.lastSave) >= 30*time.Minute
	e.mu.RUnlock()
	if shouldSave {
		e.SaveToDisk()
	}
}

func (e *Engine) SaveToDisk() {
	e.mu.Lock()
	dataCopy := e.data
	dataCopy.DailyHistory = slices.Clone(e.data.DailyHistory)
	e.dirty = false
	e.lastSave = time.Now()
	e.mu.Unlock()

	raw, err := json.MarshalIndent(dataCopy, "", "  ")
	if err != nil {
		return
	}
	_ = config.WriteFileAtomic(filepath.Join(e.dataDir, "stats.json"), raw, 0o644)
}

func (e *Engine) loadFromDisk() {
	raw, err := os.ReadFile(filepath.Join(e.dataDir, "stats.json"))
	if err != nil {
		return
	}
	var loaded PersistentStats
	if json.Unmarshal(raw, &loaded) == nil {
		e.data = loaded
	}
}

func (e *Engine) ResetAll() {
	e.mu.Lock()
	e.data = PersistentStats{LastHourIndex: e.currentHourBucket()}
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
