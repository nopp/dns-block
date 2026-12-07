package blocklist

import (
	"bufio"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"dns-block/internal/config"
	"dns-block/internal/stats"
)

// SyncProgress reports live status of blocklist downloads and updates.
type SyncProgress struct {
	Running           bool   `json:"running"`
	Done              bool   `json:"done"`
	HadError          bool   `json:"hadError"`
	Phase             uint8  `json:"phase"` // 0=idle, 1=downloading, 2=saving, 4=done
	CurrentListIdx    uint8  `json:"currentListIdx"`
	TotalEnabledLists uint8  `json:"totalEnabledLists"`
	LinesParsed       uint32 `json:"linesParsed"`
	DomainsCollected  uint32 `json:"domainsCollected"`
	UniqueDomains     uint32 `json:"uniqueDomains"`
	CurrentListName   string `json:"-"`
	Message           string `json:"message"`
}

// ExtractDomainFromLine parses AdGuard, hosts, or plain domain lines into a normalized domain.
func ExtractDomainFromLine(line string) (string, bool) {
	line = strings.TrimLeft(line, " \t")
	if line == "" {
		return "", false
	}
	first := line[0]
	if first == '#' || first == '!' || first == '[' || first == '@' {
		return "", false
	}
	if strings.HasPrefix(line, "||") {
		rest := line[2:]
		for i := 0; i < len(rest); i++ {
			c := rest[i]
			if c == '^' || c == '$' || c == '\r' || c == '\n' {
				break
			}
			if c == '/' || c == '*' || c == '?' {
				return "", false
			}
		}
		return config.NormalizeDomain(rest)
	}
	if strings.HasPrefix(line, "0.0.0.0") && len(line) > 7 && (line[7] == ' ' || line[7] == '\t') {
		return config.NormalizeDomain(line[8:])
	}
	if strings.HasPrefix(line, "127.0.0.1") && len(line) > 9 && (line[9] == ' ' || line[9] == '\t') {
		return config.NormalizeDomain(line[10:])
	}
	if strings.HasPrefix(line, "::") && len(line) > 2 && (line[2] == ' ' || line[2] == '\t' || line[2] == '1') {
		i := 0
		for i < len(line) && line[i] != ' ' && line[i] != '\t' {
			i++
		}
		return config.NormalizeDomain(line[i:])
	}
	return config.NormalizeDomain(line)
}

// FilterOptions controls which filter layers apply to a specific client query.
type FilterOptions struct {
	IncludeParental     bool
	ForceKidsCategories bool
}

// Engine stores full plain-text domain sets in memory (exact O(1) lookup) and persists blocklist.txt on disk.
type Engine struct {
	mu      sync.RWMutex
	cfg     *config.Store
	dataDir string

	domains   map[string]struct{}
	listBytes uint64

	syncedNativeMask     uint16
	syncedCategoriesMask uint16

	allowSet        map[string]struct{}
	denySet         map[string]struct{}
	nativeSet       map[string]struct{}
	categorySet     map[string]struct{}
	kidsCategorySet map[string]struct{}
	appSet          map[string]struct{}
	bedtimeSet      map[string]struct{}

	syncMu            sync.Mutex
	syncProg          SyncProgress
	resyncRequested   bool
	resyncFullRebuild bool

	httpClient *http.Client
	nowFn      func() time.Time
	onSyncDone func()
}

// NewEngine creates a blocklist Engine, loads custom rules, built-in sets, and persisted blocklist.txt.
func NewEngine(cfg *config.Store) *Engine {
	e := &Engine{
		cfg:         cfg,
		dataDir:     cfg.DataDir(),
		domains:     make(map[string]struct{}),
		allowSet:    make(map[string]struct{}),
		denySet:     make(map[string]struct{}),
		nativeSet:   make(map[string]struct{}),
		categorySet: make(map[string]struct{}),
		appSet:      make(map[string]struct{}),
		bedtimeSet:  make(map[string]struct{}),
		httpClient: &http.Client{
			Timeout: 45 * time.Second,
		},
		nowFn: time.Now,
	}
	e.syncProg.Message = "Pronto"
	e.buildBedtimeDomains()
	e.buildKidsCategoryDomains()
	e.ReloadCustomRules()
	e.RebuildBuiltinDomains()
	if e.LoadBlocklistFromDisk() && e.TotalDomains() > 0 {
		snap := cfg.Snapshot()
		e.mu.Lock()
		e.syncedNativeMask = snap.NativeTrackersMask
		e.syncedCategoriesMask = snap.CategoriesMask
		e.mu.Unlock()
	}
	return e
}

// SetHTTPClient overrides the HTTP client (useful for tests).
func (e *Engine) SetHTTPClient(c *http.Client) {
	e.syncMu.Lock()
	e.httpClient = c
	e.syncMu.Unlock()
}

// SetNowFunc overrides time.Now (useful for bedtime unit tests).
func (e *Engine) SetNowFunc(fn func() time.Time) {
	e.mu.Lock()
	e.nowFn = fn
	e.mu.Unlock()
}

// SetOnSyncDone registers a callback invoked after a sync finishes (e.g., to clear DNS cache).
func (e *Engine) SetOnSyncDone(fn func()) {
	e.syncMu.Lock()
	e.onSyncDone = fn
	e.syncMu.Unlock()
}

// TotalDomains returns the count of unique blocked domains loaded from blocklists.
func (e *Engine) TotalDomains() uint32 {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return uint32(len(e.domains))
}

// ListBytes returns the size in bytes of the plain-text blocklist.txt file.
func (e *Engine) ListBytes() uint64 {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.listBytes
}

// SyncStatus returns a copy of the current SyncProgress.
func (e *Engine) SyncStatus() SyncProgress {
	e.syncMu.Lock()
	defer e.syncMu.Unlock()
	return e.syncProg
}

// IsSyncRunning reports whether a background blocklist sync is currently active.
func (e *Engine) IsSyncRunning() bool {
	e.syncMu.Lock()
	defer e.syncMu.Unlock()
	return e.syncProg.Running
}

func (e *Engine) buildBedtimeDomains() {
	set := make(map[string]struct{}, 128)
	for _, idx := range BedtimeAppIndices {
		for _, dom := range AppGameCores[idx] {
			set[dom] = struct{}{}
		}
	}
	e.mu.Lock()
	e.bedtimeSet = set
	e.mu.Unlock()
}

func (e *Engine) buildKidsCategoryDomains() {
	set := make(map[string]struct{}, 128)
	// Adult content, Gambling, and Dating core lists for per-device "kids" profile
	for _, idx := range []int{0, 1, 2} {
		for _, dom := range CategoryCores[idx] {
			set[dom] = struct{}{}
		}
	}
	e.mu.Lock()
	e.kidsCategorySet = set
	e.mu.Unlock()
}

// IsBedtimeNow returns true if bedtime blocking is enabled and current local time is within the window.
func (e *Engine) IsBedtimeNow() bool {
	snap := e.cfg.Snapshot()
	if !snap.BedtimeEnabled {
		return false
	}
	e.mu.RLock()
	nowFn := e.nowFn
	e.mu.RUnlock()

	now := nowFn().Unix() + int64(snap.TzOffsetHours)*3600
	secOfDay := ((now % 86400) + 86400) % 86400
	hour := uint8(secOfDay / 3600)
	s, end := snap.BedtimeStartHour, snap.BedtimeEndHour
	if s == end {
		return false
	}
	if s < end {
		return hour >= s && hour < end
	}
	return hour >= s || hour < end
}

// RebuildBuiltinDomains rebuilds the in-memory sets for native trackers, categories, and apps.
func (e *Engine) RebuildBuiltinDomains() {
	snap := e.cfg.Snapshot()

	nativeSet := make(map[string]struct{})
	for s := 0; s < config.MaxNativeTrackers; s++ {
		if snap.NativeTrackersMask&(1<<uint(s)) != 0 {
			for _, dom := range NativeTrackerCores[s] {
				nativeSet[dom] = struct{}{}
			}
		}
	}

	catSet := make(map[string]struct{})
	for c := 0; c < config.MaxCategories; c++ {
		if snap.CategoriesMask&(1<<uint(c)) != 0 {
			for _, dom := range CategoryCores[c] {
				catSet[dom] = struct{}{}
			}
		}
	}

	appSet := make(map[string]struct{})
	for a := 0; a < config.MaxAppsGames; a++ {
		if snap.BlockedAppsMask&(1<<uint(a)) != 0 {
			for _, dom := range AppGameCores[a] {
				appSet[dom] = struct{}{}
			}
		}
	}

	e.mu.Lock()
	e.nativeSet = nativeSet
	e.categorySet = catSet
	e.appSet = appSet
	e.mu.Unlock()
}

// ReloadCustomRules loads allow.txt and deny.txt from disk into memory.
func (e *Engine) ReloadCustomRules() {
	allow := e.loadDomainFileSet("allow.txt")
	deny := e.loadDomainFileSet("deny.txt")
	e.mu.Lock()
	e.allowSet = allow
	e.denySet = deny
	e.mu.Unlock()
}

func (e *Engine) loadDomainFileSet(filename string) map[string]struct{} {
	set := make(map[string]struct{})
	f, err := os.Open(filepath.Join(e.dataDir, filename))
	if err != nil {
		return set
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() && len(set) < config.MaxCustomDomains {
		if norm, ok := config.NormalizeDomain(sc.Text()); ok {
			set[norm] = struct{}{}
		}
	}
	return set
}

// AddCustomDomain appends a normalized domain to allow.txt or deny.txt.
func (e *Engine) AddCustomDomain(isAllow bool, rawDomain string) bool {
	norm, ok := config.NormalizeDomain(rawDomain)
	if !ok {
		return false
	}

	e.mu.RLock()
	var targetSet map[string]struct{}
	if isAllow {
		targetSet = e.allowSet
	} else {
		targetSet = e.denySet
	}
	_, exists := targetSet[norm]
	cnt := len(targetSet)
	e.mu.RUnlock()

	if exists {
		return true
	}
	if cnt >= config.MaxCustomDomains {
		return false
	}

	filename := "deny.txt"
	if isAllow {
		filename = "allow.txt"
	}
	path := filepath.Join(e.dataDir, filename)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return false
	}
	_, _ = fmt.Fprintln(f, norm)
	_ = f.Close()

	e.ReloadCustomRules()
	return true
}

// RemoveCustomDomain deletes a domain from allow.txt or deny.txt.
func (e *Engine) RemoveCustomDomain(isAllow bool, rawDomain string) bool {
	norm, ok := config.NormalizeDomain(rawDomain)
	if !ok {
		return false
	}
	filename := "deny.txt"
	if isAllow {
		filename = "allow.txt"
	}
	path := filepath.Join(e.dataDir, filename)
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}

	var kept []string
	for _, line := range strings.Split(string(raw), "\n") {
		t := strings.TrimSpace(line)
		if t != "" && !strings.EqualFold(t, norm) {
			kept = append(kept, t)
		}
	}
	out := strings.Join(kept, "\n")
	if out != "" {
		out += "\n"
	}
	tmpPath := path + ".tmp"
	if err := os.WriteFile(tmpPath, []byte(out), 0o644); err != nil {
		return false
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return false
	}
	e.ReloadCustomRules()
	return true
}

// ReadCustomDomains returns the list of configured allow or deny domains.
func (e *Engine) ReadCustomDomains(isAllow bool) []string {
	filename := "deny.txt"
	if isAllow {
		filename = "allow.txt"
	}
	f, err := os.Open(filepath.Join(e.dataDir, filename))
	if err != nil {
		return []string{}
	}
	defer f.Close()

	out := []string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		t := strings.TrimSpace(sc.Text())
		if len(t) > 2 {
			out = append(out, t)
		}
	}
	return out
}

// ReplaceCustomDomains overwrites allow.txt or deny.txt from a backup list and reloads memory.
func (e *Engine) ReplaceCustomDomains(isAllow bool, domains []string) error {
	filename := "deny.txt"
	if isAllow {
		filename = "allow.txt"
	}
	seen := make(map[string]struct{}, len(domains))
	var cleaned []string
	for _, raw := range domains {
		if len(cleaned) >= config.MaxCustomDomains {
			break
		}
		if norm, ok := config.NormalizeDomain(raw); ok {
			if _, dup := seen[norm]; !dup {
				seen[norm] = struct{}{}
				cleaned = append(cleaned, norm)
			}
		}
	}
	content := strings.Join(cleaned, "\n")
	if content != "" {
		content += "\n"
	}
	path := filepath.Join(e.dataDir, filename)
	tmpPath := path + ".tmp"
	if err := os.WriteFile(tmpPath, []byte(content), 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	e.ReloadCustomRules()
	return nil
}

// ResetMemory clears in-memory domain sets and custom rules (used on factory reset).
func (e *Engine) ResetMemory() {
	e.mu.Lock()
	e.domains = make(map[string]struct{})
	e.listBytes = 0
	e.syncedNativeMask = 0
	e.syncedCategoriesMask = 0
	e.allowSet = make(map[string]struct{})
	e.denySet = make(map[string]struct{})
	e.nativeSet = make(map[string]struct{})
	e.categorySet = make(map[string]struct{})
	e.appSet = make(map[string]struct{})
	e.mu.Unlock()
}

// CheckDomain evaluates a lowercase DNS domain against all filtering layers in exact priority order.
func (e *Engine) CheckDomain(domain string) stats.QueryStatus {
	return e.CheckDomainWithOptions(domain, FilterOptions{IncludeParental: true})
}

// CheckDomainWithOptions evaluates a domain with per-client parental/kids filter options.
func (e *Engine) CheckDomainWithOptions(domain string, opts FilterOptions) stats.QueryStatus {
	bedtime := opts.IncludeParental && e.IsBedtimeNow()

	e.mu.RLock()
	defer e.mu.RUnlock()

	if len(e.allowSet) > 0 && matchSuffixInSet(domain, e.allowSet) {
		return stats.QSWhitelisted
	}
	if len(e.denySet) > 0 && matchSuffixInSet(domain, e.denySet) {
		return stats.QSBlockedCustom
	}
	if opts.IncludeParental {
		if len(e.categorySet) > 0 && matchSuffixInSet(domain, e.categorySet) {
			return stats.QSBlockedCategory
		}
		if opts.ForceKidsCategories && len(e.kidsCategorySet) > 0 && matchSuffixInSet(domain, e.kidsCategorySet) {
			return stats.QSBlockedCategory
		}
		if len(e.appSet) > 0 && matchSuffixInSet(domain, e.appSet) {
			return stats.QSBlockedApp
		}
		if bedtime && len(e.bedtimeSet) > 0 && matchSuffixInSet(domain, e.bedtimeSet) {
			return stats.QSBlockedBedtime
		}
	}
	if len(e.nativeSet) > 0 && matchSuffixInSet(domain, e.nativeSet) {
		return stats.QSBlockedNative
	}
	if len(e.domains) > 0 && matchSuffixInSet(domain, e.domains) {
		return stats.QSBlockedList
	}
	return stats.QSAllowed
}

func matchSuffixInSet(domain string, set map[string]struct{}) bool {
	p := domain
	for p != "" {
		dot := strings.IndexByte(p, '.')
		if dot < 0 {
			break
		}
		if _, ok := set[p]; ok {
			return true
		}
		p = p[dot+1:]
	}
	return false
}

// LoadBlocklistFromDisk loads the plain-text blocklist.txt file into memory.
func (e *Engine) LoadBlocklistFromDisk() bool {
	path := filepath.Join(e.dataDir, "blocklist.txt")
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()

	set := make(map[string]struct{}, int(info.Size()/20)+16)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line != "" && line[0] != '#' {
			set[line] = struct{}{}
		}
	}

	e.mu.Lock()
	e.domains = set
	e.listBytes = uint64(info.Size())
	e.mu.Unlock()
	return true
}

func (e *Engine) saveBlocklistToDisk(set map[string]struct{}) (uint64, error) {
	list := make([]string, 0, len(set))
	for d := range set {
		list = append(list, d)
	}
	sort.Strings(list)

	tmpPath := filepath.Join(e.dataDir, "blocklist.txt.tmp")
	finalPath := filepath.Join(e.dataDir, "blocklist.txt")
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return 0, err
	}
	bw := bufio.NewWriterSize(f, 64*1024)
	var written uint64
	for _, d := range list {
		n, err := bw.WriteString(d + "\n")
		if err != nil {
			_ = f.Close()
			_ = os.Remove(tmpPath)
			return 0, err
		}
		written += uint64(n)
	}
	if err := bw.Flush(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return 0, err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return 0, err
	}
	if err := os.Rename(tmpPath, finalPath); err != nil {
		return 0, err
	}

	// Clean up legacy hash files if migrating from earlier versions
	_ = os.Remove(filepath.Join(e.dataDir, "blocklist.bin"))
	_ = os.Remove(filepath.Join(e.dataDir, "blocklist.idx"))
	return written, nil
}

// StartSyncAsync launches the background blocklist sync goroutine.
func (e *Engine) StartSyncAsync(fullRebuild bool) bool {
	e.syncMu.Lock()
	if e.syncProg.Running {
		e.syncMu.Unlock()
		return false
	}
	doFull := fullRebuild || e.TotalDomains() == 0
	e.syncProg = SyncProgress{
		Running:         true,
		Phase:           1,
		CurrentListName: "Iniciando...",
		Message:         "Baixando listas completas em segundo plano...",
	}
	e.syncMu.Unlock()

	go e.runSyncLoop(doFull)
	return true
}

// RequestBackgroundSync starts a sync or queues a follow-up sync if one is already running.
func (e *Engine) RequestBackgroundSync(fullRebuild bool) bool {
	e.syncMu.Lock()
	if e.syncProg.Running {
		e.resyncRequested = true
		if fullRebuild {
			e.resyncFullRebuild = true
		}
		e.syncMu.Unlock()
		return true
	}
	doFull := fullRebuild || e.resyncFullRebuild
	e.resyncRequested = false
	e.resyncFullRebuild = false
	e.syncMu.Unlock()

	return e.StartSyncAsync(doFull)
}

func (e *Engine) runSyncLoop(fullRebuild bool) {
	e.runSyncPipeline(fullRebuild)
	for {
		e.syncMu.Lock()
		if !e.resyncRequested {
			e.syncMu.Unlock()
			return
		}
		nextFull := e.resyncFullRebuild
		e.resyncRequested = false
		e.resyncFullRebuild = false
		e.syncProg = SyncProgress{
			Running:         true,
			Phase:           1,
			CurrentListName: "Iniciando...",
			Message:         "Baixando listas completas em segundo plano...",
		}
		e.syncMu.Unlock()
		e.runSyncPipeline(nextFull)
	}
}

func (e *Engine) runSyncPipeline(fullRebuild bool) {
	snap := e.cfg.Snapshot()

	e.mu.RLock()
	oldCount := len(e.domains)
	syncedNative := e.syncedNativeMask
	syncedCat := e.syncedCategoriesMask
	e.mu.RUnlock()

	incremental := !fullRebuild && oldCount > 0

	var enabledTotal uint8
	for i := range snap.Lists {
		l := snap.Lists[i]
		if !l.Enabled || l.URL == "" {
			continue
		}
		if incremental && l.LastUpdated > 0 && l.DomainCount > 0 {
			continue
		}
		enabledTotal++
	}
	for s := 0; s < config.MaxNativeTrackers; s++ {
		if snap.NativeTrackersMask&(1<<uint(s)) == 0 || NativeTrackerURLs[s] == "" {
			continue
		}
		if incremental && syncedNative&(1<<uint(s)) != 0 {
			continue
		}
		enabledTotal++
	}
	for c := 0; c < config.MaxCategories; c++ {
		if snap.CategoriesMask&(1<<uint(c)) == 0 || CategoryURLs[c] == "" {
			continue
		}
		if incremental && syncedCat&(1<<uint(c)) != 0 {
			continue
		}
		enabledTotal++
	}

	e.syncMu.Lock()
	e.syncProg.TotalEnabledLists = enabledTotal
	e.syncMu.Unlock()

	if incremental && enabledTotal == 0 {
		e.syncMu.Lock()
		e.syncProg.Phase = 4
		e.syncProg.Done = true
		e.syncProg.Running = false
		e.syncProg.UniqueDomains = uint32(oldCount)
		e.syncProg.Message = fmt.Sprintf("Concluido! %d dominios ativos nas listas", oldCount)
		e.syncMu.Unlock()
		return
	}

	log.Printf("[SYNC] Pipeline iniciado (%s) | listas pendentes: %d", map[bool]string{true: "incremental", false: "completo"}[incremental], enabledTotal)

	merged := make(map[string]struct{}, oldCount+16384)
	if incremental {
		e.mu.RLock()
		for d := range e.domains {
			merged[d] = struct{}{}
		}
		e.mu.RUnlock()
	}

	var enabledDone uint8

	// 1A. User Blocklists
	for i := range snap.Lists {
		l := snap.Lists[i]
		if !l.Enabled || l.URL == "" {
			e.cfg.SetListStatus(i, 0)
			_ = e.cfg.Update(func(c *config.AppConfig) {
				if i < len(c.Lists) {
					c.Lists[i].DomainCount = 0
				}
			})
			continue
		}
		if incremental && l.LastUpdated > 0 && l.DomainCount > 0 {
			continue
		}
		enabledDone++
		e.setSyncStep(enabledDone, l.Name, fmt.Sprintf("Baixando (%d/%d): %s", enabledDone, enabledTotal, l.Name))

		listDomains, httpCode := e.streamDownloadDomains(l.URL, merged)
		e.cfg.SetListStatus(i, httpCode)
		if httpCode == http.StatusOK && listDomains > 0 {
			nowSec := uint32(time.Now().Unix())
			idx := i
			_ = e.cfg.Update(func(c *config.AppConfig) {
				if idx < len(c.Lists) {
					c.Lists[idx].DomainCount = listDomains
					c.Lists[idx].LastUpdated = nowSec
				}
			})
		}
	}

	// 1B. Native OS Trackers (HaGeZi GitHub)
	for s := 0; s < config.MaxNativeTrackers; s++ {
		if snap.NativeTrackersMask&(1<<uint(s)) == 0 || NativeTrackerURLs[s] == "" {
			continue
		}
		if incremental && syncedNative&(1<<uint(s)) != 0 {
			continue
		}
		enabledDone++
		e.setSyncStep(enabledDone, NativeTrackerNames[s], fmt.Sprintf("Baixando (%d/%d): %s", enabledDone, enabledTotal, NativeTrackerNames[s]))
		_, _ = e.streamDownloadDomains(NativeTrackerURLs[s], merged)
	}

	// 1C. Content Categories (HaGeZi NSFW, Gambling, Dating)
	for c := 0; c < config.MaxCategories; c++ {
		if snap.CategoriesMask&(1<<uint(c)) == 0 || CategoryURLs[c] == "" {
			continue
		}
		if incremental && syncedCat&(1<<uint(c)) != 0 {
			continue
		}
		enabledDone++
		e.setSyncStep(enabledDone, CategoryNames[c], fmt.Sprintf("Baixando (%d/%d): %s", enabledDone, enabledTotal, CategoryNames[c]))
		_, _ = e.streamDownloadDomains(CategoryURLs[c], merged)
	}

	// Safety guard: if all downloads failed and we already had domains, keep existing list
	e.syncMu.Lock()
	collected := e.syncProg.DomainsCollected
	e.syncMu.Unlock()
	if collected == 0 && enabledTotal > 0 && oldCount > 0 {
		e.syncMu.Lock()
		e.syncProg.Phase = 4
		e.syncProg.HadError = true
		e.syncProg.Message = "Falha ao baixar listas. Lista anterior mantida."
		e.syncProg.Done = true
		e.syncProg.Running = false
		e.syncMu.Unlock()
		return
	}

	// Phase 2: Save deduplicated plain-text blocklist.txt atomically
	e.syncMu.Lock()
	e.syncProg.Phase = 2
	e.syncProg.UniqueDomains = uint32(len(merged))
	e.syncProg.Message = "Salvando lista consolidada em disco..."
	e.syncMu.Unlock()

	writtenBytes, err := e.saveBlocklistToDisk(merged)
	if err != nil {
		log.Printf("[SYNC] Erro ao salvar blocklist.txt: %v", err)
		e.syncMu.Lock()
		e.syncProg.HadError = true
		e.syncProg.Message = "Erro ao gravar arquivo de dominios em disco"
		e.syncProg.Done = true
		e.syncProg.Running = false
		e.syncMu.Unlock()
		return
	}

	e.mu.Lock()
	e.domains = merged
	e.listBytes = writtenBytes
	e.syncedNativeMask = snap.NativeTrackersMask
	e.syncedCategoriesMask = snap.CategoriesMask
	e.mu.Unlock()

	_ = e.cfg.Update(func(c *config.AppConfig) {
		c.LastSyncEpoch = uint32(time.Now().Unix())
	})

	e.syncMu.Lock()
	e.syncProg.Phase = 4
	e.syncProg.UniqueDomains = uint32(len(merged))
	e.syncProg.Message = fmt.Sprintf("Concluido! %d dominios unicos carregados", len(merged))
	e.syncProg.Done = true
	e.syncProg.Running = false
	cb := e.onSyncDone
	e.syncMu.Unlock()

	if cb != nil {
		cb()
	}
	log.Printf("[SYNC] Concluido: %d dominios unicos (%d bytes em blocklist.txt)", len(merged), writtenBytes)
}

func (e *Engine) setSyncStep(idx uint8, name, msg string) {
	e.syncMu.Lock()
	e.syncProg.CurrentListIdx = idx
	e.syncProg.CurrentListName = name
	e.syncProg.Message = msg
	e.syncMu.Unlock()
}

func (e *Engine) streamDownloadDomains(rawURL string, dest map[string]struct{}) (uint32, int16) {
	e.syncMu.Lock()
	client := e.httpClient
	e.syncMu.Unlock()

	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		e.markSyncError(fmt.Sprintf("URL invalida: %s", rawURL))
		return 0, -101
	}
	req.Header.Set("User-Agent", "dns-block/1.0")

	resp, err := client.Do(req)
	if err != nil {
		e.markSyncError(fmt.Sprintf("Erro de rede ao baixar %s", rawURL))
		return 0, -1
	}
	defer resp.Body.Close()

	httpCode := int16(resp.StatusCode)
	if resp.StatusCode != http.StatusOK {
		e.markSyncError(fmt.Sprintf("Erro HTTP %d ao baixar lista", resp.StatusCode))
		return 0, httpCode
	}

	var listDomains uint32
	reader := bufio.NewReaderSize(resp.Body, 64*1024)
	for {
		line, err := reader.ReadString('\n')
		if len(line) > 0 {
			e.syncMu.Lock()
			e.syncProg.LinesParsed++
			e.syncMu.Unlock()

			if dom, ok := ExtractDomainFromLine(line); ok {
				dest[dom] = struct{}{}
				listDomains++

				e.syncMu.Lock()
				e.syncProg.DomainsCollected++
				e.syncMu.Unlock()
			}
		}
		if err != nil {
			if err != io.EOF {
				log.Printf("[SYNC] Aviso durante leitura de %s: %v", rawURL, err)
			}
			break
		}
	}
	log.Printf("[SYNC] GET %s -> HTTP %d (%d dominios)", rawURL, resp.StatusCode, listDomains)
	return listDomains, httpCode
}

func (e *Engine) markSyncError(msg string) {
	e.syncMu.Lock()
	e.syncProg.HadError = true
	e.syncProg.Message = msg
	e.syncMu.Unlock()
}
