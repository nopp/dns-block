package blocklist

import (
	"bufio"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"dns-block/internal/config"
	"dns-block/internal/stats"
)

type FilterOptions struct {
	IncludeParental     bool
	ForceKidsCategories bool
}

// Engine holds plain-text domain sets in memory for O(1) lookups and persists blocklist.txt.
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
		httpClient:  &http.Client{Timeout: 45 * time.Second},
		nowFn:       time.Now,
	}
	e.syncProg.Message = "Pronto"
	e.buildStaticSets()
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

func (e *Engine) SetHTTPClient(c *http.Client) {
	e.syncMu.Lock()
	e.httpClient = c
	e.syncMu.Unlock()
}

func (e *Engine) SetNowFunc(fn func() time.Time) {
	e.mu.Lock()
	e.nowFn = fn
	e.mu.Unlock()
}

func (e *Engine) SetOnSyncDone(fn func()) {
	e.syncMu.Lock()
	e.onSyncDone = fn
	e.syncMu.Unlock()
}

func (e *Engine) TotalDomains() uint32 {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return uint32(len(e.domains))
}

func (e *Engine) ListBytes() uint64 {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.listBytes
}

// ExtractDomainFromLine parses AdGuard (||domain^), hosts (0.0.0.0 domain), or plain domain lines.
func ExtractDomainFromLine(line string) (string, bool) {
	line = strings.TrimLeft(line, " \t")
	if line == "" {
		return "", false
	}
	switch line[0] {
	case '#', '!', '[', '@':
		return "", false
	}

	if rest, ok := strings.CutPrefix(line, "||"); ok {
		for i := 0; i < len(rest); i++ {
			switch rest[i] {
			case '^', '$', '\r', '\n':
				return config.NormalizeDomain(rest)
			case '/', '*', '?':
				return "", false
			}
		}
		return config.NormalizeDomain(rest)
	}

	for _, prefix := range []string{"0.0.0.0", "127.0.0.1"} {
		if rest, ok := strings.CutPrefix(line, prefix); ok && len(rest) > 0 && (rest[0] == ' ' || rest[0] == '\t') {
			return config.NormalizeDomain(rest[1:])
		}
	}
	if strings.HasPrefix(line, "::") && len(line) > 2 && (line[2] == ' ' || line[2] == '\t' || line[2] == '1') {
		if idx := strings.IndexAny(line, " \t"); idx > 0 {
			return config.NormalizeDomain(line[idx+1:])
		}
	}
	return config.NormalizeDomain(line)
}

func (e *Engine) buildStaticSets() {
	bedtime := make(map[string]struct{}, 128)
	for _, idx := range BedtimeAppIndices {
		for _, dom := range AppGameCores[idx] {
			bedtime[dom] = struct{}{}
		}
	}

	// Adult, Gambling, and Dating core sets enforced for per-device "kids" profiles
	kids := make(map[string]struct{}, 128)
	for _, idx := range []int{0, 1, 2} {
		for _, dom := range CategoryCores[idx] {
			kids[dom] = struct{}{}
		}
	}

	e.mu.Lock()
	e.bedtimeSet = bedtime
	e.kidsCategorySet = kids
	e.mu.Unlock()
}

func (e *Engine) IsBedtimeNow() bool {
	snap := e.cfg.Snapshot()
	if !snap.BedtimeEnabled || snap.BedtimeStartHour == snap.BedtimeEndHour {
		return false
	}

	e.mu.RLock()
	nowFn := e.nowFn
	e.mu.RUnlock()

	now := nowFn().Unix() + int64(snap.TzOffsetHours)*3600
	secOfDay := ((now % 86400) + 86400) % 86400
	hour := uint8(secOfDay / 3600)

	if snap.BedtimeStartHour < snap.BedtimeEndHour {
		return hour >= snap.BedtimeStartHour && hour < snap.BedtimeEndHour
	}
	return hour >= snap.BedtimeStartHour || hour < snap.BedtimeEndHour
}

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

func (e *Engine) customRulePath(isAllow bool) string {
	if isAllow {
		return filepath.Join(e.dataDir, "allow.txt")
	}
	return filepath.Join(e.dataDir, "deny.txt")
}

func (e *Engine) ReloadCustomRules() {
	allow := loadDomainFileSet(e.customRulePath(true))
	deny := loadDomainFileSet(e.customRulePath(false))
	e.mu.Lock()
	e.allowSet = allow
	e.denySet = deny
	e.mu.Unlock()
}

func loadDomainFileSet(path string) map[string]struct{} {
	set := make(map[string]struct{})
	f, err := os.Open(path)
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

func (e *Engine) AddCustomDomain(isAllow bool, rawDomain string) bool {
	norm, ok := config.NormalizeDomain(rawDomain)
	if !ok {
		return false
	}

	e.mu.RLock()
	target := e.denySet
	if isAllow {
		target = e.allowSet
	}
	_, exists := target[norm]
	count := len(target)
	e.mu.RUnlock()

	if exists {
		return true
	}
	if count >= config.MaxCustomDomains {
		return false
	}

	f, err := os.OpenFile(e.customRulePath(isAllow), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return false
	}
	_, _ = fmt.Fprintln(f, norm)
	_ = f.Close()

	e.ReloadCustomRules()
	return true
}

func (e *Engine) RemoveCustomDomain(isAllow bool, rawDomain string) bool {
	norm, ok := config.NormalizeDomain(rawDomain)
	if !ok {
		return false
	}
	path := e.customRulePath(isAllow)
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}

	var kept []string
	for _, line := range strings.Split(string(raw), "\n") {
		if t := strings.TrimSpace(line); t != "" && !strings.EqualFold(t, norm) {
			kept = append(kept, t)
		}
	}
	if err := writeLinesAtomic(path, kept); err != nil {
		return false
	}
	e.ReloadCustomRules()
	return true
}

func (e *Engine) ReadCustomDomains(isAllow bool) []string {
	f, err := os.Open(e.customRulePath(isAllow))
	if err != nil {
		return []string{}
	}
	defer f.Close()

	out := []string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if t := strings.TrimSpace(sc.Text()); len(t) > 2 {
			out = append(out, t)
		}
	}
	return out
}

func (e *Engine) ReplaceCustomDomains(isAllow bool, domains []string) error {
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
	if err := writeLinesAtomic(e.customRulePath(isAllow), cleaned); err != nil {
		return err
	}
	e.ReloadCustomRules()
	return nil
}

func writeLinesAtomic(path string, lines []string) error {
	content := strings.Join(lines, "\n")
	if content != "" {
		content += "\n"
	}
	return config.WriteFileAtomic(path, []byte(content), 0o644)
}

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

func (e *Engine) CheckDomain(domain string) stats.QueryStatus {
	return e.CheckDomainWithOptions(domain, FilterOptions{IncludeParental: true})
}

func (e *Engine) CheckDomainWithOptions(domain string, opts FilterOptions) stats.QueryStatus {
	bedtime := opts.IncludeParental && e.IsBedtimeNow()

	e.mu.RLock()
	defer e.mu.RUnlock()

	if matchSuffixInSet(domain, e.allowSet) {
		return stats.QSWhitelisted
	}
	if matchSuffixInSet(domain, e.denySet) {
		return stats.QSBlockedCustom
	}
	if opts.IncludeParental {
		if matchSuffixInSet(domain, e.categorySet) {
			return stats.QSBlockedCategory
		}
		if opts.ForceKidsCategories && matchSuffixInSet(domain, e.kidsCategorySet) {
			return stats.QSBlockedCategory
		}
		if matchSuffixInSet(domain, e.appSet) {
			return stats.QSBlockedApp
		}
		if bedtime && matchSuffixInSet(domain, e.bedtimeSet) {
			return stats.QSBlockedBedtime
		}
	}
	if matchSuffixInSet(domain, e.nativeSet) {
		return stats.QSBlockedNative
	}
	if matchSuffixInSet(domain, e.domains) {
		return stats.QSBlockedList
	}
	return stats.QSAllowed
}

func matchSuffixInSet(domain string, set map[string]struct{}) bool {
	if len(set) == 0 {
		return false
	}
	for p := domain; p != ""; {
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
		if line := strings.TrimSpace(sc.Text()); line != "" && line[0] != '#' {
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
	slices.Sort(list)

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

	// Clean up legacy binary hash files from older installs if present
	_ = os.Remove(filepath.Join(e.dataDir, "blocklist.bin"))
	_ = os.Remove(filepath.Join(e.dataDir, "blocklist.idx"))
	return written, nil
}
