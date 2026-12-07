package config

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

const (
	MaxBlocklists      = 16
	MaxCustomDomains   = 1000
	MaxNativeTrackers  = 7
	MaxCategories      = 4
	MaxAppsGames       = 20
	MaxHistoryDays     = 90
	DefaultDataDir     = "data"
)

// BlocklistSource represents an external blocklist URL configuration.
type BlocklistSource struct {
	Name        string `json:"name"`
	URL         string `json:"url"`
	Enabled     bool   `json:"enabled"`
	DomainCount uint32 `json:"domainCount"`
	LastUpdated uint32 `json:"lastUpdated"`
}

// ConditionalForward routes DNS queries matching Domain (or its subdomains) to a dedicated upstream server.
type ConditionalForward struct {
	Domain   string `json:"domain"`
	Upstream string `json:"upstream"`
}

// AppConfig holds all persistent dns-block settings.
type AppConfig struct {
	// Onboarding & Auth
	AccountCreated bool   `json:"accountCreated"`
	AdminUser      string `json:"adminUser"`
	PassSalt       string `json:"passSalt"`
	PassHash       string `json:"passHash"`

	// Wi-Fi Station & Network (preserved for 100% UI/route parity)
	WifiConfigured bool   `json:"wifiConfigured"`
	WifiSSID       string `json:"wifiSsid"`
	WifiPass       string `json:"wifiPass"`
	UseStaticIP    bool   `json:"useStaticIp"`
	StaticIP       string `json:"staticIp"`
	Gateway        string `json:"gateway"`
	Subnet         string `json:"subnet"`
	Hostname       string `json:"hostname"`

	// Access Point Security (preserved for 100% UI/route parity)
	APSSID            string `json:"apSsid"`
	APPass            string `json:"apPass"`
	APHidden          bool   `json:"apHidden"`
	RecoveryAPEnabled bool   `json:"recoveryApEnabled"`

	// DNS Settings (Port 53 Server + DoH Encrypted Upstream or UDP)
	ProtectionEnabled bool   `json:"protectionEnabled"`
	PauseUntilEpoch   uint32 `json:"pauseUntilEpoch"`
	UpstreamMode      uint8  `json:"upstreamMode"` // 0 = DoH (Private HTTPS), 1 = UDP Classic
	DohURL1           string `json:"dohUrl1"`
	DohURL2           string `json:"dohUrl2"`
	Upstream1         string `json:"upstream1"`
	Upstream2         string `json:"upstream2"`
	BlockMode         uint8  `json:"blockMode"` // 0 = Null IP (0.0.0.0 / ::), 1 = NXDOMAIN
	CacheEnabled      bool   `json:"cacheEnabled"`
	BlockIPv6Ads      bool   `json:"blockIPv6Ads"`
	TzOffsetHours     int8   `json:"tzOffsetHours"`

	// Data Retention (1..90 days)
	RetentionDays uint16 `json:"retentionDays"`

	// Blocklist Sync Settings
	AutoUpdateMode uint8  `json:"autoUpdateMode"` // 0 = Manual, 1 = Daily, 2 = Weekly
	LastSyncEpoch  uint32 `json:"lastSyncEpoch"`

	// Built-in Filters Bitmasks
	NativeTrackersMask uint16 `json:"nativeTrackersMask"`
	CategoriesMask     uint16 `json:"categoriesMask"`
	BlockedAppsMask    uint32 `json:"blockedAppsMask"`

	// Parental Controls
	YoutubeRestrictMode uint8 `json:"youtubeRestrictMode"` // 0 = Off, 1 = Moderate, 2 = Strict
	SafeSearchEnabled   bool  `json:"safeSearchEnabled"`
	BedtimeEnabled      bool  `json:"bedtimeEnabled"`
	BedtimeStartHour    uint8 `json:"bedtimeStartHour"`
	BedtimeEndHour      uint8 `json:"bedtimeEndHour"`

	// Blocklist URLs (up to MaxBlocklists)
	Lists []BlocklistSource `json:"lists"`

	// Kubernetes external-dns Webhook domain filters (empty = allow all domains)
	WebhookDomains []string `json:"webhookDomains,omitempty"`

	// Conditional Forwarding rules (domain suffix -> internal DNS server IP[:port])
	ConditionalForwards []ConditionalForward `json:"conditionalForwards,omitempty"`
}

// Store manages thread-safe access and atomic persistence for AppConfig.
type Store struct {
	mu             sync.RWMutex
	dataDir        string
	cfg            AppConfig
	listLastStatus [MaxBlocklists]int16
}

// NewStore creates a new config Store rooted at dataDir and loads existing configuration if present.
func NewStore(dataDir string) (*Store, error) {
	if dataDir == "" {
		dataDir = DefaultDataDir
	}
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return nil, err
	}
	s := &Store{dataDir: dataDir}
	s.resetDefaultsLocked()
	_ = s.Load()
	return s, nil
}

// DataDir returns the configured data directory path.
func (s *Store) DataDir() string {
	return s.dataDir
}

// DefaultBlocklists returns the curated default AdGuard Home HostlistsRegistry blocklists.
func DefaultBlocklists() []BlocklistSource {
	return []BlocklistSource{
		{
			Name:    "URLHaus Malware",
			URL:     "https://adguardteam.github.io/HostlistsRegistry/assets/filter_11.txt",
			Enabled: true,
		},
		{
			Name:    "AdGuard DNS Filter",
			URL:     "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt",
			Enabled: true,
		},
	}
}

func (s *Store) resetDefaultsLocked() {
	s.listLastStatus = [MaxBlocklists]int16{}
	s.cfg = AppConfig{
		AccountCreated:      false,
		WifiConfigured:      false,
		UseStaticIP:         false,
		StaticIP:            "192.168.1.53",
		Gateway:             "192.168.1.1",
		Subnet:              "255.255.255.0",
		Hostname:            "dns-block",
		APSSID:              "dns-block-Setup",
		APPass:              "",
		APHidden:            false,
		RecoveryAPEnabled:   true,
		ProtectionEnabled:   true,
		PauseUntilEpoch:     0,
		UpstreamMode:        0, // DoH Private HTTPS
		DohURL1:             "https://dns.adguard-dns.com/dns-query",
		DohURL2:             "https://dns.quad9.net/dns-query",
		Upstream1:           "1.1.1.1",
		Upstream2:           "9.9.9.9",
		BlockMode:           0, // 0.0.0.0 / ::
		CacheEnabled:        true,
		BlockIPv6Ads:        true,
		TzOffsetHours:       -3,
		RetentionDays:       30,
		AutoUpdateMode:      1, // Daily
		LastSyncEpoch:       0,
		NativeTrackersMask:  0,
		CategoriesMask:      0,
		BlockedAppsMask:     0,
		YoutubeRestrictMode: 0,
		SafeSearchEnabled:   false,
		BedtimeEnabled:      false,
		BedtimeStartHour:    22,
		BedtimeEndHour:      7,
		Lists:               DefaultBlocklists(),
	}
}

// Snapshot returns a deep copy of the current AppConfig.
func (s *Store) Snapshot() AppConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	if s.cfg.Lists != nil {
		cp.Lists = make([]BlocklistSource, len(s.cfg.Lists))
		copy(cp.Lists, s.cfg.Lists)
	}
	if s.cfg.WebhookDomains != nil {
		cp.WebhookDomains = make([]string, len(s.cfg.WebhookDomains))
		copy(cp.WebhookDomains, s.cfg.WebhookDomains)
	}
	if s.cfg.ConditionalForwards != nil {
		cp.ConditionalForwards = make([]ConditionalForward, len(s.cfg.ConditionalForwards))
		copy(cp.ConditionalForwards, s.cfg.ConditionalForwards)
	}
	return cp
}

// Update mutates the config under lock and persists it atomically.
func (s *Store) Update(fn func(cfg *AppConfig)) error {
	s.mu.Lock()
	fn(&s.cfg)
	s.sanitizeLocked()
	err := s.saveLocked()
	s.mu.Unlock()
	return err
}

// UpdateInMemory mutates the config under lock without writing to disk.
func (s *Store) UpdateInMemory(fn func(cfg *AppConfig)) {
	s.mu.Lock()
	fn(&s.cfg)
	s.sanitizeLocked()
	s.mu.Unlock()
}

// GetListStatus returns the last HTTP status code for blocklist index i.
func (s *Store) GetListStatus(i int) int16 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if i < 0 || i >= MaxBlocklists {
		return 0
	}
	return s.listLastStatus[i]
}

// SetListStatus stores the last HTTP status code for blocklist index i.
func (s *Store) SetListStatus(i int, code int16) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if i >= 0 && i < MaxBlocklists {
		s.listLastStatus[i] = code
	}
}

// ShiftListStatusOnDelete shifts status entries left after deleting list idx.
func (s *Store) ShiftListStatusOnDelete(idx int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if idx < 0 || idx >= MaxBlocklists {
		return
	}
	for i := idx; i < MaxBlocklists-1; i++ {
		s.listLastStatus[i] = s.listLastStatus[i+1]
	}
	s.listLastStatus[MaxBlocklists-1] = 0
}

func (s *Store) sanitizeLocked() {
	if s.cfg.Hostname == "" || s.cfg.Hostname == "microshield" || s.cfg.Hostname == "daumblock" {
		s.cfg.Hostname = "dns-block"
	}
	if s.cfg.APSSID == "" || s.cfg.APSSID == "MicroShield-Setup" || s.cfg.APSSID == "DáUmBlock-Setup" {
		s.cfg.APSSID = "dns-block-Setup"
	}
	if len(s.cfg.Lists) > MaxBlocklists {
		s.cfg.Lists = s.cfg.Lists[:MaxBlocklists]
	}
	if s.cfg.Upstream1 == "" {
		s.cfg.Upstream1 = "1.1.1.1"
	}
	if s.cfg.Upstream2 == "" {
		s.cfg.Upstream2 = "9.9.9.9"
	}
	if s.cfg.DohURL1 == "" {
		s.cfg.DohURL1 = "https://dns.adguard-dns.com/dns-query"
	}
	if s.cfg.RetentionDays == 0 {
		s.cfg.RetentionDays = 30
	}
	if s.cfg.RetentionDays > MaxHistoryDays {
		s.cfg.RetentionDays = MaxHistoryDays
	}
	if s.cfg.BedtimeStartHour > 23 {
		s.cfg.BedtimeStartHour = 22
	}
	if s.cfg.BedtimeEndHour > 23 {
		s.cfg.BedtimeEndHour = 7
	}
}

// Load reads config.json from dataDir into memory.
func (s *Store) Load() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.resetDefaultsLocked()
	path := filepath.Join(s.dataDir, "config.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var loaded AppConfig
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return err
	}
	s.cfg = loaded
	s.cfg.PauseUntilEpoch = 0 // Always start unpaused on boot
	if s.cfg.Lists == nil {
		s.cfg.Lists = []BlocklistSource{}
	}
	s.sanitizeLocked()
	return nil
}

// Save atomically persists the current configuration to disk.
func (s *Store) Save() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveLocked()
}

func (s *Store) saveLocked() error {
	if err := os.MkdirAll(s.dataDir, 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(s.cfg, "", "  ")
	if err != nil {
		return err
	}
	tmpPath := filepath.Join(s.dataDir, "config.json.tmp")
	finalPath := filepath.Join(s.dataDir, "config.json")
	if err := os.WriteFile(tmpPath, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmpPath, finalPath)
}

// FactoryReset wipes all persisted data files in dataDir and restores defaults.
func (s *Store) FactoryReset() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	entries, err := os.ReadDir(s.dataDir)
	if err == nil {
		for _, e := range entries {
			_ = os.RemoveAll(filepath.Join(s.dataDir, e.Name()))
		}
	}
	s.resetDefaultsLocked()
	return s.saveLocked()
}

// SetAdminCredentials updates admin username and salted SHA-256 password hash.
func (s *Store) SetAdminCredentials(user, pass string) error {
	salt := GenerateRandomHex(16)
	hash := ComputeSaltedSHA256(salt, pass)
	return s.Update(func(cfg *AppConfig) {
		cfg.AdminUser = TruncateString(user, 31)
		cfg.PassSalt = salt
		cfg.PassHash = hash
		cfg.AccountCreated = true
	})
}

// VerifyPassword performs constant-time validation of admin credentials.
func (s *Store) VerifyPassword(user, pass string) bool {
	s.mu.RLock()
	created := s.cfg.AccountCreated
	adminUser := s.cfg.AdminUser
	salt := s.cfg.PassSalt
	passHash := s.cfg.PassHash
	s.mu.RUnlock()

	if !created || user != adminUser {
		return false
	}
	calc := ComputeSaltedSHA256(salt, pass)
	return ConstantTimeEqual(calc, passHash)
}

// TruncateString truncates s to at most maxLen bytes safely.
func TruncateString(s string, maxLen int) string {
	if maxLen <= 0 {
		return ""
	}
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}

// IsSafePublicURL applies SSRF protection: rejects local/private/loopback targets for blocklist & DoH URLs.
func IsSafePublicURL(rawURL string, requireHTTPS bool) bool {
	if rawURL == "" {
		return false
	}
	var rest string
	if strings.HasPrefix(rawURL, "https://") {
		rest = rawURL[8:]
	} else if !requireHTTPS && strings.HasPrefix(rawURL, "http://") {
		rest = rawURL[7:]
	} else {
		return false
	}

	var hostBuf strings.Builder
	for i := 0; i < len(rest) && i < 95; i++ {
		c := rest[i]
		if c == '/' || c == ':' || c == '?' {
			break
		}
		if c == '@' || c == ' ' || c == '\r' || c == '\n' {
			return false
		}
		if c >= 'A' && c <= 'Z' {
			c += 32
		}
		hostBuf.WriteByte(c)
	}
	host := hostBuf.String()
	if len(host) < 3 || !strings.ContainsRune(host, '.') {
		return false
	}
	if host == "localhost" ||
		strings.HasPrefix(host, "127.") ||
		strings.HasPrefix(host, "10.") ||
		strings.HasPrefix(host, "192.168.") ||
		strings.HasPrefix(host, "169.254.") ||
		strings.HasPrefix(host, "0.") ||
		strings.HasPrefix(host, "[") {
		return false
	}
	if strings.HasPrefix(host, "172.") {
		parts := strings.Split(host, ".")
		if len(parts) >= 2 {
			if second, err := strconv.Atoi(parts[1]); err == nil && second >= 16 && second <= 31 {
				return false
			}
		}
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
			return false
		}
	}
	return true
}

// NormalizeDomain cleans and validates a DNS domain string.
func NormalizeDomain(input string) (string, bool) {
	input = strings.TrimLeft(input, " \t\r\n")
	if input == "" {
		return "", false
	}
	var b strings.Builder
	hasDot := false
	for i := 0; i < len(input) && b.Len() < 127; i++ {
		c := input[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '#' || c == '/' || c == '^' || c == '$' {
			break
		}
		if c >= 'A' && c <= 'Z' {
			c += 32
		}
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			if c == '.' {
				hasDot = true
			}
			b.WriteByte(c)
		} else {
			return "", false
		}
	}
	out := strings.Trim(b.String(), ".")
	if len(out) < 3 || !hasDot || !strings.ContainsRune(out, '.') {
		return "", false
	}
	if out == "localhost" || out == "localhost.localdomain" || out == "0.0.0.0" || out == "127.0.0.1" {
		return "", false
	}
	allDigitsAndDots := true
	for i := 0; i < len(out); i++ {
		c := out[i]
		if !((c >= '0' && c <= '9') || c == '.') {
			allDigitsAndDots = false
			break
		}
	}
	if allDigitsAndDots {
		return "", false
	}
	return out, true
}
