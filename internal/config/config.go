package config

import (
	"encoding/json"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
)

const (
	MaxBlocklists     = 16
	MaxCustomDomains  = 1000
	MaxNativeTrackers = 7
	MaxCategories     = 4
	MaxAppsGames      = 20
	MaxHistoryDays    = 90
	DefaultDataDir    = "data"
)

type BlocklistSource struct {
	Name        string `json:"name"`
	URL         string `json:"url"`
	Enabled     bool   `json:"enabled"`
	DomainCount uint32 `json:"domainCount"`
	LastUpdated uint32 `json:"lastUpdated"`
}

type ConditionalForward struct {
	Domain   string `json:"domain"`
	Upstream string `json:"upstream"`
}

type AppConfig struct {
	AccountCreated bool   `json:"accountCreated"`
	AdminUser      string `json:"adminUser"`
	PassSalt       string `json:"passSalt"`
	PassHash       string `json:"passHash"`

	WifiConfigured bool   `json:"wifiConfigured"`
	WifiSSID       string `json:"wifiSsid"`
	WifiPass       string `json:"wifiPass"`
	UseStaticIP    bool   `json:"useStaticIp"`
	StaticIP       string `json:"staticIp"`
	Gateway        string `json:"gateway"`
	Subnet         string `json:"subnet"`
	Hostname       string `json:"hostname"`

	APSSID            string `json:"apSsid"`
	APPass            string `json:"apPass"`
	APHidden          bool   `json:"apHidden"`
	RecoveryAPEnabled bool   `json:"recoveryApEnabled"`

	ProtectionEnabled bool   `json:"protectionEnabled"`
	PauseUntilEpoch   uint32 `json:"pauseUntilEpoch"`
	UpstreamMode      uint8  `json:"upstreamMode"` // 0 = DoH, 1 = UDP/TCP
	DohURL1           string `json:"dohUrl1"`
	DohURL2           string `json:"dohUrl2"`
	Upstream1         string `json:"upstream1"`
	Upstream2         string `json:"upstream2"`
	BlockMode         uint8  `json:"blockMode"` // 0 = Null IP, 1 = NXDOMAIN
	CacheEnabled      bool   `json:"cacheEnabled"`
	BlockIPv6Ads      bool   `json:"blockIPv6Ads"`
	TzOffsetHours     int8   `json:"tzOffsetHours"`

	RetentionDays uint16 `json:"retentionDays"`

	AutoUpdateMode uint8  `json:"autoUpdateMode"` // 0 = Manual, 1 = Daily, 2 = Weekly
	LastSyncEpoch  uint32 `json:"lastSyncEpoch"`

	NativeTrackersMask uint16 `json:"nativeTrackersMask"`
	CategoriesMask     uint16 `json:"categoriesMask"`
	BlockedAppsMask    uint32 `json:"blockedAppsMask"`

	YoutubeRestrictMode uint8 `json:"youtubeRestrictMode"` // 0 = Off, 1 = Moderate, 2 = Strict
	SafeSearchEnabled   bool  `json:"safeSearchEnabled"`
	BedtimeEnabled      bool  `json:"bedtimeEnabled"`
	BedtimeStartHour    uint8 `json:"bedtimeStartHour"`
	BedtimeEndHour      uint8 `json:"bedtimeEndHour"`

	Lists               []BlocklistSource    `json:"lists"`
	WebhookDomains      []string             `json:"webhookDomains,omitempty"`
	ConditionalForwards []ConditionalForward `json:"conditionalForwards,omitempty"`
}

// Store holds AppConfig in memory and writes changes atomically to config.json.
type Store struct {
	mu             sync.RWMutex
	dataDir        string
	cfg            AppConfig
	listLastStatus [MaxBlocklists]int16
}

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

func (s *Store) DataDir() string {
	return s.dataDir
}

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
		StaticIP:          "192.168.1.53",
		Gateway:           "192.168.1.1",
		Subnet:            "255.255.255.0",
		Hostname:          "dns-block",
		APSSID:            "dns-block-Setup",
		RecoveryAPEnabled: true,
		ProtectionEnabled: true,
		DohURL1:           "https://dns.adguard-dns.com/dns-query",
		DohURL2:           "https://dns.quad9.net/dns-query",
		Upstream1:         "1.1.1.1",
		Upstream2:         "9.9.9.9",
		CacheEnabled:      true,
		BlockIPv6Ads:      true,
		TzOffsetHours:     -3,
		RetentionDays:     30,
		AutoUpdateMode:    1,
		BedtimeStartHour:  22,
		BedtimeEndHour:    7,
		Lists:             DefaultBlocklists(),
	}
}

func (s *Store) Snapshot() AppConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()

	cp := s.cfg
	cp.Lists = slices.Clone(s.cfg.Lists)
	cp.WebhookDomains = slices.Clone(s.cfg.WebhookDomains)
	cp.ConditionalForwards = slices.Clone(s.cfg.ConditionalForwards)
	return cp
}

func (s *Store) Update(fn func(*AppConfig)) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	fn(&s.cfg)
	s.sanitizeLocked()
	return s.saveLocked()
}

func (s *Store) UpdateInMemory(fn func(*AppConfig)) {
	s.mu.Lock()
	defer s.mu.Unlock()

	fn(&s.cfg)
	s.sanitizeLocked()
}

func (s *Store) GetListStatus(i int) int16 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if i < 0 || i >= MaxBlocklists {
		return 0
	}
	return s.listLastStatus[i]
}

func (s *Store) SetListStatus(i int, code int16) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if i >= 0 && i < MaxBlocklists {
		s.listLastStatus[i] = code
	}
}

func (s *Store) ShiftListStatusOnDelete(idx int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if idx < 0 || idx >= MaxBlocklists {
		return
	}
	copy(s.listLastStatus[idx:], s.listLastStatus[idx+1:])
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
	} else if s.cfg.RetentionDays > MaxHistoryDays {
		s.cfg.RetentionDays = MaxHistoryDays
	}
	if s.cfg.BedtimeStartHour > 23 {
		s.cfg.BedtimeStartHour = 22
	}
	if s.cfg.BedtimeEndHour > 23 {
		s.cfg.BedtimeEndHour = 7
	}
}

func (s *Store) Load() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.resetDefaultsLocked()
	raw, err := os.ReadFile(filepath.Join(s.dataDir, "config.json"))
	if err != nil {
		return err
	}
	var loaded AppConfig
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return err
	}
	s.cfg = loaded
	s.cfg.PauseUntilEpoch = 0 // always start unpaused on boot
	if s.cfg.Lists == nil {
		s.cfg.Lists = []BlocklistSource{}
	}
	s.sanitizeLocked()
	return nil
}

func (s *Store) Save() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveLocked()
}

func (s *Store) saveLocked() error {
	raw, err := json.MarshalIndent(s.cfg, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomic(filepath.Join(s.dataDir, "config.json"), raw, 0o600)
}

func (s *Store) FactoryReset() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if entries, err := os.ReadDir(s.dataDir); err == nil {
		for _, e := range entries {
			_ = os.RemoveAll(filepath.Join(s.dataDir, e.Name()))
		}
	}
	s.resetDefaultsLocked()
	return s.saveLocked()
}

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
	return ConstantTimeEqual(ComputeSaltedSHA256(salt, pass), passHash)
}

// WriteFileAtomic writes data to a temporary sibling file and renames it into place.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmpPath := path + ".tmp"
	if err := os.WriteFile(tmpPath, data, perm); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func TruncateString(s string, maxLen int) string {
	if maxLen <= 0 {
		return ""
	}
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}

// IsSafePublicURL blocks private, loopback, link-local, and malformed URLs to prevent SSRF.
func IsSafePublicURL(rawURL string, requireHTTPS bool) bool {
	if rawURL == "" || strings.ContainsAny(rawURL, " \r\n") {
		return false
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.User != nil {
		return false
	}
	switch u.Scheme {
	case "https":
	case "http":
		if requireHTTPS {
			return false
		}
	default:
		return false
	}

	host := strings.ToLower(u.Hostname())
	if len(host) < 3 || len(host) > 253 || !strings.ContainsRune(host, '.') {
		return false
	}
	// Reject raw IPv6 literals in URLs (e.g. https://[::1]/...)
	if strings.ContainsRune(host, ':') {
		return false
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
			return false
		}
	}
	return true
}

// NormalizeDomain cleans and validates a DNS domain string (rejecting IPs and localhost).
func NormalizeDomain(input string) (string, bool) {
	input = strings.TrimLeft(input, " \t\r\n")
	if input == "" {
		return "", false
	}

	if cut := strings.IndexAny(input, " \t\r\n#/^$"); cut >= 0 {
		input = input[:cut]
	}
	if len(input) > 127 {
		input = input[:127]
	}

	out := strings.Trim(strings.ToLower(input), ".")
	if len(out) < 3 || !strings.ContainsRune(out, '.') {
		return "", false
	}
	if out == "localhost" || out == "localhost.localdomain" {
		return "", false
	}

	allDigitsAndDots := true
	for i := 0; i < len(out); i++ {
		c := out[i]
		valid := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
		if !valid {
			return "", false
		}
		if (c < '0' || c > '9') && c != '.' {
			allDigitsAndDots = false
		}
	}
	if allDigitsAndDots {
		return "", false
	}
	return out, true
}
