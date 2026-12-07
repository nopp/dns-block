package localdns

import (
	"cmp"
	"encoding/json"
	"errors"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"dns-block/internal/config"
)

const DefaultTTL uint32 = 300

var SupportedTypes = map[string]bool{
	"A":     true,
	"AAAA":  true,
	"CNAME": true,
	"TXT":   true,
}

type Record struct {
	DNSName       string            `json:"dnsName"`
	RecordType    string            `json:"recordType"`
	Targets       []string          `json:"targets"`
	TTL           uint32            `json:"recordTTL"`
	SetIdentifier string            `json:"setIdentifier,omitempty"`
	Labels        map[string]string `json:"labels,omitempty"`
	ManagedBy     string            `json:"managedBy,omitempty"` // "manual" or "external-dns"
}

func (r Record) key() recordKey {
	return recordKey{
		dnsName:       r.DNSName,
		recordType:    r.RecordType,
		setIdentifier: r.SetIdentifier,
	}
}

type ResolveResult struct {
	Found       bool
	RecordType  string
	Targets     []string
	TTL         uint32
	CNAMEChain  []string
	CNAMEQType  uint16
	CNAMEChainT uint32
}

type recordKey struct {
	dnsName       string
	recordType    string
	setIdentifier string
}

type Store struct {
	mu      sync.RWMutex
	dataDir string
	records map[recordKey]Record
}

func NewStore(dataDir string) (*Store, error) {
	if dataDir == "" {
		dataDir = config.DefaultDataDir
	}
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return nil, err
	}
	s := &Store{
		dataDir: dataDir,
		records: make(map[recordKey]Record),
	}
	_ = s.Load()
	return s, nil
}

// NormalizeDNSName lowercases a DNS name and trims surrounding spaces and trailing dots.
// Leading wildcards like "*.home.arpa" are preserved.
func NormalizeDNSName(raw string) (string, bool) {
	name := strings.TrimRight(strings.ToLower(strings.TrimSpace(raw)), ".")
	if name == "" || len(name) > 253 {
		return "", false
	}

	check, wildcard := strings.CutPrefix(name, "*.")
	if check == "" || strings.HasPrefix(check, ".") || strings.Contains(check, "..") {
		return "", false
	}
	for i := 0; i < len(check); i++ {
		c := check[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.') {
			return "", false
		}
	}
	if wildcard {
		return "*." + check, true
	}
	return check, true
}

func ValidateRecord(rec Record) (Record, error) {
	name, ok := NormalizeDNSName(rec.DNSName)
	if !ok {
		return Record{}, errors.New("dominio invalido")
	}
	rtype := strings.ToUpper(strings.TrimSpace(rec.RecordType))
	if !SupportedTypes[rtype] {
		return Record{}, errors.New("tipo de registro nao suportado (use A, AAAA, CNAME ou TXT)")
	}
	if len(rec.Targets) == 0 {
		return Record{}, errors.New("informe ao menos um destino")
	}

	cleaned := make([]string, 0, len(rec.Targets))
	for _, raw := range rec.Targets {
		t := strings.TrimSpace(raw)
		if t == "" {
			continue
		}
		switch rtype {
		case "A":
			ip := net.ParseIP(t)
			if ip == nil || ip.To4() == nil {
				return Record{}, errors.New("destino invalido para registro A (esperado IPv4)")
			}
			cleaned = append(cleaned, ip.To4().String())
		case "AAAA":
			ip := net.ParseIP(t)
			if ip == nil || ip.To4() != nil {
				return Record{}, errors.New("destino invalido para registro AAAA (esperado IPv6)")
			}
			cleaned = append(cleaned, ip.String())
		case "CNAME":
			cname, valid := NormalizeDNSName(t)
			if !valid || strings.HasPrefix(cname, "*.") {
				return Record{}, errors.New("destino invalido para registro CNAME")
			}
			cleaned = append(cleaned, cname)
		case "TXT":
			cleaned = append(cleaned, t)
		}
	}
	if len(cleaned) == 0 {
		return Record{}, errors.New("informe ao menos um destino valido")
	}

	ttl := rec.TTL
	if ttl == 0 {
		ttl = DefaultTTL
	}
	managedBy := rec.ManagedBy
	if managedBy == "" {
		managedBy = "manual"
	}

	return Record{
		DNSName:       name,
		RecordType:    rtype,
		Targets:       cleaned,
		TTL:           ttl,
		SetIdentifier: strings.TrimSpace(rec.SetIdentifier),
		Labels:        maps.Clone(rec.Labels),
		ManagedBy:     managedBy,
	}, nil
}

func (s *Store) List() []Record {
	s.mu.RLock()
	out := make([]Record, 0, len(s.records))
	for _, r := range s.records {
		out = append(out, cloneRecord(r))
	}
	s.mu.RUnlock()

	sortRecords(out)
	return out
}

func (s *Store) Upsert(rec Record) error {
	norm, err := ValidateRecord(rec)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	s.records[norm.key()] = norm
	return s.saveLocked()
}

func (s *Store) Delete(dnsName, recordType, setIdentifier string) error {
	name, ok := NormalizeDNSName(dnsName)
	if !ok {
		return errors.New("dominio invalido")
	}
	k := recordKey{
		dnsName:       name,
		recordType:    strings.ToUpper(strings.TrimSpace(recordType)),
		setIdentifier: strings.TrimSpace(setIdentifier),
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.records, k)
	return s.saveLocked()
}

// ApplyChanges atomically applies external-dns delete, update, and create batches.
func (s *Store) ApplyChanges(toDelete, updateOld, updateNew, toCreate []Record) error {
	validated, err := validateBatch(append(slices.Clone(updateNew), toCreate...))
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	for _, batch := range [][]Record{toDelete, updateOld} {
		for _, r := range batch {
			if name, ok := NormalizeDNSName(r.DNSName); ok {
				k := recordKey{
					dnsName:       name,
					recordType:    strings.ToUpper(strings.TrimSpace(r.RecordType)),
					setIdentifier: strings.TrimSpace(r.SetIdentifier),
				}
				delete(s.records, k)
			}
		}
	}
	for _, r := range validated {
		s.records[r.key()] = r
	}
	return s.saveLocked()
}

func validateBatch(records []Record) ([]Record, error) {
	out := make([]Record, 0, len(records))
	for _, r := range records {
		if !SupportedTypes[strings.ToUpper(strings.TrimSpace(r.RecordType))] {
			continue
		}
		r.ManagedBy = "external-dns"
		norm, err := ValidateRecord(r)
		if err != nil {
			return nil, err
		}
		out = append(out, norm)
	}
	return out, nil
}

func (s *Store) Clear() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	clear(s.records)
	return s.saveLocked()
}

// Resolve looks up domain for the requested DNS QTYPE (A, AAAA, CNAME, TXT),
// supporting exact names, single-level wildcards (*.parent), local CNAME chains, and NODATA.
func (s *Store) Resolve(domain string, qtype uint16) ResolveResult {
	name := strings.ToLower(strings.TrimRight(domain, "."))
	if name == "" {
		return ResolveResult{}
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	candidates := []string{name}
	if _, rest, ok := strings.Cut(name, "."); ok && rest != "" {
		candidates = append(candidates, "*."+rest)
	}

	wantType := qtypeToString(qtype)
	for _, cand := range candidates {
		if wantType != "" {
			if targets, ttl, ok := s.collectTargetsLocked(cand, wantType); ok {
				return ResolveResult{
					Found:      true,
					RecordType: wantType,
					Targets:    targets,
					TTL:        ttl,
				}
			}
		}

		if cnameTargets, ttl, ok := s.collectTargetsLocked(cand, "CNAME"); ok {
			res := ResolveResult{
				Found:      true,
				RecordType: "CNAME",
				Targets:    cnameTargets[:1],
				TTL:        ttl,
			}
			if (qtype == 1 || qtype == 28) && len(cnameTargets) > 0 {
				if chainTargets, chainTTL, ok := s.collectTargetsLocked(cnameTargets[0], wantType); ok {
					res.CNAMEChain = chainTargets
					res.CNAMEQType = qtype
					res.CNAMEChainT = chainTTL
				}
			}
			return res
		}

		if s.domainExistsLocked(cand) {
			return ResolveResult{Found: true} // NODATA
		}
	}

	return ResolveResult{}
}

func (s *Store) collectTargetsLocked(dnsName, rtype string) ([]string, uint32, bool) {
	var targets []string
	var ttl uint32
	for k, r := range s.records {
		if k.dnsName == dnsName && k.recordType == rtype {
			targets = append(targets, r.Targets...)
			if ttl == 0 || r.TTL < ttl {
				ttl = r.TTL
			}
		}
	}
	if len(targets) == 0 {
		return nil, 0, false
	}
	if ttl == 0 {
		ttl = DefaultTTL
	}
	return targets, ttl, true
}

func (s *Store) domainExistsLocked(dnsName string) bool {
	for k := range s.records {
		if k.dnsName == dnsName {
			return true
		}
	}
	return false
}

func qtypeToString(qtype uint16) string {
	switch qtype {
	case 1:
		return "A"
	case 5:
		return "CNAME"
	case 16:
		return "TXT"
	case 28:
		return "AAAA"
	default:
		return ""
	}
}

func cloneRecord(r Record) Record {
	cp := r
	cp.Targets = slices.Clone(r.Targets)
	cp.Labels = maps.Clone(r.Labels)
	return cp
}

func sortRecords(list []Record) {
	slices.SortFunc(list, func(a, b Record) int {
		if c := cmp.Compare(a.DNSName, b.DNSName); c != 0 {
			return c
		}
		if c := cmp.Compare(a.RecordType, b.RecordType); c != 0 {
			return c
		}
		return cmp.Compare(a.SetIdentifier, b.SetIdentifier)
	})
}

func (s *Store) Load() error {
	raw, err := os.ReadFile(filepath.Join(s.dataDir, "local_dns.json"))
	if err != nil {
		return err
	}
	var list []Record
	if err := json.Unmarshal(raw, &list); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.records = make(map[recordKey]Record, len(list))
	for _, r := range list {
		if norm, err := ValidateRecord(r); err == nil {
			s.records[norm.key()] = norm
		}
	}
	return nil
}

func (s *Store) saveLocked() error {
	list := make([]Record, 0, len(s.records))
	for _, r := range s.records {
		list = append(list, r)
	}
	sortRecords(list)

	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	return config.WriteFileAtomic(filepath.Join(s.dataDir, "local_dns.json"), raw, 0o644)
}
