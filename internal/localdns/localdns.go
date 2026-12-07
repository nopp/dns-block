package localdns

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

const DefaultTTL uint32 = 300

// Supported record types for Local DNS and Kubernetes external-dns.
var SupportedTypes = map[string]bool{
	"A":     true,
	"AAAA":  true,
	"CNAME": true,
	"TXT":   true,
}

// Record represents a local DNS RRSet (compatible with external-dns Endpoint).
type Record struct {
	DNSName       string            `json:"dnsName"`
	RecordType    string            `json:"recordType"`
	Targets       []string          `json:"targets"`
	TTL           uint32            `json:"recordTTL"`
	SetIdentifier string            `json:"setIdentifier,omitempty"`
	Labels        map[string]string `json:"labels,omitempty"`
	ManagedBy     string            `json:"managedBy,omitempty"` // "manual" or "external-dns"
}

// ResolveResult is returned by Store.Resolve for DNS server packet encoding.
type ResolveResult struct {
	Found       bool     // true if domain exists in local DNS (even if NODATA for requested qtype)
	RecordType  string   // "A", "AAAA", "CNAME", "TXT", or "" for NODATA
	Targets     []string // matching RR targets
	TTL         uint32
	CNAMEChain  []string // optional local A/AAAA targets if RecordType == "CNAME" and target is also local
	CNAMEQType  uint16   // 1 (A) or 28 (AAAA) for CNAMEChain
	CNAMEChainT uint32
}

type recordKey struct {
	dnsName       string
	recordType    string
	setIdentifier string
}

// Store manages local DNS records with thread-safe lookups and atomic JSON persistence.
type Store struct {
	mu      sync.RWMutex
	dataDir string
	records map[recordKey]Record
}

// NewStore creates a Store backed by <dataDir>/local_dns.json and loads existing records.
func NewStore(dataDir string) (*Store, error) {
	if dataDir == "" {
		dataDir = "data"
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

// NormalizeDNSName lowercases a DNS name and trims trailing/leading whitespace and trailing dots.
// Wildcards like "*.k8s.home.arpa" are preserved.
func NormalizeDNSName(raw string) (string, bool) {
	name := strings.ToLower(strings.TrimSpace(raw))
	name = strings.TrimRight(name, ".")
	if name == "" || len(name) > 253 {
		return "", false
	}
	wildcard := false
	check := name
	if strings.HasPrefix(name, "*.") {
		wildcard = true
		check = name[2:]
	}
	if check == "" || strings.HasPrefix(check, ".") || strings.Contains(check, "..") {
		return "", false
	}
	for i := 0; i < len(check); i++ {
		c := check[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
		if !ok {
			return "", false
		}
	}
	if wildcard {
		return "*." + check, true
	}
	return check, true
}

// ValidateRecord checks record type and targets and returns a normalized copy.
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
	for _, t := range rec.Targets {
		t = strings.TrimSpace(t)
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
			// Preserve exact TXT value (including optional quotes used by external-dns)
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

	var labels map[string]string
	if len(rec.Labels) > 0 {
		labels = make(map[string]string, len(rec.Labels))
		for k, v := range rec.Labels {
			labels[k] = v
		}
	}

	return Record{
		DNSName:       name,
		RecordType:    rtype,
		Targets:       cleaned,
		TTL:           ttl,
		SetIdentifier: strings.TrimSpace(rec.SetIdentifier),
		Labels:        labels,
		ManagedBy:     managedBy,
	}, nil
}

// List returns a sorted copy of all local DNS records.
func (s *Store) List() []Record {
	s.mu.RLock()
	out := make([]Record, 0, len(s.records))
	for _, r := range s.records {
		out = append(out, cloneRecord(r))
	}
	s.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		if out[i].DNSName != out[j].DNSName {
			return out[i].DNSName < out[j].DNSName
		}
		if out[i].RecordType != out[j].RecordType {
			return out[i].RecordType < out[j].RecordType
		}
		return out[i].SetIdentifier < out[j].SetIdentifier
	})
	return out
}

// Upsert validates and stores a record atomically on disk.
func (s *Store) Upsert(rec Record) error {
	norm, err := ValidateRecord(rec)
	if err != nil {
		return err
	}
	s.mu.Lock()
	k := recordKey{dnsName: norm.DNSName, recordType: norm.RecordType, setIdentifier: norm.SetIdentifier}
	s.records[k] = norm
	err = s.saveLocked()
	s.mu.Unlock()
	return err
}

// Delete removes a record by DNS name, type, and optional setIdentifier.
func (s *Store) Delete(dnsName, recordType, setIdentifier string) error {
	name, ok := NormalizeDNSName(dnsName)
	if !ok {
		return errors.New("dominio invalido")
	}
	rtype := strings.ToUpper(strings.TrimSpace(recordType))
	k := recordKey{dnsName: name, recordType: rtype, setIdentifier: strings.TrimSpace(setIdentifier)}

	s.mu.Lock()
	delete(s.records, k)
	err := s.saveLocked()
	s.mu.Unlock()
	return err
}

// ApplyChanges atomically applies external-dns Delete, UpdateOld, UpdateNew, and Create batches.
func (s *Store) ApplyChanges(toDelete, updateOld, updateNew, toCreate []Record) error {
	validatedCreate := make([]Record, 0, len(toCreate))
	for _, r := range toCreate {
		if !SupportedTypes[strings.ToUpper(strings.TrimSpace(r.RecordType))] {
			continue
		}
		r.ManagedBy = "external-dns"
		norm, err := ValidateRecord(r)
		if err != nil {
			return err
		}
		validatedCreate = append(validatedCreate, norm)
	}
	validatedUpdateNew := make([]Record, 0, len(updateNew))
	for _, r := range updateNew {
		if !SupportedTypes[strings.ToUpper(strings.TrimSpace(r.RecordType))] {
			continue
		}
		r.ManagedBy = "external-dns"
		norm, err := ValidateRecord(r)
		if err != nil {
			return err
		}
		validatedUpdateNew = append(validatedUpdateNew, norm)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	for _, r := range toDelete {
		if name, ok := NormalizeDNSName(r.DNSName); ok {
			k := recordKey{dnsName: name, recordType: strings.ToUpper(strings.TrimSpace(r.RecordType)), setIdentifier: strings.TrimSpace(r.SetIdentifier)}
			delete(s.records, k)
		}
	}
	for _, r := range updateOld {
		if name, ok := NormalizeDNSName(r.DNSName); ok {
			k := recordKey{dnsName: name, recordType: strings.ToUpper(strings.TrimSpace(r.RecordType)), setIdentifier: strings.TrimSpace(r.SetIdentifier)}
			delete(s.records, k)
		}
	}
	for _, r := range validatedUpdateNew {
		k := recordKey{dnsName: r.DNSName, recordType: r.RecordType, setIdentifier: r.SetIdentifier}
		s.records[k] = r
	}
	for _, r := range validatedCreate {
		k := recordKey{dnsName: r.DNSName, recordType: r.RecordType, setIdentifier: r.SetIdentifier}
		s.records[k] = r
	}
	return s.saveLocked()
}

// Clear removes all local DNS records (used during factory reset).
func (s *Store) Clear() error {
	s.mu.Lock()
	s.records = make(map[recordKey]Record)
	err := s.saveLocked()
	s.mu.Unlock()
	return err
}

// Resolve looks up domain for the requested DNS QTYPE (1=A, 28=AAAA, 5=CNAME, 16=TXT).
// Supports exact match, wildcard (*.parent), CNAME chaining to local targets, and NODATA.
func (s *Store) Resolve(domain string, qtype uint16) ResolveResult {
	name := strings.ToLower(strings.TrimRight(domain, "."))
	if name == "" {
		return ResolveResult{}
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	candidates := []string{name}
	if dot := strings.IndexByte(name, '.'); dot > 0 && dot+1 < len(name) {
		candidates = append(candidates, "*."+name[dot+1:])
	}

	wantType := qtypeToString(qtype)

	for _, cand := range candidates {
		// 1. Exact QTYPE match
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

		// 2. CNAME fallback (for A, AAAA, CNAME, or any query)
		if cnameTargets, ttl, ok := s.collectTargetsLocked(cand, "CNAME"); ok {
			res := ResolveResult{
				Found:      true,
				RecordType: "CNAME",
				Targets:    cnameTargets[:1],
				TTL:        ttl,
			}
			// If querying A or AAAA and the CNAME target is also in local DNS, chain it!
			if (qtype == 1 || qtype == 28) && len(cnameTargets) > 0 {
				if chainTargets, chainTTL, ok2 := s.collectTargetsLocked(cnameTargets[0], wantType); ok2 {
					res.CNAMEChain = chainTargets
					res.CNAMEQType = qtype
					res.CNAMEChainT = chainTTL
				}
			}
			return res
		}

		// 3. Domain exists locally under another record type -> return NODATA instead of leaking upstream
		if s.domainExistsLocked(cand) {
			return ResolveResult{Found: true}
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
	cp.Targets = append([]string(nil), r.Targets...)
	if len(r.Labels) > 0 {
		cp.Labels = make(map[string]string, len(r.Labels))
		for k, v := range r.Labels {
			cp.Labels[k] = v
		}
	}
	return cp
}

// Load reads local_dns.json from dataDir.
func (s *Store) Load() error {
	path := filepath.Join(s.dataDir, "local_dns.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var list []Record
	if err := json.Unmarshal(raw, &list); err != nil {
		return err
	}
	s.mu.Lock()
	s.records = make(map[recordKey]Record, len(list))
	for _, r := range list {
		if norm, err := ValidateRecord(r); err == nil {
			k := recordKey{dnsName: norm.DNSName, recordType: norm.RecordType, setIdentifier: norm.SetIdentifier}
			s.records[k] = norm
		}
	}
	s.mu.Unlock()
	return nil
}

func (s *Store) saveLocked() error {
	if err := os.MkdirAll(s.dataDir, 0o755); err != nil {
		return err
	}
	list := make([]Record, 0, len(s.records))
	for _, r := range s.records {
		list = append(list, r)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].DNSName != list[j].DNSName {
			return list[i].DNSName < list[j].DNSName
		}
		if list[i].RecordType != list[j].RecordType {
			return list[i].RecordType < list[j].RecordType
		}
		return list[i].SetIdentifier < list[j].SetIdentifier
	})
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	tmpPath := filepath.Join(s.dataDir, "local_dns.json.tmp")
	finalPath := filepath.Join(s.dataDir, "local_dns.json")
	if err := os.WriteFile(tmpPath, raw, 0o644); err != nil {
		return err
	}
	return os.Rename(tmpPath, finalPath)
}
