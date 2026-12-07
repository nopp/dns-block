package externaldns

import (
	"encoding/json"
	"log"
	"net/http"
	"strings"

	"dns-block/internal/config"
	"dns-block/internal/localdns"
)

const MediaTypeVersion1 = "application/external.dns.webhook+json;version=1"

type DomainFilter struct {
	Filters []string `json:"filters"`
}

type ProviderSpecificProperty struct {
	Name  string `json:"name,omitempty"`
	Value string `json:"value,omitempty"`
}

type Endpoint struct {
	DNSName          string                     `json:"dnsName,omitempty"`
	Targets          []string                   `json:"targets,omitempty"`
	RecordType       string                     `json:"recordType,omitempty"`
	SetIdentifier    string                     `json:"setIdentifier,omitempty"`
	RecordTTL        int64                      `json:"recordTTL,omitempty"`
	Labels           map[string]string          `json:"labels,omitempty"`
	ProviderSpecific []ProviderSpecificProperty `json:"providerSpecific,omitempty"`
}

type Changes struct {
	Create    []Endpoint `json:"create,omitempty"`
	UpdateOld []Endpoint `json:"updateOld,omitempty"`
	UpdateNew []Endpoint `json:"updateNew,omitempty"`
	Delete    []Endpoint `json:"delete,omitempty"`
}

// WebhookServer implements the Kubernetes external-dns Webhook Provider v1 HTTP API.
type WebhookServer struct {
	store     *localdns.Store
	filtersFn func() []string
	token     string
	onChange  func()
	mux       *http.ServeMux
}

func NewWebhookServer(store *localdns.Store, filtersFn func() []string, bearerToken string, onChange func()) *WebhookServer {
	ws := &WebhookServer{
		store:     store,
		filtersFn: filtersFn,
		token:     strings.TrimSpace(bearerToken),
		onChange:  onChange,
		mux:       http.NewServeMux(),
	}

	ws.mux.HandleFunc("GET /{$}", ws.handleNegotiate)
	ws.mux.HandleFunc("GET /records", ws.handleGetRecords)
	ws.mux.HandleFunc("POST /records", ws.handleApplyChanges)
	ws.mux.HandleFunc("POST /adjustendpoints", ws.handleAdjustEndpoints)
	ws.mux.HandleFunc("GET /healthz", ws.handleHealthz)
	ws.mux.HandleFunc("HEAD /healthz", ws.handleHealthz)
	return ws
}

func (ws *WebhookServer) Handler() http.Handler {
	return ws.mux
}

func (ws *WebhookServer) checkAuth(w http.ResponseWriter, r *http.Request) bool {
	if ws.token == "" {
		return true
	}
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || !config.ConstantTimeEqual(strings.TrimSpace(token), ws.token) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return false
	}
	return true
}

func (ws *WebhookServer) domainFilters() []string {
	if ws.filtersFn == nil {
		return []string{}
	}
	raw := ws.filtersFn()
	out := make([]string, 0, len(raw))
	for _, f := range raw {
		if f = strings.ToLower(strings.Trim(strings.TrimSpace(f), ".")); f != "" {
			out = append(out, f)
		}
	}
	return out
}

func matchesDomainFilter(dnsName string, filters []string) bool {
	if len(filters) == 0 {
		return true
	}
	name := strings.ToLower(strings.TrimRight(strings.TrimSpace(dnsName), "."))
	for _, f := range filters {
		if name == f || strings.HasSuffix(name, "."+f) {
			return true
		}
	}
	return false
}

func endpointsToRecords(eps []Endpoint, filters []string) []localdns.Record {
	out := make([]localdns.Record, 0, len(eps))
	for _, ep := range eps {
		if !matchesDomainFilter(ep.DNSName, filters) {
			continue
		}
		ttl := localdns.DefaultTTL
		if ep.RecordTTL > 0 {
			ttl = uint32(ep.RecordTTL)
		}
		out = append(out, localdns.Record{
			DNSName:       ep.DNSName,
			RecordType:    ep.RecordType,
			Targets:       ep.Targets,
			TTL:           ttl,
			SetIdentifier: ep.SetIdentifier,
			Labels:        ep.Labels,
			ManagedBy:     "external-dns",
		})
	}
	return out
}

func writeWebhookJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", MediaTypeVersion1)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func (ws *WebhookServer) handleHealthz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte("ok"))
	}
}

func (ws *WebhookServer) handleNegotiate(w http.ResponseWriter, r *http.Request) {
	if !ws.checkAuth(w, r) {
		return
	}
	writeWebhookJSON(w, http.StatusOK, DomainFilter{Filters: ws.domainFilters()})
}

func (ws *WebhookServer) handleGetRecords(w http.ResponseWriter, r *http.Request) {
	if !ws.checkAuth(w, r) {
		return
	}
	filters := ws.domainFilters()
	records := ws.store.List()
	endpoints := make([]Endpoint, 0, len(records))
	for _, rec := range records {
		if !matchesDomainFilter(rec.DNSName, filters) {
			continue
		}
		endpoints = append(endpoints, Endpoint{
			DNSName:       rec.DNSName,
			Targets:       rec.Targets,
			RecordType:    rec.RecordType,
			SetIdentifier: rec.SetIdentifier,
			RecordTTL:     int64(rec.TTL),
			Labels:        rec.Labels,
		})
	}
	writeWebhookJSON(w, http.StatusOK, endpoints)
}

func (ws *WebhookServer) handleApplyChanges(w http.ResponseWriter, r *http.Request) {
	if !ws.checkAuth(w, r) {
		return
	}
	var changes Changes
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&changes); err != nil {
		http.Error(w, "invalid changes payload: "+err.Error(), http.StatusBadRequest)
		return
	}

	filters := ws.domainFilters()
	delRecs := endpointsToRecords(changes.Delete, filters)
	oldRecs := endpointsToRecords(changes.UpdateOld, filters)
	newRecs := endpointsToRecords(changes.UpdateNew, filters)
	addRecs := endpointsToRecords(changes.Create, filters)

	if err := ws.store.ApplyChanges(delRecs, oldRecs, newRecs, addRecs); err != nil {
		log.Printf("[external-dns] failed to apply changes: %v", err)
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	if ws.onChange != nil {
		ws.onChange()
	}
	log.Printf("[external-dns] applied changes: create=%d update=%d delete=%d", len(addRecs), len(newRecs), len(delRecs))
	w.WriteHeader(http.StatusNoContent)
}

func (ws *WebhookServer) handleAdjustEndpoints(w http.ResponseWriter, r *http.Request) {
	if !ws.checkAuth(w, r) {
		return
	}
	var in []Endpoint
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&in); err != nil {
		http.Error(w, "invalid endpoints payload: "+err.Error(), http.StatusBadRequest)
		return
	}

	filters := ws.domainFilters()
	out := make([]Endpoint, 0, len(in))
	for _, ep := range in {
		rtype := strings.ToUpper(strings.TrimSpace(ep.RecordType))
		if !localdns.SupportedTypes[rtype] {
			continue
		}
		name, ok := localdns.NormalizeDNSName(ep.DNSName)
		if !ok || !matchesDomainFilter(name, filters) {
			continue
		}
		ep.DNSName = name
		ep.RecordType = rtype
		if ep.RecordTTL <= 0 {
			ep.RecordTTL = int64(localdns.DefaultTTL)
		}
		out = append(out, ep)
	}
	writeWebhookJSON(w, http.StatusOK, out)
}
