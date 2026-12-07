package dnsserver

import (
	"encoding/binary"
	"time"
)

type cacheKey struct {
	domain string
	qtype  uint16
}

type cacheEntry struct {
	expires  time.Time
	lastUsed time.Time
	payload  []byte
}

func (s *Server) ClearCache() {
	s.cacheMu.Lock()
	clear(s.cache)
	s.cacheMu.Unlock()
}

func (s *Server) CacheUsedCount() int {
	now := time.Now()
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()

	active := 0
	for k, e := range s.cache {
		if now.Before(e.expires) {
			active++
		} else {
			delete(s.cache, k)
		}
	}
	return active
}

func (s *Server) lookupCache(domain string, qtype, origTxID uint16) ([]byte, bool) {
	key := cacheKey{domain: domain, qtype: qtype}
	now := time.Now()

	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()

	entry, ok := s.cache[key]
	if !ok {
		return nil, false
	}
	if !now.Before(entry.expires) {
		delete(s.cache, key)
		return nil, false
	}
	entry.lastUsed = now

	out := make([]byte, len(entry.payload))
	copy(out, entry.payload)
	binary.BigEndian.PutUint16(out[0:2], origTxID)
	return out, true
}

func (s *Server) storeCache(domain string, qtype uint16, resp []byte) {
	if len(resp) <= dnsHeaderSize || len(resp) > DNSCacheMaxSz {
		return
	}
	rcode := resp[3] & 0x0F
	anCount := binary.BigEndian.Uint16(resp[6:8])
	if rcode != 0 || anCount == 0 {
		return
	}

	ttlSec := extractMinTTL(resp)
	key := cacheKey{domain: domain, qtype: qtype}
	now := time.Now()
	payload := make([]byte, len(resp))
	copy(payload, resp)

	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()

	if _, exists := s.cache[key]; !exists && len(s.cache) >= DNSCacheSlots {
		var victim cacheKey
		var oldest time.Time
		for k, e := range s.cache {
			if !now.Before(e.expires) {
				victim = k
				break
			}
			if oldest.IsZero() || e.lastUsed.Before(oldest) {
				oldest = e.lastUsed
				victim = k
			}
		}
		delete(s.cache, victim)
	}

	s.cache[key] = &cacheEntry{
		expires:  now.Add(time.Duration(ttlSec) * time.Second),
		lastUsed: now,
		payload:  payload,
	}
}
