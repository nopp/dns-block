package config

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"sync"
	"time"
)

const (
	MaxSessions = 16
	SessionTTL  = 24 * time.Hour
)

func GenerateRandomHex(numHexChars int) string {
	buf := make([]byte, (numHexChars+1)/2)
	if _, err := rand.Read(buf); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return hex.EncodeToString(buf)[:numHexChars]
}

func ComputeSaltedSHA256(salt, password string) string {
	sum := sha256.Sum256([]byte(salt + ":" + password))
	return hex.EncodeToString(sum[:])
}

func ConstantTimeEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// SessionStore manages active web UI authentication sessions with sliding expiration.
type SessionStore struct {
	mu       sync.Mutex
	sessions map[string]time.Time
}

func NewSessionStore() *SessionStore {
	return &SessionStore{
		sessions: make(map[string]time.Time, MaxSessions),
	}
}

func (ss *SessionStore) Create() string {
	ss.mu.Lock()
	defer ss.mu.Unlock()

	now := time.Now()
	for tok, exp := range ss.sessions {
		if !now.Before(exp) {
			delete(ss.sessions, tok)
		}
	}
	if len(ss.sessions) >= MaxSessions {
		var oldestTok string
		var oldestExp time.Time
		for tok, exp := range ss.sessions {
			if oldestExp.IsZero() || exp.Before(oldestExp) {
				oldestTok = tok
				oldestExp = exp
			}
		}
		delete(ss.sessions, oldestTok)
	}

	tok := GenerateRandomHex(32)
	ss.sessions[tok] = now.Add(SessionTTL)
	return tok
}

func (ss *SessionStore) IsValid(token string) bool {
	if len(token) != 32 {
		return false
	}
	ss.mu.Lock()
	defer ss.mu.Unlock()

	now := time.Now()
	for stored, exp := range ss.sessions {
		if !now.Before(exp) {
			delete(ss.sessions, stored)
			continue
		}
		if ConstantTimeEqual(token, stored) {
			ss.sessions[stored] = now.Add(SessionTTL)
			return true
		}
	}
	return false
}

func (ss *SessionStore) Invalidate(token string) {
	ss.mu.Lock()
	defer ss.mu.Unlock()

	for stored := range ss.sessions {
		if ConstantTimeEqual(token, stored) {
			delete(ss.sessions, stored)
		}
	}
}

func (ss *SessionStore) InvalidateAll() {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	clear(ss.sessions)
}

// LoginRateLimiter locks login for 60 seconds after 5 consecutive failed attempts.
type LoginRateLimiter struct {
	mu        sync.Mutex
	failures  int
	lockUntil time.Time
}

func NewLoginRateLimiter() *LoginRateLimiter {
	return &LoginRateLimiter{}
}

func (rl *LoginRateLimiter) CheckLocked() (bool, uint32) {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now()
	if !rl.lockUntil.IsZero() && now.Before(rl.lockUntil) {
		rem := uint32((rl.lockUntil.Sub(now) + time.Second - 1) / time.Second)
		return true, max(rem, 1)
	}
	return false, 0
}

func (rl *LoginRateLimiter) RecordFailure() bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	rl.failures++
	if rl.failures >= 5 {
		rl.lockUntil = time.Now().Add(60 * time.Second)
		rl.failures = 0
		return true
	}
	return false
}

func (rl *LoginRateLimiter) Reset() {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	rl.failures = 0
	rl.lockUntil = time.Time{}
}
