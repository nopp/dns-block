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

// GenerateRandomHex returns a cryptographically secure lowercase hex string of length numHexChars.
func GenerateRandomHex(numHexChars int) string {
	numBytes := (numHexChars + 1) / 2
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		// Fallback should never happen on supported OSes
		for i := range buf {
			buf[i] = byte(time.Now().UnixNano() >> uint(i%8))
		}
	}
	s := hex.EncodeToString(buf)
	if len(s) > numHexChars {
		return s[:numHexChars]
	}
	return s
}

// ComputeSaltedSHA256 computes hex(SHA-256(salt + ":" + password)).
func ComputeSaltedSHA256(salt, password string) string {
	sum := sha256.Sum256([]byte(salt + ":" + password))
	return hex.EncodeToString(sum[:])
}

// ConstantTimeEqual compares two strings in constant time.
func ConstantTimeEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

type authSession struct {
	token   string
	expires time.Time
	active  bool
}

// SessionStore manages active web UI authentication sessions.
type SessionStore struct {
	mu       sync.Mutex
	sessions [MaxSessions]authSession
}

// NewSessionStore creates an empty SessionStore.
func NewSessionStore() *SessionStore {
	return &SessionStore{}
}

// Create generates a new 32-char hex session token valid for SessionTTL.
func (ss *SessionStore) Create() string {
	ss.mu.Lock()
	defer ss.mu.Unlock()

	now := time.Now()
	slot := 0
	var oldest time.Time
	for i := 0; i < MaxSessions; i++ {
		if !ss.sessions[i].active || !now.Before(ss.sessions[i].expires) {
			slot = i
			break
		}
		if oldest.IsZero() || ss.sessions[i].expires.Before(oldest) {
			oldest = ss.sessions[i].expires
			slot = i
		}
	}
	tok := GenerateRandomHex(32)
	ss.sessions[slot] = authSession{
		token:   tok,
		expires: now.Add(SessionTTL),
		active:  true,
	}
	return tok
}

// IsValid verifies token validity and slides expiration forward.
func (ss *SessionStore) IsValid(token string) bool {
	if len(token) != 32 {
		return false
	}
	ss.mu.Lock()
	defer ss.mu.Unlock()

	now := time.Now()
	for i := 0; i < MaxSessions; i++ {
		if ss.sessions[i].active && now.Before(ss.sessions[i].expires) {
			if ConstantTimeEqual(token, ss.sessions[i].token) {
				ss.sessions[i].expires = now.Add(SessionTTL)
				return true
			}
		}
	}
	return false
}

// Invalidate removes a single session token.
func (ss *SessionStore) Invalidate(token string) {
	ss.mu.Lock()
	defer ss.mu.Unlock()

	for i := 0; i < MaxSessions; i++ {
		if ss.sessions[i].active && ConstantTimeEqual(token, ss.sessions[i].token) {
			ss.sessions[i] = authSession{}
		}
	}
}

// InvalidateAll removes all active sessions.
func (ss *SessionStore) InvalidateAll() {
	ss.mu.Lock()
	defer ss.mu.Unlock()

	for i := 0; i < MaxSessions; i++ {
		ss.sessions[i] = authSession{}
	}
}

// LoginRateLimiter enforces brute-force protection: 5 failures -> 60s lockout.
type LoginRateLimiter struct {
	mu        sync.Mutex
	failures  int
	lockUntil time.Time
}

// NewLoginRateLimiter returns a fresh LoginRateLimiter.
func NewLoginRateLimiter() *LoginRateLimiter {
	return &LoginRateLimiter{}
}

// CheckLocked returns whether login is locked and remaining cooldown seconds.
func (rl *LoginRateLimiter) CheckLocked() (bool, uint32) {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now()
	if !rl.lockUntil.IsZero() && now.Before(rl.lockUntil) {
		rem := uint32((rl.lockUntil.Sub(now) + time.Second - 1) / time.Second)
		if rem < 1 {
			rem = 1
		}
		return true, rem
	}
	return false, 0
}

// RecordFailure records a failed login attempt and returns true if lockout just triggered.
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

// Reset clears failure counter and lockout timer on successful login.
func (rl *LoginRateLimiter) Reset() {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	rl.failures = 0
	rl.lockUntil = time.Time{}
}
