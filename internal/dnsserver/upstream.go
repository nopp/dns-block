package dnsserver

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"dns-block/internal/config"
)

func ParseDohURL(raw string) (*url.URL, bool) {
	if !config.IsSafePublicURL(raw, true) {
		return nil, false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return nil, false
	}
	return u, true
}

func (s *Server) rebuildDoHClient() {
	bootstrap := s.cfg.Snapshot().Upstream1
	if net.ParseIP(bootstrap) == nil {
		bootstrap = "1.1.1.1"
	}
	if localIP := s.getLocalIP(); localIP != nil && bootstrap == localIP.String() {
		bootstrap = "1.1.1.1"
	}

	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: 2 * time.Second}
			return d.DialContext(ctx, "udp", net.JoinHostPort(bootstrap, "53"))
		},
	}
	dialer := &net.Dialer{
		Timeout:   3 * time.Second,
		KeepAlive: 30 * time.Second,
		Resolver:  resolver,
	}
	client := &http.Client{
		Transport: &http.Transport{
			DialContext:         dialer.DialContext,
			MaxIdleConns:        16,
			MaxIdleConnsPerHost: 8,
			IdleConnTimeout:     60 * time.Second,
			TLSHandshakeTimeout: 3 * time.Second,
			ForceAttemptHTTP2:   true,
		},
		Timeout: 4 * time.Second,
	}

	s.dohClientMu.Lock()
	if s.dohClient != nil {
		if tr, ok := s.dohClient.Transport.(*http.Transport); ok {
			tr.CloseIdleConnections()
		}
	}
	s.dohClient = client
	s.dohClientMu.Unlock()
}

func (s *Server) resolveUpstream(pkt []byte, snap config.AppConfig, viaTCP bool) ([]byte, error) {
	if snap.UpstreamMode == 0 && snap.DohURL1 != "" {
		resp, err := s.forwardDoH(pkt, snap.DohURL1, snap.DohURL2)
		if err == nil && len(resp) >= dnsHeaderSize {
			s.dohQueriesServed.Add(1)
			return resp, nil
		}
		s.dohErrors.Add(1)
	}
	return s.forwardPlain(pkt, snap.Upstream1, snap.Upstream2, viaTCP)
}

// forwardPlain sends the query over TCP or UDP, automatically upgrading truncated UDP responses (TC=1) to TCP.
func (s *Server) forwardPlain(pkt []byte, up1, up2 string, viaTCP bool) ([]byte, error) {
	if viaTCP {
		return s.tcpForwardFn(pkt, up1, up2)
	}
	resp, err := s.udpForwardFn(pkt, up1, up2)
	if err == nil && len(resp) >= dnsHeaderSize && resp[2]&flagTC != 0 {
		if tcpResp, tcpErr := s.tcpForwardFn(pkt, up1, up2); tcpErr == nil && len(tcpResp) >= dnsHeaderSize {
			return tcpResp, nil
		}
	}
	return resp, err
}

func (s *Server) resolveUpstreamAddr(raw, fallback string) string {
	localIP := s.getLocalIP()
	if raw == "" || (localIP != nil && raw == localIP.String()) {
		raw = fallback
	}
	if _, _, err := net.SplitHostPort(raw); err == nil {
		return raw
	}
	if net.ParseIP(raw) == nil {
		raw = fallback
	}
	return net.JoinHostPort(raw, "53")
}

func (s *Server) forwardDoH(query []byte, url1, url2 string) ([]byte, error) {
	s.dohClientMu.RLock()
	client := s.dohClient
	s.dohClientMu.RUnlock()

	wire := make([]byte, len(query))
	copy(wire, query)
	wire[0], wire[1] = 0, 0 // RFC 8484 recommends TxID=0 for HTTP caching

	var lastErr error
	for _, target := range []string{url1, url2} {
		if target == "" {
			continue
		}
		req, err := http.NewRequest(http.MethodPost, target, bytes.NewReader(wire))
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")

		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, MaxDNSPacket))
		_ = resp.Body.Close()
		if readErr != nil {
			lastErr = readErr
			continue
		}
		if resp.StatusCode == http.StatusOK && len(body) >= dnsHeaderSize {
			return body, nil
		}
		lastErr = fmt.Errorf("doh http %d", resp.StatusCode)
	}
	if lastErr == nil {
		lastErr = errors.New("no doh upstream configured")
	}
	return nil, lastErr
}

func (s *Server) forwardUDP(query []byte, up1, up2 string) ([]byte, error) {
	targets := []struct {
		addr    string
		timeout time.Duration
	}{
		{addr: s.resolveUpstreamAddr(up1, "1.1.1.1"), timeout: 800 * time.Millisecond},
		{addr: s.resolveUpstreamAddr(up2, "9.9.9.9"), timeout: 1800 * time.Millisecond},
	}

	var lastErr error
	for _, t := range targets {
		c, err := net.DialTimeout("udp", t.addr, t.timeout)
		if err != nil {
			lastErr = err
			continue
		}
		_ = c.SetDeadline(time.Now().Add(t.timeout))
		if _, err := c.Write(query); err != nil {
			_ = c.Close()
			lastErr = err
			continue
		}
		resp := make([]byte, MaxDNSPacket)
		n, err := c.Read(resp)
		_ = c.Close()
		if err == nil && n >= dnsHeaderSize {
			return resp[:n], nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func (s *Server) forwardTCP(query []byte, up1, up2 string) ([]byte, error) {
	targets := []struct {
		addr    string
		timeout time.Duration
	}{
		{addr: s.resolveUpstreamAddr(up1, "1.1.1.1"), timeout: 1500 * time.Millisecond},
		{addr: s.resolveUpstreamAddr(up2, "9.9.9.9"), timeout: 2500 * time.Millisecond},
	}

	frame := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(frame[0:2], uint16(len(query)))
	copy(frame[2:], query)

	var lastErr error
	for _, t := range targets {
		c, err := net.DialTimeout("tcp", t.addr, t.timeout)
		if err != nil {
			lastErr = err
			continue
		}
		_ = c.SetDeadline(time.Now().Add(t.timeout))
		if _, err := c.Write(frame); err != nil {
			_ = c.Close()
			lastErr = err
			continue
		}
		var lenBuf [2]byte
		if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
			_ = c.Close()
			lastErr = err
			continue
		}
		respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if respLen < dnsHeaderSize || respLen > MaxDNSPacket {
			_ = c.Close()
			lastErr = errors.New("invalid tcp dns response length")
			continue
		}
		resp := make([]byte, respLen)
		if _, err := io.ReadFull(c, resp); err != nil {
			_ = c.Close()
			lastErr = err
			continue
		}
		_ = c.Close()
		return resp, nil
	}
	return nil, lastErr
}
