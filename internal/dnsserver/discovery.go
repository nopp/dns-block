package dnsserver

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"time"
)

func (s *Server) discoveryLoop(ctx context.Context) {
	defer s.wg.Done()
	ticker := time.NewTicker(2500 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if s.captiveMode.Load() {
				continue
			}
			if ipStr := s.stats.PopNextClientToProbe(); ipStr != "" {
				go s.probeClientName(ctx, ipStr)
			}
		}
	}
}

func (s *Server) probeClientName(ctx context.Context, ipStr string) {
	if name := probeNetBIOS(ipStr); name != "" {
		s.stats.SetDiscoveredClientName(ipStr, name)
		return
	}
	lookupCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	if names, err := net.DefaultResolver.LookupAddr(lookupCtx, ipStr); err == nil && len(names) > 0 {
		s.stats.SetDiscoveredClientName(ipStr, names[0])
	}
}

func probeNetBIOS(ipStr string) string {
	if net.ParseIP(ipStr).To4() == nil {
		return ""
	}
	c, err := net.DialTimeout("udp4", net.JoinHostPort(ipStr, "137"), 600*time.Millisecond)
	if err != nil {
		return ""
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(600 * time.Millisecond))

	nbstat := []byte{
		0xA5, 0x5A, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x20, 0x43, 0x4B, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
		0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
		0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x00,
		0x00, 0x21, 0x00, 0x01,
	}
	if _, err := c.Write(nbstat); err != nil {
		return ""
	}

	buf := make([]byte, 300)
	n, err := c.Read(buf)
	if err != nil || n < 75 || buf[0] != 0xA5 || buf[1] != 0x5A {
		return ""
	}

	numNames := int(buf[56])
	for k := 0; k < numNames && 57+(k+1)*18 <= n; k++ {
		entry := buf[57+k*18 : 57+(k+1)*18]
		suffix := entry[15]
		isGroup := binary.BigEndian.Uint16(entry[16:18])&0x8000 != 0
		if !isGroup && (suffix == 0x00 || suffix == 0x20) {
			if name := strings.TrimSpace(string(entry[:15])); name != "" {
				return name
			}
		}
	}
	return ""
}
