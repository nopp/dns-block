package dnsserver

import (
	"encoding/binary"
	"net"
	"strings"

	"dns-block/internal/localdns"
)

const (
	dnsHeaderSize = 12

	flagQR = 0x80
	flagTC = 0x02

	qtypeA     uint16 = 1
	qtypeCNAME uint16 = 5
	qtypeTXT   uint16 = 16
	qtypeAAAA  uint16 = 28
)

var questionNamePtr = []byte{0xC0, 0x0C}

// ParseQuestion extracts the first DNS question domain (lowercased), QTYPE, QCLASS, and end offset.
func ParseQuestion(buf []byte) (domain string, qtype, qclass uint16, qEndOffset int, ok bool) {
	if len(buf) < 17 || binary.BigEndian.Uint16(buf[4:6]) == 0 {
		return "", 0, 0, 0, false
	}

	pos := dnsHeaderSize
	var b strings.Builder
	for pos < len(buf) {
		labelLen := int(buf[pos])
		pos++
		if labelLen == 0 {
			break
		}
		if labelLen&0xC0 != 0 || labelLen > 63 || pos+labelLen > len(buf) {
			return "", 0, 0, 0, false
		}
		if b.Len() > 0 {
			b.WriteByte('.')
		}
		for i := 0; i < labelLen; i++ {
			c := buf[pos]
			pos++
			if c >= 'A' && c <= 'Z' {
				c += 32
			}
			b.WriteByte(c)
		}
	}
	if b.Len() == 0 || pos+4 > len(buf) {
		return "", 0, 0, 0, false
	}

	qtype = binary.BigEndian.Uint16(buf[pos : pos+2])
	qclass = binary.BigEndian.Uint16(buf[pos+2 : pos+4])
	return b.String(), qtype, qclass, pos + 4, true
}

func BuildServFailReply(query []byte, qEndOffset int) []byte {
	if qEndOffset > len(query) || qEndOffset < dnsHeaderSize {
		qEndOffset = len(query)
	}
	resp := make([]byte, qEndOffset)
	copy(resp, query[:qEndOffset])
	resp[2] = flagQR | (query[2] & 0x01) // QR=1, preserve RD
	resp[3] = 0x82                       // RA=1, RCODE=2 (SERVFAIL)
	clear(resp[6:12])                    // AN/NS/AR counts = 0
	return resp
}

func BuildLocalReply(query []byte, qEndOffset int, res localdns.ResolveResult) []byte {
	resp := make([]byte, qEndOffset, qEndOffset+128)
	copy(resp, query[:qEndOffset])
	resp[2] = 0x85 // QR=1, AA=1, RD=1
	resp[3] = 0x80 // RA=1, NOERROR
	resp[4], resp[5] = 0x00, 0x01
	clear(resp[8:12])

	var anCount uint16
	appendRR := func(owner []byte, rtype uint16, ttl uint32, rdata []byte) {
		if len(resp)+len(owner)+10+len(rdata) > MaxDNSPacket {
			return
		}
		resp = append(resp, owner...)
		resp = binary.BigEndian.AppendUint16(resp, rtype)
		resp = binary.BigEndian.AppendUint16(resp, 1) // IN
		resp = binary.BigEndian.AppendUint32(resp, ttl)
		resp = binary.BigEndian.AppendUint16(resp, uint16(len(rdata)))
		resp = append(resp, rdata...)
		anCount++
	}

	switch res.RecordType {
	case "A":
		for _, t := range res.Targets {
			if ip := parseIPv4(t); ip != nil {
				appendRR(questionNamePtr, qtypeA, res.TTL, ip)
			}
		}
	case "AAAA":
		for _, t := range res.Targets {
			if ip := parseIPv6(t); ip != nil {
				appendRR(questionNamePtr, qtypeAAAA, res.TTL, ip)
			}
		}
	case "CNAME":
		if len(res.Targets) > 0 {
			cnameWire := encodeDNSName(res.Targets[0])
			appendRR(questionNamePtr, qtypeCNAME, res.TTL, cnameWire)
			for _, t := range res.CNAMEChain {
				if res.CNAMEQType == qtypeA {
					if ip := parseIPv4(t); ip != nil {
						appendRR(cnameWire, qtypeA, res.CNAMEChainT, ip)
					}
				} else if res.CNAMEQType == qtypeAAAA {
					if ip := parseIPv6(t); ip != nil {
						appendRR(cnameWire, qtypeAAAA, res.CNAMEChainT, ip)
					}
				}
			}
		}
	case "TXT":
		for _, t := range res.Targets {
			val := strings.TrimPrefix(t, `"`)
			if len(val) < len(t) && strings.HasSuffix(val, `"`) {
				val = strings.TrimSuffix(val, `"`)
			} else {
				val = t
			}
			appendRR(questionNamePtr, qtypeTXT, res.TTL, encodeTXTRData(val))
		}
	}

	binary.BigEndian.PutUint16(resp[6:8], anCount)
	return resp
}

func BuildIPv4Reply(query []byte, qEndOffset int, qtype uint16, targetIP net.IP, ttl uint32) []byte {
	v4 := targetIP.To4()
	resp := make([]byte, qEndOffset, qEndOffset+16)
	copy(resp, query[:qEndOffset])
	resp[2] = 0x81 // QR=1, RD=1
	resp[3] = 0x80 // RA=1, NOERROR
	resp[4], resp[5] = 0x00, 0x01
	clear(resp[8:12])

	if qtype == qtypeA && v4 != nil {
		resp[6], resp[7] = 0x00, 0x01
		resp = append(resp, questionNamePtr...)
		resp = binary.BigEndian.AppendUint16(resp, qtypeA)
		resp = binary.BigEndian.AppendUint16(resp, 1)
		resp = binary.BigEndian.AppendUint32(resp, ttl)
		resp = binary.BigEndian.AppendUint16(resp, 4)
		resp = append(resp, v4...)
	} else {
		resp[6], resp[7] = 0x00, 0x00
	}
	return resp
}

func BuildBlockedReply(query []byte, qEndOffset int, qtype uint16, blockMode uint8, blockIPv6 bool) []byte {
	resp := make([]byte, qEndOffset, qEndOffset+28)
	copy(resp, query[:qEndOffset])
	resp[2] = 0x81
	resp[4], resp[5] = 0x00, 0x01
	clear(resp[8:12])

	if blockMode == 1 {
		resp[3] = 0x83 // NXDOMAIN
		resp[6], resp[7] = 0x00, 0x00
		return resp
	}

	resp[3] = 0x80
	switch {
	case qtype == qtypeA:
		resp[6], resp[7] = 0x00, 0x01
		resp = appendNullRR(resp, qtypeA, 4)
	case qtype == qtypeAAAA && blockIPv6:
		resp[6], resp[7] = 0x00, 0x01
		resp = appendNullRR(resp, qtypeAAAA, 16)
	default:
		resp[6], resp[7] = 0x00, 0x00
	}
	return resp
}

func appendNullRR(resp []byte, rtype uint16, addrLen int) []byte {
	resp = append(resp, questionNamePtr...)
	resp = binary.BigEndian.AppendUint16(resp, rtype)
	resp = binary.BigEndian.AppendUint16(resp, 1)
	resp = binary.BigEndian.AppendUint32(resp, 30)
	resp = binary.BigEndian.AppendUint16(resp, uint16(addrLen))
	return append(resp, make([]byte, addrLen)...)
}

func GetSafeRedirectIP(domain string, ytMode uint8, safeSearch bool) (net.IP, bool) {
	if ytMode > 0 {
		switch domain {
		case "www.youtube.com", "m.youtube.com", "youtubei.googleapis.com", "youtube.googleapis.com", "www.youtube-nocookie.com":
			if ytMode == 2 {
				return net.IPv4(216, 239, 38, 120), true
			}
			return net.IPv4(216, 239, 38, 119), true
		}
	}
	if safeSearch {
		switch domain {
		case "www.google.com", "google.com", "www.google.com.br", "google.com.br":
			return net.IPv4(216, 239, 38, 120), true
		case "www.bing.com", "bing.com":
			return net.IPv4(204, 79, 197, 220), true
		}
	}
	return nil, false
}

func parseIPv4(s string) net.IP {
	if ip := net.ParseIP(s); ip != nil {
		return ip.To4()
	}
	return nil
}

func parseIPv6(s string) net.IP {
	if ip := net.ParseIP(s); ip != nil && ip.To4() == nil {
		return ip.To16()
	}
	return nil
}

func encodeDNSName(name string) []byte {
	name = strings.TrimRight(strings.ToLower(strings.TrimSpace(name)), ".")
	if name == "" {
		return []byte{0x00}
	}
	out := make([]byte, 0, len(name)+2)
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 {
			continue
		}
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	return append(out, 0x00)
}

func encodeTXTRData(s string) []byte {
	if len(s) == 0 {
		return []byte{0x00}
	}
	out := make([]byte, 0, len(s)+(len(s)/255)+1)
	for len(s) > 0 {
		n := min(len(s), 255)
		out = append(out, byte(n))
		out = append(out, s[:n]...)
		s = s[n:]
	}
	return out
}

func extractMinTTL(buf []byte) uint32 {
	if len(buf) < dnsHeaderSize {
		return 60
	}
	qd := int(binary.BigEndian.Uint16(buf[4:6]))
	an := int(binary.BigEndian.Uint16(buf[6:8]))
	if an == 0 {
		return 30
	}

	pos := dnsHeaderSize
	for q := 0; q < qd && pos < len(buf); q++ {
		pos = skipDNSName(buf, pos) + 4
	}

	var minTTL uint32 = 300
	found := false
	for a := 0; a < an && pos < len(buf); a++ {
		pos = skipDNSName(buf, pos)
		if pos+10 > len(buf) {
			break
		}
		ttl := binary.BigEndian.Uint32(buf[pos+4 : pos+8])
		rdlen := int(binary.BigEndian.Uint16(buf[pos+8 : pos+10]))
		if !found || ttl < minTTL {
			minTTL = ttl
			found = true
		}
		pos += 10 + rdlen
	}
	if !found {
		return 60
	}
	return min(max(minTTL, 30), 1800)
}

func skipDNSName(buf []byte, pos int) int {
	for pos < len(buf) {
		l := int(buf[pos])
		if l == 0 {
			return pos + 1
		}
		if l&0xC0 == 0xC0 {
			return pos + 2
		}
		pos += l + 1
	}
	return pos
}
