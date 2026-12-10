package dns

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"time"
)

const (
	dnsTypeA     = 1
	dnsTypeCNAME = 5
	dnsTypeAAAA  = 28
	dnsClassIN   = 1
)

type Record struct {
	Host string
	IP   netip.Addr
	TTL  time.Duration
}

// ParseIPPacket extracts DNS response records from a raw IPv4 or IPv6 packet
// (starting at the network header, as returned by AF_PACKET SOCK_DGRAM).
func ParseIPPacket(pkt []byte) []Record {
	if len(pkt) < 28 {
		return nil
	}
	version := pkt[0] >> 4
	var udpOff int
	switch version {
	case 4:
		ihl := int(pkt[0]&0x0f) * 4
		if ihl < 20 || len(pkt) < ihl+8 {
			return nil
		}
		if pkt[9] != 17 { // UDP
			return nil
		}
		frag := binary.BigEndian.Uint16(pkt[6:8])
		if frag&0x1fff != 0 {
			return nil
		}
		udpOff = ihl
	case 6:
		if len(pkt) < 48 {
			return nil
		}
		if pkt[6] != 17 { // UDP
			return nil
		}
		udpOff = 40
	default:
		return nil
	}

	srcPort := binary.BigEndian.Uint16(pkt[udpOff : udpOff+2])
	if srcPort != 53 {
		return nil
	}
	udpLen := int(binary.BigEndian.Uint16(pkt[udpOff+4 : udpOff+6]))
	if udpLen < 20 || udpOff+udpLen > len(pkt) {
		// Fall back to remaining bytes if UDP length exceeds captured slice (e.g. GSO/truncation)
		if udpOff+8+12 > len(pkt) {
			return nil
		}
		return ParseDNSResponse(pkt[udpOff+8:])
	}
	return ParseDNSResponse(pkt[udpOff+8 : udpOff+udpLen])
}

// ParseDNSResponse parses a DNS wire-format response and returns IP -> hostname
// mappings, resolving CNAME chains back to the originally queried domain.
func ParseDNSResponse(msg []byte) []Record {
	if len(msg) < 12 {
		return nil
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	isResponse := (flags & 0x8000) != 0
	rcode := flags & 0x000f
	if !isResponse || rcode != 0 {
		return nil
	}
	qdCount := int(binary.BigEndian.Uint16(msg[4:6]))
	anCount := int(binary.BigEndian.Uint16(msg[6:8]))
	if anCount == 0 {
		return nil
	}

	off := 12
	var primaryQuestion string
	for i := 0; i < qdCount; i++ {
		name, next, ok := readDNSName(msg, off)
		if !ok || next+4 > len(msg) {
			return nil
		}
		if i == 0 {
			primaryQuestion = normalizeHost(name)
		}
		off = next + 4 // QTYPE + QCLASS
	}

	// Track CNAME aliases: target -> original alias so A/AAAA records resolve
	// back to the user-requested domain rather than an opaque CDN edge CNAME.
	aliasOf := make(map[string]string)

	type rawAddr struct {
		name string
		ip   netip.Addr
		ttl  time.Duration
	}
	var addrs []rawAddr

	for i := 0; i < anCount; i++ {
		rrName, next, ok := readDNSName(msg, off)
		if !ok || next+10 > len(msg) {
			break
		}
		rrType := binary.BigEndian.Uint16(msg[next : next+2])
		rrClass := binary.BigEndian.Uint16(msg[next+2 : next+4])
		ttlSec := binary.BigEndian.Uint32(msg[next+4 : next+8])
		rdLen := int(binary.BigEndian.Uint16(msg[next+8 : next+10]))
		rdataStart := next + 10
		rdataEnd := rdataStart + rdLen
		if rdataEnd > len(msg) {
			break
		}
		off = rdataEnd

		if rrClass != dnsClassIN {
			continue
		}
		normName := normalizeHost(rrName)
		if normName == "" {
			continue
		}

		switch rrType {
		case dnsTypeCNAME:
			target, _, ok := readDNSName(msg, rdataStart)
			if ok {
				normTarget := normalizeHost(target)
				if normTarget != "" && normTarget != normName {
					aliasOf[normTarget] = normName
				}
			}
		case dnsTypeA:
			if rdLen == 4 {
				addr := netip.AddrFrom4([4]byte{
					msg[rdataStart], msg[rdataStart+1], msg[rdataStart+2], msg[rdataStart+3],
				})
				addrs = append(addrs, rawAddr{
					name: normName,
					ip:   addr,
					ttl:  time.Duration(ttlSec) * time.Second,
				})
			}
		case dnsTypeAAAA:
			if rdLen == 16 {
				var b [16]byte
				copy(b[:], msg[rdataStart:rdataEnd])
				addr := netip.AddrFrom16(b).Unmap()
				addrs = append(addrs, rawAddr{
					name: normName,
					ip:   addr,
					ttl:  time.Duration(ttlSec) * time.Second,
				})
			}
		}
	}

	if len(addrs) == 0 {
		return nil
	}

	resolveAlias := func(name string) string {
		cur := name
		for step := 0; step < 12; step++ {
			if primaryQuestion != "" && cur == primaryQuestion {
				return primaryQuestion
			}
			parent, ok := aliasOf[cur]
			if !ok || parent == cur {
				break
			}
			cur = parent
		}
		if primaryQuestion != "" && cur == primaryQuestion {
			return primaryQuestion
		}
		return cur
	}

	records := make([]Record, 0, len(addrs))
	for _, a := range addrs {
		host := resolveAlias(a.name)
		if !isValidHostname(host) {
			continue
		}
		records = append(records, Record{
			Host: host,
			IP:   a.ip,
			TTL:  a.ttl,
		})
	}
	return records
}

func readDNSName(msg []byte, offset int) (string, int, bool) {
	if offset < 0 || offset >= len(msg) {
		return "", 0, false
	}
	var labels []string
	cur := offset
	nextAfter := offset
	jumped := false
	const maxJumps = 16
	jumps := 0

	for {
		if cur >= len(msg) {
			return "", 0, false
		}
		length := int(msg[cur])
		if length == 0 {
			if !jumped {
				nextAfter = cur + 1
			}
			break
		}
		if length&0xc0 == 0xc0 {
			if cur+1 >= len(msg) {
				return "", 0, false
			}
			ptr := int(binary.BigEndian.Uint16(msg[cur:cur+2]) & 0x3fff)
			if ptr >= len(msg) {
				return "", 0, false
			}
			if !jumped {
				nextAfter = cur + 2
				jumped = true
			}
			jumps++
			if jumps > maxJumps {
				return "", 0, false
			}
			cur = ptr
			continue
		}
		if length&0xc0 != 0 {
			return "", 0, false
		}
		cur++
		if cur+length > len(msg) {
			return "", 0, false
		}
		labels = append(labels, string(msg[cur:cur+length]))
		cur += length
		if len(labels) > 128 {
			return "", 0, false
		}
	}

	return strings.Join(labels, "."), nextAfter, true
}

func normalizeHost(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimRight(s, ".")
	return s
}

func isValidHostname(host string) bool {
	if len(host) == 0 || len(host) > 255 {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	if strings.HasSuffix(host, ".arpa") {
		return false
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_'
		if !ok {
			return false
		}
	}
	return true
}
