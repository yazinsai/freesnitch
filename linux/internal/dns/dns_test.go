package dns

import (
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func buildTestDNSResponseWithCNAME(question, cname string, ipv4 [4]byte, ttl uint32) []byte {
	encodeName := func(name string) []byte {
		var out []byte
		start := 0
		for i := 0; i <= len(name); i++ {
			if i == len(name) || name[i] == '.' {
				label := name[start:i]
				out = append(out, byte(len(label)))
				out = append(out, []byte(label)...)
				start = i + 1
			}
		}
		out = append(out, 0)
		return out
	}

	var msg []byte
	// Header: ID=0x1234, Flags=0x8180 (QR=1, NOERROR), QDCOUNT=1, ANCOUNT=2
	msg = append(msg, 0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00)
	// Question at offset 12
	msg = append(msg, encodeName(question)...)
	msg = append(msg, 0x00, 0x01, 0x00, 0x01) // A, IN

	// Answer 1: CNAME using compression pointer to offset 12 (0xc00c)
	msg = append(msg, 0xc0, 0x0c)
	msg = append(msg, 0x00, 0x05, 0x00, 0x01) // CNAME, IN
	var ttlBuf [4]byte
	binary.BigEndian.PutUint32(ttlBuf[:], ttl)
	msg = append(msg, ttlBuf[:]...)
	cnameWire := encodeName(cname)
	var rdLenBuf [2]byte
	binary.BigEndian.PutUint16(rdLenBuf[:], uint16(len(cnameWire)))
	msg = append(msg, rdLenBuf[:]...)
	cnameOffset := len(msg)
	msg = append(msg, cnameWire...)

	// Answer 2: A record using compression pointer to cnameOffset
	ptr := uint16(0xc000 | cnameOffset)
	var ptrBuf [2]byte
	binary.BigEndian.PutUint16(ptrBuf[:], ptr)
	msg = append(msg, ptrBuf[:]...)
	msg = append(msg, 0x00, 0x01, 0x00, 0x01) // A, IN
	msg = append(msg, ttlBuf[:]...)
	msg = append(msg, 0x00, 0x04) // RDLEN=4
	msg = append(msg, ipv4[:]...)

	return msg
}

func wrapIPv4UDP(srcPort, dstPort uint16, payload []byte) []byte {
	udpLen := 8 + len(payload)
	totalLen := 20 + udpLen
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45 // IPv4, IHL=5 (20 bytes)
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	pkt[9] = 17 // UDP
	copy(pkt[12:16], []byte{127, 0, 0, 53})
	copy(pkt[16:20], []byte{127, 0, 0, 1})
	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	binary.BigEndian.PutUint16(pkt[24:26], uint16(udpLen))
	copy(pkt[28:], payload)
	return pkt
}

func TestParseIPPacketAndCNAMEChain(t *testing.T) {
	dnsMsg := buildTestDNSResponseWithCNAME("api.example.com", "edge.cdn.example.net", [4]byte{93, 184, 216, 34}, 60)
	pkt := wrapIPv4UDP(53, 51234, dnsMsg)

	recs := ParseIPPacket(pkt)
	if len(recs) != 1 {
		t.Fatalf("expected 1 record, got %d: %+v", len(recs), recs)
	}
	if recs[0].Host != "api.example.com" {
		t.Fatalf("expected CNAME chain resolved to api.example.com, got %q", recs[0].Host)
	}
	if recs[0].IP != netip.MustParseAddr("93.184.216.34") {
		t.Fatalf("unexpected IP: %v", recs[0].IP)
	}
	if recs[0].TTL != 60*time.Second {
		t.Fatalf("unexpected TTL: %v", recs[0].TTL)
	}

	// Non-53 source port ignored
	nonDNS := wrapIPv4UDP(5353, 51234, dnsMsg)
	if got := ParseIPPacket(nonDNS); len(got) != 0 {
		t.Fatalf("expected non-53 packet ignored, got %+v", got)
	}
}

func TestCacheTTLEvictionAndHostsFile(t *testing.T) {
	cache := NewCache(4)
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

	hostsPath := filepath.Join(t.TempDir(), "hosts")
	if err := os.WriteFile(hostsPath, []byte("127.0.0.1 localhost\n10.0.0.5 my-nas.local\n"), 0o644); err != nil {
		t.Fatalf("write hosts: %v", err)
	}
	if err := cache.LoadHostsFile(hostsPath); err != nil {
		t.Fatalf("load hosts: %v", err)
	}

	if got := cache.Resolve(netip.MustParseAddr("10.0.0.5"), now); got != "my-nas.local" {
		t.Fatalf("expected /etc/hosts fallback my-nas.local, got %q", got)
	}

	// Short DNS TTL (10s) clamped to MinTTL (5m)
	cache.Note([]Record{
		{Host: "Example.COM.", IP: netip.MustParseAddr("93.184.216.34"), TTL: 10 * time.Second},
	}, now)
	if got := cache.Resolve(netip.MustParseAddr("93.184.216.34"), now.Add(2*time.Minute)); got != "example.com" {
		t.Fatalf("expected clamped TTL entry to remain valid, got %q", got)
	}
	if got := cache.Resolve(netip.MustParseAddr("93.184.216.34"), now.Add(MinTTL+time.Second)); got != "93.184.216.34" {
		t.Fatalf("expected expired entry to fall back to IP, got %q", got)
	}

	// Eviction keeps cache bounded
	for i := 1; i <= 10; i++ {
		cache.Note([]Record{
			{Host: "host.example.com", IP: netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}), TTL: time.Hour},
		}, now.Add(time.Duration(i)*time.Second))
	}
	if len(cache.entries) > 4 {
		t.Fatalf("expected cache bounded <= 4, got %d", len(cache.entries))
	}
}
