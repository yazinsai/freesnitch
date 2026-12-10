//go:build linux

package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

type Sniffer struct {
	fd     int
	cache  *Cache
	active atomic.Bool
}

func htons(v uint16) uint16 {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	return *(*uint16)(unsafe.Pointer(&b[0]))
}

// StartSniffer opens an AF_PACKET SOCK_DGRAM socket with a classic BPF filter
// capturing IPv4/IPv6 UDP replies from port 53 across all interfaces (including
// lo/127.0.0.53 for systemd-resolved, Ethernet/Wi-Fi, Docker bridges, and TUN).
func StartSniffer(ctx context.Context, cache *Cache) (*Sniffer, error) {
	proto := int(htons(unix.ETH_P_ALL))
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, proto)
	if err != nil {
		return nil, fmt.Errorf("open AF_PACKET socket: %w", err)
	}

	// Classic BPF program operating on network-layer frames (SOCK_DGRAM):
	// matches IPv4 UDP src port 53 (non-fragmented) or IPv6 UDP src port 53.
	filter := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_ABS, K: 0},               // 0: A = byte[0]
		{Code: unix.BPF_ALU | unix.BPF_AND | unix.BPF_K, K: 0xf0},           // 1: A = version << 4
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: 7, K: 0x40}, // 2: IPv4 -> 3, else -> 10
		{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_ABS, K: 9},               // 3: IPv4 protocol
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: 11, K: 17},  // 4: UDP -> 5, else -> 16
		{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 6},               // 5: frag offset
		{Code: unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K, Jt: 9, Jf: 0, K: 0x1fff}, // 6: fragmented -> 16
		{Code: unix.BPF_LDX | unix.BPF_B | unix.BPF_MSH, K: 0},              // 7: X = IHL * 4
		{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_IND, K: 0},               // 8: UDP src port
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 5, Jf: 6, K: 53},   // 9: port 53 -> 15, else -> 16
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: 5, K: 0x60}, // 10: IPv6 -> 11, else -> 16
		{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_ABS, K: 6},               // 11: IPv6 next header
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: 3, K: 17},   // 12: UDP -> 13, else -> 16
		{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 40},              // 13: UDP src port
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: 1, K: 53},   // 14: port 53 -> 15, else -> 16
		{Code: unix.BPF_RET | unix.BPF_K, K: 4096},                          // 15: accept
		{Code: unix.BPF_RET | unix.BPF_K, K: 0},                             // 16: reject
	}
	fprog := unix.SockFprog{
		Len:    uint16(len(filter)),
		Filter: &filter[0],
	}
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &fprog); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("attach DNS BPF filter: %w", err)
	}

	tv := unix.Timeval{Sec: 1, Usec: 0}
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)

	sa := &unix.SockaddrLinklayer{
		Protocol: htons(unix.ETH_P_ALL),
		Ifindex:  0, // all interfaces
	}
	if err := unix.Bind(fd, sa); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("bind AF_PACKET socket: %w", err)
	}

	s := &Sniffer{fd: fd, cache: cache}
	s.active.Store(true)
	go s.loop(ctx)
	return s, nil
}

func (s *Sniffer) Active() bool {
	return s != nil && s.active.Load()
}

func (s *Sniffer) Close() error {
	if s == nil {
		return nil
	}
	s.active.Store(false)
	return unix.Close(s.fd)
}

func (s *Sniffer) loop(ctx context.Context) {
	defer s.active.Store(false)
	buf := make([]byte, 4096)
	for {
		if ctx.Err() != nil {
			return
		}
		n, _, err := unix.Recvfrom(s.fd, buf, 0)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EINTR) {
				continue
			}
			return
		}
		if n <= 0 {
			continue
		}
		recs := ParseIPPacket(buf[:n])
		if len(recs) > 0 {
			s.cache.Note(recs, time.Now())
		}
	}
}
