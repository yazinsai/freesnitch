package daemon

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

const defaultLocalFilterRefresh = 30 * time.Second

// ifaceSnapshot represents a single host network interface and its assigned prefixes.
type ifaceSnapshot struct {
	Name     string
	IsBridge bool
	Prefixes []netip.Prefix
}

// LocalFilter identifies destination IPs that stay entirely on-host (loopback,
// link-local/multicast, the host's own interface IPs, and local container/VM
// bridge subnets such as docker0 and br-*) so internal container-to-container
// traffic does not inflate or double-count WAN/LAN bandwidth totals.
type LocalFilter struct {
	mu              sync.RWMutex
	refreshInterval time.Duration
	lastRefresh     time.Time
	discover        func() ([]ifaceSnapshot, error)

	hostIPs       map[netip.Addr]struct{}
	bridgeSubnets []netip.Prefix
}

func NewLocalFilter() *LocalFilter {
	f := &LocalFilter{
		refreshInterval: defaultLocalFilterRefresh,
		discover:        discoverHostInterfaces,
		hostIPs:         make(map[netip.Addr]struct{}),
	}
	f.Refresh(time.Now())
	return f
}

func newLocalFilterWithDiscover(refreshInterval time.Duration, fn func() ([]ifaceSnapshot, error)) *LocalFilter {
	f := &LocalFilter{
		refreshInterval: refreshInterval,
		discover:        fn,
		hostIPs:         make(map[netip.Addr]struct{}),
	}
	f.Refresh(time.Now())
	return f
}

// Refresh reloads host interface IPs and bridge subnets if the refresh interval has elapsed.
func (f *LocalFilter) Refresh(now time.Time) {
	f.mu.RLock()
	due := f.lastRefresh.IsZero() || now.Sub(f.lastRefresh) >= f.refreshInterval
	f.mu.RUnlock()
	if !due {
		return
	}

	ifaces, err := f.discover()
	if err != nil {
		return
	}

	hostIPs := make(map[netip.Addr]struct{})
	seenPrefixes := make(map[netip.Prefix]struct{})
	var bridgeSubnets []netip.Prefix

	for _, iface := range ifaces {
		for _, p := range iface.Prefixes {
			if !p.IsValid() {
				continue
			}
			addr := p.Addr().Unmap()
			if addr.IsValid() {
				hostIPs[addr] = struct{}{}
			}
			if iface.IsBridge {
				masked := netip.PrefixFrom(addr, p.Bits()).Masked()
				if masked.IsValid() {
					if _, exists := seenPrefixes[masked]; !exists {
						seenPrefixes[masked] = struct{}{}
						bridgeSubnets = append(bridgeSubnets, masked)
					}
				}
			}
		}
	}

	f.mu.Lock()
	f.hostIPs = hostIPs
	f.bridgeSubnets = bridgeSubnets
	f.lastRefresh = now
	f.mu.Unlock()
}

// BridgeSubnets returns a copy of the currently excluded local bridge subnets.
func (f *LocalFilter) BridgeSubnets() []netip.Prefix {
	f.mu.RLock()
	defer f.mu.RUnlock()
	out := make([]netip.Prefix, len(f.bridgeSubnets))
	copy(out, f.bridgeSubnets)
	return out
}

// ShouldIgnore reports whether traffic to remoteIP stays on-host and should be
// excluded from network bandwidth accounting.
func (f *LocalFilter) ShouldIgnore(remoteIP netip.Addr) bool {
	if !remoteIP.IsValid() {
		return true
	}
	ip := remoteIP.Unmap()
	if ip.IsUnspecified() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return true
	}

	f.mu.RLock()
	defer f.mu.RUnlock()

	if _, isSelf := f.hostIPs[ip]; isSelf {
		return true
	}
	for _, prefix := range f.bridgeSubnets {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

func isLocalBridgeName(name string) bool {
	lower := strings.ToLower(name)
	for _, pfx := range []string{
		"docker",
		"br-",
		"podman",
		"cni",
		"flannel",
		"virbr",
		"lxcbr",
		"lxdbr",
		"incusbr",
		"veth",
		"cali",
		"weave",
		"kube-bridge",
	} {
		if strings.HasPrefix(lower, pfx) {
			return true
		}
	}
	return false
}

func isLinuxBridgeInterface(name string) bool {
	if isLocalBridgeName(name) {
		return true
	}
	if runtime.GOOS != "linux" {
		return false
	}
	info, err := os.Stat(filepath.Join("/sys/class/net", name, "bridge"))
	return err == nil && info.IsDir()
}

func discoverHostInterfaces() ([]ifaceSnapshot, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]ifaceSnapshot, 0, len(ifaces))
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		var prefixes []netip.Prefix
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			addr, ok := netip.AddrFromSlice(ipNet.IP)
			if !ok {
				continue
			}
			addr = addr.Unmap()
			ones, bits := ipNet.Mask.Size()
			if bits == 0 {
				continue
			}
			// Adjust prefix length when a 4-in-16 slice had a 128-bit mask.
			if addr.Is4() && bits == 128 && ones >= 96 {
				ones -= 96
			}
			p := netip.PrefixFrom(addr, ones)
			if p.IsValid() {
				prefixes = append(prefixes, p)
			}
		}
		out = append(out, ifaceSnapshot{
			Name:     iface.Name,
			IsBridge: isLinuxBridgeInterface(iface.Name),
			Prefixes: prefixes,
		})
	}
	return out, nil
}
