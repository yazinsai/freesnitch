package daemon

import (
	"net/netip"
	"testing"
	"time"
)

func TestLocalFilterSkipsDockerBridgesAndSelfIPs(t *testing.T) {
	snaps := []ifaceSnapshot{
		{
			Name:     "lo",
			IsBridge: false,
			Prefixes: []netip.Prefix{
				netip.MustParsePrefix("127.0.0.1/8"),
				netip.MustParsePrefix("::1/128"),
			},
		},
		{
			Name:     "wlp7s0",
			IsBridge: false,
			Prefixes: []netip.Prefix{
				netip.MustParsePrefix("192.168.1.50/24"),
			},
		},
		{
			Name:     "tailscale0",
			IsBridge: false,
			Prefixes: []netip.Prefix{
				netip.MustParsePrefix("100.64.0.10/32"),
			},
		},
		{
			Name:     "docker0",
			IsBridge: true,
			Prefixes: []netip.Prefix{
				netip.MustParsePrefix("172.17.0.1/16"),
			},
		},
		{
			Name:     "br-6dadf833ecf4",
			IsBridge: true,
			Prefixes: []netip.Prefix{
				netip.MustParsePrefix("172.19.0.1/16"),
			},
		},
		{
			Name:     "br-26abcef9390c",
			IsBridge: true,
			Prefixes: []netip.Prefix{
				netip.MustParsePrefix("172.25.0.1/16"),
			},
		},
	}

	f := newLocalFilterWithDiscover(30*time.Second, func() ([]ifaceSnapshot, error) {
		return snaps, nil
	})

	shouldIgnore := []string{
		"127.0.0.1",
		"::1",
		"0.0.0.0",
		"169.254.1.10",
		"224.0.0.251",
		"fe80::1",
		"ff02::1",
		"192.168.1.50",      // host's own Wi-Fi IP
		"100.64.0.10",       // host's own Tailscale IP
		"172.17.0.2",        // docker0 container
		"172.19.0.4",        // br-* container
		"172.25.0.12",       // br-* container
		"::ffff:172.19.0.3", // v4-mapped Docker container
	}
	for _, raw := range shouldIgnore {
		ip := netip.MustParseAddr(raw)
		if !f.ShouldIgnore(ip) {
			t.Errorf("expected %s to be ignored, got false", raw)
		}
	}

	shouldKeep := []string{
		"1.1.1.1",
		"93.184.216.34",
		"2606:2800:220:1:248:1893:25c8:1946",
		"192.168.1.20", // another LAN host
		"192.168.1.1",  // router
		"100.64.0.20",  // another Tailscale peer
		"172.30.0.5",   // unrelated 172.x not owned by any local bridge
	}
	for _, raw := range shouldKeep {
		ip := netip.MustParseAddr(raw)
		if f.ShouldIgnore(ip) {
			t.Errorf("expected %s to be kept, got ignored", raw)
		}
	}
}

func TestLocalFilterRefreshesNewBridges(t *testing.T) {
	calls := 0
	f := newLocalFilterWithDiscover(10*time.Second, func() ([]ifaceSnapshot, error) {
		calls++
		if calls == 1 {
			return []ifaceSnapshot{
				{Name: "docker0", IsBridge: true, Prefixes: []netip.Prefix{netip.MustParsePrefix("172.17.0.1/16")}},
			}, nil
		}
		return []ifaceSnapshot{
			{Name: "docker0", IsBridge: true, Prefixes: []netip.Prefix{netip.MustParsePrefix("172.17.0.1/16")}},
			{Name: "br-new", IsBridge: true, Prefixes: []netip.Prefix{netip.MustParsePrefix("172.28.0.1/16")}},
		}, nil
	})

	newContainer := netip.MustParseAddr("172.28.0.5")
	if f.ShouldIgnore(newContainer) {
		t.Fatalf("did not expect %s ignored before br-new exists", newContainer)
	}

	// Before interval elapses, Refresh should be a no-op.
	f.Refresh(time.Now().Add(2 * time.Second))
	if f.ShouldIgnore(newContainer) {
		t.Fatalf("unexpected refresh before interval")
	}

	// After interval elapses, Refresh picks up br-new.
	f.Refresh(time.Now().Add(15 * time.Second))
	if !f.ShouldIgnore(newContainer) {
		t.Fatalf("expected %s ignored after br-new discovered", newContainer)
	}
}

func TestIsLocalBridgeName(t *testing.T) {
	for _, name := range []string{"docker0", "br-6dadf833ecf4", "podman0", "cni0", "virbr0", "veth4b5ed14"} {
		if !isLocalBridgeName(name) {
			t.Errorf("expected %q to match local bridge name", name)
		}
	}
	for _, name := range []string{"eth0", "enp8s0", "wlp7s0", "tailscale0", "wg0"} {
		if isLocalBridgeName(name) {
			t.Errorf("did not expect %q to match local bridge name", name)
		}
	}
}
