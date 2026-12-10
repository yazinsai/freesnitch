package proc

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/isaaclins/freesnitch/linux/internal/store"
)

func TestExtractContainerID(t *testing.T) {
	cases := []struct {
		cgroup string
		want   string
	}{
		{"0::/system.slice/docker-41bf5e0ac34eba6b2cfa71f25c8dcc3a2d737a2626a78f146f650d9fccb11c89.scope\n", "41bf5e0ac34eba6b2cfa71f25c8dcc3a2d737a2626a78f146f650d9fccb11c89"},
		{"12:pids:/docker/a23ef1bab762b08ddd8e4d9e80700d077f8c2cb20d1fad2c8aeadb247239f45f\n", "a23ef1bab762b08ddd8e4d9e80700d077f8c2cb20d1fad2c8aeadb247239f45f"},
		{"0::/system.slice/tailscaled.service\n", ""},
		{"0::/init.scope\n", ""},
	}
	for _, tc := range cases {
		if got := ExtractContainerID(tc.cgroup); got != tc.want {
			t.Fatalf("ExtractContainerID(%q) = %q, want %q", tc.cgroup, got, tc.want)
		}
	}
}

func TestResolverDockerAndTunnelAndExitedFallback(t *testing.T) {
	tmp := t.TempDir()
	procRoot := filepath.Join(tmp, "proc")
	dockerRoot := filepath.Join(tmp, "docker")

	cid := "41bf5e0ac34eba6b2cfa71f25c8dcc3a2d737a2626a78f146f650d9fccb11c89"
	if err := os.MkdirAll(filepath.Join(procRoot, "2839"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(procRoot, "2839", "comm"), []byte("caddy\n"), 0o644)
	_ = os.WriteFile(filepath.Join(procRoot, "2839", "cgroup"), []byte("0::/system.slice/docker-"+cid+".scope\n"), 0o644)

	if err := os.MkdirAll(filepath.Join(dockerRoot, cid), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dockerRoot, cid, "config.v2.json"), []byte(`{"Name":"/reverse-proxy"}`), 0o644)

	if err := os.MkdirAll(filepath.Join(procRoot, "1992"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(procRoot, "1992", "comm"), []byte("tailscaled\n"), 0o644)
	_ = os.WriteFile(filepath.Join(procRoot, "1992", "cgroup"), []byte("0::/system.slice/tailscaled.service\n"), 0o644)

	r := NewResolver()
	r.procRoot = procRoot
	r.dockerRoot = dockerRoot

	now := time.Now()
	caddy := r.Resolve(2839, "caddy", now)
	if caddy.Key != "docker:reverse-proxy:caddy" || caddy.DisplayName != "caddy [reverse-proxy]" || caddy.Kind != store.AppKindProcess {
		t.Fatalf("unexpected container identity: %+v", caddy)
	}

	ts := r.Resolve(1992, "tailscaled", now)
	if ts.Kind != store.AppKindTunnel || ts.Key != "tunnel:tailscaled" {
		t.Fatalf("unexpected tunnel identity: %+v", ts)
	}

	// Short-lived process already exited (/proc/99999 missing), falls back to eBPF comm
	exited := r.Resolve(99999, "curl", now)
	if exited.Key != "process:curl" || exited.DisplayName != "curl" || exited.Kind != store.AppKindProcess {
		t.Fatalf("unexpected exited process fallback: %+v", exited)
	}
}
