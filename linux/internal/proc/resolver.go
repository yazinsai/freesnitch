package proc

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/isaaclins/freesnitch/linux/internal/store"
)

var (
	dockerScopeRe = regexp.MustCompile(`(?:docker-|cri-containerd-|libpod-)([0-9a-f]{12,64})\.scope`)
	dockerPathRe  = regexp.MustCompile(`/(?:docker|containerd)/([0-9a-f]{12,64})(?:/|$)`)
)

var tunnelDaemons = map[string]bool{
	"tailscaled":     true,
	"openvpn":        true,
	"wireguard-go":   true,
	"boringtun":      true,
	"cloudflared":    true,
	"warp-svc":       true,
	"mullvad-daemon": true,
	"nordvpnd":       true,
	"charon":         true,
	"pluto":          true,
	"xl2tpd":         true,
	"pppd":           true,
	"nebula":         true,
	"zerotier-one":   true,
	"tincd":          true,
	"sing-box":       true,
	"mihomo":         true,
	"xray":           true,
	"v2ray":          true,
	"sslocal":        true,
	"wstunnel":       true,
}

type cacheKey struct {
	pid  uint32
	comm string
}

type cachedIdentity struct {
	id        store.AppIdentity
	expiresAt time.Time
}

type Resolver struct {
	mu              sync.Mutex
	procRoot        string
	dockerRoot      string
	cacheTTL        time.Duration
	byProc          map[cacheKey]cachedIdentity
	containerNames  map[string]string
	lastContainerGC time.Time
}

func NewResolver() *Resolver {
	return &Resolver{
		procRoot:       "/proc",
		dockerRoot:     "/var/lib/docker/containers",
		cacheTTL:       30 * time.Second,
		byProc:         make(map[cacheKey]cachedIdentity),
		containerNames: make(map[string]string),
	}
}

func (r *Resolver) Resolve(pid uint32, fallbackComm string, now time.Time) store.AppIdentity {
	if pid == 0 {
		return store.AppIdentity{
			Key:         "process:kernel",
			DisplayName: "kernel",
			Kind:        store.AppKindProcess,
		}
	}

	comm := strings.TrimSpace(fallbackComm)
	ck := cacheKey{pid: pid, comm: comm}

	r.mu.Lock()
	if entry, ok := r.byProc[ck]; ok && !now.After(entry.expiresAt) {
		r.mu.Unlock()
		return entry.id
	}
	r.mu.Unlock()

	id := r.inspect(pid, comm)

	r.mu.Lock()
	if len(r.byProc) > 4096 {
		for k, v := range r.byProc {
			if now.After(v.expiresAt) {
				delete(r.byProc, k)
			}
		}
		if len(r.byProc) > 4096 {
			r.byProc = make(map[cacheKey]cachedIdentity)
		}
	}
	r.byProc[ck] = cachedIdentity{
		id:        id,
		expiresAt: now.Add(r.cacheTTL),
	}
	r.mu.Unlock()

	return id
}

func (r *Resolver) inspect(pid uint32, fallbackComm string) store.AppIdentity {
	pidDir := filepath.Join(r.procRoot, fmt.Sprintf("%d", pid))

	var exePath string
	if target, err := os.Readlink(filepath.Join(pidDir, "exe")); err == nil {
		exePath = strings.TrimSuffix(target, " (deleted)")
	}

	procComm := fallbackComm
	if data, err := os.ReadFile(filepath.Join(pidDir, "comm")); err == nil {
		if trimmed := strings.TrimSpace(string(data)); trimmed != "" {
			procComm = trimmed
		}
	}

	name := procComm
	if exePath != "" {
		base := filepath.Base(exePath)
		if base != "" && base != "." && base != "/" {
			// Prefer exe basename when comm is truncated at 15 chars or empty,
			// unless exe is a generic interpreter whose comm is more specific.
			if name == "" || (len(name) == 15 && strings.HasPrefix(base, name)) {
				name = base
			}
		}
	}
	if name == "" {
		name = fmt.Sprintf("pid:%d", pid)
	}

	var containerLabel string
	if cgData, err := os.ReadFile(filepath.Join(pidDir, "cgroup")); err == nil {
		if cid := ExtractContainerID(string(cgData)); cid != "" {
			containerLabel = r.containerLabel(cid)
		}
	}

	isTunnel := IsTunnelDaemon(name, exePath)
	if isTunnel {
		key := "tunnel:" + name
		display := name
		if containerLabel != "" {
			key = "tunnel:" + containerLabel + ":" + name
			display = fmt.Sprintf("%s [%s]", name, containerLabel)
		}
		return store.AppIdentity{
			Key:         key,
			DisplayName: display,
			Path:        exePath,
			Kind:        store.AppKindTunnel,
		}
	}

	if containerLabel != "" {
		return store.AppIdentity{
			Key:         fmt.Sprintf("docker:%s:%s", containerLabel, name),
			DisplayName: fmt.Sprintf("%s [%s]", name, containerLabel),
			Path:        exePath,
			Kind:        store.AppKindProcess,
		}
	}

	return store.AppIdentity{
		Key:         "process:" + name,
		DisplayName: name,
		Path:        exePath,
		Kind:        store.AppKindProcess,
	}
}

func (r *Resolver) containerLabel(containerID string) string {
	r.mu.Lock()
	if name, ok := r.containerNames[containerID]; ok {
		r.mu.Unlock()
		return name
	}
	r.mu.Unlock()

	label := containerID
	if len(label) > 12 {
		label = label[:12]
	}

	cfgPath := filepath.Join(r.dockerRoot, containerID, "config.v2.json")
	if data, err := os.ReadFile(cfgPath); err == nil {
		var cfg struct {
			Name string `json:"Name"`
		}
		if json.Unmarshal(data, &cfg) == nil {
			clean := strings.TrimPrefix(strings.TrimSpace(cfg.Name), "/")
			if clean != "" {
				label = clean
			}
		}
	}

	r.mu.Lock()
	if len(r.containerNames) > 1024 {
		r.containerNames = make(map[string]string)
	}
	r.containerNames[containerID] = label
	r.mu.Unlock()

	return label
}

func ExtractContainerID(cgroup string) string {
	for _, line := range strings.Split(cgroup, "\n") {
		if m := dockerScopeRe.FindStringSubmatch(line); len(m) == 2 {
			return m[1]
		}
		if m := dockerPathRe.FindStringSubmatch(line); len(m) == 2 {
			return m[1]
		}
	}
	return ""
}

func IsTunnelDaemon(name, exePath string) bool {
	if tunnelDaemons[strings.ToLower(strings.TrimSpace(name))] {
		return true
	}
	if exePath != "" {
		base := strings.ToLower(filepath.Base(exePath))
		if tunnelDaemons[base] {
			return true
		}
	}
	return false
}
