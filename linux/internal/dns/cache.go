package dns

import (
	"bufio"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	DefaultCacheCapacity = 16384
	MinTTL               = 5 * time.Minute
	MaxTTL               = 2 * time.Hour
)

type cacheEntry struct {
	host      string
	expiresAt time.Time
	lastUsed  time.Time
}

type Cache struct {
	mu       sync.RWMutex
	capacity int
	entries  map[netip.Addr]cacheEntry
	static   map[netip.Addr]string
}

func NewCache(capacity int) *Cache {
	if capacity <= 0 {
		capacity = DefaultCacheCapacity
	}
	return &Cache{
		capacity: capacity,
		entries:  make(map[netip.Addr]cacheEntry),
		static:   make(map[netip.Addr]string),
	}
}

func (c *Cache) LoadHostsFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	parsed := make(map[netip.Addr]string)
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		addr, err := netip.ParseAddr(fields[0])
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		if ignoredAddr(addr) {
			continue
		}
		host := normalizeHost(fields[1])
		if isValidHostname(host) {
			if _, exists := parsed[addr]; !exists {
				parsed[addr] = host
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}

	c.mu.Lock()
	c.static = parsed
	c.mu.Unlock()
	return nil
}

func (c *Cache) Note(records []Record, now time.Time) {
	if len(records) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	for _, r := range records {
		addr := r.IP.Unmap()
		if !addr.IsValid() || ignoredAddr(addr) {
			continue
		}
		host := normalizeHost(r.Host)
		if !isValidHostname(host) {
			continue
		}
		ttl := r.TTL
		if ttl < MinTTL {
			ttl = MinTTL
		}
		if ttl > MaxTTL {
			ttl = MaxTTL
		}
		c.entries[addr] = cacheEntry{
			host:      host,
			expiresAt: now.Add(ttl),
			lastUsed:  now,
		}
	}

	if len(c.entries) > c.capacity {
		c.evictLocked(now)
	}
}

func (c *Cache) Lookup(ip netip.Addr, now time.Time) (string, bool) {
	addr := ip.Unmap()
	if !addr.IsValid() {
		return "", false
	}

	c.mu.RLock()
	entry, ok := c.entries[addr]
	staticHost, staticOK := c.static[addr]
	c.mu.RUnlock()

	if ok && !now.After(entry.expiresAt) {
		return entry.host, true
	}
	if staticOK {
		return staticHost, true
	}
	return "", false
}

func (c *Cache) Resolve(ip netip.Addr, now time.Time) string {
	addr := ip.Unmap()
	if !addr.IsValid() {
		return ""
	}
	if host, ok := c.Lookup(addr, now); ok {
		return host
	}
	return addr.String()
}

func (c *Cache) Len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.entries) + len(c.static)
}

func (c *Cache) evictLocked(now time.Time) {
	for k, v := range c.entries {
		if now.After(v.expiresAt) {
			delete(c.entries, k)
		}
	}
	if len(c.entries) <= c.capacity {
		return
	}
	type item struct {
		addr netip.Addr
		used time.Time
	}
	items := make([]item, 0, len(c.entries))
	for k, v := range c.entries {
		items = append(items, item{addr: k, used: v.lastUsed})
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].used.Before(items[j].used)
	})
	drop := len(c.entries) - (c.capacity * 3 / 4)
	for i := 0; i < drop && i < len(items); i++ {
		delete(c.entries, items[i].addr)
	}
}

func ignoredAddr(addr netip.Addr) bool {
	return !addr.IsValid() || addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast()
}
