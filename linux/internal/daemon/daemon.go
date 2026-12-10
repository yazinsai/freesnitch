package daemon

import (
	"context"
	"fmt"
	"log"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/isaaclins/freesnitch/linux/internal/dns"
	ebpfmeter "github.com/isaaclins/freesnitch/linux/internal/ebpf"
	"github.com/isaaclins/freesnitch/linux/internal/ipc"
	"github.com/isaaclins/freesnitch/linux/internal/proc"
	"github.com/isaaclins/freesnitch/linux/internal/store"
)

type Config struct {
	Version        string
	DBPath         string
	SocketPath     string
	SampleInterval time.Duration
	FlushInterval  time.Duration
}

type Daemon struct {
	cfg         Config
	started     time.Time
	store       *store.Store
	meter       *ebpfmeter.Meter
	dnsCache    *dns.Cache
	sniffer     *dns.Sniffer
	resolver    *proc.Resolver
	localFilter *LocalFilter
	ipcSrv      *ipc.Server

	liveMu      sync.RWMutex
	latestLive  store.LiveSnapshot
	collectMu   sync.Mutex
	livePending []store.HostDelta
}

func Run(ctx context.Context, cfg Config) error {
	if cfg.DBPath == "" {
		cfg.DBPath = store.DefaultDBPath
	}
	if cfg.SocketPath == "" {
		cfg.SocketPath = store.DefaultSocketPath
	}
	if cfg.SampleInterval <= 0 {
		cfg.SampleInterval = 2 * time.Second
	}
	if cfg.FlushInterval <= 0 {
		cfg.FlushInterval = 10 * time.Second
	}

	st, err := store.Open(store.Options{Path: cfg.DBPath})
	if err != nil {
		return fmt.Errorf("open usage store: %w", err)
	}
	defer func() {
		if cerr := st.Close(); cerr != nil {
			log.Printf("freesnitchd: close store: %v", cerr)
		}
	}()

	meter, err := ebpfmeter.Open()
	if err != nil {
		return fmt.Errorf("start eBPF meter: %w", err)
	}
	defer func() {
		if cerr := meter.Close(); cerr != nil {
			log.Printf("freesnitchd: close eBPF meter: %v", cerr)
		}
	}()

	dnsCache := dns.NewCache(dns.DefaultCacheCapacity)
	if err := dnsCache.LoadHostsFile("/etc/hosts"); err != nil {
		log.Printf("freesnitchd: warning: load /etc/hosts: %v", err)
	}

	sniffer, err := dns.StartSniffer(ctx, dnsCache)
	if err != nil {
		log.Printf("freesnitchd: warning: passive DNS sniffer unavailable (falling back to IPs): %v", err)
	} else {
		defer sniffer.Close()
	}

	localFilter := NewLocalFilter()

	d := &Daemon{
		cfg:         cfg,
		started:     time.Now(),
		store:       st,
		meter:       meter,
		dnsCache:    dnsCache,
		sniffer:     sniffer,
		resolver:    proc.NewResolver(),
		localFilter: localFilter,
		latestLive: store.LiveSnapshot{
			Timestamp:       time.Now().UTC(),
			IntervalSeconds: cfg.SampleInterval.Seconds(),
			Entries:         []store.LiveEntry{},
		},
	}

	srv, err := ipc.StartServer(cfg.SocketPath, d)
	if err != nil {
		return fmt.Errorf("start IPC server: %w", err)
	}
	d.ipcSrv = srv
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Close(shutCtx)
	}()

	log.Printf("freesnitchd %s started (pid=%d db=%s sock=%s hooks=%d dns_sniffer=%v local_bridges=%d)",
		cfg.Version, os.Getpid(), st.Path(), cfg.SocketPath, len(meter.Hooks()), sniffer != nil && sniffer.Active(), len(localFilter.BridgeSubnets()))

	sampleTicker := time.NewTicker(cfg.SampleInterval)
	defer sampleTicker.Stop()
	flushTicker := time.NewTicker(cfg.FlushInterval)
	defer flushTicker.Stop()

	lastSample := time.Now()
	for {
		select {
		case <-ctx.Done():
			now := time.Now()
			d.collect(now, now.Sub(lastSample))
			_ = d.store.Flush(now)
			log.Printf("freesnitchd stopped cleanly")
			return nil
		case now := <-sampleTicker.C:
			elapsed := now.Sub(lastSample)
			lastSample = now
			d.collect(now, elapsed)
		case now := <-flushTicker.C:
			if err := d.store.Flush(now); err != nil {
				log.Printf("freesnitchd: flush error: %v", err)
			}
		}
	}
}

func (d *Daemon) drainLocked(now time.Time) {
	samples, err := d.meter.Drain()
	if err != nil {
		log.Printf("freesnitchd: eBPF drain error: %v", err)
	}
	if len(samples) == 0 {
		return
	}

	type appHostKey struct {
		appKey string
		host   string
	}
	type acc struct {
		id       store.AppIdentity
		bytesIn  int64
		bytesOut int64
	}
	folded := make(map[appHostKey]*acc)

	if d.localFilter != nil {
		d.localFilter.Refresh(now)
	}

	for _, s := range samples {
		if d.localFilter != nil && d.localFilter.ShouldIgnore(s.RemoteIP) {
			continue
		}
		id := d.resolver.Resolve(s.PID, s.Comm, now)
		host := d.dnsCache.Resolve(s.RemoteIP, now)
		if host == "" {
			host = store.UnattributedHost
		}
		k := appHostKey{appKey: id.Key, host: host}
		cur, ok := folded[k]
		if !ok {
			cur = &acc{id: id}
			folded[k] = cur
		}
		cur.bytesIn += int64(s.BytesIn)
		cur.bytesOut += int64(s.BytesOut)
	}

	deltas := make([]store.HostDelta, 0, len(folded))
	for k, v := range folded {
		deltas = append(deltas, store.HostDelta{
			Identity: v.id,
			Host:     k.host,
			BytesIn:  v.bytesIn,
			BytesOut: v.bytesOut,
		})
	}
	if len(deltas) > 0 {
		d.store.Add(deltas, now)
		d.livePending = append(d.livePending, deltas...)
	}
}

func (d *Daemon) collect(now time.Time, elapsed time.Duration) {
	d.collectMu.Lock()
	d.drainLocked(now)
	pending := d.livePending
	d.livePending = nil
	d.collectMu.Unlock()

	interval := elapsed.Seconds()
	if interval < 0.5 {
		interval = 0.5
	}

	type appHostKey struct {
		appKey string
		host   string
	}
	type acc struct {
		id       store.AppIdentity
		bytesIn  int64
		bytesOut int64
	}
	folded := make(map[appHostKey]*acc)
	for _, delta := range pending {
		k := appHostKey{appKey: delta.Identity.Key, host: delta.Host}
		cur, ok := folded[k]
		if !ok {
			cur = &acc{id: delta.Identity}
			folded[k] = cur
		}
		cur.bytesIn += delta.BytesIn
		cur.bytesOut += delta.BytesOut
	}

	liveEntries := make([]store.LiveEntry, 0, len(folded))
	for k, v := range folded {
		liveEntries = append(liveEntries, store.LiveEntry{
			AppKey:         v.id.Key,
			AppName:        v.id.DisplayName,
			BundleID:       v.id.BundleID,
			AppPath:        v.id.Path,
			Kind:           v.id.Kind,
			Host:           k.host,
			BytesIn:        v.bytesIn,
			BytesOut:       v.bytesOut,
			BytesInPerSec:  float64(v.bytesIn) / interval,
			BytesOutPerSec: float64(v.bytesOut) / interval,
		})
	}

	sort.Slice(liveEntries, func(i, j int) bool {
		li := liveEntries[i].TotalBytesPerSec()
		lj := liveEntries[j].TotalBytesPerSec()
		if li != lj {
			return li > lj
		}
		if liveEntries[i].AppName != liveEntries[j].AppName {
			return liveEntries[i].AppName < liveEntries[j].AppName
		}
		return liveEntries[i].Host < liveEntries[j].Host
	})

	d.liveMu.Lock()
	d.latestLive = store.LiveSnapshot{
		Timestamp:       now.UTC(),
		IntervalSeconds: interval,
		Entries:         liveEntries,
	}
	d.liveMu.Unlock()
}

func (d *Daemon) Status() ipc.DaemonStatus {
	measuring, _ := d.store.MeasuringSince()
	hooks := d.meter.Hooks()
	if hooks == nil {
		hooks = []string{}
	}
	return ipc.DaemonStatus{
		Version:            d.cfg.Version,
		Running:            true,
		MeteringActive:     len(hooks) > 0,
		PID:                os.Getpid(),
		StartedAt:          d.started.UTC(),
		UptimeSeconds:      int64(time.Since(d.started).Seconds()),
		UsageDatabasePath:  d.store.Path(),
		UsageDatabaseBytes: d.store.DatabaseSizeBytes(),
		MeasuringSince:     measuring,
		EBPFHooks:          hooks,
		DNSSnifferActive:   d.sniffer != nil && d.sniffer.Active(),
		DNSCacheEntries:    d.dnsCache.Len(),
		SocketPath:         d.cfg.SocketPath,
	}
}

func (d *Daemon) Live() store.LiveSnapshot {
	d.liveMu.RLock()
	defer d.liveMu.RUnlock()
	return d.latestLive
}

func (d *Daemon) Usage(q store.UsageQuery) (store.UsageReport, error) {
	now := time.Now()
	d.collectMu.Lock()
	d.drainLocked(now)
	d.collectMu.Unlock()
	return d.store.Report(q, now)
}
