package cli

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/isaaclins/freesnitch/linux/internal/store"
)

func TestParseCLIArgsAndDateSpecs(t *testing.T) {
	now := time.Unix(1750000000, 0).UTC()

	inv, err := Parse([]string{
		"usage", "--since", "7d", "--by", "app-host", "--sort", "out",
		"--app", "curl", "--host", "*.example.com", "--top", "15", "--include-tunnels", "--json",
	}, now, time.UTC)
	if err != nil {
		t.Fatalf("parse usage: %v", err)
	}
	if inv.Command != CmdUsage || !inv.JSON {
		t.Fatalf("unexpected invocation: %+v", inv)
	}
	if inv.Usage.GroupBy != store.GroupByAppHost || inv.Usage.SortBy != store.SortByOut {
		t.Fatalf("unexpected group/sort: %+v", inv.Usage)
	}
	if inv.Usage.AppFilter != "curl" || inv.Usage.HostFilter != "*.example.com" || inv.Usage.Top != 15 || !inv.Usage.IncludeTunnels {
		t.Fatalf("unexpected filters: %+v", inv.Usage)
	}
	if int(now.Sub(inv.Usage.Since).Seconds()) != 7*86400 {
		t.Fatalf("unexpected since: %v", inv.Usage.Since)
	}

	// YYYY-MM-DD until is end of day inclusive
	invDate, err := Parse([]string{"usage", "--since", "2026-06-01", "--until", "2026-06-02"}, now, time.UTC)
	if err != nil {
		t.Fatalf("parse YYYY-MM-DD: %v", err)
	}
	if invDate.Usage.Until.Sub(invDate.Usage.Since) != 48*time.Hour {
		t.Fatalf("expected 48h inclusive span, got %v", invDate.Usage.Until.Sub(invDate.Usage.Since))
	}

	// RFC3339
	invRFC, err := Parse([]string{"usage", "--since", "2026-06-01T10:00:00Z", "--until", "2026-06-01T12:00:00Z"}, now, time.UTC)
	if err != nil {
		t.Fatalf("parse RFC3339: %v", err)
	}
	if invRFC.Usage.Until.Sub(invRFC.Usage.Since) != 2*time.Hour {
		t.Fatalf("expected 2h RFC3339 span, got %v", invRFC.Usage.Until.Sub(invRFC.Usage.Since))
	}

	// live
	invLive, err := Parse([]string{"live", "--app", "curl", "--host", "example.com", "--interval", "5", "--top", "10", "--once"}, now, time.UTC)
	if err != nil {
		t.Fatalf("parse live: %v", err)
	}
	if invLive.Command != CmdLive || !invLive.Live.Once || invLive.Live.IntervalSeconds != 5 || invLive.Live.Top != 10 {
		t.Fatalf("unexpected live opts: %+v", invLive.Live)
	}
}

func TestFormatterBytesAndUsageTable(t *testing.T) {
	if got := FormatBytes(0); got != "0 B" {
		t.Fatalf("FormatBytes(0) = %q", got)
	}
	if got := FormatBytes(1536); got != "1.5 KB" {
		t.Fatalf("FormatBytes(1536) = %q", got)
	}
	if got := FormatBytes(10 * 1024 * 1024); got != "10.0 MB" {
		t.Fatalf("FormatBytes(10MB) = %q", got)
	}
	if got := FormatBytes(150 * 1024 * 1024); got != "150 MB" {
		t.Fatalf("FormatBytes(150MB) = %q", got)
	}

	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	rep := store.UsageReport{
		SchemaVersion: store.SchemaVersion,
		GeneratedAt:   now,
		Since:         now.Add(-time.Hour),
		Until:         now,
		Resolution:    store.ResolutionMinute,
		GroupBy:       store.GroupByAppHost,
		TotalBytesIn:  2048,
		TotalBytesOut: 512,
		Rows: []store.UsageRow{
			{AppKey: "process:curl", AppName: "curl", Kind: store.AppKindProcess, Host: "example.com", BytesIn: 2048, BytesOut: 512},
		},
		TunnelRows: []store.UsageRow{
			{AppKey: "tunnel:tailscaled", AppName: "tailscaled", Kind: store.AppKindTunnel, BytesIn: 4096, BytesOut: 4096},
		},
	}

	rendered := FormatUsageReport(rep, time.UTC)
	for _, want := range []string{"APP", "HOST", "IN", "OUT", "TOTAL", "curl", "example.com", "2.0 KB", "512 B", "2.5 KB", "VPN/Tunnels (excluded from total to avoid double-counting): tailscaled 8.0 KB"} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("expected rendered report to contain %q, got:\n%s", want, rendered)
		}
	}
}

func TestRunnerUsageJSONAndReadOnlyFallback(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "usage.sqlite")
	sockPath := filepath.Join(dir, "missing.sock")

	now := time.Date(2026, 6, 15, 12, 30, 0, 0, time.UTC)
	s, err := store.Open(store.Options{Path: dbPath, Location: time.UTC})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	s.Add([]store.HostDelta{
		{
			Identity: store.AppIdentity{Key: "process:curl", DisplayName: "curl", Path: "/usr/bin/curl", Kind: store.AppKindProcess},
			Host:     "example.com",
			BytesIn:  4096,
			BytesOut: 1024,
		},
	}, now.Add(-5*time.Minute))
	if err := s.Flush(now); err != nil {
		t.Fatalf("flush: %v", err)
	}
	_ = s.Close()

	var stdout, stderr bytes.Buffer
	runner := &Runner{
		Stdout: &stdout,
		Stderr: &stderr,
		Now:    func() time.Time { return now },
		Loc:    time.UTC,
	}

	code := runner.Run([]string{
		"usage", "--since", "1h", "--by", "app-host", "--sort", "total",
		"--db", dbPath, "--socket", sockPath, "--json",
	})
	if code != ExitSuccess {
		t.Fatalf("expected exit 0, got %d (stderr=%s)", code, stderr.String())
	}

	var env struct {
		OK      bool              `json:"ok"`
		Command string            `json:"command"`
		Data    store.UsageReport `json:"data"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &env); err != nil {
		t.Fatalf("unmarshal json envelope: %v\nraw: %s", err, stdout.String())
	}
	if !env.OK || env.Command != "usage" {
		t.Fatalf("unexpected envelope: %+v", env)
	}
	if env.Data.SchemaVersion != 2 || len(env.Data.Rows) != 1 || env.Data.Rows[0].Host != "example.com" || env.Data.TotalBytesIn != 4096 {
		t.Fatalf("unexpected report data: %+v", env.Data)
	}
}
