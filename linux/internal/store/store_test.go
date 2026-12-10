package store

import (
	"path/filepath"
	"testing"
	"time"
)

func TestStoreSchemaRollupsAndQueries(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "usage.sqlite")

	s, err := Open(Options{Path: dbPath, Location: time.UTC})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer s.Close()

	now := time.Date(2026, 6, 15, 12, 30, 0, 0, time.UTC)

	curl := AppIdentity{Key: "process:curl", DisplayName: "curl", Path: "/usr/bin/curl", Kind: AppKindProcess}
	python := AppIdentity{Key: "docker:open-webui:python3", DisplayName: "python3 [open-webui]", Path: "/usr/bin/python3", Kind: AppKindProcess}
	ts := AppIdentity{Key: "tunnel:tailscaled", DisplayName: "tailscaled", Path: "/usr/sbin/tailscaled", Kind: AppKindTunnel}

	s.Add([]HostDelta{
		{Identity: curl, Host: "example.com", BytesIn: 4000, BytesOut: 1000},
		{Identity: curl, Host: "api.example.com", BytesIn: 2000, BytesOut: 500},
		{Identity: python, Host: "api.openai.com", BytesIn: 1000, BytesOut: 9000},
		{Identity: ts, Host: "100.125.140.1", BytesIn: 50000, BytesOut: 50000},
	}, now.Add(-10*time.Minute))

	if err := s.Flush(now); err != nil {
		t.Fatalf("flush: %v", err)
	}

	// Default query (--by app, excludes tunnels)
	rep, err := s.Report(UsageQuery{
		Since:   now.Add(-time.Hour),
		Until:   now,
		GroupBy: GroupByApp,
		SortBy:  SortByTotal,
		Top:     20,
	}, now)
	if err != nil {
		t.Fatalf("report by app: %v", err)
	}
	if rep.Resolution != ResolutionMinute {
		t.Fatalf("expected minute resolution, got %v", rep.Resolution)
	}
	if rep.TotalBytesIn != 7000 || rep.TotalBytesOut != 10500 {
		t.Fatalf("unexpected totals: in=%d out=%d", rep.TotalBytesIn, rep.TotalBytesOut)
	}
	if len(rep.Rows) != 2 {
		t.Fatalf("expected 2 non-tunnel apps, got %d", len(rep.Rows))
	}
	if rep.Rows[0].AppName != "python3 [open-webui]" || rep.Rows[1].AppName != "curl" {
		t.Fatalf("unexpected order: %+v", rep.Rows)
	}
	if len(rep.TunnelRows) != 1 || rep.TunnelRows[0].AppName != "tailscaled" {
		t.Fatalf("expected tailscaled in tunnelRows, got %+v", rep.TunnelRows)
	}
	if rep.MeasuringSince == nil {
		t.Fatalf("expected measuringSince to be populated")
	}

	// Sort by in -> curl (6000) before python (1000)
	repIn, err := s.Report(UsageQuery{
		Since:   now.Add(-time.Hour),
		Until:   now,
		GroupBy: GroupByApp,
		SortBy:  SortByIn,
		Top:     20,
	}, now)
	if err != nil {
		t.Fatalf("report sort in: %v", err)
	}
	if repIn.Rows[0].AppName != "curl" {
		t.Fatalf("expected curl first when sorted by in, got %s", repIn.Rows[0].AppName)
	}

	// Sort by out -> python (9000) before curl (1500)
	repOut, err := s.Report(UsageQuery{
		Since:   now.Add(-time.Hour),
		Until:   now,
		GroupBy: GroupByApp,
		SortBy:  SortByOut,
		Top:     20,
	}, now)
	if err != nil {
		t.Fatalf("report sort out: %v", err)
	}
	if repOut.Rows[0].AppName != "python3 [open-webui]" {
		t.Fatalf("expected python first when sorted by out, got %s", repOut.Rows[0].AppName)
	}

	// Include tunnels
	repTunnels, err := s.Report(UsageQuery{
		Since:          now.Add(-time.Hour),
		Until:          now,
		GroupBy:        GroupByApp,
		SortBy:         SortByTotal,
		Top:            20,
		IncludeTunnels: true,
	}, now)
	if err != nil {
		t.Fatalf("report include tunnels: %v", err)
	}
	if len(repTunnels.Rows) != 3 || len(repTunnels.TunnelRows) != 0 {
		t.Fatalf("expected 3 rows and 0 excluded tunnelRows, got %d / %d", len(repTunnels.Rows), len(repTunnels.TunnelRows))
	}
	if repTunnels.Rows[0].AppName != "tailscaled" {
		t.Fatalf("expected tailscaled first when tunnels included, got %s", repTunnels.Rows[0].AppName)
	}

	// Explicit --app filter includes tunnel even without --include-tunnels
	repAppTunnel, err := s.Report(UsageQuery{
		Since:     now.Add(-time.Hour),
		Until:     now,
		GroupBy:   GroupByAppHost,
		SortBy:    SortByTotal,
		AppFilter: "tailscale",
		Top:       20,
	}, now)
	if err != nil {
		t.Fatalf("report app filter tunnel: %v", err)
	}
	if len(repAppTunnel.Rows) != 1 || repAppTunnel.Rows[0].AppName != "tailscaled" {
		t.Fatalf("expected tailscaled row when explicitly filtered by app, got %+v", repAppTunnel.Rows)
	}

	// Group by host + wildcard host filter
	repHost, err := s.Report(UsageQuery{
		Since:      now.Add(-time.Hour),
		Until:      now,
		GroupBy:    GroupByHost,
		SortBy:     SortByTotal,
		HostFilter: "*.example.com",
		Top:        20,
	}, now)
	if err != nil {
		t.Fatalf("report host filter: %v", err)
	}
	if len(repHost.Rows) != 2 {
		t.Fatalf("expected 2 hosts matching *.example.com, got %d", len(repHost.Rows))
	}
	if repHost.Rows[0].Host != "example.com" || repHost.Rows[1].Host != "api.example.com" {
		t.Fatalf("unexpected hosts: %+v", repHost.Rows)
	}

	// Read-only reader verifies WAL compatibility
	ro, err := Open(Options{Path: dbPath, ReadOnly: true, Location: time.UTC})
	if err != nil {
		t.Fatalf("open read-only: %v", err)
	}
	defer ro.Close()
	roRep, err := ro.Report(UsageQuery{
		Since:   now.Add(-time.Hour),
		Until:   now,
		GroupBy: GroupByAppHost,
		SortBy:  SortByTotal,
		Top:     10,
	}, now)
	if err != nil {
		t.Fatalf("read-only report: %v", err)
	}
	if len(roRep.Rows) != 3 {
		t.Fatalf("expected 3 app-host rows from read-only store, got %d", len(roRep.Rows))
	}
}

func TestStoreResolutionSelectionAndPruning(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "prune.sqlite")

	s, err := Open(Options{Path: dbPath, Location: time.UTC})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer s.Close()

	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	app := AppIdentity{Key: "process:curl", DisplayName: "curl", Kind: AppKindProcess}

	// Add data 10 days ago (outside 2d minute retention, inside 45d hour retention)
	tenDaysAgo := now.Add(-10 * 24 * time.Hour)
	s.Add([]HostDelta{{Identity: app, Host: "old.example.com", BytesIn: 1024, BytesOut: 512}}, tenDaysAgo)
	if err := s.Flush(tenDaysAgo); err != nil {
		t.Fatalf("flush old: %v", err)
	}

	// Add data 60 days ago (outside 45d hour retention, inside 400d day retention)
	sixtyDaysAgo := now.Add(-60 * 24 * time.Hour)
	s.Add([]HostDelta{{Identity: app, Host: "ancient.example.com", BytesIn: 2048, BytesOut: 256}}, sixtyDaysAgo)
	if err := s.Flush(sixtyDaysAgo); err != nil {
		t.Fatalf("flush ancient: %v", err)
	}

	if err := s.Prune(now); err != nil {
		t.Fatalf("prune: %v", err)
	}

	// 14d query uses hour buckets -> sees 10-day-old traffic
	repHour, err := s.Report(UsageQuery{
		Since:   now.Add(-14 * 24 * time.Hour),
		Until:   now,
		GroupBy: GroupByHost,
		SortBy:  SortByTotal,
		Top:     10,
	}, now)
	if err != nil {
		t.Fatalf("report 14d: %v", err)
	}
	if repHour.Resolution != ResolutionHour {
		t.Fatalf("expected hour resolution for 14d, got %v", repHour.Resolution)
	}
	if len(repHour.Rows) != 1 || repHour.Rows[0].Host != "old.example.com" {
		t.Fatalf("expected old.example.com in 14d hour report, got %+v", repHour.Rows)
	}

	// 90d query uses day buckets -> sees both 10d and 60d traffic
	repDay, err := s.Report(UsageQuery{
		Since:   now.Add(-90 * 24 * time.Hour),
		Until:   now,
		GroupBy: GroupByHost,
		SortBy:  SortByTotal,
		Top:     10,
	}, now)
	if err != nil {
		t.Fatalf("report 90d: %v", err)
	}
	if repDay.Resolution != ResolutionDay {
		t.Fatalf("expected day resolution for 90d, got %v", repDay.Resolution)
	}
	if len(repDay.Rows) != 2 {
		t.Fatalf("expected 2 hosts in 90d day report, got %+v", repDay.Rows)
	}
}
