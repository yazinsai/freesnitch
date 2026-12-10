package store

import (
	"fmt"
	"strings"
	"time"
)

const (
	SchemaVersion     = 2
	DefaultDBPath     = "/var/lib/freesnitch/usage.sqlite"
	DefaultSocketPath = "/run/freesnitch/freesnitchd.sock"

	MaxTop            = 1000
	MaxRows           = 10000
	MaxQueryRangeDays = 400
	MaxNameLength     = 256
	MaxHostLength     = 255
	MaxPathLength     = 4096

	MinuteRetention = 2 * 24 * time.Hour
	HourRetention   = 45 * 24 * time.Hour
	DayRetention    = 400 * 24 * time.Hour

	UnattributedHost = "(other)"
)

type AppKind string

const (
	AppKindApp     AppKind = "app"
	AppKindProcess AppKind = "process"
	AppKindTunnel  AppKind = "tunnel"
)

func ParseAppKind(s string) AppKind {
	switch AppKind(s) {
	case AppKindApp, AppKindProcess, AppKindTunnel:
		return AppKind(s)
	default:
		return AppKindProcess
	}
}

type GroupBy string

const (
	GroupByApp     GroupBy = "app"
	GroupByHost    GroupBy = "host"
	GroupByAppHost GroupBy = "app-host"
)

func ParseGroupBy(s string) (GroupBy, bool) {
	switch GroupBy(strings.ToLower(strings.TrimSpace(s))) {
	case GroupByApp:
		return GroupByApp, true
	case GroupByHost:
		return GroupByHost, true
	case GroupByAppHost:
		return GroupByAppHost, true
	default:
		return "", false
	}
}

type SortBy string

const (
	SortByTotal SortBy = "total"
	SortByOut   SortBy = "out"
	SortByIn    SortBy = "in"
)

func ParseSortBy(s string) (SortBy, bool) {
	switch SortBy(strings.ToLower(strings.TrimSpace(s))) {
	case SortByTotal:
		return SortByTotal, true
	case SortByOut:
		return SortByOut, true
	case SortByIn:
		return SortByIn, true
	default:
		return "", false
	}
}

type Resolution int64

const (
	ResolutionMinute Resolution = 60
	ResolutionHour   Resolution = 3600
	ResolutionDay    Resolution = 86400
)

func (r Resolution) Retention() time.Duration {
	switch r {
	case ResolutionMinute:
		return MinuteRetention
	case ResolutionHour:
		return HourRetention
	default:
		return DayRetention
	}
}

func (r Resolution) Label() string {
	switch r {
	case ResolutionMinute:
		return "minute"
	case ResolutionHour:
		return "hour"
	default:
		return "day"
	}
}

// BestResolution selects the finest resolution whose retention covers since.
func BestResolution(since, now time.Time) Resolution {
	age := now.Sub(since)
	if age < 0 {
		age = 0
	}
	if age <= MinuteRetention-time.Minute {
		return ResolutionMinute
	}
	if age <= HourRetention-time.Hour {
		return ResolutionHour
	}
	return ResolutionDay
}

type AppIdentity struct {
	Key         string  `json:"appKey"`
	DisplayName string  `json:"displayName"`
	BundleID    string  `json:"bundleId,omitempty"`
	Path        string  `json:"path,omitempty"`
	Kind        AppKind `json:"kind"`
}

type HostDelta struct {
	Identity AppIdentity
	Host     string
	BytesIn  int64
	BytesOut int64
}

type UsageQuery struct {
	SchemaVersion  int       `json:"schemaVersion"`
	Since          time.Time `json:"since"`
	Until          time.Time `json:"until"`
	GroupBy        GroupBy   `json:"groupBy"`
	SortBy         SortBy    `json:"sortBy"`
	AppFilter      string    `json:"appFilter,omitempty"`
	HostFilter     string    `json:"hostFilter,omitempty"`
	Top            int       `json:"top"`
	IncludeTunnels bool      `json:"includeTunnels"`
}

func (q *UsageQuery) NormalizeAndValidate(now time.Time) error {
	if q.SchemaVersion == 0 {
		q.SchemaVersion = SchemaVersion
	}
	if q.SchemaVersion != SchemaVersion {
		return fmt.Errorf("unsupported usage schema version %d", q.SchemaVersion)
	}
	if q.GroupBy == "" {
		q.GroupBy = GroupByApp
	}
	if _, ok := ParseGroupBy(string(q.GroupBy)); !ok {
		return fmt.Errorf("invalid groupBy %q", q.GroupBy)
	}
	if q.SortBy == "" {
		q.SortBy = SortByTotal
	}
	if _, ok := ParseSortBy(string(q.SortBy)); !ok {
		return fmt.Errorf("invalid sortBy %q", q.SortBy)
	}
	q.AppFilter = strings.TrimSpace(q.AppFilter)
	q.HostFilter = strings.ToLower(strings.TrimSpace(q.HostFilter))
	if q.Top == 0 {
		q.Top = 20
	}
	if q.Top < 1 || q.Top > MaxTop {
		return fmt.Errorf("invalid top %d: expected 1..%d", q.Top, MaxTop)
	}
	if !q.Since.Before(q.Until) {
		return fmt.Errorf("since must be earlier than until")
	}
	if q.Since.After(now.Add(5 * time.Minute)) {
		return fmt.Errorf("since cannot be in the future")
	}
	if q.Until.After(now.Add(32 * 24 * time.Hour)) {
		return fmt.Errorf("until is too far in the future")
	}
	if q.Until.Sub(q.Since) > time.Duration(MaxQueryRangeDays)*24*time.Hour {
		return fmt.Errorf("query range exceeds %d days", MaxQueryRangeDays)
	}
	return nil
}

type UsageRow struct {
	AppKey   string     `json:"appKey,omitempty"`
	AppName  string     `json:"appName,omitempty"`
	BundleID string     `json:"bundleId,omitempty"`
	AppPath  string     `json:"appPath,omitempty"`
	Kind     AppKind    `json:"kind,omitempty"`
	Host     string     `json:"host,omitempty"`
	BytesIn  int64      `json:"bytesIn"`
	BytesOut int64      `json:"bytesOut"`
	LastSeen *time.Time `json:"lastSeen,omitempty"`
}

func (r UsageRow) TotalBytes() int64 {
	return r.BytesIn + r.BytesOut
}

type UsageReport struct {
	SchemaVersion  int        `json:"schemaVersion"`
	GeneratedAt    time.Time  `json:"generatedAt"`
	Since          time.Time  `json:"since"`
	Until          time.Time  `json:"until"`
	Resolution     Resolution `json:"resolution"`
	GroupBy        GroupBy    `json:"groupBy"`
	MeasuringSince *time.Time `json:"measuringSince,omitempty"`
	TotalBytesIn   int64      `json:"totalBytesIn"`
	TotalBytesOut  int64      `json:"totalBytesOut"`
	Rows           []UsageRow `json:"rows"`
	TunnelRows     []UsageRow `json:"tunnelRows"`
}

func (r UsageReport) TotalBytes() int64 {
	return r.TotalBytesIn + r.TotalBytesOut
}

type LiveEntry struct {
	AppKey         string  `json:"appKey"`
	AppName        string  `json:"appName"`
	BundleID       string  `json:"bundleId,omitempty"`
	AppPath        string  `json:"appPath,omitempty"`
	Kind           AppKind `json:"kind"`
	Host           string  `json:"host"`
	BytesIn        int64   `json:"bytesIn"`
	BytesOut       int64   `json:"bytesOut"`
	BytesInPerSec  float64 `json:"bytesInPerSec"`
	BytesOutPerSec float64 `json:"bytesOutPerSec"`
}

func (e LiveEntry) TotalBytesPerSec() float64 {
	return e.BytesInPerSec + e.BytesOutPerSec
}

type LiveSnapshot struct {
	Timestamp       time.Time   `json:"timestamp"`
	IntervalSeconds float64     `json:"intervalSeconds"`
	Entries         []LiveEntry `json:"entries"`
}
