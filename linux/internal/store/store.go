package store

import (
	"database/sql"
	"fmt"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	_ "modernc.org/sqlite"
)

const maxPendingEntries = 25000

type pendingKey struct {
	minute int64
	appKey string
	host   string
}

type bytePair struct {
	in  int64
	out int64
}

type Store struct {
	mu       sync.Mutex
	db       *sql.DB
	path     string
	readOnly bool
	loc      *time.Location

	pending     map[pendingKey]bytePair
	pendingApps map[string]AppIdentity
	appIDCache  map[string]int64
	hostIDCache map[string]int64
	lastPrune   time.Time
}

type Options struct {
	Path     string
	ReadOnly bool
	Location *time.Location
}

func Open(opts Options) (*Store, error) {
	p := opts.Path
	if p == "" {
		p = DefaultDBPath
	}
	absPath, err := filepath.Abs(p)
	if err == nil {
		p = absPath
	}
	loc := opts.Location
	if loc == nil {
		loc = time.Local
	}

	s := &Store{
		path:        p,
		readOnly:    opts.ReadOnly,
		loc:         loc,
		pending:     make(map[pendingKey]bytePair),
		pendingApps: make(map[string]AppIdentity),
		appIDCache:  make(map[string]int64),
		hostIDCache: make(map[string]int64),
	}

	if err := s.openLocked(); err != nil {
		return nil, err
	}
	if !s.readOnly {
		_ = s.pruneLocked(time.Now())
	}
	return s, nil
}

func (s *Store) Path() string {
	return s.path
}

func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil
	}
	if !s.readOnly {
		_ = s.flushLocked(time.Now())
		_, _ = s.db.Exec("PRAGMA wal_checkpoint(TRUNCATE);")
	}
	err := s.db.Close()
	s.db = nil
	if !s.readOnly {
		s.ensurePermissions()
	}
	return err
}

func (s *Store) Add(deltas []HostDelta, at time.Time) {
	if s.readOnly || len(deltas) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	sec := at.Unix()
	minute := sec - ((sec%60)+60)%60
	for _, d := range deltas {
		if d.BytesIn <= 0 && d.BytesOut <= 0 {
			continue
		}
		host := strings.ToLower(strings.TrimSpace(d.Host))
		if host == "" {
			host = UnattributedHost
		}
		host = boundUTF8(host, MaxHostLength)
		key := pendingKey{minute: minute, appKey: d.Identity.Key, host: host}
		cur := s.pending[key]
		cur.in += d.BytesIn
		cur.out += d.BytesOut
		s.pending[key] = cur
		s.pendingApps[d.Identity.Key] = d.Identity
	}
	if len(s.pending) > maxPendingEntries {
		_ = s.flushLocked(at)
	}
}

func (s *Store) Flush(now time.Time) error {
	if s.readOnly {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.flushLocked(now)
}

func (s *Store) Prune(now time.Time) error {
	if s.readOnly {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pruneLocked(now)
}

func (s *Store) DatabaseSizeBytes() int64 {
	var total int64
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if info, err := os.Stat(s.path + suffix); err == nil {
			total += info.Size()
		}
	}
	return total
}

func (s *Store) MeasuringSince() (*time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.measuringSinceLocked()
}

func (s *Store) Report(query UsageQuery, now time.Time) (UsageReport, error) {
	if err := query.NormalizeAndValidate(now); err != nil {
		return UsageReport{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.readOnly {
		_ = s.flushLocked(now)
	}

	res := BestResolution(query.Since, now)
	lower := s.alignLower(query.Since, res)
	upper := int64(math.Ceil(float64(query.Until.UnixNano()) / 1e9))

	type rawRow struct {
		appKey   string
		appName  string
		bundleID string
		appPath  string
		kind     AppKind
		host     string
		bytesIn  int64
		bytesOut int64
		lastSeen int64
	}

	rows, err := s.db.Query(`
		SELECT a.app_key, a.display_name, a.bundle_id, a.path, a.kind,
		       h.host,
		       COALESCE(SUM(b.bytes_in), 0),
		       COALESCE(SUM(b.bytes_out), 0),
		       MAX(b.bucket_start)
		FROM usage_buckets b
		JOIN usage_apps a ON a.id = b.app_id
		JOIN usage_hosts h ON h.id = b.host_id
		WHERE b.resolution = ? AND b.bucket_start >= ? AND b.bucket_start < ?
		GROUP BY b.app_id, b.host_id;
	`, int64(res), lower, upper)
	if err != nil {
		return UsageReport{}, fmt.Errorf("query usage buckets: %w", err)
	}
	defer rows.Close()

	var raw []rawRow
	for rows.Next() {
		var r rawRow
		var bundleID, appPath sql.NullString
		var kindStr string
		if err := rows.Scan(
			&r.appKey, &r.appName, &bundleID, &appPath, &kindStr,
			&r.host, &r.bytesIn, &r.bytesOut, &r.lastSeen,
		); err != nil {
			return UsageReport{}, fmt.Errorf("scan usage bucket: %w", err)
		}
		r.bundleID = bundleID.String
		r.appPath = appPath.String
		r.kind = ParseAppKind(kindStr)
		raw = append(raw, r)
	}
	if err := rows.Err(); err != nil {
		return UsageReport{}, fmt.Errorf("iterate usage buckets: %w", err)
	}

	filtered := make([]rawRow, 0, len(raw))
	for _, r := range raw {
		if query.AppFilter != "" && !matchesApp(r.appName, r.appKey, r.bundleID, r.appPath, query.AppFilter) {
			continue
		}
		if query.HostFilter != "" && !matchesHost(r.host, query.HostFilter) {
			continue
		}
		filtered = append(filtered, r)
	}

	includeTunnelsInMain := query.IncludeTunnels || query.AppFilter != ""
	var mainRaw, excludedTunnels []rawRow
	if includeTunnelsInMain {
		mainRaw = filtered
	} else {
		for _, r := range filtered {
			if r.kind == AppKindTunnel {
				excludedTunnels = append(excludedTunnels, r)
			} else {
				mainRaw = append(mainRaw, r)
			}
		}
	}

	aggregate := func(items []rawRow, groupBy GroupBy) []UsageRow {
		switch groupBy {
		case GroupByApp:
			type acc struct {
				sample   rawRow
				bytesIn  int64
				bytesOut int64
				lastSeen int64
			}
			byApp := make(map[string]*acc)
			for _, r := range items {
				if cur, ok := byApp[r.appKey]; ok {
					cur.bytesIn += r.bytesIn
					cur.bytesOut += r.bytesOut
					if r.lastSeen > cur.lastSeen {
						cur.lastSeen = r.lastSeen
					}
				} else {
					byApp[r.appKey] = &acc{sample: r, bytesIn: r.bytesIn, bytesOut: r.bytesOut, lastSeen: r.lastSeen}
				}
			}
			out := make([]UsageRow, 0, len(byApp))
			for _, v := range byApp {
				ts := time.Unix(v.lastSeen, 0).UTC()
				out = append(out, UsageRow{
					AppKey:   v.sample.appKey,
					AppName:  v.sample.appName,
					BundleID: v.sample.bundleID,
					AppPath:  v.sample.appPath,
					Kind:     v.sample.kind,
					BytesIn:  v.bytesIn,
					BytesOut: v.bytesOut,
					LastSeen: &ts,
				})
			}
			return out

		case GroupByHost:
			type acc struct {
				bytesIn  int64
				bytesOut int64
				lastSeen int64
			}
			byHost := make(map[string]*acc)
			for _, r := range items {
				if cur, ok := byHost[r.host]; ok {
					cur.bytesIn += r.bytesIn
					cur.bytesOut += r.bytesOut
					if r.lastSeen > cur.lastSeen {
						cur.lastSeen = r.lastSeen
					}
				} else {
					byHost[r.host] = &acc{bytesIn: r.bytesIn, bytesOut: r.bytesOut, lastSeen: r.lastSeen}
				}
			}
			out := make([]UsageRow, 0, len(byHost))
			for host, v := range byHost {
				ts := time.Unix(v.lastSeen, 0).UTC()
				out = append(out, UsageRow{
					Host:     host,
					BytesIn:  v.bytesIn,
					BytesOut: v.bytesOut,
					LastSeen: &ts,
				})
			}
			return out

		default: // GroupByAppHost
			out := make([]UsageRow, 0, len(items))
			for _, r := range items {
				ts := time.Unix(r.lastSeen, 0).UTC()
				out = append(out, UsageRow{
					AppKey:   r.appKey,
					AppName:  r.appName,
					BundleID: r.bundleID,
					AppPath:  r.appPath,
					Kind:     r.kind,
					Host:     r.host,
					BytesIn:  r.bytesIn,
					BytesOut: r.bytesOut,
					LastSeen: &ts,
				})
			}
			return out
		}
	}

	sortMetric := func(r UsageRow) int64 {
		switch query.SortBy {
		case SortByOut:
			return r.BytesOut
		case SortByIn:
			return r.BytesIn
		default:
			return r.TotalBytes()
		}
	}

	allMain := aggregate(mainRaw, query.GroupBy)
	sort.Slice(allMain, func(i, j int) bool {
		lm := sortMetric(allMain[i])
		rm := sortMetric(allMain[j])
		if lm != rm {
			return lm > rm
		}
		if allMain[i].TotalBytes() != allMain[j].TotalBytes() {
			return allMain[i].TotalBytes() > allMain[j].TotalBytes()
		}
		lKey := allMain[i].AppName + "\x00" + allMain[i].Host
		rKey := allMain[j].AppName + "\x00" + allMain[j].Host
		return lKey < rKey
	})

	var totalIn, totalOut int64
	for _, r := range allMain {
		totalIn += r.BytesIn
		totalOut += r.BytesOut
	}

	topRows := allMain
	if len(topRows) > query.Top {
		topRows = topRows[:query.Top]
	}
	if topRows == nil {
		topRows = []UsageRow{}
	}

	tunnelSummary := aggregate(excludedTunnels, GroupByApp)
	sort.Slice(tunnelSummary, func(i, j int) bool {
		if tunnelSummary[i].TotalBytes() != tunnelSummary[j].TotalBytes() {
			return tunnelSummary[i].TotalBytes() > tunnelSummary[j].TotalBytes()
		}
		return tunnelSummary[i].AppName < tunnelSummary[j].AppName
	})
	if tunnelSummary == nil {
		tunnelSummary = []UsageRow{}
	}

	measuringSince, _ := s.measuringSinceLocked()

	return UsageReport{
		SchemaVersion:  SchemaVersion,
		GeneratedAt:    now.UTC(),
		Since:          query.Since.UTC(),
		Until:          query.Until.UTC(),
		Resolution:     res,
		GroupBy:        query.GroupBy,
		MeasuringSince: measuringSince,
		TotalBytesIn:   totalIn,
		TotalBytesOut:  totalOut,
		Rows:           topRows,
		TunnelRows:     tunnelSummary,
	}, nil
}

func matchesApp(appName, appKey, bundleID, appPath, filter string) bool {
	f := strings.ToLower(filter)
	if strings.Contains(strings.ToLower(appName), f) {
		return true
	}
	if strings.Contains(strings.ToLower(appKey), f) {
		return true
	}
	if bundleID != "" && strings.Contains(strings.ToLower(bundleID), f) {
		return true
	}
	if appPath != "" && strings.Contains(strings.ToLower(appPath), f) {
		return true
	}
	return false
}

func matchesHost(host, filter string) bool {
	h := strings.ToLower(host)
	f := strings.ToLower(filter)
	if strings.HasPrefix(f, "*.") {
		base := f[2:]
		return h == base || strings.HasSuffix(h, "."+base)
	}
	return h == f || strings.HasSuffix(h, "."+f) || strings.Contains(h, f)
}

func (s *Store) alignLower(since time.Time, res Resolution) int64 {
	switch res {
	case ResolutionMinute:
		sec := since.Unix()
		return sec - ((sec%60)+60)%60
	case ResolutionHour:
		t := since.In(s.loc)
		return time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), 0, 0, 0, s.loc).Unix()
	default:
		t := since.In(s.loc)
		return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, s.loc).Unix()
	}
}

func (s *Store) bucketStartHour(minute int64) int64 {
	t := time.Unix(minute, 0).In(s.loc)
	return time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), 0, 0, 0, s.loc).Unix()
}

func (s *Store) bucketStartDay(minute int64) int64 {
	t := time.Unix(minute, 0).In(s.loc)
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, s.loc).Unix()
}

func (s *Store) flushLocked(now time.Time) error {
	if s.lastPrune.IsZero() || now.Sub(s.lastPrune) > time.Hour {
		_ = s.pruneLocked(now)
	}
	if len(s.pending) == 0 {
		return nil
	}
	entries := s.pending
	apps := s.pendingApps
	s.pending = make(map[pendingKey]bytePair)
	s.pendingApps = make(map[string]AppIdentity)

	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("begin flush tx: %w", err)
	}
	rollback := func(cause error) error {
		_ = tx.Rollback()
		return cause
	}

	seenUnix := float64(now.UnixNano()) / 1e9
	for _, identity := range apps {
		if _, err := s.upsertAppTx(tx, identity, seenUnix); err != nil {
			return rollback(err)
		}
	}

	hours := make(map[int64]int64)
	days := make(map[int64]int64)
	var earliest int64 = math.MaxInt64

	for key, bp := range entries {
		if key.minute < earliest {
			earliest = key.minute
		}
		appID, err := s.resolveAppIDTx(tx, key.appKey, seenUnix)
		if err != nil {
			return rollback(err)
		}
		hostID, err := s.upsertHostTx(tx, key.host, seenUnix)
		if err != nil {
			return rollback(err)
		}
		hStart, ok := hours[key.minute]
		if !ok {
			hStart = s.bucketStartHour(key.minute)
			hours[key.minute] = hStart
		}
		dStart, ok := days[key.minute]
		if !ok {
			dStart = s.bucketStartDay(key.minute)
			days[key.minute] = dStart
		}
		if err := upsertBucketTx(tx, ResolutionMinute, key.minute, appID, hostID, bp); err != nil {
			return rollback(err)
		}
		if err := upsertBucketTx(tx, ResolutionHour, hStart, appID, hostID, bp); err != nil {
			return rollback(err)
		}
		if err := upsertBucketTx(tx, ResolutionDay, dStart, appID, hostID, bp); err != nil {
			return rollback(err)
		}
	}

	if earliest != math.MaxInt64 {
		if _, err := tx.Exec(
			`INSERT OR IGNORE INTO settings(key,value) VALUES('measuring_since',?);`,
			strconv.FormatInt(earliest, 10),
		); err != nil {
			return rollback(fmt.Errorf("set measuring_since: %w", err))
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit flush tx: %w", err)
	}

	_, _ = s.db.Exec("PRAGMA wal_checkpoint(PASSIVE);")
	s.ensurePermissions()
	return nil
}

func (s *Store) upsertAppTx(tx *sql.Tx, id AppIdentity, seen float64) (int64, error) {
	key := boundUTF8(id.Key, MaxPathLength)
	name := boundUTF8(id.DisplayName, MaxNameLength)
	var bundleVal any
	if id.BundleID != "" {
		bundleVal = boundUTF8(id.BundleID, MaxNameLength)
	}
	var pathVal any
	if id.Path != "" {
		pathVal = boundUTF8(id.Path, MaxPathLength)
	}
	kind := string(ParseAppKind(string(id.Kind)))

	if _, err := tx.Exec(`
		INSERT INTO usage_apps(app_key,display_name,bundle_id,path,kind,last_seen) VALUES(?,?,?,?,?,?)
		ON CONFLICT(app_key) DO UPDATE SET
			display_name=excluded.display_name,
			bundle_id=COALESCE(excluded.bundle_id, usage_apps.bundle_id),
			path=COALESCE(excluded.path, usage_apps.path),
			kind=excluded.kind,
			last_seen=MAX(usage_apps.last_seen, excluded.last_seen);
	`, key, name, bundleVal, pathVal, kind, seen); err != nil {
		return 0, fmt.Errorf("upsert app %q: %w", key, err)
	}
	if cached, ok := s.appIDCache[key]; ok {
		return cached, nil
	}
	var rowID int64
	if err := tx.QueryRow(`SELECT id FROM usage_apps WHERE app_key=?;`, key).Scan(&rowID); err != nil {
		return 0, fmt.Errorf("lookup app id %q: %w", key, err)
	}
	if len(s.appIDCache) > 4096 {
		s.appIDCache = make(map[string]int64)
	}
	s.appIDCache[key] = rowID
	return rowID, nil
}

func (s *Store) resolveAppIDTx(tx *sql.Tx, rawKey string, seen float64) (int64, error) {
	key := boundUTF8(rawKey, MaxPathLength)
	if cached, ok := s.appIDCache[key]; ok {
		return cached, nil
	}
	var rowID int64
	err := tx.QueryRow(`SELECT id FROM usage_apps WHERE app_key=?;`, key).Scan(&rowID)
	if err == nil {
		s.appIDCache[key] = rowID
		return rowID, nil
	}
	if err != sql.ErrNoRows {
		return 0, err
	}
	return s.upsertAppTx(tx, AppIdentity{
		Key:         key,
		DisplayName: key,
		Kind:        AppKindProcess,
	}, seen)
}

func (s *Store) upsertHostTx(tx *sql.Tx, rawHost string, seen float64) (int64, error) {
	host := boundUTF8(rawHost, MaxHostLength)
	if cached, ok := s.hostIDCache[host]; ok {
		if _, err := tx.Exec(`UPDATE usage_hosts SET last_seen=MAX(last_seen,?) WHERE id=?;`, seen, cached); err != nil {
			return 0, fmt.Errorf("update host last_seen: %w", err)
		}
		return cached, nil
	}
	if _, err := tx.Exec(`
		INSERT INTO usage_hosts(host,last_seen) VALUES(?,?)
		ON CONFLICT(host) DO UPDATE SET last_seen=MAX(usage_hosts.last_seen, excluded.last_seen);
	`, host, seen); err != nil {
		return 0, fmt.Errorf("upsert host %q: %w", host, err)
	}
	var rowID int64
	if err := tx.QueryRow(`SELECT id FROM usage_hosts WHERE host=?;`, host).Scan(&rowID); err != nil {
		return 0, fmt.Errorf("lookup host id %q: %w", host, err)
	}
	if len(s.hostIDCache) > 16384 {
		s.hostIDCache = make(map[string]int64)
	}
	s.hostIDCache[host] = rowID
	return rowID, nil
}

func upsertBucketTx(tx *sql.Tx, res Resolution, start, appID, hostID int64, bp bytePair) error {
	_, err := tx.Exec(`
		INSERT INTO usage_buckets(resolution,bucket_start,app_id,host_id,bytes_in,bytes_out)
		VALUES(?,?,?,?,?,?)
		ON CONFLICT(resolution,bucket_start,app_id,host_id) DO UPDATE SET
			bytes_in=bytes_in+excluded.bytes_in,
			bytes_out=bytes_out+excluded.bytes_out;
	`, int64(res), start, appID, hostID, bp.in, bp.out)
	if err != nil {
		return fmt.Errorf("upsert bucket: %w", err)
	}
	return nil
}

func (s *Store) pruneLocked(now time.Time) error {
	s.lastPrune = now
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	rollback := func(cause error) error {
		_ = tx.Rollback()
		return cause
	}
	for _, res := range []Resolution{ResolutionMinute, ResolutionHour, ResolutionDay} {
		cutoff := now.Add(-res.Retention()).Unix()
		if _, err := tx.Exec(`DELETE FROM usage_buckets WHERE resolution=? AND bucket_start < ?;`, int64(res), cutoff); err != nil {
			return rollback(err)
		}
	}
	orphanCutoff := float64(now.Add(-DayRetention).UnixNano()) / 1e9
	if _, err := tx.Exec(`
		DELETE FROM usage_hosts
		WHERE last_seen < ?
		  AND NOT EXISTS (SELECT 1 FROM usage_buckets b WHERE b.host_id = usage_hosts.id);
	`, orphanCutoff); err != nil {
		return rollback(err)
	}
	if _, err := tx.Exec(`
		DELETE FROM usage_apps
		WHERE last_seen < ?
		  AND NOT EXISTS (SELECT 1 FROM usage_buckets b WHERE b.app_id = usage_apps.id);
	`, orphanCutoff); err != nil {
		return rollback(err)
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.appIDCache = make(map[string]int64)
	s.hostIDCache = make(map[string]int64)
	_, _ = s.db.Exec("PRAGMA incremental_vacuum(200);")
	return nil
}

func (s *Store) measuringSinceLocked() (*time.Time, error) {
	var raw string
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key='measuring_since';`).Scan(&raw)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	sec, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return nil, nil
	}
	ts := time.Unix(sec, 0).UTC()
	return &ts, nil
}

func (s *Store) openLocked() error {
	if s.readOnly {
		if _, err := os.Stat(s.path); err != nil {
			return fmt.Errorf("usage database not found at %s: %w", s.path, err)
		}
		dsn := sqliteURI(s.path, "mode=ro&_pragma=busy_timeout(5000)&_pragma=query_only(ON)")
		db, err := sql.Open("sqlite", dsn)
		if err != nil {
			return fmt.Errorf("open sqlite read-only: %w", err)
		}
		db.SetMaxOpenConns(1)
		if err := db.Ping(); err != nil {
			_ = db.Close()
			// Fallback for WAL databases owned by root when non-root cannot mmap -shm read-write.
			immDSN := sqliteURI(s.path, "mode=ro&immutable=1&_pragma=query_only(ON)")
			db2, err2 := sql.Open("sqlite", immDSN)
			if err2 != nil {
				return fmt.Errorf("open sqlite read-only: %w", err)
			}
			db2.SetMaxOpenConns(1)
			if err2 := db2.Ping(); err2 != nil {
				_ = db2.Close()
				return fmt.Errorf("ping sqlite read-only: %w", err)
			}
			s.db = db2
			return nil
		}
		// Verify a trivial read succeeds (WAL -shm mmap happens on first query, not Ping).
		var one int
		if err := db.QueryRow("SELECT 1 FROM sqlite_master LIMIT 1;").Scan(&one); err != nil && err != sql.ErrNoRows {
			_ = db.Close()
			immDSN := sqliteURI(s.path, "mode=ro&immutable=1&_pragma=query_only(ON)")
			db2, err2 := sql.Open("sqlite", immDSN)
			if err2 != nil {
				return fmt.Errorf("open sqlite read-only fallback: %w", err)
			}
			db2.SetMaxOpenConns(1)
			s.db = db2
			return nil
		}
		s.db = db
		return nil
	}

	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create db dir %s: %w", dir, err)
	}
	_ = os.Chmod(dir, 0o755)

	dsn := sqliteURI(s.path, "mode=rwc&_pragma=busy_timeout(5000)")
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)

	pragmas := []string{
		"PRAGMA busy_timeout=5000;",
		"PRAGMA auto_vacuum=INCREMENTAL;",
		"PRAGMA journal_mode=WAL;",
		"PRAGMA synchronous=NORMAL;",
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return fmt.Errorf("exec %s: %w", p, err)
		}
	}

	schema := `
		CREATE TABLE IF NOT EXISTS usage_apps (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			app_key TEXT NOT NULL UNIQUE,
			display_name TEXT NOT NULL,
			bundle_id TEXT,
			path TEXT,
			kind TEXT NOT NULL,
			last_seen REAL NOT NULL
		);
		CREATE TABLE IF NOT EXISTS usage_hosts (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			host TEXT NOT NULL UNIQUE,
			last_seen REAL NOT NULL
		);
		CREATE TABLE IF NOT EXISTS usage_buckets (
			resolution INTEGER NOT NULL,
			bucket_start INTEGER NOT NULL,
			app_id INTEGER NOT NULL,
			host_id INTEGER NOT NULL,
			bytes_in INTEGER NOT NULL,
			bytes_out INTEGER NOT NULL,
			PRIMARY KEY(resolution, bucket_start, app_id, host_id)
		) WITHOUT ROWID;
		CREATE TABLE IF NOT EXISTS settings (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL
		);
	`
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return fmt.Errorf("init schema: %w", err)
	}
	s.db = db
	s.ensurePermissions()
	return nil
}

func (s *Store) ensurePermissions() {
	_ = os.Chmod(filepath.Dir(s.path), 0o755)
	for _, suffix := range []string{"", "-wal", "-shm"} {
		file := s.path + suffix
		if _, err := os.Stat(file); err == nil {
			_ = os.Chmod(file, 0o644)
		}
	}
}

func sqliteURI(path, query string) string {
	u := url.URL{
		Scheme:   "file",
		Path:     path,
		RawQuery: query,
	}
	return u.String()
}

func boundUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	var b strings.Builder
	b.Grow(maxBytes)
	for _, r := range s {
		n := utf8.RuneLen(r)
		if b.Len()+n > maxBytes {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}
