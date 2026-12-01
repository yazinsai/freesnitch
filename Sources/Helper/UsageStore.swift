import Foundation
import SQLite3
import Darwin

private let usageSQLiteTransient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

/// Compact, auto-pruned SQLite bandwidth store keyed by `(app, host)` across
/// minute (2d), hour (45d), and day (400d) buckets.
///
/// Written by the root helper (`0o644` file inside a `0o755` directory) so the
/// CLI can query either live through helper XPC or read-only without root.
final class UsageStore: @unchecked Sendable {
    static let defaultPath = AppConstants.usageDatabasePath

    private struct PendingKey: Hashable {
        let minute: Int64
        let appKey: String
        let host: String
    }

    private var db: OpaquePointer?
    private let queue = DispatchQueue(label: "io.isaaclins.freesnitch.usage-store")
    private let fileManager = FileManager.default
    private let calendar: Calendar
    private let readOnly: Bool
    let path: String

    private var pending: [PendingKey: (bytesIn: Int64, bytesOut: Int64)] = [:]
    private var pendingApps: [String: UsageAppIdentity] = [:]
    private var appIdCache: [String: Int64] = [:]
    private var hostIdCache: [String: Int64] = [:]
    private var lastPrune = Date.distantPast
    private static let maxPendingEntries = 25_000

    init(path: String = UsageStore.defaultPath, calendar: Calendar = .current, readOnly: Bool = false) throws {
        self.path = URL(fileURLWithPath: path).standardizedFileURL.path
        self.calendar = calendar
        self.readOnly = readOnly
        try queue.sync {
            try openLocked()
            if !readOnly {
                try? pruneLocked(now: Date())
            }
        }
    }

    deinit {
        if let db { sqlite3_close(db) }
    }

    /// Cheap and in-memory; flushed every 30s or before any query.
    func add(_ deltas: [UsageHostDelta], at date: Date) {
        guard !readOnly, !deltas.isEmpty else { return }
        queue.sync {
            let seconds = Int64(date.timeIntervalSince1970.rounded(.down))
            let minute = seconds - ((seconds % 60) + 60) % 60
            for delta in deltas where delta.bytesIn > 0 || delta.bytesOut > 0 {
                let host = Self.bounded(delta.host.isEmpty ? UsageLimits.unattributedHost : delta.host.lowercased(),
                                        UsageLimits.maxHostLength)
                let key = PendingKey(minute: minute, appKey: delta.identity.key, host: host)
                let current = pending[key] ?? (0, 0)
                pending[key] = (current.bytesIn &+ delta.bytesIn, current.bytesOut &+ delta.bytesOut)
                pendingApps[delta.identity.key] = delta.identity
            }
            if pending.count > Self.maxPendingEntries {
                do { try flushLocked(now: date) }
                catch { PSLog.error(PSLog.helper, "Usage flush failed: \(error.localizedDescription)") }
            }
        }
    }

    func flush(now: Date = Date()) throws {
        guard !readOnly else { return }
        try queue.sync { try flushLocked(now: now) }
    }

    func prune(now: Date = Date()) throws {
        guard !readOnly else { return }
        try queue.sync { try pruneLocked(now: now) }
    }

    func databaseSizeBytes() -> Int64 {
        var total: Int64 = 0
        for suffix in ["", "-wal", "-shm"] {
            if let attrs = try? fileManager.attributesOfItem(atPath: path + suffix),
               let size = attrs[.size] as? NSNumber {
                total += size.int64Value
            }
        }
        return total
    }

    func knownApps() throws -> [KnownAppRecord] {
        try queue.sync {
            if !readOnly { try? flushLocked(now: Date()) }
            var apps: [KnownAppRecord] = []
            try queryLocked("""
                SELECT app_key, display_name, bundle_id, path, kind
                FROM usage_apps
                ORDER BY last_seen DESC
                LIMIT 2000;
                """) { stmt in
                guard let key = self.columnText(stmt, index: 0),
                      let name = self.columnText(stmt, index: 1) else { return }
                let kind = self.columnText(stmt, index: 4).flatMap(UsageAppKind.init(rawValue:)) ?? .process
                apps.append(KnownAppRecord(
                    appKey: key,
                    displayName: name,
                    bundleId: self.columnText(stmt, index: 2),
                    path: self.columnText(stmt, index: 3),
                    kind: kind
                ))
            }
            return apps
        }
    }

    // MARK: - Querying

    func report(for query: UsageQuery, now: Date = Date()) throws -> UsageReport {
        try query.validate(now: now)
        return try queue.sync {
            if !readOnly {
                do { try flushLocked(now: now) }
                catch { PSLog.error(PSLog.helper, "Usage flush before query failed: \(error.localizedDescription)") }
            }

            let resolution = UsageResolution.best(for: query.since, now: now)
            let lower = alignLower(query.since, resolution: resolution)
            let upper = Int64(query.until.timeIntervalSince1970.rounded(.up))

            var rawRows: [RawBucketRow] = []
            try queryLocked("""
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
                """, bind: { stmt in
                try self.bindInt64(stmt, index: 1, value: resolution.rawValue)
                try self.bindInt64(stmt, index: 2, value: lower)
                try self.bindInt64(stmt, index: 3, value: upper)
            }) { stmt in
                guard let appKey = self.columnText(stmt, index: 0),
                      let appName = self.columnText(stmt, index: 1),
                      let host = self.columnText(stmt, index: 5) else { return }
                let kind = self.columnText(stmt, index: 4).flatMap(UsageAppKind.init(rawValue:)) ?? .process
                rawRows.append(RawBucketRow(
                    appKey: appKey,
                    appName: appName,
                    bundleId: self.columnText(stmt, index: 2),
                    appPath: self.columnText(stmt, index: 3),
                    kind: kind,
                    host: host,
                    bytesIn: sqlite3_column_int64(stmt, 6),
                    bytesOut: sqlite3_column_int64(stmt, 7),
                    lastSeen: sqlite3_column_int64(stmt, 8)
                ))
            }

            let filtered = rawRows.filter { row in
                if let appFilter = query.appFilter, !Self.matchesApp(row: row, filter: appFilter) {
                    return false
                }
                if let hostFilter = query.hostFilter, !Self.matchesHost(host: row.host, filter: hostFilter) {
                    return false
                }
                return true
            }

            // Exclude tunnels from primary totals unless explicitly requested or explicitly filtered by app name.
            let includeTunnelsInMain = query.includeTunnels || query.appFilter != nil
            let mainRaw = includeTunnelsInMain ? filtered : filtered.filter { $0.kind != .tunnel }
            let excludedTunnels = includeTunnelsInMain ? [] : filtered.filter { $0.kind == .tunnel }

            func aggregate(_ items: [RawBucketRow], groupBy: UsageGroupBy) -> [UsageRow] {
                switch groupBy {
                case .app:
                    var byApp: [String: (sample: RawBucketRow, bytesIn: Int64, bytesOut: Int64, lastSeen: Int64)] = [:]
                    for r in items {
                        if let cur = byApp[r.appKey] {
                            byApp[r.appKey] = (cur.sample, cur.bytesIn &+ r.bytesIn, cur.bytesOut &+ r.bytesOut, max(cur.lastSeen, r.lastSeen))
                        } else {
                            byApp[r.appKey] = (r, r.bytesIn, r.bytesOut, r.lastSeen)
                        }
                    }
                    return byApp.values.map { v in
                        UsageRow(
                            appKey: v.sample.appKey,
                            appName: v.sample.appName,
                            bundleId: v.sample.bundleId,
                            appPath: v.sample.appPath,
                            kind: v.sample.kind,
                            host: nil,
                            bytesIn: v.bytesIn,
                            bytesOut: v.bytesOut,
                            lastSeen: Date(timeIntervalSince1970: TimeInterval(v.lastSeen))
                        )
                    }

                case .host:
                    var byHost: [String: (bytesIn: Int64, bytesOut: Int64, lastSeen: Int64)] = [:]
                    for r in items {
                        if let cur = byHost[r.host] {
                            byHost[r.host] = (cur.bytesIn &+ r.bytesIn, cur.bytesOut &+ r.bytesOut, max(cur.lastSeen, r.lastSeen))
                        } else {
                            byHost[r.host] = (r.bytesIn, r.bytesOut, r.lastSeen)
                        }
                    }
                    return byHost.map { host, v in
                        UsageRow(
                            host: host,
                            bytesIn: v.bytesIn,
                            bytesOut: v.bytesOut,
                            lastSeen: Date(timeIntervalSince1970: TimeInterval(v.lastSeen))
                        )
                    }

                case .appHost:
                    return items.map { r in
                        UsageRow(
                            appKey: r.appKey,
                            appName: r.appName,
                            bundleId: r.bundleId,
                            appPath: r.appPath,
                            kind: r.kind,
                            host: r.host,
                            bytesIn: r.bytesIn,
                            bytesOut: r.bytesOut,
                            lastSeen: Date(timeIntervalSince1970: TimeInterval(r.lastSeen))
                        )
                    }
                }
            }

            func sortMetric(_ row: UsageRow) -> Int64 {
                switch query.sortBy {
                case .total: return row.totalBytes
                case .out: return row.bytesOut
                case .in: return row.bytesIn
                }
            }

            let allMainRows = aggregate(mainRaw, groupBy: query.groupBy)
                .sorted { lhs, rhs in
                    let lm = sortMetric(lhs)
                    let rm = sortMetric(rhs)
                    if lm != rm { return lm > rm }
                    if lhs.totalBytes != rhs.totalBytes { return lhs.totalBytes > rhs.totalBytes }
                    let lKey = (lhs.appName ?? "") + "\0" + (lhs.host ?? "")
                    let rKey = (rhs.appName ?? "") + "\0" + (rhs.host ?? "")
                    return lKey < rKey
                }

            let totalIn = allMainRows.reduce(Int64(0)) { $0 &+ $1.bytesIn }
            let totalOut = allMainRows.reduce(Int64(0)) { $0 &+ $1.bytesOut }
            let topRows = Array(allMainRows.prefix(query.top))

            let tunnelSummary = aggregate(excludedTunnels, groupBy: .app)
                .sorted { $0.totalBytes > $1.totalBytes }

            let measuringSince = (try? settingLocked("measuring_since"))
                .flatMap { $0.flatMap(Int64.init) }
                .map { Date(timeIntervalSince1970: TimeInterval($0)) }

            return UsageReport(
                generatedAt: now,
                since: query.since,
                until: query.until,
                resolution: resolution,
                groupBy: query.groupBy,
                measuringSince: measuringSince,
                totalBytesIn: totalIn,
                totalBytesOut: totalOut,
                rows: topRows,
                tunnelRows: tunnelSummary
            )
        }
    }

    private struct RawBucketRow {
        let appKey: String
        let appName: String
        let bundleId: String?
        let appPath: String?
        let kind: UsageAppKind
        let host: String
        let bytesIn: Int64
        let bytesOut: Int64
        let lastSeen: Int64
    }

    private static func matchesApp(row: RawBucketRow, filter: String) -> Bool {
        if row.appName.localizedCaseInsensitiveContains(filter) { return true }
        if row.appKey.localizedCaseInsensitiveContains(filter) { return true }
        if let bundleId = row.bundleId, bundleId.localizedCaseInsensitiveContains(filter) { return true }
        if let path = row.appPath, path.localizedCaseInsensitiveContains(filter) { return true }
        return false
    }

    private static func matchesHost(host: String, filter: String) -> Bool {
        let h = host.lowercased()
        let f = filter.lowercased()
        if f.hasPrefix("*.") {
            let base = String(f.dropFirst(2))
            return h == base || h.hasSuffix("." + base)
        }
        return h == f || h.hasSuffix("." + f) || h.contains(f)
    }

    private func alignLower(_ since: Date, resolution: UsageResolution) -> Int64 {
        switch resolution {
        case .minute:
            let s = Int64(since.timeIntervalSince1970.rounded(.down))
            return s - ((s % 60) + 60) % 60
        case .hour:
            return Int64((calendar.dateInterval(of: .hour, for: since)?.start ?? since).timeIntervalSince1970)
        case .day:
            return Int64((calendar.dateInterval(of: .day, for: since)?.start ?? since).timeIntervalSince1970)
        }
    }

    // MARK: - Writing & Pruning

    private func flushLocked(now: Date) throws {
        if now.timeIntervalSince(lastPrune) > 60 * 60 {
            do { try pruneLocked(now: now) }
            catch { PSLog.error(PSLog.helper, "Usage prune failed: \(error.localizedDescription)") }
        }
        guard !pending.isEmpty else { return }
        let entries = pending
        let apps = pendingApps
        pending = [:]
        pendingApps = [:]

        var hours: [Int64: Int64] = [:]
        var days: [Int64: Int64] = [:]
        func bucketStart(of minute: Int64, _ component: Calendar.Component, _ cache: inout [Int64: Int64]) -> Int64 {
            if let known = cache[minute] { return known }
            let date = Date(timeIntervalSince1970: TimeInterval(minute))
            let value = Int64((calendar.dateInterval(of: component, for: date)?.start ?? date).timeIntervalSince1970)
            cache[minute] = value
            return value
        }

        try execLocked("BEGIN IMMEDIATE;")
        do {
            for identity in apps.values {
                _ = try upsertAppLocked(identity, seen: now)
            }
            for (key, bytes) in entries {
                let appId = try resolveAppIdLocked(appKey: key.appKey, seen: now)
                let hostId = try upsertHostLocked(key.host, seen: now)
                try upsertBucketLocked(.minute, start: key.minute, appId: appId, hostId: hostId, bytes: bytes)
                try upsertBucketLocked(.hour, start: bucketStart(of: key.minute, .hour, &hours), appId: appId, hostId: hostId, bytes: bytes)
                try upsertBucketLocked(.day, start: bucketStart(of: key.minute, .day, &days), appId: appId, hostId: hostId, bytes: bytes)
            }
            if let earliest = entries.keys.map(\.minute).min() {
                try executeLocked("INSERT OR IGNORE INTO settings(key,value) VALUES('measuring_since',?);") { stmt in
                    try self.bindText(stmt, index: 1, value: String(earliest))
                }
            }
            try execLocked("COMMIT;")
        } catch {
            _ = try? execLocked("ROLLBACK;")
            throw error
        }
    }

    private func upsertAppLocked(_ identity: UsageAppIdentity, seen: Date) throws -> Int64 {
        let key = Self.bounded(identity.key, UsageLimits.maxPathLength)
        try executeLocked("""
            INSERT INTO usage_apps(app_key,display_name,bundle_id,path,kind,last_seen) VALUES(?,?,?,?,?,?)
            ON CONFLICT(app_key) DO UPDATE SET
                display_name=excluded.display_name,
                bundle_id=COALESCE(excluded.bundle_id, usage_apps.bundle_id),
                path=COALESCE(excluded.path, usage_apps.path),
                kind=excluded.kind,
                last_seen=MAX(usage_apps.last_seen, excluded.last_seen);
            """) { stmt in
            try self.bindText(stmt, index: 1, value: key)
            try self.bindText(stmt, index: 2, value: Self.bounded(identity.displayName, UsageLimits.maxNameLength))
            try self.bindOptionalText(stmt, index: 3, value: identity.bundleId.map { Self.bounded($0, UsageLimits.maxNameLength) })
            try self.bindOptionalText(stmt, index: 4, value: identity.path.map { Self.bounded($0, UsageLimits.maxPathLength) })
            try self.bindText(stmt, index: 5, value: identity.kind.rawValue)
            try self.bindDouble(stmt, index: 6, value: seen.timeIntervalSince1970)
        }
        if let cached = appIdCache[key] { return cached }
        let id = try lookupIdLocked(table: "usage_apps", column: "app_key", value: key)
        if appIdCache.count > 4096 { appIdCache.removeAll(keepingCapacity: true) }
        appIdCache[key] = id
        return id
    }

    private func resolveAppIdLocked(appKey rawKey: String, seen: Date) throws -> Int64 {
        let key = Self.bounded(rawKey, UsageLimits.maxPathLength)
        if let cached = appIdCache[key] { return cached }
        if let existing = try optionalIdLocked(table: "usage_apps", column: "app_key", value: key) {
            appIdCache[key] = existing
            return existing
        }
        return try upsertAppLocked(
            UsageAppIdentity(key: key, displayName: key, bundleId: nil, path: nil, kind: .process),
            seen: seen
        )
    }

    private func upsertHostLocked(_ rawHost: String, seen: Date) throws -> Int64 {
        let host = Self.bounded(rawHost, UsageLimits.maxHostLength)
        if let cached = hostIdCache[host] {
            try executeLocked("UPDATE usage_hosts SET last_seen=MAX(last_seen,?) WHERE id=?;") { stmt in
                try self.bindDouble(stmt, index: 1, value: seen.timeIntervalSince1970)
                try self.bindInt64(stmt, index: 2, value: cached)
            }
            return cached
        }
        try executeLocked("""
            INSERT INTO usage_hosts(host,last_seen) VALUES(?,?)
            ON CONFLICT(host) DO UPDATE SET last_seen=MAX(usage_hosts.last_seen, excluded.last_seen);
            """) { stmt in
            try self.bindText(stmt, index: 1, value: host)
            try self.bindDouble(stmt, index: 2, value: seen.timeIntervalSince1970)
        }
        let id = try lookupIdLocked(table: "usage_hosts", column: "host", value: host)
        if hostIdCache.count > 16_384 { hostIdCache.removeAll(keepingCapacity: true) }
        hostIdCache[host] = id
        return id
    }

    private func upsertBucketLocked(
        _ resolution: UsageResolution,
        start: Int64,
        appId: Int64,
        hostId: Int64,
        bytes: (bytesIn: Int64, bytesOut: Int64)
    ) throws {
        try executeLocked("""
            INSERT INTO usage_buckets(resolution,bucket_start,app_id,host_id,bytes_in,bytes_out)
            VALUES(?,?,?,?,?,?)
            ON CONFLICT(resolution,bucket_start,app_id,host_id) DO UPDATE SET
                bytes_in=bytes_in+excluded.bytes_in,
                bytes_out=bytes_out+excluded.bytes_out;
            """) { stmt in
            try self.bindInt64(stmt, index: 1, value: resolution.rawValue)
            try self.bindInt64(stmt, index: 2, value: start)
            try self.bindInt64(stmt, index: 3, value: appId)
            try self.bindInt64(stmt, index: 4, value: hostId)
            try self.bindInt64(stmt, index: 5, value: bytes.bytesIn)
            try self.bindInt64(stmt, index: 6, value: bytes.bytesOut)
        }
    }

    private func pruneLocked(now: Date) throws {
        lastPrune = now
        try execLocked("BEGIN IMMEDIATE;")
        do {
            for resolution in [UsageResolution.minute, .hour, .day] {
                let cutoff = Int64(now.addingTimeInterval(-resolution.retention).timeIntervalSince1970)
                try executeLocked("DELETE FROM usage_buckets WHERE resolution=? AND bucket_start < ?;") { stmt in
                    try self.bindInt64(stmt, index: 1, value: resolution.rawValue)
                    try self.bindInt64(stmt, index: 2, value: cutoff)
                }
            }
            let orphanCutoff = now.addingTimeInterval(-UsageLimits.dayRetention).timeIntervalSince1970
            try executeLocked("""
                DELETE FROM usage_hosts
                WHERE last_seen < ?
                  AND NOT EXISTS (SELECT 1 FROM usage_buckets b WHERE b.host_id = usage_hosts.id);
                """) { stmt in
                try self.bindDouble(stmt, index: 1, value: orphanCutoff)
            }
            try executeLocked("""
                DELETE FROM usage_apps
                WHERE last_seen < ?
                  AND NOT EXISTS (SELECT 1 FROM usage_buckets b WHERE b.app_id = usage_apps.id);
                """) { stmt in
                try self.bindDouble(stmt, index: 1, value: orphanCutoff)
            }
            try execLocked("COMMIT;")
            appIdCache.removeAll(keepingCapacity: true)
            hostIdCache.removeAll(keepingCapacity: true)
            _ = try? execLocked("PRAGMA incremental_vacuum(200);")
        } catch {
            _ = try? execLocked("ROLLBACK;")
            throw error
        }
    }

    // MARK: - Opening

    private func openLocked() throws {
        if readOnly {
            var handle: OpaquePointer?
            let rc = sqlite3_open_v2(path, &handle, SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX, nil)
            guard rc == SQLITE_OK, let handle else {
                let msg = handle.map { String(cString: sqlite3_errmsg($0)) } ?? "database open failed"
                if let handle { sqlite3_close(handle) }
                throw storeError("\(msg) (sqlite code \(rc))")
            }
            db = handle
            _ = try? execLocked("PRAGMA busy_timeout=5000;")
            return
        }

        let directory = (path as NSString).deletingLastPathComponent
        if !fileManager.fileExists(atPath: directory) {
            try fileManager.createDirectory(atPath: directory, withIntermediateDirectories: true,
                                            attributes: [.posixPermissions: 0o755])
        }
        _ = chmod(directory, 0o755)

        var handle: OpaquePointer?
        let flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX
        let rc = sqlite3_open_v2(path, &handle, flags, nil)
        guard rc == SQLITE_OK, let handle else {
            let msg = handle.map { String(cString: sqlite3_errmsg($0)) } ?? "database open failed"
            if let handle { sqlite3_close(handle) }
            throw storeError("\(msg) (sqlite code \(rc))")
        }
        db = handle
        do {
            try execLocked("PRAGMA busy_timeout=5000;")
            try execLocked("PRAGMA auto_vacuum=INCREMENTAL;")
            try execLocked("PRAGMA journal_mode=DELETE;")
            try execLocked("PRAGMA synchronous=NORMAL;")
            try execLocked("""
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
                """)
            for suffix in ["", "-wal", "-shm"] {
                let file = path + suffix
                if fileManager.fileExists(atPath: file) {
                    _ = chmod(file, 0o644)
                }
            }
        } catch {
            sqlite3_close(handle)
            db = nil
            throw error
        }
    }

    // MARK: - SQLite helpers

    private func optionalIdLocked(table: String, column: String, value: String) throws -> Int64? {
        var found: Int64?
        try queryLocked("SELECT id FROM \(table) WHERE \(column)=?;", bind: { stmt in
            try self.bindText(stmt, index: 1, value: value)
        }) { stmt in
            found = sqlite3_column_int64(stmt, 0)
        }
        return found
    }

    private func lookupIdLocked(table: String, column: String, value: String) throws -> Int64 {
        guard let id = try optionalIdLocked(table: table, column: column, value: value) else {
            throw storeError("missing row in \(table) for \(value)")
        }
        return id
    }

    private func settingLocked(_ key: String) throws -> String? {
        var value: String?
        try queryLocked("SELECT value FROM settings WHERE key=?;", bind: { stmt in
            try self.bindText(stmt, index: 1, value: key)
        }) { stmt in
            value = self.columnText(stmt, index: 0)
        }
        return value
    }

    private func executeLocked(_ sql: String, bind: ((OpaquePointer?) throws -> Void)? = nil) throws {
        var stmt: OpaquePointer?
        defer { if let stmt { sqlite3_finalize(stmt) } }
        try prepareLocked(sql, statement: &stmt)
        try bind?(stmt)
        guard sqlite3_step(stmt) == SQLITE_DONE else { throw storeError(sqliteMessage()) }
    }

    private func queryLocked(_ sql: String,
                             bind: ((OpaquePointer?) throws -> Void)? = nil,
                             row: (OpaquePointer?) throws -> Void) throws {
        var stmt: OpaquePointer?
        defer { if let stmt { sqlite3_finalize(stmt) } }
        try prepareLocked(sql, statement: &stmt)
        try bind?(stmt)
        while true {
            let rc = sqlite3_step(stmt)
            if rc == SQLITE_DONE { break }
            guard rc == SQLITE_ROW else { throw storeError(sqliteMessage()) }
            try row(stmt)
        }
    }

    private func prepareLocked(_ sql: String, statement: inout OpaquePointer?) throws {
        guard let db else { throw storeError("database is closed") }
        let rc = sqlite3_prepare_v2(db, sql, -1, &statement, nil)
        guard rc == SQLITE_OK else { throw storeError(sqliteMessage(code: rc)) }
    }

    private func execLocked(_ sql: String) throws {
        var err: UnsafeMutablePointer<CChar>?
        let rc = sqlite3_exec(db, sql, nil, nil, &err)
        guard rc == SQLITE_OK else {
            let msg = err.map { String(cString: $0) } ?? sqliteMessage(code: rc)
            sqlite3_free(err)
            throw storeError(msg)
        }
    }

    private func columnText(_ stmt: OpaquePointer?, index: Int32) -> String? {
        guard sqlite3_column_type(stmt, index) != SQLITE_NULL,
              let text = sqlite3_column_text(stmt, index) else { return nil }
        return String(cString: text)
    }

    private func bindText(_ stmt: OpaquePointer?, index: Int32, value: String) throws {
        guard sqlite3_bind_text(stmt, index, value, -1, usageSQLiteTransient) == SQLITE_OK else {
            throw storeError(sqliteMessage())
        }
    }

    private func bindOptionalText(_ stmt: OpaquePointer?, index: Int32, value: String?) throws {
        if let value { try bindText(stmt, index: index, value: value) }
        else { guard sqlite3_bind_null(stmt, index) == SQLITE_OK else { throw storeError(sqliteMessage()) } }
    }

    private func bindDouble(_ stmt: OpaquePointer?, index: Int32, value: Double) throws {
        guard sqlite3_bind_double(stmt, index, value) == SQLITE_OK else { throw storeError(sqliteMessage()) }
    }

    private func bindInt64(_ stmt: OpaquePointer?, index: Int32, value: Int64) throws {
        guard sqlite3_bind_int64(stmt, index, value) == SQLITE_OK else { throw storeError(sqliteMessage()) }
    }

    private func sqliteMessage(code: Int32? = nil) -> String {
        if let db { return String(cString: sqlite3_errmsg(db)) }
        return "sqlite error\(code.map { " (code \($0))" } ?? "")"
    }

    private func storeError(_ message: String) -> NSError {
        NSError(domain: "UsageStore", code: 1, userInfo: [NSLocalizedDescriptionKey: message])
    }

    private static func bounded(_ value: String, _ maximum: Int) -> String {
        guard value.utf8.count > maximum else { return value }
        var result = ""
        for ch in value {
            guard result.utf8.count + String(ch).utf8.count <= maximum else { break }
            result.append(ch)
        }
        return result
    }
}
