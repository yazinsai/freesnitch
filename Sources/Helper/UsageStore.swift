import Foundation
import SQLite3
import Darwin

private let usageSQLiteTransient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

/// Root-owned data usage history: bytes per app per time bucket.
///
/// It sits beside the Insights database in the same private directory, under
/// the same ownership and mode rules, so the uninstall that removes that
/// directory removes this too. It is a file of its own so that deleting one
/// history never deletes the other.
///
/// Every byte is written three times, into minute, hour and local-day
/// buckets, and each resolution is kept only as long as a chart needs it.
/// Deltas arrive every five seconds and are added up in memory, then written
/// in one transaction every half minute or just before a query reads.
final class UsageStore: @unchecked Sendable {
    static let defaultPath = "/Library/Application Support/FreeSnitch/Insights/usage.sqlite"

    private enum Resolution: Int64 {
        case minute = 60
        case hour = 3600
        case day = 86400

        var retention: TimeInterval {
            switch self {
            case .minute: return UsageLimits.minuteRetention
            case .hour: return UsageLimits.hourRetention
            case .day: return UsageLimits.dayRetention
            }
        }
    }

    private struct PendingKey: Hashable {
        let minute: Int64
        let appKey: String
    }

    private var db: OpaquePointer?
    private let queue = DispatchQueue(label: "io.isaaclins.freesnitch.usage-store")
    private let fileManager = FileManager.default
    private let expectedUID: uid_t
    /// Local days and hours are the user's. Injectable for the harness.
    private let calendar: Calendar
    let path: String

    private var pending: [PendingKey: (bytesIn: Int64, bytesOut: Int64)] = [:]
    private var pendingApps: [String: UsageAppIdentity] = [:]
    private var recording = true
    private var lastPrune = Date.distantPast
    private static let maxPendingEntries = 20_000

    init(path: String = UsageStore.defaultPath, expectedUID: uid_t = 0, calendar: Calendar = .current) throws {
        self.path = URL(fileURLWithPath: path).standardizedFileURL.path
        self.expectedUID = expectedUID
        self.calendar = calendar
        try queue.sync {
            try openLocked()
            recording = (try? settingLocked("recording_enabled")) != "0"
        }
    }

    deinit {
        if let db { sqlite3_close(db) }
    }

    var recordingEnabled: Bool { queue.sync { recording } }

    func setRecordingEnabled(_ enabled: Bool) throws {
        try queue.sync {
            if !enabled { try flushLocked(now: Date()) }
            try executeLocked("INSERT OR REPLACE INTO settings(key,value) VALUES('recording_enabled',?);") { statement in
                try self.bindText(statement, index: 1, value: enabled ? "1" : "0")
            }
            recording = enabled
        }
    }

    /// Cheap and in memory. Called from the meter every five seconds.
    func add(_ deltas: [UsageDelta], at date: Date) {
        guard !deltas.isEmpty else { return }
        queue.sync {
            guard recording else { return }
            let seconds = Int64(date.timeIntervalSince1970.rounded(.down))
            let minute = seconds - ((seconds % 60) + 60) % 60
            for delta in deltas where delta.bytesIn > 0 || delta.bytesOut > 0 {
                let key = PendingKey(minute: minute, appKey: delta.identity.key)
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
        try queue.sync { try flushLocked(now: now) }
    }

    func prune(now: Date = Date()) throws {
        try queue.sync { try pruneLocked(now: now) }
    }

    /// Closes first so SQLite lets go of the WAL and SHM, removes all three
    /// files and opens a clean store. Recording keeps its setting.
    func purge() throws {
        try queue.sync {
            pending = [:]
            pendingApps = [:]
            let keepRecording = recording
            if let current = db {
                let result = sqlite3_close(current)
                guard result == SQLITE_OK else { throw storeError("database close failed: \(result)") }
                db = nil
            }
            for suffix in ["", "-wal", "-shm"] {
                let file = path + suffix
                var info = stat()
                if lstat(file, &info) == 0 {
                    guard (info.st_mode & S_IFMT) == S_IFREG,
                          info.st_uid == expectedUID,
                          (info.st_mode & 0o7777) == 0o600 else {
                        throw storeError("refusing insecure purge path: \(file)")
                    }
                    try fileManager.removeItem(atPath: file)
                } else if errno != ENOENT {
                    throw storeError("cannot inspect purge path: \(file)")
                }
            }
            try openLocked()
            if !keepRecording {
                try executeLocked("INSERT OR REPLACE INTO settings(key,value) VALUES('recording_enabled','0');")
            }
            recording = keepRecording
        }
    }

    // MARK: Writing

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
        // A minute that ends inside an hour or a day ends inside the same one
        // for every app, so each is worked out once per flush.
        var hours: [Int64: Int64] = [:]
        var days: [Int64: Int64] = [:]
        func start(of minute: Int64, _ component: Calendar.Component, _ cache: inout [Int64: Int64]) -> Int64 {
            if let known = cache[minute] { return known }
            let date = Date(timeIntervalSince1970: TimeInterval(minute))
            let value = Int64((calendar.dateInterval(of: component, for: date)?.start ?? date).timeIntervalSince1970)
            cache[minute] = value
            return value
        }

        try executeLocked("BEGIN IMMEDIATE;")
        do {
            for identity in apps.values { try upsertAppLocked(identity, seen: now) }
            for (key, bytes) in entries {
                try upsertBucketLocked(.minute, start: key.minute, app: key.appKey, bytes: bytes)
                try upsertBucketLocked(.hour, start: start(of: key.minute, .hour, &hours), app: key.appKey, bytes: bytes)
                try upsertBucketLocked(.day, start: start(of: key.minute, .day, &days), app: key.appKey, bytes: bytes)
            }
            if let earliest = entries.keys.map(\.minute).min() {
                try executeLocked("INSERT OR IGNORE INTO settings(key,value) VALUES('measuring_since',?);") { statement in
                    try self.bindText(statement, index: 1, value: String(earliest))
                }
            }
            try executeLocked("COMMIT;")
            try verifyDatabaseFilesLocked()
        } catch {
            _ = try? executeLocked("ROLLBACK;")
            throw error
        }
    }

    private func upsertAppLocked(_ identity: UsageAppIdentity, seen: Date) throws {
        try executeLocked("""
            INSERT INTO usage_apps(app_key,display_name,bundle_id,path,kind,last_seen) VALUES(?,?,?,?,?,?)
            ON CONFLICT(app_key) DO UPDATE SET
                display_name=excluded.display_name,
                bundle_id=excluded.bundle_id,
                path=excluded.path,
                kind=excluded.kind,
                last_seen=MAX(usage_apps.last_seen, excluded.last_seen);
            """) { statement in
                try self.bindText(statement, index: 1, value: Self.bounded(identity.key, UsageLimits.maxPathLength))
                try self.bindText(statement, index: 2, value: Self.bounded(identity.displayName, UsageLimits.maxNameLength))
                try self.bindOptionalText(statement, index: 3, value: identity.bundleId.map { Self.bounded($0, UsageLimits.maxNameLength) })
                try self.bindOptionalText(statement, index: 4, value: identity.path.map { Self.bounded($0, UsageLimits.maxPathLength) })
                try self.bindText(statement, index: 5, value: identity.kind.rawValue)
                try self.bindDouble(statement, index: 6, value: seen.timeIntervalSince1970)
            }
    }

    private func upsertBucketLocked(_ resolution: Resolution, start: Int64, app: String,
                                    bytes: (bytesIn: Int64, bytesOut: Int64)) throws {
        try executeLocked("""
            INSERT INTO usage_buckets(resolution,bucket_start,app_key,bytes_in,bytes_out) VALUES(?,?,?,?,?)
            ON CONFLICT(resolution,bucket_start,app_key) DO UPDATE SET
                bytes_in=bytes_in+excluded.bytes_in,
                bytes_out=bytes_out+excluded.bytes_out;
            """) { statement in
                try self.bindInt64(statement, index: 1, value: resolution.rawValue)
                try self.bindInt64(statement, index: 2, value: start)
                try self.bindText(statement, index: 3, value: Self.bounded(app, UsageLimits.maxPathLength))
                try self.bindInt64(statement, index: 4, value: bytes.bytesIn)
                try self.bindInt64(statement, index: 5, value: bytes.bytesOut)
            }
    }

    private func pruneLocked(now: Date) throws {
        lastPrune = now
        try executeLocked("BEGIN IMMEDIATE;")
        do {
            for resolution in [Resolution.minute, .hour, .day] {
                try executeLocked("DELETE FROM usage_buckets WHERE resolution=? AND bucket_start < ?;") { statement in
                    try self.bindInt64(statement, index: 1, value: resolution.rawValue)
                    try self.bindInt64(statement, index: 2,
                                       value: Int64(now.addingTimeInterval(-resolution.retention).timeIntervalSince1970))
                }
            }
            try executeLocked("DELETE FROM usage_apps WHERE last_seen < ?;") { statement in
                try self.bindDouble(statement, index: 1,
                                    value: now.addingTimeInterval(-UsageLimits.dayRetention).timeIntervalSince1970)
            }
            try executeLocked("COMMIT;")
            try verifyDatabaseFilesLocked()
        } catch {
            _ = try? executeLocked("ROLLBACK;")
            throw error
        }
    }

    private static func bounded(_ value: String, _ maximum: Int) -> String {
        guard value.utf8.count > maximum else { return value }
        var result = ""
        for character in value {
            guard result.utf8.count + String(character).utf8.count <= maximum else { break }
            result.append(character)
        }
        return result
    }

    // MARK: Reading

    /// Totals per app for the range, ranked, and the per-bucket points that
    /// draw the chart. Buckets are included when they start inside
    /// `since..<until`; callers align the range to the bucket.
    func report(for query: UsageQuery, now: Date = Date()) throws -> UsageReport {
        try query.validate(now: now)
        return try queue.sync {
            // What happened in the last half minute is on screen too.
            do { try flushLocked(now: now) }
            catch { PSLog.error(PSLog.helper, "Usage flush before a query failed: \(error.localizedDescription)") }

            let resolution: Resolution
            switch query.bucket {
            case .minute: resolution = .minute
            case .hour: resolution = .hour
            case .day, .month: resolution = .day
            }
            let lower = Int64(query.since.timeIntervalSince1970.rounded(.up))
            let upper = Int64(query.until.timeIntervalSince1970.rounded(.up))

            var ranked: [UsageAppTotal] = []
            try queryLocked("""
                SELECT b.app_key, COALESCE(SUM(b.bytes_in),0), COALESCE(SUM(b.bytes_out),0), MAX(b.bucket_start),
                       a.display_name, a.bundle_id, a.path, a.kind
                FROM usage_buckets b LEFT JOIN usage_apps a ON a.app_key = b.app_key
                WHERE b.resolution = ? AND b.bucket_start >= ? AND b.bucket_start < ?
                GROUP BY b.app_key
                ORDER BY SUM(b.bytes_in) + SUM(b.bytes_out) DESC, b.app_key ASC;
                """, bind: { statement in
                    try self.bindInt64(statement, index: 1, value: resolution.rawValue)
                    try self.bindInt64(statement, index: 2, value: lower)
                    try self.bindInt64(statement, index: 3, value: upper)
                }) { statement in
                    guard let key = self.columnText(statement, index: 0), !key.isEmpty else { return }
                    let kind = self.columnText(statement, index: 7).flatMap(UsageAppKind.init(rawValue:))
                        ?? (key.hasPrefix("tunnel:") ? .tunnel : key.hasPrefix("process:") || key.hasPrefix("/") ? .process : .app)
                    ranked.append(UsageAppTotal(
                        appKey: key,
                        displayName: self.columnText(statement, index: 4) ?? Self.fallbackName(for: key),
                        bundleId: self.columnText(statement, index: 5),
                        path: self.columnText(statement, index: 6),
                        kind: kind,
                        bytesIn: sqlite3_column_int64(statement, 1),
                        bytesOut: sqlite3_column_int64(statement, 2),
                        lastSeen: Date(timeIntervalSince1970: TimeInterval(sqlite3_column_int64(statement, 3)))))
                }

            let listed = Array(ranked.prefix(UsageLimits.maxListedApps))
            let folded = ranked.dropFirst(UsageLimits.maxListedApps).filter { $0.kind != .tunnel }
            let other: UsageAppTotal? = folded.isEmpty ? nil : UsageAppTotal(
                appKey: "other", displayName: "Other apps", bundleId: nil, path: nil, kind: .process,
                bytesIn: folded.reduce(0) { $0 &+ $1.bytesIn },
                bytesOut: folded.reduce(0) { $0 &+ $1.bytesOut },
                lastSeen: folded.compactMap(\.lastSeen).max())
            var index: [String: Int] = [:]
            for (position, app) in listed.enumerated() { index[app.appKey] = position }
            let tunnels = Set(ranked.filter { $0.kind == .tunnel }.map(\.appKey))

            struct PointKey: Hashable { let start: Int64; let app: Int }
            var sums: [PointKey: (Int64, Int64)] = [:]
            var monthStarts: [Int64: Int64] = [:]
            try queryLocked("""
                SELECT bucket_start, app_key, bytes_in, bytes_out FROM usage_buckets
                WHERE resolution = ? AND bucket_start >= ? AND bucket_start < ?;
                """, bind: { statement in
                    try self.bindInt64(statement, index: 1, value: resolution.rawValue)
                    try self.bindInt64(statement, index: 2, value: lower)
                    try self.bindInt64(statement, index: 3, value: upper)
                }) { statement in
                    guard let key = self.columnText(statement, index: 1) else { return }
                    var start = sqlite3_column_int64(statement, 0)
                    if query.bucket == .month {
                        if let known = monthStarts[start] {
                            start = known
                        } else {
                            let date = Date(timeIntervalSince1970: TimeInterval(start))
                            let month = Int64((self.calendar.dateInterval(of: .month, for: date)?.start ?? date).timeIntervalSince1970)
                            monthStarts[start] = month
                            start = month
                        }
                    }
                    // Tunnels are listed beside the totals but never drawn:
                    // their bytes are already in the apps that used them.
                    guard !tunnels.contains(key) else { return }
                    let app = index[key] ?? UsagePoint.otherIndex
                    let pointKey = PointKey(start: start, app: app)
                    let current = sums[pointKey] ?? (0, 0)
                    sums[pointKey] = (current.0 &+ sqlite3_column_int64(statement, 2),
                                      current.1 &+ sqlite3_column_int64(statement, 3))
                }

            // Too many points for one report: the smallest apps keep their
            // totals in the list but draw as part of "other".
            var seriesLimit = listed.count
            while sums.count > UsageLimits.maxPoints, seriesLimit > 8 {
                seriesLimit = max(8, seriesLimit / 2)
                var refolded: [PointKey: (Int64, Int64)] = [:]
                for (key, value) in sums {
                    let target = key.app >= seriesLimit && listed[key.app].kind != .tunnel
                        ? PointKey(start: key.start, app: UsagePoint.otherIndex) : key
                    let current = refolded[target] ?? (0, 0)
                    refolded[target] = (current.0 &+ value.0, current.1 &+ value.1)
                }
                sums = refolded
            }
            let points = sums
                .map { UsagePoint(bucketStart: Date(timeIntervalSince1970: TimeInterval($0.key.start)),
                                  app: $0.key.app, bytesIn: $0.value.0, bytesOut: $0.value.1) }
                .sorted { ($0.bucketStart, $0.app) < ($1.bucketStart, $1.app) }
                .prefix(UsageLimits.maxPoints)

            let since = (try? settingLocked("measuring_since")).flatMap { $0.flatMap(Int64.init) }
            return UsageReport(generatedAt: now,
                               rangeStart: query.since,
                               rangeEnd: query.until,
                               bucket: query.bucket,
                               recordingEnabled: recording,
                               measuringSince: since.map { Date(timeIntervalSince1970: TimeInterval($0)) },
                               apps: listed,
                               other: other,
                               otherAppCount: folded.count,
                               points: Array(points))
        }
    }

    private static func fallbackName(for key: String) -> String {
        if key.hasPrefix("process:") { return String(key.dropFirst("process:".count)) }
        if key.hasPrefix("tunnel:") { return String(key.dropFirst("tunnel:".count)) }
        if key.hasPrefix("/") { return (((key as NSString).lastPathComponent) as NSString).deletingPathExtension }
        return key
    }

    // MARK: Opening

    private func openLocked() throws {
        let directory = (path as NSString).deletingLastPathComponent
        let sharedParent = (directory as NSString).deletingLastPathComponent
        try secureSharedParent(sharedParent)
        try secureDirectory(directory)
        let existingFiles = try inspectExistingDatabaseFiles()

        var handle: OpaquePointer?
        let flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX
        let openResult = sqlite3_open_v2(path, &handle, flags, nil)
        guard openResult == SQLITE_OK, let handle else {
            let message = handle.map { String(cString: sqlite3_errmsg($0)) } ?? "database open failed"
            if let handle { sqlite3_close(handle) }
            throw storeError("\(message) (sqlite code \(openResult))")
        }
        db = handle
        do {
            if !existingFiles.contains(path) { try secureNewPath(path, mode: 0o600) }
            try execLocked("PRAGMA journal_mode=WAL;")
            try execLocked("PRAGMA synchronous=NORMAL;")
            try execLocked("""
                CREATE TABLE IF NOT EXISTS usage_buckets (
                    resolution INTEGER NOT NULL,
                    bucket_start INTEGER NOT NULL,
                    app_key TEXT NOT NULL,
                    bytes_in INTEGER NOT NULL,
                    bytes_out INTEGER NOT NULL,
                    PRIMARY KEY(resolution, bucket_start, app_key)
                ) WITHOUT ROWID;
                CREATE TABLE IF NOT EXISTS usage_apps (
                    app_key TEXT PRIMARY KEY,
                    display_name TEXT NOT NULL,
                    bundle_id TEXT,
                    path TEXT,
                    kind TEXT NOT NULL,
                    last_seen REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                INSERT OR IGNORE INTO settings(key,value) VALUES('recording_enabled','1');
                """)
            try verifyDatabaseFilesLocked()
        } catch {
            sqlite3_close(handle)
            db = nil
            throw error
        }
    }

    // The same rules the Insights store applies to the same directory.

    private func secureSharedParent(_ directory: String) throws {
        var info = stat()
        guard lstat(directory, &info) == 0 else {
            throw storeError("shared support directory is missing: \(directory)")
        }
        guard (info.st_mode & S_IFMT) == S_IFDIR,
              info.st_uid == expectedUID,
              (info.st_mode & 0o022) == 0 else {
            throw storeError("insecure shared support directory: \(directory)")
        }
    }

    private func secureDirectory(_ directory: String) throws {
        var info = stat()
        if lstat(directory, &info) == 0 {
            try verifyPath(directory, info: info, kind: S_IFDIR, mode: 0o700)
            return
        }
        guard errno == ENOENT else { throw storeError("cannot inspect the usage directory") }
        try fileManager.createDirectory(atPath: directory, withIntermediateDirectories: false,
                                        attributes: [.posixPermissions: 0o700])
        try secureNewPath(directory, mode: 0o700, kind: S_IFDIR)
    }

    private func inspectExistingDatabaseFiles() throws -> Set<String> {
        var existing = Set<String>()
        for suffix in ["", "-wal", "-shm"] {
            let file = path + suffix
            var info = stat()
            if lstat(file, &info) == 0 {
                try verifyPath(file, info: info, kind: S_IFREG, mode: 0o600)
                existing.insert(file)
            } else if errno != ENOENT {
                throw storeError("cannot inspect store file: \(file)")
            }
        }
        return existing
    }

    private func secureNewPath(_ file: String, mode: Int16, kind: mode_t? = nil) throws {
        guard chown(file, expectedUID, gid_t.max) == 0 else { throw storeError("cannot set owner: \(file)") }
        guard chmod(file, mode_t(mode)) == 0 else { throw storeError("cannot set mode: \(file)") }
        var info = stat()
        guard lstat(file, &info) == 0 else { throw storeError("cannot verify path: \(file)") }
        try verifyPath(file, info: info, kind: kind ?? S_IFREG, mode: mode)
    }

    private func verifyPath(_ file: String, info: stat, kind: mode_t, mode: Int16) throws {
        guard (info.st_mode & S_IFMT) == kind,
              info.st_uid == expectedUID,
              (info.st_mode & 0o7777) == mode_t(mode) else {
            throw storeError("insecure owner, type, or mode: \(file)")
        }
    }

    /// SQLite gives the WAL and SHM the main file's mode. Each write checks
    /// that all three are still private, as the Insights store does.
    private func verifyDatabaseFilesLocked() throws {
        for suffix in ["", "-wal", "-shm"] {
            let file = path + suffix
            var info = stat()
            if lstat(file, &info) == 0 {
                try verifyPath(file, info: info, kind: S_IFREG, mode: 0o600)
            } else if errno != ENOENT {
                throw storeError("cannot inspect database companion: \(file)")
            }
        }
    }

    // MARK: SQLite

    private func settingLocked(_ key: String) throws -> String? {
        var value: String?
        try queryLocked("SELECT value FROM settings WHERE key=?;", bind: { statement in
            try self.bindText(statement, index: 1, value: key)
        }) { statement in
            value = self.columnText(statement, index: 0)
        }
        return value
    }

    private func executeLocked(_ sql: String, bind: ((OpaquePointer?) throws -> Void)? = nil) throws {
        var statement: OpaquePointer?
        defer { if let statement { sqlite3_finalize(statement) } }
        try prepareLocked(sql, statement: &statement)
        try bind?(statement)
        guard sqlite3_step(statement) == SQLITE_DONE else { throw storeError(sqliteMessage()) }
    }

    private func queryLocked(_ sql: String,
                             bind: ((OpaquePointer?) throws -> Void)? = nil,
                             row: (OpaquePointer?) throws -> Void) throws {
        var statement: OpaquePointer?
        defer { if let statement { sqlite3_finalize(statement) } }
        try prepareLocked(sql, statement: &statement)
        try bind?(statement)
        while true {
            let result = sqlite3_step(statement)
            if result == SQLITE_DONE { break }
            guard result == SQLITE_ROW else { throw storeError(sqliteMessage()) }
            try row(statement)
        }
    }

    private func prepareLocked(_ sql: String, statement: inout OpaquePointer?) throws {
        guard let db else { throw storeError("database is closed") }
        let result = sqlite3_prepare_v2(db, sql, -1, &statement, nil)
        guard result == SQLITE_OK else { throw storeError(sqliteMessage(code: result)) }
    }

    private func execLocked(_ sql: String) throws {
        var error: UnsafeMutablePointer<CChar>?
        let result = sqlite3_exec(db, sql, nil, nil, &error)
        guard result == SQLITE_OK else {
            let message = error.map { String(cString: $0) } ?? sqliteMessage(code: result)
            sqlite3_free(error)
            throw storeError(message)
        }
    }

    private func columnText(_ statement: OpaquePointer?, index: Int32) -> String? {
        guard sqlite3_column_type(statement, index) != SQLITE_NULL,
              let text = sqlite3_column_text(statement, index) else { return nil }
        return String(cString: text)
    }

    private func bindText(_ statement: OpaquePointer?, index: Int32, value: String) throws {
        guard sqlite3_bind_text(statement, index, value, -1, usageSQLiteTransient) == SQLITE_OK else {
            throw storeError(sqliteMessage())
        }
    }

    private func bindOptionalText(_ statement: OpaquePointer?, index: Int32, value: String?) throws {
        if let value { try bindText(statement, index: index, value: value) }
        else { guard sqlite3_bind_null(statement, index) == SQLITE_OK else { throw storeError(sqliteMessage()) } }
    }

    private func bindDouble(_ statement: OpaquePointer?, index: Int32, value: Double) throws {
        guard sqlite3_bind_double(statement, index, value) == SQLITE_OK else { throw storeError(sqliteMessage()) }
    }

    private func bindInt64(_ statement: OpaquePointer?, index: Int32, value: Int64) throws {
        guard sqlite3_bind_int64(statement, index, value) == SQLITE_OK else { throw storeError(sqliteMessage()) }
    }

    private func sqliteMessage(code: Int32? = nil) -> String {
        if let db { return String(cString: sqlite3_errmsg(db)) }
        return "sqlite error\(code.map { " (code \($0))" } ?? "")"
    }

    private func storeError(_ message: String) -> NSError {
        NSError(domain: "UsageStore", code: 1, userInfo: [NSLocalizedDescriptionKey: message])
    }
}
