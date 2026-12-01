import Foundation
import SQLite3

private let SQLITE_TRANSIENT = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

/// Compact SQLite store for firewall rules and monotonic policy epoch/generation.
/// Holds only rules and tiny key-value settings — never connection logs.
public final class RuleStore: @unchecked Sendable {
    public struct PolicyState: Sendable {
        public let mode: AppMode
        public let rules: [Rule]
        public let generation: UInt64
        public let epoch: UInt64

        public init(mode: AppMode, rules: [Rule], generation: UInt64, epoch: UInt64 = PolicyEpoch.unknown) {
            self.mode = mode
            self.rules = rules
            self.generation = generation
            self.epoch = epoch
        }
    }

    public struct PolicySession: Sendable {
        public let epoch: UInt64
        public let generation: UInt64
        public let persisted: Bool

        public init(epoch: UInt64, generation: UInt64, persisted: Bool) {
            self.epoch = epoch
            self.generation = generation
            self.persisted = persisted
        }
    }

    public enum PolicyStoreError: Error, LocalizedError {
        case generationExhausted
        case sqlite(String)

        public var errorDescription: String? {
            switch self {
            case .generationExhausted: return "policy generation counter exhausted"
            case .sqlite(let message): return message
            }
        }
    }

    public static let policyGenerationSettingKey = "policy_generation"
    public static let policyEpochSettingKey = "policy_epoch"

    private var sessionEpoch: UInt64 = PolicyEpoch.unknown
    private var db: OpaquePointer?
    private let queue = DispatchQueue(label: "io.isaaclins.freesnitch.rulestore")
    public let path: String

    public init(path: String) throws {
        self.path = path
        let dir = (path as NSString).deletingLastPathComponent
        try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        if sqlite3_open_v2(path, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX, nil) != SQLITE_OK {
            let msg = db.map { String(cString: sqlite3_errmsg($0)) } ?? "open failed"
            if let db { sqlite3_close(db) }
            db = nil
            throw PolicyStoreError.sqlite(msg)
        }
        try setup()
    }

    deinit {
        if let db { sqlite3_close(db) }
    }

    private func setup() throws {
        let ddl = """
        PRAGMA journal_mode=WAL;
        PRAGMA synchronous=NORMAL;
        CREATE TABLE IF NOT EXISTS rules (
            id TEXT PRIMARY KEY,
            process_bundle_id TEXT,
            process_path TEXT,
            process_name TEXT,
            remote_host TEXT,
            remote_ip TEXT,
            remote_port INTEGER,
            direction TEXT,
            action TEXT,
            scope TEXT,
            priority INTEGER,
            profile TEXT,
            group_name TEXT,
            notes TEXT,
            enabled INTEGER,
            temporary INTEGER,
            created_at REAL,
            expires_at REAL,
            last_used_at REAL,
            hit_count INTEGER
        );
        CREATE INDEX IF NOT EXISTS idx_rules_process ON rules(process_path);
        CREATE INDEX IF NOT EXISTS idx_rules_host ON rules(remote_host);
        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT
        );
        """
        try exec(ddl)
    }

    @discardableResult
    public func beginPolicySession() -> PolicySession {
        queue.sync {
            let storedEpoch = getSettingLocked(Self.policyEpochSettingKey).flatMap(UInt64.init) ?? PolicyEpoch.unknown
            let nextEpoch = PolicyEpoch.next(after: storedEpoch)
            sessionEpoch = nextEpoch
            let generation = getSettingLocked(Self.policyGenerationSettingKey).flatMap(UInt64.init) ?? 0
            let persisted = setSettingLocked(Self.policyEpochSettingKey, value: String(nextEpoch))
            return PolicySession(epoch: nextEpoch, generation: generation, persisted: persisted)
        }
    }

    public func activePolicyState() -> PolicyState {
        queue.sync {
            activePolicyStateLocked()
        }
    }

    public func listRules() -> [Rule] {
        queue.sync {
            listRulesLocked()
        }
    }

    @discardableResult
    public func saveRule(_ rule: Rule) throws -> PolicyState {
        try RuleTransportBoundary.validate(rule: rule)
        if let reason = rule.nameOnlyRejectionReason {
            throw RuleTransportBoundary.ValidationError.invalidField(field: "processName", reason: reason)
        }
        return try queue.sync {
            try exec("BEGIN IMMEDIATE;")
            do {
                try upsertRuleLocked(rule)
                _ = try bumpGenerationLocked()
                try exec("COMMIT;")
                return activePolicyStateLocked()
            } catch {
                _ = try? exec("ROLLBACK;")
                throw error
            }
        }
    }

    @discardableResult
    public func removeRule(id: UUID) throws -> (removed: Bool, state: PolicyState) {
        try queue.sync {
            try exec("BEGIN IMMEDIATE;")
            do {
                var stmt: OpaquePointer?
                defer { sqlite3_finalize(stmt) }
                guard sqlite3_prepare_v2(db, "DELETE FROM rules WHERE id=?;", -1, &stmt, nil) == SQLITE_OK else {
                    throw PolicyStoreError.sqlite(sqliteMessage())
                }
                bind(stmt, 1, id.uuidString)
                guard sqlite3_step(stmt) == SQLITE_DONE else {
                    throw PolicyStoreError.sqlite(sqliteMessage())
                }
                let changes = sqlite3_changes(db)
                if changes > 0 {
                    _ = try bumpGenerationLocked()
                }
                try exec("COMMIT;")
                return (changes > 0, activePolicyStateLocked())
            } catch {
                _ = try? exec("ROLLBACK;")
                throw error
            }
        }
    }

    public func getSetting(_ key: String) -> String? {
        queue.sync { getSettingLocked(key) }
    }

    public func setSetting(_ key: String, value: String) {
        queue.sync { _ = setSettingLocked(key, value: value) }
    }

    // MARK: - Locked helpers

    private func activePolicyStateLocked() -> PolicyState {
        let generation = getSettingLocked(Self.policyGenerationSettingKey).flatMap(UInt64.init) ?? 0
        let rules = listRulesLocked()
        return PolicyState(mode: .silentAllow, rules: rules, generation: generation, epoch: sessionEpoch)
    }

    private func bumpGenerationLocked() throws -> UInt64 {
        let current = getSettingLocked(Self.policyGenerationSettingKey).flatMap(UInt64.init) ?? 0
        guard current < UInt64.max else { throw PolicyStoreError.generationExhausted }
        let next = current + 1
        guard setSettingLocked(Self.policyGenerationSettingKey, value: String(next)) else {
            throw PolicyStoreError.sqlite(sqliteMessage())
        }
        return next
    }

    private func upsertRuleLocked(_ r: Rule) throws {
        let sql = """
        INSERT OR REPLACE INTO rules (
            id, process_bundle_id, process_path, process_name,
            remote_host, remote_ip, remote_port, direction, action,
            scope, priority, profile, group_name, notes, enabled,
            temporary, created_at, expires_at, last_used_at, hit_count
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?);
        """
        var stmt: OpaquePointer?
        defer { sqlite3_finalize(stmt) }
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw PolicyStoreError.sqlite(sqliteMessage())
        }
        bind(stmt, 1, r.id.uuidString)
        bind(stmt, 2, r.processBundleId)
        bind(stmt, 3, r.processPath)
        bind(stmt, 4, r.processName)
        bind(stmt, 5, r.remoteHost)
        bind(stmt, 6, r.remoteIP)
        if let port = r.remotePort { sqlite3_bind_int(stmt, 7, Int32(port)) } else { sqlite3_bind_null(stmt, 7) }
        bind(stmt, 8, r.direction.rawValue)
        bind(stmt, 9, r.action.rawValue)
        bind(stmt, 10, r.scope.rawValue)
        sqlite3_bind_int(stmt, 11, Int32(r.priority))
        bind(stmt, 12, r.profile)
        bind(stmt, 13, r.groupName)
        bind(stmt, 14, r.notes)
        sqlite3_bind_int(stmt, 15, r.enabled ? 1 : 0)
        sqlite3_bind_int(stmt, 16, r.temporary ? 1 : 0)
        sqlite3_bind_double(stmt, 17, r.createdAt.timeIntervalSince1970)
        if let exp = r.expiresAt { sqlite3_bind_double(stmt, 18, exp.timeIntervalSince1970) } else { sqlite3_bind_null(stmt, 18) }
        if let lu = r.lastUsedAt { sqlite3_bind_double(stmt, 19, lu.timeIntervalSince1970) } else { sqlite3_bind_null(stmt, 19) }
        sqlite3_bind_int(stmt, 20, Int32(r.hitCount))
        guard sqlite3_step(stmt) == SQLITE_DONE else {
            throw PolicyStoreError.sqlite(sqliteMessage())
        }
    }

    private func listRulesLocked() -> [Rule] {
        var result: [Rule] = []
        let sql = """
        SELECT id, process_bundle_id, process_path, process_name,
               remote_host, remote_ip, remote_port, direction, action,
               scope, priority, profile, group_name, notes, enabled,
               temporary, created_at, expires_at, last_used_at, hit_count
        FROM rules
        ORDER BY priority DESC, created_at ASC;
        """
        var stmt: OpaquePointer?
        defer { sqlite3_finalize(stmt) }
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { return [] }
        while sqlite3_step(stmt) == SQLITE_ROW {
            guard let idStr = colStr(stmt, 0), let id = UUID(uuidString: idStr) else { continue }
            let port: Int? = sqlite3_column_type(stmt, 6) == SQLITE_NULL ? nil : Int(sqlite3_column_int(stmt, 6))
            let exp: Date? = sqlite3_column_type(stmt, 17) == SQLITE_NULL ? nil : Date(timeIntervalSince1970: sqlite3_column_double(stmt, 17))
            let lu: Date? = sqlite3_column_type(stmt, 18) == SQLITE_NULL ? nil : Date(timeIntervalSince1970: sqlite3_column_double(stmt, 18))
            result.append(Rule(
                id: id,
                processBundleId: colStr(stmt, 1),
                processPath: colStr(stmt, 2),
                processName: colStr(stmt, 3),
                remoteHost: colStr(stmt, 4),
                remoteIP: colStr(stmt, 5),
                remotePort: port,
                direction: RuleDirection(rawValue: colStr(stmt, 7) ?? "outgoing") ?? .outgoing,
                action: RuleAction(rawValue: colStr(stmt, 8) ?? "deny") ?? .deny,
                scope: RuleScope(rawValue: colStr(stmt, 9) ?? "domain") ?? .domain,
                priority: Int(sqlite3_column_int(stmt, 10)),
                profile: colStr(stmt, 11) ?? Profile.alwaysName,
                groupName: colStr(stmt, 12),
                notes: colStr(stmt, 13),
                enabled: sqlite3_column_int(stmt, 14) != 0,
                temporary: sqlite3_column_int(stmt, 15) != 0,
                createdAt: Date(timeIntervalSince1970: sqlite3_column_double(stmt, 16)),
                expiresAt: exp,
                lastUsedAt: lu,
                hitCount: Int(sqlite3_column_int(stmt, 19))
            ))
        }
        return result
    }

    private func getSettingLocked(_ key: String) -> String? {
        var stmt: OpaquePointer?
        defer { sqlite3_finalize(stmt) }
        guard sqlite3_prepare_v2(db, "SELECT value FROM settings WHERE key=?;", -1, &stmt, nil) == SQLITE_OK else { return nil }
        bind(stmt, 1, key)
        guard sqlite3_step(stmt) == SQLITE_ROW else { return nil }
        return colStr(stmt, 0)
    }

    private func setSettingLocked(_ key: String, value: String) -> Bool {
        var stmt: OpaquePointer?
        defer { sqlite3_finalize(stmt) }
        guard sqlite3_prepare_v2(db, "INSERT OR REPLACE INTO settings(key,value) VALUES(?,?);", -1, &stmt, nil) == SQLITE_OK else {
            return false
        }
        bind(stmt, 1, key)
        bind(stmt, 2, value)
        return sqlite3_step(stmt) == SQLITE_DONE
    }

    private func exec(_ sql: String) throws {
        var err: UnsafeMutablePointer<CChar>?
        if sqlite3_exec(db, sql, nil, nil, &err) != SQLITE_OK {
            let msg = err.map { String(cString: $0) } ?? sqliteMessage()
            sqlite3_free(err)
            throw PolicyStoreError.sqlite(msg)
        }
    }

    private func bind(_ stmt: OpaquePointer?, _ idx: Int32, _ val: String?) {
        if let val {
            sqlite3_bind_text(stmt, idx, val, -1, SQLITE_TRANSIENT)
        } else {
            sqlite3_bind_null(stmt, idx)
        }
    }

    private func colStr(_ stmt: OpaquePointer?, _ idx: Int32) -> String? {
        guard sqlite3_column_type(stmt, idx) != SQLITE_NULL,
              let ptr = sqlite3_column_text(stmt, idx) else { return nil }
        return String(cString: ptr)
    }

    private func sqliteMessage() -> String {
        db.map { String(cString: sqlite3_errmsg($0)) } ?? "sqlite error"
    }
}
