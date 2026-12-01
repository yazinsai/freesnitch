import Foundation

public enum UsageLimits {
    public static let schemaVersion = 2
    public static let maxQueryRequestBytes = 8 * 1024
    public static let maxReportBytes = 4 * 1024 * 1024
    public static let maxRows = 10_000
    public static let maxTop = 1000
    public static let maxQueryRangeDays = 400
    public static let maxNameLength = 256
    public static let maxHostLength = 255
    public static let maxPathLength = 4096

    public static let minuteRetention: TimeInterval = 2 * 24 * 60 * 60
    public static let hourRetention: TimeInterval = 45 * 24 * 60 * 60
    public static let dayRetention: TimeInterval = 400 * 24 * 60 * 60

    public static let unattributedHost = "(other)"
}

public enum UsageValidationError: Error, LocalizedError, Sendable {
    case unsupportedVersion(Int)
    case oversizedPayload(Int)
    case invalidField(String)
    case tooManyRows(Int)

    public var errorDescription: String? {
        switch self {
        case .unsupportedVersion(let version): return "unsupported usage schema version \(version)"
        case .oversizedPayload(let count): return "usage payload is too large: \(count) bytes"
        case .invalidField(let field): return "invalid usage field: \(field)"
        case .tooManyRows(let count): return "usage report contains too many rows: \(count)"
        }
    }
}

public enum UsageAppKind: String, Codable, Sendable {
    case app
    case process
    case tunnel
}

public enum UsageGroupBy: String, Codable, Sendable, CaseIterable {
    case app
    case host
    case appHost = "app-host"
}

public enum UsageSortBy: String, Codable, Sendable, CaseIterable {
    case total
    case out
    case `in`
}

public enum UsageResolution: Int64, Codable, Sendable {
    case minute = 60
    case hour = 3600
    case day = 86400

    public var retention: TimeInterval {
        switch self {
        case .minute: return UsageLimits.minuteRetention
        case .hour: return UsageLimits.hourRetention
        case .day: return UsageLimits.dayRetention
        }
    }

    public var label: String {
        switch self {
        case .minute: return "minute"
        case .hour: return "hour"
        case .day: return "day"
        }
    }

    /// Selects the finest resolution whose retention covers `since`.
    public static func best(for since: Date, now: Date) -> UsageResolution {
        let age = max(0, now.timeIntervalSince(since))
        if age <= UsageLimits.minuteRetention - 60 { return .minute }
        if age <= UsageLimits.hourRetention - 3600 { return .hour }
        return .day
    }
}

public struct UsageQuery: Codable, Sendable, Hashable {
    public let schemaVersion: Int
    public let since: Date
    public let until: Date
    public let groupBy: UsageGroupBy
    public let sortBy: UsageSortBy
    public let appFilter: String?
    public let hostFilter: String?
    public let top: Int
    public let includeTunnels: Bool

    public init(
        since: Date,
        until: Date = Date(),
        groupBy: UsageGroupBy = .app,
        sortBy: UsageSortBy = .total,
        appFilter: String? = nil,
        hostFilter: String? = nil,
        top: Int = 20,
        includeTunnels: Bool = false
    ) {
        self.schemaVersion = UsageLimits.schemaVersion
        self.since = since
        self.until = until
        self.groupBy = groupBy
        self.sortBy = sortBy
        self.appFilter = appFilter?.trimmingCharacters(in: .whitespacesAndNewlines).nonEmpty
        self.hostFilter = hostFilter?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased().nonEmpty
        self.top = top
        self.includeTunnels = includeTunnels
    }

    public func validate(payloadBytes: Int = 0, now: Date = Date()) throws {
        guard payloadBytes >= 0 && payloadBytes <= UsageLimits.maxQueryRequestBytes else {
            throw UsageValidationError.oversizedPayload(payloadBytes)
        }
        guard schemaVersion == UsageLimits.schemaVersion else {
            throw UsageValidationError.unsupportedVersion(schemaVersion)
        }
        guard since.timeIntervalSince1970.isFinite, until.timeIntervalSince1970.isFinite, since < until else {
            throw UsageValidationError.invalidField("range")
        }
        guard since <= now.addingTimeInterval(5 * 60) else {
            throw UsageValidationError.invalidField("since")
        }
        guard until <= now.addingTimeInterval(32 * 24 * 60 * 60) else {
            throw UsageValidationError.invalidField("until")
        }
        let span = until.timeIntervalSince(since)
        guard span <= Double(UsageLimits.maxQueryRangeDays) * 24 * 60 * 60 else {
            throw UsageValidationError.invalidField("range")
        }
        guard top >= 1 && top <= UsageLimits.maxTop else {
            throw UsageValidationError.invalidField("top")
        }
        if let appFilter, appFilter.utf8.count > UsageLimits.maxNameLength {
            throw UsageValidationError.invalidField("appFilter")
        }
        if let hostFilter, hostFilter.utf8.count > UsageLimits.maxHostLength {
            throw UsageValidationError.invalidField("hostFilter")
        }
    }
}

public struct UsageRow: Codable, Sendable, Hashable {
    public let appKey: String?
    public let appName: String?
    public let bundleId: String?
    public let appPath: String?
    public let kind: UsageAppKind?
    public let host: String?
    public let bytesIn: Int64
    public let bytesOut: Int64
    public let lastSeen: Date?

    public init(
        appKey: String? = nil,
        appName: String? = nil,
        bundleId: String? = nil,
        appPath: String? = nil,
        kind: UsageAppKind? = nil,
        host: String? = nil,
        bytesIn: Int64,
        bytesOut: Int64,
        lastSeen: Date? = nil
    ) {
        self.appKey = appKey
        self.appName = appName
        self.bundleId = bundleId
        self.appPath = appPath
        self.kind = kind
        self.host = host
        self.bytesIn = bytesIn
        self.bytesOut = bytesOut
        self.lastSeen = lastSeen
    }

    public var totalBytes: Int64 { bytesIn &+ bytesOut }
}

public struct UsageReport: Codable, Sendable {
    public let schemaVersion: Int
    public let generatedAt: Date
    public let since: Date
    public let until: Date
    public let resolution: UsageResolution
    public let groupBy: UsageGroupBy
    public let measuringSince: Date?
    public let totalBytesIn: Int64
    public let totalBytesOut: Int64
    public let rows: [UsageRow]
    public let tunnelRows: [UsageRow]

    public init(
        generatedAt: Date = Date(),
        since: Date,
        until: Date,
        resolution: UsageResolution,
        groupBy: UsageGroupBy,
        measuringSince: Date?,
        totalBytesIn: Int64,
        totalBytesOut: Int64,
        rows: [UsageRow],
        tunnelRows: [UsageRow] = []
    ) {
        self.schemaVersion = UsageLimits.schemaVersion
        self.generatedAt = generatedAt
        self.since = since
        self.until = until
        self.resolution = resolution
        self.groupBy = groupBy
        self.measuringSince = measuringSince
        self.totalBytesIn = totalBytesIn
        self.totalBytesOut = totalBytesOut
        self.rows = rows
        self.tunnelRows = tunnelRows
    }

    public var totalBytes: Int64 { totalBytesIn &+ totalBytesOut }

    public func validateBounds(payloadBytes: Int) throws {
        guard payloadBytes >= 0 && payloadBytes <= UsageLimits.maxReportBytes else {
            throw UsageValidationError.oversizedPayload(payloadBytes)
        }
        guard schemaVersion == UsageLimits.schemaVersion else {
            throw UsageValidationError.unsupportedVersion(schemaVersion)
        }
        guard rows.count <= UsageLimits.maxRows else {
            throw UsageValidationError.tooManyRows(rows.count)
        }
    }
}

public struct UsageLiveEntry: Codable, Sendable, Hashable {
    public let appKey: String
    public let appName: String
    public let bundleId: String?
    public let appPath: String?
    public let kind: UsageAppKind
    public let host: String
    public let bytesIn: Int64
    public let bytesOut: Int64
    public let bytesInPerSec: Double
    public let bytesOutPerSec: Double

    public init(
        appKey: String,
        appName: String,
        bundleId: String?,
        appPath: String?,
        kind: UsageAppKind,
        host: String,
        bytesIn: Int64,
        bytesOut: Int64,
        bytesInPerSec: Double,
        bytesOutPerSec: Double
    ) {
        self.appKey = appKey
        self.appName = appName
        self.bundleId = bundleId
        self.appPath = appPath
        self.kind = kind
        self.host = host
        self.bytesIn = bytesIn
        self.bytesOut = bytesOut
        self.bytesInPerSec = bytesInPerSec
        self.bytesOutPerSec = bytesOutPerSec
    }

    public var totalBytesPerSec: Double { bytesInPerSec + bytesOutPerSec }
}

public struct UsageLiveSnapshot: Codable, Sendable {
    public let timestamp: Date
    public let intervalSeconds: Double
    public let entries: [UsageLiveEntry]

    public init(timestamp: Date = Date(), intervalSeconds: Double, entries: [UsageLiveEntry]) {
        self.timestamp = timestamp
        self.intervalSeconds = intervalSeconds
        self.entries = entries
    }
}

public struct KnownAppRecord: Codable, Sendable, Hashable {
    public let appKey: String
    public let displayName: String
    public let bundleId: String?
    public let path: String?
    public let kind: UsageAppKind

    public init(appKey: String, displayName: String, bundleId: String?, path: String?, kind: UsageAppKind) {
        self.appKey = appKey
        self.displayName = displayName
        self.bundleId = bundleId
        self.path = path
        self.kind = kind
    }
}

private extension String {
    var nonEmpty: String? { isEmpty ? nil : self }
}
