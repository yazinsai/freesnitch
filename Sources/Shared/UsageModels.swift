import Foundation

/// Data usage: how many bytes each app moved, over time.
///
/// The helper meters every process with nettop, folds helpers and XPC
/// services into the app they work for, and keeps the bytes in time buckets.
/// These are the types that cross XPC: one bounded query in, one bounded
/// report out. A report never carries a destination, so the most it says
/// about an app is how much it moved and when.
public enum UsageLimits {
    public static let schemaVersion = 1
    public static let maxQueryRequestBytes = 4 * 1024
    public static let maxReportBytes = 4 * 1024 * 1024
    /// More bars than any chart on screen draws.
    public static let maxBucketsPerQuery = 400
    public static let maxQueryRangeDays = 400
    /// Apps beyond this are folded into one "other" row. A Mac rarely has
    /// more than a hundred processes that touched the network in a year.
    public static let maxListedApps = 200
    public static let maxPoints = 40_000
    public static let maxNameLength = 256
    public static let maxPathLength = 4096

    /// Finer buckets are kept for less time. The chart that needs minutes
    /// only looks back an hour, the one that needs hours a day, so neither
    /// needs a year of them.
    public static let minuteRetention: TimeInterval = 2 * 24 * 60 * 60
    public static let hourRetention: TimeInterval = 45 * 24 * 60 * 60
    public static let dayRetention: TimeInterval = 400 * 24 * 60 * 60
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

/// The width of one bar. Days and months are local calendar days and months,
/// so "Tuesday" means the user's Tuesday and not a UTC one.
public enum UsageBucket: String, Codable, Sendable, CaseIterable {
    case minute
    case hour
    case day
    case month

    /// The shortest this bucket can be, for bounding how many a range holds.
    /// A local day can be 23 hours long and a month 28 days.
    public var minimumDuration: TimeInterval {
        switch self {
        case .minute: return 60
        case .hour: return 60 * 60
        case .day: return 23 * 60 * 60
        case .month: return 28 * 24 * 60 * 60
        }
    }

    /// How far back this resolution is kept. Months are built from days.
    public var retention: TimeInterval {
        switch self {
        case .minute: return UsageLimits.minuteRetention
        case .hour: return UsageLimits.hourRetention
        case .day, .month: return UsageLimits.dayRetention
        }
    }

    public var calendarComponent: Calendar.Component {
        switch self {
        case .minute: return .minute
        case .hour: return .hour
        case .day: return .day
        case .month: return .month
        }
    }
}

/// What kind of thing a row is, which decides whether it counts.
public enum UsageAppKind: String, Codable, Sendable {
    /// Something with an app bundle. Helpers and XPC services are folded in.
    case app
    /// A bare executable: a daemon, a command line tool.
    case process
    /// A VPN or proxy provider. Every byte it moves was already counted
    /// against the app that sent it through the tunnel, so it is reported
    /// beside the totals and never inside them.
    case tunnel
}

public struct UsageQuery: Codable, Sendable, Hashable {
    public let schemaVersion: Int
    public let since: Date
    public let until: Date
    public let bucket: UsageBucket

    public init(since: Date, until: Date, bucket: UsageBucket) {
        self.schemaVersion = UsageLimits.schemaVersion
        self.since = since
        self.until = until
        self.bucket = bucket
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
        // A period is a whole calendar day or month, so its end can be weeks
        // ahead of today. Its start never is.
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
        guard (span / bucket.minimumDuration).rounded(.up) <= Double(UsageLimits.maxBucketsPerQuery) else {
            throw UsageValidationError.invalidField("bucket")
        }
    }
}

public struct UsageAppTotal: Codable, Sendable, Hashable, Identifiable {
    public var id: String { appKey }
    /// Bundle identifier of the app when there is one, otherwise the
    /// executable path, otherwise the process name nettop gave.
    public let appKey: String
    public let displayName: String
    public let bundleId: String?
    public let path: String?
    public let kind: UsageAppKind
    public let bytesIn: Int64
    public let bytesOut: Int64
    public let lastSeen: Date?

    public init(appKey: String, displayName: String, bundleId: String?, path: String?,
                kind: UsageAppKind, bytesIn: Int64, bytesOut: Int64, lastSeen: Date?) {
        self.appKey = appKey
        self.displayName = displayName
        self.bundleId = bundleId
        self.path = path
        self.kind = kind
        self.bytesIn = bytesIn
        self.bytesOut = bytesOut
        self.lastSeen = lastSeen
    }

    public var total: Int64 { bytesIn &+ bytesOut }
}

/// One app's bytes in one bucket. Only buckets with traffic are sent.
public struct UsagePoint: Codable, Sendable, Hashable {
    /// The index of the app in `UsageReport.apps`.
    public static let otherIndex = -1

    public let bucketStart: Date
    public let app: Int
    public let bytesIn: Int64
    public let bytesOut: Int64

    public init(bucketStart: Date, app: Int, bytesIn: Int64, bytesOut: Int64) {
        self.bucketStart = bucketStart
        self.app = app
        self.bytesIn = bytesIn
        self.bytesOut = bytesOut
    }

    // A year view can carry thousands of these, so the keys are short.
    private enum CodingKeys: String, CodingKey {
        case bucketStart = "t", app = "a", bytesIn = "i", bytesOut = "o"
    }
}

public struct UsageReport: Codable, Sendable {
    public let schemaVersion: Int
    public let generatedAt: Date
    public let rangeStart: Date
    public let rangeEnd: Date
    public let bucket: UsageBucket
    public let recordingEnabled: Bool
    /// When the store first recorded anything, reset by a delete. Nil means
    /// nothing has been recorded yet.
    public let measuringSince: Date?
    /// Ranked by total, largest first. Tunnels are included and marked.
    public let apps: [UsageAppTotal]
    /// Everything past `maxListedApps`, folded together. Nil when nothing was.
    public let other: UsageAppTotal?
    /// How many apps `other` stands for.
    public let otherAppCount: Int
    public let points: [UsagePoint]

    public init(generatedAt: Date = Date(), rangeStart: Date, rangeEnd: Date, bucket: UsageBucket,
                recordingEnabled: Bool, measuringSince: Date?, apps: [UsageAppTotal],
                other: UsageAppTotal?, otherAppCount: Int = 0, points: [UsagePoint]) {
        self.schemaVersion = UsageLimits.schemaVersion
        self.generatedAt = generatedAt
        self.rangeStart = rangeStart
        self.rangeEnd = rangeEnd
        self.bucket = bucket
        self.recordingEnabled = recordingEnabled
        self.measuringSince = measuringSince
        self.apps = apps
        self.other = other
        self.otherAppCount = other == nil ? 0 : max(1, otherAppCount)
        self.points = points
    }

    /// Bounds only, never content, for the same reason as Insights (#57).
    public func validateBounds(payloadBytes: Int) throws {
        guard payloadBytes >= 0 && payloadBytes <= UsageLimits.maxReportBytes else {
            throw UsageValidationError.oversizedPayload(payloadBytes)
        }
        guard schemaVersion == UsageLimits.schemaVersion else {
            throw UsageValidationError.unsupportedVersion(schemaVersion)
        }
        guard apps.count <= UsageLimits.maxListedApps else {
            throw UsageValidationError.tooManyRows(apps.count)
        }
        guard points.count <= UsageLimits.maxPoints else {
            throw UsageValidationError.tooManyRows(points.count)
        }
    }
}
