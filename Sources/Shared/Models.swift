import Foundation

public enum RuleAction: String, Codable, CaseIterable, Sendable {
    case allow
    case deny
    case ask
}

public enum RuleDirection: String, Codable, CaseIterable, Sendable {
    case outgoing
    case incoming
    case any
}

public enum RuleScope: String, Codable, CaseIterable, Sendable {
    case process
    case domain
    case ip
    case port
    case any
}

public enum AppMode: String, Codable, CaseIterable, Sendable {
    case alert
    case silentAllow
    case silentDeny
}

public struct Profile {
    public static let alwaysName = "always"
    public static let defaultName = "default"
}

public struct Rule: Identifiable, Codable, Hashable, Sendable {
    public var id: UUID
    public var processBundleId: String?
    public var processPath: String?
    public var processName: String?
    public var remoteHost: String?
    public var remoteIP: String?
    public var remotePort: Int?
    public var direction: RuleDirection
    public var action: RuleAction
    public var scope: RuleScope
    public var priority: Int
    public var profile: String
    public var groupName: String?
    public var notes: String?
    public var enabled: Bool
    public var temporary: Bool
    public var createdAt: Date
    public var expiresAt: Date?
    public var lastUsedAt: Date?
    public var hitCount: Int

    public init(
        id: UUID = UUID(),
        processBundleId: String? = nil,
        processPath: String? = nil,
        processName: String? = nil,
        remoteHost: String? = nil,
        remoteIP: String? = nil,
        remotePort: Int? = nil,
        direction: RuleDirection = .outgoing,
        action: RuleAction = .deny,
        scope: RuleScope = .domain,
        priority: Int = 100,
        profile: String = Profile.alwaysName,
        groupName: String? = nil,
        notes: String? = nil,
        enabled: Bool = true,
        temporary: Bool = false,
        createdAt: Date = Date(),
        expiresAt: Date? = nil,
        lastUsedAt: Date? = nil,
        hitCount: Int = 0
    ) {
        self.id = id
        self.processBundleId = processBundleId
        self.processPath = processPath
        self.processName = processName
        self.remoteHost = remoteHost
        self.remoteIP = remoteIP
        self.remotePort = remotePort
        self.direction = direction
        self.action = action
        self.scope = scope
        self.priority = priority
        self.profile = profile
        self.groupName = groupName
        self.notes = notes
        self.enabled = enabled
        self.temporary = temporary
        self.createdAt = createdAt
        self.expiresAt = expiresAt
        self.lastUsedAt = lastUsedAt
        self.hitCount = hitCount
    }
}

public struct Connection: Identifiable, Codable, Hashable, Sendable {
    public static let dnsLookupProcessName = "dns"

    public enum Status: String, Codable, Sendable {
        case allowed
        case denied
        case pending
        case established
        case closed
    }

    public var id: UUID
    public var pid: Int32
    public var processName: String
    public var processPath: String
    public var processBundleId: String?
    public var localPort: Int
    public var remoteHost: String
    public var remoteIP: String
    public var remotePort: Int
    public var direction: RuleDirection
    public var status: Status
    public var protocolName: String
    public var bytesIn: Int64
    public var bytesOut: Int64
    public var firstSeen: Date
    public var lastSeen: Date

    public init(
        id: UUID = UUID(),
        pid: Int32,
        processName: String,
        processPath: String,
        processBundleId: String? = nil,
        localPort: Int = 0,
        remoteHost: String = "",
        remoteIP: String = "",
        remotePort: Int = 0,
        direction: RuleDirection = .outgoing,
        status: Status = .pending,
        protocolName: String = "tcp",
        bytesIn: Int64 = 0,
        bytesOut: Int64 = 0,
        firstSeen: Date = Date(),
        lastSeen: Date = Date()
    ) {
        self.id = id
        self.pid = pid
        self.processName = processName
        self.processPath = processPath
        self.processBundleId = processBundleId
        self.localPort = localPort
        self.remoteHost = remoteHost
        self.remoteIP = remoteIP
        self.remotePort = remotePort
        self.direction = direction
        self.status = status
        self.protocolName = protocolName
        self.bytesIn = bytesIn
        self.bytesOut = bytesOut
        self.firstSeen = firstSeen
        self.lastSeen = lastSeen
    }
}

public struct HelperStatus: Codable, Sendable {
    public let version: String
    public let installedVersion: String?
    public let running: Bool
    public let meteringActive: Bool
    public let usageDatabasePath: String
    public let usageDatabaseBytes: Int64
    public let mode: AppMode
    public let activeRules: Int
    public let policyGeneration: UInt64
    public let policyEpoch: UInt64
    public let extensionConnected: Bool
    public let extensionStatus: SharedRuleBridge.SnapshotStatus?

    public init(
        version: String,
        installedVersion: String? = nil,
        running: Bool,
        meteringActive: Bool,
        usageDatabasePath: String,
        usageDatabaseBytes: Int64,
        mode: AppMode = .silentAllow,
        activeRules: Int,
        policyGeneration: UInt64,
        policyEpoch: UInt64,
        extensionConnected: Bool = false,
        extensionStatus: SharedRuleBridge.SnapshotStatus? = nil
    ) {
        self.version = version
        self.installedVersion = installedVersion
        self.running = running
        self.meteringActive = meteringActive
        self.usageDatabasePath = usageDatabasePath
        self.usageDatabaseBytes = usageDatabaseBytes
        self.mode = mode
        self.activeRules = activeRules
        self.policyGeneration = policyGeneration
        self.policyEpoch = policyEpoch
        self.extensionConnected = extensionConnected
        self.extensionStatus = extensionStatus
    }
}

public struct AppConstants {
    public static let bundleIdGUI = "io.isaaclins.freesnitch"
    public static let bundleIdCLI = "io.isaaclins.freesnitch.cli"
    public static let bundleIdHelper = "io.isaaclins.freesnitch.helper"
    public static let bundleIdNetExt = "io.isaaclins.freesnitch.netext"
    public static let xpcMachServiceName = "io.isaaclins.freesnitch.helper"
    public static let ipcMachServiceName = "BHAF4L4726.io.isaaclins.freesnitch.ipc"
    public static let appGroup = "BHAF4L4726.io.isaaclins.freesnitch"
    public static let teamID = "BHAF4L4726"
    public static let supportDirectoryPath = "/Library/Application Support/FreeSnitch"
    public static let rulesDatabasePath = "\(supportDirectoryPath)/rules.sqlite"
    public static let usageDatabasePath = "\(supportDirectoryPath)/usage.sqlite"

    public static let version: String =
        Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "1.1.0"

    public static let buildNumber: String? =
        Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String

    public static var buildIdentity: String {
        guard let buildNumber else { return version }
        return "\(version) (\(buildNumber))"
    }

    public static func identityMatches(reported: String, expected: String) -> Bool {
        if reported == expected { return true }
        guard expected.contains("(") else {
            return marketingVersion(of: reported) == marketingVersion(of: expected)
        }
        return false
    }

    private static func marketingVersion(of identity: String) -> String {
        identity.split(separator: " ").first.map(String.init) ?? identity
    }

    public static let helperKickstartCommand =
        "sudo launchctl kickstart -k system/io.isaaclins.freesnitch.helper"

    public static let helperKickstartArguments =
        ["kickstart", "-k", "system/io.isaaclins.freesnitch.helper"]
}
