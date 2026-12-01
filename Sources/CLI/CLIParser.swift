import Foundation

enum CLIExitCode: Int {
    case success = 0
    case invalidArgument = 2
    case helperUnreachable = 3
    case helperVersionMismatch = 4
    case operationFailed = 5
}

struct CLIError: Error {
    let exitCode: CLIExitCode
    let code: String
    let message: String
    let remediation: String?

    init(_ exitCode: CLIExitCode, code: String? = nil, message: String, remediation: String? = nil) {
        self.exitCode = exitCode
        self.code = code ?? Self.defaultCode(for: exitCode)
        self.message = message
        self.remediation = remediation
    }

    private static func defaultCode(for exitCode: CLIExitCode) -> String {
        switch exitCode {
        case .success: return "ok"
        case .invalidArgument: return "invalid_argument"
        case .helperUnreachable: return "helper_unreachable"
        case .helperVersionMismatch: return "helper_version_mismatch"
        case .operationFailed: return "operation_failed"
        }
    }
}

struct UsageOptions: Equatable {
    var since: Date
    var until: Date
    var groupBy: UsageGroupBy = .app
    var sortBy: UsageSortBy = .total
    var appFilter: String?
    var hostFilter: String?
    var top: Int = 20
    var includeTunnels: Bool = false
}

struct LiveOptions: Equatable {
    var appFilter: String?
    var hostFilter: String?
    var top: Int = 20
    var intervalSeconds: Double = 2
    var once: Bool = false
}

struct RuleTargetOptions: Equatable {
    var app: String
    var host: String
    var port: Int?
    var direction: RuleDirection = .outgoing
}

enum CLICommand: Equatable {
    case usage(UsageOptions)
    case live(LiveOptions)
    case status
    case doctor
    case block(RuleTargetOptions)
    case allow(RuleTargetOptions)
    case rules
    case unblock(String)
    case version
    case help
}

struct CLIInvocation: Equatable {
    let command: CLICommand
    let json: Bool

    var name: String {
        switch command {
        case .usage: return "usage"
        case .live: return "live"
        case .status: return "status"
        case .doctor: return "doctor"
        case .block: return "block"
        case .allow: return "allow"
        case .rules: return "rules"
        case .unblock: return "unblock"
        case .version: return "version"
        case .help: return "help"
        }
    }
}

enum CLIParser {
    static let helpText = """
    Usage: freesnitch <command> [options]

    Bandwidth:
      usage   [--since 1h|24h|7d|30d|YYYY-MM-DD] [--until ...]
              [--by app|host|app-host] [--sort total|out|in]
              [--app NAME] [--host HOST] [--top N] [--include-tunnels] [--json]
      live    [--app NAME] [--host HOST] [--top N] [--interval SEC]
              [--once] [--json]

    Firewall rules (default-allow via Network System Extension):
      block   <app> <host> [--port N] [--direction out|in|any] [--json]
      allow   <app> <host> [--port N] [--direction out|in|any] [--json]
      rules   [--json]
      unblock <id> [--json]

    Diagnostics:
      status  [--json]
      doctor  [--json]
      version [--json]
      help

    Examples:
      freesnitch usage --since 24h --by app-host --top 15
      freesnitch usage --since 7d --app Safari --by host
      freesnitch live --app curl
      freesnitch block curl example.com
      freesnitch rules
      freesnitch unblock <id-prefix>
    """

    static func parse(_ arguments: [String], now: Date = Date(), calendar: Calendar = .current) throws -> CLIInvocation {
        var json = false
        var filtered: [String] = []
        for arg in arguments {
            if arg == "--json" {
                json = true
            } else {
                filtered.append(arg)
            }
        }
        guard let first = filtered.first else {
            return CLIInvocation(command: .help, json: json)
        }
        let rest = Array(filtered.dropFirst())
        if first == "-h" || first == "--help" || first == "help" || rest.contains("-h") || rest.contains("--help") {
            return CLIInvocation(command: .help, json: json)
        }
        switch first {
        case "version", "--version", "-V":
            return CLIInvocation(command: .version, json: json)
        case "status":
            try ensureNoExtra(rest, command: "status")
            return CLIInvocation(command: .status, json: json)
        case "doctor":
            try ensureNoExtra(rest, command: "doctor")
            return CLIInvocation(command: .doctor, json: json)
        case "rules":
            try ensureNoExtra(rest, command: "rules")
            return CLIInvocation(command: .rules, json: json)
        case "usage":
            return CLIInvocation(command: .usage(try parseUsage(rest, now: now, calendar: calendar)), json: json)
        case "live":
            return CLIInvocation(command: .live(try parseLive(rest)), json: json)
        case "block":
            return CLIInvocation(command: .block(try parseRuleTarget(rest, command: "block")), json: json)
        case "allow":
            return CLIInvocation(command: .allow(try parseRuleTarget(rest, command: "allow")), json: json)
        case "unblock":
            guard rest.count == 1, !rest[0].hasPrefix("-") else {
                throw CLIError(.invalidArgument, message: "Usage: freesnitch unblock <id>")
            }
            return CLIInvocation(command: .unblock(rest[0]), json: json)
        default:
            throw CLIError(.invalidArgument,
                           message: "Unknown command `\(first)`.",
                           remediation: "Run `freesnitch help` to see available commands.")
        }
    }

    static func parseDateSpec(_ raw: String, now: Date = Date(), calendar: Calendar = .current, isUntil: Bool = false) throws -> Date {
        let value = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let lower = value.lowercased()
        if lower == "now" { return now }
        if lower == "today" {
            let start = calendar.startOfDay(for: now)
            return isUntil ? now : start
        }
        if lower == "yesterday" {
            let startOfToday = calendar.startOfDay(for: now)
            guard let startOfYesterday = calendar.date(byAdding: .day, value: -1, to: startOfToday) else {
                throw CLIError(.invalidArgument, message: "Could not compute yesterday's date.")
            }
            return isUntil ? startOfToday : startOfYesterday
        }

        // Relative duration: 15m, 1h, 24h, 7d, 30d, 2w
        if lower.count >= 2, let unit = lower.last, let amount = Double(lower.dropLast()), amount > 0 {
            let seconds: TimeInterval?
            switch unit {
            case "s": seconds = amount
            case "m": seconds = amount * 60
            case "h": seconds = amount * 3600
            case "d": seconds = amount * 86400
            case "w": seconds = amount * 7 * 86400
            default: seconds = nil
            }
            if let seconds {
                return now.addingTimeInterval(-seconds)
            }
        }

        // YYYY-MM-DD (local date)
        let dayFormatter = DateFormatter()
        dayFormatter.locale = Locale(identifier: "en_US_POSIX")
        dayFormatter.calendar = calendar
        dayFormatter.timeZone = calendar.timeZone
        dayFormatter.dateFormat = "yyyy-MM-dd"
        if let day = dayFormatter.date(from: value) {
            if isUntil {
                return calendar.date(byAdding: .day, value: 1, to: day) ?? day
            }
            return day
        }

        // ISO-8601 timestamp
        let iso = ISO8601DateFormatter()
        iso.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let date = iso.date(from: value) { return date }
        iso.formatOptions = [.withInternetDateTime]
        if let date = iso.date(from: value) { return date }

        throw CLIError(.invalidArgument,
                       message: "Invalid time `\(raw)`.",
                       remediation: "Use a relative window like 1h, 24h, 7d, 30d, today, yesterday, YYYY-MM-DD, or ISO-8601.")
    }

    private static func parseUsage(_ args: [String], now: Date, calendar: Calendar) throws -> UsageOptions {
        var since = now.addingTimeInterval(-24 * 3600)
        var until = now
        var groupBy: UsageGroupBy = .app
        var sortBy: UsageSortBy = .total
        var appFilter: String?
        var hostFilter: String?
        var top = 20
        var includeTunnels = false

        var i = 0
        while i < args.count {
            let arg = args[i]
            switch arg {
            case "--since":
                let val = try nextValue(args, index: &i, flag: arg)
                since = try parseDateSpec(val, now: now, calendar: calendar, isUntil: false)
            case "--until":
                let val = try nextValue(args, index: &i, flag: arg)
                until = try parseDateSpec(val, now: now, calendar: calendar, isUntil: true)
            case "--by":
                let val = try nextValue(args, index: &i, flag: arg).lowercased()
                guard let parsed = UsageGroupBy(rawValue: val) else {
                    throw CLIError(.invalidArgument, message: "Invalid --by value `\(val)`. Expected: app, host, or app-host.")
                }
                groupBy = parsed
            case "--sort":
                let val = try nextValue(args, index: &i, flag: arg).lowercased()
                guard let parsed = UsageSortBy(rawValue: val) else {
                    throw CLIError(.invalidArgument, message: "Invalid --sort value `\(val)`. Expected: total, out, or in.")
                }
                sortBy = parsed
            case "--app":
                appFilter = try nextValue(args, index: &i, flag: arg)
            case "--host":
                hostFilter = try nextValue(args, index: &i, flag: arg)
            case "--top":
                let val = try nextValue(args, index: &i, flag: arg)
                guard let n = Int(val), n >= 1, n <= UsageLimits.maxTop else {
                    throw CLIError(.invalidArgument, message: "Invalid --top value `\(val)`. Expected 1..\(UsageLimits.maxTop).")
                }
                top = n
            case "--include-tunnels":
                includeTunnels = true
            default:
                throw CLIError(.invalidArgument, message: "Unknown option `\(arg)` for `usage`.")
            }
            i += 1
        }
        guard since < until else {
            throw CLIError(.invalidArgument, message: "`--since` must be earlier than `--until`.")
        }
        return UsageOptions(since: since, until: until, groupBy: groupBy, sortBy: sortBy,
                            appFilter: appFilter, hostFilter: hostFilter,
                            top: top, includeTunnels: includeTunnels)
    }

    private static func parseLive(_ args: [String]) throws -> LiveOptions {
        var options = LiveOptions()
        var i = 0
        while i < args.count {
            let arg = args[i]
            switch arg {
            case "--app":
                options.appFilter = try nextValue(args, index: &i, flag: arg)
            case "--host":
                options.hostFilter = try nextValue(args, index: &i, flag: arg)
            case "--top":
                let val = try nextValue(args, index: &i, flag: arg)
                guard let n = Int(val), n >= 1, n <= 200 else {
                    throw CLIError(.invalidArgument, message: "Invalid --top value `\(val)`. Expected 1..200.")
                }
                options.top = n
            case "--interval":
                let val = try nextValue(args, index: &i, flag: arg)
                guard let secs = Double(val), secs >= 1, secs <= 60 else {
                    throw CLIError(.invalidArgument, message: "Invalid --interval value `\(val)`. Expected 1..60 seconds.")
                }
                options.intervalSeconds = secs
            case "--once":
                options.once = true
            default:
                throw CLIError(.invalidArgument, message: "Unknown option `\(arg)` for `live`.")
            }
            i += 1
        }
        return options
    }

    private static func parseRuleTarget(_ args: [String], command: String) throws -> RuleTargetOptions {
        var positionals: [String] = []
        var port: Int?
        var direction: RuleDirection = .outgoing
        var i = 0
        while i < args.count {
            let arg = args[i]
            switch arg {
            case "--port":
                let val = try nextValue(args, index: &i, flag: arg)
                guard let p = Int(val), (1...65535).contains(p) else {
                    throw CLIError(.invalidArgument, message: "Invalid --port `\(val)`. Expected 1..65535.")
                }
                port = p
            case "--direction":
                let val = try nextValue(args, index: &i, flag: arg).lowercased()
                switch val {
                case "out", "outgoing": direction = .outgoing
                case "in", "incoming": direction = .incoming
                case "any", "both": direction = .any
                default:
                    throw CLIError(.invalidArgument, message: "Invalid --direction `\(val)`. Expected out, in, or any.")
                }
            default:
                if arg.hasPrefix("-") {
                    throw CLIError(.invalidArgument, message: "Unknown option `\(arg)` for `\(command)`.")
                }
                positionals.append(arg)
            }
            i += 1
        }
        guard positionals.count == 2 else {
            throw CLIError(.invalidArgument,
                           message: "Usage: freesnitch \(command) <app> <host> [--port N] [--direction out|in|any]")
        }
        return RuleTargetOptions(app: positionals[0], host: positionals[1], port: port, direction: direction)
    }

    private static func nextValue(_ args: [String], index: inout Int, flag: String) throws -> String {
        guard index + 1 < args.count else {
            throw CLIError(.invalidArgument, message: "Missing value for `\(flag)`.")
        }
        index += 1
        return args[index]
    }

    private static func ensureNoExtra(_ args: [String], command: String) throws {
        guard args.isEmpty else {
            throw CLIError(.invalidArgument, message: "Unexpected arguments for `\(command)`: \(args.joined(separator: " ")).")
        }
    }
}
