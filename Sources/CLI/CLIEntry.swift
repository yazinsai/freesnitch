import AppKit
import Darwin
import Foundation
import ServiceManagement

struct CLIJSONEnvelope<T: Encodable>: Encodable {
    let ok: Bool
    let command: String
    let data: T?
    let error: CLIJSONError?
}

struct CLIJSONError: Encodable {
    let code: String
    let message: String
    let remediation: String?
}

struct VersionPayload: Encodable {
    let version: String
    let bundleId: String
}

struct StatusPayload: Encodable {
    let helper: HelperStatus
    let extensionProbe: ExtensionProbeResult
    let loginItemStatus: String
}

struct DoctorCheck: Encodable {
    let name: String
    let ok: Bool
    let detail: String
    let action: String?
}

struct DoctorPayload: Encodable {
    let healthy: Bool
    let checks: [DoctorCheck]
}

struct RuleChangePayload: Encodable {
    let operation: String
    let rule: Rule?
    let removedId: String?
    let extensionSynced: Bool
    let extensionState: String
    let extensionGeneration: UInt64?
    let extensionMessage: String?
}

@main
struct FreeSnitchCLI {
    static func main() async {
        let args = Array(CommandLine.arguments.dropFirst())
        let wantsJSON = args.contains("--json")
        do {
            let invocation = try CLIParser.parse(args)
            switch invocation.command {
            case .help:
                CLIFormatter.writeStdout(CLIParser.helpText)
                return
            case .version:
                let payload = VersionPayload(version: CLIAppBundle.expectedBuildIdentity, bundleId: AppConstants.bundleIdCLI)
                if invocation.json {
                    emitJSON(ok: true, command: "version", data: payload, error: nil)
                } else {
                    CLIFormatter.writeStdout("freesnitch \(payload.version) (\(payload.bundleId))")
                }
                return
            case .usage(let opts):
                try await runUsage(opts, json: invocation.json)
            case .live(let opts):
                try await runLive(opts, json: invocation.json)
            case .status:
                try await runStatus(json: invocation.json)
            case .doctor:
                await runDoctor(json: invocation.json)
            case .block(let opts):
                try await runAddRule(opts, action: .deny, json: invocation.json)
            case .allow(let opts):
                try await runAddRule(opts, action: .allow, json: invocation.json)
            case .rules:
                try await runListRules(json: invocation.json)
            case .unblock(let idSpec):
                try await runUnblock(idSpec, json: invocation.json)
            }
        } catch let error as CLIError {
            if wantsJSON {
                emitJSON(ok: false, command: args.first ?? "unknown", data: Optional<String>.none,
                         error: CLIJSONError(code: error.code, message: error.message, remediation: error.remediation))
            } else {
                CLIFormatter.writeStderr("Error: \(error.message)")
                if let rem = error.remediation { CLIFormatter.writeStderr("Hint: \(rem)") }
            }
            exit(Int32(error.exitCode.rawValue))
        } catch {
            if wantsJSON {
                emitJSON(ok: false, command: args.first ?? "unknown", data: Optional<String>.none,
                         error: CLIJSONError(code: "internal_error", message: error.localizedDescription, remediation: nil))
            } else {
                CLIFormatter.writeStderr("Error: \(error.localizedDescription)")
            }
            exit(Int32(CLIExitCode.operationFailed.rawValue))
        }
    }

    // MARK: - Commands

    private static func runUsage(_ opts: UsageOptions, json: Bool) async throws {
        let helper = CLIHelperClient()
        _ = try await helper.prepare()
        let query = UsageQuery(
            since: opts.since,
            until: opts.until,
            groupBy: opts.groupBy,
            sortBy: opts.sortBy,
            appFilter: opts.appFilter,
            hostFilter: opts.hostFilter,
            top: opts.top,
            includeTunnels: opts.includeTunnels
        )
        let report = try await helper.queryUsage(query)
        if json {
            emitJSON(ok: true, command: "usage", data: report, error: nil)
        } else {
            CLIFormatter.writeStdout(CLIFormatter.formatUsageReport(report))
        }
    }

    private static func runLive(_ opts: LiveOptions, json: Bool) async throws {
        let helper = CLIHelperClient()
        _ = try await helper.prepare()
        let isTTY = isatty(STDOUT_FILENO) == 1 && !json && !opts.once

        while true {
            let snapshot = try await helper.liveUsage()
            var entries = snapshot.entries
            if opts.appFilter == nil {
                entries = entries.filter { $0.kind != .tunnel }
            }
            if let app = opts.appFilter {
                entries = entries.filter {
                    $0.appName.localizedCaseInsensitiveContains(app)
                        || $0.appKey.localizedCaseInsensitiveContains(app)
                        || ($0.bundleId?.localizedCaseInsensitiveContains(app) ?? false)
                }
            }
            if let host = opts.hostFilter?.lowercased() {
                entries = entries.filter {
                    $0.host.lowercased().contains(host)
                }
            }
            entries = Array(entries.prefix(opts.top))

            if json {
                let filtered = UsageLiveSnapshot(timestamp: snapshot.timestamp,
                                                 intervalSeconds: snapshot.intervalSeconds,
                                                 entries: entries)
                let encoder = JSONEncoder()
                encoder.dateEncodingStrategy = .iso8601
                if let data = try? encoder.encode(filtered), let line = String(data: data, encoding: .utf8) {
                    CLIFormatter.writeStdout(line)
                }
            } else {
                if isTTY {
                    FileHandle.standardOutput.write(Data("\u{1B}[2J\u{1B}[H".utf8))
                }
                CLIFormatter.writeStdout(CLIFormatter.formatLiveSnapshot(snapshot, entries: entries))
            }

            if opts.once { break }
            try await Task.sleep(nanoseconds: UInt64(opts.intervalSeconds * 1_000_000_000))
        }
    }

    private static func loginItemStateString() -> String {
        switch SMAppService.mainApp.status {
        case .enabled: return "enabled"
        case .requiresApproval: return "requires-approval"
        case .notRegistered: return "not-registered"
        case .notFound: return "not-found"
        @unknown default: return "unknown"
        }
    }

    private static func runStatus(json: Bool) async throws {
        let helper = CLIHelperClient()
        let status = try await helper.prepare()
        let ext = ExtensionProbe.read()
        let loginItem = loginItemStateString()
        let payload = StatusPayload(helper: status, extensionProbe: ext, loginItemStatus: loginItem)
        if json {
            emitJSON(ok: true, command: "status", data: payload, error: nil)
            return
        }
        var lines: [String] = [
            "FreeSnitch status",
            "  Version:      \(status.version)",
            "  Auto-start:   helper boot daemon (enabled), host app login item (\(loginItem))",
            "  Helper:       running (metering \(status.meteringActive ? "on" : "off"))",
            "  Usage DB:     \(status.usageDatabasePath) (\(CLIFormatter.formatBytes(status.usageDatabaseBytes)))",
            "  Mode:         \(status.mode.rawValue) (\(status.activeRules) active rule\(status.activeRules == 1 ? "" : "s"), gen \(status.policyGeneration))",
            "  NetExt:       \(ext.approval) (filter: \(ext.filterConfiguration))",
        ]
        if let extStatus = status.extensionStatus {
            let genText = extStatus.generation.map { " gen \($0)" } ?? ""
            lines.append("  NetExt Sync:  \(extStatus.state.rawValue) (connected \(status.extensionConnected ? "yes" : "no"), \(extStatus.ruleCount) rules\(genText))")
        } else {
            lines.append("  NetExt Sync:  connected \(status.extensionConnected ? "yes" : "no")")
        }
        CLIFormatter.writeStdout(lines.joined(separator: "\n"))
    }

    private static func runDoctor(json: Bool) async {
        var checks: [DoctorCheck] = []
        let helper = CLIHelperClient()
        var helperStatus: HelperStatus?
        do {
            let status = try await helper.prepare()
            helperStatus = status
            checks.append(DoctorCheck(name: "helper", ok: true, detail: "Reachable (\(status.version)), metering \(status.meteringActive ? "active" : "stopped").", action: nil))
            let dbReadable = FileManager.default.isReadableFile(atPath: status.usageDatabasePath)
            checks.append(DoctorCheck(
                name: "usage-db",
                ok: dbReadable && status.meteringActive,
                detail: "\(status.usageDatabasePath) (\(CLIFormatter.formatBytes(status.usageDatabaseBytes)), readable=\(dbReadable)).",
                action: dbReadable ? nil : "Ensure /Library/Application Support/FreeSnitch/usage.sqlite is mode 0644."
            ))
        } catch let err as CLIError {
            checks.append(DoctorCheck(name: "helper", ok: false, detail: err.message, action: err.remediation))
        } catch {
            checks.append(DoctorCheck(name: "helper", ok: false, detail: error.localizedDescription, action: "Launch /Applications/FreeSnitch.app."))
        }

        let ext = ExtensionProbe.read()
        let extApproved = ext.approval == "approved"
        checks.append(DoctorCheck(
            name: "system-extension",
            ok: extApproved,
            detail: "\(ext.identifier): \(ext.approval) (\(ext.filterConfiguration)).",
            action: extApproved ? nil : "Approve FreeSnitch in System Settings > General > Login Items & Extensions > Network Extensions."
        ))

        if let status = helperStatus {
            let synced = status.extensionConnected && status.extensionStatus?.isReady == true
            checks.append(DoctorCheck(
                name: "extension-sync",
                ok: synced,
                detail: synced
                    ? "NetExt IPC connected, \(status.extensionStatus?.ruleCount ?? 0) rules (gen \(status.extensionStatus?.generation ?? 0))."
                    : "Host app not synced with NetExt yet (connected=\(status.extensionConnected), state=\(status.extensionStatus?.state.rawValue ?? "none")).",
                action: synced ? nil : "Launch /Applications/FreeSnitch.app so it bridges FreeSnitchHelper and FreeSnitchNetExt."
            ))
        }

        let healthy = checks.allSatisfy(\.ok)
        let payload = DoctorPayload(healthy: healthy, checks: checks)
        if json {
            emitJSON(ok: healthy, command: "doctor", data: payload, error: nil)
        } else {
            CLIFormatter.writeStdout("FreeSnitch doctor: \(healthy ? "OK" : "PROBLEMS FOUND")")
            for c in checks {
                let mark = c.ok ? "[ok]" : "[!!]"
                CLIFormatter.writeStdout("  \(mark) \(c.name): \(c.detail)")
                if let action = c.action {
                    CLIFormatter.writeStdout("       -> \(action)")
                }
            }
        }
        if !healthy { exit(Int32(CLIExitCode.operationFailed.rawValue)) }
    }

    private static func runListRules(json: Bool) async throws {
        let helper = CLIHelperClient()
        _ = try await helper.prepare()
        let rules = try await helper.listRules()
        if json {
            emitJSON(ok: true, command: "rules", data: rules, error: nil)
        } else {
            CLIFormatter.writeStdout(CLIFormatter.formatRules(rules))
        }
    }

    private static func runAddRule(_ opts: RuleTargetOptions, action: RuleAction, json: Bool) async throws {
        let helper = CLIHelperClient()
        _ = try await helper.prepare()
        let known = (try? await helper.knownApps()) ?? []
        let appIdentity = try resolveAppTarget(opts.app, knownApps: known)
        let hostTarget = try resolveHostTarget(opts.host)

        let rule = Rule(
            processBundleId: appIdentity.bundleId,
            processPath: appIdentity.path,
            processName: appIdentity.displayName,
            remoteHost: hostTarget.remoteHost,
            remoteIP: hostTarget.remoteIP,
            remotePort: opts.port,
            direction: opts.direction,
            action: action,
            scope: hostTarget.scope,
            priority: action == .allow ? 200 : 100,
            profile: Profile.alwaysName,
            notes: "Added via CLI"
        )
        try await helper.addRule(rule)
        let snapshot = try await helper.authoritativeSnapshot()
        let sync = await deliverSnapshot(snapshot, helper: helper)

        let payload = RuleChangePayload(
            operation: action == .deny ? "block" : "allow",
            rule: rule,
            removedId: nil,
            extensionSynced: sync.isReady,
            extensionState: sync.state.rawValue,
            extensionGeneration: sync.generation,
            extensionMessage: sync.message
        )
        if json {
            emitJSON(ok: true, command: payload.operation, data: payload, error: nil)
        } else {
            let shortId = String(rule.id.uuidString.prefix(8)).lowercased()
            let appLabel = rule.processName ?? rule.processBundleId ?? rule.processPath ?? "*"
            let hostLabel = rule.remoteHost ?? rule.remoteIP ?? "*"
            let syncNote = sync.isReady ? "active in NetExt (gen \(sync.generation ?? snapshot.generation))" : "saved (NetExt: \(sync.message ?? sync.state.rawValue))"
            CLIFormatter.writeStdout("\(action == .deny ? "Blocked" : "Allowed") \(appLabel) -> \(hostLabel) [id \(shortId)] — \(syncNote)")
        }
    }

    private static func runUnblock(_ idSpec: String, json: Bool) async throws {
        let helper = CLIHelperClient()
        _ = try await helper.prepare()
        let rules = try await helper.listRules()
        let needle = idSpec.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let matches = rules.filter { $0.id.uuidString.lowercased() == needle || $0.id.uuidString.lowercased().hasPrefix(needle) }
        guard !matches.isEmpty else {
            throw CLIError(.operationFailed, message: "No rule matches `\(idSpec)`.", remediation: "Run `freesnitch rules` to list current rule IDs.")
        }
        guard matches.count == 1, let target = matches.first else {
            let ids = matches.map { String($0.id.uuidString.prefix(12)).lowercased() }.joined(separator: ", ")
            throw CLIError(.invalidArgument, message: "Ambiguous rule ID prefix `\(idSpec)` (matches: \(ids)).")
        }

        try await helper.removeRule(target.id)
        let snapshot = try await helper.authoritativeSnapshot()
        let sync = await deliverSnapshot(snapshot, helper: helper)
        let payload = RuleChangePayload(
            operation: "unblock",
            rule: nil,
            removedId: target.id.uuidString,
            extensionSynced: sync.isReady,
            extensionState: sync.state.rawValue,
            extensionGeneration: sync.generation,
            extensionMessage: sync.message
        )
        if json {
            emitJSON(ok: true, command: "unblock", data: payload, error: nil)
        } else {
            let shortId = String(target.id.uuidString.prefix(8)).lowercased()
            let syncNote = sync.isReady ? "synced to NetExt (gen \(sync.generation ?? snapshot.generation))" : "removed (NetExt: \(sync.message ?? sync.state.rawValue))"
            CLIFormatter.writeStdout("Removed rule \(shortId) — \(syncNote)")
        }
    }

    // MARK: - Snapshot delivery & target resolution

    private static func deliverSnapshot(_ snapshot: SharedRuleBridge.Snapshot, helper: CLIHelperClient) async -> SharedRuleBridge.SnapshotStatus {
        // 1. Try direct CLI -> NetExt XPC first for immediate synchronous enforcement.
        if let direct = try? await CLIExtensionClient().updateSnapshot(snapshot), direct.isReady {
            return direct
        }
        // 2. Otherwise wait briefly for the headless host app (notified by helper) to confirm sync.
        for _ in 0..<15 {
            if let status = try? await helper.prepare(timeout: 2),
               let extStatus = status.extensionStatus,
               extStatus.isReady,
               (extStatus.generation ?? 0) >= snapshot.generation {
                return extStatus
            }
            try? await Task.sleep(nanoseconds: 100_000_000)
        }
        if let status = try? await helper.prepare(timeout: 2), let extStatus = status.extensionStatus {
            return extStatus
        }
        return .unavailable("Headless FreeSnitch.app is not connected to FreeSnitchNetExt.")
    }

    private struct ResolvedApp {
        let bundleId: String?
        let path: String?
        let displayName: String?
    }

    private static func resolveAppTarget(_ raw: String, knownApps: [KnownAppRecord]) throws -> ResolvedApp {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed == "*" || trimmed.lowercased() == "any" {
            return ResolvedApp(bundleId: nil, path: nil, displayName: nil)
        }

        // 1. Absolute path
        if trimmed.hasPrefix("/") {
            if trimmed.hasSuffix(".app"), let bundle = Bundle(path: trimmed), let bid = bundle.bundleIdentifier {
                let name = (bundle.object(forInfoDictionaryKey: "CFBundleDisplayName") as? String)
                    ?? (bundle.object(forInfoDictionaryKey: "CFBundleName") as? String)
                    ?? ((trimmed as NSString).lastPathComponent as NSString).deletingPathExtension
                return ResolvedApp(bundleId: bid, path: nil, displayName: name)
            }
            let resolvedPath = URL(fileURLWithPath: trimmed).resolvingSymlinksInPath().path
            return ResolvedApp(bundleId: nil, path: resolvedPath, displayName: (resolvedPath as NSString).lastPathComponent)
        }

        // 2. Known app from UsageStore (exact displayName or bundleId)
        if let match = knownApps.first(where: {
            $0.displayName.caseInsensitiveCompare(trimmed) == .orderedSame
                || ($0.bundleId?.caseInsensitiveCompare(trimmed) == .orderedSame)
        }) {
            if let bid = match.bundleId, !bid.isEmpty {
                return ResolvedApp(bundleId: bid, path: nil, displayName: match.displayName)
            }
            if let path = match.path, !path.isEmpty {
                return ResolvedApp(bundleId: nil, path: path, displayName: match.displayName)
            }
        }

        // 3. Bundle identifier lookup via LaunchServices
        if trimmed.contains("."), let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: trimmed) {
            let name = (Bundle(url: url)?.object(forInfoDictionaryKey: "CFBundleName") as? String) ?? trimmed
            return ResolvedApp(bundleId: trimmed, path: nil, displayName: name)
        }

        // 4. Installed .app bundle by name
        let appDirs = ["/Applications", "/System/Applications", "/System/Applications/Utilities",
                       (NSHomeDirectory() as NSString).appendingPathComponent("Applications")]
        for dir in appDirs {
            guard let entries = try? FileManager.default.contentsOfDirectory(atPath: dir) else { continue }
            for entry in entries where entry.hasSuffix(".app") {
                let stem = (entry as NSString).deletingPathExtension
                if stem.caseInsensitiveCompare(trimmed) == .orderedSame {
                    let full = (dir as NSString).appendingPathComponent(entry)
                    if let bundle = Bundle(path: full), let bid = bundle.bundleIdentifier {
                        return ResolvedApp(bundleId: bid, path: nil, displayName: stem)
                    }
                    return ResolvedApp(bundleId: nil, path: full, displayName: stem)
                }
            }
        }

        // 5. Executable on PATH (e.g. `curl`, `ssh`, `node`)
        let pathEnv = ProcessInfo.processInfo.environment["PATH"] ?? "/usr/local/bin:/usr/bin:/bin:/opt/homebrew/bin"
        let searchDirs = pathEnv.split(separator: ":").map(String.init) + ["/usr/bin", "/bin", "/usr/sbin", "/opt/homebrew/bin", "/usr/local/bin"]
        for dir in searchDirs {
            let candidate = (dir as NSString).appendingPathComponent(trimmed)
            if FileManager.default.isExecutableFile(atPath: candidate) {
                let resolved = URL(fileURLWithPath: candidate).resolvingSymlinksInPath().path
                return ResolvedApp(bundleId: nil, path: resolved, displayName: trimmed)
            }
        }

        // 6. If it looks like a reverse-DNS bundle ID even if app isn't installed right now
        if trimmed.split(separator: ".").count >= 3 && !trimmed.contains(" ") {
            return ResolvedApp(bundleId: trimmed, path: nil, displayName: trimmed)
        }

        throw CLIError(
            .invalidArgument,
            message: "Could not resolve app `\(trimmed)` to a bundle ID or executable path.",
            remediation: "Pass an installed app name (e.g. Safari), a bundle ID (com.apple.Safari), an executable path (/usr/bin/curl), or `*` for all apps."
        )
    }

    private struct ResolvedHost {
        let remoteHost: String?
        let remoteIP: String?
        let scope: RuleScope
    }

    private static func resolveHostTarget(_ raw: String) throws -> ResolvedHost {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if trimmed == "*" || trimmed == "any" {
            return ResolvedHost(remoteHost: nil, remoteIP: nil, scope: .process)
        }
        let base = trimmed.hasPrefix("*.") ? String(trimmed.dropFirst(2)) : trimmed
        guard let kind = PFHostValidator.kind(for: base) else {
            throw CLIError(.invalidArgument, message: "Invalid host `\(raw)`: \(PFHostValidator.rejectionReason(for: base)).")
        }
        switch kind {
        case .hostname:
            return ResolvedHost(remoteHost: trimmed, remoteIP: nil, scope: .domain)
        case .ip, .cidr:
            guard !trimmed.hasPrefix("*.") else {
                throw CLIError(.invalidArgument, message: "Wildcard `*.` cannot be used with an IP or CIDR.")
            }
            return ResolvedHost(remoteHost: nil, remoteIP: trimmed, scope: .ip)
        }
    }

    private static func emitJSON<T: Encodable>(ok: Bool, command: String, data: T?, error: CLIJSONError?) {
        let envelope = CLIJSONEnvelope(ok: ok, command: command, data: data, error: error)
        FileHandle.standardOutput.write(CLIFormatter.encodeJSON(envelope))
        FileHandle.standardOutput.write(Data("\n".utf8))
    }
}
