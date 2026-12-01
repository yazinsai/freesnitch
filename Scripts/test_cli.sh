#!/usr/bin/env bash
# Tests CLI argument parsing, time specs, table/JSON formatting, and RuleStore persistence.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-cli.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/verify.swift" <<'SWIFT'
import Foundation

@main
struct CLIHarness {
    static var failures = 0

    static func check(_ condition: Bool, _ message: String) {
        if condition {
            print("cli harness: PASS: \(message)")
        } else {
            failures += 1
            FileHandle.standardError.write(Data("cli harness: FAIL: \(message)\n".utf8))
        }
    }

    static func equal<T: Equatable>(_ actual: T, _ expected: T, _ message: String) {
        check(actual == expected, "\(message) (expected \(expected), got \(actual))")
    }

    static func main() {
        var cal = Calendar(identifier: .gregorian)
        cal.timeZone = TimeZone(secondsFromGMT: 0)!
        let now = Date(timeIntervalSince1970: 1_750_000_000)

        // 1. usage command parsing
        if let inv = try? CLIParser.parse(["usage", "--since", "7d", "--by", "app-host", "--sort", "out", "--app", "Safari", "--host", "*.apple.com", "--top", "15", "--json"], now: now, calendar: cal),
           case .usage(let opts) = inv.command {
            equal(inv.json, true, "--json parsed")
            equal(opts.groupBy, .appHost, "--by app-host parsed")
            equal(opts.sortBy, .out, "--sort out parsed")
            equal(opts.appFilter, "Safari", "--app parsed")
            equal(opts.hostFilter, "*.apple.com", "--host parsed")
            equal(opts.top, 15, "--top parsed")
            equal(Int(now.timeIntervalSince(opts.since)), 7 * 86400, "--since 7d parsed")
        } else {
            check(false, "usage flags parsed")
        }

        // 2. YYYY-MM-DD range
        if let inv = try? CLIParser.parse(["usage", "--since", "2026-06-01", "--until", "2026-06-02"], now: now, calendar: cal),
           case .usage(let opts) = inv.command {
            check(opts.until.timeIntervalSince(opts.since) == 2 * 86400, "YYYY-MM-DD until is end of day inclusive")
        } else {
            check(false, "YYYY-MM-DD range parsed")
        }

        // 3. live / block / allow / rules / unblock / status / doctor
        if let inv = try? CLIParser.parse(["live", "--app", "curl", "--once"], now: now, calendar: cal),
           case .live(let opts) = inv.command {
            equal(opts.appFilter, "curl", "live --app parsed")
            equal(opts.once, true, "live --once parsed")
        } else {
            check(false, "live parsed")
        }

        if let inv = try? CLIParser.parse(["block", "curl", "example.com", "--port", "443"], now: now, calendar: cal),
           case .block(let opts) = inv.command {
            equal(opts.app, "curl", "block app parsed")
            equal(opts.host, "example.com", "block host parsed")
            equal(opts.port, 443, "block port parsed")
        } else {
            check(false, "block parsed")
        }

        if let inv = try? CLIParser.parse(["unblock", "abcd1234"], now: now, calendar: cal),
           case .unblock(let id) = inv.command {
            equal(id, "abcd1234", "unblock id parsed")
        } else {
            check(false, "unblock parsed")
        }

        // 4. Formatter output
        equal(CLIFormatter.formatBytes(0), "0 B", "format 0 B")
        equal(CLIFormatter.formatBytes(1536), "1.5 KB", "format 1.5 KB")
        equal(CLIFormatter.formatBytes(10 * 1024 * 1024), "10.0 MB", "format 10.0 MB")

        let report = UsageReport(
            since: now.addingTimeInterval(-3600),
            until: now,
            resolution: .minute,
            groupBy: .appHost,
            measuringSince: now.addingTimeInterval(-3600),
            totalBytesIn: 2048,
            totalBytesOut: 512,
            rows: [UsageRow(appKey: "process:curl", appName: "curl", kind: .process, host: "example.com", bytesIn: 2048, bytesOut: 512)]
        )
        let rendered = CLIFormatter.formatUsageReport(report)
        check(rendered.contains("curl") && rendered.contains("example.com") && rendered.contains("2.0 KB"),
              "usage table contains app, host, and formatted bytes")

        // 5. RuleStore round-trip & default-allow
        let dbPath = FileManager.default.temporaryDirectory.appendingPathComponent("rules-\(UUID().uuidString).sqlite").path
        defer { try? FileManager.default.removeItem(atPath: dbPath) }
        if let store = try? RuleStore(path: dbPath) {
            let session = store.beginPolicySession()
            check(session.epoch == PolicyEpoch.first && session.persisted, "policy session opens at epoch 1")
            let initial = store.activePolicyState()
            equal(initial.mode, .silentAllow, "default mode is silentAllow")
            let rule = Rule(processPath: "/usr/bin/curl", processName: "curl", remoteHost: "example.com", action: .deny)
            if let afterAdd = try? store.saveRule(rule) {
                equal(afterAdd.rules.count, 1, "rule persisted")
                equal(afterAdd.generation, 1, "generation incremented on save")
            } else {
                check(false, "saveRule succeeded")
            }
            if let removed = try? store.removeRule(id: rule.id) {
                equal(removed.removed, true, "rule removed")
                equal(removed.state.rules.count, 0, "rule list empty after remove")
                equal(removed.state.generation, 2, "generation incremented on remove")
            } else {
                check(false, "removeRule succeeded")
            }
        } else {
            check(false, "RuleStore opened")
        }

        if failures > 0 {
            print("cli harness: \(failures) FAILURES")
            exit(1)
        }
        print("cli harness: PASS (all checks)")
    }
}
SWIFT

xcrun swiftc -O -sdk "$(xcrun --show-sdk-path)" -target arm64-apple-macos13.0 -parse-as-library \
  -lsqlite3 -o "$TMP/run" \
  "$ROOT/Sources/CLI/CLIParser.swift" \
  "$ROOT/Sources/CLI/CLIFormatter.swift" \
  "$ROOT"/Sources/Shared/*.swift \
  "$TMP/verify.swift"
"$TMP/run"
