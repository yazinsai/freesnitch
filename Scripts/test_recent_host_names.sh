#!/usr/bin/env bash
# Checks RecentHostNames: (pid, ip, port) > (appKey, ip) > (ip) precedence,
# port-53 DNS exclusion, invalid/wildcard IP refusal, expiry, and capacity bounds.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-recent-names.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/verify.swift" <<'SWIFT'
import Foundation

@main
struct Verify {
    static var failures = 0

    static func check(_ name: String, _ condition: Bool) {
        print("recent names harness: \(condition ? "PASS" : "FAIL"): \(name)")
        if !condition { failures += 1 }
    }

    static func flow(pid: Int32, bundle: String?, host: String, ip: String, port: Int, at date: Date) -> FlowObservation {
        FlowObservation(
            connection: Connection(pid: pid, processName: "App", processPath: "/Applications/App.app/Contents/MacOS/App",
                                   processBundleId: bundle, remoteHost: host, remoteIP: ip, remotePort: port),
            observedAt: date
        )
    }

    static func main() {
        let now = Date()
        let names = RecentHostNames(capacity: 8, lifetime: 600)

        names.note(name: "GitHub.com.", for: "185.199.110.153", at: now)
        check("hostname is lowercased and trailing dot stripped", names.name(for: "185.199.110.153", now: now) == "github.com")
        check("hostname expires after TTL", names.name(for: "185.199.110.153", now: now.addingTimeInterval(601)) == nil)

        // Shared CDN IP disambiguation by (pid, ip, port) and (appKey, ip)
        names.note([
            flow(pid: 101, bundle: "com.app.one", host: "alpha.cdn.example", ip: "104.18.5.243", port: 443, at: now),
            flow(pid: 202, bundle: "com.app.two", host: "beta.cdn.example", ip: "104.18.5.243", port: 443, at: now),
            flow(pid: 303, bundle: "com.app.dns", host: "lookup.example", ip: "1.1.1.1", port: 53, at: now),
        ])
        check("pid+ip+port resolves alpha on shared CDN IP",
              names.resolveHost(for: "104.18.5.243", pid: 101, appKey: "com.app.one", port: 443, now: now) == "alpha.cdn.example")
        check("pid+ip+port resolves beta on shared CDN IP",
              names.resolveHost(for: "104.18.5.243", pid: 202, appKey: "com.app.two", port: 443, now: now) == "beta.cdn.example")
        check("appKey+ip resolves alpha for helper child pid",
              names.resolveHost(for: "104.18.5.243", pid: 999, appKey: "com.app.one", port: 443, now: now) == "alpha.cdn.example")
        check("port-53 lookup does not label resolver IP",
              names.name(for: "1.1.1.1", now: now) == nil)
        check("unknown IP falls back to literal IP",
              names.resolveHost(for: "198.51.100.77", now: now) == "198.51.100.77")

        for junk in ["0.0.0.0", "127.0.0.1", "::", "::1", "224.0.0.251", "ff02::fb", "255.255.255.255"] {
            names.note(name: "blocked.example", for: junk, at: now)
            check("\(junk) refused", names.name(for: junk, now: now) == nil)
        }

        for index in 0..<20 {
            names.note(name: "h\(index).example", for: "198.51.100.\(index)", at: now.addingTimeInterval(Double(index)))
        }
        check("cache remains bounded",
              (0..<20).filter { names.name(for: "198.51.100.\($0)", now: now.addingTimeInterval(20)) != nil }.count <= 8)
        check("newest entry survives eviction",
              names.name(for: "198.51.100.19", now: now.addingTimeInterval(20)) == "h19.example")

        if failures > 0 {
            print("recent names harness: \(failures) FAILURES")
            exit(1)
        }
        print("recent names harness: PASS (all checks)")
    }
}
SWIFT

xcrun swiftc -O -sdk "$(xcrun --show-sdk-path)" -target arm64-apple-macos13.0 -parse-as-library \
  -o "$TMP/run" "$ROOT/Sources/Helper/RecentHostNames.swift" "$ROOT"/Sources/Shared/*.swift "$TMP/verify.swift"
"$TMP/run"
