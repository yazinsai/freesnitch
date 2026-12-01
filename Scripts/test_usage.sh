#!/usr/bin/env bash
# End-to-end verification of the per-(app, host) bandwidth tracker:
# nettop process+socket parser, conservation-preserving delta accounting,
# app/helper/XPC/tunnel resolution, SQLite (app, host) rollups, filtering,
# tunnel exclusion, retention pruning, non-root read-only queries, and live meter.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-usage.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/verify.swift" <<'SWIFT'
import Foundation

@main
struct UsageHarness {
    static var failures = 0

    static func check(_ condition: Bool, _ message: String) {
        if condition {
            print("usage harness: PASS: \(message)")
        } else {
            failures += 1
            FileHandle.standardError.write(Data("usage harness: FAIL: \(message)\n".utf8))
        }
    }

    static func equal<T: Equatable>(_ actual: T, _ expected: T, _ message: String) {
        check(actual == expected, "\(message) (expected \(expected), got \(actual))")
    }

    static func frame(
        _ pid: Int32?,
        _ name: String,
        _ bytesIn: Int64,
        _ bytesOut: Int64,
        sockets: [UsageSocketSample] = []
    ) -> UsageProcessFrame {
        UsageProcessFrame(
            process: UsageCounterSample(pid: pid, name: name, bytesIn: bytesIn, bytesOut: bytesOut),
            sockets: sockets
        )
    }

    static func sock(_ desc: String, _ ip: String?, _ port: Int?, _ bytesIn: Int64, _ bytesOut: Int64) -> UsageSocketSample {
        UsageSocketSample(descriptor: desc, remoteIP: ip, remotePort: port, bytesIn: bytesIn, bytesOut: bytesOut)
    }

    static func main() {
        parser()
        tracker()
        resolver()
        store()
        live()
        if failures > 0 {
            print("usage harness: \(failures) FAILURES")
            exit(1)
        }
        print("usage harness: PASS (all checks)")
    }

    static func parser() {
        check(UsageFrameParser.isHeader(",bytes_in,bytes_out,"), "header recognised")

        let browser = UsageFrameParser.sample(from: "Brave Browser H.846,47676580,1293273,")
        equal(browser, UsageCounterSample(pid: 846, name: "Brave Browser H", bytesIn: 47_676_580, bytesOut: 1_293_273),
              "truncated process name with spaces keeps pid")

        let spaced = UsageFrameParser.sample(from: "T3 Code (Beta) .833,18136992,511311,\r")
        equal(spaced, UsageCounterSample(pid: 833, name: "T3 Code (Beta)", bytesIn: 18_136_992, bytesOut: 511_311),
              "trailing space and CR dropped")

        let comma = UsageFrameParser.sample(from: "odd,name.12,5,6,")
        equal(comma, UsageCounterSample(pid: 12, name: "odd,name", bytesIn: 5, bytesOut: 6),
              "comma inside process name does not shift columns")

        check(UsageFrameParser.sample(from: "tcp4 10.0.0.2:52034<->17.188.185.133:5223,11,22,") == nil,
              "socket row is not read as a process")
        check(UsageFrameParser.parseLine("launchd.1,,,") == nil, "empty counters skipped")
        check(UsageFrameParser.parseLine("proc.7,-5,3,") == nil, "negative counter refused")

        if case .socket(let s4) = UsageFrameParser.parseLine("tcp4 10.2.0.2:62139<->13.248.212.111:443,13695,7277,") {
            equal(s4.remoteIP, "13.248.212.111", "IPv4 socket parses remote IP")
            equal(s4.remotePort, 443, "IPv4 socket parses remote port")
            equal(s4.bytesIn, 13695, "IPv4 socket bytesIn")
            equal(s4.bytesOut, 7277, "IPv4 socket bytesOut")
        } else {
            check(false, "IPv4 socket line parses")
        }

        if case .socket(let s6) = UsageFrameParser.parseLine("tcp6 fe80::104f:1894:6aa0:bcb%en0.49214<->2606:4700::6812:5f3.443,400,200,") {
            equal(s6.remoteIP, "2606:4700::6812:5f3", "IPv6 socket parses remote IP")
            equal(s6.remotePort, 443, "IPv6 socket parses remote port")
        } else {
            check(false, "IPv6 socket line parses")
        }

        if case .socket(let s6z) = UsageFrameParser.parseLine("tcp6 fe80::1%en0.49214<->fe80::2%en0.49342,100,50,") {
            equal(s6z.remoteIP, "fe80::2", "IPv6 zone stripped")
            equal(s6z.remotePort, 49342, "IPv6 zoned port parsed")
        } else {
            check(false, "IPv6 zoned socket line parses")
        }

        if case .socket(let hostSock) = UsageFrameParser.parseLine("tcp4 10.2.0.2:64565<->ec2-44-217-120-20.compute-1.amazonaws.com:443,5375,4138,") {
            equal(hostSock.remoteIP, "ec2-44-217-120-20.compute-1.amazonaws.com", "hostname socket remote parsed")
            equal(hostSock.remotePort, 443, "hostname socket port parsed")
        } else {
            check(false, "hostname socket line parses")
        }

        if case .socket(let wild) = UsageFrameParser.parseLine("udp4 *:5353<->*:*,28365478,150892,") {
            equal(wild.remoteIP, nil, "wildcard UDP remote has nil remoteIP")
        } else {
            check(false, "wildcard UDP socket parses")
        }
    }

    static func tracker() {
        var tracker = UsageCounterTracker()
        var t: TimeInterval = 100

        // Warmup frames 1 & 2 produce zero deltas
        equal(tracker.ingest([frame(1, "Safari", 1_000_000, 500, sockets: [sock("tcp4 a<->1.1.1.1:443", "1.1.1.1", 443, 1_000_000, 500)])], at: t).deltas.count,
              0, "frame 1 is baseline")
        t += 2
        equal(tracker.ingest([frame(1, "Safari", 1_000_100, 510, sockets: [sock("tcp4 a<->1.1.1.1:443", "1.1.1.1", 443, 1_000_100, 510)])], at: t).deltas.count,
              0, "frame 2 is baseline")
        t += 2

        // Frame 3: socket moves 400 in / 20 out, process moves 500 in / 25 out -> 100 in / 5 out residual
        var res = tracker.ingest([
            frame(1, "Safari", 1_000_600, 535, sockets: [
                sock("tcp4 a<->1.1.1.1:443", "1.1.1.1", 443, 1_000_500, 530)
            ])
        ], at: t)
        equal(res.deltas.count, 1, "active process emitted")
        equal(res.deltas[0].bytesIn, 500, "process bytesIn delta")
        equal(res.deltas[0].bytesOut, 25, "process bytesOut delta")
        let epSumIn = res.deltas[0].endpoints.reduce(Int64(0)) { $0 + $1.bytesIn }
        let epSumOut = res.deltas[0].endpoints.reduce(Int64(0)) { $0 + $1.bytesOut }
        equal(epSumIn, 500, "endpoint sumIn conserves process bytesIn")
        equal(epSumOut, 25, "endpoint sumOut conserves process bytesOut")
        check(res.deltas[0].endpoints.contains(where: { $0.remoteIP == "1.1.1.1" && $0.bytesIn == 400 && $0.bytesOut == 20 }),
              "socket endpoint gets exact delta")
        check(res.deltas[0].endpoints.contains(where: { $0.remoteIP == nil && $0.bytesIn == 100 && $0.bytesOut == 5 }),
              "residual closed-socket bytes attributed to nil/(other)")

        // Conservation clamp: a late-appearing existing socket reports 99999 bytes while process only moved 300
        t += 2
        res = tracker.ingest([
            frame(1, "Safari", 1_000_900, 535, sockets: [
                sock("tcp4 b<->8.8.8.8:443", "8.8.8.8", 443, 99_999, 1_000)
            ])
        ], at: t)
        let clampedIn = res.deltas[0].endpoints.reduce(Int64(0)) { $0 + $1.bytesIn }
        equal(clampedIn, 300, "late-appearing socket clamped to process bytesIn delta")

        // Implausible glitch (>24 Gbit/s) dropped
        t += 2
        res = tracker.ingest([frame(1, "Safari", 1_000_900 + 900_000_000_000, 535)], at: t)
        check(res.deltas.isEmpty, "implausible counter jump dropped")
    }

    static func resolver() {
        let r = UsageAppResolver()
        r.readBundle = { path in
            if path == "/Applications/Google Chrome.app" {
                return .init(identifier: "com.google.Chrome", displayName: "Google Chrome")
            }
            if path == "/Library/SystemExtensions/vpn.systemextension" {
                return .init(identifier: "ch.protonvpn.WireGuard", displayName: "Proton VPN",
                             networkProviders: ["com.apple.networkextension.packet-tunnel"])
            }
            return nil
        }

        let helper = r.resolve(
            executablePath: "/Applications/Google Chrome.app/Contents/Frameworks/Chrome Helper.app/Contents/MacOS/Chrome Helper",
            responsiblePath: nil
        )
        equal(helper.key, "com.google.Chrome", "nested helper folds into parent app")
        equal(helper.kind, .app, "folded helper has kind .app")

        let xpc = r.resolve(
            executablePath: "/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking",
            responsiblePath: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
        )
        equal(xpc.key, "com.google.Chrome", "external XPC service folds into responsible app")

        let vpn = r.resolve(
            executablePath: "/Library/SystemExtensions/vpn.systemextension/Contents/MacOS/vpn",
            responsiblePath: nil
        )
        equal(vpn.kind, .tunnel, "packet-tunnel extension classified as .tunnel")

        let cli = r.resolve(executablePath: "/usr/bin/curl", responsiblePath: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
        equal(cli.key, "process:curl", "CLI tool stays its own process")
        equal(cli.kind, .process, "CLI tool has kind .process")
    }

    static func store() {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("usage-store-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let dbPath = dir.appendingPathComponent("usage.sqlite").path
        var cal = Calendar(identifier: .gregorian)
        cal.timeZone = TimeZone(secondsFromGMT: 0)!

        guard let store = try? UsageStore(path: dbPath, calendar: cal) else {
            check(false, "UsageStore opens")
            return
        }

        let base = Date(timeIntervalSince1970: 1_750_000_200) // aligned near a minute
        let safari = UsageAppIdentity(key: "com.apple.Safari", displayName: "Safari", bundleId: "com.apple.Safari", path: "/Applications/Safari.app", kind: .app)
        let curl = UsageAppIdentity(key: "process:curl", displayName: "curl", bundleId: nil, path: "/usr/bin/curl", kind: .process)
        let vpn = UsageAppIdentity(key: "tunnel:proton", displayName: "Proton VPN", bundleId: "ch.protonvpn", path: nil, kind: .tunnel)

        store.add([
            UsageHostDelta(identity: safari, host: "github.com", bytesIn: 1000, bytesOut: 200),
            UsageHostDelta(identity: safari, host: "api.github.com", bytesIn: 500, bytesOut: 100),
            UsageHostDelta(identity: curl, host: "github.com", bytesIn: 300, bytesOut: 50),
            UsageHostDelta(identity: vpn, host: "185.34.3.75", bytesIn: 1800, bytesOut: 350),
        ], at: base)

        let querySince = base.addingTimeInterval(-3600)
        let queryUntil = base.addingTimeInterval(600)

        // 1. Group by app (tunnel excluded from total!)
        if let byApp = try? store.report(for: UsageQuery(since: querySince, until: queryUntil, groupBy: .app), now: queryUntil) {
            equal(byApp.rows.count, 2, "by-app excludes tunnel by default")
            equal(byApp.totalBytesIn, 1800, "by-app totalBytesIn does not double-count VPN")
            equal(byApp.totalBytesOut, 350, "by-app totalBytesOut does not double-count VPN")
            equal(byApp.rows[0].appName, "Safari", "Safari ranked first")
            equal(byApp.rows[0].bytesIn, 1500, "Safari bytesIn summed across hosts")
            equal(byApp.tunnelRows.count, 1, "excluded tunnel surfaced separately")
        } else {
            check(false, "by-app report succeeded")
        }

        // 2. Group by host + sort by out
        if let byHost = try? store.report(for: UsageQuery(since: querySince, until: queryUntil, groupBy: .host, sortBy: .out), now: queryUntil) {
            equal(byHost.rows.count, 2, "by-host has 2 distinct hosts")
            equal(byHost.rows[0].host, "github.com", "github.com ranked first by outbound bytes")
            equal(byHost.rows[0].bytesIn, 1300, "github.com sums Safari + curl")
            equal(byHost.rows[0].bytesOut, 250, "github.com sums outbound bytes")
        } else {
            check(false, "by-host report succeeded")
        }

        // 3. Group by app-host + host wildcard filter
        if let filtered = try? store.report(for: UsageQuery(since: querySince, until: queryUntil, groupBy: .appHost, appFilter: "safari", hostFilter: "*.github.com"), now: queryUntil) {
            equal(filtered.rows.count, 2, "wildcard *.github.com matches github.com and api.github.com for Safari")
            equal(filtered.totalBytesIn, 1500, "filtered bytesIn accurate")
        } else {
            check(false, "filtered app-host report succeeded")
        }

        // 4. Read-only access works (0o644)
        var st = stat()
        check(lstat(dbPath, &st) == 0 && (st.st_mode & 0o777) == 0o644, "usage.sqlite created with mode 0644")
        if let ro = try? UsageStore(path: dbPath, calendar: cal, readOnly: true),
           let roRep = try? ro.report(for: UsageQuery(since: querySince, until: queryUntil, groupBy: .app), now: queryUntil) {
            equal(roRep.totalBytesIn, 1800, "read-only store reads same totals")
        } else {
            check(false, "read-only store opens and queries")
        }

        // 5. Retention pruning: minute buckets older than 2 days drop, hour buckets stay up to 45d, day buckets up to 400d
        let oldMinute = base.addingTimeInterval(-3 * 86400)
        store.add([UsageHostDelta(identity: curl, host: "old.example", bytesIn: 999, bytesOut: 1)], at: oldMinute)
        try? store.flush(now: base)
        try? store.prune(now: base)
        if let hourView = try? store.report(for: UsageQuery(since: base.addingTimeInterval(-5 * 86400), until: queryUntil, groupBy: .host, hostFilter: "old.example"), now: base) {
            equal(hourView.resolution, .hour, "5d query uses hour resolution")
            equal(hourView.totalBytesIn, 999, "3-day-old traffic survives in hour buckets")
        } else {
            check(false, "hour bucket query succeeded")
        }

        let veryOld = base.addingTimeInterval(-500 * 86400)
        store.add([UsageHostDelta(identity: curl, host: "ancient.example", bytesIn: 777, bytesOut: 1)], at: veryOld)
        try? store.flush(now: base)
        try? store.prune(now: base)
        if let dayView = try? store.report(for: UsageQuery(since: base.addingTimeInterval(-399 * 86400), until: queryUntil, groupBy: .host, hostFilter: "ancient.example"), now: base) {
            equal(dayView.rows.count, 0, "500-day-old traffic pruned completely")
        } else {
            check(false, "day bucket prune check succeeded")
        }
    }

    static func live() {
        let names = RecentHostNames()
        let meter = UsageMeter(recentNames: names)
        meter.start()
        let deadline = Date().addingTimeInterval(6)
        while meter.framesRead < 2 && Date() < deadline {
            Thread.sleep(forTimeInterval: 0.25)
        }
        let frames = meter.framesRead
        meter.stop()
        check(frames >= 1, "live UsageMeter read real nettop frames (frames=\(frames))")
    }
}
SWIFT

xcrun swiftc -O -sdk "$(xcrun --show-sdk-path)" -target arm64-apple-macos13.0 -parse-as-library \
  -lsqlite3 -o "$TMP/run" \
  "$ROOT/Sources/Helper/UsageMeter.swift" \
  "$ROOT/Sources/Helper/UsageStore.swift" \
  "$ROOT/Sources/Helper/RecentHostNames.swift" \
  "$ROOT"/Sources/Shared/*.swift \
  "$TMP/verify.swift"
"$TMP/run"
