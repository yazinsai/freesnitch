#!/usr/bin/env bash
# Data usage verification, compiled from the real helper and shared sources.
#
# Checks the nettop frame parser, the counter arithmetic that turns nettop's
# cumulative totals into bytes per frame, which app a process's bytes are
# given to, and the store: buckets in local time, ranking, VPN tunnels kept
# out of the totals, retention, recording off, delete, and query bounds. Then
# runs the real meter for a few seconds when nettop is available.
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

    static func sample(_ pid: Int32?, _ name: String, _ bytesIn: Int64, _ bytesOut: Int64) -> UsageCounterSample {
        UsageCounterSample(pid: pid, name: name, bytesIn: bytesIn, bytesOut: bytesOut)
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
        check(UsageFrameParser.isHeader(",bytes_in,bytes_out,"), "the frame header is recognised")
        let browser = UsageFrameParser.sample(from: "Brave Browser H.846,47676580,1293273,")
        equal(browser, sample(846, "Brave Browser H", 47_676_580, 1_293_273), "a truncated name with spaces keeps its pid")
        let spaced = UsageFrameParser.sample(from: "T3 Code (Beta) .833,18136992,511311,\r")
        equal(spaced, sample(833, "T3 Code (Beta)", 18_136_992, 511_311), "a trailing space and a carriage return are dropped")
        let comma = UsageFrameParser.sample(from: "odd,name.12,5,6,")
        equal(comma, sample(12, "odd,name", 5, 6), "a comma inside a name does not shift the numbers")
        check(UsageFrameParser.sample(from: "tcp4 10.0.0.2:52034<->17.188.185.133:5223,11,22,") == nil,
              "a socket row is never read as a process")
        check(UsageFrameParser.sample(from: "launchd.1,,,") == nil, "a row without numbers is skipped")
        check(UsageFrameParser.sample(from: "garbage") == nil, "garbage is skipped")
        check(UsageFrameParser.sample(from: "proc.7,-5,3,") == nil, "a negative counter is refused")
        equal(UsageFrameParser.sample(from: "nopid,10,20,"), sample(nil, "nopid", 10, 20), "a name without a pid still parses")
    }

    static func tracker() {
        var tracker = UsageCounterTracker()
        var t: TimeInterval = 100
        equal(tracker.ingest([sample(1, "a", 1_000_000_000, 5)], at: t).count, 0, "the first frame is only a baseline")
        t += 5
        equal(tracker.ingest([sample(1, "a", 1_000_000_100, 5), sample(2, "late", 9_000_000, 9)], at: t).count, 0,
              "a process listed a frame late is still baseline")
        t += 5
        var deltas = tracker.ingest([sample(1, "a", 1_000_000_600, 25), sample(2, "late", 9_000_000, 9)], at: t)
        equal(deltas.map(\.bytesIn), [500], "the bytes since the last frame are counted, idle processes are not")
        equal(deltas.first?.bytesOut, 20, "upload is counted the same way")
        t += 5
        deltas = tracker.ingest([sample(1, "a", 1_000_000_600, 25), sample(3, "curl", 4_000, 300)], at: t)
        equal(deltas.map(\.bytesIn), [4_000], "a process that starts after the baseline counts in full")
        t += 5
        deltas = tracker.ingest([sample(3, "curl", 1_000, 10)], at: t)
        equal(deltas.map(\.bytesIn), [1_000], "a counter that went down was restarted, so what it holds is new")
        t += 5
        _ = tracker.ingest([], at: t)
        t += 5
        deltas = tracker.ingest([sample(1, "a", 1_000_001_600, 25)], at: t)
        equal(deltas.map(\.bytesIn), [1_000], "a process that skipped a frame continues from its last counter")
        t += 5
        deltas = tracker.ingest([sample(1, "a", 1_000_001_600 + 900_000_000_000, 25)], at: t)
        check(deltas.isEmpty, "an implausible jump is dropped rather than drawn")
        t += 5
        deltas = tracker.ingest([sample(1, "a", 1_000_001_600 + 900_000_000_100, 25)], at: t)
        equal(deltas.map(\.bytesIn), [100], "counting resumes from the new counter after a glitch")
        t += 5
        deltas = tracker.ingest([sample(4, "dup", 10, 0), sample(4, "dup", 10, 0)], at: t)
        equal(deltas.count, 1, "a process listed twice in one frame is counted once")
        tracker.reset()
        deltas = tracker.ingest([sample(1, "a", 5_000_000_000_000, 25)], at: t + 5)
        check(deltas.isEmpty && !tracker.isWarm, "a restarted meter takes a new baseline")
    }

    static func resolver() {
        let resolver = UsageAppResolver()
        let paths: [Int32: String] = [
            10: "/Applications/Brave Browser.app/Contents/Frameworks/Brave Browser Framework.framework/Versions/1/Helpers/Brave Browser Helper.app/Contents/MacOS/Brave Browser Helper",
            11: "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
            20: "/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking",
            21: "/Applications/Safari.app/Contents/MacOS/Safari",
            30: "/Applications/Xcode.app/Contents/Developer/usr/bin/git",
            40: "/Library/SystemExtensions/EF13/ch.protonvpn.mac.WireGuard-Extension.systemextension/Contents/MacOS/ch.protonvpn.mac.WireGuard-Extension",
            41: "/Applications/WireGuard.app/Contents/PlugIns/WireGuardNetworkExtension.appex/Contents/MacOS/WireGuardNetworkExtension",
            50: "/usr/bin/curl",
            60: "/opt/homebrew/bin/cloudflared",
            61: "/Applications/T3 Code.app/Contents/MacOS/T3 Code",
            70: "/Applications/Odd.app/Contents/MacOS/Odd"
        ]
        let responsible: [Int32: Int32] = [10: 11, 20: 21, 60: 61, 50: 61]
        let bundles: [String: UsageAppResolver.BundleInfo] = [
            "/Applications/Brave Browser.app": .init(identifier: "com.brave.Browser", displayName: "Brave Browser"),
            "/Applications/Safari.app": .init(identifier: "com.apple.Safari", displayName: "Safari"),
            "/Applications/Xcode.app": .init(identifier: "com.apple.dt.Xcode", displayName: "Xcode"),
            "/Library/SystemExtensions/EF13/ch.protonvpn.mac.WireGuard-Extension.systemextension":
                .init(identifier: "ch.protonvpn.mac.WireGuard-Extension", displayName: "ProtonVPN WireGuard",
                      networkProviders: ["com.apple.networkextension.packet-tunnel"]),
            "/Applications/WireGuard.app/Contents/PlugIns/WireGuardNetworkExtension.appex":
                .init(identifier: "com.wireguard.macos.network-extension", displayName: nil,
                      networkProviders: ["com.apple.networkextension.packet-tunnel"]),
            "/Applications/WireGuard.app": .init(identifier: "com.wireguard.macos", displayName: "WireGuard"),
            "/Applications/T3 Code.app": .init(identifier: "com.t3.code", displayName: "T3 Code")
        ]
        resolver.executablePath = { paths[$0] }
        resolver.responsiblePID = { responsible[$0] }
        resolver.readBundle = { bundles[$0] }

        let helper = resolver.identity(for: sample(10, "Brave Browser H", 1, 1))
        equal(helper.key, "com.brave.Browser", "a browser's nested helper belongs to the browser")
        equal(helper.displayName, "Brave Browser", "and carries the browser's name")
        equal(helper.kind, .app, "and is an app")
        let webkit = resolver.identity(for: sample(20, "com.apple.WebKi", 1, 1))
        equal(webkit.key, "com.apple.Safari", "a system XPC service belongs to the app that launched it")
        let git = resolver.identity(for: sample(30, "git", 1, 1))
        equal(git.key, "process:git", "a developer tool inside Xcode is not Xcode")
        let vpn = resolver.identity(for: sample(40, "ch.protonvpn.ma", 1, 1))
        equal(vpn.kind, .tunnel, "a packet tunnel system extension is a tunnel")
        equal(vpn.displayName, "ProtonVPN WireGuard", "and is named after its bundle")
        let appex = resolver.identity(for: sample(41, "WireGuardNetwor", 1, 1))
        equal(appex.kind, .tunnel, "a packet tunnel app extension is a tunnel, not its app")
        check(appex.key != "com.wireguard.macos", "and does not share the app's row")
        let curl = resolver.identity(for: sample(50, "curl", 1, 1))
        equal(curl.key, "process:curl", "a command line tool is not given to the app that ran it")
        equal(curl.path, "/usr/bin/curl", "and keeps its path")
        let tunnelled = resolver.identity(for: sample(60, "cloudflared", 1, 1))
        equal(tunnelled.displayName, "cloudflared", "a daemon is named after its executable")
        let gone = resolver.identity(for: sample(99_999, "curl", 1, 1))
        equal(gone.key, "process:curl", "a process gone before its frame is named as last time")
        let unknown = resolver.identity(for: sample(99_998, "mystery", 1, 1))
        equal(unknown.key, "process:mystery", "an unknown dead process falls back to its nettop name")
        let kernel = resolver.identity(for: sample(0, "kernel_task", 1, 1))
        equal(kernel.displayName, "macOS", "the kernel reads as macOS")
        let odd = resolver.identity(for: sample(70, "Odd", 1, 1))
        equal(odd.key, "/Applications/Odd.app", "an app without an identifier is keyed by its bundle path")
        equal(odd.displayName, "Odd", "and named after it")
    }

    static func identity(_ key: String, _ name: String, kind: UsageAppKind = .app) -> UsageAppIdentity {
        UsageAppIdentity(key: key, displayName: name, bundleId: kind == .app ? key : nil, path: nil, kind: kind)
    }

    static func store() {
        let root = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("freesnitch-usage-harness-\(UUID().uuidString)")
        let support = root.appendingPathComponent("Application Support")
        try! FileManager.default.createDirectory(at: support, withIntermediateDirectories: true,
                                                 attributes: [.posixPermissions: 0o755])
        defer { try? FileManager.default.removeItem(at: root) }
        let path = support.appendingPathComponent("Insights/usage.sqlite").path
        // A half-hour zone: local hours and days must not be UTC ones.
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "Asia/Kolkata")!
        let store: UsageStore
        do {
            store = try UsageStore(path: path, expectedUID: getuid(), calendar: calendar)
        } catch {
            check(false, "store opens: \(error)")
            return
        }
        var info = stat()
        check(lstat(path, &info) == 0 && (info.st_mode & 0o777) == 0o600, "the database is private (0600)")
        check(lstat((path as NSString).deletingLastPathComponent, &info) == 0 && (info.st_mode & 0o777) == 0o700,
              "its directory is private (0700)")

        // 2026-11-15 10:00 local is 04:30 UTC.
        let tenLocal = calendar.date(from: DateComponents(year: 2026, month: 11, day: 15, hour: 10))!
        let now = tenLocal.addingTimeInterval(2 * 3600)
        let browser = identity("com.brave.Browser", "Brave Browser")
        let sync = identity("com.syncthing", "Syncthing")
        let vpn = identity("tunnel:ch.protonvpn", "ProtonVPN WireGuard", kind: .tunnel)
        let curl = identity("process:curl", "curl", kind: .process)

        store.add([UsageDelta(identity: browser, bytesIn: 1_000, bytesOut: 100),
                   UsageDelta(identity: vpn, bytesIn: 5_000, bytesOut: 5_000)], at: tenLocal.addingTimeInterval(10))
        store.add([UsageDelta(identity: browser, bytesIn: 2_000, bytesOut: 200)], at: tenLocal.addingTimeInterval(50))
        store.add([UsageDelta(identity: sync, bytesIn: 10, bytesOut: 9_000)], at: tenLocal.addingTimeInterval(65))
        store.add([UsageDelta(identity: curl, bytesIn: 700, bytesOut: 7)], at: tenLocal.addingTimeInterval(3_700))
        // Yesterday, and last month.
        store.add([UsageDelta(identity: browser, bytesIn: 40_000, bytesOut: 0)], at: tenLocal.addingTimeInterval(-86_400))
        store.add([UsageDelta(identity: sync, bytesIn: 0, bytesOut: 77_000)], at: tenLocal.addingTimeInterval(-20 * 86_400))
        try! store.flush(now: now)

        func report(_ since: Date, _ until: Date, _ bucket: UsageBucket) -> UsageReport? {
            do { return try store.report(for: UsageQuery(since: since, until: until, bucket: bucket), now: now) }
            catch { check(false, "query \(bucket) answered: \(error)"); return nil }
        }

        if let minutes = report(tenLocal, tenLocal.addingTimeInterval(3_600), .minute) {
            equal(minutes.apps.map(\.appKey), ["tunnel:ch.protonvpn", "com.syncthing", "com.brave.Browser"],
                  "apps are ranked by total in the range")
            let browserRow = minutes.apps.first { $0.appKey == "com.brave.Browser" }
            equal(browserRow?.bytesIn, 3_000, "a minute's deltas are added together")
            equal(browserRow?.bytesOut, 300, "upload too")
            equal(browserRow?.displayName, "Brave Browser", "the app's name comes back with its bytes")
            equal(minutes.apps.first?.kind, .tunnel, "a tunnel is marked as one")
            let tunnelIndex = minutes.apps.firstIndex { $0.kind == .tunnel }
            check(!minutes.points.contains { $0.app == tunnelIndex }, "a tunnel is never drawn into the chart")
            let starts = Set(minutes.points.map(\.bucketStart))
            equal(starts, [tenLocal, tenLocal.addingTimeInterval(60)], "minutes are bucketed by minute")
            equal(minutes.points.filter { $0.bucketStart == tenLocal }.map(\.bytesIn).reduce(0, +), 3_000,
                  "the first minute holds the browser's two deltas")
            check(minutes.recordingEnabled, "recording is on by default")
        }
        if let hours = report(tenLocal.addingTimeInterval(-3_600), tenLocal.addingTimeInterval(2 * 3_600), .hour) {
            let starts = Set(hours.points.map(\.bucketStart))
            equal(starts, [tenLocal, tenLocal.addingTimeInterval(3_600)], "hours are local hours, even at +05:30")
            equal(hours.apps.first { $0.appKey == "process:curl" }?.bytesIn, 700, "a process has its own row")
        }
        let todayStart = calendar.startOfDay(for: tenLocal)
        if let days = report(calendar.date(byAdding: .day, value: -6, to: todayStart)!,
                             calendar.date(byAdding: .day, value: 1, to: todayStart)!, .day) {
            let starts = Set(days.points.map(\.bucketStart))
            equal(starts, [todayStart, calendar.date(byAdding: .day, value: -1, to: todayStart)!],
                  "days are local days")
            equal(days.apps.first { $0.appKey == "com.brave.Browser" }?.bytesIn, 43_000, "a week adds its days")
        }
        let monthStart = calendar.dateInterval(of: .month, for: tenLocal)!.start
        if let months = report(calendar.date(byAdding: .month, value: -11, to: monthStart)!,
                               calendar.date(byAdding: .month, value: 1, to: monthStart)!, .month) {
            let starts = Set(months.points.map(\.bucketStart))
            equal(starts, [monthStart, calendar.date(byAdding: .month, value: -1, to: monthStart)!],
                  "a year is drawn by local month")
            equal(months.apps.first { $0.appKey == "com.syncthing" }?.bytesOut, 86_000, "a year adds its months")
            check(months.measuringSince != nil, "the report says since when it has measured")
        }

        // More apps than one report lists: the rest are folded, not dropped.
        let many = (0..<(UsageLimits.maxListedApps + 5)).map {
            UsageDelta(identity: identity("app.\($0)", "App \($0)"), bytesIn: Int64(1_000 + $0), bytesOut: 0)
        }
        store.add(many, at: now.addingTimeInterval(-30))
        if let crowded = report(now.addingTimeInterval(-600), now, .minute) {
            equal(crowded.apps.count, UsageLimits.maxListedApps, "a report lists a bounded number of apps")
            equal(crowded.other?.bytesIn, (0..<5).map { Int64(1_000 + $0) }.reduce(0, +),
                  "the smallest apps are folded into one row")
            check(crowded.points.contains { $0.app == UsagePoint.otherIndex }, "and drawn as one series")
        }

        // Recording off.
        try! store.setRecordingEnabled(false)
        store.add([UsageDelta(identity: browser, bytesIn: 123_456, bytesOut: 0)], at: now.addingTimeInterval(-5))
        if let off = report(now.addingTimeInterval(-60), now, .minute) {
            check(!off.recordingEnabled, "the report says recording is off")
            check(!off.apps.contains { $0.bytesIn == 123_456 }, "nothing is recorded while it is off")
        }
        try! store.setRecordingEnabled(true)

        // Retention: minute detail goes after two days, the day stays.
        try! store.prune(now: tenLocal.addingTimeInterval(3 * 86_400))
        let later = tenLocal.addingTimeInterval(3 * 86_400)
        if let pruned = try? store.report(for: UsageQuery(since: tenLocal, until: tenLocal.addingTimeInterval(3_600),
                                                          bucket: .minute), now: later) {
            check(pruned.apps.isEmpty, "minute buckets are pruned after two days")
        }
        if let kept = try? store.report(for: UsageQuery(since: todayStart, until: calendar.date(byAdding: .day, value: 1, to: todayStart)!,
                                                        bucket: .day), now: later) {
            check(!kept.apps.isEmpty, "day buckets outlive them")
        }

        // Bounds.
        func refused(_ query: UsageQuery, _ label: String) {
            do { _ = try store.report(for: query, now: now); check(false, "\(label) is refused") }
            catch { check(true, "\(label) is refused: \(error.localizedDescription)") }
        }
        refused(UsageQuery(since: now, until: now.addingTimeInterval(-1), bucket: .minute), "an inverted range")
        refused(UsageQuery(since: now.addingTimeInterval(-86_400), until: now, bucket: .minute), "a day of minute bars")
        refused(UsageQuery(since: now.addingTimeInterval(-500 * 86_400), until: now, bucket: .month), "a range over 400 days")
        refused(UsageQuery(since: now.addingTimeInterval(86_400), until: now.addingTimeInterval(2 * 86_400), bucket: .hour),
                "a range that starts in the future")

        // Delete.
        try! store.purge()
        if let empty = report(now.addingTimeInterval(-600), now, .minute) {
            check(empty.apps.isEmpty && empty.points.isEmpty, "delete removes every bucket")
            check(empty.measuringSince == nil, "and forgets since when it measured")
            check(empty.recordingEnabled, "and keeps recording as it was")
        }
        check(lstat(path, &info) == 0 && (info.st_mode & 0o777) == 0o600, "the new database is private again")
        let wal = FileManager.default.fileExists(atPath: path + "-wal")
        check(!wal || (lstat(path + "-wal", &info) == 0 && (info.st_mode & 0o777) == 0o600), "and so is its write-ahead log")
    }

    /// The real meter against the real nettop, when this Mac lets it run.
    static func live() {
        let probe = Process()
        probe.executableURL = URL(fileURLWithPath: "/usr/bin/nettop")
        probe.arguments = ["-P", "-t", "external", "-x", "-L", "1", "-J", "bytes_in,bytes_out"]
        let out = Pipe()
        probe.standardOutput = out
        probe.standardError = Pipe()
        probe.standardInput = Pipe()
        guard (try? probe.run()) != nil else { print("usage harness: SKIP: nettop cannot run here"); return }
        let data = out.fileHandleForReading.readDataToEndOfFile()
        probe.waitUntilExit()
        guard String(decoding: data, as: UTF8.self).contains(",bytes_in") else {
            print("usage harness: SKIP: nettop has no network statistics here")
            return
        }
        let meter = UsageMeter()
        meter.start()
        meter.start()
        Thread.sleep(forTimeInterval: Double(UsageMeter.sampleInterval) * 3 + 2)
        let frames = meter.framesRead
        check(frames >= 2, "the meter reads nettop frames as they are written (\(frames) in \(UsageMeter.sampleInterval * 3 + 2) s)")
        check(meter.isRunning, "starting twice leaves one running meter")
        meter.stop()
        check(!meter.isRunning, "the meter stops")
    }
}
SWIFT

mkdir -p "$TMP/build"
xcrun swiftc -O \
  -sdk "$(xcrun --show-sdk-path)" \
  -target "$(uname -m)-apple-macos13.0" \
  -parse-as-library \
  -module-cache-path "$TMP/module-cache" \
  -o "$TMP/build/run" \
  $(ls "$ROOT"/Sources/Helper/*.swift | grep -v '/main.swift$') \
  "$ROOT"/Sources/Shared/*.swift \
  "$TMP/verify.swift"

"$TMP/build/run"
printf 'usage verification: PASS\n'
