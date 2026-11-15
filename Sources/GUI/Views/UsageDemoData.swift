import Foundation

/// Synthetic data usage for the demo harness, so the page can be reviewed and
/// screenshotted with no helper. Deterministic for a given bar, so a reload
/// draws the same chart. Gated on `FREESNITCH_DEMO` like the rest of the demo.
enum UsageDemoData {
    static var isEnabled: Bool { InsightsDemoData.isEnabled }

    private struct App {
        let key: String
        let name: String
        let bundleId: String?
        let path: String
        let kind: UsageAppKind
        /// Bytes per busy hour.
        let downloadPerHour: Double
        let uploadPerHour: Double
        /// 0 is steady all day, 1 only in waking hours.
        let daytime: Double
        /// Chance that a given hour has a burst, and its size in hours of
        /// ordinary traffic.
        let burstChance: Double
        let burstSize: Double
    }

    private static let apps: [App] = [
        App(key: "company.thebrowser.Browser", name: "Arc", bundleId: "company.thebrowser.Browser",
            path: "/Applications/Arc.app", kind: .app, downloadPerHour: 310_000_000, uploadPerHour: 9_000_000,
            daytime: 0.9, burstChance: 0.12, burstSize: 4),
        App(key: "com.apple.Music", name: "Music", bundleId: "com.apple.Music",
            path: "/System/Applications/Music.app", kind: .app, downloadPerHour: 140_000_000, uploadPerHour: 700_000,
            daytime: 0.8, burstChance: 0.02, burstSize: 2),
        App(key: "com.apple.dt.Xcode", name: "Xcode", bundleId: "com.apple.dt.Xcode",
            path: "/Applications/Xcode.app", kind: .app, downloadPerHour: 30_000_000, uploadPerHour: 1_000_000,
            daytime: 0.95, burstChance: 0.03, burstSize: 60),
        App(key: "com.hnc.Discord", name: "Discord", bundleId: "com.hnc.Discord",
            path: "/Applications/Discord.app", kind: .app, downloadPerHour: 80_000_000, uploadPerHour: 22_000_000,
            daytime: 0.85, burstChance: 0.05, burstSize: 5),
        App(key: "com.apple.Photos", name: "Photos", bundleId: "com.apple.Photos",
            path: "/System/Applications/Photos.app", kind: .app, downloadPerHour: 6_000_000, uploadPerHour: 95_000_000,
            daytime: 0.3, burstChance: 0.04, burstSize: 8),
        App(key: "com.apple.Safari", name: "Safari", bundleId: "com.apple.Safari",
            path: "/Applications/Safari.app", kind: .app, downloadPerHour: 55_000_000, uploadPerHour: 3_000_000,
            daytime: 0.9, burstChance: 0.06, burstSize: 3),
        App(key: "com.anthropic.claudefordesktop", name: "Claude", bundleId: "com.anthropic.claudefordesktop",
            path: "/Applications/Claude.app", kind: .app, downloadPerHour: 24_000_000, uploadPerHour: 8_000_000,
            daytime: 0.95, burstChance: 0.05, burstSize: 2),
        App(key: "com.apple.mail", name: "Mail", bundleId: "com.apple.mail",
            path: "/System/Applications/Mail.app", kind: .app, downloadPerHour: 14_000_000, uploadPerHour: 2_400_000,
            daytime: 0.5, burstChance: 0.05, burstSize: 4),
        App(key: "process:softwareupdated", name: "softwareupdated", bundleId: nil,
            path: "/usr/libexec/softwareupdated", kind: .process, downloadPerHour: 2_000_000, uploadPerHour: 60_000,
            daytime: 0, burstChance: 0.01, burstSize: 400),
        App(key: "net.whatsapp.WhatsApp", name: "WhatsApp", bundleId: "net.whatsapp.WhatsApp",
            path: "/Applications/WhatsApp.app", kind: .app, downloadPerHour: 7_000_000, uploadPerHour: 2_000_000,
            daytime: 0.8, burstChance: 0.04, burstSize: 6),
        App(key: "dev.zed.Zed", name: "Zed", bundleId: "dev.zed.Zed",
            path: "/Applications/Zed.app", kind: .app, downloadPerHour: 3_000_000, uploadPerHour: 1_100_000,
            daytime: 0.95, burstChance: 0.02, burstSize: 10),
        App(key: "process:git", name: "git", bundleId: nil, path: "/usr/bin/git", kind: .process,
            downloadPerHour: 1_500_000, uploadPerHour: 600_000, daytime: 0.95, burstChance: 0.05, burstSize: 20),
        App(key: "process:mDNSResponder", name: "mDNSResponder", bundleId: nil,
            path: "/usr/sbin/mDNSResponder", kind: .process, downloadPerHour: 900_000, uploadPerHour: 300_000,
            daytime: 0, burstChance: 0, burstSize: 0),
        App(key: "tunnel:net.mullvad.vpn.tunnel", name: "Mullvad VPN tunnel", bundleId: "net.mullvad.vpn.tunnel",
            path: "/Library/SystemExtensions/net.mullvad.vpn.tunnel.systemextension", kind: .tunnel,
            downloadPerHour: 210_000_000, uploadPerHour: 40_000_000, daytime: 0.9, burstChance: 0, burstSize: 0)
    ]

    static func report(period: UsagePeriod, interval: DateInterval, now: Date, calendar: Calendar) -> UsageReport {
        let starts = period.bucketStarts(in: interval, calendar: calendar).filter { $0 <= now }
        var totals = [(Int64, Int64)](repeating: (0, 0), count: apps.count)
        var raw: [(Date, Int, Int64, Int64)] = []
        for start in starts {
            let end = min(calendar.date(byAdding: period.bucket.calendarComponent, value: 1, to: start) ?? start, now)
            for (index, app) in apps.enumerated() {
                let bytes = usage(app, index: index, from: start, to: end, calendar: calendar)
                guard bytes.0 > 0 || bytes.1 > 0 else { continue }
                totals[index].0 += bytes.0
                totals[index].1 += bytes.1
                raw.append((start, index, bytes.0, bytes.1))
            }
        }
        let ranked = apps.indices.filter { totals[$0].0 + totals[$0].1 > 0 }
            .sorted { totals[$0].0 + totals[$0].1 > totals[$1].0 + totals[$1].1 }
        var position: [Int: Int] = [:]
        for (rank, index) in ranked.enumerated() { position[index] = rank }
        let rows = ranked.map { index -> UsageAppTotal in
            let app = apps[index]
            return UsageAppTotal(appKey: app.key, displayName: app.name, bundleId: app.bundleId, path: app.path,
                                 kind: app.kind, bytesIn: totals[index].0, bytesOut: totals[index].1, lastSeen: now)
        }
        let points = raw.compactMap { start, index, bytesIn, bytesOut -> UsagePoint? in
            guard let rank = position[index], apps[index].kind != .tunnel else { return nil }
            return UsagePoint(bucketStart: start, app: rank, bytesIn: bytesIn, bytesOut: bytesOut)
        }
        let measuringSince = calendar.date(byAdding: .month, value: -14, to: now)
        return UsageReport(generatedAt: now, rangeStart: interval.start, rangeEnd: interval.end, bucket: period.bucket,
                           recordingEnabled: true, measuringSince: measuringSince, apps: rows, other: nil,
                           points: points)
    }

    /// Hour by hour, so every period adds up to the same story.
    private static func usage(_ app: App, index: Int, from start: Date, to end: Date,
                              calendar: Calendar) -> (Int64, Int64) {
        guard end > start else { return (0, 0) }
        var bytesIn = 0.0
        var bytesOut = 0.0
        var cursor = start
        // A minute bucket is a sixtieth of its hour; longer ones walk hours.
        let step: TimeInterval = end.timeIntervalSince(start) <= 3600 ? end.timeIntervalSince(start) : 3600
        while cursor < end {
            let slice = min(step, end.timeIntervalSince(cursor))
            let hour = Double(calendar.component(.hour, from: cursor))
            let awake = max(0, sin((hour - 7) / 16 * .pi))
            let rhythm = (1 - app.daytime) + app.daytime * awake
            let hourSeed = UInt64(max(0, cursor.timeIntervalSince1970 / 3600))
            let minuteSeed = UInt64(max(0, cursor.timeIntervalSince1970 / 60))
            var factor = rhythm * (0.45 + 1.1 * noise(hourSeed, index, 1))
            if noise(hourSeed, index, 2) < app.burstChance { factor += app.burstSize * noise(hourSeed, index, 3) }
            if slice < 3600 { factor *= 0.3 + 1.4 * noise(minuteSeed, index, 4) }
            bytesIn += app.downloadPerHour * factor * slice / 3600
            bytesOut += app.uploadPerHour * factor * (0.6 + 0.8 * noise(hourSeed, index, 5)) * slice / 3600
            cursor = cursor.addingTimeInterval(slice)
        }
        return (Int64(bytesIn), Int64(bytesOut))
    }

    /// 0..<1, the same for the same inputs.
    private static func noise(_ seed: UInt64, _ index: Int, _ salt: UInt64) -> Double {
        var x = seed &* 0x9E37_79B9_7F4A_7C15 ^ UInt64(index + 1) &* 0xBF58_476D_1CE4_E5B9 ^ salt &* 0x94D0_49BB_1331_11EB
        x ^= x >> 30; x = x &* 0xBF58_476D_1CE4_E5B9
        x ^= x >> 27; x = x &* 0x94D0_49BB_1331_11EB
        x ^= x >> 31
        return Double(x >> 11) / Double(1 << 53)
    }
}
