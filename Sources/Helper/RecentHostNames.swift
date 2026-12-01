import Foundation

/// Bounded in-memory cache mapping remote endpoints to hostnames observed by
/// `FilterDataProvider` (`NEFilterSocketFlow.remoteHostname`).
///
/// Lookup prefers exact `(pid, ip, port)` first, then `(appKey, ip)`, then
/// global `(ip)`, so shared CDN IPs stay accurately attributed per app when
/// flow observations are available.
final class RecentHostNames: @unchecked Sendable {
    private struct Entry {
        let name: String
        let seen: Date
    }

    private struct PidEndpointKey: Hashable {
        let pid: Int32
        let ip: String
        let port: Int
    }

    private struct AppIPKey: Hashable {
        let appKey: String
        let ip: String
    }

    private let lock = NSLock()
    private var byPidEndpoint: [PidEndpointKey: Entry] = [:]
    private var byAppIP: [AppIPKey: Entry] = [:]
    private var byIP: [String: Entry] = [:]
    private let capacity: Int
    private let lifetime: TimeInterval

    init(capacity: Int = 8192, lifetime: TimeInterval = 60 * 60) {
        self.capacity = capacity
        self.lifetime = lifetime
    }

    func note(
        name rawName: String,
        for rawIP: String,
        pid: Int32? = nil,
        appKey: String? = nil,
        port: Int? = nil,
        at date: Date = Date()
    ) {
        let name = Self.normalizeHost(rawName)
        let ip = Self.normalizeIP(rawIP)
        guard PFHostValidator.kind(for: name) == .hostname,
              let kind = PFHostValidator.kind(for: ip), kind != .hostname,
              !Self.namesNothing(ip) else { return }

        let entry = Entry(name: name, seen: date)
        lock.lock()
        defer { lock.unlock() }
        byIP[ip] = entry
        if let pid, pid > 0, let port, port > 0 {
            byPidEndpoint[PidEndpointKey(pid: pid, ip: ip, port: port)] = entry
        }
        if let appKey, !appKey.isEmpty {
            byAppIP[AppIPKey(appKey: appKey, ip: ip)] = entry
        }
        if byIP.count > capacity { byIP = evict(byIP, now: date) }
        if byPidEndpoint.count > capacity { byPidEndpoint = evict(byPidEndpoint, now: date) }
        if byAppIP.count > capacity { byAppIP = evict(byAppIP, now: date) }
    }

    /// Records hostnames carried by NetExt flow observations.
    /// Port-53 flows carry the looked-up domain while `remoteIP` is the DNS
    /// resolver, so port 53 is skipped to avoid labelling the resolver IP.
    func note(_ observations: [FlowObservation], resolveAppKey: ((FlowObservation) -> String?)? = nil) {
        for obs in observations where obs.remotePort != 53 {
            let appKey = resolveAppKey?(obs) ?? obs.processBundleId
            note(
                name: obs.remoteHost,
                for: obs.remoteIP,
                pid: obs.pid,
                appKey: appKey,
                port: obs.remotePort,
                at: obs.observedAt
            )
        }
    }

    func name(
        for rawIP: String,
        pid: Int32? = nil,
        appKey: String? = nil,
        port: Int? = nil,
        now: Date = Date()
    ) -> String? {
        let ip = Self.normalizeIP(rawIP)
        guard !ip.isEmpty else { return nil }
        lock.lock()
        defer { lock.unlock() }
        if let pid, pid > 0, let port, port > 0,
           let entry = byPidEndpoint[PidEndpointKey(pid: pid, ip: ip, port: port)],
           now.timeIntervalSince(entry.seen) <= lifetime {
            return entry.name
        }
        if let appKey, !appKey.isEmpty,
           let entry = byAppIP[AppIPKey(appKey: appKey, ip: ip)],
           now.timeIntervalSince(entry.seen) <= lifetime {
            return entry.name
        }
        if let entry = byIP[ip], now.timeIntervalSince(entry.seen) <= lifetime {
            return entry.name
        }
        return nil
    }

    func resolveHost(
        for rawIP: String,
        pid: Int32? = nil,
        appKey: String? = nil,
        port: Int? = nil,
        now: Date = Date()
    ) -> String {
        let ip = Self.normalizeIP(rawIP)
        if let known = name(for: ip, pid: pid, appKey: appKey, port: port, now: now) {
            return known
        }
        return ip.isEmpty ? UsageLimits.unattributedHost : ip
    }

    static func normalizeHost(_ raw: String) -> String {
        var host = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        while host.hasSuffix(".") { host.removeLast() }
        return host
    }

    static func normalizeIP(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return trimmed.split(separator: "%").first.map(String.init) ?? trimmed
    }

    /// Rejects wildcard, loopback, and multicast addresses that never identify
    /// a real remote host.
    static func namesNothing(_ ip: String) -> Bool {
        if ip.contains(":") {
            return ip == "::" || ip == "::1" || ip.hasPrefix("ff")
        }
        guard let first = ip.split(separator: ".").first.flatMap({ Int($0) }) else { return true }
        return first == 0 || first == 127 || first >= 224
    }

    private func evict<K: Hashable>(_ table: [K: Entry], now: Date) -> [K: Entry] {
        let live = table.filter { now.timeIntervalSince($0.value.seen) <= lifetime }
        guard live.count > capacity else { return live }
        let keep = capacity * 3 / 4
        let newest = live.sorted { $0.value.seen > $1.value.seen }.prefix(keep)
        return Dictionary(uniqueKeysWithValues: newest.map { ($0.key, $0.value) })
    }
}
