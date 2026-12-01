import Foundation
import Darwin

/// One process header row from `nettop -t external -x -L 0 -J bytes_in,bytes_out`.
struct UsageCounterSample: Hashable {
    let pid: Int32?
    let name: String
    let bytesIn: Int64
    let bytesOut: Int64
}

/// One socket row underneath a process header in `nettop` output.
struct UsageSocketSample: Hashable {
    /// Raw socket descriptor (e.g. `"tcp4 10.2.0.2:62139<->13.248.212.111:443"`).
    let descriptor: String
    let remoteIP: String?
    let remotePort: Int?
    let bytesIn: Int64
    let bytesOut: Int64
}

/// One process plus the socket rows emitted directly beneath it in a single nettop frame.
struct UsageProcessFrame: Hashable {
    let process: UsageCounterSample
    var sockets: [UsageSocketSample]
}

enum UsageFrameLine: Equatable {
    case header
    case process(UsageCounterSample)
    case socket(UsageSocketSample)
}

/// Parses CSV lines emitted by `nettop -t external -x -L 0 -J bytes_in,bytes_out`.
enum UsageFrameParser {
    private static let socketFamilies = ["tcp4 ", "tcp6 ", "udp4 ", "udp6 "]

    static func isHeader(_ line: String) -> Bool {
        line.hasPrefix(",bytes_in")
    }

    static func parseLine(_ rawLine: String) -> UsageFrameLine? {
        let line = rawLine.hasSuffix("\r") ? String(rawLine.dropLast()) : rawLine
        if isHeader(line) { return .header }
        var parts = line.split(separator: ",", omittingEmptySubsequences: false)
        if parts.last?.isEmpty == true { parts.removeLast() }
        guard parts.count >= 3 else { return nil }
        let identifier = parts[0..<(parts.count - 2)].joined(separator: ",")
        guard !identifier.isEmpty else { return nil }

        for family in socketFamilies where identifier.hasPrefix(family) {
            guard let bytesOut = Int64(parts[parts.count - 1]),
                  let bytesIn = Int64(parts[parts.count - 2]),
                  bytesIn >= 0, bytesOut >= 0 else { return nil }
            let endpoint = parseRemoteEndpoint(identifier: identifier, family: family)
            return .socket(UsageSocketSample(
                descriptor: identifier,
                remoteIP: endpoint?.ip,
                remotePort: endpoint?.port,
                bytesIn: bytesIn,
                bytesOut: bytesOut
            ))
        }

        guard let bytesOut = Int64(parts[parts.count - 1]),
              let bytesIn = Int64(parts[parts.count - 2]),
              bytesIn >= 0, bytesOut >= 0 else { return nil }
        var name = identifier
        var pid: Int32?
        if let dot = identifier.lastIndex(of: "."),
           let parsed = Int32(identifier[identifier.index(after: dot)...]), parsed >= 0 {
            pid = parsed
            name = String(identifier[..<dot])
        }
        name = name.trimmingCharacters(in: .whitespaces)
        guard !name.isEmpty else { return nil }
        return .process(UsageCounterSample(pid: pid, name: name, bytesIn: bytesIn, bytesOut: bytesOut))
    }

    /// Backwards-compatible helper for process-only parsing tests.
    static func sample(from rawLine: String) -> UsageCounterSample? {
        guard case .process(let sample) = parseLine(rawLine) else { return nil }
        return sample
    }

    /// Extracts `(remoteIP, remotePort)` from `nettop` socket descriptors:
    /// - `tcp4 10.2.0.2:62139<->13.248.212.111:443`
    /// - `tcp6 fe80::104f:1894:6aa0:bcb%en0.49214<->fe80::1cf8:4713:d53a:7e8a%en0.49342`
    /// - `udp4 *:5353<->*:*` -> `nil` (wildcard remote)
    static func parseRemoteEndpoint(identifier: String, family: String) -> (ip: String, port: Int)? {
        guard let arrow = identifier.range(of: "<->") else { return nil }
        let remote = String(identifier[arrow.upperBound...]).trimmingCharacters(in: .whitespaces)
        guard !remote.isEmpty, remote != "*:*", remote != "*.*" else { return nil }

        let isIPv6 = family.hasPrefix("tcp6") || family.hasPrefix("udp6")
        let hostPart: String
        let portPart: String
        if isIPv6 {
            guard let dot = remote.lastIndex(of: ".") else { return nil }
            hostPart = String(remote[..<dot])
            portPart = String(remote[remote.index(after: dot)...])
        } else {
            guard let colon = remote.lastIndex(of: ":") else { return nil }
            hostPart = String(remote[..<colon])
            portPart = String(remote[remote.index(after: colon)...])
        }

        guard hostPart != "*", portPart != "*",
              let port = Int(portPart), port >= 0, port <= 65535 else { return nil }
        let clean = RecentHostNames.normalizeIP(hostPart)
        guard !clean.isEmpty, let kind = PFHostValidator.kind(for: clean) else { return nil }
        switch kind {
        case .ip:
            guard !RecentHostNames.namesNothing(clean) else { return nil }
            return (clean, port)
        case .hostname:
            return (RecentHostNames.normalizeHost(clean), port)
        case .cidr:
            return nil
        }
    }
}

/// Turns nettop's cumulative per-process and per-socket counters into bounded,
/// conservation-preserving byte deltas.
///
/// Conservation invariant: for every process in a frame, the sum of its
/// emitted endpoint deltas (including the optional residual `remoteIP == nil`
/// bucket for closed short-lived sockets or unconnected UDP) equals its
/// process-level delta. Late-appearing existing sockets can never create a
/// phantom spike larger than the process delta.
struct UsageCounterTracker {
    struct ProcessKey: Hashable {
        let pid: Int32?
        let name: String
    }

    struct SocketKey: Hashable {
        let process: ProcessKey
        let descriptor: String
    }

    struct EndpointDelta: Hashable {
        let remoteIP: String?
        let remotePort: Int?
        let bytesIn: Int64
        let bytesOut: Int64
    }

    struct ProcessDelta: Hashable {
        let sample: UsageCounterSample
        let bytesIn: Int64
        let bytesOut: Int64
        let endpoints: [EndpointDelta]
    }

    private struct Entry {
        var bytesIn: Int64
        var bytesOut: Int64
        var lastSeen: TimeInterval
    }

    static let warmupFrames = 2
    static let forgetAfter: TimeInterval = 10 * 60
    static let maximumPlausibleBytesPerSecond: Double = 3_000_000_000

    private var processEntries: [ProcessKey: Entry] = [:]
    private var socketEntries: [SocketKey: Entry] = [:]
    private var frames = 0
    private var lastFrameAt: TimeInterval?

    var isWarm: Bool { frames > Self.warmupFrames }

    mutating func reset() {
        processEntries = [:]
        socketEntries = [:]
        frames = 0
        lastFrameAt = nil
    }

    mutating func ingest(_ processFrames: [UsageProcessFrame], at now: TimeInterval) -> (elapsed: TimeInterval, deltas: [ProcessDelta]) {
        frames += 1
        let elapsed = lastFrameAt.map { max(now - $0, 0.5) } ?? Double(UsageMeter.sampleInterval)
        lastFrameAt = now
        let counting = frames > Self.warmupFrames
        let cap = Int64(min(Self.maximumPlausibleBytesPerSecond * (elapsed + 1), Double(Int64.max / 4)))

        var deltas: [ProcessDelta] = []
        var seenProcesses = Set<ProcessKey>()

        for frame in processFrames {
            let sample = frame.process
            let pKey = ProcessKey(pid: sample.pid, name: sample.name)
            guard seenProcesses.insert(pKey).inserted else { continue }

            let prevProc = processEntries[pKey]
            processEntries[pKey] = Entry(bytesIn: sample.bytesIn, bytesOut: sample.bytesOut, lastSeen: now)

            var rawSocketDeltas: [(remoteIP: String, remotePort: Int?, bytesIn: Int64, bytesOut: Int64)] = []
            var seenSockets = Set<String>()
            for sock in frame.sockets {
                guard seenSockets.insert(sock.descriptor).inserted else { continue }
                let sKey = SocketKey(process: pKey, descriptor: sock.descriptor)
                let prevSock = socketEntries[sKey]
                socketEntries[sKey] = Entry(bytesIn: sock.bytesIn, bytesOut: sock.bytesOut, lastSeen: now)
                guard counting, let remoteIP = sock.remoteIP else { continue }
                let dIn = prevSock.map { sock.bytesIn >= $0.bytesIn ? sock.bytesIn - $0.bytesIn : sock.bytesIn } ?? sock.bytesIn
                let dOut = prevSock.map { sock.bytesOut >= $0.bytesOut ? sock.bytesOut - $0.bytesOut : sock.bytesOut } ?? sock.bytesOut
                guard dIn <= cap, dOut <= cap, dIn > 0 || dOut > 0 else { continue }
                rawSocketDeltas.append((remoteIP, sock.remotePort, dIn, dOut))
            }

            guard counting else { continue }

            let procIn = prevProc.map { sample.bytesIn >= $0.bytesIn ? sample.bytesIn - $0.bytesIn : sample.bytesIn } ?? sample.bytesIn
            let procOut = prevProc.map { sample.bytesOut >= $0.bytesOut ? sample.bytesOut - $0.bytesOut : sample.bytesOut } ?? sample.bytesOut
            guard procIn <= cap, procOut <= cap, procIn > 0 || procOut > 0 else { continue }

            // Aggregate per (remoteIP, remotePort) and clamp to procIn / procOut
            // so a late-appearing existing socket can never exceed process totals.
            struct IPPort: Hashable { let ip: String; let port: Int? }
            var grouped: [IPPort: (bytesIn: Int64, bytesOut: Int64)] = [:]
            for item in rawSocketDeltas {
                let k = IPPort(ip: item.remoteIP, port: item.remotePort)
                let cur = grouped[k] ?? (0, 0)
                grouped[k] = (cur.bytesIn &+ item.bytesIn, cur.bytesOut &+ item.bytesOut)
            }

            var remainingIn = procIn
            var remainingOut = procOut
            var endpoints: [EndpointDelta] = []
            // Stable order: largest socket deltas first so clamping preserves active sockets.
            let ordered = grouped.sorted {
                ($0.value.bytesIn &+ $0.value.bytesOut, $0.key.ip) > ($1.value.bytesIn &+ $1.value.bytesOut, $1.key.ip)
            }
            for (k, v) in ordered {
                let takeIn = min(v.bytesIn, remainingIn)
                let takeOut = min(v.bytesOut, remainingOut)
                guard takeIn > 0 || takeOut > 0 else { continue }
                remainingIn -= takeIn
                remainingOut -= takeOut
                endpoints.append(EndpointDelta(remoteIP: k.ip, remotePort: k.port, bytesIn: takeIn, bytesOut: takeOut))
            }

            if remainingIn > 0 || remainingOut > 0 {
                endpoints.append(EndpointDelta(remoteIP: nil, remotePort: nil, bytesIn: remainingIn, bytesOut: remainingOut))
            }

            deltas.append(ProcessDelta(sample: sample, bytesIn: procIn, bytesOut: procOut, endpoints: endpoints))
        }

        if frames % 30 == 0 {
            processEntries = processEntries.filter { now - $0.value.lastSeen <= Self.forgetAfter }
            socketEntries = socketEntries.filter { now - $0.value.lastSeen <= Self.forgetAfter }
        }
        return (elapsed, deltas)
    }
}

struct UsageAppIdentity: Hashable, Sendable {
    let key: String
    let displayName: String
    let bundleId: String?
    let path: String?
    let kind: UsageAppKind
}

struct UsageHostDelta: Sendable, Hashable {
    let identity: UsageAppIdentity
    let host: String
    let bytesIn: Int64
    let bytesOut: Int64
}

/// Resolves a process to its owning app bundle, folding helper apps and XPC
/// services into their parent app and classifying VPN/proxy providers as `.tunnel`.
final class UsageAppResolver {
    struct BundleInfo: Equatable {
        var identifier: String?
        var displayName: String?
        var networkProviders: [String] = []

        var isTunnelProvider: Bool {
            networkProviders.contains { $0.contains("packet-tunnel") || $0.contains("app-proxy") }
        }
    }

    var executablePath: (Int32) -> String? = UsageAppResolver.systemExecutablePath
    var responsiblePID: (Int32) -> Int32? = UsageAppResolver.systemResponsiblePID
    var readBundle: (String) -> BundleInfo? = UsageAppResolver.systemBundleInfo

    private var byProcess: [UsageCounterTracker.ProcessKey: UsageAppIdentity] = [:]
    private var byName: [String: UsageAppIdentity] = [:]
    private var bundles: [String: BundleInfo?] = [:]

    func identity(for sample: UsageCounterSample) -> UsageAppIdentity {
        let key = UsageCounterTracker.ProcessKey(pid: sample.pid, name: sample.name)
        if let known = byProcess[key] { return known }
        if byProcess.count > 4096 { byProcess.removeAll(keepingCapacity: true) }
        if byName.count > 4096 { byName.removeAll(keepingCapacity: true) }

        if let pid = sample.pid, pid > 0, let path = executablePath(pid), !path.isEmpty {
            var responsiblePath: String?
            if let responsible = responsiblePID(pid), responsible > 0, responsible != pid {
                responsiblePath = executablePath(responsible)
            }
            let identity = resolve(executablePath: path, responsiblePath: responsiblePath)
            byProcess[key] = identity
            byName[sample.name] = identity
            return identity
        }
        if let known = byName[sample.name] { return known }
        let name = sample.pid == 0 && sample.name == "kernel_task" ? "macOS" : sample.name
        return UsageAppIdentity(key: "process:" + sample.name, displayName: name,
                                bundleId: nil, path: nil, kind: .process)
    }

    func resolve(executablePath path: String, responsiblePath: String?) -> UsageAppIdentity {
        if let tunnel = tunnelIdentity(path) { return tunnel }
        if let app = appIdentity(containing: path) { return app }
        if path.contains(".xpc/"), let responsiblePath, let app = appIdentity(containing: responsiblePath) {
            return app
        }
        let name = (path as NSString).lastPathComponent
        return UsageAppIdentity(key: "process:" + name, displayName: name,
                                bundleId: nil, path: path, kind: .process)
    }

    private func tunnelIdentity(_ path: String) -> UsageAppIdentity? {
        for suffix in [".systemextension/", ".appex/"] {
            guard let range = path.range(of: suffix, options: .backwards) else { continue }
            let bundlePath = String(path[..<range.lowerBound]) + String(suffix.dropLast())
            guard let info = bundle(bundlePath), info.isTunnelProvider else { continue }
            let fallback = ((bundlePath as NSString).lastPathComponent as NSString).deletingPathExtension
            return UsageAppIdentity(key: "tunnel:" + (info.identifier ?? bundlePath),
                                    displayName: info.displayName ?? fallback,
                                    bundleId: info.identifier,
                                    path: bundlePath,
                                    kind: .tunnel)
        }
        return nil
    }

    private func appIdentity(containing path: String) -> UsageAppIdentity? {
        guard let range = path.range(of: ".app/") else { return nil }
        let inside = path[range.upperBound...]
        if inside.hasPrefix("Contents/Developer/") { return nil }
        let bundlePath = String(path[..<range.upperBound].dropLast())
        let info = bundle(bundlePath)
        let fallback = ((bundlePath as NSString).lastPathComponent as NSString).deletingPathExtension
        let identifier = info?.identifier
        return UsageAppIdentity(key: identifier ?? bundlePath,
                                displayName: info?.displayName ?? fallback,
                                bundleId: identifier,
                                path: bundlePath,
                                kind: .app)
    }

    private func bundle(_ path: String) -> BundleInfo? {
        if let cached = bundles[path] { return cached }
        if bundles.count > 1024 { bundles.removeAll(keepingCapacity: true) }
        let info = readBundle(path)
        bundles[path] = info
        return info
    }

    static func systemExecutablePath(_ pid: Int32) -> String? {
        var buffer = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        guard proc_pidpath(pid, &buffer, UInt32(buffer.count)) > 0 else { return nil }
        return String(cString: buffer)
    }

    private typealias ResponsibilityFunction = @convention(c) (pid_t) -> pid_t

    private static let responsibility: ResponsibilityFunction? = {
        guard let symbol = dlsym(UnsafeMutableRawPointer(bitPattern: -2),
                                 "responsibility_get_pid_responsible_for_pid") else { return nil }
        return unsafeBitCast(symbol, to: ResponsibilityFunction.self)
    }()

    static func systemResponsiblePID(_ pid: Int32) -> Int32? {
        guard let responsibility else { return nil }
        let responsible = responsibility(pid)
        return responsible > 0 ? responsible : nil
    }

    static func systemBundleInfo(_ bundlePath: String) -> BundleInfo? {
        let plist = (bundlePath as NSString).appendingPathComponent("Contents/Info.plist")
        guard let attributes = try? FileManager.default.attributesOfItem(atPath: plist),
              (attributes[.size] as? NSNumber)?.intValue ?? Int.max < 4 * 1024 * 1024,
              let data = FileManager.default.contents(atPath: plist),
              let dictionary = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] else {
            return nil
        }
        func text(_ key: String) -> String? {
            guard let value = dictionary[key] as? String else { return nil }
            let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
            return trimmed.isEmpty || trimmed.utf8.count > UsageLimits.maxNameLength ? nil : trimmed
        }
        var info = BundleInfo(identifier: text("CFBundleIdentifier"),
                              displayName: text("CFBundleDisplayName") ?? text("CFBundleName"))
        if let networkExtension = dictionary["NetworkExtension"] as? [String: Any],
           let providers = networkExtension["NEProviderClasses"] as? [String: Any] {
            info.networkProviders.append(contentsOf: providers.keys)
        }
        if let appExtension = dictionary["NSExtension"] as? [String: Any],
           let point = appExtension["NSExtensionPointIdentifier"] as? String {
            info.networkProviders.append(point)
        }
        return info
    }
}

/// Meters per-process and per-socket external network traffic via a single
/// `nettop` subprocess on a PTY, resolving destinations through `RecentHostNames`.
final class UsageMeter: @unchecked Sendable {
    static let sampleInterval = 2
    private static let flushInterval: TimeInterval = 30

    private let queue = DispatchQueue(label: "io.isaaclins.freesnitch.usage-meter", qos: .utility)
    private let recentNames: RecentHostNames
    private var process: Process?
    private var input: Pipe?
    private var readSource: DispatchSourceRead?
    private var generation = 0
    private var running = false
    private var buffered = Data()
    private var currentFrame: [UsageProcessFrame] = []
    private var sawHeader = false
    private var tracker = UsageCounterTracker()
    private let resolver = UsageAppResolver()
    private var restartDelay: TimeInterval = 5
    private var flushTimer: DispatchSourceTimer?
    private var frames = 0

    private let liveLock = NSLock()
    private var latestLive = UsageLiveSnapshot(intervalSeconds: Double(sampleInterval), entries: [])

    var onUsage: (([UsageHostDelta], Date) -> Void)?
    var onFlush: (() -> Void)?

    init(recentNames: RecentHostNames) {
        self.recentNames = recentNames
    }

    var isRunning: Bool { queue.sync { running } }
    var framesRead: Int { queue.sync { frames } }

    func liveSnapshot() -> UsageLiveSnapshot {
        liveLock.lock()
        defer { liveLock.unlock() }
        return latestLive
    }

    func start() {
        queue.sync {
            guard !running else { return }
            running = true
            launchLocked()
            let timer = DispatchSource.makeTimerSource(queue: queue)
            timer.schedule(deadline: .now() + Self.flushInterval, repeating: Self.flushInterval)
            timer.setEventHandler { [weak self] in self?.onFlush?() }
            timer.resume()
            flushTimer = timer
        }
    }

    func stop() {
        queue.sync {
            guard running else { return }
            running = false
            teardownLocked()
            flushTimer?.cancel()
            flushTimer = nil
            onFlush?()
        }
    }

    private func launchLocked() {
        teardownLocked()
        generation += 1
        let current = generation
        tracker.reset()
        buffered = Data()
        currentFrame = []
        sawHeader = false

        var readFD: Int32 = -1
        var writeFD: Int32 = -1
        if openpty(&readFD, &writeFD, nil, nil, nil) == 0 {
            var settings = termios()
            if tcgetattr(writeFD, &settings) == 0 {
                cfmakeraw(&settings)
                _ = tcsetattr(writeFD, TCSANOW, &settings)
            }
        } else {
            var fds: [Int32] = [-1, -1]
            guard pipe(&fds) == 0 else {
                PSLog.error(PSLog.netmon, "usage meter could not open a terminal or a pipe for nettop")
                scheduleRestartLocked(generation: current)
                return
            }
            readFD = fds[0]
            writeFD = fds[1]
        }

        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/nettop")
        p.arguments = ["-n", "-t", "external", "-x", "-L", "0",
                       "-J", "bytes_in,bytes_out", "-s", String(Self.sampleInterval)]
        p.standardOutput = FileHandle(fileDescriptor: writeFD, closeOnDealloc: false)
        p.standardError = FileHandle.nullDevice
        let input = Pipe()
        p.standardInput = input
        p.terminationHandler = { [weak self] _ in
            self?.queue.async { self?.processEnded(generation: current) }
        }
        do {
            try p.run()
        } catch {
            close(readFD)
            close(writeFD)
            PSLog.error(PSLog.netmon, "usage meter could not start nettop: \(error)")
            scheduleRestartLocked(generation: current)
            return
        }
        close(writeFD)
        process = p
        self.input = input

        let source = DispatchSource.makeReadSource(fileDescriptor: readFD, queue: queue)
        source.setEventHandler { [weak self] in self?.readAvailable(fd: readFD, generation: current) }
        source.setCancelHandler { close(readFD) }
        source.resume()
        readSource = source
    }

    private func teardownLocked() {
        readSource?.cancel()
        readSource = nil
        if let process {
            process.terminationHandler = nil
            if process.isRunning { process.terminate() }
        }
        process = nil
        input = nil
    }

    private func processEnded(generation ended: Int) {
        guard ended == generation, running else { return }
        PSLog.error(PSLog.netmon, "usage meter's nettop exited; restarting in \(Int(restartDelay)) s")
        teardownLocked()
        scheduleRestartLocked(generation: ended)
    }

    private func scheduleRestartLocked(generation scheduled: Int) {
        let delay = restartDelay
        restartDelay = min(restartDelay * 2, 300)
        queue.asyncAfter(deadline: .now() + delay) { [weak self] in
            guard let self, self.running, self.generation == scheduled else { return }
            self.launchLocked()
        }
    }

    private func readAvailable(fd: Int32, generation reading: Int) {
        var chunk = [UInt8](repeating: 0, count: 32 * 1024)
        let count = read(fd, &chunk, chunk.count)
        if count < 0, errno == EAGAIN || errno == EINTR { return }
        guard count > 0 else {
            if reading == generation { readSource?.cancel(); readSource = nil }
            return
        }
        guard reading == generation else { return }
        buffered.append(contentsOf: chunk[0..<count])
        while let newline = buffered.firstIndex(of: 0x0A) {
            let line = String(decoding: buffered[buffered.startIndex..<newline], as: UTF8.self)
            buffered.removeSubrange(buffered.startIndex...newline)
            handle(line: line)
        }
        if buffered.count > 256 * 1024 { buffered.removeAll() }
    }

    private func handle(line: String) {
        guard let parsed = UsageFrameParser.parseLine(line) else { return }
        switch parsed {
        case .header:
            if sawHeader { completeFrame() }
            sawHeader = true
            currentFrame = []
        case .process(let sample):
            guard sawHeader else { return }
            currentFrame.append(UsageProcessFrame(process: sample, sockets: []))
        case .socket(let sock):
            guard sawHeader, !currentFrame.isEmpty else { return }
            currentFrame[currentFrame.count - 1].sockets.append(sock)
        }
    }

    private func completeFrame() {
        frames += 1
        let now = Date()
        let (elapsed, processDeltas) = tracker.ingest(currentFrame, at: ProcessInfo.processInfo.systemUptime)
        restartDelay = 5

        struct AppHostKey: Hashable {
            let appKey: String
            let host: String
        }
        var folded: [AppHostKey: (identity: UsageAppIdentity, bytesIn: Int64, bytesOut: Int64)] = [:]
        for procDelta in processDeltas {
            let identity = resolver.identity(for: procDelta.sample)
            for ep in procDelta.endpoints {
                let host: String
                if let ip = ep.remoteIP {
                    host = recentNames.resolveHost(
                        for: ip,
                        pid: procDelta.sample.pid,
                        appKey: identity.key,
                        port: ep.remotePort,
                        now: now
                    )
                } else {
                    host = UsageLimits.unattributedHost
                }
                let key = AppHostKey(appKey: identity.key, host: host)
                let cur = folded[key]
                folded[key] = (
                    identity: identity,
                    bytesIn: (cur?.bytesIn ?? 0) &+ ep.bytesIn,
                    bytesOut: (cur?.bytesOut ?? 0) &+ ep.bytesOut
                )
            }
        }

        let hostDeltas = folded.map { key, value in
            UsageHostDelta(identity: value.identity, host: key.host, bytesIn: value.bytesIn, bytesOut: value.bytesOut)
        }

        let interval = max(elapsed, 0.5)
        let liveEntries = hostDeltas
            .map { d in
                UsageLiveEntry(
                    appKey: d.identity.key,
                    appName: d.identity.displayName,
                    bundleId: d.identity.bundleId,
                    appPath: d.identity.path,
                    kind: d.identity.kind,
                    host: d.host,
                    bytesIn: d.bytesIn,
                    bytesOut: d.bytesOut,
                    bytesInPerSec: Double(d.bytesIn) / interval,
                    bytesOutPerSec: Double(d.bytesOut) / interval
                )
            }
            .sorted { ($0.totalBytesPerSec, $0.appName, $0.host) > ($1.totalBytesPerSec, $1.appName, $1.host) }

        liveLock.lock()
        latestLive = UsageLiveSnapshot(timestamp: now, intervalSeconds: interval, entries: liveEntries)
        liveLock.unlock()

        if !hostDeltas.isEmpty {
            onUsage?(hostDeltas, now)
        }
    }
}
