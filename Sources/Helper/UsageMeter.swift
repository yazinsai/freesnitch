import Foundation
import Darwin

/// One process row of a nettop frame. nettop's numbers are cumulative: the
/// bytes of every socket it has seen the process use since nettop started,
/// including sockets that have since closed.
struct UsageCounterSample: Hashable {
    let pid: Int32?
    let name: String
    let bytesIn: Int64
    let bytesOut: Int64
}

/// Reads the CSV that `nettop -P -L 0 -J bytes_in,bytes_out` writes.
enum UsageFrameParser {
    /// Every frame starts with this header line.
    static func isHeader(_ line: String) -> Bool {
        line.hasPrefix(",bytes_in")
    }

    /// `"Brave Browser H.846,47676580,1293273,"`. The name is truncated by
    /// nettop to 15 characters and can contain spaces, dots and commas, so
    /// the two numbers are taken from the end and everything before them is
    /// the name and pid.
    static func sample(from rawLine: String) -> UsageCounterSample? {
        let line = rawLine.hasSuffix("\r") ? String(rawLine.dropLast()) : rawLine
        var parts = line.split(separator: ",", omittingEmptySubsequences: false)
        if parts.last?.isEmpty == true { parts.removeLast() }
        guard parts.count >= 3,
              let bytesOut = Int64(parts[parts.count - 1]),
              let bytesIn = Int64(parts[parts.count - 2]),
              bytesIn >= 0, bytesOut >= 0 else { return nil }
        let identifier = parts[0..<(parts.count - 2)].joined(separator: ",")
        guard !identifier.isEmpty else { return nil }
        // Socket rows only appear without -P, but they must never be read as
        // a process called "tcp4 10.0.0.2:52034<->...".
        for family in ["tcp4 ", "tcp6 ", "udp4 ", "udp6 "] where identifier.hasPrefix(family) { return nil }
        var name = identifier
        var pid: Int32?
        if let dot = identifier.lastIndex(of: "."),
           let parsed = Int32(identifier[identifier.index(after: dot)...]), parsed >= 0 {
            pid = parsed
            name = String(identifier[..<dot])
        }
        name = name.trimmingCharacters(in: .whitespaces)
        guard !name.isEmpty else { return nil }
        return UsageCounterSample(pid: pid, name: name, bytesIn: bytesIn, bytesOut: bytesOut)
    }
}

/// Turns nettop's cumulative counters into the bytes moved since the last
/// frame.
///
/// The first frames only set the baseline: their counters include every
/// byte of every socket that was already open when nettop started, which for
/// a long-lived connection can be days of traffic, and counting them would
/// put a spike in the chart every time the helper restarts.
struct UsageCounterTracker {
    struct Key: Hashable {
        let pid: Int32?
        let name: String
    }

    struct Delta: Hashable {
        let sample: UsageCounterSample
        let bytesIn: Int64
        let bytesOut: Int64
    }

    private struct Entry {
        var bytesIn: Int64
        var bytesOut: Int64
        var lastSeen: TimeInterval
    }

    /// nettop can list a process a frame late, with a counter that already
    /// carries history. Two frames of baseline absorb that.
    static let warmupFrames = 2
    /// A process that drops out of the frames and comes back keeps counting
    /// from where it was, rather than having its whole counter counted again.
    static let forgetAfter: TimeInterval = 10 * 60
    /// About 24 Gbit/s. A delta above this per elapsed second is a counter
    /// glitch rather than traffic, and is dropped instead of drawn.
    static let maximumPlausibleBytesPerSecond: Double = 3_000_000_000

    private var entries: [Key: Entry] = [:]
    private var frames = 0
    private var lastFrameAt: TimeInterval?

    var isWarm: Bool { frames > Self.warmupFrames }

    mutating func reset() {
        entries = [:]
        frames = 0
        lastFrameAt = nil
    }

    /// `now` is a monotonic clock reading, used only for elapsed time.
    mutating func ingest(_ samples: [UsageCounterSample], at now: TimeInterval) -> [Delta] {
        frames += 1
        let elapsed = lastFrameAt.map { max(now - $0, 1) } ?? 1
        lastFrameAt = now
        let counting = frames > Self.warmupFrames
        let cap = Int64(min(Self.maximumPlausibleBytesPerSecond * (elapsed + 1), Double(Int64.max / 4)))

        var deltas: [Delta] = []
        var seen = Set<Key>()
        for sample in samples {
            let key = Key(pid: sample.pid, name: sample.name)
            guard seen.insert(key).inserted else { continue }
            let previous = entries[key]
            entries[key] = Entry(bytesIn: sample.bytesIn, bytesOut: sample.bytesOut, lastSeen: now)
            guard counting else { continue }
            // A counter that went down was started again, for a reused pid
            // or by nettop itself, so what it holds now is new.
            let bytesIn = previous.map { sample.bytesIn >= $0.bytesIn ? sample.bytesIn - $0.bytesIn : sample.bytesIn }
                ?? sample.bytesIn
            let bytesOut = previous.map { sample.bytesOut >= $0.bytesOut ? sample.bytesOut - $0.bytesOut : sample.bytesOut }
                ?? sample.bytesOut
            guard bytesIn <= cap, bytesOut <= cap else { continue }
            guard bytesIn > 0 || bytesOut > 0 else { continue }
            deltas.append(Delta(sample: sample, bytesIn: bytesIn, bytesOut: bytesOut))
        }
        if frames % 12 == 0 {
            entries = entries.filter { now - $0.value.lastSeen <= Self.forgetAfter }
        }
        return deltas
    }
}

/// Who a row of usage belongs to.
struct UsageAppIdentity: Hashable, Sendable {
    let key: String
    let displayName: String
    let bundleId: String?
    let path: String?
    let kind: UsageAppKind
}

struct UsageDelta: Sendable {
    let identity: UsageAppIdentity
    let bytesIn: Int64
    let bytesOut: Int64
}

/// Decides which app a process's bytes belong to.
///
/// People think in apps, and apps are many processes. Chromium browsers move
/// their bytes in a "Helper" app nested inside the browser, Electron apps in
/// theirs, Safari in a WebKit networking service that lives in a system
/// framework rather than in Safari. So:
///
/// 1. A VPN or proxy provider is a tunnel, kept apart from everything else.
/// 2. Anything inside an app bundle belongs to the outermost app bundle.
/// 3. An XPC service outside any app belongs to the app that launched it.
/// 4. Anything else is a process of its own, named after its executable.
///
/// Command line tools are deliberately not given to the terminal that ran
/// them: `brew upgrade` is not Terminal using the network.
final class UsageAppResolver {
    struct BundleInfo: Equatable {
        var identifier: String?
        var displayName: String?
        /// Network extension provider types, or the app extension point.
        var networkProviders: [String] = []

        var isTunnelProvider: Bool {
            networkProviders.contains { $0.contains("packet-tunnel") || $0.contains("app-proxy") }
        }
    }

    var executablePath: (Int32) -> String? = UsageAppResolver.systemExecutablePath
    var responsiblePID: (Int32) -> Int32? = UsageAppResolver.systemResponsiblePID
    var readBundle: (String) -> BundleInfo? = UsageAppResolver.systemBundleInfo

    private var byProcess: [UsageCounterTracker.Key: UsageAppIdentity] = [:]
    /// The last identity each nettop name resolved to. A short-lived process
    /// is often gone by the time its frame arrives, and then this is the only
    /// way to name it the same way as last time.
    private var byName: [String: UsageAppIdentity] = [:]
    private var bundles: [String: BundleInfo?] = [:]

    func identity(for sample: UsageCounterSample) -> UsageAppIdentity {
        let key = UsageCounterTracker.Key(pid: sample.pid, name: sample.name)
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
        // Xcode ships git, clang and the rest of the command line tools
        // inside its bundle. Those are the tools, not Xcode.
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

    // MARK: System lookups

    static func systemExecutablePath(_ pid: Int32) -> String? {
        var buffer = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        guard proc_pidpath(pid, &buffer, UInt32(buffer.count)) > 0 else { return nil }
        return String(cString: buffer)
    }

    private typealias ResponsibilityFunction = @convention(c) (pid_t) -> pid_t

    /// The process macOS holds responsible for another, which for an XPC
    /// service is the app that asked for it. It is not public API, so it is
    /// looked up at run time and its absence only costs the XPC rule.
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

/// Meters every process's network bytes with a dedicated nettop.
///
/// The Monitor's nettop lists every socket once a second and counts loopback.
/// This one asks only for per-process totals on the interfaces traffic can
/// leave by (`-t external`), every five seconds: a local dev server talking
/// to its own browser tab is not data usage.
///
/// nettop's output goes to a pseudo-terminal rather than a pipe. Into a pipe
/// it block-buffers, and frames arrived minutes late in bursts; a terminal
/// makes it write each line as it is ready.
final class UsageMeter: @unchecked Sendable {
    static let sampleInterval = 5
    private static let flushInterval: TimeInterval = 30

    private let queue = DispatchQueue(label: "io.isaaclins.freesnitch.usage-meter", qos: .utility)
    private var process: Process?
    private var input: Pipe?
    private var readSource: DispatchSourceRead?
    private var generation = 0
    private var running = false
    private var buffered = Data()
    private var frame: [UsageCounterSample] = []
    private var sawHeader = false
    private var tracker = UsageCounterTracker()
    private let resolver = UsageAppResolver()
    private var restartDelay: TimeInterval = 5
    private var flushTimer: DispatchSourceTimer?

    /// Called on the meter's queue with the bytes moved since the last frame.
    var onUsage: (([UsageDelta], Date) -> Void)?
    /// Called on the meter's queue every half minute, and when it stops.
    var onFlush: (() -> Void)?

    var isRunning: Bool { queue.sync { running } }
    /// Whole frames read since the meter started, for the harness.
    var framesRead: Int { queue.sync { frames } }
    private var frames = 0

    /// Idempotent: a running meter keeps its baseline. The app asks the
    /// helper to start monitoring every time it connects, and restarting here
    /// would throw away ten seconds of usage each time.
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
        frame = []
        sawHeader = false

        var readFD: Int32 = -1
        var writeFD: Int32 = -1
        if openpty(&readFD, &writeFD, nil, nil, nil) == 0 {
            // Raw, so the terminal neither echoes nor rewrites line endings.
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
        p.arguments = ["-P", "-t", "external", "-x", "-L", "0",
                       "-J", "bytes_in,bytes_out", "-s", String(Self.sampleInterval)]
        p.standardOutput = FileHandle(fileDescriptor: writeFD, closeOnDealloc: false)
        p.standardError = FileHandle.nullDevice
        // The same reason as the Monitor's nettop: at end of file on its
        // standard input nettop spins (#142, #144). A pipe that stays open
        // and never carries data keeps it asleep.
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
        // The child has its own copy. Holding ours open would hide the end of
        // the stream when nettop exits.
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

    /// Backs off to five minutes, so a nettop that cannot run at all (no
    /// NetworkStatistics access) is not relaunched every few seconds forever.
    private func scheduleRestartLocked(generation scheduled: Int) {
        let delay = restartDelay
        restartDelay = min(restartDelay * 2, 300)
        queue.asyncAfter(deadline: .now() + delay) { [weak self] in
            guard let self, self.running, self.generation == scheduled else { return }
            self.launchLocked()
        }
    }

    private func readAvailable(fd: Int32, generation reading: Int) {
        var chunk = [UInt8](repeating: 0, count: 16 * 1024)
        let count = read(fd, &chunk, chunk.count)
        if count < 0, errno == EAGAIN || errno == EINTR { return }
        guard count > 0 else {
            // End of file, or EIO from a terminal whose other side is gone.
            // The termination handler restarts nettop; this only stops the
            // source from firing on a dead descriptor.
            if reading == generation { readSource?.cancel(); readSource = nil }
            return
        }
        guard reading == generation else { return }
        buffered.append(contentsOf: chunk[0..<count])
        // Bytes, not characters, are cut into lines: a read can end inside a
        // multi-byte character of a process name.
        while let newline = buffered.firstIndex(of: 0x0A) {
            let line = String(decoding: buffered[buffered.startIndex..<newline], as: UTF8.self)
            buffered.removeSubrange(buffered.startIndex...newline)
            handle(line: line)
        }
        if buffered.count > 64 * 1024 { buffered.removeAll() }
    }

    private func handle(line: String) {
        if UsageFrameParser.isHeader(line) {
            if sawHeader { completeFrame() }
            sawHeader = true
            frame = []
            return
        }
        guard sawHeader, let sample = UsageFrameParser.sample(from: line) else { return }
        frame.append(sample)
    }

    private func completeFrame() {
        frames += 1
        let deltas = tracker.ingest(frame, at: ProcessInfo.processInfo.systemUptime)
        restartDelay = 5
        guard !deltas.isEmpty else { return }
        let usage = deltas.map { delta in
            UsageDelta(identity: resolver.identity(for: delta.sample),
                       bytesIn: delta.bytesIn,
                       bytesOut: delta.bytesOut)
        }
        onUsage?(usage, Date())
    }
}
