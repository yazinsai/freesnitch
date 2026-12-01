import Foundation

final class HelperService: NSObject, HelperProtocol, NSXPCListenerDelegate, @unchecked Sendable {
    static var runningVersion: String { AppBundleIdentity.running ?? AppConstants.version }
    static var installedVersion: String { AppBundleIdentity.installed ?? runningVersion }
    static var isStaleProcess: Bool { AppBundleIdentity.isStale(running: runningVersion, installed: installedVersion) }

    private let store: RuleStore
    private let usage: UsageStore?
    private let recentNames = RecentHostNames()
    private let appResolver = UsageAppResolver()
    private let usageMeter: UsageMeter
    private let listener: NSXPCListener

    private let clientLock = NSLock()
    private var clientConnections: [NSXPCConnection] = []

    private let policyQueue = DispatchQueue(label: "io.isaaclins.freesnitch.policy")
    private let usageQueryQueue = DispatchQueue(label: "io.isaaclins.freesnitch.usage-queries", qos: .userInitiated)
    private let observationQueue = DispatchQueue(label: "io.isaaclins.freesnitch.observations", qos: .utility)

    private let statusLock = NSLock()
    private var extensionConnected = false
    private var extensionStatus: SharedRuleBridge.SnapshotStatus?

    init(listener: NSXPCListener) throws {
        try? FileManager.default.createDirectory(
            atPath: AppConstants.supportDirectoryPath,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o755]
        )
        self.store = try RuleStore(path: AppConstants.rulesDatabasePath)
        self.usage = try? UsageStore(path: AppConstants.usageDatabasePath)
        if self.usage == nil {
            PSLog.error(PSLog.helper, "Usage store failed to open; bandwidth tracking is unavailable.")
        }
        self.usageMeter = UsageMeter(recentNames: recentNames)
        self.listener = listener
        super.init()

        let session = self.store.beginPolicySession()
        PSLog.info(PSLog.helper, "policy session \(session.epoch) opened at generation \(session.generation)")

        usageMeter.onUsage = { [weak self] deltas, date in
            self?.usage?.add(deltas, at: date)
        }
        usageMeter.onFlush = { [weak self] in
            guard let usage = self?.usage else { return }
            do { try usage.flush() }
            catch { PSLog.error(PSLog.helper, "Usage flush failed: \(error.localizedDescription)") }
        }

        listener.delegate = self
    }

    func start() {
        listener.resume()
        if usage != nil {
            usageMeter.start()
        }
    }

    func standDown() {
        usageMeter.stop()
    }

    // MARK: - NSXPCListenerDelegate

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection newConnection: NSXPCConnection) -> Bool {
        guard XPCPeerValidator.isTrustedGUI(newConnection) else {
            PSLog.error(PSLog.helper, "SECURITY: rejected unauthorized XPC peer pid=\(newConnection.processIdentifier)")
            return false
        }
        newConnection.exportedInterface = HelperBridge.remoteInterface()
        newConnection.exportedObject = self
        newConnection.remoteObjectInterface = HelperBridge.exportedInterface()

        let isCLI = XPCPeerValidator.isCLI(newConnection)
        if !isCLI {
            clientLock.lock()
            clientConnections.append(newConnection)
            clientLock.unlock()
        }
        newConnection.invalidationHandler = { [weak self, weak newConnection] in
            guard let self, let conn = newConnection else { return }
            self.clientLock.lock()
            self.clientConnections.removeAll { $0 === conn }
            self.clientLock.unlock()
        }
        newConnection.resume()
        return true
    }

    private func notifyClientsPolicyChanged() {
        clientLock.lock()
        let clients = clientConnections
        clientLock.unlock()
        for conn in clients {
            (conn.remoteObjectProxy as? HelperClientProtocol)?.notifyPolicyChanged()
        }
    }

    // MARK: - HelperProtocol

    func getVersion(reply: @escaping (String) -> Void) {
        reply(Self.runningVersion)
    }

    func restartForUpdate(reply: @escaping (Bool, String?) -> Void) {
        guard AppBundleIdentity.isStale(running: Self.runningVersion, installed: Self.installedVersion) else {
            reply(false, "helper already matches installed build \(Self.installedVersion)")
            return
        }
        reply(true, "restarting helper via launchctl kickstart")
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 0.15) {
            self.usageMeter.stop()
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/bin/launchctl")
            p.arguments = AppConstants.helperKickstartArguments
            try? p.run()
        }
    }

    func getStatus(reply: @escaping (Data) -> Void) {
        let policy = policyQueue.sync { store.activePolicyState() }
        statusLock.lock()
        let extConnected = extensionConnected
        let extStatus = extensionStatus
        statusLock.unlock()

        let status = HelperStatus(
            version: Self.runningVersion,
            installedVersion: Self.installedVersion,
            running: true,
            meteringActive: usageMeter.isRunning,
            usageDatabasePath: usage?.path ?? AppConstants.usageDatabasePath,
            usageDatabaseBytes: usage?.databaseSizeBytes() ?? 0,
            mode: policy.mode,
            activeRules: policy.rules.filter(\.enabled).count,
            policyGeneration: policy.generation,
            policyEpoch: policy.epoch,
            extensionConnected: extConnected,
            extensionStatus: extStatus
        )
        reply((try? FreeSnitchWireCodec.encode(status)) ?? Data())
    }

    func listRules(reply: @escaping (Data) -> Void) {
        let rules = policyQueue.sync { store.listRules() }
        reply((try? FreeSnitchWireCodec.encode(rules)) ?? Data())
    }

    func addRule(ruleJSON: Data, reply: @escaping (Bool, String?) -> Void) {
        do {
            try RuleTransportBoundary.validateSingleRuleBytes(ruleJSON)
            let rule = try FreeSnitchWireCodec.decode(Rule.self, from: ruleJSON)
            _ = try policyQueue.sync { try store.saveRule(rule) }
            notifyClientsPolicyChanged()
            reply(true, nil)
        } catch {
            reply(false, error.localizedDescription)
        }
    }

    func removeRule(idString: String, reply: @escaping (Bool, String?) -> Void) {
        guard let uuid = UUID(uuidString: idString) else {
            reply(false, "invalid rule UUID: \(idString)")
            return
        }
        do {
            let outcome = try policyQueue.sync { try store.removeRule(id: uuid) }
            guard outcome.removed else {
                reply(false, "no rule found with id \(idString)")
                return
            }
            notifyClientsPolicyChanged()
            reply(true, nil)
        } catch {
            reply(false, error.localizedDescription)
        }
    }

    func getAuthoritativeSnapshot(reply: @escaping (Data) -> Void) {
        let state = policyQueue.sync { store.activePolicyState() }
        let snapshot = SharedRuleBridge.Snapshot(
            mode: state.mode,
            rules: state.rules,
            updatedAt: Date(),
            generation: state.generation,
            epoch: state.epoch
        )
        reply((try? SharedRuleBridge.encode(snapshot)) ?? Data())
    }

    func ingestObservationBatch(observationBatch: Data, reply: @escaping (Bool, String?) -> Void) {
        guard observationBatch.count <= InsightsLimits.maxBatchBytes else {
            reply(false, "observation batch exceeds limit")
            return
        }
        observationQueue.async { [weak self] in
            guard let self else { reply(false, "helper shutting down"); return }
            do {
                let batch = try FreeSnitchWireCodec.decode(FlowObservationBatch.self, from: observationBatch)
                try batch.validate(payloadBytes: observationBatch.count)
                self.recentNames.note(batch.observations) { obs in
                    if !obs.processPath.isEmpty {
                        return self.appResolver.resolve(executablePath: obs.processPath, responsiblePath: nil).key
                    }
                    return obs.processBundleId
                }
                reply(true, nil)
            } catch {
                reply(false, error.localizedDescription)
            }
        }
    }

    func reportExtensionStatus(statusJSON: Data, connected: Bool, reply: @escaping (Bool) -> Void) {
        let decoded = try? SharedRuleBridge.decodeStatus(statusJSON)
        statusLock.lock()
        extensionConnected = connected
        if let decoded { extensionStatus = decoded }
        statusLock.unlock()
        reply(true)
    }

    func queryUsage(request: Data, reply: @escaping (Data, String?) -> Void) {
        guard let usage else {
            reply(Data(), "usage store is unavailable")
            return
        }
        usageQueryQueue.async {
            do {
                guard request.count <= UsageLimits.maxQueryRequestBytes else {
                    throw UsageValidationError.oversizedPayload(request.count)
                }
                let query = try FreeSnitchWireCodec.decode(UsageQuery.self, from: request)
                let report = try usage.report(for: query)
                let encoded = try FreeSnitchWireCodec.encode(report)
                try report.validateBounds(payloadBytes: encoded.count)
                reply(encoded, nil)
            } catch {
                reply(Data(), error.localizedDescription)
            }
        }
    }

    func getLiveUsage(reply: @escaping (Data, String?) -> Void) {
        let snapshot = usageMeter.liveSnapshot()
        do {
            let encoded = try FreeSnitchWireCodec.encode(snapshot)
            reply(encoded, nil)
        } catch {
            reply(Data(), error.localizedDescription)
        }
    }

    func listKnownApps(reply: @escaping (Data, String?) -> Void) {
        guard let usage else {
            reply(Data(), "usage store is unavailable")
            return
        }
        usageQueryQueue.async {
            do {
                let apps = try usage.knownApps()
                let encoded = try FreeSnitchWireCodec.encode(apps)
                reply(encoded, nil)
            } catch {
                reply(Data(), error.localizedDescription)
            }
        }
    }
}
