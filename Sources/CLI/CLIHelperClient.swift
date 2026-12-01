import Foundation

final class CLIHelperClient: NSObject {
    private var connection: NSXPCConnection?
    private let receiver = CLIHelperEventReceiver()
    private let defaultTimeout: TimeInterval = 15
    private(set) var observedVersion: String?

    func prepare(timeout: TimeInterval = 15) async throws -> HelperStatus {
        let version: String = try await perform(timeout: timeout) { proxy, reply in
            proxy.getVersion(reply: reply)
        }
        observedVersion = version
        guard !version.isEmpty else {
            throw CLIError(.helperUnreachable,
                           message: "FreeSnitchHelper returned an empty version.",
                           remediation: "Open /Applications/FreeSnitch.app and verify Login Items & Extensions.")
        }
        guard AppConstants.identityMatches(reported: version, expected: CLIAppBundle.expectedBuildIdentity) else {
            throw CLIError(.helperVersionMismatch,
                           message: "FreeSnitchHelper is running \(version), but the installed app is \(CLIAppBundle.expectedBuildIdentity).",
                           remediation: "Run `\(AppConstants.helperKickstartCommand)` to restart the helper.")
        }
        let data: Data = try await perform(timeout: timeout) { proxy, reply in
            proxy.getStatus(reply: reply)
        }
        guard !data.isEmpty else {
            throw CLIError(.helperUnreachable, message: "FreeSnitchHelper returned an empty status payload.")
        }
        return try decode(HelperStatus.self, from: data, what: "status")
    }

    func queryUsage(_ query: UsageQuery) async throws -> UsageReport {
        let payload = try FreeSnitchWireCodec.encode(query)
        let (data, errorMessage): (Data, String?) = try await perform { proxy, reply in
            proxy.queryUsage(request: payload) { data, err in reply((data, err)) }
        }
        if let errorMessage, !errorMessage.isEmpty {
            throw CLIError(.operationFailed, message: "Usage query failed: \(errorMessage).")
        }
        let report = try decode(UsageReport.self, from: data, what: "usage report")
        try report.validateBounds(payloadBytes: data.count)
        return report
    }

    func liveUsage() async throws -> UsageLiveSnapshot {
        let (data, errorMessage): (Data, String?) = try await perform { proxy, reply in
            proxy.getLiveUsage { data, err in reply((data, err)) }
        }
        if let errorMessage, !errorMessage.isEmpty {
            throw CLIError(.operationFailed, message: "Live usage read failed: \(errorMessage).")
        }
        return try decode(UsageLiveSnapshot.self, from: data, what: "live usage")
    }

    func knownApps() async throws -> [KnownAppRecord] {
        let (data, errorMessage): (Data, String?) = try await perform { proxy, reply in
            proxy.listKnownApps { data, err in reply((data, err)) }
        }
        if let errorMessage, !errorMessage.isEmpty {
            throw CLIError(.operationFailed, message: "Could not read known apps: \(errorMessage).")
        }
        return try decode([KnownAppRecord].self, from: data, what: "known apps")
    }

    func listRules() async throws -> [Rule] {
        let data: Data = try await perform { proxy, reply in
            proxy.listRules(reply: reply)
        }
        return try decode([Rule].self, from: data, what: "rules")
    }

    func addRule(_ rule: Rule) async throws {
        let data = try RuleTransportBoundary.encodeSingleRule(rule)
        let (ok, message): (Bool, String?) = try await perform { proxy, reply in
            proxy.addRule(ruleJSON: data) { ok, msg in reply((ok, msg)) }
        }
        guard ok else {
            throw CLIError(.operationFailed, message: message ?? "Helper rejected the rule.")
        }
    }

    func removeRule(_ id: UUID) async throws {
        let (ok, message): (Bool, String?) = try await perform { proxy, reply in
            proxy.removeRule(idString: id.uuidString) { ok, msg in reply((ok, msg)) }
        }
        guard ok else {
            throw CLIError(.operationFailed, message: message ?? "Helper could not remove the rule.")
        }
    }

    func authoritativeSnapshot() async throws -> SharedRuleBridge.Snapshot {
        let data: Data = try await perform { proxy, reply in
            proxy.getAuthoritativeSnapshot(reply: reply)
        }
        guard !data.isEmpty else {
            throw CLIError(.operationFailed, message: "Helper returned an empty policy snapshot.")
        }
        return try SharedRuleBridge.decode(data)
    }

    private func makeConnection() -> NSXPCConnection {
        let conn = NSXPCConnection(machServiceName: AppConstants.xpcMachServiceName, options: [.privileged])
        conn.remoteObjectInterface = HelperBridge.remoteInterface()
        conn.exportedInterface = HelperBridge.exportedInterface()
        conn.exportedObject = receiver
        conn.resume()
        connection = conn
        return conn
    }

    private func perform<T>(timeout: TimeInterval? = nil,
                            _ invoke: @escaping (HelperProtocol, @escaping (T) -> Void) -> Void) async throws -> T {
        let result: Result<T, Error> = await withCheckedContinuation { continuation in
            let lock = NSLock()
            var finished = false
            var timeoutWork: DispatchWorkItem?
            let finish: (Result<T, Error>) -> Void = { value in
                lock.lock()
                guard !finished else { lock.unlock(); return }
                finished = true
                lock.unlock()
                timeoutWork?.cancel()
                continuation.resume(returning: value)
            }

            let conn = connection ?? makeConnection()
            guard let proxy = conn.remoteObjectProxyWithErrorHandler({ error in
                finish(.failure(CLIError(
                    .helperUnreachable,
                    message: "Could not reach FreeSnitchHelper: \(error.localizedDescription).",
                    remediation: "Launch /Applications/FreeSnitch.app or run `\(AppConstants.helperKickstartCommand)`."
                )))
            }) as? HelperProtocol else {
                finish(.failure(CLIError(.helperUnreachable, message: "Could not create helper XPC proxy.")))
                return
            }

            let limit = timeout ?? defaultTimeout
            let work = DispatchWorkItem {
                finish(.failure(CLIError(
                    .helperUnreachable,
                    message: "FreeSnitchHelper did not respond within \(Int(limit))s.",
                    remediation: "Run `freesnitch doctor` to inspect the helper and extension state."
                )))
            }
            timeoutWork = work
            DispatchQueue.global().asyncAfter(deadline: .now() + limit, execute: work)
            invoke(proxy) { value in finish(.success(value)) }
        }
        return try result.get()
    }

    private func decode<T: Decodable>(_ type: T.Type, from data: Data, what: String) throws -> T {
        do {
            return try FreeSnitchWireCodec.decode(type, from: data)
        } catch {
            throw CLIError(.operationFailed, message: "Could not decode \(what): \(error.localizedDescription).")
        }
    }
}

private final class CLIHelperEventReceiver: NSObject, HelperClientProtocol {
    func notifyPolicyChanged() {}
    func notifyLog(level: String, message: String) {}
}
