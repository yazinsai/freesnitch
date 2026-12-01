import Foundation

struct ExtensionProbeResult: Encodable {
    let identifier: String
    let approval: String
    let filterConfiguration: String
    let detail: String
}

enum ExtensionProbe {
    static func read() -> ExtensionProbeResult {
        let approval = readSystemExtensionApproval()
        let filterState = AppPreferences.string(forKey: AppPreferences.Key.filterConfigurationState) ?? "unknown"
        let filterDetail = AppPreferences.string(forKey: AppPreferences.Key.filterConfigurationDetail) ?? ""
        let detail = [approval.detail, filterDetail].filter { !$0.isEmpty }.joined(separator: " ")
        return ExtensionProbeResult(
            identifier: AppConstants.bundleIdNetExt,
            approval: approval.state,
            filterConfiguration: filterState,
            detail: detail
        )
    }

    private static func readSystemExtensionApproval() -> (state: String, detail: String) {
        let executable = "/usr/bin/systemextensionsctl"
        guard FileManager.default.isExecutableFile(atPath: executable) else {
            return ("unknown", "systemextensionsctl is unavailable.")
        }
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = ["list"]
        let output = Pipe()
        process.standardOutput = output
        process.standardError = output
        do {
            try process.run()
            let data = output.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            let text = String(data: data, encoding: .utf8) ?? ""
            let matches = text.components(separatedBy: .newlines).filter { $0.contains(AppConstants.bundleIdNetExt) }
            guard !matches.isEmpty else {
                return ("not-approved", "Network extension is not installed or approved.")
            }
            let lower = matches.map { $0.lowercased() }
            if lower.contains(where: { $0.contains("activated") && $0.contains("enabled") && !$0.contains("terminated") }) {
                return ("approved", "Network extension is activated and enabled.")
            }
            if lower.contains(where: { $0.contains("waiting for user") || $0.contains("needs approval") }) {
                return ("needs-approval", "Network extension awaits user approval in System Settings.")
            }
            return ("unknown", matches.joined(separator: "; "))
        } catch {
            return ("unknown", "systemextensionsctl failed: \(error.localizedDescription)")
        }
    }
}

final class CLIExtensionClient: NSObject {
    private var connection: NSXPCConnection?
    private let delegate = CLIAppCommunication()

    func updateSnapshot(_ snapshot: SharedRuleBridge.Snapshot) async throws -> SharedRuleBridge.SnapshotStatus {
        let data = try RuleTransportBoundary.encodeSnapshot(snapshot)
        return try await withCheckedContinuation { continuation in
            let lock = NSLock()
            var finished = false
            var timeoutWork: DispatchWorkItem?
            let finish: (Result<SharedRuleBridge.SnapshotStatus, Error>) -> Void = { result in
                lock.lock()
                guard !finished else { lock.unlock(); return }
                finished = true
                lock.unlock()
                timeoutWork?.cancel()
                switch result {
                case .success(let status): continuation.resume(returning: status)
                case .failure(let error): continuation.resume(returning: .unavailable(error.localizedDescription))
                }
            }

            let conn = connection ?? makeConnection()
            guard let proxy = conn.remoteObjectProxyWithErrorHandler({ error in
                finish(.failure(error))
            }) as? ProviderCommunication else {
                finish(.success(.unavailable("Could not create network extension XPC proxy.")))
                return
            }

            let work = DispatchWorkItem {
                finish(.success(.unavailable("Network extension XPC timed out.")))
            }
            timeoutWork = work
            DispatchQueue.global().asyncAfter(deadline: .now() + 5, execute: work)

            proxy.updateSnapshot(snapshotJSON: data) { response in
                if let status = try? SharedRuleBridge.decodeStatus(response) {
                    finish(.success(status))
                } else {
                    finish(.success(.unavailable("Network extension returned an unreadable acknowledgement.")))
                }
            }
        }
    }

    private func makeConnection() -> NSXPCConnection {
        let conn = NSXPCConnection(machServiceName: AppConstants.ipcMachServiceName, options: [.privileged])
        conn.exportedInterface = NSXPCInterface(with: AppCommunication.self)
        conn.exportedObject = delegate
        conn.remoteObjectInterface = NSXPCInterface(with: ProviderCommunication.self)
        conn.resume()
        connection = conn
        return conn
    }
}

private final class CLIAppCommunication: NSObject, AppCommunication {
    func promptUser(flowJSON: Data, responseHandler: @escaping (Bool, Bool) -> Void) {
        responseHandler(true, false)
    }
}
