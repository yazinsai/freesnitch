import AppKit
import Foundation
import NetworkExtension
import ServiceManagement
import SystemExtensions

@main
final class FreeSnitchHeadlessHost: NSObject, NSApplicationDelegate, OSSystemExtensionRequestDelegate, HelperClientProtocol, AppCommunication {
    private static let shared = FreeSnitchHeadlessHost()

    static func main() {
        AppBundleIdentity.captureRunningIdentity()
        let app = NSApplication.shared
        app.setActivationPolicy(.prohibited)
        app.delegate = shared
        app.run()
    }

    private var helperConnection: NSXPCConnection?
    private var reconnectTimer: Timer?
    private var ipcReconnectTimer: Timer?
    private var didRequestHelperRestart = false
    private var extensionActive = false
    private var ipcConnected = false
    private var persistenceQueue = SharedRuleBridge.NewestWriteWinsQueue()
    private var persistenceInFlight = false
    private var snapshotRecovery = FilterRestartRecovery()
    private var filterRestartInFlight = false

    func applicationDidFinishLaunching(_ notification: Notification) {
        PSLog.info(PSLog.app, "FreeSnitch headless host starting build=\(AppBundleIdentity.running ?? AppConstants.version)")
        registerLoginItemIfNeeded()
        registerHelperIfNeeded()
        connectHelper()
        activateSystemExtension()
    }

    // MARK: - Helper & Login Item lifecycle

    private func registerLoginItemIfNeeded() {
        let mainApp = SMAppService.mainApp
        switch mainApp.status {
        case .notRegistered, .notFound:
            do {
                try mainApp.register()
                PSLog.info(PSLog.app, "Registered headless FreeSnitch.app as login item (status=\(mainApp.status.rawValue))")
            } catch {
                PSLog.error(PSLog.app, "Login item registration failed: \(error.localizedDescription)")
            }
        case .enabled, .requiresApproval:
            break
        @unknown default:
            break
        }
        let state: String
        switch mainApp.status {
        case .enabled: state = "enabled"
        case .requiresApproval: state = "requires-approval"
        case .notRegistered: state = "not-registered"
        case .notFound: state = "not-found"
        @unknown default: state = "unknown"
        }
        AppPreferences.set(state, forKey: AppPreferences.Key.loginItemState)
    }

    private func registerHelperIfNeeded() {
        let service = SMAppService.daemon(plistName: "io.isaaclins.freesnitch.helper.plist")
        switch service.status {
        case .notRegistered, .notFound, .enabled:
            do {
                try service.register()
                PSLog.info(PSLog.app, "Ensured helper daemon registration via SMAppService (status=\(service.status.rawValue))")
            } catch {
                PSLog.error(PSLog.app, "SMAppService daemon registration note: \(error.localizedDescription)")
            }
        case .requiresApproval:
            break
        @unknown default:
            break
        }
    }

    private func connectHelper() {
        helperConnection?.invalidate()
        let conn = NSXPCConnection(machServiceName: AppConstants.xpcMachServiceName, options: [.privileged])
        conn.remoteObjectInterface = HelperBridge.remoteInterface()
        conn.exportedInterface = HelperBridge.exportedInterface()
        conn.exportedObject = self
        conn.invalidationHandler = { [weak self] in
            DispatchQueue.main.async { self?.scheduleHelperReconnect() }
        }
        conn.interruptionHandler = { [weak self] in
            DispatchQueue.main.async { self?.scheduleHelperReconnect() }
        }
        conn.resume()
        helperConnection = conn

        guard let proxy = conn.remoteObjectProxyWithErrorHandler({ [weak self] error in
            PSLog.error(PSLog.app, "Helper XPC connection error: \(error.localizedDescription)")
            DispatchQueue.main.async { self?.scheduleHelperReconnect() }
        }) as? HelperProtocol else { return }

        proxy.getVersion { [weak self] version in
            DispatchQueue.main.async {
                guard let self else { return }
                self.reconnectTimer?.invalidate()
                self.reconnectTimer = nil
                if let expected = AppBundleIdentity.running,
                   !AppConstants.identityMatches(reported: version, expected: expected),
                   !self.didRequestHelperRestart {
                    self.didRequestHelperRestart = true
                    PSLog.info(PSLog.app, "Helper version \(version) differs from app \(expected); requesting restart")
                    proxy.restartForUpdate?(reply: { ok, msg in
                        PSLog.info(PSLog.app, "Helper restartForUpdate ok=\(ok) msg=\(msg ?? "")")
                    })
                    self.scheduleHelperReconnect()
                    return
                }
                self.syncPolicyFromHelper()
            }
        }
    }

    private func scheduleHelperReconnect() {
        guard reconnectTimer == nil else { return }
        reconnectTimer = Timer.scheduledTimer(withTimeInterval: 5, repeats: false) { [weak self] _ in
            self?.reconnectTimer = nil
            self?.connectHelper()
        }
    }

    private func helperProxy() -> HelperProtocol? {
        helperConnection?.remoteObjectProxyWithErrorHandler { error in
            PSLog.error(PSLog.app, "Helper XPC proxy error: \(error.localizedDescription)")
        } as? HelperProtocol
    }

    // MARK: - HelperClientProtocol

    func notifyPolicyChanged() {
        DispatchQueue.main.async { [weak self] in
            self?.syncPolicyFromHelper()
        }
    }

    func notifyLog(level: String, message: String) {
        PSLog.debug(PSLog.app, "helper[\(level)]: \(message)")
    }

    // MARK: - System extension activation & policy sync

    private var hasEmbeddedExtension: Bool {
        let dir = Bundle.main.bundleURL.appendingPathComponent("Contents/Library/SystemExtensions")
        guard let urls = try? FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil) else {
            return false
        }
        return urls.contains { $0.pathExtension == "systemextension" }
    }

    private func activateSystemExtension() {
        guard hasEmbeddedExtension else {
            PSLog.info(PSLog.app, "No embedded network extension in this build")
            return
        }
        let request = OSSystemExtensionRequest.activationRequest(
            forExtensionWithIdentifier: AppConstants.bundleIdNetExt,
            queue: .main
        )
        request.delegate = self
        OSSystemExtensionManager.shared.submitRequest(request)
    }

    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        guard result == .completed else {
            PSLog.info(PSLog.app, "System extension activation will complete after reboot")
            return
        }
        PSLog.info(PSLog.app, "Network extension activated; enabling filter and IPC")
        extensionActive = true
        registerExtensionIPC()
        syncPolicyFromHelper()
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        PSLog.error(PSLog.app, "System extension activation failed: \(error.localizedDescription)")
    }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        PSLog.info(PSLog.app, "Network extension awaiting user approval in System Settings > Login Items & Extensions")
    }

    func request(_ request: OSSystemExtensionRequest,
                 actionForReplacingExtension existing: OSSystemExtensionProperties,
                 withExtension ext: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction {
        .replace
    }

    private func registerExtensionIPC() {
        IPCConnection.shared.register(delegate: self) { [weak self] ok, status in
            DispatchQueue.main.async {
                guard let self else { return }
                self.ipcConnected = ok
                self.handleSnapshotStatus(status)
                if ok {
                    self.ipcReconnectTimer?.invalidate()
                    self.ipcReconnectTimer = nil
                    self.syncPolicyFromHelper()
                } else {
                    self.scheduleIPCReconnect()
                }
            }
        }
    }

    private func scheduleIPCReconnect() {
        guard extensionActive, ipcReconnectTimer == nil else { return }
        ipcReconnectTimer = Timer.scheduledTimer(withTimeInterval: 3, repeats: false) { [weak self] _ in
            self?.ipcReconnectTimer = nil
            self?.registerExtensionIPC()
        }
    }

    private func syncPolicyFromHelper() {
        guard let proxy = helperProxy() else { return }
        proxy.getAuthoritativeSnapshot { [weak self] data in
            DispatchQueue.main.async {
                guard let self, !data.isEmpty,
                      let snapshot = try? SharedRuleBridge.decode(data) else { return }
                self.pushLiveSnapshot(data)
                if self.extensionActive, let bootData = try? SharedRuleBridge.encodeBootSnapshot(snapshot) {
                    self.persistenceQueue.enqueue(bootData)
                    self.flushFilterPersistence()
                }
            }
        }
    }

    private func pushLiveSnapshot(_ data: Data) {
        guard extensionActive else { return }
        if !ipcConnected {
            registerExtensionIPC()
            return
        }
        IPCConnection.shared.sendSnapshot(data) { [weak self] status in
            DispatchQueue.main.async {
                self?.handleSnapshotStatus(status)
            }
        }
    }

    private func handleSnapshotStatus(_ status: SharedRuleBridge.SnapshotStatus) {
        if let encoded = try? SharedRuleBridge.encode(status) {
            helperProxy()?.reportExtensionStatus(statusJSON: encoded, connected: ipcConnected) { _ in }
        }
        if status.isReady {
            snapshotRecovery.noteHealthy()
            return
        }
        if case .restartFilter = snapshotRecovery.decide(for: status) {
            restartFilterProvider()
        }
    }

    private func flushFilterPersistence() {
        guard !persistenceInFlight, persistenceQueue.hasPending else { return }
        persistenceInFlight = true
        let generationAtLoad = persistenceQueue.generation
        let mgr = NEFilterManager.shared()
        mgr.loadFromPreferences { [weak self] loadError in
            DispatchQueue.main.async {
                guard let self else { return }
                if let loadError {
                    self.persistenceInFlight = false
                    self.recordFilterDiagnostic(state: "degraded", detail: "Filter load failed: \(loadError.localizedDescription)")
                    self.persistenceQueue.discardThrough(generationAtLoad)
                    return
                }
                let bootData = self.persistenceQueue.takeNewest()?.data
                let config = mgr.providerConfiguration ?? NEFilterProviderConfiguration()
                config.filterSockets = true
                config.filterPackets = false
                if let bootData {
                    var vendor = config.vendorConfiguration ?? [:]
                    vendor[SharedRuleBridge.bootSnapshotVendorConfigurationKey] = bootData
                    config.vendorConfiguration = vendor
                }
                mgr.providerConfiguration = config
                mgr.localizedDescription = "FreeSnitch"
                mgr.isEnabled = true
                mgr.saveToPreferences { saveError in
                    DispatchQueue.main.async {
                        self.persistenceInFlight = false
                        if let saveError {
                            self.recordFilterDiagnostic(state: "degraded", detail: "Filter save failed: \(saveError.localizedDescription)")
                        } else {
                            self.recordFilterDiagnostic(state: "installed-enabled", detail: "The content filter configuration is installed and enabled.")
                            if !self.ipcConnected { self.registerExtensionIPC() }
                        }
                        if self.persistenceQueue.hasNewerWork(since: generationAtLoad) {
                            self.flushFilterPersistence()
                        }
                    }
                }
            }
        }
    }

    private func restartFilterProvider() {
        guard !filterRestartInFlight else { return }
        filterRestartInFlight = true
        let mgr = NEFilterManager.shared()
        mgr.loadFromPreferences { [weak self] loadError in
            DispatchQueue.main.async {
                guard let self else { return }
                guard loadError == nil else { self.filterRestartInFlight = false; return }
                mgr.isEnabled = false
                mgr.saveToPreferences { _ in
                    DispatchQueue.main.async {
                        mgr.localizedDescription = "FreeSnitch"
                        mgr.isEnabled = true
                        mgr.saveToPreferences { _ in
                            DispatchQueue.main.async {
                                self.filterRestartInFlight = false
                                self.registerExtensionIPC()
                                self.syncPolicyFromHelper()
                            }
                        }
                    }
                }
            }
        }
    }

    private func recordFilterDiagnostic(state: String, detail: String) {
        AppPreferences.set(state, forKey: AppPreferences.Key.filterConfigurationState)
        AppPreferences.set(detail, forKey: AppPreferences.Key.filterConfigurationDetail)
    }

    // MARK: - AppCommunication (from NetExt)

    func promptUser(flowJSON: Data, responseHandler: @escaping (Bool, Bool) -> Void) {
        // Headless default-allow mode: never pause flows for interactive prompts.
        responseHandler(true, false)
    }

    func recordObservationBatch(observationBatch: Data, responseHandler: @escaping (Bool) -> Void) {
        guard observationBatch.count <= InsightsLimits.maxBatchBytes,
              let proxy = helperProxy() else {
            responseHandler(false)
            return
        }
        proxy.ingestObservationBatch(observationBatch: observationBatch) { ok, _ in
            responseHandler(ok)
        }
    }
}
