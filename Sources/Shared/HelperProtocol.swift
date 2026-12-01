import Foundation

@objc public protocol HelperProtocol {
    func getVersion(reply: @escaping (String) -> Void)
    @objc optional func restartForUpdate(reply: @escaping (Bool, String?) -> Void)
    func getStatus(reply: @escaping (Data) -> Void)

    func listRules(reply: @escaping (Data) -> Void)
    func addRule(ruleJSON: Data, reply: @escaping (Bool, String?) -> Void)
    func removeRule(idString: String, reply: @escaping (Bool, String?) -> Void)
    func getAuthoritativeSnapshot(reply: @escaping (Data) -> Void)

    func ingestObservationBatch(observationBatch: Data, reply: @escaping (Bool, String?) -> Void)
    func reportExtensionStatus(statusJSON: Data, connected: Bool, reply: @escaping (Bool) -> Void)

    func queryUsage(request: Data, reply: @escaping (Data, String?) -> Void)
    func getLiveUsage(reply: @escaping (Data, String?) -> Void)
    func listKnownApps(reply: @escaping (Data, String?) -> Void)
}

@objc public protocol HelperClientProtocol {
    func notifyPolicyChanged()
    func notifyLog(level: String, message: String)
}

public enum HelperBridge {
    public static let machServiceName = AppConstants.xpcMachServiceName

    public static func remoteInterface() -> NSXPCInterface {
        NSXPCInterface(with: HelperProtocol.self)
    }

    public static func exportedInterface() -> NSXPCInterface {
        NSXPCInterface(with: HelperClientProtocol.self)
    }
}
