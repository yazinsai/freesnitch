import Foundation

public enum AppPreferences {
    public static let suiteName = AppConstants.bundleIdGUI

    public enum Key {
        public static let filterConfigurationState = "PSFilterConfigurationState"
        public static let filterConfigurationDetail = "PSFilterConfigurationDetail"
        public static let loginItemState = "PSLoginItemState"
    }

    public static var defaults: UserDefaults {
        if Bundle.main.bundleIdentifier == AppConstants.bundleIdGUI {
            return UserDefaults.standard
        }
        return UserDefaults(suiteName: suiteName) ?? UserDefaults.standard
    }

    public static func string(forKey key: String) -> String? {
        defaults.string(forKey: key)
    }

    public static func set(_ value: String, forKey key: String) {
        defaults.set(value, forKey: key)
        defaults.synchronize()
    }
}
