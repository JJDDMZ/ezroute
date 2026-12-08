import Foundation

/// Removes only the files EZ Route owns, so a reset cannot touch other apps.
public enum LocalDataReset {
    public static func paths(home: URL) -> [URL] {
        [
            home.appendingPathComponent("Library/Application Support/dev.ezswitch.app"),
            home.appendingPathComponent("Library/Caches/dev.ezswitch.app"),
            home.appendingPathComponent("Library/Preferences/dev.ezswitch.app.plist"),
            home.appendingPathComponent("Library/WebKit/dev.ezswitch.app"),
            home.appendingPathComponent("Library/Saved Application State/dev.ezswitch.app.savedState"),
            home.appendingPathComponent("Library/HTTPStorages/dev.ezswitch.app")
        ]
    }

    public static func remove(home: URL) throws {
        let manager = FileManager.default
        for url in paths(home: home) where manager.fileExists(atPath: url.path) {
            try manager.removeItem(at: url)
        }
    }
}
