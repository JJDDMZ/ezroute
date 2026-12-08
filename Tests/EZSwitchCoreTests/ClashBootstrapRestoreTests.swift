import XCTest
@testable import EZSwitchCore

final class ClashBootstrapRestoreTests: XCTestCase {
    private var root: URL!
    private var profiles: URL!
    private var backup: URL!

    override func setUpWithError() throws {
        root = FileManager.default.temporaryDirectory.appendingPathComponent("restore-" + UUID().uuidString)
        profiles = root.appendingPathComponent("profiles")
        backup = root.appendingPathComponent("backup")
        try FileManager.default.createDirectory(at: profiles, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: backup, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: root)
    }

    private func write(_ text: String, to url: URL) throws {
        try Data(text.utf8).write(to: url)
    }

    private func read(_ url: URL) throws -> String {
        String(decoding: try Data(contentsOf: url), as: UTF8.self)
    }

    private func registry(script: String = "Script") -> Data {
        let items: [[String: Any]] = [
            ["uid": "Script", "type": "script", "file": "Script.js"],
            ["uid": "legacy", "type": "script", "file": "legacy.js"],
            ["uid": "p1", "type": "local", "file": "p1.yaml", "option": ["script": script]]
        ]
        return try! JSONSerialization.data(withJSONObject: ["current": "p1", "items": items])
    }

    private func installFixture() throws {
        try write("managed", to: profiles.appendingPathComponent("Script.js"))
        try write(ClashBootstrap.identityScript, to: backup.appendingPathComponent("global-original.js"))
        try write("managed", to: backup.appendingPathComponent("global-managed.js"))
        try write(ClashBootstrap.identityScript, to: profiles.appendingPathComponent("legacy.js"))
        try write("legacy-original", to: backup.appendingPathComponent("legacy-legacy.js"))
        try write("{}", to: profiles.appendingPathComponent("p1.yaml"))
    }

    func testRestorePutsOriginalGlobalBackAndRemovesManagedState() throws {
        try installFixture()
        let changed = try ClashBootstrap.restore(directory: root, registry: registry(), backupDirectory: backup)
        XCTAssertTrue(changed)
        XCTAssertEqual(try read(profiles.appendingPathComponent("Script.js")), ClashBootstrap.identityScript)
        XCTAssertEqual(try read(profiles.appendingPathComponent("legacy.js")), "legacy-original")
        XCTAssertEqual(try read(backup.appendingPathComponent("global-managed.js")), "managed")
        XCTAssertFalse(try ClashBootstrap.restore(directory: root, registry: registry(), backupDirectory: backup))
        try ClashBootstrap.finishRestore(directory: root, registry: registry(), backupDirectory: backup)
        XCTAssertFalse(try ClashBootstrap.restore(directory: root, registry: registry(script: "legacy"), backupDirectory: backup))
        try ClashBootstrap.requireEmptyBackupDirectory(backup)
        XCTAssertFalse(FileManager.default.fileExists(atPath: backup.appendingPathComponent("global-managed.js").path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: backup.appendingPathComponent("global-original.js").path))
    }

    func testRestoreLegacyScriptWhenProfileSelectsIt() throws {
        try installFixture()
        _ = try ClashBootstrap.restore(directory: root, registry: registry(script: "legacy"), backupDirectory: backup)
        XCTAssertEqual(try read(profiles.appendingPathComponent("legacy.js")), "legacy-original")
        try ClashBootstrap.finishRestore(directory: root, registry: registry(script: "legacy"), backupDirectory: backup)
        XCTAssertFalse(FileManager.default.fileExists(atPath: backup.appendingPathComponent("legacy-legacy.js").path))
    }

    func testMissingBackupDistinguishesUnknownFromClean() throws {
        try write("managed", to: profiles.appendingPathComponent("Script.js"))
        XCTAssertThrowsError(try ClashBootstrap.restore(directory: root, registry: registry(), backupDirectory: backup))
        XCTAssertEqual(try read(profiles.appendingPathComponent("Script.js")), "managed")
        try write(ClashBootstrap.identityScript, to: profiles.appendingPathComponent("Script.js"))
        XCTAssertFalse(try ClashBootstrap.restore(directory: root, registry: registry(), backupDirectory: backup))
    }

    func testRestoreRefusesToOverwriteForeignScript() throws {
        try installFixture()
        try write("foreign", to: profiles.appendingPathComponent("Script.js"))
        XCTAssertThrowsError(try ClashBootstrap.restore(
            directory: root, registry: registry(), backupDirectory: backup)) { error in
            guard case ClashBootstrapError.recovery = error else {
                return XCTFail("unexpected error: \(error)")
            }
        }
        XCTAssertEqual(try read(profiles.appendingPathComponent("Script.js")), "foreign")
    }

    func testRestoreRejectsSymlinkedLiveScript() throws {
        try installFixture()
        let outside = root.appendingPathComponent("outside.js")
        try write("outside", to: outside)
        try FileManager.default.removeItem(at: profiles.appendingPathComponent("Script.js"))
        try FileManager.default.createSymbolicLink(
            at: profiles.appendingPathComponent("Script.js"), withDestinationURL: outside)
        XCTAssertThrowsError(try ClashBootstrap.restore(
            directory: root, registry: registry(), backupDirectory: backup)) { error in
            guard case ClashBootstrapError.unsafeFile = error else {
                return XCTFail("unexpected error: \(error)")
            }
        }
    }

    func testPartialRecoveryPreservesEditsAndResumesAfterRepair() throws {
        let global = profiles.appendingPathComponent("Script.js")
        let local = profiles.appendingPathComponent("legacy.js")
        try write(ClashBootstrap.identityScript, to: global)
        try write("old", to: local)
        let selected = registry(script: "legacy")
        XCTAssertTrue(try ClashBootstrap.install(directory: root, registry: selected, backupDirectory: backup,
                                                 script: "managed", ownedLegacy: "old"))
        try ClashBootstrap.verifyInstalled(directory: root, registry: selected, backupDirectory: backup, script: "managed")
        try write("// edited\n" + ClashBootstrap.identityScript, to: local)
        XCTAssertThrowsError(try ClashBootstrap.verifyInstalled(directory: root, registry: selected,
                                                               backupDirectory: backup, script: "managed"))
        XCTAssertThrowsError(try ClashBootstrap.restore(directory: root, registry: registry(), backupDirectory: backup))
        XCTAssertEqual(try read(global), ClashBootstrap.identityScript)
        XCTAssertTrue(try read(local).hasPrefix("// edited"))
        XCTAssertEqual(try read(backup.appendingPathComponent("legacy-legacy.js")), "old")
        try write(ClashBootstrap.identityScript, to: local)
        XCTAssertTrue(try ClashBootstrap.restore(directory: root, registry: registry(), backupDirectory: backup))
        XCTAssertEqual(try read(local), "old")
        try write("later edit", to: global)
        XCTAssertThrowsError(try ClashBootstrap.finishRestore(directory: root, registry: registry(), backupDirectory: backup))
        XCTAssertEqual(try read(backup.appendingPathComponent("global-original.js")), ClashBootstrap.identityScript)
    }

    func testDetachedOldBackupSurvivesCleanExitAndBlocksReset() throws {
        try write(ClashBootstrap.identityScript, to: profiles.appendingPathComponent("Script.js"))
        let detached = backup.appendingPathComponent("legacy-detached.js")
        try write("old", to: detached)
        XCTAssertFalse(try ClashBootstrap.restore(directory: root, registry: registry(), backupDirectory: backup))
        try ClashBootstrap.finishRestore(directory: root, registry: registry(), backupDirectory: backup)
        XCTAssertEqual(try read(detached), "old")
        XCTAssertThrowsError(try ClashBootstrap.requireEmptyBackupDirectory(backup))
    }

    func testMissingGlobalOriginalStillRestoresKnownLegacy() throws {
        try installFixture()
        try FileManager.default.removeItem(at: backup.appendingPathComponent("global-original.js"))
        XCTAssertThrowsError(try ClashBootstrap.restore(directory: root, registry: registry(), backupDirectory: backup)) {
            XCTAssertTrue($0.localizedDescription.contains("global-original.js"))
        }
        XCTAssertEqual(try read(profiles.appendingPathComponent("legacy.js")), "legacy-original")
        XCTAssertEqual(try read(backup.appendingPathComponent("legacy-legacy.js")), "legacy-original")
        XCTAssertEqual(try read(profiles.appendingPathComponent("Script.js")), "managed")
    }

    func testChangedRegistryTargetCannotRedirectRestore() throws {
        try installFixture()
        _ = try ClashBootstrap.restore(directory: root, registry: registry(), backupDirectory: backup)
        let moved = Data(String(decoding: registry(), as: UTF8.self)
            .replacingOccurrences(of: "legacy.js", with: "another.js").utf8)
        let other = profiles.appendingPathComponent("another.js")
        try write(ClashBootstrap.identityScript, to: other)
        XCTAssertThrowsError(try ClashBootstrap.finishRestore(directory: root, registry: moved, backupDirectory: backup))
        XCTAssertEqual(try read(other), ClashBootstrap.identityScript)
    }
}
