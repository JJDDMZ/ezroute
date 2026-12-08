import XCTest
@testable import EZSwitchCore

final class LocalDataResetTests: XCTestCase {
    private var home: URL!

    override func setUpWithError() throws {
        home = FileManager.default.temporaryDirectory.appendingPathComponent("reset-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: home, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: home)
    }

    func testPathsCoverTheAppOwnedLocationsOnly() {
        let paths = LocalDataReset.paths(home: home).map(\.path)
        XCTAssertTrue(paths.contains(home.appendingPathComponent("Library/Application Support/dev.ezswitch.app").path))
        XCTAssertTrue(paths.contains(home.appendingPathComponent("Library/Preferences/dev.ezswitch.app.plist").path))
        XCTAssertTrue(paths.contains(home.appendingPathComponent("Library/Caches/dev.ezswitch.app").path))
        XCTAssertFalse(paths.contains(home.path))
        XCTAssertFalse(paths.contains(home.appendingPathComponent("Library").path))
    }

    func testRemoveDeletesOnlyAppDataAndKeepsUnrelatedFiles() throws {
        let appSupport = home.appendingPathComponent("Library/Application Support/dev.ezswitch.app")
        let other = home.appendingPathComponent("Library/Application Support/Other")
        let preferences = home.appendingPathComponent("Library/Preferences/dev.ezswitch.app.plist")
        try FileManager.default.createDirectory(at: appSupport, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: other, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(
            at: preferences.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data("keep".utf8).write(to: other.appendingPathComponent("keep.txt"))
        try Data("pref".utf8).write(to: preferences)
        try Data("traffic".utf8).write(to: appSupport.appendingPathComponent("traffic.json"))

        try LocalDataReset.remove(home: home)

        XCTAssertFalse(FileManager.default.fileExists(atPath: appSupport.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: preferences.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: other.appendingPathComponent("keep.txt").path))
    }

    func testRemoveIsIdempotentWhenNothingExists() throws {
        XCTAssertNoThrow(try LocalDataReset.remove(home: home))
    }
}
