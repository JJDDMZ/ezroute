import Foundation
import XCTest
@testable import EZSwitchCore

final class ClashGeneratedProfileTests: XCTestCase {
    private let raw: [String: Any] = [
        "tun": ["enable": true], "mode": "rule",
        "proxies": [["name": "node", "type": "trojan", "server": "example.invalid", "port": 443]],
        "proxy-groups": [["name": "group", "type": "select", "proxies": ["node"]]],
        "rules": ["DOMAIN,local.example,DIRECT", "MATCH,group"]
    ]

    private func encode(_ object: Any) throws -> Data { try JSONSerialization.data(withJSONObject: object) }

    private func script(offline: Bool) throws -> String {
        let routing = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("routing")
        let normalize = try String(contentsOf: routing.appendingPathComponent("clash-usb-wifi.js"), encoding: .utf8)
        let bootstrap = try String(contentsOf: routing.appendingPathComponent("clash-bootstrap.js"), encoding: .utf8)
        let source = "const EZ_BOOTSTRAP_USB = 'en5';\nconst ezSubscriptionNormalizer = (() => {\n" +
            normalize + "\nreturn main;\n})();\n" + bootstrap
        return offline ? source.replacingOccurrences(of: "EZ_BOOTSTRAP_OFFLINE = false", with: "EZ_BOOTSTRAP_OFFLINE = true") : source
    }

    func testRawAndRepeatedManagedLoadsUseCurrentSubscriptionAndVerifiedUSB() throws {
        let data = try encode(raw)
        let name = "引号 ' 和换行\n"
        for offline in [false, true] {
            let source = try script(offline: offline)
            let first = try ClashGeneratedProfile.prepare(data, subscription: data, name: name, script: source)
            XCTAssertFalse(try ClashGeneratedProfile.isOriginal(first))
            var changed = raw
            changed["proxies"] = [["name": "node", "type": "trojan", "server": "new.invalid", "port": 443]]
            XCTAssertThrowsError(try ClashGeneratedProfile.prepare(data, subscription: encode(changed), name: name, script: source))
            let next = try ClashGeneratedProfile.prepare(first, subscription: encode(changed), name: name, script: source)
            let target = RoutingDecision(mode: .split, proxyInterface: "en8", directInterface: "en0", strictProtection: true)
            let output = try RoutingConfiguration.make(baseJSON: next, decision: target)
            let config = try XCTUnwrap(JSONSerialization.jsonObject(with: output) as? [String: Any])
            let nodes = try XCTUnwrap(config["proxies"] as? [[String: Any]])
            let node = try XCTUnwrap(nodes.first { $0["name"] as? String == "node" })
            XCTAssertEqual(node["server"] as? String, "new.invalid")
            XCTAssertEqual(node["interface-name"] as? String, "en8")
            XCTAssertNil(config["ez-switch-offline-base"])
        }
    }

    func testRejectsUnsafeProfilePathsAndDisabledTunnel() throws {
        let registry: [String: Any] = ["current": "a", "items": [["uid": "a", "file": "../other.yaml"]]]
        XCTAssertThrowsError(try ClashGeneratedProfile.selection(registry: encode(registry)))
        var disabled = raw
        disabled["tun"] = ["enable": false]
        XCTAssertThrowsError(try ClashGeneratedProfile.prepare(encode(disabled), subscription: encode(raw),
                                                               name: "test", script: script(offline: false)))
    }
}
