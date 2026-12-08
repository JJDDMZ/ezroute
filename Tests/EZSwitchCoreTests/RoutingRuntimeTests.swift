import XCTest
@testable import EZSwitchCore

final class RoutingRuntimeTests: XCTestCase {
    func testVmessApiTypeUsesTheCoresActualSpelling() throws {
        var expected = config
        expected["proxies"] = [["name": "Node", "type": "vmess", "interface-name": "en5"]]
        var actual = proxies; actual["Node"]?["type"] = "Vmess"
        XCTAssertTrue(try RoutingRuntime.matches(configuration: JSONSerialization.data(withJSONObject: expected),
            general: JSONSerialization.data(withJSONObject: general),
            proxies: JSONSerialization.data(withJSONObject: ["proxies": actual]),
            rules: JSONSerialization.data(withJSONObject: ["rules": [["type": "Match", "payload": "", "proxy": "Proxy"]]])))
    }
    func testCorrectRoutingAndTunAreAccepted() throws { XCTAssertTrue(try matches()) }
    func testManagedTunnelRejectsVisibleCaptureDrift() throws {
        var expected = config
        expected["ez-switch-verify-tun"] = true
        let tun: [String: Any] = ["enable": true, "auto-route": true, "strict-route": true,
            "auto-detect-interface": false, "dns-hijack": ["tcp://any:53", "any:53"],
            "inet6-address": ["fd00::1/126"], "route-exclude-address": NSNull()]
        var live = general
        live["ipv6"] = true
        live["tun"] = tun
        XCTAssertTrue(try matches(configuration: expected, general: live))
        live["ipv6"] = false
        XCTAssertFalse(try matches(configuration: expected, general: live))
        live["ipv6"] = true
        for key in ["inet6-address", "auto-detect-interface", "strict-route", "dns-hijack"] {
            live["tun"] = tun.filter { $0.key != key }
            XCTAssertFalse(try matches(configuration: expected, general: live), key)
        }
        let changes: [String: Any] = ["auto-route": false, "strict-route": false,
            "auto-detect-interface": true, "dns-hijack": ["any:53"], "inet6-address": [String](),
            "route-exclude-address": ["::/0"], "include-interface": ["en5"]]
        for (key, value) in changes {
            var altered = tun
            altered[key] = value
            live["tun"] = altered
            XCTAssertFalse(try matches(configuration: expected, general: live), key)
        }
    }

    // API shape observed on an isolated Mihomo v1.19.33 with TUN disabled.
    func testIPv6RuleAndUnboundDirectAdapterMatchCoreRepresentation() throws {
        let expected: [String: Any] = ["mode": "rule", "tun": ["enable": false],
            "proxies": [["name": "Synthetic", "type": "direct"]], "proxy-groups": [],
            "rules": ["IP-CIDR6,::/0,REJECT,no-resolve", "MATCH,REJECT"]]
        let actual: [String: Any] = ["mode": "rule", "tun": ["enable": false], "interface-name": ""]
        let adapters = ["Synthetic": ["type": "Direct", "interface": "", "dialer-proxy": ""]]
        var rules: [[String: Any]] = [
            ["type": "IPCIDR", "payload": "::/0", "proxy": "REJECT", "extra": ["disabled": false]],
            ["type": "Match", "payload": "", "proxy": "REJECT"]]
        XCTAssertTrue(try matches(configuration: expected, general: actual, proxies: adapters, rules: rules))
        rules[0]["extra"] = ["disabled": true]
        XCTAssertFalse(try matches(configuration: expected, general: actual, proxies: adapters, rules: rules))
    }

    func testExplicitlyDisabledTunnelCanBeAuditedWithoutEnablingIt() throws {
        var expected = config; expected["tun"] = ["enable": false]
        var actual = general; actual["tun"] = ["enable": false]
        XCTAssertTrue(try matches(configuration: expected, general: actual))
        actual["tun"] = ["enable": true]
        XCTAssertFalse(try matches(configuration: expected, general: actual))
    }
    func testMissingExpectedTunnelStateCannotBeAccepted() throws {
        var expected = config; expected.removeValue(forKey: "tun")
        XCTAssertFalse(try matches(configuration: expected))
    }
    func testForeignOrWifiBoundNodeIsRejected() throws {
        var changed = proxies; changed["Node"]?["interface"] = "en0"
        XCTAssertFalse(try matches(proxies: changed))
        changed = proxies; changed["Foreign"] = ["type": "Trojan", "interface": "en0"]
        XCTAssertFalse(try matches(proxies: changed))
    }
    func testChangedModeDisabledTunAndChangedRulesAreRejected() throws {
        var runtime = general; runtime["mode"] = "global"
        XCTAssertFalse(try matches(general: runtime))
        runtime = general; runtime["tun"] = ["enable": false]
        XCTAssertFalse(try matches(general: runtime))
        XCTAssertFalse(try matches(rules: [["type": "Match", "payload": "", "proxy": "DIRECT"]]))
    }
    func testGeoIPAcceptsCanonicalCaseButStillChecksCountryAndTarget() throws {
        var expected = config
        expected["rules"] = ["GEOIP,CN,Proxy,no-resolve"]
        func check(_ country: String, _ target: String) throws -> Bool {
            try matches(configuration: expected, rules: [["type": "GeoIP", "payload": country, "proxy": target]])
        }
        XCTAssertTrue(try check("cn", "Proxy"))
        XCTAssertFalse(try check("us", "Proxy"))
        XCTAssertFalse(try check("cn", "DIRECT"))
    }

    func testDirectFallbackInProxyGroupIsRejected() throws {
        var changed = proxies; changed["Proxy"]?["all"] = ["Node", "DIRECT"]
        XCTAssertFalse(try matches(proxies: changed))
    }
    private var config: [String: Any] {
        ["mode": "rule", "interface-name": "en5", "tun": ["enable": true],
         "proxies": [["name": "Node", "type": "trojan", "interface-name": "en5"]],
         "proxy-groups": [["name": "Proxy", "type": "select", "proxies": ["Node"]]], "rules": ["MATCH,Proxy"]]
    }
    private var general: [String: Any] { ["mode": "rule", "interface-name": "en5", "tun": ["enable": true]] }
    private var proxies: [String: [String: Any]] {
        ["Node": ["type": "Trojan", "interface": "en5"], "Proxy": ["type": "Selector", "all": ["Node"], "now": "Node"], "DIRECT": ["type": "Direct"], "GLOBAL": ["type": "Selector"]]
    }
    private func matches(configuration: [String: Any]? = nil, general: [String: Any]? = nil, proxies: [String: [String: Any]]? = nil,
                         rules: [[String: Any]]? = nil) throws -> Bool {
        try RoutingRuntime.matches(configuration: JSONSerialization.data(withJSONObject: configuration ?? config),
            general: JSONSerialization.data(withJSONObject: general ?? self.general),
            proxies: JSONSerialization.data(withJSONObject: ["proxies": proxies ?? self.proxies]),
            rules: JSONSerialization.data(withJSONObject: ["rules": rules ?? [["type": "Match", "payload": "", "proxy": "Proxy"]]]))
    }
}
