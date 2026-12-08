import Foundation
import CoreWLAN
import SystemConfiguration
import EZSwitchCore

struct RoutingNetworkReading {
    let network: RoutingNetwork
    let wifiName: String?
    let registrationAllowed: Bool
    let message: String?
    var identity: String = "unknown"
    var wirelessService: String?
    var strictRegistrationAllowed: Bool {
        network.ssid.map { (1...32).contains($0.count) } == true &&
            network.security.map { (0...15).contains($0) } == true
    }
}

@MainActor enum RoutingNetworkReader {
    // A powered campus interface can carry IPv6 even when the IPv4 picker sees no outlet.
    static func canReleaseProtection(trusted: [RegisteredHotspot], strict: [RegisteredHotspot],
                                     identityAuthorized: Bool, strictUnreadable: Bool) -> Bool {
        guard let interfaces = CWWiFiClient.shared().interfaces(), !interfaces.isEmpty,
              let store = SCDynamicStoreCreate(nil, "EZRouteExit" as CFString, nil, nil) else { return false }
        return interfaces.allSatisfy { wifi in
            if !wifi.powerOn() { return true }
            guard let name = wifi.interfaceName else { return false }
            let key = "State:/Network/Interface/\(name)/"
            let link = SCDynamicStoreCopyValue(store, (key + "Link") as CFString) as? [String: Any]
            if link?["Active"] as? Bool == false,
               SCDynamicStoreCopyValue(store, (key + "IPv4") as CFString) == nil,
               SCDynamicStoreCopyValue(store, (key + "IPv6") as CFString) == nil { return true }
            guard identityAuthorized, !strictUnreadable, let ssid = wifi.ssidData(),
                  !strict.contains(where: { $0.ssid == ssid }) else { return false }
            return trusted.contains { $0.matches(ssid: ssid, security: Int(wifi.security().rawValue)) }
        }
    }

    static func read(phones: DeviceSnapshot, deviceID: String,
                     registrations: [RegisteredHotspot], identityAuthorized: Bool,
                     strictRegistrations: [RegisteredHotspot] = [],
                     strictDataUnreadable: Bool = false) -> RoutingNetworkReading {
        guard phones.error == nil,
              let store = SCDynamicStoreCreate(nil, "EZSwitchRouting" as CFString, nil, nil),
              SCDynamicStoreCopyKeyList(store, "State:/Network/.*" as CFString) != nil else {
            return .init(network: .init(stateReadable: false), wifiName: nil,
                         registrationAllowed: false, message: "网络状态读取失败。")
        }
        func ready(_ name: String) -> Bool {
            guard RoutingPolicy.validInterface(name) else { return false }
            let link = SCDynamicStoreCopyValue(store, "State:/Network/Interface/\(name)/Link" as CFString) as? [String: Any]
            let ipv4 = SCDynamicStoreCopyValue(store, "State:/Network/Interface/\(name)/IPv4" as CFString) as? [String: Any]
            return RoutingPolicy.usableIPv4(active: link?["Active"] as? Bool == true,
                                           addresses: ipv4?["Addresses"] as? [String] ?? [])
        }
        let usbCandidates = (phones.devices.first { $0.id == deviceID }?.networkInterfaces ?? []).filter(ready)
        guard usbCandidates.count <= 1 else {
            return .init(network: .init(stateReadable: false), wifiName: nil, registrationAllowed: false,
                         message: "所选设备有多个可用 USB 网络接口，正在等待唯一可用出口。")
        }
        let usb = usbCandidates.first
        // An IPv6-only service still needs DNS protection. Only offer a Wi-Fi
        // outlet to the IPv4-bound routing policy when its IPv4 link is usable.
        let available = (CWWiFiClient.shared().interfaces() ?? []).filter { wifi in
            guard wifi.powerOn(), let name = wifi.interfaceName else { return false }
            if ready(name) { return true }
            let key = "State:/Network/Interface/\(name)/"
            let link = SCDynamicStoreCopyValue(store, (key + "Link") as CFString) as? [String: Any]
            return link?["Active"] as? Bool == true &&
                SCDynamicStoreCopyValue(store, (key + "IPv6") as CFString) != nil
        }
        guard available.count <= 1 else {
            return .init(network: .init(stateReadable: false), wifiName: nil,
                         registrationAllowed: false, message: "检测到多个 Wi-Fi 出口，正在等待唯一可用出口。")
        }
        let wifi = available.first
        let ssid = identityAuthorized ? wifi?.ssidData() : nil
        let security = identityAuthorized ? wifi.map { Int($0.security().rawValue) } : nil
        let canRegister = ssid.map { (1...32).contains($0.count) } == true &&
            security.map(RoutingPolicy.personalSecurity) == true
        func addressIdentity(_ name: String?) -> String {
            guard let name else { return "none" }
            let value = SCDynamicStoreCopyValue(store, "State:/Network/Interface/\(name)/IPv4" as CFString) as? [String: Any]
            let ipv6 = SCDynamicStoreCopyValue(store, "State:/Network/Interface/\(name)/IPv6" as CFString) as? [String: Any]
            let addresses = (value?["Addresses"] as? [String] ?? []) + (ipv6?["Addresses"] as? [String] ?? [])
            return name + ":" + addresses.sorted().joined(separator: ",")
        }
        let identity = [addressIdentity(usb), addressIdentity(wifi?.interfaceName),
                        ssid?.base64EncodedString() ?? "unknown", String(security ?? -1),
                        identityAuthorized ? wifi?.bssid() ?? "unknown" : "unknown"].joined(separator: "|")
        let name = ssid.flatMap { String(data: $0, encoding: .utf8) }
        let outlet = wifi?.interfaceName.flatMap { ready($0) ? $0 : nil }
        var network = RoutingNetwork(usbInterface: usb, wifiInterface: outlet,
                                     ssid: ssid, security: security, registrations: registrations,
                                     strictDataUnreadable: strictDataUnreadable)
        network.strictRegistrations = strictRegistrations
        return .init(network: network,
                     wifiName: name, registrationAllowed: canRegister,
                     message: wifi != nil && outlet == nil ? "Wi-Fi 缺少可用 IPv4 地址，仅允许 USB 出口或阻断。" : wifi != nil && ssid == nil ? (strictRegistrations.isEmpty ?
                        "Wi-Fi 名称读取失败，该网络仅用于直连。" : "Wi-Fi 名称读取失败，仅保留 USB 出口或阻断。") : nil, identity: identity, wirelessService: wifi?.interfaceName)
    }
}
