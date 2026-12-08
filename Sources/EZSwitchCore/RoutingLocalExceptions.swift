import Foundation

public enum RoutingLocalExceptions {
    public static let campusPinned = "192.0.2.10/32"
    public static let campusPortal = "192.0.2.20/32"
    public static let campusSSH = "192.0.2.30/32"
    public static let entries = [
        ("实验室服务器", campusPinned),
        ("校园网认证服务器", campusPortal),
        ("EBox SSH 服务器", campusSSH)
    ]
    private static let addresses = entries.map { $0.1 }

    static func rules(target: String) -> [String] {
        addresses.map { "IP-CIDR,\($0),\(target),no-resolve" }
    }

    static func contains(_ rule: String) -> Bool {
        addresses.contains { rule.hasPrefix("IP-CIDR,\($0),") }
    }
}
