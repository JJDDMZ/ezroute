import Foundation
import JavaScriptCore

public enum ProfileSyncError: Error, LocalizedError {
    case stale, rejected, tunnel, script, refresh, verification, wireless, detachedBackup

    public var errorDescription: String? {
        switch self {
        case .stale: "订阅或配置已变化。请在 Clash 中重新应用当前订阅，再重试。"
        case .rejected: "引导脚本无法处理当前配置。请检查订阅规则、节点类型和扩展脚本。"
        case .tunnel: "生成配置中的 TUN 未开启，请在 Clash 中确认 TUN 状态。"
        case .script: "无法运行应用内置的路由脚本。"
        case .refresh: "脚本已恢复。请在 Clash 中重新应用当前订阅，再点一次纯净退出。恢复进度已保留。"
        case .verification: "Clash 当前的规则、节点或 TUN 与恢复目标不一致。请重新应用订阅后重试。"
        case .wireless: "恢复原订阅会解除出口限制。请先断开未信任的 Wi-Fi，或使用普通退出保留退出策略。"
        case .detachedBackup: "仍有旧订阅的脚本备份。请先将 ClashBridge 中的遗留备份移到其他目录，再重置。"
        }
    }
}

public enum ClashGeneratedProfile {
    public static func selection(registry: Data) throws -> (name: String, file: String) {
        guard let root = try JSONSerialization.jsonObject(with: registry) as? [String: Any],
              let id = root["current"] as? String,
              let items = root["items"] as? [[String: Any]],
              let selected = items.first(where: { $0["uid"] as? String == id }) else {
            throw ClashBootstrapError.invalidRegistry
        }
        guard let file = selected["file"] as? String, !file.isEmpty, !file.hasPrefix("."),
              !file.contains("/") else { throw ClashBootstrapError.invalidRegistry }
        return (selected["name"] as? String ?? "", file)
    }

    public static func isOriginal(_ data: Data) throws -> Bool {
        guard let config = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let nodes = config["proxies"] as? [[String: Any]],
              let rules = config["rules"] as? [String], !rules.isEmpty else { return false }
        return !config.keys.contains(where: { $0.hasPrefix("ez-switch-") }) &&
            !nodes.contains { ["EZ-Campus", "EZ-USB-DNS"].contains($0["name"] as? String ?? "") }
    }

    public static func matchesSubscription(_ data: Data, subscription: Data) throws -> Bool {
        guard let config = try JSONSerialization.jsonObject(with: data) as? NSDictionary,
              let source = try JSONSerialization.jsonObject(with: subscription) as? NSDictionary,
              let nodes = source["proxies"] as? NSArray, nodes.count > 0,
              let rules = source["rules"] as? NSArray, rules.count > 0 else { return false }
        return nodes.isEqual(config["proxies"]) && rules.isEqual(config["rules"]) &&
            (source["proxy-groups"] as? NSArray ?? []).isEqual(config["proxy-groups"] as? NSArray ?? [])
    }

    /// A reload can succeed before closing old connections fails. Persist that
    /// obligation so a retry still drains them even if the rules already match.
    @MainActor public static func restoreRuntime(_ target: Data, controller: any RoutingController,
        needsDrain: Bool, recordDrain: (Bool) -> Void, validate: () throws -> Void) async throws {
        guard try isOriginal(target),
              let config = try JSONSerialization.jsonObject(with: target) as? [String: Any],
              let tunnel = (config["tun"] as? [String: Any])?["enable"] as? Bool else {
            throw ProfileSyncError.refresh
        }
        guard try await controller.tunnelEnabled() == tunnel else { throw ProfileSyncError.refresh }
        let matches = try await controller.verify(configuration: target)
        if !matches {
            guard try await controller.tunnelEnabled() == tunnel else { throw ProfileSyncError.refresh }
            try validate()
            recordDrain(true)
            try await controller.apply(configuration: target)
        }
        if !matches || needsDrain {
            try await controller.closeConnections()
            try await controller.flushDNS()
            guard try await controller.verify(configuration: target) else { throw ProfileSyncError.verification }
            recordDrain(false)
        }
        try validate()
    }

    /// Use the selected subscription even when Verge still holds an earlier managed
    /// result. Keep Verge's listeners and TUN settings. Never execute subscription text.
    public static func prepare(_ data: Data, subscription: Data, name: String, script: String) throws -> Data {
        guard var input = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let source = try JSONSerialization.jsonObject(with: subscription) as? [String: Any] else {
            throw MihomoClientError.malformed
        }
        guard (input["tun"] as? [String: Any])?["enable"] as? Bool == true else {
            throw ProfileSyncError.tunnel
        }
        if try isOriginal(data) {
            guard try matchesSubscription(data, subscription: subscription) else { throw ProfileSyncError.stale }
        } else {
            let names = Set((input["proxies"] as? [[String: Any]] ?? []).compactMap { $0["name"] as? String })
            guard input["ez-switch-bootstrap-version"] as? Int == 1 ||
                    names.isSuperset(of: ["EZ-Campus", "EZ-USB-DNS"]) else { throw ProfileSyncError.stale }
            input = input.filter { !$0.key.hasPrefix("ez-switch-") }
            for key in ["proxies", "proxy-groups", "rules", "proxy-providers", "rule-providers",
                        "sub-rules", "listeners", "tunnels"] {
                input[key] = source[key]
            }
        }
        guard let context = JSContext() else { throw ProfileSyncError.script }
        context.evaluateScript(script)
        guard context.exception == nil,
              let output = context.objectForKeyedSubscript("main")?.call(withArguments: [input, name]),
              context.exception == nil, let object = output.toDictionary(),
              JSONSerialization.isValidJSONObject(object) else { throw ProfileSyncError.script }
        let result = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
        guard let config = try JSONSerialization.jsonObject(with: result) as? [String: Any],
              config["ez-switch-bootstrap-error"] == nil,
              config["ez-switch-bootstrap-version"] as? Int == 1,
              config["ez-switch-profile-name"] as? String == name else { throw ProfileSyncError.rejected }
        _ = try RoutingConfiguration.make(baseJSON: result,
            decision: .init(mode: .blocked, proxyInterface: nil, directInterface: nil))
        return result
    }
}
