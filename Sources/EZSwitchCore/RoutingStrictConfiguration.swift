import Foundation

/// Restricts the existing transaction output. It never treats a subscription DIRECT as permission.
enum RoutingStrictConfiguration {
    static let relayHosts = ["mask.icloud.com", "mask-h2.icloud.com", "mask-api.icloud.com",
        "apple-relay.cloudflare.com", "apple-relay.fastly-edge.com", "apple-relay.apple.com", "cp4.cloudflare.com"]

    static func make(_ input: [String: Any], originalRules: [String], decision: RoutingDecision,
                     appleViaProxy: Bool) throws -> [String: Any] {
        guard decision.mode == .split || decision.mode == .directOnly else {
            throw RoutingConfigurationError.invalidDecision
        }
        var out = input
        let campus = "EZ-Campus"
        let online = decision.proxyInterface != nil
        let fallbackFields = originalRules.last?.components(separatedBy: ",") ?? []
        let fallback = online ? (fallbackFields.last ?? "REJECT") : "REJECT"
        guard fallback != campus else { throw RoutingConfigurationError.unsupported }
        var rejects: [String] = []
        var proxies: [String] = []
        for rule in originalRules where !rule.hasPrefix("MATCH,") {
            if RoutingLocalExceptions.contains(rule) { continue }
            var fields = rule.components(separatedBy: ",")
            let index = fields.count - (fields.last == "no-resolve" ? 2 : 1)
            if ["REJECT", "REJECT-DROP"].contains(fields[index]) { rejects.append(rule) }
            else if fields[index] != campus {
                if !online { fields[index] = "REJECT" }
                // An address-based proxy exception must not cause an unlisted offline DNS lookup.
                if !online, ["GEOIP", "IP-CIDR", "IP-CIDR6", "IP-ASN"].contains(fields[0]), fields.last != "no-resolve" {
                    fields.append("no-resolve")
                }
                proxies.append(fields.joined(separator: ","))
            }
        }
        let relayRules = relayHosts.map { "DOMAIN,\($0),\(fallback)" }
        let appleFamilies = RoutingDirectDomains.apple + ["icloud.com.cn", "apple.com.cn", "apple.cn", "apzones.com"]
        let forcedApple = appleViaProxy ? appleFamilies.map { "DOMAIN-SUFFIX,\($0),\(fallback)" } : []
        let allow = RoutingStrictDomains.rules(campus: campus)
        let directApple = appleViaProxy ? [] : RoutingStrictDomains.apple.map { "DOMAIN,\($0),\(campus)" }
        // Telemetry and foreign-sensitive hosts fall back to USB even when a parent suffix is allowed.
        // They are emitted before every allowance, including the Apple exact list.
        let exclusions = RoutingStrictDomains.excludedSuffixes.map { "DOMAIN-SUFFIX,\($0),\(fallback)" } +
            RoutingStrictDomains.excludedHosts.map { "DOMAIN,\($0),\(fallback)" }
        // Replace bootstrap rejections only after selecting a campus outlet.
        let pinned = RoutingLocalExceptions.rules(target: campus)
        // The existing Apple preference overrides subscription Apple proxies only for these exact hosts.
        // Rejects, relay exclusions and explicit exclusions always win.
        let ipv6 = ["IP-CIDR6,::/0,REJECT,no-resolve"]
        let protected = pinned + ipv6 + rejects + relayRules + exclusions
        let effective = protected + directApple + proxies + forcedApple + allow + ["MATCH,\(fallback)"]
        out["rules"] = effective
        out["mode"] = "rule"
        // An untrusted HTTP Host or TLS SNI must not grant a direct route to an unrelated IP.
        out["sniffer"] = ["enable": false, "parse-pure-ip": false]

        let upstream = online ? ["223.5.5.5#EZ-USB-DNS", "119.29.29.29#EZ-USB-DNS"] : ["223.5.5.5#REJECT"]
        var dns = out["dns"] as? [String: Any] ?? [:]
        for key in ["nameserver", "default-nameserver", "proxy-server-nameserver", "direct-nameserver"] { dns[key] = upstream }
        var policy: [String: [String]] = [:]
        // The school zone is resolved by the campus resolver for every host, not only the
        // hosts observed so far. A new `jw.` or `lib.` service would otherwise be unresolvable
        // while TUN is up, because public resolvers cannot answer an internal name.
        let school: [String] = ["192.0.2.53#EZ-Campus"]
        policy["campus.example"] = school
        policy["+.campus.example"] = school
        // Online public DNS stays on USB. Offline campus DNS has finite exact names only:
        // domain-keyword and child proxy exceptions can therefore be evaluated before granting DNS.
        if !online {
            let hosts = RoutingStrictDomains.knownDNSHosts + (appleViaProxy ? [] : RoutingStrictDomains.apple)
            let domainRules = effective.map { rule in
                var fields = rule.components(separatedBy: ",")
                if fields.count > 2 { fields[1] = fields[1].lowercased() }
                return fields
            }
            for host in hosts where literalTarget(host.lowercased(), rules: domainRules) == campus {
                if host == "campus.example" || host.hasSuffix(".campus.example") { continue }
                policy[host] = ["223.5.5.5#EZ-Campus", "119.29.29.29#EZ-Campus"]
            }
        }
        dns["use-hosts"] = false
        dns["use-system-hosts"] = false
        dns["nameserver-policy"] = policy
        dns["direct-nameserver-follow-policy"] = true
        out["dns"] = dns
        return out
    }

    private static func literalTarget(_ host: String, rules: [[String]]) -> String? {
        for f in rules {
            if f[0] == "MATCH" { return f[1] }
            if f[0] == "DOMAIN" && host == f[1] ||
                f[0] == "DOMAIN-SUFFIX" && (host == f[1] || host.hasSuffix("." + f[1])) ||
                f[0] == "DOMAIN-KEYWORD" && host.contains(f[1]) {
                return f[2]
            }
        }
        return nil
    }
}
