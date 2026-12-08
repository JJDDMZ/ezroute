// Historical draft only. No active routing or DNS policy reads these entries.
import Foundation

/// 严格保护的离线兜底名单。与生成的固定白名单（`RoutingStrictDomains`）分开维护：
/// 这些站点不属于校内直连资源，只在没有 USB 出口、订阅规则被整条降级为 REJECT 时
/// 改走校园网络保底。有 USB 出口时仍按订阅走向代理——大陆 IP 会让 bing 降级成国内版。
enum RoutingStrictOfflineRescue {
    /// 订阅交给代理的父域。离线时它们本来会随订阅规则一起变成 REJECT。
    static let suffixes: [String] = [
        "bing.com",
    ]

    /// 兜底后缀需要在校园解析器上解析的已观察主机。离线只放行这些有限精确名，
    /// 不使用宽泛后缀解析。
    static let hosts: [String] = [
        "bing.com", "cn.bing.com", "edgeservices.bing.com", "th.bing.com", "www.bing.com",
    ]
}
