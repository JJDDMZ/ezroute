import SwiftUI
import EZSwitchCore

struct OverviewPane: View {
    @Bindable var routing: RoutingModel

    /// 已应用的决策优先；尚未应用时显示下一次切换的目标，并在界面上标注。
    private var displayedDecision: RoutingDecision { routing.appliedDecision ?? routing.decision }

    var body: some View {
        Form {
            Section {
                Label(routing.stateTitle, systemImage: routing.isAttention ? "exclamationmark.shield" : "arrow.triangle.branch")
                    .foregroundStyle(routing.isAttention ? .orange : .primary)
                Text("网络变化时，自动选择出口并清理旧连接。")
                    .font(.callout).foregroundStyle(.secondary)
                Toggle("自动路由", isOn: Binding(get: { routing.enabled && !routing.recoveryPending }, set: { value in
                    Task { await routing.setEnabled(value) }
                })).disabled(!routing.canManage || routing.recoveryPending)
                Text(routing.exitSummary)
                    .font(.caption).foregroundStyle(.secondary)
                LabeledContent("系统 DNS", value: routing.dnsSummary)
                Text("短暂关闭 TUN 时，应用会等待约 30 秒再恢复 DNS，期间域名解析可能暂停。实际修改时，macOS 可能要求授权。")
                    .font(.caption).foregroundStyle(.secondary)
            }
            if !routing.recoveryPending {
                networkSection
            }
            Section("Clash") {
                LabeledContent("订阅接入", value: routing.bootstrapStatus)
                HStack {
                    Text(routing.clashStatus).font(.caption).foregroundStyle(.secondary)
                    Spacer()
                    Button("只读检查") { Task { await routing.checkClash() } }.disabled(routing.checkingClash)
                }
                if !routing.inspection.isEmpty { Text(routing.inspection).font(.caption) }
                if routing.recoveryPending {
                    Button("恢复自动管理") { Task { await routing.resumeManagement() } }
                        .disabled(!routing.canManage)
                } else {
                    Button("修复路由") { Task { await routing.repairRouting() } }
                        .disabled(!routing.canManage || routing.checkingClash)
                    Text("重新应用可能更新 Clash 脚本、断开旧连接并请求 DNS 授权。未管理路由时仅恢复待处理的 DNS。")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
        }
        .formStyle(.grouped)
    }

    private var networkSection: some View {
        Section("网络与出口") {
            LabeledContent("当前网络", value: routing.modeTitle)
            LabeledContent("当前路由", value: routing.appliedDecision?.strictProtection == true
                ? "严格保护" : (routing.appliedDecision?.mode.displayTitle ?? "等待应用"))
            LabeledContent("代理出口", value: displayedDecision.proxyInterface ?? "已停用")
            LabeledContent("直连出口", value: displayedDecision.directInterface ?? "不可用")
            if routing.appliedDecision == nil {
                Text("尚未应用，以上为下一次切换的目标出口。")
                    .font(.caption).foregroundStyle(.secondary)
            }
            LabeledContent("Wi-Fi", value: routing.reading.wifiName ?? (routing.reading.network.wifiInterface == nil ? "未连接" : "名称读取失败"))
            if let message = routing.reading.message { Text(message).font(.caption).foregroundStyle(.secondary) }
        }
    }
}
