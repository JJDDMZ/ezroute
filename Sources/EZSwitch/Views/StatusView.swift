import SwiftUI
import AppKit

struct StatusView: View {
    @Bindable var model: AppModel
    @Bindable var routing = RoutingModel.shared
    @Environment(\.openWindow) private var openWindow
    @Environment(\.openSettings) private var openSettings

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            HStack {
                Text("EZ Route").font(.headline)
                Spacer()
                Text("网络分流").font(.caption).foregroundStyle(.secondary)
            }

            VStack(alignment: .leading, spacing: 6) {
                Label(routing.stateTitle, systemImage: "arrow.triangle.branch")
                    .foregroundStyle(routing.isAttention ? .orange : .primary)
                if !routing.recoveryPending { Text(routing.modeTitle).foregroundStyle(.secondary) }
                if let notice = routing.strictInactiveNotice {
                    Text(notice).font(.caption).foregroundStyle(.orange)
                }
            }.font(.callout)

            Toggle("自动路由", isOn: Binding(get: { routing.enabled && !routing.recoveryPending }, set: { value in
                Task { await routing.setEnabled(value) }
            }))
            .toggleStyle(.switch)
            .disabled(!routing.canManage || routing.recoveryPending || model.quitting)
            .help("随 USB、Wi-Fi 和信任的无线连接状态自动选择出口。")

            Toggle(routing.decision.strictProtection ? "Apple 使用 USB 代理" : "Apple 遵循订阅规则", isOn: Binding(
                get: { routing.appleViaProxy },
                set: { value in Task { await routing.setAppleViaProxy(value) } }))
                .toggleStyle(.switch)
                .disabled(!routing.canManage || routing.recoveryPending || model.quitting)
                .help("普通分流开启后由订阅决定 Apple 去向，关闭时补充直连规则。严格保护网络上，开启时 Apple 使用 USB，USB 不可用时阻断；关闭时仅 Apple 白名单主机可直连。")

            if routing.recoveryPending {
                Text(routing.clashStatus).font(.caption)
                Button("恢复自动管理") { Task { await routing.resumeManagement() } }.disabled(!routing.canManage)
            }
            Text(routing.exitSummary)
                .font(.caption).foregroundStyle(.secondary)

            Divider()
            HStack(spacing: 12) {
                Button { openWindow(id: "setup"); NSApp.activate() } label: {
                    Label("使用引导", systemImage: "list.bullet.clipboard")
                }
                // 菜单栏应用需主动激活，避免设置窗口出现在其他应用后方。
                Button { openSettings(); NSApp.activate() } label: {
                    Image(systemName: "gearshape").accessibilityLabel("设置")
                }
                Spacer()
                Button(routing.recoveryPending ? "继续纯净退出…" : "纯净退出…") { confirmCleanQuit() }
                    .foregroundStyle(.orange)
                    .disabled(!routing.canManage || model.quitting)
                Button(routing.recoveryPending ? "稍后继续…" : "退出") { NSApp.terminate(nil) }
                    .disabled(model.quitting)
            }
            .buttonStyle(.borderless)
            .font(.callout)
        }
        .padding(20)
        .frame(width: 352)
    }

    private func confirmCleanQuit() {
        let alert = NSAlert()
        alert.messageText = "纯净退出？"
        alert.informativeText = "将恢复 Clash 原订阅、脚本和系统 DNS。退出后分流保护结束，下次启动沿用自动路由开关。请先断开校园等未信任的 Wi-Fi。"
        alert.alertStyle = .warning
        alert.addButton(withTitle: "纯净退出")
        alert.addButton(withTitle: "取消")
        if alert.runModal() == .alertFirstButtonReturn {
            routing.requestCleanQuit(wipeData: false)
        }
    }
}
