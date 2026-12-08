import SwiftUI
import AppKit

struct GeneralPane: View {
    @Bindable var model: AppModel

    var body: some View {
        Form {
            Section("日常使用") {
                let info = Bundle.main.infoDictionary
                let version = info?["CFBundleShortVersionString"] as? String ?? "开发版"
                let build = info?["CFBundleVersion"] as? String ?? "本地"
                LabeledContent("EZ Route", value: "\(version)（构建 \(build)）")
                if let source = info?["EZSourceSHA256"] as? String {
                    LabeledContent("源码摘要", value: String(source.prefix(12)))
                }
                Toggle("登录时启动", isOn: Binding(get: { model.loginEnabled }, set: { model.setLoginEnabled($0) }))
                if !model.loginStatus.isEmpty { Text(model.loginStatus).font(.caption).foregroundStyle(.secondary) }
                LabeledContent("系统通知") {
                    Button("允许通知") { Task { await model.allowNotifications() } }
                }
                Text(model.notificationStatus).font(.caption).foregroundStyle(.secondary)
            }

            Section("本机数据") {
                Text("重置会先执行纯净退出，然后删除设备选择、无线登记、偏好、DNS 恢复记录、流量记录和 Clash 脚本备份。下次启动等同首次安装，不可撤销。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Button("重置本机数据…", role: .destructive) { confirmReset() }
                    .disabled(!RoutingModel.shared.canManage || model.quitting)
            }
        }
        .formStyle(.grouped)
    }

    private func confirmReset() {
        let alert = NSAlert()
        alert.messageText = "重置 EZ Route 的本机数据？"
        alert.informativeText = "会先恢复 Clash 原始脚本和系统 DNS，然后删除本机全部 EZ Route 数据并退出。此操作不可撤销。"
        alert.alertStyle = .critical
        alert.addButton(withTitle: "重置并退出")
        alert.addButton(withTitle: "取消")
        if alert.runModal() == .alertFirstButtonReturn {
            RoutingModel.shared.requestCleanQuit(wipeData: true)
        }
    }
}
