import SwiftUI
import AppKit
import EZSwitchCore

@main
struct EZSwitchApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @State private var model = AppModel.shared

    init() {
        if CommandLine.arguments.contains("--enable-routing") {
            UserDefaults.standard.set(true, forKey: "EZSwitch.automaticRouting")
        }
        if CommandLine.arguments.contains("--diagnose") || CommandLine.arguments.contains("--routing-state") {
            let monitor = DeviceMonitor()
            monitor.onChange = { value in
                if CommandLine.arguments.contains("--routing-state") {
                    let selected = DeviceSelection.resolve(configured: AppModel.shared.configuration.deviceID,
                        legacy: nil, available: value.error == nil ? value.devices.map(\.id) : [])
                    let reading = RoutingNetworkReader.read(phones: value, deviceID: selected, registrations: [], identityAuthorized: false)
                    let decision = RoutingPolicy.decide(reading.network)
                    let result: [String: Any] = ["mode": decision.mode.rawValue, "usb": reading.network.usbInterface ?? "none", "wifi": reading.network.wifiInterface ?? "none", "state_readable": reading.network.stateReadable]
                    print(String(decoding: try! JSONSerialization.data(withJSONObject: result, options: [.sortedKeys]), as: UTF8.self))
                    exit(value.error == nil ? 0 : 1)
                }
                if let error = value.error { print("Monitor error: \(error)") }
                for phone in value.devices {
                    print("\(phone.name) · \(phone.id.suffix(6)) · USB network: \(phone.interface ?? "none") · primary: \(phone.isPrimary)")
                    let reading = RoutingNetworkReader.read(phones: value, deviceID: phone.id,
                                                            registrations: [], identityAuthorized: false)
                    let decision = RoutingPolicy.decide(reading.network)
                    print("Routing preview: \(decision.mode.rawValue) · usable USB: \(reading.network.usbInterface ?? "none") · usable Wi-Fi: \(reading.network.wifiInterface ?? "none") · applied: false")
                }
                print("USB network devices: \(value.devices.count)")
                exit(value.error == nil ? 0 : 1)
            }
            monitor.start()
        }
    }

    var body: some Scene {
        MenuBarExtra {
            StatusView(model: model)
                .onAppear { delegate.model = model; model.start() }
        } label: {
            SettingsLaunchLabel(model: model)
        }
        .menuBarExtraStyle(.window)

        Window("EZ Route 使用引导", id: "setup") {
            SetupView(model: model)
                .onAppear { delegate.model = model; model.start() }
        }
        .windowResizability(.contentSize)
        .defaultPosition(.center)
        .defaultLaunchBehavior(model.hasSeenGuide ? .suppressed : .presented)

        Settings {
            SettingsView(model: model)
                .onAppear { delegate.model = model; model.start(); NSApp.activate() }
        }
    }
}

/// 菜单栏标签在启动时就存在；不依赖用户先打开菜单来呈现设置。
private struct SettingsLaunchLabel: View {
    @Bindable var model: AppModel
    @Environment(\.openSettings) private var openSettings
    @State private var presented = false

    var body: some View {
        Label("EZ Route", systemImage: RoutingModel.shared.isAttention ? "exclamationmark.shield" : "arrow.triangle.branch")
            .task {
                guard !presented, CommandLine.arguments.contains("--enable-routing") else { return }
                presented = true
                openSettings()
                NSApp.activate()
            }
    }
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    var model: AppModel? = .shared
    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)
        model?.start()
    }
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard let model else { return .terminateNow }
        let routing = RoutingModel.shared
        guard !model.quitting else { return .terminateCancel }
        if routing.cleanQuitRequested {
            model.quitting = true
            Task {
                let wipe = routing.resetLocalDataRequested
                guard await routing.prepareCleanQuit(wipeData: wipe) else {
                    routing.cancelCleanQuit()
                    let alert = NSAlert()
                    alert.messageText = "纯净退出未完成"
                    alert.informativeText = routing.clashStatus.isEmpty
                        ? "恢复 Clash 或 DNS 失败，应用将继续运行。" : routing.clashStatus
                    alert.addButton(withTitle: "继续运行")
                    if routing.recoveryPending {
                        alert.informativeText += "\n可以保留进度并退出。系统 DNS 会恢复，Clash 可能仍使用旧规则。下次打开后可继续。"
                        alert.addButton(withTitle: "保留进度并退出")
                    }
                    if alert.runModal() == .alertSecondButtonReturn {
                        if await routing.prepareQuit() {
                            sender.reply(toApplicationShouldTerminate: true)
                            return
                        }
                        let failure = NSAlert()
                        failure.messageText = "暂时无法退出"
                        failure.informativeText = routing.clashStatus
                        failure.runModal()
                    }
                    model.quitting = false
                    sender.reply(toApplicationShouldTerminate: false)
                    return
                }
                sender.reply(toApplicationShouldTerminate: true)
            }
            return .terminateLater
        }
        if routing.recoveryPending && routing.controllerOwned {
            let alert = NSAlert()
            alert.messageText = "保留恢复进度并退出？"
            alert.informativeText = "Clash 可能仍在使用上次的规则。退出前会恢复系统 DNS。下次打开后，请继续纯净退出或恢复管理。"
            alert.addButton(withTitle: "保留进度并退出")
            alert.addButton(withTitle: "取消")
            guard alert.runModal() == .alertFirstButtonReturn else { return .terminateCancel }
        }
        guard routing.recoveryPending || routing.enabled || routing.routingState != .idle || routing.hasPendingDNSRecovery else { return .terminateNow }
        model.quitting = true
        Task {
            guard await routing.prepareQuit() else {
                model.quitting = false
                let alert = NSAlert()
                alert.messageText = "退出前的路由调整未完成"
                alert.informativeText = routing.clashStatus
                alert.runModal()
                sender.reply(toApplicationShouldTerminate: false); return
            }
            sender.reply(toApplicationShouldTerminate: true)
        }
        return .terminateLater
    }
}
