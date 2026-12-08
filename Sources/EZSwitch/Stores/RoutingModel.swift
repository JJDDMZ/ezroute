import Foundation
import AppKit
import CoreLocation
import Observation
import OSLog
import EZSwitchCore

@MainActor @Observable final class RoutingModel: NSObject, CLLocationManagerDelegate {
    private static let logger = Logger(subsystem: "dev.ezswitch.app", category: "Routing")
    static let shared = RoutingModel()
    private(set) var usbDeviceID: String = "" {
        didSet { if timer != nil { refresh() } }
    }
    private(set) var registrations: [RegisteredHotspot]
    private(set) var strictRegistrations: [RegisteredHotspot]
    /// 严格保护记录存在但无法解码：按仅 USB 或阻断处理，避免退回普通直连。
    private(set) var strictDataUnreadable = false
    private(set) var reading = RoutingNetworkReading(network: .init(stateReadable: false), wifiName: nil,
                                                    registrationAllowed: false, message: nil)
    private(set) var locationStatus = "等待授权"
    private(set) var feedback = ""
    private(set) var clashStatus = "等待检查"
    private(set) var bootstrapStatus = "等待接入"
    private(set) var checkingClash = false
    private(set) var enabled = false
    /// 苹果服务是否改走代理。默认否:平时用国区账号,直连更快;处理外区账号时打开。
    private(set) var appleViaProxy = false
    private(set) var routingState: RoutingCoordinatorState = .idle
    private(set) var appliedDecision: RoutingDecision?
    private(set) var changingEnabled = false
    private var sleeping = false
    private var shuttingDown = false
    @ObservationIgnored private var instanceLock: RoutingInstanceLock?
    @ObservationIgnored private var coordinator: RoutingCoordinator!
    @ObservationIgnored private let networkEvents = RoutingNetworkEvents()
    @ObservationIgnored private let notifications = NotificationService()
    @ObservationIgnored private var lastAudit = Date.distantPast
    @ObservationIgnored private var baseCache: (key: String, data: Data)?
    @ObservationIgnored private var original: (source: String, data: Data)?
    @ObservationIgnored private var emergencyBlock: Data?
    @ObservationIgnored private var selectedSource: URL?
    private(set) var recoveryPending: Bool
    private(set) var inspection = ""
    private var repairing = false
    var canManage: Bool { controllerOwned && !shuttingDown && !cleanQuitRequested && !changingEnabled && !repairing }
    private var monitoring: Bool { enabled || !strictRegistrations.isEmpty || strictDataUnreadable }
    private var shouldMonitor: Bool { controllerOwned && monitoring && !shuttingDown && !recoveryPending }
    var dnsSummary: String {
        let usb = systemDNS.hasPendingChanges ? "有恢复记录" : "无待恢复设置"
        let wifi = protectedDNS.hasPendingChanges ? "有恢复记录" : "无待恢复设置"
        return "USB \(usb) · Wi-Fi \(wifi)"
    }
    @ObservationIgnored private var settleTask: Task<Void, Never>?
    @ObservationIgnored private var settling = false
    @ObservationIgnored private var lastAnnouncement: RoutingDecision?
    @ObservationIgnored private var lastFailure = Date.distantPast
    @ObservationIgnored private var coupling: RoutingTunnelCoupling
    @ObservationIgnored private var probingTunnel = false
    @ObservationIgnored private var tunnelController: DNSRoutingController!
    @ObservationIgnored private let defaults: UserDefaults
    @ObservationIgnored private let systemDNS: ManagedDNS
    @ObservationIgnored private let protectedDNS: ManagedDNS
    @ObservationIgnored private let dnsBackend: SystemDNSBackend
    @ObservationIgnored private let location = CLLocationManager()
    @ObservationIgnored private var phones = DeviceSnapshot(devices: [], error: "等待读取")
    @ObservationIgnored private var timer: Timer?
    @ObservationIgnored private var traffic: TrafficSampler?

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
        recoveryPending = defaults.bool(forKey: "EZSwitch.restorePending")
        let backend = SystemDNSBackend()
        dnsBackend = backend
        systemDNS = ManagedDNS(backend: backend, journalURL:
            FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(
                "Library/Application Support/dev.ezswitch.app/usb-dns-recovery.json"))
        protectedDNS = ManagedDNS(backend: backend, journalURL:
            FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(
                "Library/Application Support/dev.ezswitch.app/strict-wifi-dns-recovery.json"))
        coupling = RoutingTunnelCoupling(suspended: defaults.bool(forKey: "EZSwitch.automaticRoutingSuspendedByTunnel"))
        registrations = defaults.data(forKey: "EZSwitch.registeredHotspots").flatMap {
            try? JSONDecoder().decode([RegisteredHotspot].self, from: $0)
        } ?? []
        let strictPayload = defaults.data(forKey: "EZSwitch.strictWireless")
        let decodedStrict = strictPayload.flatMap {
            try? JSONDecoder().decode([RegisteredHotspot].self, from: $0)
        }
        strictRegistrations = decodedStrict ?? []
        strictDataUnreadable = strictPayload != nil && decodedStrict == nil
        super.init()
        location.delegate = self
        enabled = defaults.bool(forKey: "EZSwitch.automaticRouting")
        appleViaProxy = defaults.bool(forKey: "EZSwitch.appleViaProxy")
        let controller = DNSRoutingController(controller: RoutingControllerAdapter(), dns: systemDNS,
            runtime: { try await MihomoClient().read(path: "/configs") }, selectedUSB: { [weak self] in
                guard let self, self.enabled, !self.shuttingDown, !self.sleeping, !self.settling else { return nil }
                return self.reading.network.usbInterface
            }, protectedDNS: protectedDNS, protectedInterface: { [weak self] in
                guard let self, (!self.strictRegistrations.isEmpty || self.strictDataUnreadable), let wifi = self.reading.wirelessService else { return nil }
                let ssid = self.reading.network.ssid
                return self.strictDataUnreadable || !RoutingPolicy.validSSID(ssid) || self.strictRegistrations.contains(where: { $0.ssid == ssid }) ? wifi : nil
            }, protectedStateReadable: { [weak self] in self?.reading.network.stateReadable == true },
            keepUSBWhileSuspended: { [weak self] in
                guard let self else { return false }
                return self.enabled && !self.shuttingDown && (self.sleeping || self.settling)
            }, deferDNSRelease: { [weak self] in
                guard let self else { return false }
                return !self.shuttingDown && !self.recoveryPending && (self.enabled || self.coupling.suspended)
            })
        tunnelController = controller
        coordinator = RoutingCoordinator(controller: controller, loadBase: { [weak self] in
            guard let self else { throw MihomoClientError.unavailable }
            return try await self.loadBase()
        }, emergencyBlock: { [weak self] in self?.emergencyBlock }, snapshot: { [weak self] in
            guard let self else { return .init(decision: .init(mode: .blocked, proxyInterface: nil, directInterface: nil), identity: "unavailable") }
            return self.currentSnapshot()
        }, appleViaProxy: { [weak self] in self?.appleViaProxy ?? false })
        coordinator.onChange = { [weak self] state, snapshot in self?.didApply(state, snapshot) }
        networkEvents.changed = { [weak self] in self?.networkChanged() }
        networkEvents.sleeping = { [weak self] in
            guard let self, self.shouldMonitor else { return }; self.sleeping = true
            self.refresh()
        }
        networkEvents.waking = { [weak self] in self?.sleeping = false; self?.networkChanged() }
    }

    var decision: RoutingDecision { RoutingPolicy.decide(reading.network) }
    /// 未取得实例锁的第二个副本只能查看，不能写入注册表或下发路由。
    var controllerOwned: Bool { instanceLock != nil }
    var strictDataProblem: String? {
        strictDataUnreadable ? "严格保护记录无法读取，已按最保守方式处理：仅 USB 出口或阻断。请重新添加严格保护。" : nil
    }
    var identityAuthorized: Bool { location.authorizationStatus == .authorizedAlways }
    /// 已登记严格保护却读不到当前无线名称时，菜单栏和设置页都要说明这次降级。
    var strictInactiveNotice: String? {
        guard RoutingPolicy.strictInactiveBecauseIdentityUnreadable(reading.network) else { return nil }
        if reading.network.usbInterface == nil { return "无法识别 Wi-Fi，且没有可用 USB 出口。请检查定位权限和设备连接。" }
        return identityAuthorized
            ? "严格保护未生效：读不到当前无线名称，已在 USB 单出口运行。请重新连接该无线网络。"
            : "严格保护未生效：定位权限未允许，读不到无线名称，已在 USB 单出口运行。请在“设备与网络”允许读取 Wi-Fi 名称。"
    }
    /// 网站测试按钮被禁用时的真实原因，避免一律提示“先开启 TUN 和自动路由”。
    var websiteTestUnavailableReason: String? {
        guard !websiteTestControlsAvailable else { return nil }
        if recoveryPending { return "请先完成纯净退出或恢复自动管理。" }
        if !enabled { return "先开启自动路由，再开始检查。" }
        if sleeping { return "从睡眠恢复后再开始检查。" }
        if settling || routingState == .switching { return "网络出口正在切换，稍后可用。" }
        switch routingState {
        case .blockedAfterFailure: return "上次切换失败，请先处理上方提示。"
        case .unprotected: return "出口状态待确认，请先处理上方提示。"
        case .paused, .idle: return "先开启 Clash TUN 和自动路由，再开始检查。"
        default: break
        }
        return coordinator.websiteTestReadiness.controlsAvailable ? "稍后重试。" : "Clash 控制接口暂不可用，稍后重试。"
    }
    var phonesForPicker: [Phone] { phones.devices }
    var modeTitle: String { decision.strictProtection ? (decision.proxyInterface == nil ?
        "严格保护 · 仅白名单直连" : "严格保护 · USB 与 Wi-Fi 分流") : decision.mode.displayTitle }
    var pendingStrictRegistration: RegisteredHotspot? {
        guard reading.strictRegistrationAllowed, let ssid = reading.network.ssid,
              let security = reading.network.security else { return nil }
        return .init(ssid: ssid, security: security, displayName: reading.wifiName ?? "严格保护无线连接")
    }
    var pendingRegistration: RegisteredHotspot? {
        guard reading.registrationAllowed, let ssid = reading.network.ssid,
              let security = reading.network.security else { return nil }
        return .init(ssid: ssid, security: security,
                     displayName: reading.wifiName ?? "无线连接 · " + ssid.base64EncodedString())
    }
    func receive(_ snapshot: DeviceSnapshot) {
        phones = snapshot
        refresh()
    }
    func setDeviceID(_ value: String) {
        guard usbDeviceID != value else { return }
        usbDeviceID = value
    }
    func start() {
        guard timer == nil else { return }
        do {
            let directory = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support/dev.ezswitch.app")
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            instanceLock = try RoutingInstanceLock(at: directory.appendingPathComponent("routing.lock"))
        } catch {
            enabled = false; routingState = .unprotected
            clashStatus = "无法取得路由控制权。请检查是否已有其他 EZ Route 实例正在运行。"
            return
        }
        // An active session can reuse its DNS journal without restoring and immediately taking over again.
        do { if !recoveryPending && !enabled { try systemDNS.restore() } }
        catch {
            enabled = false; routingState = .unprotected
            clashStatus = "USB DNS 恢复失败：" + error.localizedDescription
        }
        networkEvents.start()
        let sampler = TrafficSampler(directory: TrafficStore.defaultDirectory)
        sampler.start()
        traffic = sampler
        refresh()
        timer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in
            Task { @MainActor in
                guard let self else { return }; self.refresh()
                if self.routingState == .paused || (!self.enabled && self.coupling.suspended) {
                    await self.probeTunnelForRestore()
                    return
                }
                if self.shouldMonitor && Date().timeIntervalSince(self.lastAudit) >= 5 {
                    self.lastAudit = Date()
                    await self.coordinator.audit()
                }
            }
        }
    }
    func refresh() {
        let status = location.authorizationStatus
        switch status {
        case .authorizedAlways: locationStatus = "已允许读取 Wi-Fi 名称"
        case .denied, .restricted: locationStatus = "未授权，请在系统设置中允许读取 Wi-Fi 名称"
        default: locationStatus = "等待授权"
        }
        reading = readNetwork()
        if shouldMonitor && routingState != .paused {
            Task { if shouldMonitor && routingState != .paused { await coordinator.reconcile() } }
        }
    }
    func requestIdentityPermission() { location.requestWhenInUseAuthorization() }
    nonisolated func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
        Task { @MainActor [weak self] in self?.refresh() }
    }
    func register(_ candidate: RegisteredHotspot) {
        guard canManage && !recoveryPending else { feedback = "当前无法修改网络登记。"; return }
        refresh()
        guard reading.registrationAllowed,
              candidate.matches(ssid: reading.network.ssid, security: reading.network.security) else {
            feedback = "网络已变化，请重新选择当前无线连接。"; return
        }
        guard !strictRegistrations.contains(where: { $0.ssid == candidate.ssid }) else {
            feedback = "该网络正在严格保护中。请先移除严格保护，再添加信任。"; return
        }
        guard !registrations.contains(where: { $0.matches(ssid: candidate.ssid, security: candidate.security) }) else {
            feedback = "该无线连接已在信任列表中。"; return
        }
        registrations.append(candidate); persist()
        feedback = "已添加信任。开启自动路由后，连接该无线网络即可使用代理。"; refresh()
    }
    func remove(_ id: UUID) {
        guard canManage && !recoveryPending else { feedback = "当前无法修改网络登记。"; return }
        registrations.removeAll { $0.id == id }; persist(); refresh()
    }
    func registerStrict(_ candidate: RegisteredHotspot) {
        guard canManage && !recoveryPending else { feedback = "当前无法修改网络登记。"; return }
        refresh()
        guard reading.strictRegistrationAllowed, candidate.ssid == reading.network.ssid,
              candidate.security == reading.network.security else {
            feedback = "网络已变化，请重新选择当前无线连接。"; return
        }
        guard !strictRegistrations.contains(where: { $0.ssid == candidate.ssid }) else {
            feedback = "该网络已启用严格保护。"; return
        }
        strictRegistrations.append(candidate)
        registrations.removeAll { $0.ssid == candidate.ssid }
        strictDataUnreadable = false
        persist(); feedback = "已添加严格保护。名单外目标只使用 USB，USB 不可用时阻断。校园网认证、实验室和 EBox SSH 服务器经 Wi-Fi 直连。"; refresh()
    }
    func removeStrict(_ id: UUID) {
        guard canManage && !recoveryPending else { feedback = "当前无法修改网络登记。"; return }
        strictRegistrations.removeAll { $0.id == id }; persist(); refresh()
        Task { if canManage && !recoveryPending { await coordinator.reconcile(force: true) } }
    }
    private func persist() {
        guard controllerOwned else { return }
        if let data = try? JSONEncoder().encode(registrations) { defaults.set(data, forKey: "EZSwitch.registeredHotspots") }
        if let data = try? JSONEncoder().encode(strictRegistrations) { defaults.set(data, forKey: "EZSwitch.strictWireless") }
    }
    var stateTitle: String {
        if recoveryPending { return "纯净退出待完成，自动管理已暂停" }
        return currentStateTitle
    }
    private var currentStateTitle: String {
        switch routingState {
        case .idle: "自动路由已关闭"
        case .paused: strictRegistrations.isEmpty ? "TUN 已关闭 · 自动路由已暂停" : "TUN 已关闭 · 请断开受保护无线网络"
        case .switching: "正在切换网络出口"
        case .active:
            if appliedDecision?.mode == .blocked { "没有可确认的安全出口，请求已阻断" }
            else if appliedDecision?.strictProtection == true { "严格保护运行中" }
            else if strictInactiveNotice != nil { "严格保护未生效 · USB 单出口" }
            else if enabled { "自动路由运行中" }
            else { "自动路由已关闭 · 退出配置已生效" }
        case .blockedAfterFailure: "切换失败 · 请求已阻断"
        case .unprotected: "出口保护无法确认，请断开受保护无线网络"
        }
    }
    var isAttention: Bool { recoveryPending || appliedDecision?.mode == .blocked || routingState == .unprotected || routingState == .blockedAfterFailure ||
        (routingState == .paused && !strictRegistrations.isEmpty) || strictInactiveNotice != nil }
    var websiteTestControlsAvailable: Bool {
        enabled && !recoveryPending && !shuttingDown && !sleeping && !settling &&
            routingState == .active && coordinator.websiteTestReadiness.controlsAvailable
    }
    func waitForWebsiteTests() async throws -> Bool {
        try await RoutingWebsiteReadiness.waitUntilReady {
            self.websiteTestControlsAvailable ? self.coordinator.websiteTestReadiness : .unavailable
        }
    }
    func websiteTestSnapshot() -> RoutingSnapshot { currentSnapshot() }
    var websiteTestConfiguration: Data? { coordinator.diagnosticConfiguration }
    var websiteCaptureInterfaces: [String] {
        [reading.network.usbInterface, reading.network.wifiInterface].compactMap { $0 }
    }
    private var generatedURL: URL {
        FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(
            "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml")
    }
    private var clashDirectory: URL { generatedURL.deletingLastPathComponent() }
    private var registryURL: URL { clashDirectory.appendingPathComponent("profiles.yaml") }
    private var profilesURL: URL { clashDirectory.appendingPathComponent("profiles") }
    private var backupDirectory: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/dev.ezswitch.app/ClashBridge")
    }

    private func stamp(_ urls: [URL]) -> String {
        urls.map { url in
            guard let attrs = try? FileManager.default.attributesOfItem(atPath: url.path) else { return "missing" }
            let modified = (attrs[.modificationDate] as? Date)?.timeIntervalSince1970 ?? 0
            return "\(attrs[.systemFileNumber] ?? "")|\(modified)|\(attrs[.size] ?? "")"
        }.joined(separator: "|")
    }

    private func sourceStamp() -> String {
        stamp([registryURL] + [selectedSource].compactMap { $0 })
    }

    private func restoreStamp() -> String {
        sourceStamp() + stamp(["config.yaml", "verge.yaml", "dns_config.yaml"].map { clashDirectory.appendingPathComponent($0) })
    }

    private func currentStamp() -> String {
        let scripts = (try? FileManager.default.contentsOfDirectory(atPath: profilesURL.path)) ?? []
        return sourceStamp() + stamp([generatedURL, profilesURL] + scripts.filter { $0.hasSuffix(".js") }.sorted().map { profilesURL.appendingPathComponent($0) })
    }

    private func readSelection(_ registry: Data) throws -> String {
        let selection = try ClashGeneratedProfile.selection(registry: registry)
        let url = profilesURL.appendingPathComponent(selection.file)
        guard try url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey]).isRegularFile == true,
              try url.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink != true else {
            throw ClashBootstrapError.unsafeFile
        }
        selectedSource = url
        return selection.name
    }

    private func requireCurrentOriginal(_ data: Data) async throws {
        guard let selectedSource, try ClashGeneratedProfile.isOriginal(data) else { throw ProfileSyncError.refresh }
        let subscription = try await MihomoClient.readGeneratedConfiguration(at: selectedSource)
        guard try ClashGeneratedProfile.matchesSubscription(data, subscription: subscription) else {
            throw ProfileSyncError.stale
        }
    }

    private func loadBase() async throws -> Data {
        guard controllerOwned, !recoveryPending else { throw MihomoClientError.unavailable }
        reading = readNetwork()
        let usb = reading.network.usbInterface
        let guarded = usb == nil || !strictRegistrations.isEmpty || strictDataUnreadable
        let binding = (usb ?? "offline") + String(guarded)
        let key = currentStamp() + binding
        if let cached = baseCache, cached.key == key {
            bootstrapStatus = "已核对订阅和引导脚本"
            return cached.data
        }
        bootstrapStatus = "正在核对订阅和引导脚本"
        guard let scriptURL = Bundle.main.url(forResource: "routing-bootstrap", withExtension: "js"),
              let legacyURL = Bundle.main.url(forResource: "legacy-routing", withExtension: "js") else {
            throw ClashBootstrapError.invalidRegistry
        }
        let template = try String(contentsOf: scriptURL, encoding: .utf8)
        var script = template
        if let usb {
            guard RoutingPolicy.validInterface(usb) else { throw ClashBootstrapError.usbNotIdentified }
            script = template
                .replacingOccurrences(of: "const USB_INTERFACE = 'en5';", with: "const USB_INTERFACE = '\(usb)';")
                .replacingOccurrences(of: "const EZ_BOOTSTRAP_USB = 'en5';", with: "const EZ_BOOTSTRAP_USB = '\(usb)';")
        }
        if guarded {
            // The offline bootstrap rejects traffic until Swift verifies the current outlet.
            let flag = "const EZ_BOOTSTRAP_OFFLINE = false;"
            guard template.contains(flag) else { throw ProfileSyncError.script }
            script = script.replacingOccurrences(of: flag, with: "const EZ_BOOTSTRAP_OFFLINE = true;")
        }
        let generatedStamp = stamp([generatedURL])
        let generated = try await MihomoClient.readGeneratedConfiguration(at: generatedURL)
        emergencyBlock = try? RoutingConfiguration.emergencyBlock(generated: generated)
        let registryStamp = stamp([registryURL])
        let registry = try await MihomoClient.readGeneratedConfiguration(at: registryURL)
        let name = try readSelection(registry)
        let before = currentStamp()
        guard let selectedSource else { throw ProfileSyncError.stale }
        let subscription = try await MihomoClient.readGeneratedConfiguration(at: selectedSource)
        let raw = try ClashGeneratedProfile.isOriginal(generated)
        let data = try ClashGeneratedProfile.prepare(generated, subscription: subscription, name: name, script: script)
        guard generatedStamp == stamp([generatedURL]), registryStamp == stamp([registryURL]), currentStamp() == before,
              readNetwork().network.usbInterface == usb, !recoveryPending else { throw ProfileSyncError.stale }
        if raw { original = (restoreStamp(), generated) }
        _ = try ClashBootstrap.install(directory: clashDirectory, registry: registry,
            backupDirectory: backupDirectory, script: script,
            ownedLegacy: String(contentsOf: legacyURL, encoding: .utf8))
        try ClashBootstrap.verifyInstalled(directory: clashDirectory, registry: registry,
            backupDirectory: backupDirectory, script: script)
        bootstrapStatus = raw ? "已从当前订阅生成分流配置" : "已核对订阅和引导脚本"
        baseCache = (currentStamp() + binding, data)
        return data
    }

    private func readNetwork() -> RoutingNetworkReading {
        RoutingNetworkReader.read(phones: phones, deviceID: usbDeviceID,
            registrations: registrations, identityAuthorized: identityAuthorized,
            strictRegistrations: strictRegistrations, strictDataUnreadable: strictDataUnreadable)
    }

    private func currentSnapshot() -> RoutingSnapshot {
        // Read again at every asynchronous boundary, not just when the timer fired.
        reading = readNetwork()
        let target = RoutingPolicy.sessionDecision(reading.network, active: enabled && !shuttingDown,
                                                   suspended: sleeping || settling)
        return .init(decision: target, identity: reading.identity + "|" + usbDeviceID + "|" + currentStamp() + "|\(enabled)|\(shuttingDown)|\(sleeping)|\(settling)|apple:\(appleViaProxy)")
    }
    private func networkChanged() {
        let previous = reading
        refresh()
        guard shouldMonitor else { return }
        guard previous.identity != reading.identity || previous.network.wifiInterface != reading.network.wifiInterface ||
              previous.network.stateReadable != reading.network.stateReadable ||
              sleeping || settling || coordinator.applied?.decision.mode == .blocked else { return }
        settling = true; refresh()
        settleTask?.cancel()
        settleTask = Task { [weak self] in
            do { try await Task.sleep(for: .milliseconds(600)) } catch { return }
            guard let self else { return }; self.settling = false; self.refresh()
        }
    }
    func setEnabled(_ value: Bool) async {
        guard canManage, !recoveryPending else { return }
        if value { dnsBackend.allowAuthorizationRetry() }
        await applyEnabled(value)
        // A deliberate off retires any tunnel-driven restore. A failed on keeps it, so
        // switching the tunnel back on still restores what the tunnel suspended.
        if !value || enabled { coupling.userSetEnabled(); persistCoupling() }
    }

    /// Switches automatic routing without touching the coupling. Used by the switch
    /// itself and by the restore path when the tunnel comes back.
    private func applyEnabled(_ value: Bool) async {
        guard !changingEnabled, instanceLock != nil, !shuttingDown, !recoveryPending else { return }
        changingEnabled = true; defer { changingEnabled = false }
        if value {
            do {
                guard try await RoutingControllerAdapter().tunnelEnabled() else {
                    clashStatus = "请先在 Clash 开启 TUN，再启用自动路由。"; return
                }
            }
            catch { clashStatus = error.localizedDescription; bootstrapStatus = "接入未完成"; return }
            Task { _ = await notifications.requestPermission() }
        }
        enabled = value; defaults.set(value, forKey: "EZSwitch.automaticRouting")
        refresh(); await coordinator.reconcile(force: true)
    }

    /// 只改苹果服务的走向,不动其余分流。重算一次配置即可生效。
    func setAppleViaProxy(_ value: Bool) async {
        guard canManage, !recoveryPending, value != appleViaProxy else { return }
        appleViaProxy = value; defaults.set(value, forKey: "EZSwitch.appleViaProxy")
        if enabled || decision.strictProtection { refresh() }
    }

    /// A paused session polls the tunnel without starting a routing transaction.
    /// Manual off still permits strict monitoring, but never enables automatic routing.
    private func probeTunnelForRestore() async {
        guard !probingTunnel, canManage, !recoveryPending, !coordinator.isBusy else { return }
        probingTunnel = true; defer { probingTunnel = false }
        let tunneled: Bool
        do { tunneled = try await tunnelController.tunnelEnabled() }
        catch {
            clashStatus = "无法确认 TUN 或恢复 DNS。严格保护可能失效，请断开受保护无线网络。" + error.localizedDescription
            return
        }
        guard canManage, !recoveryPending else { return }
        guard coupling.suspended else {
            if tunneled && shouldMonitor && routingState == .paused { await coordinator.reconcile(force: true) }
            return
        }
        guard coupling.observeTunnel(enabled: tunneled) else { return }
        await applyEnabled(true)
        if enabled && routingState == .active {
            coupling.restoreSucceeded(); persistCoupling()
            if appliedDecision?.mode != .blocked {
                notifications.post("TUN 已开启", body: "自动路由已恢复。", id: "ez-routing-tunnel")
            }
        } else if enabled {
            // The coordinator owns recovery once enabled. Do not announce success early.
            coupling.userSetEnabled(); persistCoupling()
        } else {
            coupling.restoreFailed(); persistCoupling()
        }
    }

    private func persistCoupling() {
        defaults.set(coupling.suspended, forKey: "EZSwitch.automaticRoutingSuspendedByTunnel")
    }
    func prepareQuit() async -> Bool {
        guard instanceLock != nil else { return true }
        guard !changingEnabled, !repairing, !shuttingDown else { clashStatus = "请等待当前操作完成。"; return false }
        dnsBackend.allowAuthorizationRetry()
        if recoveryPending {
            shuttingDown = true
            defer { shuttingDown = false }
            do {
                try requireSafeRelease()
                try systemDNS.restore()
                try protectedDNS.restore()
                stopMonitoring()
                return true
            } catch { clashStatus = error.localizedDescription; return false }
        }
        shuttingDown = true; settleTask?.cancel(); settling = false
        await coordinator.reconcile(force: true)
        // A busy transaction will observe shuttingDown in its snapshot and drain before exit.
        let limit = Date().addingTimeInterval(25)
        while (coordinator.isBusy || routingState == .switching) && Date() < limit { try? await Task.sleep(for: .milliseconds(100)) }
        var safe = !coordinator.isBusy && (routingState == .active || routingState == .blockedAfterFailure || routingState == .paused)
        do { try systemDNS.restore() }
        catch { safe = false; clashStatus = "USB DNS 恢复失败：" + error.localizedDescription }
        if !safe { shuttingDown = false }
        return safe
    }

    private(set) var cleanQuitRequested = false
    private(set) var resetLocalDataRequested = false

    func requestCleanQuit(wipeData: Bool) {
        guard canManage else { return }
        cleanQuitRequested = true
        resetLocalDataRequested = wipeData
        NSApp.terminate(nil)
    }

    func cancelCleanQuit() {
        cleanQuitRequested = false
        resetLocalDataRequested = false
    }

    private func requireSafeRelease() throws {
        guard RoutingNetworkReader.canReleaseProtection(trusted: registrations, strict: strictRegistrations,
            identityAuthorized: identityAuthorized, strictUnreadable: strictDataUnreadable) else {
            throw ProfileSyncError.wireless
        }
    }

    private func setRecoveryPending(_ value: Bool) {
        recoveryPending = value
        defaults.set(value, forKey: "EZSwitch.restorePending")
        baseCache = nil
    }

    /// Once script restoration begins, suspend automatic writes across retries and restarts.
    func prepareCleanQuit(wipeData: Bool) async -> Bool {
        guard controllerOwned, !changingEnabled, !repairing, !shuttingDown else {
            clashStatus = "请在控制路由的实例中等待当前操作完成，再重试。"
            return false
        }
        shuttingDown = true
        settleTask?.cancel()
        settling = false
        var stage = "检查退出条件"
        do {
            let deadline = Date().addingTimeInterval(10)
            while coordinator.isBusy && Date() < deadline {
                try await Task.sleep(for: .milliseconds(100))
            }
            guard !coordinator.isBusy else { throw MihomoClientError.unavailable }
            try requireSafeRelease()
            stage = "读取当前订阅"
            let registryStamp = stamp([registryURL])
            let registry = try await MihomoClient.readGeneratedConfiguration(at: registryURL)
            _ = try readSelection(registry)
            guard registryStamp == stamp([registryURL]) else { throw ProfileSyncError.stale }
            let source = restoreStamp()
            try requireSafeRelease()
            setRecoveryPending(true)
            appliedDecision = nil
            inspection = ""
            stage = "恢复 Clash 脚本"
            _ = try ClashBootstrap.restore(directory: clashDirectory, registry: registry, backupDirectory: backupDirectory)

            stage = "核对原始配置"
            let generatedStamp = stamp([generatedURL])
            let generated = try await MihomoClient.readGeneratedConfiguration(at: generatedURL)
            let diskRestored = try ClashGeneratedProfile.isOriginal(generated)
            let target: Data
            if diskRestored {
                target = generated
            } else if let original, original.source == restoreStamp() {
                target = original.data
            } else {
                throw ProfileSyncError.refresh
            }
            try await requireCurrentOriginal(target)
            stage = "恢复并核对 Clash 内核"
            let drainKey = "EZSwitch.restoreNeedsDrain"
            try await ClashGeneratedProfile.restoreRuntime(target, controller: RoutingControllerAdapter(),
                needsDrain: defaults.bool(forKey: drainKey),
                recordDrain: { defaults.set($0, forKey: drainKey) }) {
                    guard source == restoreStamp(), generatedStamp == stamp([generatedURL]) else {
                        throw ProfileSyncError.stale
                    }
                    try requireSafeRelease()
                }
            stage = "恢复系统 DNS"
            dnsBackend.allowAuthorizationRetry()
            try systemDNS.restore()
            try protectedDNS.restore()
            guard diskRestored else {
                stage = "内核和 DNS 已恢复，磁盘配置更新"
                throw ProfileSyncError.refresh
            }
            guard source == restoreStamp(), generatedStamp == stamp([generatedURL]) else { throw ProfileSyncError.stale }
            stage = "核对脚本并清理备份"
            try requireSafeRelease()
            try ClashBootstrap.finishRestore(directory: clashDirectory, registry: registry, backupDirectory: backupDirectory)
            // A clean exit ends this session. Preserve the user’s switch for the next launch.
            if wipeData {
                stage = "重置本机数据"
                try ClashBootstrap.requireEmptyBackupDirectory(backupDirectory)
                try AppModel.shared.disableLoginItem()
                traffic?.stop()
                try LocalDataReset.remove(home: FileManager.default.homeDirectoryForCurrentUser)
                defaults.removePersistentDomain(forName: "dev.ezswitch.app")
            } else {
                setRecoveryPending(false)
            }
            stopMonitoring()
            return true
        } catch {
            shuttingDown = false
            clashStatus = "\(stage)未完成。\(error.localizedDescription)"
            return false
        }
    }

    private func stopMonitoring() {
        timer?.invalidate()
        timer = nil
        traffic?.stop()
        traffic = nil
    }

    func resumeManagement() async {
        guard canManage, recoveryPending else { return }
        enabled = false
        setRecoveryPending(false)
        await setEnabled(true)
        if !enabled { setRecoveryPending(true) }
    }

    var hasPendingDNSRecovery: Bool { systemDNS.hasPendingChanges || protectedDNS.hasPendingChanges }
    private func didApply(_ state: RoutingCoordinatorState, _ snapshot: RoutingSnapshot?) {
        let reason = coordinator.failureDescription ?? "none"
        Self.logger.notice("state=\(String(describing: state), privacy: .public) mode=\(snapshot?.decision.mode.rawValue ?? "none", privacy: .public) reason=\(reason, privacy: .public)")
        routingState = state; appliedDecision = snapshot?.decision
        if state == .unprotected || state == .blockedAfterFailure { bootstrapStatus = "请核对分流状态" }
        if state == .paused {
            let wasEnabled = enabled
            coupling.tunnelWentOff(wasEnabled: wasEnabled); persistCoupling()
            enabled = false; defaults.set(false, forKey: "EZSwitch.automaticRouting")
            if wasEnabled {
                notifications.post("TUN 已关闭",
                    body: "出口保护已暂停，请断开受保护无线网络。短暂中断时 DNS 最多保留约 30 秒。", id: "ez-routing-tunnel")
            }
        }
        clashStatus = coordinator.failureDescription.map { stateTitle + "；" + $0 } ?? stateTitle
        if state == .active, enabled, let snapshot, lastAnnouncement != snapshot.decision {
            lastAnnouncement = snapshot.decision
            let body: String
            if let notice = strictInactiveNotice {
                body = notice
            } else if snapshot.decision.strictProtection {
                switch snapshot.decision.mode {
                case .split: body = "严格保护运行中：白名单和固定校内地址 经 Wi-Fi 直连，其他目标使用 USB。"
                case .directOnly: body = "严格保护运行中：仅白名单和固定校内地址 经 Wi-Fi 直连，其他目标阻断。"
                default: body = "严格保护运行中。"
                }
            } else {
                switch snapshot.decision.mode {
                case .usbHotspot: body = "当前使用指定的 USB 网络出口。"
                case .wifiHotspot: body = "当前使用信任的无线连接。"
                case .split: body = "代理与公共 DNS 使用指定 USB 出口，直连使用 Wi-Fi。"
                case .directOnly: body = "当前使用 Wi-Fi 直连，代理已停用。"
                case .blocked: body = "正在等待可用网络，Clash 请求已阻断。"
                }
            }
            notifications.post("网络出口已切换", body: body, id: "ez-routing-status")
        }
        if isAttention && Date().timeIntervalSince(lastFailure) > 30 {
            lastFailure = Date(); notifications.post("请检查网络出口", body: clashStatus, id: "ez-routing-error")
        }
    }
    func checkClash() async {
        guard !checkingClash else { return }
        checkingClash = true
        defer { checkingClash = false }
        do {
            let client = MihomoClient()
            let tunnel = try await RoutingControllerAdapter().tunnelEnabled()
            let data = try await MihomoClient.readGeneratedConfiguration(at: generatedURL)
            let kind = try ClashGeneratedProfile.isOriginal(data) ? "原订阅" : "含扩展或需核对"
            var result = "TUN \(tunnel ? "已开启" : "已关闭")，磁盘配置为\(kind)。"
            if !recoveryPending, let expected = coordinator.diagnosticConfiguration {
                let matches = try await client.verify(configuration: expected)
                result += matches ? "运行规则、节点和出口绑定与预期一致。" : "运行配置与预期不一致，可重新应用路由。"
            }
            inspection = result
        } catch { inspection = error.localizedDescription }
    }

    func repairRouting() async {
        guard canManage, !recoveryPending, !coordinator.isBusy else {
            inspection = "请等待当前操作完成。"
            return
        }
        repairing = true
        defer { repairing = false }
        dnsBackend.allowAuthorizationRetry()
        baseCache = nil
        if monitoring {
            await coordinator.reconcile(force: true)
        } else {
            do {
                try systemDNS.restore()
                try protectedDNS.restore()
            } catch { inspection = error.localizedDescription; return }
        }
        await checkClash()
    }

    var exitSummary: String {
        if recoveryPending { return "恢复期间已暂停管理。请在重新连接校园网前恢复管理。退出会保留进度。" }
        if routingState == .paused { return "TUN 已关闭，出口保护已暂停。" }
        if routingState == .blockedAfterFailure { return "普通退出可能保留阻断。可在概览中重新应用路由。" }
        if !enabled && routingState == .idle { return "当前未接管路由。" }
        let target = RoutingPolicy.sessionDecision(reading.network, active: false)
        if target.strictProtection { return "普通退出会保留严格规则和无线 DNS，退出后不会跟踪网络变化。" }
        switch target.mode {
        case .blocked: return "普通退出会保留阻断。"
        case .directOnly: return "普通退出后仅 Wi-Fi 直连，代理停用。"
        default: return "普通退出后保留 USB 出口。"
        }
    }
}
