import Foundation

public struct RoutingSnapshot: Equatable, Sendable {
    public let decision: RoutingDecision
    public let identity: String
    public init(decision: RoutingDecision, identity: String) { self.decision = decision; self.identity = identity }
}
public enum RoutingCoordinatorState: Equatable, Sendable {
    case idle, paused, switching, active, blockedAfterFailure, unprotected
}
@MainActor public protocol RoutingController: AnyObject {
    func tunnelEnabled() async throws -> Bool
    func apply(configuration: Data) async throws
    func closeConnections() async throws
    func flushDNS() async throws
    func selections() async throws -> [String: String]
    func restoreSelections(_ selections: [String: String], configuration: Data,
                           shouldContinue: @escaping @MainActor () async throws -> Bool) async throws -> Bool
    func verify(configuration: Data, shouldContinue: @escaping @MainActor () async throws -> Bool) async throws -> Bool
    func verifyTransitionBlock(configuration: Data) async throws -> Bool
}
public extension RoutingController {
    func verify(configuration: Data) async throws -> Bool {
        try await verify(configuration: configuration, shouldContinue: { true })
    }
    func verifyTransitionBlock(configuration: Data) async throws -> Bool {
        try await verify(configuration: configuration)
    }
}
/// Serializes complete config transactions. It cannot guard packets before a network event arrives.
@MainActor public final class RoutingCoordinator {
    public private(set) var failureDescription: String?
    public private(set) var applied: RoutingSnapshot?
    public private(set) var state: RoutingCoordinatorState = .idle {
        didSet { onChange?(state, applied) }
    }
    public var onChange: (@MainActor (RoutingCoordinatorState, RoutingSnapshot?) -> Void)?
    private let controller: any RoutingController
    private let loadBase: @MainActor () async throws -> Data
    private let emergencyBlock: @MainActor () -> Data?
    private let snapshot: @MainActor () -> RoutingSnapshot
    private let appleViaProxy: @MainActor () -> Bool
    public var isBusy: Bool { running }
    public var websiteTestReadiness: RoutingWebsiteReadiness {
        guard state == .active, applied != nil else { return .unavailable }
        return running ? .checking : .ready
    }
    public var diagnosticConfiguration: Data? { state == .active && applied != nil ? configuration : nil }
    private var running = false
    private var requested = false
    private var forceRequested = false
    private var configuration: Data?
    private var lastBlock: Data?
    private var failedSnapshot: RoutingSnapshot?
    private var awaitingInitialController = false
    private var resumeAfterControllerLoss = false

    private func readActiveTunnel() async throws -> Bool {
        let wasActive = applied != nil
        do {
            let enabled = try await controller.tunnelEnabled()
            resumeAfterControllerLoss = false
            return enabled
        } catch {
            if wasActive { resumeAfterControllerLoss = true }
            throw error
        }
    }
    private var savedSelections: [String: String] = [:]
    public init(controller: any RoutingController, loadBase: @escaping @MainActor () async throws -> Data,
                emergencyBlock: @escaping @MainActor () -> Data? = { nil },
                snapshot: @escaping @MainActor () -> RoutingSnapshot,
                appleViaProxy: @escaping @MainActor () -> Bool = { false }) {
        self.controller = controller; self.loadBase = loadBase; self.snapshot = snapshot
        self.emergencyBlock = emergencyBlock
        self.appleViaProxy = appleViaProxy
    }
    public func reconcile(force: Bool = false) async {
        await reconcile(force: force, retainedBlock: nil)
    }

    private func reconcile(force: Bool, retainedBlock: Data?) async {
        requested = true; forceRequested = forceRequested || force
        guard !running else { return }
        running = true; defer { running = false }
        var attempts = 0
        var retainedBlock = retainedBlock
        while requested && attempts < 8 {
            requested = false; attempts += 1
            let target = snapshot()
            let forced = forceRequested; forceRequested = false
            if (target == applied || target == failedSnapshot) && !forced { continue }
            let previous = applied
            if previous == nil { state = .switching }
            var blocked: Data? = lastBlock
            var stage = "检查虚拟网卡"
            var controllerChecked = false
            do {
                guard try await readActiveTunnel() else {
                    awaitingInitialController = false
                    configuration = nil; applied = nil; failureDescription = nil; state = .paused; continue
                }
                controllerChecked = true; awaitingInitialController = false
                if let previous, let blocked, previous != target || previous != snapshot() {
                    // Use the known block immediately when the old identity loses authorization.
                    stage = "撤销失效出口"
                    if previous.decision.mode == .blocked, let configuration,
                       try await controller.verifyTransitionBlock(configuration: configuration) {
                        retainedBlock = configuration
                        applied = nil; self.configuration = nil; state = .switching
                    } else {
                        guard try await retainTunnel() else { continue }
                        try await applyTransitionBlock(blocked)
                        retainedBlock = blocked
                    }
                }
                stage = "读取配置"
                let base = try await loadBase()
                let candidateBlock = try RoutingConfiguration.make(baseJSON: base, decision: .init(mode: .blocked, proxyInterface: nil, directInterface: nil))
                lastBlock = candidateBlock
                blocked = candidateBlock
                stage = "生成目标配置"
                let output = try RoutingConfiguration.make(baseJSON: base, decision: target.decision,
                                                          appleViaProxy: appleViaProxy())
                var interrupted = false
                let authorization: @MainActor () async throws -> Bool = {
                    let allowed = try await self.retainTunnel() && self.snapshot() == target
                    if !allowed { interrupted = true }
                    return allowed
                }
                if applied == target, configuration == output, snapshot() == target {
                    stage = "核对运行配置"
                    let verified = try await controller.verify(configuration: output, shouldContinue: authorization)
                    guard state != .paused else { continue }
                    if verified && !interrupted && snapshot() == target {
                        failureDescription = nil; failedSnapshot = nil
                        continue
                    }
                }
                if retainedBlock == nil, !interrupted, snapshot() == target,
                   let selections = try? await controller.selections() {
                    savedSelections.merge(selections) { _, new in new }
                }
                stage = "应用阻断配置、关闭旧连接与清理 DNS 缓存"
                guard try await retainTunnel() else { continue }
                let blockVerified = if let retainedBlock { try await controller.verifyTransitionBlock(configuration: retainedBlock) } else { false }
                if !blockVerified {
                    if retainedBlock != nil {
                        guard try await retainTunnel() else { continue }
                    }
                    try await applyTransitionBlock(candidateBlock, verify: false)
                    retainedBlock = candidateBlock
                }
                stage = "应用目标配置"
                guard try await retainTunnel() else { continue }
                guard snapshot() == target else {
                    if !blockVerified { try await verifyTransitionBlock(candidateBlock) }
                    requested = true
                    continue
                }
                if retainedBlock != output {
                    retainedBlock = nil
                    try await controller.apply(configuration: output)
                }
                // A reload can yield while SSID/IP/interface identity changes.
                stage = "复查身份并撤销失效出口"
                guard try await retainTargetOrBlock(target, blocked: candidateBlock) else {
                    if state != .paused { retainedBlock = candidateBlock }
                    continue
                }
                stage = "恢复节点选择"
                interrupted = false
                let restored = try await controller.restoreSelections(savedSelections, configuration: output,
                    shouldContinue: authorization)
                stage = "复查身份并撤销失效出口"
                guard try await retainTargetOrBlock(target, blocked: candidateBlock, forceBlock: !restored || interrupted) else {
                    if state != .paused { retainedBlock = candidateBlock }
                    continue
                }
                stage = "核对运行配置"
                let verified = try await controller.verify(configuration: output, shouldContinue: authorization)
                stage = "复查身份并撤销失效出口"
                guard try await retainTargetOrBlock(target, blocked: candidateBlock, forceBlock: interrupted) else {
                    if state != .paused { retainedBlock = candidateBlock }
                    continue
                }
                stage = "核对运行配置"
                guard verified else { throw MihomoClientError.malformed }
                failureDescription = nil; failedSnapshot = nil
                configuration = output; applied = target; state = .active
                retainedBlock = nil
            } catch {
                let cause = stage + "：" + Self.describe(error)
                failureDescription = cause
                configuration = nil; applied = nil; failedSnapshot = target
                // Only an initial API failure is automatically retried. An invalid base still needs
                // a changed identity/configuration or explicit retry, not a reload on every audit.
                awaitingInitialController = !controllerChecked && lastBlock == nil
                do {
                    guard try await controller.tunnelEnabled() else { state = .paused; continue }
                    guard let blocked = blocked ?? emergencyBlock() else { throw MihomoClientError.malformed }
                    if let retainedBlock, try await controller.verifyTransitionBlock(configuration: retainedBlock) {
                        // Verify the existing protection instead of closing connections a second time.
                        lastBlock = retainedBlock
                    } else {
                        guard try await retainTunnel() else { continue }
                        lastBlock = blocked
                        try await controller.apply(configuration: blocked)
                        try await controller.closeConnections()
                        try await controller.flushDNS()
                    }
                    guard let lastBlock, try await controller.verify(configuration: lastBlock) else { throw MihomoClientError.malformed }
                    state = .blockedAfterFailure
                } catch {
                    failureDescription = cause + "；核对故障阻断：" + Self.describe(error)
                    state = .unprotected
                }
                // No busy retry loop when the API or subscription is invalid.
                requested = false; forceRequested = false
            }
        }
        if requested {
            // Network flapping must not leave the last attempted wireless mode active.
            applied = nil; configuration = nil
            do {
                guard try await controller.tunnelEnabled() else {
                    state = .paused; requested = false; forceRequested = false; return
                }
                guard let blocked = retainedBlock ?? lastBlock else { throw MihomoClientError.malformed }
                if retainedBlock == nil {
                    try await applyTransitionBlock(blocked)
                }
                lastBlock = blocked
                guard try await controller.verify(configuration: blocked) else { throw MihomoClientError.malformed }
                failureDescription = "网络身份连续变化，已阻断连接。"
                state = .blockedAfterFailure
            } catch {
                failureDescription = "网络身份连续变化，核对阻断：" + Self.describe(error)
                state = .unprotected
            }
            failedSnapshot = snapshot()
            requested = false; forceRequested = false
        }
    }

    private func retainTargetOrBlock(_ target: RoutingSnapshot, blocked: Data, forceBlock: Bool = false) async throws -> Bool {
        guard try await retainTunnel() else { return false }
        guard forceBlock || snapshot() != target else { return true }
        // Revoke the just-opened target before another base read or selection query can delay blocking.
        try await applyTransitionBlock(blocked)
        requested = true
        return false
    }

    private func applyTransitionBlock(_ blocked: Data, verify: Bool = true) async throws {
        applied = nil; configuration = nil; state = .switching
        try await controller.apply(configuration: blocked)
        try await controller.closeConnections()
        try await controller.flushDNS()
        if verify { try await verifyTransitionBlock(blocked) }
    }

    private func verifyTransitionBlock(_ blocked: Data) async throws {
        guard try await controller.verifyTransitionBlock(configuration: blocked) else { throw MihomoClientError.malformed }
    }

    private static func describe(_ error: Error) -> String {
        if error is MihomoClientError || error is RoutingConfigurationError || error is ClashBootstrapError ||
            error is ManagedDNSError || error is ProfileSyncError { return error.localizedDescription }
        return "本地程序或控制请求失败。"
    }

    private func retainTunnel() async throws -> Bool {
        guard try await readActiveTunnel() else {
            configuration = nil; applied = nil; awaitingInitialController = false
            failureDescription = nil; state = .paused
            requested = false; forceRequested = false
            return false
        }
        return true
    }

    public func audit() async {
        guard !running else { return }
        if state == .unprotected && awaitingInitialController && lastBlock == nil {
            // Probe without reading subscriptions or writing a configuration while the core is down.
            running = true
            do {
                let enabled = try await controller.tunnelEnabled()
                awaitingInitialController = false
                if !enabled { state = .paused }
                running = false
                if enabled { await reconcile(force: true) }
            } catch {
                running = false
                // Keep the recovery probe armed; unconfirmed initial state remains unprotected.
            }
            return
        }
        if (state == .blockedAfterFailure || state == .unprotected), let blocked = lastBlock {
            // A failed target remains paused, but its protective block must not go unaudited.
            // Keep the same lock as an active audit and drain requests received while awaiting the API.
            running = true
            if resumeAfterControllerLoss {
                do {
                    guard try await controller.tunnelEnabled() else {
                        resumeAfterControllerLoss = false
                        state = .paused
                        running = false
                        return
                    }
                    // Revoke stale connections before reading the current identity or subscription.
                    try await applyTransitionBlock(blocked)
                    resumeAfterControllerLoss = false
                    running = false
                    await reconcile(force: true, retainedBlock: blocked)
                } catch {
                    failureDescription = "等待 Clash 恢复并核对阻断配置：" + Self.describe(error)
                    state = .unprotected
                    running = false
                }
                return
            }
            await auditFailureBlock(blocked)
            running = false
            if state != .paused && (requested || snapshot() != failedSnapshot) {
                await reconcile(force: forceRequested)
            }
            return
        }
        guard let configuration else { return }
        // Verification owns the transaction lock too; otherwise an old audit could overwrite a new decision.
        running = true
        let audited = applied
        var interrupted = false
        let authorization: @MainActor () async throws -> Bool = {
            let allowed = try await self.retainTunnel() && self.snapshot() == audited
            if !allowed { interrupted = true }
            return allowed
        }
        let verified = (try? await controller.verify(configuration: configuration, shouldContinue: authorization)) == true
        if state == .paused { running = false; return }
        if verified && !interrupted && !requested && snapshot() == audited,
           let selections = try? await controller.selections() { savedSelections.merge(selections) { _, new in new } }
        var retainedBlock: Data?
        if let audited, let blocked = lastBlock,
           !verified || interrupted || snapshot() != audited {
            do {
                // Revoke under the audit lock, before another transaction can enter loadBase.
                if try await !retainTargetOrBlock(audited, blocked: blocked, forceBlock: true), state != .paused {
                    retainedBlock = blocked
                }
            } catch {
                self.configuration = nil; applied = nil; failedSnapshot = snapshot()
                failureDescription = "审计撤销失效出口：" + Self.describe(error)
                state = .unprotected
                requested = false; forceRequested = false
                running = false
                return
            }
        }
        running = false
        if state == .paused { return }
        if !verified || requested || snapshot() != applied {
            await reconcile(force: !verified || forceRequested, retainedBlock: retainedBlock)
        }
    }

    private func auditFailureBlock(_ blocked: Data) async {
        do {
            guard try await controller.tunnelEnabled() else { state = .paused; return }
            // After an unconfirmed repair, matching rules alone do not prove old connections were closed.
            let verified = state == .blockedAfterFailure ? try await controller.verify(configuration: blocked) : false
            if !verified {
                // Verification yields; a user may have disabled TUN while it was in flight.
                guard try await controller.tunnelEnabled() else { state = .paused; return }
                state = .switching
                try await controller.apply(configuration: blocked)
                try await controller.closeConnections()
                guard try await controller.verify(configuration: blocked) else { throw MihomoClientError.malformed }
            }
            if state != .blockedAfterFailure { state = .blockedAfterFailure }
        } catch {
            // The cached block describes intent; only a successful live check confirms protection.
            failureDescription = "维护阻断配置：" + Self.describe(error)
            state = .unprotected
        }
    }
}
