import Foundation

/// Adds system DNS only after the routing transaction's live verification.
/// The coordinator still owns blocking, connection cleanup and stale snapshots.
@MainActor public final class DNSRoutingController: RoutingController {
    private let controller: any RoutingController
    private var pendingReload: (usb: String, configuration: Data)?
    private let dns: ManagedDNS
    private let runtime: @MainActor () async throws -> Data
    private let selectedUSB: @MainActor () -> String?
    private let protectedDNS: ManagedDNS?
    private let protectedInterface: @MainActor () -> String?
    private let protectedStateReadable: @MainActor () -> Bool
    private let keepUSBWhileSuspended: @MainActor () -> Bool
    private let deferDNSRelease: @MainActor () -> Bool
    private let now: @MainActor () -> TimeInterval
    private var interruptionStart: TimeInterval?
    private var verifiedUSB: String?
    private var interruptedUSB: String?

    // A short restart should not restore both services only to take them over again.
    // Polling never extends the deadline. Explicit exit bypasses this grace period.
    private func holdDuringInterruption() -> Bool {
        let instant = now()
        if interruptionStart == nil { interruptionStart = instant }
        return deferDNSRelease() && instant - (interruptionStart ?? instant) < 30
    }

    public init(controller: any RoutingController, dns: ManagedDNS,
                runtime: @escaping @MainActor () async throws -> Data,
                selectedUSB: @escaping @MainActor () -> String?, protectedDNS: ManagedDNS? = nil,
                protectedInterface: @escaping @MainActor () -> String? = { nil },
                protectedStateReadable: @escaping @MainActor () -> Bool = { true },
                keepUSBWhileSuspended: @escaping @MainActor () -> Bool = { false },
                deferDNSRelease: @escaping @MainActor () -> Bool = { false },
                now: @escaping @MainActor () -> TimeInterval = { ProcessInfo.processInfo.systemUptime }) {
        self.controller = controller; self.dns = dns; self.runtime = runtime; self.selectedUSB = selectedUSB
        self.protectedDNS = protectedDNS; self.protectedInterface = protectedInterface
        self.protectedStateReadable = protectedStateReadable
        self.keepUSBWhileSuspended = keepUSBWhileSuspended
        self.deferDNSRelease = deferDNSRelease
        self.now = now
    }
    public func tunnelEnabled() async throws -> Bool {
        let enabled: Bool
        do {
            enabled = try await controller.tunnelEnabled()
        } catch {
            if holdDuringInterruption() {
                if let verifiedUSB { interruptedUSB = verifiedUSB }
            } else {
                interruptedUSB = nil
                try dns.restore(reason: .controllerUnavailable)
            }
            verifiedUSB = nil
            // A controller timeout must not restore campus DHCP DNS behind the strict rules.
            // Release protected DNS only after an explicit TUN-off or non-protected verification.
            throw error
        }
        if enabled { interruptionStart = nil }
        else if !holdDuringInterruption() {
            var failure: Error?
            do { try dns.restore(reason: .tunnelDisabled) } catch { failure = error }
            do { try protectedDNS?.restore(reason: .tunnelDisabled) } catch { if failure == nil { failure = error } }
            if let failure { throw failure }
        }
        return enabled
    }
    public func apply(configuration: Data) async throws {
        pendingReload = nil
        let usb = selectedUSB()
        try await controller.apply(configuration: configuration)
        if let usb, selectedUSB() == usb { pendingReload = (usb, configuration) }
    }
    public func closeConnections() async throws { try await controller.closeConnections() }
    public func flushDNS() async throws { try await controller.flushDNS() }
    public func selections() async throws -> [String: String] { try await controller.selections() }
    public func restoreSelections(_ selections: [String: String], configuration: Data,
                                 shouldContinue: @escaping @MainActor () async throws -> Bool) async throws -> Bool {
        try await controller.restoreSelections(selections, configuration: configuration, shouldContinue: shouldContinue)
    }
    public func verify(configuration: Data, shouldContinue: @escaping @MainActor () async throws -> Bool) async throws -> Bool {
        try await verify(configuration: configuration, keepingPriorDNS: false, shouldContinue: shouldContinue)
    }
    public func verifyTransitionBlock(configuration: Data) async throws -> Bool {
        try await verify(configuration: configuration, keepingPriorDNS: true, shouldContinue: { true })
    }
    private func verify(configuration: Data, keepingPriorDNS: Bool,
                        shouldContinue: @escaping @MainActor () async throws -> Bool) async throws -> Bool {
        let reload = pendingReload
        pendingReload = nil
        guard try await controller.verify(configuration: configuration, shouldContinue: shouldContinue),
              try await shouldContinue() else { return false }
        let config = try JSONSerialization.jsonObject(with: configuration) as? [String: Any]
        let usb = selectedUSB()
        let wifi = protectedDNS == nil ? nil : protectedInterface()
        let ruleMode = config?["mode"] as? String == "rule"
        let hasRemoteNodes = (config?["proxies"] as? [[String: Any]])?.contains {
            !["direct", "reject"].contains(($0["type"] as? String ?? "").lowercased())
        } == true
        let usbTarget = usb != nil && config?["interface-name"] as? String == usb && ruleMode && hasRemoteNodes ? usb : nil
        let wifiTarget = ruleMode ? wifi : nil
        let address = if usbTarget != nil || wifiTarget != nil { try TunnelDNSAddress.resolve(await runtime()) } else { nil as String? }
        // The runtime read yields while either outlet may change.
        guard try await shouldContinue(), selectedUSB() == usb,
              protectedDNS == nil || protectedInterface() == wifi else { return false }
        let suspendedBlock = ruleMode && config?["rules"] as? [String] == ["MATCH,REJECT"] && keepUSBWhileSuspended()
        if let usbTarget {
            let justReloaded = reload?.usb == usbTarget && reload?.configuration == configuration
            // Consume the outage allowance even on denial. An ordinary reload cannot
            // repeatedly overwrite a manual return to the original DNS settings.
            let restarted = interruptedUSB == usbTarget
            interruptedUSB = nil
            verifiedUSB = nil
            try dns.synchronize(interface: usbTarget, address: address, afterVerifiedTransition: justReloaded,
                                afterControllerRestart: restarted)
        } else if !keepingPriorDNS && !suspendedBlock { try dns.restore(reason: .outletChanged) }
        if let protectedDNS {
            guard try await shouldContinue(), protectedInterface() == wifi else { return false }
            if let wifiTarget { try protectedDNS.synchronize(interface: wifiTarget, address: address) }
            else if !keepingPriorDNS && protectedStateReadable() { try protectedDNS.restore(reason: .outletChanged) }
        }
        guard try await shouldContinue() else { return false }
        if !keepingPriorDNS {
            verifiedUSB = usbTarget
            interruptedUSB = nil
        }
        return true
    }
}
