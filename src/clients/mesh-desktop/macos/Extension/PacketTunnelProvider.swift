import Foundation
import NcmeshCore
import Network
import NetworkExtension
import os

/// NetworkExtension Packet Tunnel Provider for `ncmesh` on macOS.
///
/// Configures `NEPacketTunnelNetworkSettings` via `TunnelRouteBuilder` using `vpn-core`'s
/// dynamically selected conflict-free IPv6 & IPv4 overlay prefixes, `MTU 1280`, `*.mesh` split DNS,
/// and optional full-tunnel `0.0.0.0/0` + `::/0` exit node with dynamic `/32` & `/128` underlay
/// `excludedRoutes` loop guard; bridges `NEPacketTunnelFlow` packets <-> `VpnFFIBridge` without
/// blocking outbound reads behind control IPC, and handles host app IPC.
private struct UncheckedSendable<Value>: @unchecked Sendable {
    let value: Value
}

private struct PacketPlaneState {
    var bridge: VpnFFIBridge?
    var isStopping: Bool = false
}

private struct AppliedRouteState: Equatable {
    var localOverlayIpv6Addresses: [String]
    var localCgnatIpv4Addresses: [String]
    var overlayIpv6Prefix: String
    var cgnatIpv4Prefix: String
    var dnsServerIpv6: String?
    var dnsServerIpv4: String?
    var splitDnsEnabled: Bool
    var cgnatIpv4Enabled: Bool
    var exitNodeId: String?
    var underlayExcludedIps: [String]

    var localOverlayIpv6: String {
        localOverlayIpv6Addresses.first ?? NcmeshSettings.standard.tunnel.defaultLocalOverlayIpv6
    }

    var localCgnatIpv4: String {
        localCgnatIpv4Addresses.first ?? NcmeshSettings.standard.tunnel.defaultLocalCgnatIpv4
    }

    init(settings: NcmeshSettings) {
        self.localOverlayIpv6Addresses = [settings.tunnel.defaultLocalOverlayIpv6]
        self.localCgnatIpv4Addresses = [settings.tunnel.defaultLocalCgnatIpv4]
        self.overlayIpv6Prefix = settings.defaultOverlayIpv6Cidr()
        self.cgnatIpv4Prefix = settings.defaultCgnatIpv4Cidr()
        self.dnsServerIpv6 = nil
        self.dnsServerIpv4 = nil
        self.splitDnsEnabled = true
        self.cgnatIpv4Enabled = true
        self.exitNodeId = nil
        self.underlayExcludedIps = []
    }
}

private struct QueuedSettingsApply {
    let candidate: AppliedRouteState
    let completion: (@Sendable (Error?) -> Void)?
}

public final class PacketTunnelProvider: NEPacketTunnelProvider, @unchecked Sendable {
    private let logger = Logger(subsystem: "net.normacore.ncmesh.desktop.tunnel", category: "PacketTunnel")
    private let settings = NcmeshSettings.standard
    private let controlQueue = DispatchQueue(label: "net.normacore.ncmesh.tunnel.control")
    private let dataPlaneLock = OSAllocatedUnfairLock(initialState: PacketPlaneState())

    private var bridge: VpnFFIBridge?
    private var pendingBridge: VpnFFIBridge?
    private var pathMonitor: NWPathMonitor?
    private var routeSyncTimer: DispatchSourceTimer?
    private var isRouteSyncTimerSuspended = false
    private var lastPathSummary: String = ""
    private var isStopping = false
    private var activeInterfaceName: String?
    private var activeStateDirPath: String?
    private var activeSeedDirPath: String?
    private var activeNodeName: String?
    private var activeRelayOnly: Bool = false
    private var activeHostOccupiedCidrs: String?
    private var usedAppGroup: Bool = false
    private var transientHwkeySeedDir: TransientHwkeySeedDir?
    private var hwkeySlotLabel: String?
    private var hwkeyLeaseSeconds: Double = 0
    private var hwkeyLeaseDeadline: Date?
    private var hwkeyLeaseTimer: DispatchSourceTimer?
    private var isHwkeyLeaseTimerSuspended = false

    private var appliedRouteState = AppliedRouteState(settings: .standard)
    private var inFlightRouteState: AppliedRouteState?
    private var isApplyingNetworkSettings = false
    private var pendingSettingsQueue: [QueuedSettingsApply] = []
    private var pendingBackgroundCandidate: AppliedRouteState?
    private var exitNodeByIdentity: [String: String] = [:]
    private var splitDnsByIdentity: [String: Bool] = [:]
    private var hasSyncedHubPolicies = false

    // MARK: - Tunnel Lifecycle

    public override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        let relayOnly = (options?["relay_only"] as? NSNumber)?.boolValue ?? false
        let splitDns = (options?["split_dns"] as? NSNumber)?.boolValue ?? true
        let cgnatIpv4 = (options?["cgnat_ipv4"] as? NSNumber)?.boolValue ?? true
        let requestedExit: String? = (options?["exit_node_id"] as? String).flatMap { $0.isEmpty ? nil : $0 }
        let requestedNodeName: String? = (options?["node_name"] as? String).flatMap { $0.isEmpty ? nil : $0 }
        let optionsHostCidrs: String? = (options?["host_occupied_cidrs"] as? String).flatMap { $0.isEmpty ? nil : $0 }
        let profileHostCidrs: String? = ((protocolConfiguration as? NETunnelProviderProtocol)?
            .providerConfiguration?["host_occupied_cidrs"] as? String)
            .flatMap { $0.isEmpty ? nil : $0 }
        let hostOccupiedCidrs = optionsHostCidrs ?? profileHostCidrs
        let hwkeySessionSeed: Data? = options?["hwkey_session_seed"] as? Data
        let hwkeySlotLabel: String? = (options?["hwkey_slot_label"] as? String).flatMap { $0.isEmpty ? nil : $0 }
        let hwkeyLeaseSeconds: Double = max(
            3.0,
            (options?["hwkey_lease_seconds"] as? NSNumber)?.doubleValue ?? settings.hardwareKeyExtensionLeaseSeconds()
        )
        let finishBox = UncheckedSendable(value: completionHandler)

        controlQueue.async { [weak self] in
            guard let self else {
                finishBox.value(nil)
                return
            }
            self.isStopping = false
            self.dataPlaneLock.withLock { state in
                state.isStopping = false
                state.bridge = nil
            }
            self.appliedRouteState = AppliedRouteState(settings: self.settings)
            self.appliedRouteState.splitDnsEnabled = splitDns
            self.appliedRouteState.cgnatIpv4Enabled = cgnatIpv4
            self.appliedRouteState.exitNodeId = requestedExit
            self.exitNodeByIdentity = requestedExit.map { ["default": $0] } ?? [:]
            self.splitDnsByIdentity = ["default": splitDns]
            self.hasSyncedHubPolicies = false
            self.pendingSettingsQueue.removeAll()
            self.pendingBackgroundCandidate = nil
            self.inFlightRouteState = nil

            do {
                let storage = try AppGroupStorage.prepareDirectories(settings: self.settings)
                self.activeStateDirPath = storage.stateDir.path
                let envFileURL = storage.seedDir.appendingPathComponent(self.settings.hardwareKeyEnvelopeFilename())
                let hasHwkeyEnvelope = FileManager.default.fileExists(atPath: envFileURL.path)

                let effectiveSeedDir: URL
                if let sessionSeed = hwkeySessionSeed {
                    guard sessionSeed.count == self.settings.identitySecurity.seedByteLength else {
                        throw NSError(
                            domain: self.settings.bundle.tunnelExtensionBundleIdentifier,
                            code: Int(EINVAL),
                            userInfo: [NSLocalizedDescriptionKey: "Invalid hardware key session seed length."]
                        )
                    }
                    let transient = try TransientHwkeySeedDir(seedBytes: sessionSeed, settings: self.settings)
                    self.transientHwkeySeedDir = transient
                    self.hwkeySlotLabel = hwkeySlotLabel ?? "hwkey"
                    self.hwkeyLeaseSeconds = hwkeyLeaseSeconds
                    self.hwkeyLeaseDeadline = Date().addingTimeInterval(hwkeyLeaseSeconds)
                    effectiveSeedDir = transient.directoryURL
                } else if hasHwkeyEnvelope {
                    throw NSError(
                        domain: self.settings.bundle.tunnelExtensionBundleIdentifier,
                        code: Int(EACCES),
                        userInfo: [NSLocalizedDescriptionKey: "Identity is protected by a hardware security key; connect via ncmesh.app with your enrolled key attached."]
                    )
                } else {
                    self.transientHwkeySeedDir = nil
                    self.hwkeySlotLabel = nil
                    self.hwkeyLeaseSeconds = 0
                    self.hwkeyLeaseDeadline = nil
                    effectiveSeedDir = storage.seedDir
                }

                self.activeSeedDirPath = effectiveSeedDir.path
                self.activeNodeName = requestedNodeName
                self.activeRelayOnly = relayOnly
                self.activeHostOccupiedCidrs = hostOccupiedCidrs
                self.usedAppGroup = storage.usedAppGroup
                let ffi = try VpnFFIBridge(
                    settings: self.settings,
                    stateDir: storage.stateDir,
                    seedDir: effectiveSeedDir,
                    nodeName: requestedNodeName,
                    useDefaultRelays: true,
                    relayOnly: relayOnly,
                    extraOccupiedCidrs: hostOccupiedCidrs
                )
                try ffi.setSplitDns(splitDns)
                try ffi.setCgnatIpv4(cgnatIpv4)
                if let exit = requestedExit {
                    try? ffi.setExitNode(exit)
                }

                // Wire inbound packets from Rust vpn-core -> macOS utun NEPacketTunnelFlow.
                // Data plane remains closed (`dataPlaneLock.bridge == nil`) until `setTunnelNetworkSettings` completes.
                try ffi.setInboundCallback { [weak self] packetData, af in
                    guard let self else { return }
                    let active = self.dataPlaneLock.withLock { !$0.isStopping && $0.bridge != nil }
                    guard active else { return }
                    let protocolNumber = NSNumber(value: af == 4 ? AF_INET : AF_INET6)
                    self.packetFlow.writePackets([packetData], withProtocols: [protocolNumber])
                }

                try ffi.start()
                _ = self.syncHubIdentityPolicies(from: ffi)
                let snapshotJson = try ffi.snapshotJson()
                let snapshot = try VpnSnapshotDecoder.decode(snapshotJson)
                let initialCandidate = self.routeState(from: snapshot)
                let probeSource = snapshot.addressSpaceProbeSource ?? "unknown"
                let conflictsSummary = snapshot.addressSpaceConflicts.isEmpty
                    ? "none"
                    : snapshot.addressSpaceConflicts.joined(separator: "; ")

                // Keep `ffi` unpublished until `setTunnelNetworkSettings` succeeds.
                self.pendingBridge = ffi
                self.isApplyingNetworkSettings = true
                self.inFlightRouteState = initialCandidate

                let networkSettings = self.buildNetworkSettings(for: initialCandidate)
                self.setTunnelNetworkSettings(networkSettings) { [weak self] error in
                    guard let self else {
                        finishBox.value(error)
                        return
                    }
                    self.controlQueue.async {
                        self.isApplyingNetworkSettings = false
                        self.inFlightRouteState = nil

                        if self.isStopping {
                            self.pendingBridge = nil
                            ffi.shutdown()
                            let cancelledError = NSError(
                                domain: self.settings.bundle.tunnelExtensionBundleIdentifier,
                                code: Int(ECANCELED),
                                userInfo: [NSLocalizedDescriptionKey: "Tunnel startup was cancelled because stopTunnel was requested."]
                            )
                            finishBox.value(cancelledError)
                            return
                        }

                        if let error {
                            self.logger.error("Failed to apply NEPacketTunnelNetworkSettings: \(error.localizedDescription, privacy: .public)")
                            self.teardownEngine()
                            finishBox.value(error)
                            return
                        }

                        // Publish engine and open dataplane only after `setTunnelNetworkSettings` completes.
                        self.appliedRouteState = initialCandidate
                        self.activeInterfaceName = UtunInterfaceDetector.findInterfaceName(
                            matchingIpv6: self.appliedRouteState.localOverlayIpv6,
                            matchingIpv4: self.appliedRouteState.cgnatIpv4Enabled ? self.appliedRouteState.localCgnatIpv4 : nil
                        )
                        self.pendingBridge = nil
                        self.bridge = ffi
                        self.dataPlaneLock.withLock { state in
                            state.bridge = ffi
                            state.isStopping = false
                        }

                        self.startUnderlayPathMonitor()
                        self.startUnderlayRouteSyncTimer()
                        if self.transientHwkeySeedDir != nil {
                            self.startHwkeyLeaseTimer()
                        }
                        self.beginOutboundPacketReadLoop()
                        let resolvedIface = self.activeInterfaceName ?? self.settings.tunnel.defaultInterfaceName
                        self.logger.info(
                            "MeshTunnelExtension online: utun=\(resolvedIface, privacy: .public) ipv6=\(self.appliedRouteState.localOverlayIpv6, privacy: .public) v6Prefix=\(self.appliedRouteState.overlayIpv6Prefix, privacy: .public) v4Prefix=\(self.appliedRouteState.cgnatIpv4Prefix, privacy: .public) probeSource=\(probeSource, privacy: .public) conflicts=\(conflictsSummary, privacy: .public) mtu=\(self.settings.tunnelMtuBytes()) appGroup=\(storage.usedAppGroup)"
                        )
                        finishBox.value(nil)
                        self.drainNextNetworkSettingsApplyIfNeeded()
                    }
                }
            } catch {
                self.logger.error("Failed to start ncmesh-vpn-core: \(error.localizedDescription, privacy: .public)")
                self.teardownEngine()
                finishBox.value(error)
            }
        }
    }

    public override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        let finishBox = UncheckedSendable(value: completionHandler)
        dataPlaneLock.withLock { state in
            state.isStopping = true
            state.bridge = nil
        }
        controlQueue.async { [weak self] in
            guard let self else {
                finishBox.value()
                return
            }
            self.logger.info("Stopping MeshTunnelExtension (reason=\(reason.rawValue))")
            self.teardownEngine()
            finishBox.value()
        }
    }

    public override func sleep(completionHandler: @escaping () -> Void) {
        let finishBox = UncheckedSendable(value: completionHandler)
        controlQueue.async { [weak self] in
            guard let self else {
                finishBox.value()
                return
            }
            self.logger.info("macOS sleep event received by MeshTunnelExtension — pausing route sync timer")
            self.pauseUnderlayRouteSyncTimer()
            self.pauseHwkeyLeaseTimer()
            finishBox.value()
        }
    }

    public override func wake() {
        controlQueue.async { [weak self] in
            guard let self else { return }
            self.logger.info("macOS wake event — resuming route sync timer and notifying vpn-core to re-probe paths")
            self.resumeUnderlayRouteSyncTimer()
            if self.transientHwkeySeedDir != nil && self.hwkeyLeaseSeconds > 0 {
                self.hwkeyLeaseDeadline = Date().addingTimeInterval(self.hwkeyLeaseSeconds)
                self.resumeHwkeyLeaseTimer()
            }
            try? self.bridge?.notifyWake()
            self.syncUnderlayRoutesIfNeeded()
        }
    }

    // MARK: - Host App IPC

    public override func handleAppMessage(
        _ messageData: Data,
        completionHandler: ((Data?) -> Void)?
    ) {
        let replyBox = UncheckedSendable(value: completionHandler)
        controlQueue.async { [weak self] in
            let reply = replyBox.value
            guard let self, let ffi = self.bridge else {
                reply?(Self.encodeJson(["ok": false, "error": "Tunnel engine not running"]))
                return
            }

            guard let obj = (try? JSONSerialization.jsonObject(with: messageData)) as? [String: Any],
                  let action = obj["action"] as? String else {
                reply?(Self.encodeJson(["ok": false, "error": "Invalid IPC request"]))
                return
            }

            let rawIdentityId = (obj["identity_id"] as? String)?
                .trimmingCharacters(in: .whitespacesAndNewlines)
            let targetIdentityId = (rawIdentityId?.isEmpty == false) ? rawIdentityId! : "default"

            do {
                switch action {
                case "get_snapshot":
                    let json = targetIdentityId == "default"
                        ? try ffi.snapshotJson()
                        : try ffi.snapshotJson(identityId: targetIdentityId)
                    if let snap = try? VpnSnapshotDecoder.decode(json) {
                        _ = self.syncHubIdentityPolicies(from: ffi)
                        if targetIdentityId == "default" {
                            self.syncRouteStateFromSnapshot(snap)
                        } else {
                            self.syncHubAddressesFromSnapshot(snap, identityId: targetIdentityId)
                        }
                    }
                    reply?(json.data(using: .utf8))

                case "get_diagnostics":
                    let text = targetIdentityId == "default"
                        ? try ffi.diagnosticsText()
                        : try ffi.diagnosticsText(identityId: targetIdentityId)
                    reply?(text.data(using: .utf8))

                case "list_identities":
                    let json = try ffi.identitiesJson()
                    reply?(json.data(using: .utf8))

                case "create_identity":
                    let id = (obj["id"] as? String) ?? ""
                    let ephemeral = (obj["ephemeral"] as? Bool) ?? false
                    let autoStart = (obj["auto_start"] as? Bool) ?? true
                    try ffi.createIdentity(id: id, ephemeral: ephemeral, autoStart: autoStart)
                    if autoStart {
                        let candidate = self.candidateRouteState(from: ffi) { _ in }
                        if candidate != self.latestEffectiveRouteState() {
                            self.enqueueNetworkSettingsApply(candidate: candidate) { error in
                                if let error {
                                    replyBox.value?(Self.encodeJson(["ok": false, "error": error.localizedDescription]))
                                } else {
                                    replyBox.value?(Self.encodeJson(["ok": true]))
                                }
                            }
                            return
                        }
                    }
                    reply?(Self.encodeJson(["ok": true]))

                case "start_identity":
                    let id = (obj["id"] as? String) ?? ""
                    try ffi.startIdentity(id: id)
                    let candidate = self.candidateRouteState(from: ffi) { _ in }
                    if candidate != self.latestEffectiveRouteState() {
                        self.enqueueNetworkSettingsApply(candidate: candidate) { error in
                            if let error {
                                replyBox.value?(Self.encodeJson(["ok": false, "error": error.localizedDescription]))
                            } else {
                                replyBox.value?(Self.encodeJson(["ok": true]))
                            }
                        }
                    } else {
                        reply?(Self.encodeJson(["ok": true]))
                    }

                case "stop_identity":
                    let id = (obj["id"] as? String) ?? ""
                    try ffi.stopIdentity(id: id)
                    let cleanId = id.trimmingCharacters(in: .whitespacesAndNewlines)
                    let key = cleanId.isEmpty ? "default" : cleanId
                    self.exitNodeByIdentity.removeValue(forKey: key)
                    self.splitDnsByIdentity.removeValue(forKey: key)
                    let candidate = self.candidateRouteState(from: ffi) { _ in }
                    if candidate != self.latestEffectiveRouteState() {
                        self.enqueueNetworkSettingsApply(candidate: candidate) { error in
                            if let error {
                                replyBox.value?(Self.encodeJson(["ok": false, "error": error.localizedDescription]))
                            } else {
                                replyBox.value?(Self.encodeJson(["ok": true]))
                            }
                        }
                    } else {
                        reply?(Self.encodeJson(["ok": true]))
                    }

                case "delete_identity":
                    let id = (obj["id"] as? String) ?? ""
                    try ffi.deleteIdentity(id: id)
                    let cleanId = id.trimmingCharacters(in: .whitespacesAndNewlines)
                    self.exitNodeByIdentity.removeValue(forKey: cleanId)
                    self.splitDnsByIdentity.removeValue(forKey: cleanId)
                    let candidate = self.candidateRouteState(from: ffi) { _ in }
                    if candidate != self.latestEffectiveRouteState() {
                        self.enqueueNetworkSettingsApply(candidate: candidate) { error in
                            if let error {
                                replyBox.value?(Self.encodeJson(["ok": false, "error": error.localizedDescription]))
                            } else {
                                replyBox.value?(Self.encodeJson(["ok": true]))
                            }
                        }
                    } else {
                        reply?(Self.encodeJson(["ok": true]))
                    }

                case "get_tunnel_info":
                    if self.activeInterfaceName == nil {
                        self.activeInterfaceName = UtunInterfaceDetector.findInterfaceName(
                            matchingIpv6: self.appliedRouteState.localOverlayIpv6,
                            matchingIpv4: self.appliedRouteState.cgnatIpv4Enabled ? self.appliedRouteState.localCgnatIpv4 : nil
                        )
                    }
                    var info: [String: Any] = [
                        "ok": true,
                        "app_group_used": self.usedAppGroup
                    ]
                    if let iface = self.activeInterfaceName, !iface.isEmpty {
                        info["interface_name"] = iface
                    }
                    if let stateDir = self.activeStateDirPath, !stateDir.isEmpty {
                        info["state_dir"] = stateDir
                    }
                    if let shortVersion = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String,
                       !shortVersion.isEmpty {
                        info["short_version"] = shortVersion
                    }
                    if let bundleVersion = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String,
                       !bundleVersion.isEmpty {
                        info["bundle_version"] = bundleVersion
                    }
                    info["hwkey_active"] = (self.transientHwkeySeedDir != nil)
                    if let hwSlot = self.hwkeySlotLabel, !hwSlot.isEmpty {
                        info["hwkey_slot"] = hwSlot
                    }
                    reply?(Self.encodeJson(info))

                case "hwkey_keepalive":
                    if self.transientHwkeySeedDir != nil && self.hwkeyLeaseSeconds > 0 {
                        self.hwkeyLeaseDeadline = Date().addingTimeInterval(self.hwkeyLeaseSeconds)
                    }
                    reply?(Self.encodeJson(["ok": true]))

                case "set_relay_only":
                    let enabled = (obj["enabled"] as? Bool) ?? false
                    if targetIdentityId == "default" {
                        try ffi.setRelayOnly(enabled)
                        self.activeRelayOnly = enabled
                    } else {
                        try ffi.setRelayOnly(identityId: targetIdentityId, enabled: enabled)
                    }
                    self.syncUnderlayRoutesIfNeeded()
                    reply?(Self.encodeJson(["ok": true]))

                case "set_community_relays_enabled":
                    let enabled = (obj["enabled"] as? Bool) ?? false
                    if targetIdentityId == "default" {
                        try ffi.setCommunityRelaysEnabled(enabled)
                    } else {
                        try ffi.setCommunityRelaysEnabled(identityId: targetIdentityId, enabled: enabled)
                    }
                    self.syncUnderlayRoutesIfNeeded()
                    reply?(Self.encodeJson(["ok": true]))

                case "set_exit_node":
                    let peerId = (obj["peer_id"] as? String).flatMap { $0.isEmpty ? nil : $0 }
                    if targetIdentityId == "default" {
                        try ffi.setExitNode(peerId)
                    } else {
                        try ffi.setExitNode(identityId: targetIdentityId, peerNodeIdHex: peerId)
                    }
                    if !self.syncHubIdentityPolicies(from: ffi) {
                        self.refreshTrackedExitNode(ffi: ffi, identityId: targetIdentityId, fallbackExit: peerId)
                    }
                    let effectiveExit = self.resolvedHubExitNodeId()
                    let candidate = self.candidateRouteState(from: ffi) { state in
                        state.exitNodeId = effectiveExit
                    }
                    self.enqueueNetworkSettingsApply(candidate: candidate) { error in
                        if let error {
                            replyBox.value?(Self.encodeJson(["ok": false, "error": error.localizedDescription]))
                        } else {
                            replyBox.value?(Self.encodeJson(["ok": true]))
                        }
                    }

                case "set_peer_exit_allowed":
                    let peerId = (obj["peer_id"] as? String) ?? ""
                    let allowed = (obj["allowed"] as? Bool) ?? false
                    if targetIdentityId == "default" {
                        try ffi.setPeerExitAllowed(peerNodeIdHex: peerId, allowed: allowed)
                    } else {
                        try ffi.setPeerExitAllowed(identityId: targetIdentityId, peerNodeIdHex: peerId, allowed: allowed)
                    }
                    if !self.syncHubIdentityPolicies(from: ffi) {
                        self.refreshTrackedExitNode(ffi: ffi, identityId: targetIdentityId)
                    }
                    let candidate = self.candidateRouteState(from: ffi) { state in
                        state.exitNodeId = self.resolvedHubExitNodeId()
                    }
                    if candidate != self.latestEffectiveRouteState() {
                        self.enqueueNetworkSettingsApply(candidate: candidate) { error in
                            if let error {
                                replyBox.value?(Self.encodeJson(["ok": false, "error": error.localizedDescription]))
                            } else {
                                replyBox.value?(Self.encodeJson(["ok": true]))
                            }
                        }
                        return
                    }
                    reply?(Self.encodeJson(["ok": true]))

                case "set_split_dns":
                    let enabled = (obj["enabled"] as? Bool) ?? true
                    if targetIdentityId == "default" {
                        try ffi.setSplitDns(enabled)
                    } else {
                        try ffi.setSplitDns(identityId: targetIdentityId, enabled: enabled)
                    }
                    if !self.syncHubIdentityPolicies(from: ffi) {
                        self.splitDnsByIdentity[targetIdentityId] = enabled
                    }
                    let effectiveSplitDns = self.resolvedHubSplitDnsEnabled(fallback: enabled)
                    let candidate = self.candidateRouteState(from: ffi) { state in
                        state.splitDnsEnabled = effectiveSplitDns
                    }
                    self.enqueueNetworkSettingsApply(candidate: candidate) { error in
                        if let error {
                            replyBox.value?(Self.encodeJson(["ok": false, "error": error.localizedDescription]))
                        } else {
                            replyBox.value?(Self.encodeJson(["ok": true]))
                        }
                    }

                case "set_cgnat_ipv4":
                    let enabled = (obj["enabled"] as? Bool) ?? true
                    if targetIdentityId == "default" {
                        try ffi.setCgnatIpv4(enabled)
                    } else {
                        try ffi.setCgnatIpv4(identityId: targetIdentityId, enabled: enabled)
                    }
                    let candidate = self.candidateRouteState(from: ffi) { state in
                        if targetIdentityId == "default" {
                            state.cgnatIpv4Enabled = enabled
                        }
                    }
                    self.enqueueNetworkSettingsApply(candidate: candidate) { error in
                        if let error {
                            replyBox.value?(Self.encodeJson(["ok": false, "error": error.localizedDescription]))
                        } else {
                            replyBox.value?(Self.encodeJson(["ok": true]))
                        }
                    }

                case "set_inbound_pairing_allowed":
                    let allowed = (obj["allowed"] as? Bool) ?? true
                    if targetIdentityId == "default" {
                        try ffi.setInboundPairingAllowed(allowed)
                    } else {
                        try ffi.setInboundPairingAllowed(identityId: targetIdentityId, allowed: allowed)
                    }
                    reply?(Self.encodeJson(["ok": true]))

                case "pair_uri":
                    let uri = (obj["uri"] as? String) ?? ""
                    if targetIdentityId == "default" {
                        try ffi.pairUri(uri)
                    } else {
                        try ffi.pairUri(identityId: targetIdentityId, uri: uri)
                    }
                    self.syncUnderlayRoutesIfNeeded()
                    reply?(Self.encodeJson(["ok": true]))

                case "share_uri":
                    let options = ShareUriOptions(
                        permanentPrivate: (obj["permanent_private"] as? Bool) ?? true,
                        embedOperatorRelays: (obj["include_relays"] as? Bool) ?? true,
                        includeDirectLanHint: (obj["include_direct"] as? Bool) ?? false
                    )
                    let uri = targetIdentityId == "default"
                        ? try ffi.shareUri(options: options)
                        : try ffi.shareUri(identityId: targetIdentityId, options: options)
                    reply?(Self.encodeJson(["ok": true, "uri": uri]))

                case "add_relay":
                    let address = (obj["address"] as? String) ?? ""
                    let isTcp = (obj["is_tcp"] as? Bool) ?? false
                    if targetIdentityId == "default" {
                        try ffi.addRelay(address: address, proto: isTcp ? .tcp : .udp)
                    } else {
                        try ffi.addRelay(identityId: targetIdentityId, address: address, proto: isTcp ? .tcp : .udp)
                    }
                    self.syncUnderlayRoutesIfNeeded()
                    reply?(Self.encodeJson(["ok": true]))

                case "remove_relay":
                    let address = (obj["address"] as? String) ?? ""
                    let isTcp = (obj["is_tcp"] as? Bool) ?? false
                    if targetIdentityId == "default" {
                        try ffi.removeRelay(address: address, proto: isTcp ? .tcp : .udp)
                    } else {
                        try ffi.removeRelay(identityId: targetIdentityId, address: address, proto: isTcp ? .tcp : .udp)
                    }
                    self.syncUnderlayRoutesIfNeeded()
                    reply?(Self.encodeJson(["ok": true]))

                case "restore_default_relays":
                    if targetIdentityId == "default" {
                        try ffi.restoreDefaultRelays()
                    } else {
                        try ffi.restoreDefaultRelays(identityId: targetIdentityId)
                    }
                    self.syncUnderlayRoutesIfNeeded()
                    reply?(Self.encodeJson(["ok": true]))

                case "reprobe_peer":
                    let peerId = (obj["peer_id"] as? String) ?? ""
                    if targetIdentityId == "default" {
                        try ffi.reprobePeer(peerNodeIdHex: peerId)
                    } else {
                        try ffi.reprobePeer(identityId: targetIdentityId, peerNodeIdHex: peerId)
                    }
                    reply?(Self.encodeJson(["ok": true]))

                case "rename_peer":
                    let peerId = (obj["peer_id"] as? String) ?? ""
                    let newName = (obj["new_name"] as? String) ?? ""
                    if targetIdentityId == "default" {
                        try ffi.renamePeer(peerNodeIdHex: peerId, newName: newName)
                    } else {
                        try ffi.renamePeer(identityId: targetIdentityId, peerNodeIdHex: peerId, newName: newName)
                    }
                    reply?(Self.encodeJson(["ok": true]))

                case "bind_dns_name":
                    let label = (obj["label"] as? String) ?? ""
                    let peerId = (obj["peer_id"] as? String) ?? ""
                    if targetIdentityId == "default" {
                        try ffi.bindDnsName(label: label, peerNodeIdHex: peerId)
                    } else {
                        try ffi.bindDnsName(identityId: targetIdentityId, label: label, peerNodeIdHex: peerId)
                    }
                    reply?(Self.encodeJson(["ok": true]))

                case "unbind_dns_name":
                    let label = (obj["label"] as? String) ?? ""
                    if targetIdentityId == "default" {
                        try ffi.unbindDnsName(label: label)
                    } else {
                        try ffi.unbindDnsName(identityId: targetIdentityId, label: label)
                    }
                    reply?(Self.encodeJson(["ok": true]))

                case "disconnect_peer":
                    let peerId = (obj["peer_id"] as? String) ?? ""
                    if targetIdentityId == "default" {
                        try ffi.disconnectPeer(peerNodeIdHex: peerId)
                    } else {
                        try ffi.disconnectPeer(identityId: targetIdentityId, peerNodeIdHex: peerId)
                    }
                    reply?(Self.encodeJson(["ok": true]))

                case "remove_peer":
                    let peerId = (obj["peer_id"] as? String) ?? ""
                    if targetIdentityId == "default" {
                        try ffi.removePeer(peerNodeIdHex: peerId)
                    } else {
                        try ffi.removePeer(identityId: targetIdentityId, peerNodeIdHex: peerId)
                    }
                    if !self.syncHubIdentityPolicies(from: ffi) {
                        self.refreshTrackedExitNode(ffi: ffi, identityId: targetIdentityId)
                    }
                    let candidate = self.candidateRouteState(from: ffi) { state in
                        state.exitNodeId = self.resolvedHubExitNodeId()
                    }
                    if candidate != self.latestEffectiveRouteState() {
                        self.enqueueNetworkSettingsApply(candidate: candidate) { error in
                            if let error {
                                replyBox.value?(Self.encodeJson(["ok": false, "error": error.localizedDescription]))
                            } else {
                                replyBox.value?(Self.encodeJson(["ok": true]))
                            }
                        }
                        return
                    }
                    reply?(Self.encodeJson(["ok": true]))

                case "export_identity_backup":
                    let passphrase = (obj["passphrase"] as? String) ?? ""
                    let json = try ffi.exportIdentityBackupJson(
                        identityId: targetIdentityId,
                        passphrase: passphrase
                    )
                    reply?(json.data(using: .utf8))

                case "import_identity_backup":
                    let armoredBackup = (obj["armored_backup"] as? String) ?? ""
                    let passphrase = (obj["passphrase"] as? String) ?? ""
                    let importJson = try ffi.importIdentityBackupJson(
                        identityId: targetIdentityId,
                        armoredBackup: armoredBackup,
                        passphrase: passphrase
                    )
                    let parsedImport = try? VpnSnapshotDecoder.decodeIdentityImport(importJson)
                    if parsedImport?.ok == true {
                        if !self.syncHubIdentityPolicies(from: ffi) {
                            self.refreshTrackedExitNode(ffi: ffi, identityId: targetIdentityId)
                        }
                        let candidate = self.candidateRouteState(from: ffi) { _ in }
                        if candidate != self.latestEffectiveRouteState() {
                            self.enqueueNetworkSettingsApply(candidate: candidate) { error in
                                if let error {
                                    replyBox.value?(Self.encodeJson(["ok": false, "error": error.localizedDescription]))
                                } else {
                                    replyBox.value?(importJson.data(using: .utf8))
                                }
                            }
                            return
                        }
                    }
                    reply?(importJson.data(using: .utf8))

                case "ping_peer":
                    let peerId = (obj["peer_id"] as? String) ?? ""
                    if targetIdentityId == "default" {
                        try ffi.pingPeer(peerNodeIdHex: peerId)
                    } else {
                        try ffi.pingPeer(identityId: targetIdentityId, peerNodeIdHex: peerId)
                    }
                    reply?(Self.encodeJson(["ok": true]))

                case "notify_wake":
                    try ffi.notifyWake()
                    self.syncUnderlayRoutesIfNeeded()
                    reply?(Self.encodeJson(["ok": true]))

                default:
                    reply?(Self.encodeJson(["ok": false, "error": "Unknown IPC action: \(action)"]))
                }
            } catch {
                reply?(Self.encodeJson(["ok": false, "error": error.localizedDescription]))
            }
        }
    }

    // MARK: - Packet Flow & Serialized Network Settings

    private func beginOutboundPacketReadLoop() {
        packetFlow.readPackets { [weak self] packets, _ in
            guard let self else { return }
            let activeBridge: VpnFFIBridge? = self.dataPlaneLock.withLock { state in
                state.isStopping ? nil : state.bridge
            }
            guard let activeBridge else { return }

            for packet in packets where !packet.isEmpty {
                // Non-blocking drop-at-edge backpressure inside vpn-core.
                _ = try? activeBridge.injectOutboundPacket(packet)
            }
            self.beginOutboundPacketReadLoop()
        }
    }

    private func buildNetworkSettings(for state: AppliedRouteState) -> NEPacketTunnelNetworkSettings {
        TunnelRouteBuilder.buildNetworkSettings(
            settings: settings,
            localOverlayIpv6Addresses: state.localOverlayIpv6Addresses,
            localCgnatIpv4Addresses: state.localCgnatIpv4Addresses,
            splitDnsEnabled: state.splitDnsEnabled,
            cgnatIpv4Enabled: state.cgnatIpv4Enabled,
            exitNodeId: state.exitNodeId,
            underlayExcludedIps: state.underlayExcludedIps,
            overlayIpv6PrefixCidr: state.overlayIpv6Prefix,
            ipv4OverlayPrefixCidr: state.cgnatIpv4Prefix,
            dnsServerIpv6: state.dnsServerIpv6,
            dnsServerIpv4: state.dnsServerIpv4
        )
    }

    private func latestEffectiveRouteState() -> AppliedRouteState {
        pendingSettingsQueue.last?.candidate
            ?? pendingBackgroundCandidate
            ?? inFlightRouteState
            ?? appliedRouteState
    }

    private func candidateRouteState(
        from ffi: VpnFFIBridge,
        fallbackMutate: (inout AppliedRouteState) -> Void
    ) -> AppliedRouteState {
        _ = syncHubIdentityPolicies(from: ffi)
        if let json = try? ffi.snapshotJson(),
           let snap = try? VpnSnapshotDecoder.decode(json) {
            return routeState(from: snap)
        }
        var fallback = latestEffectiveRouteState()
        fallbackMutate(&fallback)
        return fallback
    }

    private func enqueueNetworkSettingsApply(
        candidate: AppliedRouteState,
        completion: (@Sendable (Error?) -> Void)?
    ) {
        guard !isStopping else {
            let err = NSError(
                domain: settings.bundle.tunnelExtensionBundleIdentifier,
                code: Int(ECANCELED),
                userInfo: [NSLocalizedDescriptionKey: "Tunnel is stopping."]
            )
            completion?(err)
            return
        }

        if isApplyingNetworkSettings {
            if let completion {
                pendingSettingsQueue.append(QueuedSettingsApply(candidate: candidate, completion: completion))
            } else {
                // Coalesce background re-applies to a single pending state.
                pendingBackgroundCandidate = candidate
            }
            return
        }

        applyNetworkSettingsNow(QueuedSettingsApply(candidate: candidate, completion: completion))
    }

    private func applyNetworkSettingsNow(_ request: QueuedSettingsApply) {
        guard !isStopping else {
            let err = NSError(
                domain: settings.bundle.tunnelExtensionBundleIdentifier,
                code: Int(ECANCELED),
                userInfo: [NSLocalizedDescriptionKey: "Tunnel is stopping."]
            )
            request.completion?(err)
            return
        }

        isApplyingNetworkSettings = true
        inFlightRouteState = request.candidate
        let updated = buildNetworkSettings(for: request.candidate)
        setTunnelNetworkSettings(updated) { [weak self] error in
            guard let self else {
                request.completion?(error)
                return
            }
            self.controlQueue.async {
                self.isApplyingNetworkSettings = false
                self.inFlightRouteState = nil

                if let error {
                    self.logger.error("Failed to re-apply tunnel settings: \(error.localizedDescription, privacy: .public)")
                    request.completion?(error)
                } else if self.isStopping {
                    let cancelledError = NSError(
                        domain: self.settings.bundle.tunnelExtensionBundleIdentifier,
                        code: Int(ECANCELED),
                        userInfo: [NSLocalizedDescriptionKey: "Tunnel stopped while applying settings."]
                    )
                    request.completion?(cancelledError)
                } else {
                    self.appliedRouteState = request.candidate
                    if let detected = UtunInterfaceDetector.findInterfaceName(
                        matchingIpv6: self.appliedRouteState.localOverlayIpv6,
                        matchingIpv4: self.appliedRouteState.cgnatIpv4Enabled ? self.appliedRouteState.localCgnatIpv4 : nil
                    ) {
                        self.activeInterfaceName = detected
                    }
                    request.completion?(nil)
                }

                self.drainNextNetworkSettingsApplyIfNeeded()
            }
        }
    }

    private func drainNextNetworkSettingsApplyIfNeeded() {
        guard !isStopping, !isApplyingNetworkSettings else { return }
        if !pendingSettingsQueue.isEmpty {
            let next = pendingSettingsQueue.removeFirst()
            applyNetworkSettingsNow(next)
            return
        }
        if let backgroundCandidate = pendingBackgroundCandidate {
            pendingBackgroundCandidate = nil
            if backgroundCandidate != appliedRouteState {
                applyNetworkSettingsNow(QueuedSettingsApply(candidate: backgroundCandidate, completion: nil))
            }
        }
    }

    private func syncUnderlayRoutesIfNeeded() {
        guard !isStopping, let ffi = bridge else { return }
        _ = syncHubIdentityPolicies(from: ffi)
        guard let json = try? ffi.snapshotJson(),
              let snap = try? VpnSnapshotDecoder.decode(json) else {
            return
        }
        syncRouteStateFromSnapshot(snap)
    }

    @discardableResult
    private func syncHubIdentityPolicies(from ffi: VpnFFIBridge) -> Bool {
        guard let json = try? ffi.identitiesJson(),
              let payload = try? VpnSnapshotDecoder.decodeIdentities(json) else {
            return false
        }
        let resolved = TunnelRouteBuilder.resolveHubRoutingPolicy(identities: payload.identities)
        exitNodeByIdentity = resolved.exitNodeByIdentity
        splitDnsByIdentity = resolved.splitDnsByIdentity
        hasSyncedHubPolicies = true
        return true
    }

    private func updateTrackedExitNode(identityId: String, from snap: VpnCoreSnapshot) {
        guard snap.running else {
            // Never track or re-install 0/0 or split DNS for a stopped identity.
            exitNodeByIdentity.removeValue(forKey: identityId)
            splitDnsByIdentity.removeValue(forKey: identityId)
            return
        }
        splitDnsByIdentity[identityId] = snap.splitDnsEnabled
        let snapExit = snap.exitNodeId.flatMap { $0.isEmpty ? nil : $0 }
        if let snapExit {
            exitNodeByIdentity[identityId] = snapExit
        } else {
            exitNodeByIdentity.removeValue(forKey: identityId)
        }
    }

    private func refreshTrackedExitNode(
        ffi: VpnFFIBridge,
        identityId: String,
        fallbackExit: String? = nil
    ) {
        let json = identityId == "default"
            ? (try? ffi.snapshotJson())
            : (try? ffi.snapshotJson(identityId: identityId))
        if let json, let snap = try? VpnSnapshotDecoder.decode(json) {
            updateTrackedExitNode(identityId: identityId, from: snap)
        } else if let fallbackExit, !fallbackExit.isEmpty {
            exitNodeByIdentity[identityId] = fallbackExit
        } else {
            exitNodeByIdentity.removeValue(forKey: identityId)
        }
    }

    private func resolvedHubExitNodeId() -> String? {
        TunnelRouteBuilder.resolveHubExitNodeId(exitNodeByIdentity: exitNodeByIdentity)
    }

    private func resolvedHubSplitDnsEnabled(fallback: Bool) -> Bool {
        if hasSyncedHubPolicies {
            return splitDnsByIdentity.values.contains(true)
        }
        if !splitDnsByIdentity.isEmpty {
            return splitDnsByIdentity.values.contains(true)
        }
        return fallback
    }

    private func routeState(from snap: VpnCoreSnapshot) -> AppliedRouteState {
        var state = AppliedRouteState(settings: settings)
        let activeV6 = snap.activeLocalIpv6Addrs.filter { !$0.isEmpty }
        let activeV4 = snap.activeLocalIpv4Addrs.filter { !$0.isEmpty }
        if !activeV6.isEmpty {
            state.localOverlayIpv6Addresses = activeV6
            state.localCgnatIpv4Addresses = activeV4
            state.cgnatIpv4Enabled = !activeV4.isEmpty
        } else {
            state.localOverlayIpv6Addresses = [snap.local.overlayIpv6]
            state.localCgnatIpv4Addresses = [snap.local.cgnatIpv4]
            state.cgnatIpv4Enabled = snap.cgnatIpv4Enabled
        }
        state.overlayIpv6Prefix = snap.overlayIpv6Prefix
        state.cgnatIpv4Prefix = snap.cgnatIpv4Prefix
        state.dnsServerIpv6 = snap.overlayIpv6Dns
        state.dnsServerIpv4 = snap.cgnatIpv4Dns
        updateTrackedExitNode(identityId: "default", from: snap)
        state.splitDnsEnabled = resolvedHubSplitDnsEnabled(fallback: snap.running ? snap.splitDnsEnabled : false)
        state.exitNodeId = resolvedHubExitNodeId()
        state.underlayExcludedIps = Self.canonicalUnderlayList(
            snap.underlayExcludedIps,
            overlayIpv6PrefixCidr: state.overlayIpv6Prefix,
            ipv4OverlayPrefixCidr: state.cgnatIpv4Prefix
        )
        return state
    }

    private func syncHubAddressesFromSnapshot(_ snap: VpnCoreSnapshot, identityId: String) {
        guard !isStopping else { return }
        updateTrackedExitNode(identityId: identityId, from: snap)
        var candidate = latestEffectiveRouteState()
        let activeV6 = snap.activeLocalIpv6Addrs.filter { !$0.isEmpty }
        let activeV4 = snap.activeLocalIpv4Addrs.filter { !$0.isEmpty }
        if !activeV6.isEmpty {
            candidate.localOverlayIpv6Addresses = activeV6
            candidate.localCgnatIpv4Addresses = activeV4
            candidate.cgnatIpv4Enabled = !activeV4.isEmpty
        }
        candidate.splitDnsEnabled = resolvedHubSplitDnsEnabled(fallback: candidate.splitDnsEnabled)
        candidate.exitNodeId = resolvedHubExitNodeId()
        candidate.underlayExcludedIps = Self.canonicalUnderlayList(
            snap.underlayExcludedIps,
            overlayIpv6PrefixCidr: candidate.overlayIpv6Prefix,
            ipv4OverlayPrefixCidr: candidate.cgnatIpv4Prefix
        )
        let current = latestEffectiveRouteState()
        let routesOrAddrsChanged =
            candidate.localOverlayIpv6Addresses != current.localOverlayIpv6Addresses
            || candidate.localCgnatIpv4Addresses != current.localCgnatIpv4Addresses
            || candidate.cgnatIpv4Enabled != current.cgnatIpv4Enabled
            || candidate.splitDnsEnabled != current.splitDnsEnabled
            || candidate.exitNodeId != current.exitNodeId
        let exclusionsChanged = (candidate.exitNodeId != nil && candidate.underlayExcludedIps != current.underlayExcludedIps)
        if routesOrAddrsChanged || exclusionsChanged {
            logger.info(
                "Synced multi-identity utun state (v6Count=\(candidate.localOverlayIpv6Addresses.count) v4Count=\(candidate.localCgnatIpv4Addresses.count) splitDns=\(candidate.splitDnsEnabled) exitActive=\(candidate.exitNodeId != nil)) — reapplying tunnel settings"
            )
            enqueueNetworkSettingsApply(candidate: candidate, completion: nil)
        }
    }

    private func syncRouteStateFromSnapshot(_ snap: VpnCoreSnapshot) {
        guard !isStopping else { return }
        let candidate = routeState(from: snap)
        let current = latestEffectiveRouteState()

        let exitChanged = (candidate.exitNodeId != current.exitNodeId)
        let prefixOrDnsChanged =
            candidate.overlayIpv6Prefix != current.overlayIpv6Prefix
            || candidate.cgnatIpv4Prefix != current.cgnatIpv4Prefix
            || candidate.dnsServerIpv6 != current.dnsServerIpv6
            || candidate.dnsServerIpv4 != current.dnsServerIpv4
            || candidate.localOverlayIpv6Addresses != current.localOverlayIpv6Addresses
            || candidate.localCgnatIpv4Addresses != current.localCgnatIpv4Addresses
            || candidate.cgnatIpv4Enabled != current.cgnatIpv4Enabled
            || candidate.splitDnsEnabled != current.splitDnsEnabled
        let exclusionsChanged = (candidate.exitNodeId != nil && candidate.underlayExcludedIps != current.underlayExcludedIps)

        if prefixOrDnsChanged || exitChanged {
            logger.info(
                "Synced route/address-space state from engine (v6=\(candidate.overlayIpv6Prefix, privacy: .public) v4=\(candidate.cgnatIpv4Prefix, privacy: .public) addrs=\(candidate.localOverlayIpv6Addresses.count) exitActive=\(candidate.exitNodeId != nil)) — reapplying tunnel routes"
            )
            enqueueNetworkSettingsApply(candidate: candidate, completion: nil)
        } else if exclusionsChanged {
            logger.info("Updating full-tunnel underlay excluded routes (\(candidate.underlayExcludedIps.count) IPs)")
            enqueueNetworkSettingsApply(candidate: candidate, completion: nil)
        }
    }

    private static func canonicalUnderlayList(
        _ rawIps: [String],
        overlayIpv6PrefixCidr: String? = nil,
        ipv4OverlayPrefixCidr: String? = nil
    ) -> [String] {
        let (v4, v6) = TunnelRouteBuilder.partitionCanonicalUnderlayIps(
            rawIps,
            overlayIpv6PrefixCidr: overlayIpv6PrefixCidr,
            ipv4OverlayPrefixCidr: ipv4OverlayPrefixCidr
        )
        return v4 + v6
    }

    // MARK: - Underlay Path Monitor & Periodic Exclusion Sync

    private func startUnderlayPathMonitor() {
        pathMonitor?.cancel()
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            let interfaces = path.availableInterfaces
                .filter { $0.type != .other }
                .map { "\($0.name):\($0.index)" }
                .sorted()
                .joined(separator: ",")
            let gateways = path.gateways
                .map(\.debugDescription)
                .sorted()
                .joined(separator: ",")
            let summary = "\(path.status)|if=\(interfaces)|gw=\(gateways)|exp=\(path.isExpensive)|con=\(path.isConstrained)"
            if !self.lastPathSummary.isEmpty && self.lastPathSummary != summary {
                self.logger.info("Underlay path changed (\(summary, privacy: .public)) — triggering notify_wake")
                try? self.bridge?.notifyWake()
                self.syncUnderlayRoutesIfNeeded()
            }
            self.lastPathSummary = summary
        }
        monitor.start(queue: controlQueue)
        pathMonitor = monitor
    }

    private func startUnderlayRouteSyncTimer() {
        cancelUnderlayRouteSyncTimer()
        let interval = settings.routeSyncIntervalSeconds()
        let timer = DispatchSource.makeTimerSource(queue: controlQueue)
        timer.schedule(deadline: .now() + .seconds(interval), repeating: .seconds(interval))
        timer.setEventHandler { [weak self] in
            self?.syncUnderlayRoutesIfNeeded()
        }
        timer.resume()
        isRouteSyncTimerSuspended = false
        routeSyncTimer = timer
    }

    private func pauseUnderlayRouteSyncTimer() {
        guard let timer = routeSyncTimer, !isRouteSyncTimerSuspended else { return }
        timer.suspend()
        isRouteSyncTimerSuspended = true
    }

    private func resumeUnderlayRouteSyncTimer() {
        guard let timer = routeSyncTimer, isRouteSyncTimerSuspended else { return }
        timer.resume()
        isRouteSyncTimerSuspended = false
    }

    private func cancelUnderlayRouteSyncTimer() {
        guard let timer = routeSyncTimer else { return }
        if isRouteSyncTimerSuspended {
            timer.resume()
            isRouteSyncTimerSuspended = false
        }
        timer.cancel()
        routeSyncTimer = nil
    }

    private func startHwkeyLeaseTimer() {
        cancelHwkeyLeaseTimer()
        let intervalMs = Int(settings.hardwareKeyLeaseCheckIntervalSeconds() * 1000.0)
        let timer = DispatchSource.makeTimerSource(queue: controlQueue)
        timer.schedule(deadline: .now() + .milliseconds(intervalMs), repeating: .milliseconds(intervalMs))
        timer.setEventHandler { [weak self] in
            guard let self, !self.isStopping else { return }
            guard let deadline = self.hwkeyLeaseDeadline, Date() > deadline else { return }
            self.logger.warning("Hardware security key host lease expired — tearing down tunnel and wiping transient seed")
            self.teardownEngine()
            let err = NSError(
                domain: self.settings.bundle.tunnelExtensionBundleIdentifier,
                code: Int(ETIMEDOUT),
                userInfo: [NSLocalizedDescriptionKey: "Hardware security key presence lease expired."]
            )
            self.cancelTunnelWithError(err)
        }
        timer.resume()
        isHwkeyLeaseTimerSuspended = false
        hwkeyLeaseTimer = timer
    }

    private func pauseHwkeyLeaseTimer() {
        guard let timer = hwkeyLeaseTimer, !isHwkeyLeaseTimerSuspended else { return }
        timer.suspend()
        isHwkeyLeaseTimerSuspended = true
    }

    private func resumeHwkeyLeaseTimer() {
        guard let timer = hwkeyLeaseTimer, isHwkeyLeaseTimerSuspended else { return }
        timer.resume()
        isHwkeyLeaseTimerSuspended = false
    }

    private func cancelHwkeyLeaseTimer() {
        guard let timer = hwkeyLeaseTimer else { return }
        if isHwkeyLeaseTimerSuspended {
            timer.resume()
            isHwkeyLeaseTimerSuspended = false
        }
        timer.cancel()
        hwkeyLeaseTimer = nil
    }

    // MARK: - Teardown

    private func teardownEngine() {
        isStopping = true
        dataPlaneLock.withLock { state in
            state.isStopping = true
            state.bridge = nil
        }
        cancelUnderlayRouteSyncTimer()
        cancelHwkeyLeaseTimer()
        pathMonitor?.cancel()
        pathMonitor = nil

        let queued = pendingSettingsQueue
        pendingSettingsQueue.removeAll()
        pendingBackgroundCandidate = nil
        exitNodeByIdentity.removeAll()
        splitDnsByIdentity.removeAll()
        hasSyncedHubPolicies = false
        let cancelledError = NSError(
            domain: settings.bundle.tunnelExtensionBundleIdentifier,
            code: Int(ECANCELED),
            userInfo: [NSLocalizedDescriptionKey: "Tunnel stopped before settings could be applied."]
        )
        for item in queued {
            item.completion?(cancelledError)
        }

        pendingBridge?.shutdown()
        pendingBridge = nil
        bridge?.shutdown()
        bridge = nil
        transientHwkeySeedDir?.cleanup()
        transientHwkeySeedDir = nil
        hwkeySlotLabel = nil
        hwkeyLeaseSeconds = 0
        hwkeyLeaseDeadline = nil
        activeInterfaceName = nil
        activeStateDirPath = nil
        activeSeedDirPath = nil
        usedAppGroup = false
    }

    private static func encodeJson(_ object: [String: Any]) -> Data? {
        try? JSONSerialization.data(withJSONObject: object)
    }
}
