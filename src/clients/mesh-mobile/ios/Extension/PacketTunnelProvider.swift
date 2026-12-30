import Foundation
import NcmeshIosCore
import Network
@preconcurrency import NetworkExtension
import os

private struct UncheckedSendable<Value>: @unchecked Sendable {
    let value: Value
}

private struct DataPlaneState {
    var bridge: VpnFfiBridge?
    var isStopping: Bool = false
}

/// iOS App Extension Packet Tunnel Provider driving `ncmesh-vpn-core` over `NEPacketTunnelFlow`.
public final class PacketTunnelProvider: NEPacketTunnelProvider, @unchecked Sendable {
    private let logger = Logger(subsystem: "dev.normacore.ncmesh.ios.tunnel", category: "PacketTunnel")
    private let settings = NcmeshIosSettings.standard
    private let controlQueue = DispatchQueue(label: "dev.normacore.ncmesh.ios.tunnel.control")
    private let dataPlaneLock = OSAllocatedUnfairLock(initialState: DataPlaneState())
    private let seedStore = IosKeychainSeedStore(settings: .standard)

    private var bridge: VpnFfiBridge?
    private var activePreparedSeed: PreparedIosSeedDir?
    private var activeSeedCustodyLabel: String = "iOS Keychain (pending start)"
    private var lastConfigFingerprint: String = ""
    private var pathMonitor: NWPathMonitor?
    private var reconcileTimer: DispatchSourceTimer?

    public override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        let finishBox = UncheckedSendable(value: completionHandler)
        controlQueue.async { [weak self] in
            guard let self else {
                finishBox.value(nil)
                return
            }
            self.startTunnelLocked(finishBox: finishBox)
        }
    }

    public override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        let finishBox = UncheckedSendable(value: completionHandler)
        controlQueue.async { [weak self] in
            guard let self else {
                finishBox.value()
                return
            }
            self.teardownLocked()
            finishBox.value()
        }
    }

    public override func handleAppMessage(
        _ messageData: Data,
        completionHandler: ((Data?) -> Void)?
    ) {
        let finishBox = UncheckedSendable(value: completionHandler)
        controlQueue.async { [weak self] in
            guard let self else {
                finishBox.value?(nil)
                return
            }
            let reply = self.dispatchAppMessageLocked(messageData)
            let encoded = try? JSONEncoder().encode(reply)
            finishBox.value?(encoded)
        }
    }

    private func startTunnelLocked(finishBox: UncheckedSendable<(Error?) -> Void>) {
        do {
            let stateDir = settings.resolveStateDirectory()
            let prepared = seedStore.prepareRuntimeSeedDir(stateDir: stateDir)
            activePreparedSeed = prepared
            activeSeedCustodyLabel = prepared.posture.displayLabel

            let providerConfig = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
            let hostRoutes = providerConfig?["host_occupied_cidrs"] as? String

            let created = try VpnFfiBridge(
                stateDir: stateDir.path,
                seedDir: prepared.seedDir.path,
                nodeName: "\(settings.tunnel.defaultNodeNamePrefix)-device",
                listenAddr: settings.tunnel.defaultListenAddr,
                useDefaultRelays: settings.security.defaultUseDefaultRelays,
                relayOnly: settings.security.defaultRelayOnly,
                extraOccupiedCidrs: hostRoutes
            )
            try created.start()

            // Seal newly generated or existing master seed into iOS Keychain immediately.
            if prepared.managedTransientDir {
                let sealed = seedStore.sealMasterSeedFromRuntime(seedDir: prepared.seedDir)
                activeSeedCustodyLabel = sealed.displayLabel
            }

            bridge = created
            dataPlaneLock.withLock { state in
                state.bridge = created
                state.isStopping = false
            }

            try created.setInboundCallback { [weak self] packet, af in
                guard let self else { return }
                let proto: Int32 = (af == 4) ? AF_INET : AF_INET6
                self.packetFlow.writePackets([packet], withProtocols: [NSNumber(value: proto)])
            }

            let snap = try created.snapshot(identityId: "default")
            let plan = IosTunnelRoutePlan.buildPlan(snapshot: snap, settings: settings)
            let netSettings = plan.buildNetworkSettings(settings: settings)
            let fp = plan.configFingerprint()

            setTunnelNetworkSettings(netSettings) { [weak self] error in
                guard let self else {
                    finishBox.value(error)
                    return
                }
                self.controlQueue.async {
                    if let error {
                        self.logger.error("setTunnelNetworkSettings failed: \(error.localizedDescription)")
                        self.teardownLocked()
                        finishBox.value(error)
                        return
                    }
                    self.lastConfigFingerprint = fp
                    self.startOutboundPacketLoop()
                    self.startPathMonitorLocked()
                    self.startReconcileTimerLocked()
                    finishBox.value(nil)
                }
            }
        } catch {
            logger.error("startTunnel failed: \(error.localizedDescription)")
            teardownLocked()
            finishBox.value(error)
        }
    }

    private func startOutboundPacketLoop() {
        packetFlow.readPackets { [weak self] packets, _ in
            guard let self else { return }
            let activeBridge: VpnFfiBridge? = self.dataPlaneLock.withLock { state in
                state.isStopping ? nil : state.bridge
            }
            guard let activeBridge else { return }
            for packet in packets {
                _ = activeBridge.injectOutboundPacket(packet)
            }
            self.startOutboundPacketLoop()
        }
    }

    private func startPathMonitorLocked() {
        pathMonitor?.cancel()
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] _ in
            guard let self else { return }
            self.controlQueue.async {
                try? self.bridge?.notifyWake()
            }
        }
        monitor.start(queue: controlQueue)
        pathMonitor = monitor
    }

    private func startReconcileTimerLocked() {
        reconcileTimer?.cancel()
        let timer = DispatchSource.makeTimerSource(queue: controlQueue)
        timer.schedule(deadline: .now() + 2.0, repeating: 2.0)
        timer.setEventHandler { [weak self] in
            self?.reconcileTunnelSettingsLocked()
        }
        timer.resume()
        reconcileTimer = timer
    }

    private func reconcileTunnelSettingsLocked() {
        guard let bridge, let snap = try? bridge.snapshot(identityId: "default") else { return }
        let plan = IosTunnelRoutePlan.buildPlan(snapshot: snap, settings: settings)
        let fp = plan.configFingerprint()
        guard fp != lastConfigFingerprint else { return }
        let netSettings = plan.buildNetworkSettings(settings: settings)
        setTunnelNetworkSettings(netSettings) { [weak self] error in
            guard let self else { return }
            if error == nil {
                self.controlQueue.async {
                    self.lastConfigFingerprint = fp
                }
            }
        }
    }

    private func teardownLocked() {
        reconcileTimer?.cancel()
        reconcileTimer = nil
        pathMonitor?.cancel()
        pathMonitor = nil
        lastConfigFingerprint = ""

        dataPlaneLock.withLock { state in
            state.isStopping = true
            state.bridge = nil
        }

        if let current = bridge {
            bridge = nil
            try? current.setInboundCallback(nil)
            try? current.stop()
            current.close()
        }

        if let prepared = activePreparedSeed {
            activePreparedSeed = nil
            seedStore.wipeRuntimeSeed(
                seedDir: prepared.seedDir,
                managedTransientDir: prepared.managedTransientDir
            )
        }
    }

    private func dispatchAppMessageLocked(_ data: Data) -> TunnelStatusEnvelope {
        guard let bridge else {
            return TunnelStatusEnvelope(ok: false, error: "VPN engine is not running")
        }
        guard let req = try? JSONDecoder().decode(IosTunnelIpcRequest.self, from: data) else {
            return TunnelStatusEnvelope(ok: false, error: "Invalid IPC request JSON")
        }
        let id = req.identityId?.isEmpty == false ? req.identityId! : "default"

        do {
            switch req.action {
            case "get_status":
                let snap = try bridge.snapshot(identityId: id)
                let ids = try bridge.identities()
                return TunnelStatusEnvelope(
                    ok: true,
                    seedCustody: activeSeedCustodyLabel,
                    snapshot: snap,
                    identities: ids
                )
            case "share_uri":
                let uri = try bridge.shareUri(
                    identityId: id,
                    permanentPrivate: req.permanentPrivate ?? true,
                    includeRelays: req.includeRelays ?? true,
                    includeDirect: req.includeDirect ?? false
                )
                return TunnelStatusEnvelope(ok: true, shareUri: uri)
            case "diagnostics":
                let diag = try bridge.diagnosticsText(identityId: id)
                return TunnelStatusEnvelope(ok: true, diagnostics: diag)
            case "pair_uri":
                guard let uri = req.uri else { return TunnelStatusEnvelope(ok: false, error: "Missing URI") }
                try bridge.pairUri(identityId: id, uri: uri)
            case "set_relay_only":
                try bridge.setRelayOnly(identityId: id, enabled: req.enabled ?? false)
            case "set_community_relays":
                try bridge.setCommunityRelaysEnabled(identityId: id, enabled: req.enabled ?? false)
            case "set_split_dns":
                try bridge.setSplitDns(identityId: id, enabled: req.enabled ?? true)
                reconcileTunnelSettingsLocked()
            case "set_cgnat_ipv4":
                try bridge.setCgnatIpv4(identityId: id, enabled: req.enabled ?? true)
                reconcileTunnelSettingsLocked()
            case "set_inbound_pairing":
                try bridge.setInboundPairingAllowed(identityId: id, allowed: req.enabled ?? true)
            case "set_exit_node":
                try bridge.setExitNode(identityId: id, peerIdOrName: req.peerId)
                reconcileTunnelSettingsLocked()
            case "set_peer_exit_allowed":
                guard let peer = req.peerId else { return TunnelStatusEnvelope(ok: false, error: "Missing peer_id") }
                try bridge.setPeerExitAllowed(identityId: id, peerIdOrName: peer, allowed: req.enabled ?? false)
            case "ping_peer":
                guard let peer = req.peerId else { return TunnelStatusEnvelope(ok: false, error: "Missing peer_id") }
                try bridge.pingPeer(identityId: id, peerIdOrName: peer)
            case "reprobe_peer":
                guard let peer = req.peerId else { return TunnelStatusEnvelope(ok: false, error: "Missing peer_id") }
                try bridge.reprobePeer(identityId: id, peerIdOrName: peer)
            case "rename_peer":
                guard let peer = req.peerId, let newName = req.newName else {
                    return TunnelStatusEnvelope(ok: false, error: "Missing peer_id or new_name")
                }
                try bridge.renamePeer(identityId: id, peerIdOrName: peer, newName: newName)
            case "disconnect_peer":
                guard let peer = req.peerId else { return TunnelStatusEnvelope(ok: false, error: "Missing peer_id") }
                try bridge.disconnectPeer(identityId: id, nodeIdHex: peer)
            case "remove_peer":
                guard let peer = req.peerId else { return TunnelStatusEnvelope(ok: false, error: "Missing peer_id") }
                try bridge.removePeer(identityId: id, peerIdOrName: peer)
            case "bind_dns_name":
                guard let label = req.label, let peer = req.peerId else {
                    return TunnelStatusEnvelope(ok: false, error: "Missing label or peer_id")
                }
                try bridge.bindDnsName(identityId: id, label: label, peerIdOrName: peer)
            case "unbind_dns_name":
                guard let label = req.label else { return TunnelStatusEnvelope(ok: false, error: "Missing label") }
                try bridge.unbindDnsName(identityId: id, label: label)
            case "add_relay":
                guard let endpoint = req.endpoint else { return TunnelStatusEnvelope(ok: false, error: "Missing endpoint") }
                try bridge.addRelay(identityId: id, endpoint: endpoint, isTcp: req.isTcp ?? false)
            case "remove_relay":
                guard let endpoint = req.endpoint else { return TunnelStatusEnvelope(ok: false, error: "Missing endpoint") }
                try bridge.removeRelay(identityId: id, endpoint: endpoint, isTcp: req.isTcp ?? false)
            case "restore_default_relays":
                try bridge.restoreDefaultRelays(identityId: id)
            case "identity_create":
                _ = try bridge.createIdentity(id: id, ephemeral: req.ephemeral ?? false, autoStart: req.autoStart ?? true)
                reconcileTunnelSettingsLocked()
            case "identity_start":
                _ = try bridge.startIdentity(id: id)
                reconcileTunnelSettingsLocked()
            case "identity_stop":
                _ = try bridge.stopIdentity(id: id)
                reconcileTunnelSettingsLocked()
            case "identity_delete":
                _ = try bridge.deleteIdentity(id: id)
                reconcileTunnelSettingsLocked()
            case "export_backup":
                guard let pass = req.passphrase else { return TunnelStatusEnvelope(ok: false, error: "Missing passphrase") }
                let exp = try bridge.exportIdentityBackup(identityId: id, passphrase: pass)
                return TunnelStatusEnvelope(ok: true, exportBackup: exp)
            case "import_backup":
                guard let armored = req.armored, let pass = req.passphrase else {
                    return TunnelStatusEnvelope(ok: false, error: "Missing armored or passphrase")
                }
                let imp = try bridge.importIdentityBackup(identityId: id, armored: armored, passphrase: pass)
                if imp.ok && id == "default", let prepared = activePreparedSeed, prepared.managedTransientDir {
                    let sealed = seedStore.sealMasterSeedFromRuntime(seedDir: prepared.seedDir)
                    activeSeedCustodyLabel = sealed.displayLabel
                }
                reconcileTunnelSettingsLocked()
                return TunnelStatusEnvelope(ok: true, seedCustody: activeSeedCustodyLabel, importBackup: imp)
            case "notify_wake":
                try bridge.notifyWake()
            default:
                return TunnelStatusEnvelope(ok: false, error: "Unknown action '\(req.action)'")
            }
            return TunnelStatusEnvelope(ok: true)
        } catch {
            return TunnelStatusEnvelope(ok: false, error: error.localizedDescription)
        }
    }
}
