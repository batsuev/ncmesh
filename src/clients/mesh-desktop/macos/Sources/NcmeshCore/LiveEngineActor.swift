import Foundation
import os

/// Batched snapshot, diagnostics, optional share URI, and hub identities fetched off `@MainActor`.
public struct LivePollBundle: Sendable {
    public let snapshotJson: String
    public let diagnosticsText: String?
    public let shareUri: String?
    public let identitiesJson: String?

    public init(
        snapshotJson: String,
        diagnosticsText: String?,
        shareUri: String?,
        identitiesJson: String? = nil
    ) {
        self.snapshotJson = snapshotJson
        self.diagnosticsText = diagnosticsText
        self.shareUri = shareUri
        self.identitiesJson = identitiesJson
    }
}

/// Dedicated Swift `actor` wrapping `VpnEngineBackend` so every blocking Rust FFI call
/// runs off `@MainActor` and serializes lifecycle mutations cleanly.
public actor LiveEngineActor {
    private let settings: NcmeshSettings
    private let backendFactory: @Sendable (NcmeshSettings, URL?) throws -> any VpnEngineBackend
    private var backend: (any VpnEngineBackend)?
    private var seedDirOverride: URL?
    private let emergencyBackendLock = OSAllocatedUnfairLock<(any VpnEngineBackend)?>(initialState: nil)

    public init(
        settings: NcmeshSettings = .standard,
        backendFactory: (@Sendable (NcmeshSettings) throws -> any VpnEngineBackend)? = nil
    ) {
        self.settings = settings
        if let customFactory = backendFactory {
            self.backendFactory = { cfg, _ in
                try customFactory(cfg)
            }
        } else {
            self.backendFactory = { cfg, seedDir in
                try VpnFFIBridge(settings: cfg, seedDir: seedDir)
            }
        }
    }

    public var isLoaded: Bool {
        backend != nil
    }

    /// Updates the transient seed directory override (used for hardware-key attach-only sessions).
    /// Tears down any loaded backend handle when the directory changes so the next `start()` opens
    /// `ncmesh-vpn-core` against the new `seedDir`.
    public func configureSeedDirectoryOverride(_ dir: URL?) {
        guard seedDirOverride != dir else { return }
        if backend != nil {
            shutdown()
        }
        seedDirOverride = dir
    }

    private func ensureBackend() throws -> any VpnEngineBackend {
        if let existing = backend {
            return existing
        }
        let created = try backendFactory(settings, seedDirOverride)
        backend = created
        emergencyBackendLock.withLock { $0 = created }
        return created
    }

    // MARK: - Lifecycle

    public func start() throws {
        let engine = try ensureBackend()
        try engine.start()
    }

    public func stop() throws {
        guard let engine = backend else { return }
        try engine.stop()
    }

    public func shutdown() {
        let engine = backend
        backend = nil
        let lockedEngine = emergencyBackendLock.withLock { state -> (any VpnEngineBackend)? in
            let current = state
            state = nil
            return current
        }
        guard let target = engine ?? lockedEngine else { return }
        try? target.stop()
        target.shutdown()
    }

    /// Non-isolated emergency shutdown hook for `NSApplication.willTerminateNotification`
    /// that bypasses a potentially blocked actor mailbox and relies on `VpnFFIBridge`'s internal locking.
    public nonisolated func shutdownImmediately() {
        let target = emergencyBackendLock.withLock { state -> (any VpnEngineBackend)? in
            let current = state
            state = nil
            return current
        }
        target?.shutdown()
    }

    // MARK: - Queries

    public func identitiesJson() throws -> String {
        let engine = try ensureBackend()
        return try engine.identitiesJson()
    }

    public func snapshotJson(identityId: String = "default") throws -> String {
        let engine = try ensureBackend()
        return identityId == "default"
            ? try engine.snapshotJson()
            : try engine.snapshotJson(identityId: identityId)
    }

    public func diagnosticsText(identityId: String = "default") throws -> String {
        let engine = try ensureBackend()
        return identityId == "default"
            ? try engine.diagnosticsText()
            : try engine.diagnosticsText(identityId: identityId)
    }

    public func shareUri(options: ShareUriOptions, identityId: String = "default") throws -> String {
        let engine = try ensureBackend()
        return identityId == "default"
            ? try engine.shareUri(options: options)
            : try engine.shareUri(identityId: identityId, options: options)
    }

    public func parseUriPreview(_ uri: String) throws -> VpnUriPreviewPayload {
        if let engine = backend {
            return try engine.parseUriPreview(uri)
        }
        return try VpnFFIBridge.parseUriPreview(uri)
    }

    /// Fetches hub identities list, focused identity snapshot JSON, diagnostics text,
    /// and (when requested) share URI in a single actor hop.
    public func fetchPollBundle(
        identityId: String = "default",
        shareOptions: ShareUriOptions,
        includeShareUri: Bool
    ) throws -> LivePollBundle {
        guard let engine = backend else {
            throw VpnBridgeError.engineUnavailable("Live VPN engine has not been initialized.")
        }
        let targetId = identityId.trimmingCharacters(in: .whitespacesAndNewlines)
        let effectiveId = targetId.isEmpty ? "default" : targetId
        let identities = try? engine.identitiesJson()
        let share: String?
        if includeShareUri {
            share = effectiveId == "default"
                ? (try? engine.shareUri(options: shareOptions))
                : (try? engine.shareUri(identityId: effectiveId, options: shareOptions))
        } else {
            share = nil
        }
        let snapshot: String
        let diagnostics: String?
        if effectiveId == "default" {
            snapshot = try engine.snapshotJson()
            diagnostics = try? engine.diagnosticsText()
        } else {
            do {
                snapshot = try engine.snapshotJson(identityId: effectiveId)
                diagnostics = try? engine.diagnosticsText(identityId: effectiveId)
            } catch {
                // If focused identity was concurrently deleted, fall back to "default".
                snapshot = try engine.snapshotJson()
                diagnostics = try? engine.diagnosticsText()
            }
        }
        return LivePollBundle(
            snapshotJson: snapshot,
            diagnosticsText: diagnostics,
            shareUri: share,
            identitiesJson: identities
        )
    }

    // MARK: - Simultaneous Multi-Identity Lifecycle

    public func createIdentity(id: String, ephemeral: Bool, autoStart: Bool) throws {
        let engine = try ensureBackend()
        try engine.createIdentity(id: id, ephemeral: ephemeral, autoStart: autoStart)
    }

    public func startIdentity(id: String) throws {
        let engine = try ensureBackend()
        try engine.startIdentity(id: id)
    }

    public func stopIdentity(id: String) throws {
        let engine = try ensureBackend()
        try engine.stopIdentity(id: id)
    }

    public func deleteIdentity(id: String) throws {
        let engine = try ensureBackend()
        try engine.deleteIdentity(id: id)
    }

    public func exportIdentityBackup(
        identityId: String = "default",
        passphrase: String
    ) throws -> IdentityBackupExportPayload {
        let engine = try ensureBackend()
        let json = try engine.exportIdentityBackupJson(identityId: identityId, passphrase: passphrase)
        return try VpnSnapshotDecoder.decodeIdentityExport(json)
    }

    public func importIdentityBackup(
        identityId: String = "default",
        armoredBackup: String,
        passphrase: String
    ) throws -> IdentityBackupImportPayload {
        let engine = try ensureBackend()
        let json = try engine.importIdentityBackupJson(
            identityId: identityId,
            armoredBackup: armoredBackup,
            passphrase: passphrase
        )
        return try VpnSnapshotDecoder.decodeIdentityImport(json)
    }

    // MARK: - Mutations

    public func pairUri(_ uri: String, identityId: String = "default") throws {
        let engine = try ensureBackend()
        if identityId == "default" {
            try engine.pairUri(uri)
        } else {
            try engine.pairUri(identityId: identityId, uri: uri)
        }
    }

    public func addRelay(address: String, proto: RelayProtocol, identityId: String = "default") throws {
        let engine = try ensureBackend()
        if identityId == "default" {
            try engine.addRelay(address: address, proto: proto)
        } else {
            try engine.addRelay(identityId: identityId, address: address, proto: proto)
        }
    }

    public func removeRelay(address: String, proto: RelayProtocol, identityId: String = "default") throws {
        let engine = try ensureBackend()
        if identityId == "default" {
            try engine.removeRelay(address: address, proto: proto)
        } else {
            try engine.removeRelay(identityId: identityId, address: address, proto: proto)
        }
    }

    public func restoreDefaultRelays(identityId: String = "default") throws {
        let engine = try ensureBackend()
        if identityId == "default" {
            try engine.restoreDefaultRelays()
        } else {
            try engine.restoreDefaultRelays(identityId: identityId)
        }
    }

    public func setRelayOnly(_ enabled: Bool, identityId: String = "default") throws {
        let engine = try ensureBackend()
        if identityId == "default" {
            try engine.setRelayOnly(enabled)
        } else {
            try engine.setRelayOnly(identityId: identityId, enabled: enabled)
        }
    }

    public func setCommunityRelaysEnabled(_ enabled: Bool, identityId: String = "default") throws {
        let engine = try ensureBackend()
        if identityId == "default" {
            try engine.setCommunityRelaysEnabled(enabled)
        } else {
            try engine.setCommunityRelaysEnabled(identityId: identityId, enabled: enabled)
        }
    }

    public func setExitNode(_ peerNodeIdHex: String?, identityId: String = "default") throws {
        let engine = try ensureBackend()
        if identityId == "default" {
            try engine.setExitNode(peerNodeIdHex)
        } else {
            try engine.setExitNode(identityId: identityId, peerNodeIdHex: peerNodeIdHex)
        }
    }

    public func setPeerExitAllowed(
        peerNodeIdHex: String,
        allowed: Bool,
        identityId: String = "default"
    ) throws {
        let engine = try ensureBackend()
        if identityId == "default" {
            try engine.setPeerExitAllowed(peerNodeIdHex: peerNodeIdHex, allowed: allowed)
        } else {
            try engine.setPeerExitAllowed(identityId: identityId, peerNodeIdHex: peerNodeIdHex, allowed: allowed)
        }
    }

    public func setSplitDns(_ enabled: Bool, identityId: String = "default") throws {
        let engine = try ensureBackend()
        if identityId == "default" {
            try engine.setSplitDns(enabled)
        } else {
            try engine.setSplitDns(identityId: identityId, enabled: enabled)
        }
    }

    public func setCgnatIpv4(_ enabled: Bool, identityId: String = "default") throws {
        let engine = try ensureBackend()
        if identityId == "default" {
            try engine.setCgnatIpv4(enabled)
        } else {
            try engine.setCgnatIpv4(identityId: identityId, enabled: enabled)
        }
    }

    public func setInboundPairingAllowed(_ allowed: Bool, identityId: String = "default") throws {
        let engine = try ensureBackend()
        if identityId == "default" {
            try engine.setInboundPairingAllowed(allowed)
        } else {
            try engine.setInboundPairingAllowed(identityId: identityId, allowed: allowed)
        }
    }

    public func reprobePeer(peerNodeIdHex: String, identityId: String = "default") throws {
        let engine = try ensureBackend()
        if identityId == "default" {
            try engine.reprobePeer(peerNodeIdHex: peerNodeIdHex)
        } else {
            try engine.reprobePeer(identityId: identityId, peerNodeIdHex: peerNodeIdHex)
        }
    }

    public func renamePeer(peerNodeIdHex: String, newName: String, identityId: String = "default") throws {
        let engine = try ensureBackend()
        if identityId == "default" {
            try engine.renamePeer(peerNodeIdHex: peerNodeIdHex, newName: newName)
        } else {
            try engine.renamePeer(identityId: identityId, peerNodeIdHex: peerNodeIdHex, newName: newName)
        }
    }

    public func bindDnsName(label: String, peerNodeIdHex: String, identityId: String = "default") throws {
        let engine = try ensureBackend()
        if identityId == "default" {
            try engine.bindDnsName(label: label, peerNodeIdHex: peerNodeIdHex)
        } else {
            try engine.bindDnsName(identityId: identityId, label: label, peerNodeIdHex: peerNodeIdHex)
        }
    }

    public func unbindDnsName(label: String, identityId: String = "default") throws {
        let engine = try ensureBackend()
        if identityId == "default" {
            try engine.unbindDnsName(label: label)
        } else {
            try engine.unbindDnsName(identityId: identityId, label: label)
        }
    }

    public func disconnectPeer(peerNodeIdHex: String, identityId: String = "default") throws {
        let engine = try ensureBackend()
        if identityId == "default" {
            try engine.disconnectPeer(peerNodeIdHex: peerNodeIdHex)
        } else {
            try engine.disconnectPeer(identityId: identityId, peerNodeIdHex: peerNodeIdHex)
        }
    }

    public func removePeer(peerNodeIdHex: String, identityId: String = "default") throws {
        let engine = try ensureBackend()
        if identityId == "default" {
            try engine.removePeer(peerNodeIdHex: peerNodeIdHex)
        } else {
            try engine.removePeer(identityId: identityId, peerNodeIdHex: peerNodeIdHex)
        }
    }

    public func pingPeer(peerNodeIdHex: String, identityId: String = "default") throws {
        let engine = try ensureBackend()
        if identityId == "default" {
            try engine.pingPeer(peerNodeIdHex: peerNodeIdHex)
        } else {
            try engine.pingPeer(identityId: identityId, peerNodeIdHex: peerNodeIdHex)
        }
    }

    public func notifyWake() throws {
        let engine = try ensureBackend()
        try engine.notifyWake()
    }
}
