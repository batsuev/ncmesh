import Foundation
import NcmeshIosCore
import os
import XCTest

private final class MockIosKeychainBackend: IosKeychainBackend, @unchecked Sendable {
    private let lock = OSAllocatedUnfairLock(initialState: (stored: Data?.none, failReads: false, failWrites: false))

    func setFailReads(_ fail: Bool) {
        lock.withLock { $0.failReads = fail }
    }

    func setFailWrites(_ fail: Bool) {
        lock.withLock { $0.failWrites = fail }
    }

    func readStored() -> Data? {
        lock.withLock { $0.stored }
    }

    func readSeed(service: String, account: String, accessGroup: String?) -> KeychainReadOutcome {
        lock.withLock { state in
            if state.failReads { return .unavailable(-25308) }
            if let data = state.stored { return .found(data) }
            return .notFound
        }
    }

    func writeSeed(_ seed: Data, service: String, account: String, accessGroup: String?) -> KeychainWriteOutcome {
        lock.withLock { state in
            if state.failWrites { return .unavailable(-25308) }
            state.stored = seed
            return .saved
        }
    }
}

final class NcmeshIosCoreTests: XCTestCase {
    func testKeychainSeedCustodyFullLifecycleAndZeroPlaintextAtRest() throws {
        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("ncmesh-ios-kc-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let backend = MockIosKeychainBackend()
        let store = IosKeychainSeedStore(settings: .standard, backend: backend)

        // 1. Fresh install: prepares managed transient dir, ready to seal after engine generates seed.
        let prep1 = store.prepareRuntimeSeedDir(stateDir: tmp)
        XCTAssertTrue(prep1.managedTransientDir)
        XCTAssertTrue(prep1.posture.isKeychainProtected)

        let seedBytes = Data((0..<32).map { UInt8($0 + 1) })
        let rawSeedFile = prep1.seedDir.appendingPathComponent(".crypto_seed")
        try seedBytes.write(to: rawSeedFile)

        // 2. Seal into Keychain and wipe runtime copy on stop -> zero plaintext seed at rest.
        let sealed = store.sealMasterSeedFromRuntime(seedDir: prep1.seedDir)
        XCTAssertTrue(sealed.isKeychainProtected)
        XCTAssertEqual(backend.readStored(), seedBytes)

        store.wipeRuntimeSeed(seedDir: prep1.seedDir, managedTransientDir: prep1.managedTransientDir)
        XCTAssertFalse(FileManager.default.fileExists(atPath: rawSeedFile.path))

        // 3. Re-hydrate from Keychain on next tunnel start.
        let prep2 = store.prepareRuntimeSeedDir(stateDir: tmp)
        XCTAssertTrue(prep2.managedTransientDir)
        XCTAssertEqual(try Data(contentsOf: prep2.seedDir.appendingPathComponent(".crypto_seed")), seedBytes)
        store.wipeRuntimeSeed(seedDir: prep2.seedDir, managedTransientDir: prep2.managedTransientDir)
        XCTAssertFalse(FileManager.default.fileExists(atPath: prep2.seedDir.appendingPathComponent(".crypto_seed").path))
    }

    func testKeychainMigratesLegacySeedAndFallsBackWhenUnavailable() throws {
        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("ncmesh-ios-mig-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let legacySeed = Data(repeating: 0x5A, count: 32)
        let legacyFile = tmp.appendingPathComponent(".crypto_seed")
        try legacySeed.write(to: legacyFile)

        let backend = MockIosKeychainBackend()
        let store = IosKeychainSeedStore(settings: .standard, backend: backend)

        let prep = store.prepareRuntimeSeedDir(stateDir: tmp)
        XCTAssertTrue(prep.posture.isKeychainProtected)
        XCTAssertEqual(backend.readStored(), legacySeed)
        XCTAssertFalse(FileManager.default.fileExists(atPath: legacyFile.path))
        store.wipeRuntimeSeed(seedDir: prep.seedDir, managedTransientDir: prep.managedTransientDir)

        // When Keychain returns unavailable, gracefully falls back to stateDir.
        backend.setFailReads(true)
        let fallback = store.prepareRuntimeSeedDir(stateDir: tmp)
        XCTAssertFalse(fallback.posture.isKeychainProtected)
        XCTAssertFalse(fallback.managedTransientDir)
        XCTAssertEqual(fallback.seedDir, tmp)
    }

    func testTunnelRoutePlanSplitAndExitNodeLoopGuard() {
        var snap = VpnSnapshot(
            running: true,
            splitDns: true,
            cgnatIpv4: true,
            exitNodeId: nil,
            mtu: 1280,
            overlayIpv6Prefix: "fd00::/16",
            cgnatIpv4Prefix: "100.64.0.0/10",
            overlayIpv6Dns: "fd00::53",
            cgnatIpv4Dns: "100.64.0.53",
            underlayExcludedIps: ["201.79.3.201", "2001:db8::1"],
            activeLocalIpv6Addrs: ["fd00::1"],
            activeLocalIpv4Addrs: ["100.64.0.1"]
        )

        let splitPlan = IosTunnelRoutePlan.buildPlan(snapshot: snap)
        XCTAssertFalse(splitPlan.exitNodeActive)
        XCTAssertEqual(splitPlan.includedIpv6Routes.map(\.cidrString), ["fd00::/16"])
        XCTAssertEqual(splitPlan.includedIpv4Routes.map(\.cidrString), ["100.64.0.0/10"])
        XCTAssertTrue(splitPlan.excludedIpv4Routes.isEmpty)
        XCTAssertEqual(splitPlan.dnsServers, ["fd00::53", "100.64.0.53"])
        XCTAssertEqual(splitPlan.matchDomains, ["mesh"])

        // Enable Exit Node -> default routes + dynamic /32 & /128 underlay exclusions
        snap.exitNodeId = "peer-exit-01"
        let exitPlan = IosTunnelRoutePlan.buildPlan(snapshot: snap)
        XCTAssertTrue(exitPlan.exitNodeActive)
        XCTAssertTrue(exitPlan.includedIpv6Routes.contains(IosCidrRoute(address: "::", prefixLength: 0, isIpv6: true)))
        XCTAssertTrue(exitPlan.includedIpv4Routes.contains(IosCidrRoute(address: "0.0.0.0", prefixLength: 0, isIpv6: false)))
        XCTAssertEqual(exitPlan.excludedIpv4Routes, [IosCidrRoute(address: "201.79.3.201", prefixLength: 32, isIpv6: false)])
        XCTAssertEqual(exitPlan.excludedIpv6Routes, [IosCidrRoute(address: "2001:db8::1", prefixLength: 128, isIpv6: true)])
        XCTAssertNotEqual(splitPlan.configFingerprint(), exitPlan.configFingerprint())

        // IPv4 disabled -> omits IPv4 addresses, routes, and IPv4 DNS
        snap.cgnatIpv4 = false
        let v6Only = IosTunnelRoutePlan.buildPlan(snapshot: snap)
        XCTAssertTrue(v6Only.ipv4Addresses.isEmpty)
        XCTAssertTrue(v6Only.includedIpv4Routes.isEmpty)
        XCTAssertTrue(v6Only.excludedIpv4Routes.isEmpty)
        XCTAssertEqual(v6Only.dnsServers, ["fd00::53"])
    }

    func testLiveRustVpnFfiBridgeLifecycleAndUriRedaction() throws {
        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("ncmesh-ios-ffi-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let bridge = try VpnFfiBridge(
            stateDir: tmp.path,
            nodeName: "ios-unit-test",
            listenAddr: "127.0.0.1:0",
            useDefaultRelays: false,
            relayOnly: true
        )
        defer { bridge.close() }

        try bridge.start()
        let snap = try bridge.snapshot(identityId: "default")
        XCTAssertTrue(snap.running)
        XCTAssertFalse(snap.local.overlayIpv6.isEmpty)

        let uri = try bridge.shareUri(
            identityId: "default",
            permanentPrivate: true,
            includeRelays: false,
            includeDirect: false
        )
        XCTAssertTrue(uri.hasPrefix("ncmesh://"))

        let preview = VpnFfiBridge.parseUriPreview(uri)
        XCTAssertTrue(preview.valid)
        XCTAssertEqual(preview.overlayIpv6, snap.local.overlayIpv6)

        let ids = try bridge.identities()
        XCTAssertFalse(ids.identities.isEmpty)

        try bridge.stop()
    }
}
