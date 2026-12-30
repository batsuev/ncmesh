import Foundation
import NcmeshVoiceCore
import os
import XCTest

private final class MockVoiceKeychainBackend: VoiceKeychainBackend, @unchecked Sendable {
    private let lock = OSAllocatedUnfairLock(initialState: Data?.none)

    func readStored() -> Data? {
        lock.withLock { $0 }
    }

    func readSeed(service: String, account: String) -> VoiceKeychainReadOutcome {
        if let d = lock.withLock({ $0 }) { return .found(d) }
        return .notFound
    }

    func writeSeed(_ seed: Data, service: String, account: String) -> VoiceKeychainWriteOutcome {
        lock.withLock { $0 = seed }
        return .saved
    }
}

final class NcmeshVoiceCoreTests: XCTestCase {
    func testUlawCodecMatchesBrowserAndroidAndRustParity() {
        let samples: [Int16] = [-24_000, -4_000, -512, 0, 512, 4_000, 24_000]
        let encoded = UlawCodec.encode16kPcm(samples)
        XCTAssertEqual(encoded.count, samples.count)
        for i in 0..<samples.count {
            let dec = UlawCodec.ulawToLinear(encoded[i])
            if samples[i] > 0 { XCTAssertGreaterThan(dec, 0) }
            if samples[i] < 0 { XCTAssertLessThan(dec, 0) }
            XCTAssertLessThan(abs(Int32(samples[i]) - Int32(dec)), 1_000)
        }

        let tone = Data(repeating: UlawCodec.linearToUlaw(4_000), count: 320)
        let upsampled = UlawCodec.decode16kTo48kFloat(tone)
        XCTAssertEqual(upsampled.count, 960)
        XCTAssertTrue(upsampled.allSatisfy { $0 > 0.05 && $0 < 0.25 })
    }

    func testJitterMixerPrebuffersMixesAndSoftClips() {
        let mixer = JitterMixer(maxBufferedFrames: 8, targetMs: 40, frameMs: 20)
        let frameA = [Float](repeating: 0.8, count: 960)
        let frameB = [Float](repeating: 0.8, count: 960)

        var out = [Float](repeating: 0, count: 960)
        mixer.enqueue(peerId: "peerA", pcm48k: frameA)
        out.withUnsafeMutableBufferPointer { mixer.renderFloat($0.baseAddress!, count: 960) }
        XCTAssertEqual(out[0], 0)

        mixer.enqueue(peerId: "peerA", pcm48k: frameA)
        mixer.enqueue(peerId: "peerB", pcm48k: frameB)
        mixer.enqueue(peerId: "peerB", pcm48k: frameB)
        out.withUnsafeMutableBufferPointer { mixer.renderFloat($0.baseAddress!, count: 960) }
        XCTAssertEqual(out[100], tanhf(1.6), accuracy: 1e-4)

        mixer.setPeerGain(peerId: "peerA", gain: 1.0, muted: true)
        mixer.removePeer("peerB")
        out.withUnsafeMutableBufferPointer { mixer.renderFloat($0.baseAddress!, count: 960) }
        XCTAssertEqual(out[100], 0)
    }

    func testAddressClassifierHandlesShortLinksInvitesAndCallCards() {
        let secret43 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef0123456789-"
        let pin43 = "0123456789_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef"
        let shortUrl = "https://mymesh.dev/#call=\(secret43).\(pin43)"
        let chatShort = "Join now: (\(shortUrl))!"

        XCTAssertTrue(VoiceAddressClassifier.isShortCallLink(shortUrl))
        XCTAssertTrue(VoiceAddressClassifier.isRoomInvite(chatShort))
        XCTAssertFalse(VoiceAddressClassifier.isCallAddress(shortUrl))
        XCTAssertEqual(VoiceAddressClassifier.extractNormalizedToken(chatShort), shortUrl)
        XCTAssertEqual(VoiceAddressClassifier.extractRoomName(shortUrl), "Pinned Call")

        let bare = "\(secret43).\(pin43)"
        XCTAssertTrue(VoiceAddressClassifier.isShortCallLink(bare))
        XCTAssertTrue(VoiceAddressClassifier.isRoomInvite(bare))

        let card = "ncmesh-call:?v=1&n=Alice+Phone&a=priv_xyz&r=wss%3A%2F%2Fmesh.normacore.dev"
        XCTAssertTrue(VoiceAddressClassifier.isCallAddress(card))
        XCTAssertFalse(VoiceAddressClassifier.isRoomInvite(card))
        XCTAssertEqual(VoiceAddressClassifier.extractDisplayName(card), "Alice Phone")

        let invite = "ncmesh-voice:?v=2&n=Standup&h=priv_xyz&t=1234567890123456&r=wss%3A%2F%2Fmesh.normacore.dev"
        XCTAssertTrue(VoiceAddressClassifier.isRoomInvite(invite))
        XCTAssertEqual(VoiceAddressClassifier.extractRoomName(invite), "Standup")
    }

    func testKeychainSeedCustodyAndLiveRustVoiceFfiLifecycle() throws {
        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("ncmesh-ios-voice-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let backend = MockVoiceKeychainBackend()
        let seedStore = VoiceKeychainSeedStore(settings: .standard, backend: backend)
        let prep = seedStore.prepareRuntimeSeedDir(stateDir: tmp)
        XCTAssertTrue(prep.posture.isKeychainProtected)

        let bridge = try VoiceFfiBridge(
            stateDir: tmp.path,
            seedDir: prep.seedDir.path,
            displayName: "iOS Test",
            listenAddr: "127.0.0.1:0",
            relaysCsv: "webrtc://127.0.0.1:4444",
            useDefaultRelays: false
        )
        defer {
            bridge.close()
            seedStore.wipeRuntimeSeed(seedDir: prep.seedDir, managedTransientDir: prep.managedTransientDir)
        }

        try bridge.start()
        let sealed = seedStore.sealFromRuntime(seedDir: prep.seedDir)
        XCTAssertTrue(sealed.isKeychainProtected)
        XCTAssertEqual(backend.readStored()?.count, 32)

        let invite = try bridge.createRoom(name: "iOS Room")
        XCTAssertTrue(invite.hasPrefix("ncmesh-voice:?"))

        let snapOpen = bridge.statusSnapshot()
        XCTAssertTrue(snapOpen.running)
        XCTAssertTrue(snapOpen.isHost)
        XCTAssertFalse(snapOpen.locked)
        XCTAssertTrue(snapOpen.shortCallUrl.hasPrefix("https://mymesh.dev/#call="))

        // Lock room -> disables short link
        try bridge.setRoomLocked(true)
        let snapLocked = bridge.statusSnapshot()
        XCTAssertTrue(snapLocked.locked)
        XCTAssertTrue(snapLocked.shortCallUrl.isEmpty)

        // Unlock -> mints a brand-new short link
        try bridge.setRoomLocked(false)
        let snapUnlocked = bridge.statusSnapshot()
        XCTAssertFalse(snapUnlocked.locked)
        XCTAssertTrue(snapUnlocked.shortCallUrl.hasPrefix("https://mymesh.dev/#call="))
        XCTAssertNotEqual(snapUnlocked.shortCallUrl, snapOpen.shortCallUrl)

        bridge.leaveCall()
        XCTAssertEqual(bridge.statusSnapshot().state, "ready")
    }
}
