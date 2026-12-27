import CNcmeshVpn
import Darwin
import Foundation
import os

// MARK: - Hardware Key Models & Errors

public enum HardwareKeyMode: String, Codable, Equatable, Sendable, CaseIterable {
    case fido2HmacSecret = "fido2_hmac_secret"
    case chalRespHmacSha1 = "chalresp_hmac_sha1"

    public var displayName: String {
        switch self {
        case .fido2HmacSecret: return "FIDO2 hmac-secret"
        case .chalRespHmacSha1: return "OTP Challenge-Response"
        }
    }
}

public struct AttachedHardwareKey: Equatable, Sendable, Identifiable {
    public let vendorId: String
    public let productId: String
    public let serial: String?
    public let product: String?
    public let locationId: UInt32?
    public let supportsFido2: Bool
    public let supportsChalResp: Bool

    public var id: String {
        if let locationId {
            return "\(vendorId):\(productId):loc-\(locationId)"
        }
        return "\(vendorId):\(productId):\(serial ?? "usb")"
    }

    public var displayName: String {
        if let product, !product.isEmpty {
            return product
        }
        return "USB Key \(vendorId):\(productId)"
    }

    public init(
        vendorId: String,
        productId: String,
        serial: String? = nil,
        product: String? = nil,
        locationId: UInt32? = nil,
        supportsFido2: Bool = true,
        supportsChalResp: Bool = false
    ) {
        self.vendorId = vendorId.lowercased()
        self.productId = productId.lowercased()
        self.serial = serial
        self.product = product
        self.locationId = locationId
        self.supportsFido2 = supportsFido2
        self.supportsChalResp = supportsChalResp
    }

    public func matchesRemoval(_ other: AttachedHardwareKey) -> Bool {
        if let a = locationId, let b = other.locationId {
            return a == b
        }
        if let a = serial, let b = other.serial, !a.isEmpty, !b.isEmpty {
            return a == b
        }
        return vendorId.caseInsensitiveCompare(other.vendorId) == .orderedSame
            && productId.caseInsensitiveCompare(other.productId) == .orderedSame
    }
}

public struct HardwareKeySlotInfo: Equatable, Sendable, Identifiable {
    public let id: String
    public let label: String
    public let mode: HardwareKeyMode
    public let vendorId: String?
    public let productId: String?
    public let serial: String?
    public let product: String?
    public let rpId: String?
    public let credIdB64: String?
    public let pinRequired: Bool
    public let chalRespSlot: UInt8?
    public let challengeHex: String
    public let attached: Bool

    public var modeDetailLabel: String {
        switch mode {
        case .fido2HmacSecret:
            return pinRequired ? "FIDO2 hmac-secret (PIN)" : "FIDO2 hmac-secret"
        case .chalRespHmacSha1:
            return "OTP ChalResp Slot \(chalRespSlot ?? 2)"
        }
    }

    public var deviceDisplayName: String {
        if let product, !product.isEmpty {
            return product
        }
        if let vendorId, let productId {
            return "\(vendorId):\(productId)"
        }
        return mode.displayName
    }

    public init(
        id: String,
        label: String,
        mode: HardwareKeyMode,
        vendorId: String? = nil,
        productId: String? = nil,
        serial: String? = nil,
        product: String? = nil,
        rpId: String? = nil,
        credIdB64: String? = nil,
        pinRequired: Bool = false,
        chalRespSlot: UInt8? = nil,
        challengeHex: String,
        attached: Bool
    ) {
        self.id = id
        self.label = label
        self.mode = mode
        self.vendorId = vendorId
        self.productId = productId
        self.serial = serial
        self.product = product
        self.rpId = rpId
        self.credIdB64 = credIdB64
        self.pinRequired = pinRequired
        self.chalRespSlot = chalRespSlot
        self.challengeHex = challengeHex
        self.attached = attached
    }

    public func matchesAttached(_ key: AttachedHardwareKey) -> Bool {
        if let s = serial, !s.isEmpty, let ks = key.serial, !ks.isEmpty {
            return s == ks
        }
        if let v = vendorId, let p = productId {
            return v.caseInsensitiveCompare(key.vendorId) == .orderedSame
                && p.caseInsensitiveCompare(key.productId) == .orderedSame
        }
        return mode == .fido2HmacSecret ? key.supportsFido2 : key.supportsChalResp
    }
}

public struct HardwareKeyStatus: Equatable, Sendable {
    public let hasEnvelope: Bool
    public let hasPlaintextSeed: Bool
    public let nodeId: String?
    public let slots: [HardwareKeySlotInfo]
    public let attachedKeys: [AttachedHardwareKey]

    public static let empty = HardwareKeyStatus(
        hasEnvelope: false,
        hasPlaintextSeed: false,
        nodeId: nil,
        slots: [],
        attachedKeys: []
    )

    public init(
        hasEnvelope: Bool,
        hasPlaintextSeed: Bool,
        nodeId: String?,
        slots: [HardwareKeySlotInfo],
        attachedKeys: [AttachedHardwareKey]
    ) {
        self.hasEnvelope = hasEnvelope
        self.hasPlaintextSeed = hasPlaintextSeed
        self.nodeId = nodeId
        self.slots = slots
        self.attachedKeys = attachedKeys
    }
}

public enum HardwareKeyError: Error, LocalizedError, Equatable, Sendable {
    case noDeviceAttached(String)
    case unsupportedDevice(String)
    case hidAccessFailed(String)
    case pinRequired(String)
    case pinInvalid(String)
    case pinBlocked(String)
    case operationDenied(String)
    case credentialNotFound(String)
    case protocolError(String)
    case envelopeError(String)

    public var errorDescription: String? {
        switch self {
        case let .noDeviceAttached(msg),
             let .unsupportedDevice(msg),
             let .hidAccessFailed(msg),
             let .pinRequired(msg),
             let .pinInvalid(msg),
             let .pinBlocked(msg),
             let .operationDenied(msg),
             let .credentialNotFound(msg),
             let .protocolError(msg),
             let .envelopeError(msg):
            return msg
        }
    }

    public var needsPinPrompt: Bool {
        if case .pinRequired = self { return true }
        if case .pinInvalid = self { return true }
        return false
    }
}

// MARK: - Memory-Safe Seed Box & Transient Session Directory

/// Holds a 32-byte unwrapped `.crypto_seed` in memory and wipes it via `ncmesh_vpn_wipe_bytes` on drop.
public final class ZeroizedSeedBox: @unchecked Sendable {
    private let lock: OSAllocatedUnfairLock<Data>

    public init(seed: Data) {
        self.lock = OSAllocatedUnfairLock(initialState: seed)
    }

    deinit {
        wipeNow()
    }

    public func copyBytes() -> Data {
        lock.withLock { Data($0) }
    }

    public func wipeNow() {
        lock.withLock { data in
            wipeMutableData(&data)
            data = Data()
        }
    }
}

/// Manages a `0700` per-session temporary directory holding transient `0600` `.crypto_seed`
/// while a hardware key is attached, securely overwriting and deleting it on `cleanup()` / `deinit`.
public final class TransientHwkeySeedDir: @unchecked Sendable {
    public let directoryURL: URL
    private let seedURL: URL
    private let cleanedLock = OSAllocatedUnfairLock<Bool>(initialState: false)

    public init(seedBytes: Data, settings: NcmeshSettings = .standard) throws {
        guard seedBytes.count == settings.identitySecurity.seedByteLength else {
            throw HardwareKeyError.envelopeError("Unwrapped seed must be exactly 32 bytes.")
        }
        let fm = FileManager.default
        let baseTmp = fm.temporaryDirectory
        let dirName = "\(settings.hardwareKey.sessionSeedDirPrefix)\(UUID().uuidString.lowercased())"
        let dir = baseTmp.appendingPathComponent(dirName, isDirectory: true)
        try fm.createDirectory(at: dir, withIntermediateDirectories: true)
        try? fm.setAttributes(
            [.posixPermissions: settings.bundle.seedDirectoryPosixPermissions],
            ofItemAtPath: dir.path
        )
        KeychainSeedStore.excludeDirectoryFromBackup(dir)

        let seedFile = dir.appendingPathComponent(settings.identitySecurity.seedFilename, isDirectory: false)
        do {
            try seedBytes.write(to: seedFile, options: [])
            try fm.setAttributes(
                [.posixPermissions: settings.identitySecurity.seedFilePosixPermissions],
                ofItemAtPath: seedFile.path
            )
        } catch {
            try? fm.removeItem(at: dir)
            throw HardwareKeyError.envelopeError("Failed to materialize transient session seed: \(error.localizedDescription)")
        }

        self.directoryURL = dir
        self.seedURL = seedFile
    }

    deinit {
        cleanup()
    }

    /// Overwrites `.crypto_seed` with zeros, `fsync`s, unlinks, and removes the temporary directory.
    public func cleanup() {
        let shouldClean = cleanedLock.withLock { done -> Bool in
            if done { return false }
            done = true
            return true
        }
        guard shouldClean else { return }

        let fd = open(seedURL.path, O_WRONLY | O_NOFOLLOW)
        if fd >= 0 {
            var zeros = [UInt8](repeating: 0, count: 64)
            _ = lseek(fd, 0, SEEK_SET)
            _ = write(fd, &zeros, zeros.count)
            _ = fsync(fd)
            close(fd)
        }
        _ = unlink(seedURL.path)
        try? FileManager.default.removeItem(at: directoryURL)
    }
}

// MARK: - Pluggable Hardware Key Driver (Live IOKit + Mockable for Tests)

public protocol HardwareKeyDriver: Sendable {
    func enumerateAttached(settings: NcmeshSettings) -> [AttachedHardwareKey]
    func fido2Enroll(
        rpId: String,
        userName: String,
        pin: String?,
        target: AttachedHardwareKey?,
        settings: NcmeshSettings,
        onStatus: (@Sendable (String) -> Void)?
    ) throws -> (credIdB64: String, device: AttachedHardwareKey)
    func fido2AssertHmacSecret(
        rpId: String,
        credIdB64: String,
        salt: Data,
        pin: String?,
        target: AttachedHardwareKey?,
        settings: NcmeshSettings,
        onStatus: (@Sendable (String) -> Void)?
    ) throws -> (secret: Data, device: AttachedHardwareKey)
    func chalResp(
        slot: UInt8,
        challenge: Data,
        settings: NcmeshSettings
    ) throws -> (secret: Data, device: AttachedHardwareKey)
}

public struct LiveMacHardwareKeyDriver: HardwareKeyDriver, Sendable {
    public init() {}

    public func enumerateAttached(settings: NcmeshSettings) -> [AttachedHardwareKey] {
        MacHidHardwareKeyMonitor.enumerateAttachedKeys(settings: settings)
    }

    public func fido2Enroll(
        rpId: String,
        userName: String,
        pin: String?,
        target: AttachedHardwareKey?,
        settings: NcmeshSettings,
        onStatus: (@Sendable (String) -> Void)?
    ) throws -> (credIdB64: String, device: AttachedHardwareKey) {
        try MacFido2HidClient.enrollHmacSecret(
            rpId: rpId,
            userName: userName,
            pin: pin,
            target: target,
            settings: settings,
            onStatus: onStatus
        )
    }

    public func fido2AssertHmacSecret(
        rpId: String,
        credIdB64: String,
        salt: Data,
        pin: String?,
        target: AttachedHardwareKey?,
        settings: NcmeshSettings,
        onStatus: (@Sendable (String) -> Void)?
    ) throws -> (secret: Data, device: AttachedHardwareKey) {
        try MacFido2HidClient.assertHmacSecret(
            rpId: rpId,
            credIdB64: credIdB64,
            salt: salt,
            pin: pin,
            target: target,
            settings: settings,
            onStatus: onStatus
        )
    }

    public func chalResp(
        slot: UInt8,
        challenge: Data,
        settings: NcmeshSettings
    ) throws -> (secret: Data, device: AttachedHardwareKey) {
        try MacChalRespClient.challengeResponse(slot: slot, challenge: challenge, settings: settings)
    }
}

// MARK: - Unlocked Session Result

public struct UnlockedMacHardwareKeySession: Sendable {
    public let seedBox: ZeroizedSeedBox
    public let slot: HardwareKeySlotInfo
    public let device: AttachedHardwareKey
    public let nodeId: String
}

// MARK: - High-Level Hardware Key Custody Coordinator (Rust FFI + Mac Driver)

public final class HardwareKeyCustody: Sendable {
    private let settings: NcmeshSettings
    private let driver: any HardwareKeyDriver

    public init(
        settings: NcmeshSettings = .standard,
        driver: any HardwareKeyDriver = LiveMacHardwareKeyDriver()
    ) {
        self.settings = settings
        self.driver = driver
    }

    public func enumerateAttachedKeys() -> [AttachedHardwareKey] {
        driver.enumerateAttached(settings: settings)
    }

    public func hasEnvelope(stateDir: URL, seedDir: URL? = nil) -> Bool {
        let dir = seedDir ?? stateDir
        let envPath = dir.appendingPathComponent(settings.hardwareKeyEnvelopeFilename())
        return FileManager.default.fileExists(atPath: envPath.path)
    }

    public func inspect(stateDir: URL, seedDir: URL? = nil) throws -> HardwareKeyStatus {
        let attached = driver.enumerateAttached(settings: settings)
        let rawJson = callOptionalDirFfi(stateDir: stateDir, seedDir: seedDir) { stPtr, sdPtr in
            ncmesh_vpn_hwkey_inspect_json(stPtr, sdPtr)
        }
        return try decodeInspectResponse(rawJson, attached: attached)
    }

    public func enroll(
        stateDir: URL,
        seedDir: URL? = nil,
        mode: HardwareKeyMode,
        label: String,
        chalRespSlot: UInt8 = 2,
        pin: String? = nil,
        pinRequired: Bool = false,
        targetDevice: AttachedHardwareKey? = nil,
        generateIfMissing: Bool = true,
        keepPlaintext: Bool = false,
        onStatus: (@Sendable (String) -> Void)? = nil
    ) throws -> HardwareKeyStatus {
        let challengeHex = try generateChallengeHex()
        guard let challengeData = decodeHexData(challengeHex), challengeData.count == 32 else {
            throw HardwareKeyError.envelopeError("Failed to generate 32-byte challenge.")
        }

        let metaJson: String
        var rawSecret: Data
        switch mode {
        case .fido2HmacSecret:
            let rpId = settings.hardwareKey.fido2RpId
            let enrolled = try driver.fido2Enroll(
                rpId: rpId,
                userName: settings.hardwareKey.fido2UserName,
                pin: pin,
                target: targetDevice,
                settings: settings,
                onStatus: onStatus
            )
            let asserted = try driver.fido2AssertHmacSecret(
                rpId: rpId,
                credIdB64: enrolled.credIdB64,
                salt: challengeData,
                pin: pin,
                target: enrolled.device,
                settings: settings,
                onStatus: onStatus
            )
            rawSecret = asserted.secret
            metaJson = try encodeSlotMetaJson(
                label: label,
                mode: mode,
                device: asserted.device,
                rpId: rpId,
                credIdB64: enrolled.credIdB64,
                pinRequired: pinRequired || (pin?.isEmpty == false),
                chalRespSlot: nil,
                challengeHex: challengeHex
            )
        case .chalRespHmacSha1:
            onStatus?("Touch your YubiKey (Slot \(chalRespSlot)) to enroll…")
            let resp = try driver.chalResp(slot: chalRespSlot, challenge: challengeData, settings: settings)
            rawSecret = resp.secret
            metaJson = try encodeSlotMetaJson(
                label: label,
                mode: mode,
                device: resp.device,
                rpId: nil,
                credIdB64: nil,
                pinRequired: false,
                chalRespSlot: chalRespSlot,
                challengeHex: challengeHex
            )
        }
        defer { wipeMutableData(&rawSecret) }

        let responseJson: String = stateDir.path.withCString { stPtr in
            withOptionalCString(seedDir?.path) { sdPtr in
                metaJson.withCString { metaPtr in
                    rawSecret.withUnsafeBytes { secBuf in
                        let ptr = secBuf.baseAddress?.assumingMemoryBound(to: UInt8.self)
                        return takeRustString(ncmesh_vpn_hwkey_enroll_json(
                            stPtr,
                            sdPtr,
                            metaPtr,
                            ptr,
                            rawSecret.count,
                            generateIfMissing,
                            keepPlaintext
                        ))
                    }
                }
            }
        }
        return try decodeInspectResponse(responseJson, attached: driver.enumerateAttached(settings: settings))
    }

    public func addBackupSlot(
        stateDir: URL,
        seedDir: URL? = nil,
        unlockPin: String? = nil,
        newMode: HardwareKeyMode,
        newLabel: String,
        newChalRespSlot: UInt8 = 2,
        newPin: String? = nil,
        newPinRequired: Bool = false,
        targetNewDevice: AttachedHardwareKey? = nil,
        onStatus: (@Sendable (String) -> Void)? = nil
    ) throws -> HardwareKeyStatus {
        let status = try inspect(stateDir: stateDir, seedDir: seedDir)
        guard status.hasEnvelope, !status.slots.isEmpty else {
            throw HardwareKeyError.envelopeError("No hardware key envelope exists yet; enroll a primary key first.")
        }

        // Step 1: Authenticate with an already-enrolled attached key.
        let unlocked = try deriveSecretForAnyAttachedSlot(
            status: status,
            pin: unlockPin,
            onStatus: onStatus
        )
        let unlockSlot = unlocked.slot
        var unlockSecret = unlocked.secret
        defer { wipeMutableData(&unlockSecret) }

        // Step 2: Enroll the backup key.
        let newChallengeHex = try generateChallengeHex()
        guard let newChallengeData = decodeHexData(newChallengeHex), newChallengeData.count == 32 else {
            throw HardwareKeyError.envelopeError("Failed to generate backup challenge.")
        }
        let newMetaJson: String
        var newSecret: Data
        switch newMode {
        case .fido2HmacSecret:
            let rpId = settings.hardwareKey.fido2RpId
            let enrolled = try driver.fido2Enroll(
                rpId: rpId,
                userName: settings.hardwareKey.fido2UserName,
                pin: newPin,
                target: targetNewDevice,
                settings: settings,
                onStatus: onStatus
            )
            let asserted = try driver.fido2AssertHmacSecret(
                rpId: rpId,
                credIdB64: enrolled.credIdB64,
                salt: newChallengeData,
                pin: newPin,
                target: enrolled.device,
                settings: settings,
                onStatus: onStatus
            )
            newSecret = asserted.secret
            newMetaJson = try encodeSlotMetaJson(
                label: newLabel,
                mode: newMode,
                device: asserted.device,
                rpId: rpId,
                credIdB64: enrolled.credIdB64,
                pinRequired: newPinRequired || (newPin?.isEmpty == false),
                chalRespSlot: nil,
                challengeHex: newChallengeHex
            )
        case .chalRespHmacSha1:
            onStatus?("Touch your backup YubiKey (Slot \(newChalRespSlot))…")
            let resp = try driver.chalResp(slot: newChalRespSlot, challenge: newChallengeData, settings: settings)
            newSecret = resp.secret
            newMetaJson = try encodeSlotMetaJson(
                label: newLabel,
                mode: newMode,
                device: resp.device,
                rpId: nil,
                credIdB64: nil,
                pinRequired: false,
                chalRespSlot: newChalRespSlot,
                challengeHex: newChallengeHex
            )
        }
        defer { wipeMutableData(&newSecret) }

        let responseJson: String = stateDir.path.withCString { stPtr in
            withOptionalCString(seedDir?.path) { sdPtr in
                unlockSlot.id.withCString { uSelPtr in
                    newMetaJson.withCString { nMetaPtr in
                        unlockSecret.withUnsafeBytes { uBuf in
                            newSecret.withUnsafeBytes { nBuf in
                                takeRustString(ncmesh_vpn_hwkey_add_slot_json(
                                    stPtr,
                                    sdPtr,
                                    uSelPtr,
                                    uBuf.baseAddress?.assumingMemoryBound(to: UInt8.self),
                                    unlockSecret.count,
                                    nMetaPtr,
                                    nBuf.baseAddress?.assumingMemoryBound(to: UInt8.self),
                                    newSecret.count
                                ))
                            }
                        }
                    }
                }
            }
        }
        return try decodeInspectResponse(responseJson, attached: driver.enumerateAttached(settings: settings))
    }

    public func verifyUnlock(
        stateDir: URL,
        seedDir: URL? = nil,
        pin: String? = nil,
        onStatus: (@Sendable (String) -> Void)? = nil
    ) throws -> (nodeId: String, slot: HardwareKeySlotInfo) {
        let status = try inspect(stateDir: stateDir, seedDir: seedDir)
        guard status.hasEnvelope, !status.slots.isEmpty else {
            throw HardwareKeyError.envelopeError("No hardware key envelope found.")
        }
        let derived = try deriveSecretForAnyAttachedSlot(
            status: status,
            pin: pin,
            onStatus: onStatus
        )
        let slot = derived.slot
        var secret = derived.secret
        defer { wipeMutableData(&secret) }

        let respJson: String = stateDir.path.withCString { stPtr in
            withOptionalCString(seedDir?.path) { sdPtr in
                slot.id.withCString { selPtr in
                    secret.withUnsafeBytes { buf in
                        takeRustString(ncmesh_vpn_hwkey_verify_json(
                            stPtr,
                            sdPtr,
                            selPtr,
                            buf.baseAddress?.assumingMemoryBound(to: UInt8.self),
                            secret.count
                        ))
                    }
                }
            }
        }
        let decoded = try decodeBasicAck(respJson)
        guard let nodeId = decoded.nodeId, !nodeId.isEmpty else {
            throw HardwareKeyError.envelopeError("Hardware key verification returned empty NodeId.")
        }
        return (nodeId, slot)
    }

    public func unlockSession(
        stateDir: URL,
        seedDir: URL? = nil,
        pin: String? = nil,
        onStatus: (@Sendable (String) -> Void)? = nil
    ) throws -> UnlockedMacHardwareKeySession {
        let status = try inspect(stateDir: stateDir, seedDir: seedDir)
        guard status.hasEnvelope, !status.slots.isEmpty, let nodeId = status.nodeId else {
            throw HardwareKeyError.envelopeError("No hardware key envelope found.")
        }
        if status.hasPlaintextSeed {
            throw HardwareKeyError.envelopeError(
                "Refusing hardware-key unlock while plaintext .crypto_seed coexists on disk."
            )
        }
        let derived = try deriveSecretForAnyAttachedSlot(
            status: status,
            pin: pin,
            onStatus: onStatus
        )
        let slot = derived.slot
        var secret = derived.secret
        let device = derived.device
        defer { wipeMutableData(&secret) }

        var rawSeed = Data(count: settings.identitySecurity.seedByteLength)
        let rc: Int32 = stateDir.path.withCString { stPtr in
            withOptionalCString(seedDir?.path) { sdPtr in
                slot.id.withCString { selPtr in
                    secret.withUnsafeBytes { secBuf in
                        rawSeed.withUnsafeMutableBytes { outBuf in
                            ncmesh_vpn_hwkey_unwrap_seed(
                                stPtr,
                                sdPtr,
                                selPtr,
                                secBuf.baseAddress?.assumingMemoryBound(to: UInt8.self),
                                secret.count,
                                outBuf.baseAddress?.assumingMemoryBound(to: UInt8.self)
                            )
                        }
                    }
                }
            }
        }
        guard rc == 0 else {
            wipeMutableData(&rawSeed)
            throw HardwareKeyError.envelopeError(
                "Failed to authenticate hardware key slot '\(slot.label)' (wrong key or tampered envelope)."
            )
        }
        return UnlockedMacHardwareKeySession(
            seedBox: ZeroizedSeedBox(seed: rawSeed),
            slot: slot,
            device: device,
            nodeId: nodeId
        )
    }

    public func removeSlot(
        stateDir: URL,
        seedDir: URL? = nil,
        selector: String
    ) throws -> HardwareKeyStatus {
        let respJson: String = stateDir.path.withCString { stPtr in
            withOptionalCString(seedDir?.path) { sdPtr in
                selector.withCString { selPtr in
                    takeRustString(ncmesh_vpn_hwkey_remove_slot_json(stPtr, sdPtr, selPtr))
                }
            }
        }
        return try decodeInspectResponse(respJson, attached: driver.enumerateAttached(settings: settings))
    }

    public func unseal(
        stateDir: URL,
        seedDir: URL? = nil,
        pin: String? = nil,
        keepSealed: Bool = false,
        onStatus: (@Sendable (String) -> Void)? = nil
    ) throws -> String {
        let status = try inspect(stateDir: stateDir, seedDir: seedDir)
        guard status.hasEnvelope, !status.slots.isEmpty else {
            throw HardwareKeyError.envelopeError("No hardware key envelope found.")
        }
        let derived = try deriveSecretForAnyAttachedSlot(
            status: status,
            pin: pin,
            onStatus: onStatus
        )
        let slot = derived.slot
        var secret = derived.secret
        defer { wipeMutableData(&secret) }

        let respJson: String = stateDir.path.withCString { stPtr in
            withOptionalCString(seedDir?.path) { sdPtr in
                slot.id.withCString { selPtr in
                    secret.withUnsafeBytes { buf in
                        takeRustString(ncmesh_vpn_hwkey_unseal_json(
                            stPtr,
                            sdPtr,
                            selPtr,
                            buf.baseAddress?.assumingMemoryBound(to: UInt8.self),
                            secret.count,
                            keepSealed
                        ))
                    }
                }
            }
        }
        let decoded = try decodeBasicAck(respJson)
        return decoded.nodeId ?? status.nodeId ?? ""
    }

    // MARK: - Slot Unlock Resolution

    private func deriveSecretForAnyAttachedSlot(
        status: HardwareKeyStatus,
        pin: String?,
        onStatus: (@Sendable (String) -> Void)?
    ) throws -> (slot: HardwareKeySlotInfo, secret: Data, device: AttachedHardwareKey) {
        let orderedSlots = status.slots.sorted { lhs, rhs in
            if lhs.attached != rhs.attached { return lhs.attached }
            return lhs.id < rhs.id
        }
        var lastError: HardwareKeyError = .noDeviceAttached(
            "No enrolled hardware security key is currently attached. Plug in an enrolled key and retry."
        )

        for slot in orderedSlots {
            guard let challengeData = decodeHexData(slot.challengeHex), challengeData.count == 32 else {
                continue
            }
            let matchingDevice = status.attachedKeys.first { slot.matchesAttached($0) }
            if !slot.attached && status.attachedKeys.isEmpty {
                continue
            }
            do {
                switch slot.mode {
                case .fido2HmacSecret:
                    guard let rpId = slot.rpId, let credIdB64 = slot.credIdB64 else { continue }
                    let asserted = try driver.fido2AssertHmacSecret(
                        rpId: rpId,
                        credIdB64: credIdB64,
                        salt: challengeData,
                        pin: pin,
                        target: matchingDevice,
                        settings: settings,
                        onStatus: onStatus
                    )
                    return (slot, asserted.secret, asserted.device)
                case .chalRespHmacSha1:
                    let otpSlot = slot.chalRespSlot ?? 2
                    onStatus?("Touch your YubiKey (Slot \(otpSlot)) to unlock…")
                    let resp = try driver.chalResp(slot: otpSlot, challenge: challengeData, settings: settings)
                    return (slot, resp.secret, resp.device)
                }
            } catch let err as HardwareKeyError {
                if err.needsPinPrompt || isFatalUserError(err) {
                    throw err
                }
                lastError = err
            } catch {
                lastError = .protocolError(error.localizedDescription)
            }
        }
        throw lastError
    }

    private func isFatalUserError(_ error: HardwareKeyError) -> Bool {
        switch error {
        case .pinRequired, .pinInvalid, .pinBlocked, .operationDenied:
            return true
        default:
            return false
        }
    }

    // MARK: - Rust FFI & JSON Plumbing

    private func generateChallengeHex() throws -> String {
        let hex = takeRustString(ncmesh_vpn_hwkey_generate_challenge_hex())
        guard hex.count == 64 else {
            throw HardwareKeyError.envelopeError("Rust CSPRNG failed to generate challenge.")
        }
        return hex
    }

    private func callOptionalDirFfi(
        stateDir: URL,
        seedDir: URL?,
        call: (UnsafePointer<CChar>, UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>?
    ) -> String {
        stateDir.path.withCString { stPtr in
            withOptionalCString(seedDir?.path) { sdPtr in
                takeRustString(call(stPtr, sdPtr))
            }
        }
    }

    private func withOptionalCString<R>(_ value: String?, _ body: (UnsafePointer<CChar>?) -> R) -> R {
        if let value {
            return value.withCString { body($0) }
        }
        return body(nil)
    }

    private func takeRustString(_ ptr: UnsafeMutablePointer<CChar>?) -> String {
        guard let ptr else { return "" }
        defer { ncmesh_vpn_free_string(ptr) }
        return String(cString: ptr)
    }

    private func encodeSlotMetaJson(
        label: String,
        mode: HardwareKeyMode,
        device: AttachedHardwareKey,
        rpId: String?,
        credIdB64: String?,
        pinRequired: Bool,
        chalRespSlot: UInt8?,
        challengeHex: String
    ) throws -> String {
        var obj: [String: Any] = [
            "label": label,
            "mode": mode.rawValue,
            "vendor_id": device.vendorId,
            "product_id": device.productId,
            "pin_required": pinRequired,
            "challenge_hex": challengeHex
        ]
        if let serial = device.serial, !serial.isEmpty {
            obj["serial"] = serial
        }
        if let product = device.product, !product.isEmpty {
            obj["product"] = product
        }
        if let rpId {
            obj["rp_id"] = rpId
        }
        if let credIdB64 {
            obj["cred_id_b64"] = credIdB64
        }
        if let chalRespSlot {
            obj["chalresp_slot"] = Int(chalRespSlot)
        }
        let data = try JSONSerialization.data(withJSONObject: obj, options: [])
        guard let str = String(data: data, encoding: .utf8) else {
            throw HardwareKeyError.envelopeError("Failed to encode hardware key metadata JSON.")
        }
        return str
    }

    private struct FfiInspectPayload: Decodable {
        let ok: Bool
        let hasEnvelope: Bool?
        let hasPlaintextSeed: Bool?
        let nodeId: String?
        let slots: [FfiSlotPayload]?
        let error: String?

        private enum CodingKeys: String, CodingKey {
            case ok
            case hasEnvelope = "has_envelope"
            case hasPlaintextSeed = "has_plaintext_seed"
            case nodeId = "node_id"
            case slots
            case error
        }
    }

    private struct FfiSlotPayload: Decodable {
        let id: String
        let label: String
        let mode: String
        let vendorId: String?
        let productId: String?
        let serial: String?
        let product: String?
        let rpId: String?
        let credIdB64: String?
        let pinRequired: Bool?
        let chalRespSlot: UInt8?
        let challengeHex: String

        private enum CodingKeys: String, CodingKey {
            case id, label, mode, serial, product
            case vendorId = "vendor_id"
            case productId = "product_id"
            case rpId = "rp_id"
            case credIdB64 = "cred_id_b64"
            case pinRequired = "pin_required"
            case chalRespSlot = "chalresp_slot"
            case challengeHex = "challenge_hex"
        }
    }

    private struct FfiBasicAck: Decodable {
        let ok: Bool
        let nodeId: String?
        let slotId: String?
        let error: String?

        private enum CodingKeys: String, CodingKey {
            case ok
            case nodeId = "node_id"
            case slotId = "slot_id"
            case error
        }
    }

    private func decodeInspectResponse(
        _ rawJson: String,
        attached: [AttachedHardwareKey]
    ) throws -> HardwareKeyStatus {
        guard let data = rawJson.data(using: .utf8) else {
            throw HardwareKeyError.envelopeError("Empty response from ncmesh-vpn-core hwkey FFI.")
        }
        let decoded = try JSONDecoder().decode(FfiInspectPayload.self, from: data)
        guard decoded.ok else {
            throw HardwareKeyError.envelopeError(decoded.error ?? "Hardware key operation failed.")
        }
        let slots: [HardwareKeySlotInfo] = (decoded.slots ?? []).compactMap { s in
            guard let mode = HardwareKeyMode(rawValue: s.mode) else { return nil }
            let probe = HardwareKeySlotInfo(
                id: s.id,
                label: s.label,
                mode: mode,
                vendorId: s.vendorId,
                productId: s.productId,
                serial: s.serial,
                product: s.product,
                rpId: s.rpId,
                credIdB64: s.credIdB64,
                pinRequired: s.pinRequired ?? false,
                chalRespSlot: s.chalRespSlot,
                challengeHex: s.challengeHex,
                attached: false
            )
            let isAttached = attached.contains { probe.matchesAttached($0) }
            return HardwareKeySlotInfo(
                id: s.id,
                label: s.label,
                mode: mode,
                vendorId: s.vendorId,
                productId: s.productId,
                serial: s.serial,
                product: s.product,
                rpId: s.rpId,
                credIdB64: s.credIdB64,
                pinRequired: s.pinRequired ?? false,
                chalRespSlot: s.chalRespSlot,
                challengeHex: s.challengeHex,
                attached: isAttached
            )
        }
        return HardwareKeyStatus(
            hasEnvelope: decoded.hasEnvelope ?? false,
            hasPlaintextSeed: decoded.hasPlaintextSeed ?? false,
            nodeId: decoded.nodeId,
            slots: slots,
            attachedKeys: attached
        )
    }

    private func decodeBasicAck(_ rawJson: String) throws -> FfiBasicAck {
        guard let data = rawJson.data(using: .utf8) else {
            throw HardwareKeyError.envelopeError("Empty response from ncmesh-vpn-core hwkey FFI.")
        }
        let decoded = try JSONDecoder().decode(FfiBasicAck.self, from: data)
        guard decoded.ok else {
            throw HardwareKeyError.envelopeError(decoded.error ?? "Hardware key operation failed.")
        }
        return decoded
    }
}
