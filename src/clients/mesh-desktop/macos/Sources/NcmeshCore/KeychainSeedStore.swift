import Foundation
import LocalAuthentication
import Security

// MARK: - Keychain Backend Abstraction

public enum KeychainReadOutcome: Equatable, Sendable {
    case found(Data)
    case notFound
    case unavailable(OSStatus)
}

public enum KeychainWriteOutcome: Equatable, Sendable {
    case saved
    case unavailable(OSStatus)
}

public protocol KeychainSeedBackend: Sendable {
    func readSeed(service: String, account: String) -> KeychainReadOutcome
    func writeSeed(_ seed: Data, service: String, account: String) -> KeychainWriteOutcome
    @discardableResult
    func deleteSeed(service: String, account: String) -> Bool
}

/// Live macOS Keychain backend using `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`
/// and `kSecAttrSynchronizable = false` so the 32-byte `.crypto_seed` never leaves the device
/// via iCloud Keychain.
public struct SecurityKeychainBackend: KeychainSeedBackend, Sendable {
    public init() {}

    public func readSeed(service: String, account: String) -> KeychainReadOutcome {
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: account,
            kSecAttrSynchronizable: kCFBooleanFalse as Any,
            kSecReturnData: kCFBooleanTrue as Any,
            kSecMatchLimit: kSecMatchLimitOne
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess:
            if let data = result as? Data {
                return .found(data)
            }
            return .notFound
        case errSecItemNotFound:
            return .notFound
        default:
            return .unavailable(status)
        }
    }

    public func writeSeed(_ seed: Data, service: String, account: String) -> KeychainWriteOutcome {
        let lookup: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: account,
            kSecAttrSynchronizable: kCFBooleanFalse as Any
        ]
        let attributes: [CFString: Any] = [
            kSecValueData: seed,
            kSecAttrAccessible: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]

        let updateStatus = SecItemUpdate(lookup as CFDictionary, attributes as CFDictionary)
        if updateStatus == errSecSuccess {
            return .saved
        }
        if updateStatus != errSecItemNotFound {
            return .unavailable(updateStatus)
        }

        var addQuery = lookup
        addQuery[kSecValueData] = seed
        addQuery[kSecAttrAccessible] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
        if addStatus == errSecSuccess {
            return .saved
        }
        return .unavailable(addStatus)
    }

    @discardableResult
    public func deleteSeed(service: String, account: String) -> Bool {
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: account,
            kSecAttrSynchronizable: kCFBooleanFalse as Any
        ]
        let status = SecItemDelete(query as CFDictionary)
        return status == errSecSuccess || status == errSecItemNotFound
    }
}

// MARK: - Keychain Seed Store

public enum KeychainSeedPosture: Equatable, Sendable {
    case protectedInKeychain
    case diskOnlyFallback(reason: String)

    public var isKeychainProtected: Bool {
        if case .protectedInKeychain = self { return true }
        return false
    }

    public func displayLabel(fallbackLabel: String) -> String {
        switch self {
        case .protectedInKeychain:
            return "Keychain (ThisDeviceOnly)"
        case .diskOnlyFallback:
            return fallbackLabel
        }
    }
}

/// Single-master-key macOS Keychain store (`ThisDeviceOnly`, non-synchronizable).
///
/// **Single-Master-Key Invariant:**
/// - macOS Keychain stores **ONLY ONE item** — the local 32-byte master seed
///   (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, `kSecAttrSynchronizable = false`).
/// - Seamlessly recognizes and reuses the existing `"root-crypto-seed"` Keychain account
///   (`settings.masterKeychainAccountName()`) so installed `ncmesh.app` users keep their exact
///   `NodeId` with zero migration pain.
/// - Derived child local identities (`HMAC-SHA-384`) and wrapped external `.ncmesh-id` backups
///   derive/unwrap from this single master seed and **NEVER** create per-identity Keychain entries.
/// - Excludes state/seed directories from Time Machine backups.
public final class KeychainSeedStore: Sendable {
    private let settings: NcmeshSettings
    private let backend: any KeychainSeedBackend

    public init(
        settings: NcmeshSettings = .standard,
        backend: any KeychainSeedBackend = SecurityKeychainBackend()
    ) {
        self.settings = settings
        self.backend = backend
    }

    /// Canonical Keychain service for the single local master seed.
    public var masterServiceName: String {
        settings.masterKeychainServiceName()
    }

    /// Canonical Keychain account for the single local master seed (defaults to `"root-crypto-seed"`).
    public var masterAccountName: String {
        settings.masterKeychainAccountName()
    }

    /// Marks `url` as excluded from Time Machine / iCloud device backups (`isExcludedFromBackup = true`).
    public static func excludeDirectoryFromBackup(_ url: URL) {
        var mutableURL = url
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? mutableURL.setResourceValues(values)
    }

    /// Creates a child local identity directory with `0700` permissions and Time Machine exclusion.
    ///
    /// **Single-master-key invariant:** Child local identities derive from or are wrapped under
    /// the single local master seed — preparing a child identity directory NEVER reads or writes
    /// a per-identity Keychain item.
    public func prepareChildIdentityDirectory(_ directory: URL) throws {
        let fm = FileManager.default
        try fm.createDirectory(at: directory, withIntermediateDirectories: true)
        try? fm.setAttributes(
            [.posixPermissions: settings.bundle.seedDirectoryPosixPermissions],
            ofItemAtPath: directory.path
        )
        Self.excludeDirectoryFromBackup(directory)
    }

    /// Reads the single local master seed from macOS Keychain (`ThisDeviceOnly`, non-synchronizable).
    ///
    /// **Single-master-key-only:** Always accesses ONLY the single canonical master account
    /// (`masterAccountName`, defaulting to `"root-crypto-seed"` for seamless backward compatibility
    /// with existing `ncmesh.app` installations). Never accesses or creates per-identity entries.
    public func readMasterSeed() -> KeychainReadOutcome {
        backend.readSeed(service: masterServiceName, account: masterAccountName)
    }

    /// Synchronizes ONLY the single local master `<seedDir>/.crypto_seed` with the single macOS
    /// Keychain entry (`masterAccountName`, reusing `"root-crypto-seed"` seamlessly).
    ///
    /// **Single-master-key-only:**
    /// - NEVER creates per-identity Keychain entries for derived or imported child identities.
    /// - If Keychain holds a valid 32-byte master seed and disk does not, hydrates `0600`
    ///   `.crypto_seed` before `ncmesh-vpn-core` opens `DurableStore`.
    /// - If disk holds a valid 32-byte master seed and Keychain does not, seals it into Keychain
    ///   (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, non-synchronizable).
    /// - Only returns `.protectedInKeychain` when Keychain storage is actually verified.
    public func syncMasterSeed(stateDir: URL, seedDir: URL? = nil) -> KeychainSeedPosture {
        let effectiveSeedDir = seedDir ?? stateDir
        Self.excludeDirectoryFromBackup(stateDir)
        Self.excludeDirectoryFromBackup(effectiveSeedDir)

        let sec = settings.identitySecurity
        let diskSeed = readRegularSeed(in: effectiveSeedDir)
        let kcOutcome = readMasterSeed()

        switch kcOutcome {
        case let .found(kcSeed) where kcSeed.count == sec.seedByteLength:
            if diskSeed == nil {
                do {
                    try writeSeedAtomically(kcSeed, to: effectiveSeedDir)
                    return .protectedInKeychain
                } catch {
                    return .diskOnlyFallback(reason: "Failed to hydrate .crypto_seed from Keychain")
                }
            }
            if diskSeed == kcSeed {
                return .protectedInKeychain
            }
            // Disk holds a newer or explicitly replaced master seed — sync Keychain to match disk.
            return persistMasterSeedToKeychain(diskSeed!)

        case .found:
            // Unexpected length in Keychain — replace if disk has a valid master seed.
            if let diskSeed {
                return persistMasterSeedToKeychain(diskSeed)
            }
            return .diskOnlyFallback(reason: "Keychain seed length mismatch")

        case .notFound:
            if let diskSeed {
                return persistMasterSeedToKeychain(diskSeed)
            }
            return .diskOnlyFallback(reason: "Identity seed not generated yet")

        case let .unavailable(status):
            return .diskOnlyFallback(reason: "Keychain unavailable (OSStatus \(status))")
        }
    }

    /// Backward-compatible alias for `syncMasterSeed(stateDir:seedDir:)`.
    public func syncSeed(stateDir: URL, seedDir: URL? = nil) -> KeychainSeedPosture {
        syncMasterSeed(stateDir: stateDir, seedDir: seedDir)
    }

    /// Saves the single local master `<seedDir>/.crypto_seed` directly into the single master
    /// Keychain entry (`masterAccountName`) after explicit user import or initial generation.
    ///
    /// **Single-master-key-only:** Never writes a second account key.
    public func saveMasterSeedToKeychain(stateDir: URL, seedDir: URL? = nil) -> KeychainSeedPosture {
        let effectiveSeedDir = seedDir ?? stateDir
        Self.excludeDirectoryFromBackup(stateDir)
        Self.excludeDirectoryFromBackup(effectiveSeedDir)

        guard let diskSeed = readRegularSeed(in: effectiveSeedDir) else {
            return .diskOnlyFallback(reason: "No 32-byte .crypto_seed on disk")
        }
        return persistMasterSeedToKeychain(diskSeed)
    }

    /// Backward-compatible alias for `saveMasterSeedToKeychain(stateDir:seedDir:)`.
    public func saveDiskSeedToKeychain(stateDir: URL, seedDir: URL? = nil) -> KeychainSeedPosture {
        saveMasterSeedToKeychain(stateDir: stateDir, seedDir: seedDir)
    }

    /// Removes the single local master seed from macOS Keychain (used when sealing the seed
    /// into a hardware security key `.crypto_seed.hwkey` envelope so no plaintext copy remains).
    @discardableResult
    public func deleteMasterSeed() -> Bool {
        backend.deleteSeed(service: masterServiceName, account: masterAccountName)
    }

    // MARK: - Private Single-Account Keychain Chokepoint & File Helpers

    private func persistMasterSeedToKeychain(_ seed: Data) -> KeychainSeedPosture {
        let sec = settings.identitySecurity
        guard seed.count == sec.seedByteLength else {
            return .diskOnlyFallback(reason: "Master seed length mismatch")
        }
        switch backend.writeSeed(seed, service: masterServiceName, account: masterAccountName) {
        case .saved:
            return .protectedInKeychain
        case let .unavailable(status):
            return .diskOnlyFallback(reason: "Keychain write unavailable (OSStatus \(status))")
        }
    }

    private func readRegularSeed(in directory: URL) -> Data? {
        let sec = settings.identitySecurity
        let path = directory.appendingPathComponent(sec.seedFilename)
        guard let attrs = try? FileManager.default.attributesOfItem(atPath: path.path),
              let fileType = attrs[.type] as? FileAttributeType,
              fileType == .typeRegular,
              let size = attrs[.size] as? NSNumber,
              size.intValue == sec.seedByteLength else {
            return nil
        }
        guard let data = try? Data(contentsOf: path), data.count == sec.seedByteLength else {
            return nil
        }
        return data
    }

    private func writeSeedAtomically(_ seed: Data, to directory: URL) throws {
        let sec = settings.identitySecurity
        let fm = FileManager.default
        try fm.createDirectory(at: directory, withIntermediateDirectories: true)
        try? fm.setAttributes(
            [.posixPermissions: settings.bundle.seedDirectoryPosixPermissions],
            ofItemAtPath: directory.path
        )
        let target = directory.appendingPathComponent(sec.seedFilename)
        if let existingAttrs = try? fm.attributesOfItem(atPath: target.path),
           let fileType = existingAttrs[.type] as? FileAttributeType,
           fileType == .typeSymbolicLink {
            throw CocoaError(.fileWriteNoPermission)
        }
        let tmp = directory.appendingPathComponent(".crypto_seed.\(UUID().uuidString).tmp")
        do {
            try seed.write(to: tmp, options: [])
            try fm.setAttributes([.posixPermissions: sec.seedFilePosixPermissions], ofItemAtPath: tmp.path)
            if fm.fileExists(atPath: target.path) {
                _ = try fm.replaceItemAt(target, withItemAt: tmp)
            } else {
                try fm.moveItem(at: tmp, to: target)
            }
            try? fm.setAttributes([.posixPermissions: sec.seedFilePosixPermissions], ofItemAtPath: target.path)
        } catch {
            try? fm.removeItem(at: tmp)
            throw error
        }
    }
}

// MARK: - Touch ID / macOS Device Owner Authentication

public enum BiometricAuthResult: Equatable, Sendable {
    case authenticated
    case cancelled
    case failed(String)
}

public protocol BiometricAuthorizing: Sendable {
    func authenticate(reason: String) async -> BiometricAuthResult
}

/// Live macOS `LAContext` authorizer supporting Touch ID, Apple Watch, and login password fallback.
public struct LocalAuthenticationAuthorizer: BiometricAuthorizing, Sendable {
    public init() {}

    public func authenticate(reason: String) async -> BiometricAuthResult {
        await withCheckedContinuation { continuation in
            let context = LAContext()
            var authError: NSError?
            guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &authError) else {
                let message = authError?.localizedDescription ?? "Device authentication is unavailable."
                continuation.resume(returning: .failed(message))
                return
            }

            context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { success, error in
                if success {
                    continuation.resume(returning: .authenticated)
                    return
                }
                if let laError = error as? LAError,
                   laError.code == .userCancel || laError.code == .appCancel || laError.code == .systemCancel {
                    continuation.resume(returning: .cancelled)
                    return
                }
                let message = error?.localizedDescription ?? "Authentication failed."
                continuation.resume(returning: .failed(message))
            }
        }
    }
}
