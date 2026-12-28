import Foundation
import Security

public enum IosSeedCustodyPosture: Sendable, Equatable {
    case protectedInKeychain
    case diskOnlyFallback(String)

    public var isKeychainProtected: Bool {
        if case .protectedInKeychain = self { return true }
        return false
    }

    public var displayLabel: String {
        switch self {
        case .protectedInKeychain:
            return "iOS Keychain (ThisDeviceOnly, zero plaintext at rest)"
        case .diskOnlyFallback(let reason):
            return "App Group Storage (\(reason))"
        }
    }
}

public struct PreparedIosSeedDir: Sendable, Equatable {
    public let seedDir: URL
    public let posture: IosSeedCustodyPosture
    public let managedTransientDir: Bool
}

public enum KeychainReadOutcome: Sendable {
    case found(Data)
    case notFound
    case unavailable(OSStatus)
}

public enum KeychainWriteOutcome: Sendable {
    case saved
    case unavailable(OSStatus)
}

public protocol IosKeychainBackend: Sendable {
    func readSeed(service: String, account: String, accessGroup: String?) -> KeychainReadOutcome
    func writeSeed(_ seed: Data, service: String, account: String, accessGroup: String?) -> KeychainWriteOutcome
}

public struct SystemIosKeychainBackend: IosKeychainBackend {
    public init() {}

    public func readSeed(service: String, account: String, accessGroup: String?) -> KeychainReadOutcome {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        if let accessGroup, !accessGroup.isEmpty {
            query[kSecAttrAccessGroup as String] = accessGroup
        }
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecSuccess, let data = item as? Data {
            return .found(data)
        }
        if status == errSecItemNotFound {
            return .notFound
        }
        return .unavailable(status)
    }

    public func writeSeed(
        _ seed: Data,
        service: String,
        account: String,
        accessGroup: String?
    ) -> KeychainWriteOutcome {
        var baseQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        if let accessGroup, !accessGroup.isEmpty {
            baseQuery[kSecAttrAccessGroup as String] = accessGroup
        }

        let updateAttrs: [String: Any] = [
            kSecValueData as String: seed,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        let updateStatus = SecItemUpdate(baseQuery as CFDictionary, updateAttrs as CFDictionary)
        if updateStatus == errSecSuccess {
            return .saved
        }
        if updateStatus == errSecItemNotFound {
            var addQuery = baseQuery
            addQuery[kSecValueData as String] = seed
            addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
            return addStatus == errSecSuccess ? .saved : .unavailable(addStatus)
        }
        return .unavailable(updateStatus)
    }
}

/// Single-master-key iOS Keychain custody lifecycle:
/// - Hydrates `.crypto_seed` into a backup-excluded transient `.runtime-seed/` dir before start.
/// - Migrates and securely wipes any legacy `<stateDir>/.crypto_seed`.
/// - Seals newly generated or imported master seeds into iOS Keychain (`ThisDeviceOnly`).
/// - Securely zero-overwrites and deletes `.runtime-seed/.crypto_seed` on tunnel stop so zero
///   plaintext seed sits on disk at rest.
public final class IosKeychainSeedStore: Sendable {
    private let settings: NcmeshIosSettings
    private let backend: any IosKeychainBackend

    public init(
        settings: NcmeshIosSettings = .standard,
        backend: any IosKeychainBackend = SystemIosKeychainBackend()
    ) {
        self.settings = settings
        self.backend = backend
    }

    public func runtimeSeedDir(stateDir: URL) -> URL {
        stateDir.appendingPathComponent(settings.storage.runtimeSeedDirName, isDirectory: true)
    }

    public func prepareRuntimeSeedDir(stateDir: URL) -> PreparedIosSeedDir {
        let fm = FileManager.default
        let runtimeDir = runtimeSeedDir(stateDir: stateDir)
        let legacyFile = stateDir.appendingPathComponent(settings.storage.rawSeedFileName)
        let runtimeFile = runtimeDir.appendingPathComponent(settings.storage.rawSeedFileName)

        do {
            try ensurePrivateBackupExcludedDir(stateDir, fm: fm)
            try ensurePrivateBackupExcludedDir(runtimeDir, fm: fm)

            switch backend.readSeed(
                service: settings.storage.keychainServiceName,
                account: settings.storage.keychainAccountName,
                accessGroup: settings.storage.keychainAccessGroup
            ) {
            case .found(var kcSeed):
                defer { wipeData(&kcSeed) }
                guard kcSeed.count == settings.storage.seedByteLength else {
                    return fallback(stateDir: stateDir, runtimeFile: runtimeFile, reason: "Keychain seed size mismatch")
                }
                try writePrivateFileAtomically(kcSeed, to: runtimeFile)
                if fm.fileExists(atPath: legacyFile.path) {
                    secureWipeAndDelete(legacyFile)
                }
                return PreparedIosSeedDir(
                    seedDir: runtimeDir,
                    posture: .protectedInKeychain,
                    managedTransientDir: true
                )

            case .notFound:
                if var legacy = readValidSeed(legacyFile) {
                    defer { wipeData(&legacy) }
                    let saved = persistToKeychain(legacy)
                    if saved.isKeychainProtected {
                        try writePrivateFileAtomically(legacy, to: runtimeFile)
                        secureWipeAndDelete(legacyFile)
                        return PreparedIosSeedDir(
                            seedDir: runtimeDir,
                            posture: .protectedInKeychain,
                            managedTransientDir: true
                        )
                    }
                    return fallback(stateDir: stateDir, runtimeFile: runtimeFile, reason: "Keychain write unavailable")
                }

                if var existing = readValidSeed(runtimeFile) {
                    defer { wipeData(&existing) }
                    let saved = persistToKeychain(existing)
                    if saved.isKeychainProtected {
                        return PreparedIosSeedDir(
                            seedDir: runtimeDir,
                            posture: .protectedInKeychain,
                            managedTransientDir: true
                        )
                    }
                    return fallback(stateDir: stateDir, runtimeFile: runtimeFile, reason: "Keychain write unavailable")
                }

                // Fresh install: runtimeDir ready for vpn-core to generate .crypto_seed and seal after start.
                return PreparedIosSeedDir(
                    seedDir: runtimeDir,
                    posture: .protectedInKeychain,
                    managedTransientDir: true
                )

            case .unavailable(let status):
                return fallback(
                    stateDir: stateDir,
                    runtimeFile: runtimeFile,
                    reason: "Keychain unavailable (OSStatus \(status))"
                )
            }
        } catch {
            return fallback(
                stateDir: stateDir,
                runtimeFile: runtimeFile,
                reason: String(error.localizedDescription.prefix(64))
            )
        }
    }

    public func sealMasterSeedFromRuntime(seedDir: URL) -> IosSeedCustodyPosture {
        let rawFile = seedDir.appendingPathComponent(settings.storage.rawSeedFileName)
        guard var seed = readValidSeed(rawFile) else {
            return .diskOnlyFallback("No 32-byte .crypto_seed to seal")
        }
        defer { wipeData(&seed) }
        return persistToKeychain(seed)
    }

    public func wipeRuntimeSeed(seedDir: URL, managedTransientDir: Bool) {
        guard managedTransientDir else { return }
        let rawFile = seedDir.appendingPathComponent(settings.storage.rawSeedFileName)
        let fm = FileManager.default
        if fm.fileExists(atPath: rawFile.path) {
            let posture = sealMasterSeedFromRuntime(seedDir: seedDir)
            if posture.isKeychainProtected {
                secureWipeAndDelete(rawFile)
            }
        }
        if let entries = try? fm.contentsOfDirectory(atPath: seedDir.path), entries.isEmpty {
            try? fm.removeItem(at: seedDir)
        }
    }

    private func persistToKeychain(_ seed: Data) -> IosSeedCustodyPosture {
        switch backend.writeSeed(
            seed,
            service: settings.storage.keychainServiceName,
            account: settings.storage.keychainAccountName,
            accessGroup: settings.storage.keychainAccessGroup
        ) {
        case .saved:
            return .protectedInKeychain
        case .unavailable(let status):
            return .diskOnlyFallback("Keychain write failed (OSStatus \(status))")
        }
    }

    private func fallback(stateDir: URL, runtimeFile: URL, reason: String) -> PreparedIosSeedDir {
        secureWipeAndDelete(runtimeFile)
        return PreparedIosSeedDir(
            seedDir: stateDir,
            posture: .diskOnlyFallback(reason),
            managedTransientDir: false
        )
    }

    private func readValidSeed(_ url: URL) -> Data? {
        guard let data = try? Data(contentsOf: url),
              data.count == settings.storage.seedByteLength
        else { return nil }
        return data
    }

    private func ensurePrivateBackupExcludedDir(_ url: URL, fm: FileManager) throws {
        try fm.createDirectory(at: url, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        var mutable = url
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? mutable.setResourceValues(values)
    }

    private func writePrivateFileAtomically(_ data: Data, to destination: URL) throws {
        let tmp = destination.deletingLastPathComponent()
            .appendingPathComponent(".\(destination.lastPathComponent).\(UUID().uuidString).tmp")
        FileManager.default.createFile(
            atPath: tmp.path,
            contents: data,
            attributes: [.posixPermissions: 0o600]
        )
        if let fh = try? FileHandle(forUpdating: tmp) {
            try? fh.synchronize()
            try? fh.close()
        }
        if FileManager.default.fileExists(atPath: destination.path) {
            _ = try FileManager.default.replaceItemAt(destination, withItemAt: tmp)
        } else {
            try FileManager.default.moveItem(at: tmp, to: destination)
        }
    }

    private func secureWipeAndDelete(_ url: URL) {
        let fm = FileManager.default
        guard fm.fileExists(atPath: url.path) else { return }
        if let attrs = try? fm.attributesOfItem(atPath: url.path),
           let size = attrs[.size] as? Int,
           size > 0,
           let fh = try? FileHandle(forUpdating: url)
        {
            let zeros = Data(repeating: 0, count: min(size, 4096))
            try? fh.seek(toOffset: 0)
            try? fh.write(contentsOf: zeros)
            try? fh.synchronize()
            try? fh.close()
        }
        try? fm.removeItem(at: url)
    }

    private func wipeData(_ data: inout Data) {
        data.withUnsafeMutableBytes { raw in
            if let base = raw.baseAddress {
                memset(base, 0, raw.count)
            }
        }
    }
}
