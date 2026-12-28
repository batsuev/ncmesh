import Foundation
import Security

public enum VoiceSeedCustodyPosture: Sendable, Equatable {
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
            return "Local App Storage (\(reason))"
        }
    }
}

public struct PreparedVoiceSeedDir: Sendable, Equatable {
    public let seedDir: URL
    public let posture: VoiceSeedCustodyPosture
    public let managedTransientDir: Bool
}

public enum VoiceKeychainReadOutcome: Sendable {
    case found(Data)
    case notFound
    case unavailable(OSStatus)
}

public enum VoiceKeychainWriteOutcome: Sendable {
    case saved
    case unavailable(OSStatus)
}

public protocol VoiceKeychainBackend: Sendable {
    func readSeed(service: String, account: String) -> VoiceKeychainReadOutcome
    func writeSeed(_ seed: Data, service: String, account: String) -> VoiceKeychainWriteOutcome
}

public struct SystemVoiceKeychainBackend: VoiceKeychainBackend {
    public init() {}

    public func readSeed(service: String, account: String) -> VoiceKeychainReadOutcome {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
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

    public func writeSeed(_ seed: Data, service: String, account: String) -> VoiceKeychainWriteOutcome {
        let baseQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        let attrs: [String: Any] = [
            kSecValueData as String: seed,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        let updateStatus = SecItemUpdate(baseQuery as CFDictionary, attrs as CFDictionary)
        if updateStatus == errSecSuccess { return .saved }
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

public final class VoiceKeychainSeedStore: Sendable {
    private let settings: NcmeshVoiceSettings
    private let backend: any VoiceKeychainBackend

    public init(
        settings: NcmeshVoiceSettings = .standard,
        backend: any VoiceKeychainBackend = SystemVoiceKeychainBackend()
    ) {
        self.settings = settings
        self.backend = backend
    }

    public func prepareRuntimeSeedDir(stateDir: URL) -> PreparedVoiceSeedDir {
        let fm = FileManager.default
        let runtimeDir = stateDir.appendingPathComponent(settings.storage.runtimeSeedDirName, isDirectory: true)
        let runtimeFile = runtimeDir.appendingPathComponent(settings.storage.rawSeedFileName)
        let legacyFile = stateDir.appendingPathComponent(settings.storage.rawSeedFileName)

        do {
            try ensureBackupExcludedPrivateDir(stateDir, fm: fm)
            try ensureBackupExcludedPrivateDir(runtimeDir, fm: fm)

            switch backend.readSeed(
                service: settings.storage.keychainServiceName,
                account: settings.storage.keychainAccountName
            ) {
            case .found(var kcSeed):
                defer { wipeData(&kcSeed) }
                guard kcSeed.count == settings.storage.seedByteLength else {
                    return fallback(stateDir: stateDir, runtimeFile: runtimeFile, reason: "Keychain seed length mismatch")
                }
                try writeAtomically(kcSeed, to: runtimeFile)
                secureWipeAndDelete(legacyFile)
                return PreparedVoiceSeedDir(seedDir: runtimeDir, posture: .protectedInKeychain, managedTransientDir: true)

            case .notFound:
                if var legacy = readValidSeed(legacyFile) {
                    defer { wipeData(&legacy) }
                    if persistToKeychain(legacy).isKeychainProtected {
                        try writeAtomically(legacy, to: runtimeFile)
                        secureWipeAndDelete(legacyFile)
                        return PreparedVoiceSeedDir(seedDir: runtimeDir, posture: .protectedInKeychain, managedTransientDir: true)
                    }
                    return fallback(stateDir: stateDir, runtimeFile: runtimeFile, reason: "Keychain write unavailable")
                }
                return PreparedVoiceSeedDir(seedDir: runtimeDir, posture: .protectedInKeychain, managedTransientDir: true)

            case .unavailable(let status):
                return fallback(stateDir: stateDir, runtimeFile: runtimeFile, reason: "Keychain OSStatus \(status)")
            }
        } catch {
            return fallback(stateDir: stateDir, runtimeFile: runtimeFile, reason: String(error.localizedDescription.prefix(48)))
        }
    }

    public func sealFromRuntime(seedDir: URL) -> VoiceSeedCustodyPosture {
        let rawFile = seedDir.appendingPathComponent(settings.storage.rawSeedFileName)
        guard var seed = readValidSeed(rawFile) else {
            return .diskOnlyFallback("No 32-byte .crypto_seed yet")
        }
        defer { wipeData(&seed) }
        return persistToKeychain(seed)
    }

    public func wipeRuntimeSeed(seedDir: URL, managedTransientDir: Bool) {
        guard managedTransientDir else { return }
        let rawFile = seedDir.appendingPathComponent(settings.storage.rawSeedFileName)
        if FileManager.default.fileExists(atPath: rawFile.path) {
            if sealFromRuntime(seedDir: seedDir).isKeychainProtected {
                secureWipeAndDelete(rawFile)
            }
        }
        if let entries = try? FileManager.default.contentsOfDirectory(atPath: seedDir.path), entries.isEmpty {
            try? FileManager.default.removeItem(at: seedDir)
        }
    }

    private func persistToKeychain(_ seed: Data) -> VoiceSeedCustodyPosture {
        switch backend.writeSeed(
            seed,
            service: settings.storage.keychainServiceName,
            account: settings.storage.keychainAccountName
        ) {
        case .saved:
            return .protectedInKeychain
        case .unavailable(let status):
            return .diskOnlyFallback("Keychain OSStatus \(status)")
        }
    }

    private func fallback(stateDir: URL, runtimeFile: URL, reason: String) -> PreparedVoiceSeedDir {
        secureWipeAndDelete(runtimeFile)
        return PreparedVoiceSeedDir(seedDir: stateDir, posture: .diskOnlyFallback(reason), managedTransientDir: false)
    }

    private func readValidSeed(_ url: URL) -> Data? {
        guard let data = try? Data(contentsOf: url), data.count == settings.storage.seedByteLength else { return nil }
        return data
    }

    private func ensureBackupExcludedPrivateDir(_ url: URL, fm: FileManager) throws {
        try fm.createDirectory(at: url, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        var mutable = url
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? mutable.setResourceValues(values)
    }

    private func writeAtomically(_ data: Data, to destination: URL) throws {
        let tmp = destination.deletingLastPathComponent()
            .appendingPathComponent(".\(destination.lastPathComponent).\(UUID().uuidString).tmp")
        FileManager.default.createFile(atPath: tmp.path, contents: data, attributes: [.posixPermissions: 0o600])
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
           let size = attrs[.size] as? Int, size > 0,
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
