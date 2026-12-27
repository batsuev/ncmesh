import CNcmeshVpn
import CommonCrypto
import CryptoKit
import Foundation
import IOKit
import IOKit.hid
import Security
import os

// MARK: - Canonical CTAP2 CBOR Codec (RFC 8949 Subset)

/// Minimal canonical CBOR value tree for CTAP2 `getInfo`, `clientPIN`, `makeCredential`,
/// and `getAssertion` (`hmac-secret` extension).
public enum CtapCborValue: Equatable, Sendable {
    case unsigned(UInt64)
    case negative(Int64)
    case bytes(Data)
    case text(String)
    case array([CtapCborValue])
    case map([(CtapCborValue, CtapCborValue)])
    case bool(Bool)
    case null

    public static func == (lhs: CtapCborValue, rhs: CtapCborValue) -> Bool {
        switch (lhs, rhs) {
        case let (.unsigned(a), .unsigned(b)): return a == b
        case let (.negative(a), .negative(b)): return a == b
        case let (.bytes(a), .bytes(b)): return a == b
        case let (.text(a), .text(b)): return a == b
        case let (.array(a), .array(b)): return a == b
        case let (.map(a), .map(b)):
            guard a.count == b.count else { return false }
            return zip(a, b).allSatisfy { $0.0 == $1.0 && $0.1 == $1.1 }
        case let (.bool(a), .bool(b)): return a == b
        case (.null, .null): return true
        default: return false
        }
    }

    public var mapEntries: [(CtapCborValue, CtapCborValue)]? {
        if case let .map(entries) = self { return entries }
        return nil
    }

    public func mapValue(forInt key: Int64) -> CtapCborValue? {
        guard let entries = mapEntries else { return nil }
        let target: CtapCborValue = key >= 0 ? .unsigned(UInt64(key)) : .negative(key)
        return entries.first(where: { $0.0 == target })?.1
    }

    public func mapValue(forText key: String) -> CtapCborValue? {
        guard let entries = mapEntries else { return nil }
        return entries.first(where: { $0.0 == .text(key) })?.1
    }

    public var bytesValue: Data? {
        if case let .bytes(d) = self { return d }
        return nil
    }

    public var textValue: String? {
        if case let .text(s) = self { return s }
        return nil
    }

    public var boolValue: Bool? {
        if case let .bool(b) = self { return b }
        return nil
    }

    public var arrayValue: [CtapCborValue]? {
        if case let .array(a) = self { return a }
        return nil
    }
}

public enum CtapCborError: Error, LocalizedError, Equatable, Sendable {
    case truncated
    case depthExceeded
    case unsupportedAdditionalInfo(UInt8)
    case invalidUtf8
    case invalidMapKey
    case trailingData

    public var errorDescription: String? {
        switch self {
        case .truncated: return "Truncated CBOR payload from security key."
        case .depthExceeded: return "CBOR nesting depth limit exceeded."
        case let .unsupportedAdditionalInfo(ai): return "Unsupported CBOR additional info \(ai)."
        case .invalidUtf8: return "Invalid UTF-8 string in CBOR payload."
        case .invalidMapKey: return "Invalid CBOR map key."
        case .trailingData: return "Unexpected trailing bytes in CBOR payload."
        }
    }
}

public enum CtapCbor {
    public static func encode(_ value: CtapCborValue) -> Data {
        var out = Data()
        encodeInto(&out, value)
        return out
    }

    public static func decode(_ data: Data, maxDepth: Int = 12) throws -> CtapCborValue {
        var offset = 0
        let val = try decodeAt(data, offset: &offset, depth: 0, maxDepth: maxDepth)
        guard offset == data.count else {
            throw CtapCborError.trailingData
        }
        return val
    }

    /// Decodes a single CBOR item starting at `offset`, advancing `offset` past the item.
    public static func decodePrefix(
        _ data: Data,
        offset: inout Int,
        maxDepth: Int = 12
    ) throws -> CtapCborValue {
        try decodeAt(data, offset: &offset, depth: 0, maxDepth: maxDepth)
    }

    private static func appendHeader(_ out: inout Data, major: UInt8, value: UInt64) {
        let prefix = major << 5
        if value < 24 {
            out.append(prefix | UInt8(value))
        } else if value <= UInt64(UInt8.max) {
            out.append(prefix | 24)
            out.append(UInt8(value))
        } else if value <= UInt64(UInt16.max) {
            out.append(prefix | 25)
            out.append(UInt8((value >> 8) & 0xFF))
            out.append(UInt8(value & 0xFF))
        } else if value <= UInt64(UInt32.max) {
            out.append(prefix | 26)
            out.append(UInt8((value >> 24) & 0xFF))
            out.append(UInt8((value >> 16) & 0xFF))
            out.append(UInt8((value >> 8) & 0xFF))
            out.append(UInt8(value & 0xFF))
        } else {
            out.append(prefix | 27)
            for shift in stride(from: 56, through: 0, by: -8) {
                out.append(UInt8((value >> UInt64(shift)) & 0xFF))
            }
        }
    }

    private static func encodeInto(_ out: inout Data, _ value: CtapCborValue) {
        switch value {
        case let .unsigned(v):
            appendHeader(&out, major: 0, value: v)
        case let .negative(v):
            precondition(v < 0, "CtapCborValue.negative must hold a negative integer")
            let encoded = UInt64(-(v + 1))
            appendHeader(&out, major: 1, value: encoded)
        case let .bytes(d):
            appendHeader(&out, major: 2, value: UInt64(d.count))
            out.append(d)
        case let .text(s):
            let utf8 = Data(s.utf8)
            appendHeader(&out, major: 3, value: UInt64(utf8.count))
            out.append(utf8)
        case let .array(items):
            appendHeader(&out, major: 4, value: UInt64(items.count))
            for item in items {
                encodeInto(&out, item)
            }
        case let .map(entries):
            // CTAP2 canonical CBOR orders map keys by: major type asc, encoded length asc, bytes asc.
            let encodedPairs: [(Data, Data)] = entries.map { (encode($0.0), encode($0.1)) }
            let sorted = encodedPairs.sorted { lhs, rhs in
                let lm = lhs.0.first.map { $0 >> 5 } ?? 0
                let rm = rhs.0.first.map { $0 >> 5 } ?? 0
                if lm != rm { return lm < rm }
                if lhs.0.count != rhs.0.count { return lhs.0.count < rhs.0.count }
                return lhs.0.lexicographicallyPrecedes(rhs.0)
            }
            appendHeader(&out, major: 5, value: UInt64(sorted.count))
            for (k, v) in sorted {
                out.append(k)
                out.append(v)
            }
        case let .bool(b):
            out.append(b ? 0xF5 : 0xF4)
        case .null:
            out.append(0xF6)
        }
    }

    private static func readUint(_ data: Data, offset: inout Int, ai: UInt8) throws -> UInt64 {
        if ai < 24 {
            return UInt64(ai)
        }
        let byteCount: Int
        switch ai {
        case 24: byteCount = 1
        case 25: byteCount = 2
        case 26: byteCount = 4
        case 27: byteCount = 8
        default: throw CtapCborError.unsupportedAdditionalInfo(ai)
        }
        guard offset + byteCount <= data.count else {
            throw CtapCborError.truncated
        }
        var result: UInt64 = 0
        for _ in 0..<byteCount {
            result = (result << 8) | UInt64(data[data.startIndex + offset])
            offset += 1
        }
        return result
    }

    private static func decodeAt(
        _ data: Data,
        offset: inout Int,
        depth: Int,
        maxDepth: Int
    ) throws -> CtapCborValue {
        guard depth <= maxDepth else {
            throw CtapCborError.depthExceeded
        }
        guard offset < data.count else {
            throw CtapCborError.truncated
        }
        let head = data[data.startIndex + offset]
        offset += 1
        let major = head >> 5
        let ai = head & 0x1F

        switch major {
        case 0:
            let v = try readUint(data, offset: &offset, ai: ai)
            return .unsigned(v)
        case 1:
            let v = try readUint(data, offset: &offset, ai: ai)
            guard v <= UInt64(Int64.max) else {
                throw CtapCborError.unsupportedAdditionalInfo(ai)
            }
            return .negative(-1 - Int64(v))
        case 2:
            let len = Int(try readUint(data, offset: &offset, ai: ai))
            guard len >= 0, offset + len <= data.count else {
                throw CtapCborError.truncated
            }
            let slice = data.subdata(in: (data.startIndex + offset)..<(data.startIndex + offset + len))
            offset += len
            return .bytes(slice)
        case 3:
            let len = Int(try readUint(data, offset: &offset, ai: ai))
            guard len >= 0, offset + len <= data.count else {
                throw CtapCborError.truncated
            }
            let slice = data.subdata(in: (data.startIndex + offset)..<(data.startIndex + offset + len))
            offset += len
            guard let str = String(data: slice, encoding: .utf8) else {
                throw CtapCborError.invalidUtf8
            }
            return .text(str)
        case 4:
            let count = Int(try readUint(data, offset: &offset, ai: ai))
            guard count >= 0, count <= 1024 else {
                throw CtapCborError.truncated
            }
            var items: [CtapCborValue] = []
            items.reserveCapacity(count)
            for _ in 0..<count {
                items.append(try decodeAt(data, offset: &offset, depth: depth + 1, maxDepth: maxDepth))
            }
            return .array(items)
        case 5:
            let count = Int(try readUint(data, offset: &offset, ai: ai))
            guard count >= 0, count <= 1024 else {
                throw CtapCborError.truncated
            }
            var pairs: [(CtapCborValue, CtapCborValue)] = []
            pairs.reserveCapacity(count)
            for _ in 0..<count {
                let k = try decodeAt(data, offset: &offset, depth: depth + 1, maxDepth: maxDepth)
                let v = try decodeAt(data, offset: &offset, depth: depth + 1, maxDepth: maxDepth)
                pairs.append((k, v))
            }
            return .map(pairs)
        case 7:
            switch ai {
            case 20: return .bool(false)
            case 21: return .bool(true)
            case 22, 23: return .null
            default: throw CtapCborError.unsupportedAdditionalInfo(ai)
            }
        default:
            throw CtapCborError.unsupportedAdditionalInfo(ai)
        }
    }
}

// MARK: - CTAP2 Wire & AuthData Helpers (Unit-Testable Without Hardware)

public enum Ctap2Parser {
    /// Extracts the raw credential ID from CTAP2 `makeCredential` `authData` bytes.
    /// Layout: `rpIdHash(32) || flags(1) || signCount(4) || aaguid(16) || credIdLen(2 BE) || credId`.
    public static func extractCredentialId(fromAuthData authData: Data) throws -> Data {
        guard authData.count >= 55 else {
            throw HardwareKeyError.protocolError("Authenticator authData too short (\(authData.count) B).")
        }
        let flags = authData[authData.startIndex + 32]
        guard (flags & 0x40) != 0 else {
            throw HardwareKeyError.protocolError("Authenticator authData missing attested credential data flag.")
        }
        let lenHi = UInt16(authData[authData.startIndex + 53])
        let lenLo = UInt16(authData[authData.startIndex + 54])
        let credLen = Int((lenHi << 8) | lenLo)
        guard credLen > 0, 55 + credLen <= authData.count else {
            throw HardwareKeyError.protocolError("Authenticator credential ID length \(credLen) out of bounds.")
        }
        return authData.subdata(in: (authData.startIndex + 55)..<(authData.startIndex + 55 + credLen))
    }

    /// Extracts the encrypted `hmac-secret` output bytes from CTAP2 `getAssertion` `authData`.
    public static func extractEncryptedHmacSecret(
        fromAuthData authData: Data,
        maxCborDepth: Int = 12
    ) throws -> Data {
        guard authData.count >= 37 else {
            throw HardwareKeyError.protocolError("Assertion authData too short (\(authData.count) B).")
        }
        let flags = authData[authData.startIndex + 32]
        guard (flags & 0x80) != 0 else {
            throw HardwareKeyError.protocolError("Authenticator did not return hmac-secret extension data.")
        }
        var offset = 37
        if (flags & 0x40) != 0 {
            guard offset + 18 <= authData.count else {
                throw HardwareKeyError.protocolError("Truncated attested credential data in assertion.")
            }
            let lenHi = UInt16(authData[authData.startIndex + offset + 16])
            let lenLo = UInt16(authData[authData.startIndex + offset + 17])
            let credLen = Int((lenHi << 8) | lenLo)
            offset += 18 + credLen
            // Skip trailing COSE public key CBOR object.
            _ = try CtapCbor.decodePrefix(authData, offset: &offset, maxDepth: maxCborDepth)
        }
        let extVal = try CtapCbor.decodePrefix(authData, offset: &offset, maxDepth: maxCborDepth)
        guard let output = extVal.mapValue(forText: "hmac-secret")?.bytesValue, output.count >= 32 else {
            throw HardwareKeyError.protocolError("Missing or invalid 'hmac-secret' bytes in assertion extensions.")
        }
        return output.prefix(32)
    }

    /// Parses a CTAP2 COSE EC2 P-256 public key map (`-2` = X, `-3` = Y) into a `P256.KeyAgreement.PublicKey`.
    public static func parseCoseP256PublicKey(_ cose: CtapCborValue) throws -> P256.KeyAgreement.PublicKey {
        guard let x = cose.mapValue(forInt: -2)?.bytesValue, x.count == 32,
              let y = cose.mapValue(forInt: -3)?.bytesValue, y.count == 32 else {
            throw HardwareKeyError.protocolError("Authenticator returned invalid COSE P-256 key agreement key.")
        }
        var uncompressed = Data(capacity: 65)
        uncompressed.append(0x04)
        uncompressed.append(x)
        uncompressed.append(y)
        return try P256.KeyAgreement.PublicKey(x963Representation: uncompressed)
    }

    /// Encodes a `P256.KeyAgreement.PublicKey` as a CTAP2 COSE EC2 P-256 key map (`kty=2, alg=-25, crv=1`).
    public static func encodeCoseP256PublicKey(_ pubKey: P256.KeyAgreement.PublicKey) throws -> CtapCborValue {
        let raw = pubKey.x963Representation
        guard raw.count == 65, raw[raw.startIndex] == 0x04 else {
            throw HardwareKeyError.protocolError("Unexpected P-256 uncompressed key size \(raw.count).")
        }
        let x = raw.subdata(in: 1..<33)
        let y = raw.subdata(in: 33..<65)
        return .map([
            (.unsigned(1), .unsigned(2)),   // kty: EC2
            (.unsigned(3), .negative(-25)), // alg: ECDH-ES+HKDF-256
            (.negative(-1), .unsigned(1)),  // crv: P-256
            (.negative(-2), .bytes(x)),     // x
            (.negative(-3), .bytes(y))      // y
        ])
    }

    /// AES-256-CBC with zero 16-byte IV and no padding (CTAP2 PIN Protocol 1).
    public static func aes256CbcNoPad(key: Data, data: Data, encrypt: Bool) throws -> Data {
        guard key.count == kCCKeySizeAES256, data.count % kCCBlockSizeAES128 == 0 else {
            throw HardwareKeyError.protocolError("Invalid AES-256-CBC key or block-aligned input length.")
        }
        let zeroIv = [UInt8](repeating: 0, count: kCCBlockSizeAES128)
        var out = Data(count: data.count)
        var numBytesProcessed: size_t = 0
        let status: CCCryptorStatus = out.withUnsafeMutableBytes { outBuf in
            data.withUnsafeBytes { inBuf in
                key.withUnsafeBytes { keyBuf in
                    CCCrypt(
                        encrypt ? CCOperation(kCCEncrypt) : CCOperation(kCCDecrypt),
                        CCAlgorithm(kCCAlgorithmAES),
                        CCOptions(0),
                        keyBuf.baseAddress,
                        kCCKeySizeAES256,
                        zeroIv,
                        inBuf.baseAddress,
                        data.count,
                        outBuf.baseAddress,
                        outBuf.count,
                        &numBytesProcessed
                    )
                }
            }
        }
        guard status == kCCSuccess, numBytesProcessed == data.count else {
            throw HardwareKeyError.protocolError("AES-256-CBC failed with CommonCrypto status \(status).")
        }
        return out
    }

    /// HMAC-SHA-256 truncated to 16 bytes (CTAP2 PIN Protocol 1 `pinAuth` / `saltAuth`).
    public static func hmacSha256Trunc16(key: Data, message: Data) -> Data {
        let mac = HMAC<SHA256>.authenticationCode(for: message, using: SymmetricKey(data: key))
        return Data(mac.prefix(16))
    }

    /// Maps CTAP2 status byte to human-readable `HardwareKeyError`.
    public static func mapCtapStatus(_ code: UInt8) -> HardwareKeyError {
        switch code {
        case 0x27:
            return .operationDenied("Security key touch timed out or was denied.")
        case 0x2E:
            return .credentialNotFound("Attached security key does not recognize this enrolled slot.")
        case 0x31, 0x33:
            return .pinInvalid("Incorrect FIDO2 PIN for security key.")
        case 0x32:
            return .pinBlocked("Security key FIDO2 PIN is blocked.")
        case 0x34:
            return .pinInvalid("FIDO2 PIN retries exhausted until key is replugged.")
        case 0x36, 0x38:
            return .pinRequired("Security key requires a FIDO2 PIN.")
        default:
            return .protocolError(String(format: "FIDO2 authenticator returned CTAP2 error 0x%02x.", code))
        }
    }
}

// MARK: - Live macOS IOKit CTAPHID Transport & Device Enumeration

private final class HidReportInbox: @unchecked Sendable {
    private let lock = OSAllocatedUnfairLock<[Data]>(initialState: [])

    func push(_ packet: Data) {
        lock.withLock { queue in
            if queue.count < 256 {
                queue.append(packet)
            }
        }
    }

    func pop() -> Data? {
        lock.withLock { queue in
            guard !queue.isEmpty else { return nil }
            return queue.removeFirst()
        }
    }
}

private final class HidRemovalContext: @unchecked Sendable {
    let target: AttachedHardwareKey
    let onDetached: @Sendable () -> Void
    private let fired = OSAllocatedUnfairLock<Bool>(initialState: false)

    init(target: AttachedHardwareKey, onDetached: @escaping @Sendable () -> Void) {
        self.target = target
        self.onDetached = onDetached
    }

    func handleRemoval(device: AttachedHardwareKey) {
        guard target.matchesRemoval(device) else { return }
        let shouldFire = fired.withLock { already -> Bool in
            if already { return false }
            already = true
            return true
        }
        if shouldFire {
            onDetached()
        }
    }
}

private struct SendableOpaquePointer: @unchecked Sendable {
    let raw: UnsafeMutableRawPointer
}

/// Native macOS `IOKit.hid` USB FIDO2 + YubiKey detector and live removal monitor.
public final class MacHidHardwareKeyMonitor: @unchecked Sendable {
    private let settings: NcmeshSettings
    private let lock = NSLock()
    private var activeManager: IOHIDManager?
    private var activeQueue: DispatchQueue?

    public init(settings: NcmeshSettings = .standard) {
        self.settings = settings
    }

    deinit {
        stopMonitoring()
    }

    /// Enumerates all attached FIDO2 HID and Yubico USB tokens via `IOHIDManager`.
    public static func enumerateAttachedKeys(settings: NcmeshSettings = .standard) -> [AttachedHardwareKey] {
        let manager = IOHIDManagerCreate(kCFAllocatorDefault, IOOptionBits(kIOHIDOptionsTypeNone))
        let matches: [[String: Any]] = [
            [
                kIOHIDDeviceUsagePageKey: settings.hardwareKey.fido2UsagePage,
                kIOHIDDeviceUsageKey: settings.hardwareKey.fido2Usage
            ],
            [
                kIOHIDVendorIDKey: settings.hardwareKey.yubicoVendorId
            ]
        ]
        IOHIDManagerSetDeviceMatchingMultiple(manager, matches as CFArray)
        let openRc = IOHIDManagerOpen(manager, IOOptionBits(kIOHIDOptionsTypeNone))
        guard openRc == kIOReturnSuccess else {
            return []
        }
        defer {
            IOHIDManagerClose(manager, IOOptionBits(kIOHIDOptionsTypeNone))
        }
        guard let deviceSet = IOHIDManagerCopyDevices(manager) as? Set<IOHIDDevice> else {
            return []
        }

        // Collapse multiple HID interfaces belonging to the same physical USB key (matching locationID).
        var byKey: [String: AttachedHardwareKey] = [:]
        for dev in deviceSet {
            guard let info = describeDevice(dev, settings: settings) else { continue }
            let dedupKey = info.locationId.map { "loc:\($0)" }
                ?? "\(info.vendorId):\(info.productId):\(info.serial ?? "")"
            if let existing = byKey[dedupKey] {
                byKey[dedupKey] = AttachedHardwareKey(
                    vendorId: existing.vendorId,
                    productId: existing.productId,
                    serial: existing.serial ?? info.serial,
                    product: existing.product ?? info.product,
                    locationId: existing.locationId ?? info.locationId,
                    supportsFido2: existing.supportsFido2 || info.supportsFido2,
                    supportsChalResp: existing.supportsChalResp || info.supportsChalResp
                )
            } else {
                byKey[dedupKey] = info
            }
        }
        return byKey.values.sorted { lhs, rhs in
            (lhs.vendorId, lhs.productId, lhs.locationId ?? 0) < (rhs.vendorId, rhs.productId, rhs.locationId ?? 0)
        }
    }

    /// Starts kernel-driven USB unplug detection for `target` on a background GCD queue.
    public func startMonitoring(
        target: AttachedHardwareKey,
        onDetached: @escaping @Sendable () -> Void
    ) {
        stopMonitoring()

        let manager = IOHIDManagerCreate(kCFAllocatorDefault, IOOptionBits(kIOHIDOptionsTypeNone))
        let matches: [[String: Any]] = [
            [
                kIOHIDDeviceUsagePageKey: settings.hardwareKey.fido2UsagePage,
                kIOHIDDeviceUsageKey: settings.hardwareKey.fido2Usage
            ],
            [
                kIOHIDVendorIDKey: settings.hardwareKey.yubicoVendorId
            ]
        ]
        IOHIDManagerSetDeviceMatchingMultiple(manager, matches as CFArray)
        let queue = DispatchQueue(label: "net.normacore.ncmesh.hwkey.monitor", qos: .userInitiated)
        let ctx = HidRemovalContext(target: target, onDetached: onDetached)
        let retainedPtr = SendableOpaquePointer(raw: Unmanaged.passRetained(ctx).toOpaque())
        let cfgSettings = settings

        let removalCallback: IOHIDDeviceCallback = { context, _, _, device in
            guard let context else { return }
            let box = Unmanaged<HidRemovalContext>.fromOpaque(context).takeUnretainedValue()
            if let removed = MacHidHardwareKeyMonitor.describeDevice(device, settings: .standard) {
                box.handleRemoval(device: removed)
            }
        }
        IOHIDManagerRegisterDeviceRemovalCallback(manager, removalCallback, retainedPtr.raw)
        IOHIDManagerSetCancelHandler(manager) {
            Unmanaged<HidRemovalContext>.fromOpaque(retainedPtr.raw).release()
        }
        IOHIDManagerSetDispatchQueue(manager, queue)
        IOHIDManagerActivate(manager)

        lock.lock()
        activeManager = manager
        activeQueue = queue
        lock.unlock()

        // Guard against a race where the key was unplugged right before activation.
        let stillAttached = Self.enumerateAttachedKeys(settings: cfgSettings)
            .contains { target.matchesRemoval($0) }
        if !stillAttached {
            ctx.handleRemoval(device: target)
        }
    }

    public func stopMonitoring() {
        lock.lock()
        let manager = activeManager
        activeManager = nil
        activeQueue = nil
        lock.unlock()
        if let manager {
            IOHIDManagerCancel(manager)
        }
    }

    fileprivate static func describeDevice(
        _ device: IOHIDDevice,
        settings: NcmeshSettings
    ) -> AttachedHardwareKey? {
        guard let vidNum = IOHIDDeviceGetProperty(device, kIOHIDVendorIDKey as CFString) as? Int,
              let pidNum = IOHIDDeviceGetProperty(device, kIOHIDProductIDKey as CFString) as? Int else {
            return nil
        }
        let vid = String(format: "%04x", vidNum & 0xFFFF)
        let pid = String(format: "%04x", pidNum & 0xFFFF)
        let serial = (IOHIDDeviceGetProperty(device, kIOHIDSerialNumberKey as CFString) as? String)?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let product = (IOHIDDeviceGetProperty(device, kIOHIDProductKey as CFString) as? String)?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let locationId = (IOHIDDeviceGetProperty(device, kIOHIDLocationIDKey as CFString) as? NSNumber)?.uint32Value
        let isFido = IOHIDDeviceConformsTo(
            device,
            UInt32(settings.hardwareKey.fido2UsagePage),
            UInt32(settings.hardwareKey.fido2Usage)
        )
        let isYubico = (vidNum & 0xFFFF) == settings.hardwareKey.yubicoVendorId
        return AttachedHardwareKey(
            vendorId: vid,
            productId: pid,
            serial: (serial?.isEmpty == false) ? serial : nil,
            product: (product?.isEmpty == false) ? product : nil,
            locationId: locationId,
            supportsFido2: isFido,
            supportsChalResp: isYubico
        )
    }
}

/// Native macOS `IOKit.hid` FIDO2 CTAP2 `hmac-secret` client (zero external packages).
public enum MacFido2HidClient {
    private static let packetSize = 64
    private static let broadcastCid = Data([0xFF, 0xFF, 0xFF, 0xFF])
    private static let cmdInit: UInt8 = 0x86
    private static let cmdCbor: UInt8 = 0x90
    private static let cmdKeepalive: UInt8 = 0xBB
    private static let cmdError: UInt8 = 0xBF

    public static func enrollHmacSecret(
        rpId: String,
        userName: String,
        pin: String?,
        target: AttachedHardwareKey?,
        settings: NcmeshSettings,
        onStatus: (@Sendable (String) -> Void)? = nil
    ) throws -> (credIdB64: String, device: AttachedHardwareKey) {
        try withOpenFido2Device(target: target, settings: settings) { session, device in
            let info = try getInfo(session: session, maxDepth: settings.hardwareKey.maxCborDepth)
            guard info.supportsHmacSecret else {
                throw HardwareKeyError.unsupportedDevice(
                    "Attached FIDO2 key (\(device.displayName)) does not advertise the CTAP2 hmac-secret extension."
                )
            }
            if info.clientPinSet && (pin == nil || pin?.isEmpty == true) {
                throw HardwareKeyError.pinRequired("Security key has a FIDO2 PIN set; enter your PIN to enroll.")
            }

            let cdh = try randomSecureBytes(count: 32)
            let userId = try randomSecureBytes(count: 16)

            var pinAuth: Data?
            if let pin, !pin.isEmpty {
                var token = try obtainPinToken(
                    session: session,
                    pin: pin,
                    maxDepth: settings.hardwareKey.maxCborDepth
                )
                defer { wipeMutableData(&token) }
                pinAuth = Ctap2Parser.hmacSha256Trunc16(key: token, message: cdh)
            }

            var reqEntries: [(CtapCborValue, CtapCborValue)] = [
                (.unsigned(1), .bytes(cdh)),
                (.unsigned(2), .map([
                    (.text("id"), .text(rpId)),
                    (.text("name"), .text(rpId))
                ])),
                (.unsigned(3), .map([
                    (.text("id"), .bytes(userId)),
                    (.text("name"), .text(userName)),
                    (.text("displayName"), .text(userName))
                ])),
                (.unsigned(4), .array([
                    .map([
                        (.text("alg"), .negative(-7)),
                        (.text("type"), .text("public-key"))
                    ])
                ])),
                (.unsigned(6), .map([(.text("hmac-secret"), .bool(true))])),
                (.unsigned(7), .map([(.text("rk"), .bool(false))]))
            ]
            if let pinAuth {
                reqEntries.append((.unsigned(8), .bytes(pinAuth)))
                reqEntries.append((.unsigned(9), .unsigned(1)))
            }

            onStatus?("Touch your security key (\(device.displayName)) to enroll hmac-secret…")
            let resp = try sendCtap2Command(
                session: session,
                command: 0x01,
                body: CtapCbor.encode(.map(reqEntries)),
                maxDepth: settings.hardwareKey.maxCborDepth,
                onStatus: onStatus,
                deviceLabel: device.displayName
            )
            guard let authData = resp.mapValue(forInt: 2)?.bytesValue else {
                throw HardwareKeyError.protocolError("makeCredential response missing authData.")
            }
            let credId = try Ctap2Parser.extractCredentialId(fromAuthData: authData)
            return (credId.base64EncodedString(), device)
        }
    }

    public static func assertHmacSecret(
        rpId: String,
        credIdB64: String,
        salt: Data,
        pin: String?,
        target: AttachedHardwareKey?,
        settings: NcmeshSettings,
        onStatus: (@Sendable (String) -> Void)? = nil
    ) throws -> (secret: Data, device: AttachedHardwareKey) {
        guard salt.count == 32 else {
            throw HardwareKeyError.protocolError("FIDO2 hmac-secret salt must be exactly 32 bytes.")
        }
        guard let credId = Data(base64Encoded: credIdB64), !credId.isEmpty else {
            throw HardwareKeyError.protocolError("Invalid base64 FIDO2 credential ID in slot.")
        }
        return try withOpenFido2Device(target: target, settings: settings) { session, device in
            let cdh = try randomSecureBytes(count: 32)
            let agreement = try performKeyAgreement(
                session: session,
                maxDepth: settings.hardwareKey.maxCborDepth
            )
            let platformCose = agreement.platformCose
            var sharedSecret = agreement.sharedSecret
            defer { wipeMutableData(&sharedSecret) }

            let saltEnc = try Ctap2Parser.aes256CbcNoPad(key: sharedSecret, data: salt, encrypt: true)
            let saltAuth = Ctap2Parser.hmacSha256Trunc16(key: sharedSecret, message: saltEnc)

            var pinAuth: Data?
            if let pin, !pin.isEmpty {
                var token = try obtainPinToken(
                    session: session,
                    pin: pin,
                    maxDepth: settings.hardwareKey.maxCborDepth
                )
                defer { wipeMutableData(&token) }
                pinAuth = Ctap2Parser.hmacSha256Trunc16(key: token, message: cdh)
            }

            var reqEntries: [(CtapCborValue, CtapCborValue)] = [
                (.unsigned(1), .text(rpId)),
                (.unsigned(2), .bytes(cdh)),
                (.unsigned(3), .array([
                    .map([
                        (.text("id"), .bytes(credId)),
                        (.text("type"), .text("public-key"))
                    ])
                ])),
                (.unsigned(4), .map([
                    (.text("hmac-secret"), .map([
                        (.unsigned(1), platformCose),
                        (.unsigned(2), .bytes(saltEnc)),
                        (.unsigned(3), .bytes(saltAuth))
                    ]))
                ])),
                (.unsigned(5), .map([(.text("up"), .bool(true))]))
            ]
            if let pinAuth {
                reqEntries.append((.unsigned(6), .bytes(pinAuth)))
                reqEntries.append((.unsigned(7), .unsigned(1)))
            }

            onStatus?("Touch your security key (\(device.displayName)) to unlock ncmesh identity…")
            let resp = try sendCtap2Command(
                session: session,
                command: 0x02,
                body: CtapCbor.encode(.map(reqEntries)),
                maxDepth: settings.hardwareKey.maxCborDepth,
                onStatus: onStatus,
                deviceLabel: device.displayName
            )
            guard let authData = resp.mapValue(forInt: 2)?.bytesValue else {
                throw HardwareKeyError.protocolError("getAssertion response missing authData.")
            }
            let encSecret = try Ctap2Parser.extractEncryptedHmacSecret(
                fromAuthData: authData,
                maxCborDepth: settings.hardwareKey.maxCborDepth
            )
            let plainSecret = try Ctap2Parser.aes256CbcNoPad(
                key: sharedSecret,
                data: encSecret,
                encrypt: false
            )
            return (plainSecret, device)
        }
    }

    // MARK: - CTAP2 Subcommands

    private struct AuthenticatorInfo {
        let supportsHmacSecret: Bool
        let clientPinSet: Bool
    }

    private static func getInfo(
        session: CtapHidSession,
        maxDepth: Int
    ) throws -> AuthenticatorInfo {
        let resp = try sendCtap2Command(
            session: session,
            command: 0x04,
            body: Data(),
            maxDepth: maxDepth,
            onStatus: nil,
            deviceLabel: ""
        )
        let extensions = resp.mapValue(forInt: 2)?.arrayValue?.compactMap(\.textValue) ?? []
        let options = resp.mapValue(forInt: 4)
        let clientPinSet = options?.mapValue(forText: "clientPin")?.boolValue ?? false
        return AuthenticatorInfo(
            supportsHmacSecret: extensions.contains("hmac-secret"),
            clientPinSet: clientPinSet
        )
    }

    private static func performKeyAgreement(
        session: CtapHidSession,
        maxDepth: Int
    ) throws -> (platformCose: CtapCborValue, sharedSecret: Data) {
        let body = CtapCbor.encode(.map([
            (.unsigned(1), .unsigned(1)), // pinProtocol = 1
            (.unsigned(2), .unsigned(2))  // subCommand = getKeyAgreement
        ]))
        let resp = try sendCtap2Command(
            session: session,
            command: 0x06,
            body: body,
            maxDepth: maxDepth,
            onStatus: nil,
            deviceLabel: ""
        )
        guard let keyCose = resp.mapValue(forInt: 1) else {
            throw HardwareKeyError.protocolError("getKeyAgreement response missing authenticator public key.")
        }
        let authPub = try Ctap2Parser.parseCoseP256PublicKey(keyCose)
        let ephemeral = P256.KeyAgreement.PrivateKey()
        let platformCose = try Ctap2Parser.encodeCoseP256PublicKey(ephemeral.publicKey)
        let rawShared = try ephemeral.sharedSecretFromKeyAgreement(with: authPub)
        let sharedSecret = rawShared.withUnsafeBytes { Data(SHA256.hash(data: $0)) }
        return (platformCose, sharedSecret)
    }

    private static func obtainPinToken(
        session: CtapHidSession,
        pin: String,
        maxDepth: Int
    ) throws -> Data {
        let agreement = try performKeyAgreement(session: session, maxDepth: maxDepth)
        let platformCose = agreement.platformCose
        var sharedSecret = agreement.sharedSecret
        defer { wipeMutableData(&sharedSecret) }

        var pinUtf8 = Data(pin.utf8)
        defer { wipeMutableData(&pinUtf8) }
        var pinHash16 = Data(SHA256.hash(data: pinUtf8).prefix(16))
        defer { wipeMutableData(&pinHash16) }

        let pinHashEnc = try Ctap2Parser.aes256CbcNoPad(key: sharedSecret, data: pinHash16, encrypt: true)
        let body = CtapCbor.encode(.map([
            (.unsigned(1), .unsigned(1)),        // pinProtocol = 1
            (.unsigned(2), .unsigned(5)),        // subCommand = getPinToken
            (.unsigned(3), platformCose),
            (.unsigned(6), .bytes(pinHashEnc))
        ]))
        let resp = try sendCtap2Command(
            session: session,
            command: 0x06,
            body: body,
            maxDepth: maxDepth,
            onStatus: nil,
            deviceLabel: ""
        )
        guard let encToken = resp.mapValue(forInt: 2)?.bytesValue,
              !encToken.isEmpty,
              encToken.count % kCCBlockSizeAES128 == 0 else {
            throw HardwareKeyError.protocolError("getPinToken response missing encrypted token.")
        }
        return try Ctap2Parser.aes256CbcNoPad(key: sharedSecret, data: encToken, encrypt: false)
    }

    private static func sendCtap2Command(
        session: CtapHidSession,
        command: UInt8,
        body: Data,
        maxDepth: Int,
        onStatus: (@Sendable (String) -> Void)?,
        deviceLabel: String
    ) throws -> CtapCborValue {
        var payload = Data(capacity: 1 + body.count)
        payload.append(command)
        payload.append(body)
        let rawResp = try session.transactCbor(payload: payload, onUpNeeded: {
            if !deviceLabel.isEmpty {
                onStatus?("Touch your security key (\(deviceLabel)) now…")
            }
        })
        guard let statusByte = rawResp.first else {
            throw HardwareKeyError.protocolError("Empty CTAP2 response from security key.")
        }
        guard statusByte == 0x00 else {
            throw Ctap2Parser.mapCtapStatus(statusByte)
        }
        let cborBody = rawResp.dropFirst()
        if cborBody.isEmpty {
            return .map([])
        }
        return try CtapCbor.decode(Data(cborBody), maxDepth: maxDepth)
    }

    // MARK: - CTAPHID Session Plumbing

    private final class CtapHidSession {
        let device: IOHIDDevice
        let inbox = HidReportInbox()
        let reportBuf: UnsafeMutablePointer<UInt8>
        let inboxPtr: UnsafeMutableRawPointer
        let timeoutSeconds: Double
        var cid: Data = broadcastCid

        init(device: IOHIDDevice, timeoutSeconds: Double) throws {
            self.device = device
            self.timeoutSeconds = timeoutSeconds
            self.reportBuf = UnsafeMutablePointer<UInt8>.allocate(capacity: packetSize)
            self.reportBuf.initialize(repeating: 0, count: packetSize)
            self.inboxPtr = Unmanaged.passRetained(inbox).toOpaque()

            let openRc = IOHIDDeviceOpen(device, IOOptionBits(kIOHIDOptionsTypeNone))
            guard openRc == kIOReturnSuccess else {
                Unmanaged<HidReportInbox>.fromOpaque(inboxPtr).release()
                reportBuf.deallocate()
                throw HardwareKeyError.hidAccessFailed(
                    "Unable to open USB FIDO2 HID device (IOReturn \(openRc)). Ensure no other process holds exclusive access."
                )
            }

            let cb: IOHIDReportCallback = { context, result, _, _, _, report, reportLength in
                guard result == kIOReturnSuccess, let context, reportLength > 0 else { return }
                let box = Unmanaged<HidReportInbox>.fromOpaque(context).takeUnretainedValue()
                box.push(Data(bytes: report, count: Int(reportLength)))
            }
            IOHIDDeviceRegisterInputReportCallback(device, reportBuf, CFIndex(packetSize), cb, inboxPtr)
            IOHIDDeviceScheduleWithRunLoop(device, CFRunLoopGetCurrent(), CFRunLoopMode.defaultMode.rawValue)
            do {
                try negotiateChannel()
            } catch {
                close()
                throw error
            }
        }

        func close() {
            IOHIDDeviceRegisterInputReportCallback(device, reportBuf, CFIndex(packetSize), nil, nil)
            IOHIDDeviceUnscheduleFromRunLoop(device, CFRunLoopGetCurrent(), CFRunLoopMode.defaultMode.rawValue)
            IOHIDDeviceClose(device, IOOptionBits(kIOHIDOptionsTypeNone))
            Unmanaged<HidReportInbox>.fromOpaque(inboxPtr).release()
            reportBuf.deallocate()
        }

        private func writePacket(_ packet: Data) throws {
            var padded = Data(count: packetSize)
            padded.replaceSubrange(0..<min(packetSize, packet.count), with: packet.prefix(packetSize))
            let rc: IOReturn = padded.withUnsafeBytes { buf in
                guard let base = buf.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                    return kIOReturnBadArgument
                }
                return IOHIDDeviceSetReport(device, kIOHIDReportTypeOutput, 0, base, CFIndex(packetSize))
            }
            guard rc == kIOReturnSuccess else {
                throw HardwareKeyError.hidAccessFailed("HID write to security key failed (IOReturn \(rc)).")
            }
        }

        private func readPacket(deadline: Date) throws -> Data {
            while Date() < deadline {
                if let pkt = inbox.pop() {
                    return pkt
                }
                CFRunLoopRunInMode(.defaultMode, 0.025, true)
            }
            throw HardwareKeyError.operationDenied("Timed out waiting for response from security key.")
        }

        private func negotiateChannel() throws {
            let nonce = try randomSecureBytes(count: 8)
            var pkt = Data(capacity: packetSize)
            pkt.append(broadcastCid)
            pkt.append(cmdInit)
            pkt.append(0x00)
            pkt.append(0x08)
            pkt.append(nonce)
            try writePacket(pkt)

            let deadline = Date().addingTimeInterval(min(5.0, timeoutSeconds))
            while true {
                let resp = try readPacket(deadline: deadline)
                guard resp.count >= 19,
                      resp.prefix(4) == broadcastCid,
                      resp[4] == cmdInit,
                      resp.subdata(in: 7..<15) == nonce else {
                    continue
                }
                cid = resp.subdata(in: 15..<19)
                return
            }
        }

        func transactCbor(payload: Data, onUpNeeded: () -> Void) throws -> Data {
            // Send init packet + continuation packets.
            let totalLen = payload.count
            var initPkt = Data(capacity: packetSize)
            initPkt.append(cid)
            initPkt.append(cmdCbor)
            initPkt.append(UInt8((totalLen >> 8) & 0xFF))
            initPkt.append(UInt8(totalLen & 0xFF))
            let firstChunk = min(57, totalLen)
            initPkt.append(payload.prefix(firstChunk))
            try writePacket(initPkt)

            var sent = firstChunk
            var seq: UInt8 = 0
            while sent < totalLen {
                var cont = Data(capacity: packetSize)
                cont.append(cid)
                cont.append(seq)
                let end = min(totalLen, sent + 59)
                cont.append(payload.subdata(in: sent..<end))
                try writePacket(cont)
                sent = end
                seq &+= 1
            }

            // Receive init response (handling CTAPHID_KEEPALIVE while user touches key).
            let deadline = Date().addingTimeInterval(timeoutSeconds)
            var expectedLen = 0
            var assembled = Data()
            var notifiedUp = false
            while true {
                let pkt = try readPacket(deadline: deadline)
                guard pkt.count >= 7, pkt.prefix(4) == cid else { continue }
                let cmd = pkt[4]
                if cmd == cmdKeepalive {
                    if pkt.count >= 8, pkt[7] == 0x02, !notifiedUp {
                        notifiedUp = true
                        onUpNeeded()
                    }
                    continue
                }
                if cmd == cmdError {
                    let errByte = pkt.count >= 8 ? pkt[7] : 0x7F
                    throw HardwareKeyError.protocolError(String(format: "CTAPHID error 0x%02x.", errByte))
                }
                if cmd == cmdCbor {
                    expectedLen = (Int(pkt[5]) << 8) | Int(pkt[6])
                    let take = min(expectedLen, max(0, pkt.count - 7))
                    assembled.append(pkt.subdata(in: 7..<(7 + take)))
                    break
                }
            }

            var expectSeq: UInt8 = 0
            while assembled.count < expectedLen {
                let pkt = try readPacket(deadline: deadline)
                guard pkt.count >= 5, pkt.prefix(4) == cid else { continue }
                if pkt[4] == cmdKeepalive { continue }
                guard pkt[4] == expectSeq else {
                    throw HardwareKeyError.protocolError("Out-of-sequence CTAPHID continuation packet.")
                }
                let remaining = expectedLen - assembled.count
                let take = min(remaining, max(0, pkt.count - 5))
                assembled.append(pkt.subdata(in: 5..<(5 + take)))
                expectSeq &+= 1
            }
            return assembled
        }
    }

    private static func withOpenFido2Device<T>(
        target: AttachedHardwareKey?,
        settings: NcmeshSettings,
        work: (CtapHidSession, AttachedHardwareKey) throws -> T
    ) throws -> T {
        let manager = IOHIDManagerCreate(kCFAllocatorDefault, IOOptionBits(kIOHIDOptionsTypeNone))
        let match: [String: Any] = [
            kIOHIDDeviceUsagePageKey: settings.hardwareKey.fido2UsagePage,
            kIOHIDDeviceUsageKey: settings.hardwareKey.fido2Usage
        ]
        IOHIDManagerSetDeviceMatching(manager, match as CFDictionary)
        let openRc = IOHIDManagerOpen(manager, IOOptionBits(kIOHIDOptionsTypeNone))
        guard openRc == kIOReturnSuccess else {
            throw HardwareKeyError.hidAccessFailed("Unable to open macOS IOHIDManager (IOReturn \(openRc)).")
        }
        defer {
            IOHIDManagerClose(manager, IOOptionBits(kIOHIDOptionsTypeNone))
        }
        guard let devices = IOHIDManagerCopyDevices(manager) as? Set<IOHIDDevice>, !devices.isEmpty else {
            throw HardwareKeyError.noDeviceAttached(
                "No FIDO2 hardware security key attached. Plug in a YubiKey, Nitrokey, SoloKey, Titan, or compatible FIDO2 key."
            )
        }

        let pairs: [(IOHIDDevice, AttachedHardwareKey)] = devices.compactMap { dev in
            guard let info = MacHidHardwareKeyMonitor.describeDevice(dev, settings: settings),
                  info.supportsFido2 else { return nil }
            return (dev, info)
        }
        guard !pairs.isEmpty else {
            throw HardwareKeyError.noDeviceAttached("No FIDO2-capable security key found.")
        }

        let chosen: (IOHIDDevice, AttachedHardwareKey)
        if let target {
            if let exact = pairs.first(where: { target.matchesRemoval($0.1) }) {
                chosen = exact
            } else {
                throw HardwareKeyError.noDeviceAttached(
                    "Target security key (\(target.displayName)) is not currently attached."
                )
            }
        } else {
            chosen = pairs[0]
        }

        let session = try CtapHidSession(device: chosen.0, timeoutSeconds: settings.hardwareKey.ctapTimeoutSeconds)
        defer { session.close() }
        return try work(session, chosen.1)
    }

    private static func randomSecureBytes(count: Int) throws -> Data {
        var bytes = Data(count: count)
        let status = bytes.withUnsafeMutableBytes { buf in
            SecRandomCopyBytes(kSecRandomDefault, count, buf.baseAddress!)
        }
        guard status == errSecSuccess else {
            throw HardwareKeyError.protocolError("SecRandomCopyBytes failed with status \(status).")
        }
        return bytes
    }
}

// MARK: - Optional YubiKey OTP Challenge-Response Helper (`ykchalresp`)

public enum MacChalRespClient {
    public static func challengeResponse(
        slot: UInt8,
        challenge: Data,
        settings: NcmeshSettings
    ) throws -> (secret: Data, device: AttachedHardwareKey) {
        guard slot == 1 || slot == 2 else {
            throw HardwareKeyError.protocolError("Challenge-response slot must be 1 or 2.")
        }
        guard let bin = findExecutable(candidates: settings.hardwareKey.ykChalRespSearchPaths) else {
            throw HardwareKeyError.unsupportedDevice(
                "Challenge-response mode requires 'ykchalresp' (install via `brew install ykpers`) or use FIDO2 mode (zero external installs)."
            )
        }
        let attached = MacHidHardwareKeyMonitor.enumerateAttachedKeys(settings: settings)
        let device = attached.first(where: { $0.supportsChalResp })
            ?? AttachedHardwareKey(
                vendorId: String(format: "%04x", settings.hardwareKey.yubicoVendorId),
                productId: "0000",
                serial: readYkInfoSerial(settings: settings),
                product: "YubiKey OTP",
                locationId: nil,
                supportsFido2: false,
                supportsChalResp: true
            )

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: bin)
        proc.arguments = ["-\(slot)", "-H", "-x", "-i-"]

        let stdinPipe = Pipe()
        let stdoutPipe = Pipe()
        let stderrPipe = Pipe()
        proc.standardInput = stdinPipe
        proc.standardOutput = stdoutPipe
        proc.standardError = stderrPipe

        try proc.run()
        let hexChallenge = challenge.map { String(format: "%02x", $0) }.joined()
        if let inputData = (hexChallenge + "\n").data(using: .utf8) {
            stdinPipe.fileHandleForWriting.write(inputData)
        }
        try? stdinPipe.fileHandleForWriting.close()

        let deadline = Date().addingTimeInterval(settings.hardwareKey.chalRespTimeoutSeconds)
        while proc.isRunning && Date() < deadline {
            Thread.sleep(forTimeInterval: 0.05)
        }
        if proc.isRunning {
            proc.terminate()
            throw HardwareKeyError.operationDenied("Timed out waiting for YubiKey challenge-response touch.")
        }

        let outData = stdoutPipe.fileHandleForReading.readDataToEndOfFile()
        let errData = stderrPipe.fileHandleForReading.readDataToEndOfFile()
        guard proc.terminationStatus == 0 else {
            let errMsg = String(data: errData, encoding: .utf8)?
                .trimmingCharacters(in: .whitespacesAndNewlines) ?? "unknown error"
            throw HardwareKeyError.protocolError("ykchalresp failed: \(errMsg)")
        }
        let outHex = (String(data: outData, encoding: .utf8) ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard let secret = decodeHexData(outHex), secret.count >= 16 else {
            throw HardwareKeyError.protocolError("ykchalresp returned invalid response hex.")
        }
        return (secret, device)
    }

    private static func readYkInfoSerial(settings: NcmeshSettings) -> String? {
        guard let bin = findExecutable(candidates: settings.hardwareKey.ykInfoSearchPaths) else {
            return nil
        }
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: bin)
        proc.arguments = ["-q", "-s"]
        let out = Pipe()
        proc.standardOutput = out
        proc.standardError = Pipe()
        guard (try? proc.run()) != nil else { return nil }
        proc.waitUntilExit()
        guard proc.terminationStatus == 0 else { return nil }
        let s = String(data: out.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8)?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return (s?.isEmpty == false) ? s : nil
    }

    private static func findExecutable(candidates: [String]) -> String? {
        let fm = FileManager.default
        for path in candidates where fm.isExecutableFile(atPath: path) {
            return path
        }
        return nil
    }
}

// MARK: - Shared Low-Level Helpers

internal func wipeMutableData(_ data: inout Data) {
    let count = data.count
    guard count > 0 else { return }
    data.withUnsafeMutableBytes { buf in
        if let base = buf.baseAddress?.assumingMemoryBound(to: UInt8.self) {
            ncmesh_vpn_wipe_bytes(base, count)
        }
    }
}

internal func decodeHexData(_ hex: String) -> Data? {
    let clean = hex.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !clean.isEmpty, clean.count % 2 == 0 else { return nil }
    var out = Data(capacity: clean.count / 2)
    var idx = clean.startIndex
    while idx < clean.endIndex {
        let next = clean.index(idx, offsetBy: 2)
        guard let byte = UInt8(clean[idx..<next], radix: 16) else { return nil }
        out.append(byte)
        idx = next
    }
    return out
}
