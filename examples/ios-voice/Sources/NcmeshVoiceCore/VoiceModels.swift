import Foundation

public enum VoiceTab: String, CaseIterable, Identifiable, Sendable {
    case calls = "Calls"
    case contacts = "Contacts"
    case rooms = "Rooms"
    case profile = "Me"

    public var id: String { rawValue }
}

public enum CallDirection: String, Codable, Sendable {
    case incoming
    case outgoing
    case missed
    case room
}

public struct CallHistoryEntry: Codable, Identifiable, Sendable, Equatable {
    public var id: String
    public var title: String
    public var direction: CallDirection
    public var timestampMs: Int64
    public var durationSec: Int64
    public var targetPayload: String

    public init(
        id: String = UUID().uuidString,
        title: String,
        direction: CallDirection,
        timestampMs: Int64 = Int64(Date().timeIntervalSince1970 * 1000),
        durationSec: Int64 = 0,
        targetPayload: String = ""
    ) {
        self.id = id
        self.title = title
        self.direction = direction
        self.timestampMs = timestampMs
        self.durationSec = durationSec
        self.targetPayload = targetPayload
    }
}

public struct SavedContact: Codable, Identifiable, Sendable, Equatable {
    public var name: String
    public var callCard: String

    public var id: String { callCard }

    public init(name: String, callCard: String) {
        self.name = name
        self.callCard = callCard
    }
}

public struct ParticipantSnapshot: Codable, Identifiable, Sendable, Equatable {
    public var peerId: String
    public var name: String
    public var isSelf: Bool
    public var isHost: Bool
    public var muted: Bool
    public var slot: Int
    public var joinSeq: Int
    public var speaking: Bool
    public var level: Int

    public var id: String { peerId.isEmpty ? "\(name)-\(slot)" : peerId }

    enum CodingKeys: String, CodingKey {
        case peerId = "peer_id"
        case name
        case isSelf = "is_self"
        case isHost = "is_host"
        case muted, slot
        case joinSeq = "join_seq"
        case speaking, level
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.peerId = try c.decodeIfPresent(String.self, forKey: .peerId) ?? ""
        self.name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        self.isSelf = try c.decodeIfPresent(Bool.self, forKey: .isSelf) ?? false
        self.isHost = try c.decodeIfPresent(Bool.self, forKey: .isHost) ?? false
        self.muted = try c.decodeIfPresent(Bool.self, forKey: .muted) ?? false
        self.slot = try c.decodeIfPresent(Int.self, forKey: .slot) ?? 0
        self.joinSeq = try c.decodeIfPresent(Int.self, forKey: .joinSeq) ?? 0
        self.speaking = try c.decodeIfPresent(Bool.self, forKey: .speaking) ?? false
        self.level = try c.decodeIfPresent(Int.self, forKey: .level) ?? 0
    }
}

public struct IncomingRingSnapshot: Codable, Sendable, Equatable {
    public var callId: String
    public var callerPeerId: String
    public var callerName: String
    public var roomName: String
    public var rawInvite: String

    enum CodingKeys: String, CodingKey {
        case callId = "call_id"
        case callerPeerId = "caller_peer_id"
        case callerName = "caller_name"
        case roomName = "room_name"
        case rawInvite = "raw_invite"
    }

    public init(
        callId: String = "",
        callerPeerId: String = "",
        callerName: String = "",
        roomName: String = "",
        rawInvite: String = ""
    ) {
        self.callId = callId
        self.callerPeerId = callerPeerId
        self.callerName = callerName
        self.roomName = roomName
        self.rawInvite = rawInvite
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.callId = try c.decodeIfPresent(String.self, forKey: .callId) ?? ""
        self.callerPeerId = try c.decodeIfPresent(String.self, forKey: .callerPeerId) ?? ""
        self.callerName = try c.decodeIfPresent(String.self, forKey: .callerName) ?? ""
        self.roomName = try c.decodeIfPresent(String.self, forKey: .roomName) ?? ""
        self.rawInvite = try c.decodeIfPresent(String.self, forKey: .rawInvite) ?? ""
    }
}

public struct VoiceEventRecord: Codable, Identifiable, Sendable, Equatable {
    public var seq: UInt64
    public var level: String
    public var message: String

    public var id: UInt64 { seq }
}

public struct VoiceStatusSnapshot: Codable, Sendable, Equatable {
    public var state: String
    public var running: Bool
    public var nodeId: String
    public var displayName: String
    public var privateAddress: String
    public var callCard: String
    public var roomName: String
    public var inviteToken: String
    public var shortCallUrl: String
    public var isHost: Bool
    public var locked: Bool
    public var muted: Bool
    public var outgoingTargetName: String
    public var outgoingRingStatus: String
    public var incomingRing: IncomingRingSnapshot?
    public var participants: [ParticipantSnapshot]
    public var txPackets: UInt64
    public var rxPackets: UInt64
    public var txBytes: UInt64
    public var rxBytes: UInt64
    public var forwardedPackets: UInt64
    public var droppedSpoof: UInt64
    public var events: [VoiceEventRecord]

    enum CodingKeys: String, CodingKey {
        case state, running
        case nodeId = "node_id"
        case displayName = "display_name"
        case privateAddress = "private_address"
        case callCard = "call_card"
        case roomName = "room_name"
        case inviteToken = "invite_token"
        case shortCallUrl = "short_call_url"
        case isHost = "is_host"
        case locked, muted
        case outgoingTargetName = "outgoing_target_name"
        case outgoingRingStatus = "outgoing_ring_status"
        case incomingRing = "incoming_ring"
        case participants
        case txPackets = "tx_packets"
        case rxPackets = "rx_packets"
        case txBytes = "tx_bytes"
        case rxBytes = "rx_bytes"
        case forwardedPackets = "forwarded_packets"
        case droppedSpoof = "dropped_spoof"
        case events
    }

    public init(displayName: String = "iPhone") {
        self.state = "offline"
        self.running = false
        self.nodeId = ""
        self.displayName = displayName
        self.privateAddress = ""
        self.callCard = ""
        self.roomName = ""
        self.inviteToken = ""
        self.shortCallUrl = ""
        self.isHost = false
        self.locked = false
        self.muted = false
        self.outgoingTargetName = ""
        self.outgoingRingStatus = ""
        self.incomingRing = nil
        self.participants = []
        self.txPackets = 0
        self.rxPackets = 0
        self.txBytes = 0
        self.rxBytes = 0
        self.forwardedPackets = 0
        self.droppedSpoof = 0
        self.events = []
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.state = try c.decodeIfPresent(String.self, forKey: .state) ?? "offline"
        self.running = try c.decodeIfPresent(Bool.self, forKey: .running) ?? false
        self.nodeId = try c.decodeIfPresent(String.self, forKey: .nodeId) ?? ""
        self.displayName = try c.decodeIfPresent(String.self, forKey: .displayName) ?? "iPhone"
        self.privateAddress = try c.decodeIfPresent(String.self, forKey: .privateAddress) ?? ""
        self.callCard = try c.decodeIfPresent(String.self, forKey: .callCard) ?? ""
        self.roomName = try c.decodeIfPresent(String.self, forKey: .roomName) ?? ""
        self.inviteToken = try c.decodeIfPresent(String.self, forKey: .inviteToken) ?? ""
        self.shortCallUrl = try c.decodeIfPresent(String.self, forKey: .shortCallUrl) ?? ""
        self.isHost = try c.decodeIfPresent(Bool.self, forKey: .isHost) ?? false
        self.locked = try c.decodeIfPresent(Bool.self, forKey: .locked) ?? false
        self.muted = try c.decodeIfPresent(Bool.self, forKey: .muted) ?? false
        self.outgoingTargetName = try c.decodeIfPresent(String.self, forKey: .outgoingTargetName) ?? ""
        self.outgoingRingStatus = try c.decodeIfPresent(String.self, forKey: .outgoingRingStatus) ?? ""
        self.incomingRing = try c.decodeIfPresent(IncomingRingSnapshot.self, forKey: .incomingRing)
        self.participants = try c.decodeIfPresent([ParticipantSnapshot].self, forKey: .participants) ?? []
        self.txPackets = try c.decodeIfPresent(UInt64.self, forKey: .txPackets) ?? 0
        self.rxPackets = try c.decodeIfPresent(UInt64.self, forKey: .rxPackets) ?? 0
        self.txBytes = try c.decodeIfPresent(UInt64.self, forKey: .txBytes) ?? 0
        self.rxBytes = try c.decodeIfPresent(UInt64.self, forKey: .rxBytes) ?? 0
        self.forwardedPackets = try c.decodeIfPresent(UInt64.self, forKey: .forwardedPackets) ?? 0
        self.droppedSpoof = try c.decodeIfPresent(UInt64.self, forKey: .droppedSpoof) ?? 0
        self.events = try c.decodeIfPresent([VoiceEventRecord].self, forKey: .events) ?? []
    }
}

public struct NativeEventEnvelope: Codable, Sendable {
    public var type: String
    public var callId: String?
    public var callerPeerId: String?
    public var callerName: String?
    public var roomName: String?
    public var rawInvite: String?
    public var status: String?
    public var detail: String?
    public var reason: String?
    public var peerId: String?
    public var level: String?
    public var message: String?

    enum CodingKeys: String, CodingKey {
        case type
        case callId = "call_id"
        case callerPeerId = "caller_peer_id"
        case callerName = "caller_name"
        case roomName = "room_name"
        case rawInvite = "raw_invite"
        case status, detail, reason
        case peerId = "peer_id"
        case level, message
    }
}

/// Parity classifier for pinned short links (`https://mymesh.dev/#call=<43>.<43>`),
/// full `ncmesh-voice:` room keys, and `ncmesh-call:` / `ncmesh://` direct call cards.
public enum VoiceAddressClassifier {
    private static let trailingPunctuation = CharacterSet(charactersIn: ")]>\"'.,!;")

    public static func extractNormalizedToken(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let patterns = [
            #"https?://[^\s#]+#call=[A-Za-z0-9_-]{43}\.[A-Za-z0-9_-]{43}(?:&\S+)?"#,
            #"#call=[A-Za-z0-9_-]{43}\.[A-Za-z0-9_-]{43}(?:&\S+)?"#,
            #"ncmesh-voice:\S+"#,
            #"ncmesh-call:\S+"#,
            #"ncmesh://\S+"#,
            #"(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{43}\.[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])"#,
        ]
        for pattern in patterns {
            if let match = firstMatch(pattern, in: trimmed) {
                return match.trimmingTrailing(charactersIn: trailingPunctuation)
            }
        }
        return trimmed
    }

    public static func isShortCallLink(_ raw: String) -> Bool {
        let token = extractNormalizedToken(raw)
        let fullPatterns = [
            #"^https?://[^\s#]+#call=[A-Za-z0-9_-]{43}\.[A-Za-z0-9_-]{43}(?:&\S+)?$"#,
            #"^#call=[A-Za-z0-9_-]{43}\.[A-Za-z0-9_-]{43}(?:&\S+)?$"#,
            #"^[A-Za-z0-9_-]{43}\.[A-Za-z0-9_-]{43}$"#,
        ]
        return fullPatterns.contains { firstMatch($0, in: token) != nil }
    }

    public static func isCallAddress(_ raw: String) -> Bool {
        let token = extractNormalizedToken(raw)
        return token.hasPrefix("ncmesh-call:") || token.hasPrefix("ncmesh://")
    }

    public static func isRoomInvite(_ raw: String) -> Bool {
        let token = extractNormalizedToken(raw)
        return token.hasPrefix("ncmesh-voice:")
            || raw.contains("#room=ncmesh-voice")
            || isShortCallLink(token)
    }

    public static func extractDisplayName(_ raw: String) -> String {
        let token = extractNormalizedToken(raw)
        if token.hasPrefix("ncmesh-call:?") {
            let query = String(token.dropFirst("ncmesh-call:?".count))
            if let val = queryValue(for: "n", in: query), !val.isEmpty {
                return val
            }
        }
        if token.hasPrefix("ncmesh://"), let hashIdx = token.firstIndex(of: "#") {
            let frag = String(token[token.index(after: hashIdx)...])
            let decoded = formDecode(frag).trimmingCharacters(in: .whitespacesAndNewlines)
            if !decoded.isEmpty { return decoded }
        }
        return "Peer"
    }

    public static func extractRoomName(_ raw: String) -> String {
        let token = extractNormalizedToken(raw)
        if isShortCallLink(token) {
            return "Pinned Call"
        }
        if token.hasPrefix("ncmesh-voice:?") {
            let query = String(token.dropFirst("ncmesh-voice:?".count))
            if let val = queryValue(for: "n", in: query), !val.isEmpty {
                return val
            }
        }
        return "Voice Room"
    }

    private static func queryValue(for key: String, in query: String) -> String? {
        for part in query.split(separator: "&") {
            guard let eq = part.firstIndex(of: "=") else { continue }
            let k = String(part[..<eq])
            if k == key {
                let rawVal = String(part[part.index(after: eq)...])
                return formDecode(rawVal).trimmingCharacters(in: .whitespacesAndNewlines)
            }
        }
        return nil
    }

    private static func formDecode(_ raw: String) -> String {
        raw.replacingOccurrences(of: "+", with: " ").removingPercentEncoding ?? raw
    }

    private static func firstMatch(_ pattern: String, in text: String) -> String? {
        guard let re = try? NSRegularExpression(pattern: pattern) else { return nil }
        let range = NSRange(text.startIndex..<text.endIndex, in: text)
        guard let m = re.firstMatch(in: text, range: range),
              let swiftRange = Range(m.range, in: text)
        else { return nil }
        return String(text[swiftRange])
    }
}

private extension String {
    func trimmingTrailing(charactersIn set: CharacterSet) -> String {
        var result = self
        while let last = result.unicodeScalars.last, set.contains(last) {
            result.unicodeScalars.removeLast()
        }
        return result
    }
}
