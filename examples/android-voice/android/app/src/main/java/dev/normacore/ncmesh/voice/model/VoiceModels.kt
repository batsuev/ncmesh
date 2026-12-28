package dev.normacore.ncmesh.voice.model

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

enum class VoiceTab(val label: String) {
    CALLS("Calls"),
    CONTACTS("Contacts"),
    ROOMS("Rooms"),
    PROFILE("Me"),
}

@Serializable
enum class CallDirection {
    INCOMING,
    OUTGOING,
    MISSED,
    ROOM,
}

@Serializable
data class CallHistoryEntry(
    val id: String,
    val title: String,
    val direction: CallDirection,
    val timestampMs: Long,
    val durationSec: Long = 0L,
    val targetPayload: String = "",
)

@Serializable
data class ParticipantSnapshot(
    @SerialName("peer_id") val peerId: String = "",
    val name: String = "",
    @SerialName("is_self") val isSelf: Boolean = false,
    @SerialName("is_host") val isHost: Boolean = false,
    val muted: Boolean = false,
    val slot: Int = 0,
    @SerialName("join_seq") val joinSeq: Int = 0,
    val speaking: Boolean = false,
    val level: Int = 0,
)

@Serializable
data class IncomingRingSnapshot(
    @SerialName("call_id") val callId: String = "",
    @SerialName("caller_peer_id") val callerPeerId: String = "",
    @SerialName("caller_name") val callerName: String = "",
    @SerialName("room_name") val roomName: String = "",
    @SerialName("raw_invite") val rawInvite: String = "",
)

@Serializable
data class VoiceEventRecord(
    val seq: Long = 0,
    val level: String = "info",
    val message: String = "",
)

@Serializable
data class VoiceStatusSnapshot(
    val state: String = "offline",
    val running: Boolean = false,
    @SerialName("node_id") val nodeId: String = "",
    @SerialName("display_name") val displayName: String = "Android",
    @SerialName("private_address") val privateAddress: String = "",
    @SerialName("call_card") val callCard: String = "",
    @SerialName("room_name") val roomName: String = "",
    @SerialName("invite_token") val inviteToken: String = "",
    @SerialName("short_call_url") val shortCallUrl: String = "",
    @SerialName("is_host") val isHost: Boolean = false,
    val locked: Boolean = false,
    val muted: Boolean = false,
    @SerialName("outgoing_target_name") val outgoingTargetName: String = "",
    @SerialName("outgoing_ring_status") val outgoingRingStatus: String = "",
    @SerialName("incoming_ring") val incomingRing: IncomingRingSnapshot? = null,
    val participants: List<ParticipantSnapshot> = emptyList(),
    @SerialName("tx_packets") val txPackets: Long = 0,
    @SerialName("rx_packets") val rxPackets: Long = 0,
    @SerialName("tx_bytes") val txBytes: Long = 0,
    @SerialName("rx_bytes") val rxBytes: Long = 0,
    @SerialName("forwarded_packets") val forwardedPackets: Long = 0,
    @SerialName("dropped_spoof") val droppedSpoof: Long = 0,
    val events: List<VoiceEventRecord> = emptyList(),
)

@Serializable
data class NativeEventEnvelope(
    val type: String = "",
    @SerialName("call_id") val callId: String? = null,
    @SerialName("caller_peer_id") val callerPeerId: String? = null,
    @SerialName("caller_name") val callerName: String? = null,
    @SerialName("room_name") val roomName: String? = null,
    @SerialName("raw_invite") val rawInvite: String? = null,
    val status: String? = null,
    val detail: String? = null,
    val reason: String? = null,
    @SerialName("peer_id") val peerId: String? = null,
    val level: String? = null,
    val message: String? = null,
)

@Serializable
data class SavedContact(
    val name: String,
    val callCard: String,
)

enum class AudioRouteKind(val label: String) {
    EARPIECE("Earpiece"),
    SPEAKER("Speaker"),
    BLUETOOTH("Bluetooth"),
    WIRED_HEADSET("Headset"),
}

data class VoiceUiState(
    val status: VoiceStatusSnapshot = VoiceStatusSnapshot(),
    val seedCustodyLabel: String = "Android Keystore (pending start)",
    val phoneAccountRegistered: Boolean = false,
    val hasMicPermission: Boolean = true,
    val onHold: Boolean = false,
    val audioRoute: AudioRouteKind = AudioRouteKind.EARPIECE,
    val availableRoutes: List<AudioRouteKind> = listOf(AudioRouteKind.EARPIECE, AudioRouteKind.SPEAKER),
    val localSpeaking: Boolean = false,
    val localLevel: Int = 0,
    val callDurationSec: Long = 0,
    val rxCodecLabel: String = "G.711 u-law 16k / Opus 48k",
    val contacts: List<SavedContact> = emptyList(),
    val callHistory: List<CallHistoryEntry> = emptyList(),
    val toast: String? = null,
    val lastError: String? = null,
)

object VoiceAddressClassifier {
    private val VOICE_TOKEN_RE = Regex("""ncmesh-voice:\S+""")
    private val CALL_TOKEN_RE = Regex("""ncmesh-call:\S+""")
    private val MESH_URI_RE = Regex("""ncmesh://\S+""")
    private val SHORT_URL_RE = Regex("""https?://[^\s#]+#call=[A-Za-z0-9_-]{43}\.[A-Za-z0-9_-]{43}(?:&\S+)?""")
    private val SHORT_FRAG_RE = Regex("""#call=[A-Za-z0-9_-]{43}\.[A-Za-z0-9_-]{43}(?:&\S+)?""")
    private val SHORT_BARE_RE = Regex("""(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{43}\.[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])""")

    private fun trimChatPunctuation(s: String): String =
        s.trimEnd(')', ']', '>', '"', '\'', '.', ',', '!', ';')

    fun extractNormalizedToken(raw: String): String {
        val t = raw.trim()
        SHORT_URL_RE.find(t)?.value?.let { return trimChatPunctuation(it) }
        SHORT_FRAG_RE.find(t)?.value?.let { return trimChatPunctuation(it) }
        VOICE_TOKEN_RE.find(t)?.value?.let { return trimChatPunctuation(it) }
        CALL_TOKEN_RE.find(t)?.value?.let { return trimChatPunctuation(it) }
        MESH_URI_RE.find(t)?.value?.let { return trimChatPunctuation(it) }
        SHORT_BARE_RE.find(t)?.value?.let { return it }
        return t
    }

    fun isShortCallLink(raw: String): Boolean {
        val t = extractNormalizedToken(raw)
        return SHORT_URL_RE.matches(t) || SHORT_FRAG_RE.matches(t) || SHORT_BARE_RE.matches(t)
    }

    fun isCallAddress(raw: String): Boolean {
        val t = extractNormalizedToken(raw)
        return t.startsWith("ncmesh-call:") || t.startsWith("ncmesh://")
    }

    fun isRoomInvite(raw: String): Boolean {
        val t = extractNormalizedToken(raw)
        return t.startsWith("ncmesh-voice:") || raw.contains("#room=ncmesh-voice") || isShortCallLink(t)
    }

    fun extractDisplayName(raw: String): String {
        val t = extractNormalizedToken(raw)
        if (t.startsWith("ncmesh-call:?")) {
            val query = t.removePrefix("ncmesh-call:?")
            for (part in query.split('&')) {
                val eq = part.indexOf('=')
                if (eq > 0 && part.substring(0, eq) == "n") {
                    return runCatching {
                        java.net.URLDecoder.decode(part.substring(eq + 1), "UTF-8")
                    }.getOrDefault("Peer").trim().ifEmpty { "Peer" }
                }
            }
        }
        if (t.startsWith("ncmesh://")) {
            val hash = t.indexOf('#')
            if (hash >= 0 && hash + 1 < t.length) {
                return runCatching {
                    java.net.URLDecoder.decode(t.substring(hash + 1), "UTF-8")
                }.getOrDefault("Peer").trim().ifEmpty { "Peer" }
            }
        }
        return "Peer"
    }

    fun extractRoomName(raw: String): String {
        val t = extractNormalizedToken(raw)
        if (isShortCallLink(t)) {
            return "Pinned Call"
        }
        if (t.startsWith("ncmesh-voice:?")) {
            val query = t.removePrefix("ncmesh-voice:?")
            for (part in query.split('&')) {
                val eq = part.indexOf('=')
                if (eq > 0 && part.substring(0, eq) == "n") {
                    return runCatching {
                        java.net.URLDecoder.decode(part.substring(eq + 1), "UTF-8")
                    }.getOrDefault("Voice Room").trim().ifEmpty { "Voice Room" }
                }
            }
        }
        return "Voice Room"
    }
}
