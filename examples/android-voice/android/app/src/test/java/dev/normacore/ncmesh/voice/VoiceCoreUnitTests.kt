package dev.normacore.ncmesh.voice

import dev.normacore.ncmesh.voice.audio.JitterMixer
import dev.normacore.ncmesh.voice.audio.UlawCodec
import dev.normacore.ncmesh.voice.model.NativeEventEnvelope
import dev.normacore.ncmesh.voice.model.VoiceAddressClassifier
import dev.normacore.ncmesh.voice.model.VoiceStatusSnapshot
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.math.abs

class VoiceCoreUnitTests {
    private val json = Json { ignoreUnknownKeys = true }

    @Test
    fun ulawCodecMatchesBrowserAndRustParity() {
        val samples = shortArrayOf(-24_000, -4_000, -512, 0, 512, 4_000, 24_000)
        val encoded = UlawCodec.encode16kPcm(samples)
        assertEquals(samples.size, encoded.size)
        for (i in samples.indices) {
            val dec = UlawCodec.ulawToLinear(encoded[i])
            if (samples[i] > 0) assertTrue(dec > 0)
            if (samples[i] < 0) assertTrue(dec < 0)
            assertTrue(abs(samples[i] - dec) < 1_000)
        }

        val upsampled = UlawCodec.decode16kTo48kFloat(ByteArray(320) { UlawCodec.linearToUlaw(4_000) })
        assertEquals(960, upsampled.size)
        assertTrue(upsampled.all { it > 0.05f && it < 0.25f })
    }

    @Test
    fun jitterMixerBuffersMixesAndSoftClips() {
        val mixer = JitterMixer(maxBufferedFrames = 8, targetMs = 40, frameMs = 20)
        val frameA = FloatArray(960) { 0.8f }
        val frameB = FloatArray(960) { 0.8f }

        // Needs 2 frames (40ms) to start playback
        mixer.enqueue("peerA", frameA)
        val silent = ShortArray(960)
        mixer.renderPcm16(silent)
        assertEquals(0.toShort(), silent[0])

        mixer.enqueue("peerA", frameA)
        mixer.enqueue("peerB", frameB)
        mixer.enqueue("peerB", frameB)

        val out = ShortArray(960)
        mixer.renderPcm16(out)
        // tanh(1.6) * 32767 ≈ 30199 (soft-clipped strictly below 32767)
        assertTrue(out[100] > 25_000)
        assertTrue(out[100] < Short.MAX_VALUE)

        mixer.setPeerGain("peerA", 1.0f, muted = true)
        mixer.removePeer("peerB")
        val afterMute = ShortArray(960)
        mixer.renderPcm16(afterMute)
        assertEquals(0.toShort(), afterMute[100])
    }

    @Test
    fun addressClassifierDetectsCallCardsRoomInvitesAndNames() {
        val card = "ncmesh-call:?v=1&n=Pixel+Phone&a=priv_abc&r=wss%3A%2F%2Fmesh.normacore.dev"
        val bare = "ncmesh://priv_abc#Alice%20Browser"
        val invite = "ncmesh-voice:?v=2&n=Team&h=priv_abc&t=1234567890123456&r=wss%3A%2F%2Fmesh.normacore.dev"

        assertTrue(VoiceAddressClassifier.isCallAddress(card))
        assertFalse(VoiceAddressClassifier.isRoomInvite(card))
        assertEquals("Pixel Phone", VoiceAddressClassifier.extractDisplayName(card))

        assertTrue(VoiceAddressClassifier.isCallAddress(bare))
        assertEquals("Alice Browser", VoiceAddressClassifier.extractDisplayName(bare))

        assertTrue(VoiceAddressClassifier.isRoomInvite(invite))
        assertFalse(VoiceAddressClassifier.isCallAddress(invite))
        assertEquals("Team", VoiceAddressClassifier.extractRoomName(invite))

        // Chat-pasted text with surrounding words/punctuation extracts cleanly
        val chatMessage = "Join our call now: \"$invite\"!"
        assertTrue(VoiceAddressClassifier.isRoomInvite(chatMessage))
        assertEquals(invite, VoiceAddressClassifier.extractNormalizedToken(chatMessage))
        assertEquals("Team", VoiceAddressClassifier.extractRoomName(chatMessage))

        // Pinned short links from https://mymesh.dev/#call=<43>.<43>
        val secret43 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef0123456789-"
        val pin43 = "0123456789_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef"
        val shortUrl = "https://mymesh.dev/#call=$secret43.$pin43"
        val shortChat = "Tap to join: ($shortUrl)!"
        assertTrue(VoiceAddressClassifier.isShortCallLink(shortUrl))
        assertTrue(VoiceAddressClassifier.isRoomInvite(shortChat))
        assertFalse(VoiceAddressClassifier.isCallAddress(shortUrl))
        assertEquals(shortUrl, VoiceAddressClassifier.extractNormalizedToken(shortChat))
        assertEquals("Pinned Call", VoiceAddressClassifier.extractRoomName(shortUrl))

        val bareCode = "$secret43.$pin43"
        assertTrue(VoiceAddressClassifier.isShortCallLink(bareCode))
        assertTrue(VoiceAddressClassifier.isRoomInvite(bareCode))
    }

    @Test
    fun decodesRustVoiceStatusAndIncomingCallEvent() {
        val statusRaw = """
            {
              "state": "in_call",
              "running": true,
              "node_id": "node123",
              "display_name": "Pixel",
              "call_card": "ncmesh-call:?v=1&n=Pixel&a=priv_1&r=wss%3A%2F%2Fmesh.normacore.dev",
              "room_name": "Browser Call",
              "invite_token": "ncmesh-voice:?v=2&n=Browser+Call&h=priv_1&t=1234567890123456&r=wss%3A%2F%2Fmesh.normacore.dev",
              "short_call_url": "https://mymesh.dev/#call=ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef0123456789-.0123456789_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef",
              "is_host": true,
              "locked": true,
              "muted": false,
              "participants": [
                {"peer_id":"node123","name":"Pixel","is_self":true,"is_host":true,"muted":false,"slot":0,"join_seq":0,"speaking":false,"level":0}
              ],
              "tx_packets": 42,
              "rx_packets": 38
            }
        """.trimIndent()
        val snap = json.decodeFromString<VoiceStatusSnapshot>(statusRaw)
        assertEquals("in_call", snap.state)
        assertEquals(1, snap.participants.size)
        assertEquals(42L, snap.txPackets)
        assertTrue(snap.shortCallUrl.startsWith("https://mymesh.dev/#call="))
        assertTrue(snap.locked)

        val evRaw = """{"type":"incoming_call","call_id":"c1","caller_name":"Alice","room_name":"Sync"}"""
        val ev = json.decodeFromString<NativeEventEnvelope>(evRaw)
        assertEquals("incoming_call", ev.type)
        assertEquals("Alice", ev.callerName)
        assertNotNull(ev.callId)
    }
}
