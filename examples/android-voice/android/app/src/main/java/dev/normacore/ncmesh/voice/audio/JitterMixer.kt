package dev.normacore.ncmesh.voice.audio

import kotlin.math.abs
import kotlin.math.max
import kotlin.math.roundToInt
import kotlin.math.tanh

/**
 * Per-peer adaptive jitter buffer + soft-clipping mixer at 48 kHz mono.
 * Mirrors `JitterMixer` in `examples/browser-voice/audio.mjs`.
 */
class JitterMixer(
    private val maxBufferedFrames: Int = 16,
    targetMs: Int = 60,
    frameMs: Int = 20,
) {
    private class PeerQueue {
        val frames = ArrayDeque<FloatArray>()
        var offset = 0
        var gain = 1.0f
        var muted = false
        var started = false
        var lastSample = 0.0f
    }

    private val minStartFrames = max(1, (targetMs.toFloat() / frameMs.toFloat()).roundToInt())
    private val peers = HashMap<String, PeerQueue>()
    private var masterGain = 1.0f

    @Synchronized
    fun enqueue(peerId: String, pcm48k: FloatArray) {
        if (pcm48k.isEmpty()) return
        val q = peers.getOrPut(peerId) { PeerQueue() }
        while (q.frames.size >= maxBufferedFrames) {
            q.frames.removeFirst()
            q.offset = 0
        }
        q.frames.addLast(pcm48k)
        if (!q.started && q.frames.size >= minStartFrames) {
            q.started = true
        }
    }

    @Synchronized
    fun setPeerGain(peerId: String, gain: Float, muted: Boolean) {
        val q = peers.getOrPut(peerId) { PeerQueue() }
        q.gain = gain.coerceIn(0.0f, 2.0f)
        q.muted = muted
    }

    @Synchronized
    fun setMasterGain(gain: Float) {
        masterGain = gain.coerceIn(0.0f, 2.0f)
    }

    @Synchronized
    fun removePeer(peerId: String) {
        peers.remove(peerId)
    }

    @Synchronized
    fun clear() {
        peers.clear()
    }

    @Synchronized
    fun renderPcm16(outPcm: ShortArray) {
        val mix = FloatArray(outPcm.size)
        for (q in peers.values) {
            if (!q.started) continue
            for (i in mix.indices) {
                if (q.frames.isEmpty()) {
                    q.lastSample *= 0.92f
                    if (!q.muted) mix[i] += q.lastSample * q.gain
                    if (abs(q.lastSample) < 1e-4f) {
                        q.lastSample = 0f
                        q.started = false
                        break
                    }
                    continue
                }
                val cur = q.frames.first()
                val sample = cur[q.offset]
                q.offset += 1
                if (q.offset >= cur.size) {
                    q.frames.removeFirst()
                    q.offset = 0
                }
                q.lastSample = sample
                if (!q.muted) mix[i] += sample * q.gain
            }
        }
        for (i in outPcm.indices) {
            val clipped = tanh((mix[i] * masterGain).toDouble()).toFloat()
            outPcm[i] = (clipped * 32767f).roundToInt()
                .coerceIn(Short.MIN_VALUE.toInt(), Short.MAX_VALUE.toInt())
                .toShort()
        }
    }
}
