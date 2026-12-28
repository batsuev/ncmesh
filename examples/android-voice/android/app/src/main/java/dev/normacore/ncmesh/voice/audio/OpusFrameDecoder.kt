package dev.normacore.ncmesh.voice.audio

import android.media.MediaCodec
import android.media.MediaFormat
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Decodes raw 48 kHz mono Opus frames sent by `examples/browser-voice/` (WebCodecs Opus)
 * using Android's built-in `MediaCodec` `"audio/opus"` decoder (`c2.android.opus.decoder`).
 */
class OpusFrameDecoder(
    private val sampleRateHz: Int = 48_000,
    private val timeoutUs: Long = 5_000L,
) {
    private var codec: MediaCodec? = null
    private var failed = false

    fun decode(opusPayload: ByteArray, timestampUs: Long): FloatArray? {
        if (failed || opusPayload.isEmpty()) return null
        val dec = ensureDecoder() ?: return null
        return try {
            val inIdx = dec.dequeueInputBuffer(timeoutUs)
            if (inIdx >= 0) {
                val inBuf = dec.getInputBuffer(inIdx)
                if (inBuf != null) {
                    inBuf.clear()
                    inBuf.put(opusPayload)
                    dec.queueInputBuffer(inIdx, 0, opusPayload.size, timestampUs, 0)
                }
            }
            val info = MediaCodec.BufferInfo()
            var outIdx = dec.dequeueOutputBuffer(info, timeoutUs)
            var result: FloatArray? = null
            while (outIdx >= 0) {
                val outBuf = dec.getOutputBuffer(outIdx)
                if (outBuf != null && info.size > 0) {
                    outBuf.position(info.offset)
                    outBuf.limit(info.offset + info.size)
                    val sampleCount = info.size / 2
                    val floats = FloatArray(sampleCount)
                    val shortBuf = outBuf.order(ByteOrder.LITTLE_ENDIAN).asShortBuffer()
                    for (i in 0 until sampleCount) {
                        floats[i] = shortBuf.get(i) / 32768f
                    }
                    result = if (result == null) floats else result + floats
                }
                dec.releaseOutputBuffer(outIdx, false)
                outIdx = dec.dequeueOutputBuffer(info, 0)
            }
            result
        } catch (_: Throwable) {
            release()
            failed = true
            null
        }
    }

    private fun ensureDecoder(): MediaCodec? {
        codec?.let { return it }
        return try {
            val format = MediaFormat.createAudioFormat(
                MediaFormat.MIMETYPE_AUDIO_OPUS,
                sampleRateHz,
                1,
            )
            // Standard 19-byte RFC 7845 OpusHead header for 48 kHz mono
            val opusHead = ByteBuffer.allocate(19).order(ByteOrder.LITTLE_ENDIAN).apply {
                put("OpusHead".toByteArray(Charsets.US_ASCII))
                put(1.toByte()) // version
                put(1.toByte()) // channel count = 1 (mono)
                putShort(312) // standard 6.5 ms pre-skip @ 48 kHz
                putInt(sampleRateHz)
                putShort(0) // output gain
                put(0.toByte()) // channel mapping family 0
                flip()
            }
            val preSkipNs = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).apply {
                putLong(6_500_000L)
                flip()
            }
            val seekPreRollNs = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).apply {
                putLong(80_000_000L)
                flip()
            }
            format.setByteBuffer("csd-0", opusHead)
            format.setByteBuffer("csd-1", preSkipNs)
            format.setByteBuffer("csd-2", seekPreRollNs)

            val created = MediaCodec.createDecoderByType(MediaFormat.MIMETYPE_AUDIO_OPUS)
            created.configure(format, null, null, 0)
            created.start()
            codec = created
            created
        } catch (_: Throwable) {
            failed = true
            null
        }
    }

    fun release() {
        runCatching {
            codec?.stop()
            codec?.release()
        }
        codec = null
    }
}
