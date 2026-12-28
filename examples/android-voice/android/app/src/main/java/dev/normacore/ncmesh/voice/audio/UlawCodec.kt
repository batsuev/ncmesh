package dev.normacore.ncmesh.voice.audio

/**
 * Pure-Kotlin G.711 u-law 16 kHz codec matching `examples/browser-voice/audio.mjs`
 * and `examples/android-voice/rust/src/protocol.rs` bit-for-bit.
 */
object UlawCodec {
    private const val ULAW_BIAS = 0x84
    private const val ULAW_CLIP = 32_635

    fun linearToUlaw(sample16: Short): Byte {
        val s = sample16.toInt()
        val sign = if (s < 0) 0x80 else 0
        var pcm = if (s < 0) -s else s
        if (pcm > ULAW_CLIP) pcm = ULAW_CLIP
        pcm += ULAW_BIAS

        var exponent = 7
        var mask = 0x4000
        while ((pcm and mask) == 0 && exponent > 0) {
            exponent -= 1
            mask = mask shr 1
        }
        val mantissa = (pcm shr (exponent + 3)) and 0x0f
        return ((sign or (exponent shl 4) or mantissa).inv() and 0xff).toByte()
    }

    fun ulawToLinear(uByte: Byte): Short {
        val u = uByte.toInt().inv() and 0xff
        val sign = u and 0x80
        val exponent = (u shr 4) and 0x07
        val mantissa = u and 0x0f
        var sample = ((mantissa shl 3) + ULAW_BIAS) shl exponent
        sample -= ULAW_BIAS
        val signed = if (sign != 0) -sample else sample
        return signed.coerceIn(Short.MIN_VALUE.toInt(), Short.MAX_VALUE.toInt()).toShort()
    }

    /** Encodes 16 kHz mono PCM16 (e.g. 320 samples = 20 ms) directly into u-law bytes. */
    fun encode16kPcm(pcm16: ShortArray, count: Int = pcm16.size, out: ByteArray = ByteArray(count)): ByteArray {
        for (i in 0 until count) {
            out[i] = linearToUlaw(pcm16[i])
        }
        return out
    }

    /** Decodes 16 kHz u-law bytes into 48 kHz mono Float32 PCM (3x linear upsampling). */
    fun decode16kTo48kFloat(ulawBytes: ByteArray): FloatArray {
        val n = ulawBytes.size
        if (n == 0) return FloatArray(0)
        val outLen = n * 3
        val out = FloatArray(outLen)
        val ratio = n.toFloat() / outLen.toFloat()
        for (i in 0 until outLen) {
            val pos = i * ratio
            val idx = pos.toInt().coerceAtMost(n - 1)
            val frac = pos - idx
            val c0 = ulawToLinear(ulawBytes[idx]) / 32768f
            val c1 = ulawToLinear(ulawBytes[(idx + 1).coerceAtMost(n - 1)]) / 32768f
            out[i] = c0 + (c1 - c0) * frac
        }
        return out
    }
}
