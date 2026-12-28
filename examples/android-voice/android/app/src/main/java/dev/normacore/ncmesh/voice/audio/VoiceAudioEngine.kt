package dev.normacore.ncmesh.voice.audio

import android.annotation.SuppressLint
import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioRecord
import android.media.AudioTrack
import android.media.MediaRecorder
import android.media.audiofx.AcousticEchoCanceler
import android.media.audiofx.AutomaticGainControl
import android.media.audiofx.NoiseSuppressor
import android.os.Process
import dev.normacore.ncmesh.voice.VoiceAppSettings
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.math.min
import kotlin.math.roundToInt
import kotlin.math.sqrt

/**
 * Native Android full-duplex voice engine:
 * - Capture: 16 kHz mono VOICE_COMMUNICATION AudioRecord (20 ms = 320 samples) with hardware
 *   AEC/NS/AGC + VAD hangover -> G.711 u-law 16 kHz (wire-compatible with examples/browser-voice/).
 * - Playback: 48 kHz mono USAGE_VOICE_COMMUNICATION AudioTrack fed by JitterMixer,
 *   decoding BOTH G.711 u-law 16 kHz (codec 1) AND browser WebCodecs Opus 48 kHz (codec 0).
 */
class VoiceAudioEngine(
    private val settings: VoiceAppSettings = VoiceAppSettings.Standard,
    private val onEncodedFrame: (codec: Int, speaking: Boolean, level: Int, payload: ByteArray) -> Unit,
    private val onLocalLevel: (speaking: Boolean, level: Int) -> Unit,
) {
    private val running = AtomicBoolean(false)
    private val muted = AtomicBoolean(false)
    private val onHold = AtomicBoolean(false)

    private val mixer = JitterMixer(
        maxBufferedFrames = settings.jitter.maxBufferedFrames,
        targetMs = settings.jitter.targetMs,
        frameMs = settings.jitter.frameMs,
    )
    private val opusDecoders = ConcurrentHashMap<String, OpusFrameDecoder>()

    private var captureThread: Thread? = null
    private var playbackThread: Thread? = null
    private var aec: AcousticEchoCanceler? = null
    private var ns: NoiseSuppressor? = null
    private var agc: AutomaticGainControl? = null

    @Volatile
    var lastDecodedCodecLabel: String = "G.711 u-law 16k / Opus 48k"
        private set

    fun setMuted(value: Boolean) {
        muted.set(value)
        if (value) onLocalLevel(false, 0)
    }

    fun setOnHold(value: Boolean) {
        onHold.set(value)
        if (value) onLocalLevel(false, 0)
    }

    fun removePeer(peerId: String) {
        mixer.removePeer(peerId)
        opusDecoders.remove(peerId)?.release()
    }

    fun decodeAndEnqueue(peerId: String, codec: Int, seq: Int, payload: ByteArray) {
        if (!running.get() || onHold.get() || payload.isEmpty()) return
        when (codec) {
            settings.audio.codecUlaw16k -> {
                lastDecodedCodecLabel = "G.711 u-law 16k"
                val pcm48k = UlawCodec.decode16kTo48kFloat(payload)
                if (pcm48k.isNotEmpty()) mixer.enqueue(peerId, pcm48k)
            }
            settings.audio.codecOpus48k -> {
                lastDecodedCodecLabel = "Opus 48k (MediaCodec)"
                val dec = opusDecoders.computeIfAbsent(peerId) {
                    OpusFrameDecoder(
                        sampleRateHz = settings.audio.playbackSampleRateHz,
                        timeoutUs = settings.audio.opusDecodeTimeoutUs,
                    )
                }
                val tsUs = (seq.toLong() and 0xffffffffL) * settings.audio.captureFrameMs * 1000L
                val pcm48k = dec.decode(payload, tsUs)
                if (pcm48k != null && pcm48k.isNotEmpty()) mixer.enqueue(peerId, pcm48k)
            }
        }
    }

    @SuppressLint("MissingPermission")
    fun start() {
        if (!running.compareAndSet(false, true)) return
        mixer.clear()

        val capThread = Thread({ runCaptureLoop() }, "ncmesh-voice-capture").apply {
            isDaemon = true
            start()
        }
        val playThread = Thread({ runPlaybackLoop() }, "ncmesh-voice-playback").apply {
            isDaemon = true
            start()
        }
        captureThread = capThread
        playbackThread = playThread
    }

    fun stop() {
        if (!running.compareAndSet(true, false)) return
        captureThread?.interrupt()
        playbackThread?.interrupt()
        runCatching { captureThread?.join(500) }
        runCatching { playbackThread?.join(500) }
        captureThread = null
        playbackThread = null
        releaseEffects()
        mixer.clear()
        for (dec in opusDecoders.values) dec.release()
        opusDecoders.clear()
        onLocalLevel(false, 0)
    }

    @SuppressLint("MissingPermission")
    private fun runCaptureLoop() {
        Process.setThreadPriority(Process.THREAD_PRIORITY_URGENT_AUDIO)
        val rate = settings.audio.captureSampleRateHz
        val frameSamples = settings.audio.captureFrameSamples
        val minBuf = AudioRecord.getMinBufferSize(
            rate,
            AudioFormat.CHANNEL_IN_MONO,
            AudioFormat.ENCODING_PCM_16BIT,
        ).coerceAtLeast(frameSamples * 2 * 4)

        val record = try {
            AudioRecord(
                MediaRecorder.AudioSource.VOICE_COMMUNICATION,
                rate,
                AudioFormat.CHANNEL_IN_MONO,
                AudioFormat.ENCODING_PCM_16BIT,
                minBuf,
            )
        } catch (_: Throwable) {
            return
        }
        if (record.state != AudioRecord.STATE_INITIALIZED) {
            record.release()
            return
        }

        attachHardwareEffects(record.audioSessionId)
        val pcmBuf = ShortArray(frameSamples)
        val ulawBuf = ByteArray(frameSamples)
        var hangover = 0
        var lastSpeaking = false

        try {
            record.startRecording()
            while (running.get() && !Thread.currentThread().isInterrupted) {
                var offset = 0
                while (offset < frameSamples && running.get()) {
                    val read = record.read(pcmBuf, offset, frameSamples - offset)
                    if (read <= 0) break
                    offset += read
                }
                if (offset < frameSamples) continue

                if (muted.get() || onHold.get()) {
                    hangover = 0
                    if (lastSpeaking) {
                        lastSpeaking = false
                        onLocalLevel(false, 0)
                    }
                    continue
                }

                var sumSq = 0.0
                for (i in 0 until frameSamples) {
                    val norm = pcmBuf[i] / 32768.0
                    sumSq += norm * norm
                }
                val rms = sqrt(sumSq / frameSamples).toFloat()
                val level = min(255, (rms * 900f).roundToInt())
                val speaking = if (rms >= settings.audio.vadThreshold) {
                    hangover = settings.audio.vadHangoverFrames
                    true
                } else if (hangover > 0) {
                    hangover -= 1
                    true
                } else {
                    false
                }

                if (speaking != lastSpeaking || speaking) {
                    lastSpeaking = speaking
                    onLocalLevel(speaking, level)
                }

                if (speaking) {
                    UlawCodec.encode16kPcm(pcmBuf, frameSamples, ulawBuf)
                    onEncodedFrame(settings.audio.codecUlaw16k, true, level, ulawBuf.copyOf())
                }
            }
        } catch (_: Throwable) {
            // exit cleanly
        } finally {
            runCatching { record.stop() }
            record.release()
            releaseEffects()
        }
    }

    private fun runPlaybackLoop() {
        Process.setThreadPriority(Process.THREAD_PRIORITY_URGENT_AUDIO)
        val rate = settings.audio.playbackSampleRateHz
        val frameSamples = settings.audio.playbackFrameSamples
        val minBuf = AudioTrack.getMinBufferSize(
            rate,
            AudioFormat.CHANNEL_OUT_MONO,
            AudioFormat.ENCODING_PCM_16BIT,
        ).coerceAtLeast(frameSamples * 2 * 4)

        val track = try {
            AudioTrack.Builder()
                .setAudioAttributes(
                    AudioAttributes.Builder()
                        .setUsage(AudioAttributes.USAGE_VOICE_COMMUNICATION)
                        .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH)
                        .build(),
                )
                .setAudioFormat(
                    AudioFormat.Builder()
                        .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                        .setSampleRate(rate)
                        .setChannelMask(AudioFormat.CHANNEL_OUT_MONO)
                        .build(),
                )
                .setBufferSizeInBytes(minBuf)
                .setTransferMode(AudioTrack.MODE_STREAM)
                .build()
        } catch (_: Throwable) {
            return
        }
        if (track.state != AudioTrack.STATE_INITIALIZED) {
            track.release()
            return
        }

        val outBuf = ShortArray(frameSamples)
        try {
            track.play()
            while (running.get() && !Thread.currentThread().isInterrupted) {
                if (onHold.get()) {
                    outBuf.fill(0)
                } else {
                    mixer.renderPcm16(outBuf)
                }
                track.write(outBuf, 0, frameSamples)
            }
        } catch (_: Throwable) {
            // exit cleanly
        } finally {
            runCatching { track.stop() }
            track.release()
        }
    }

    private fun attachHardwareEffects(audioSessionId: Int) {
        runCatching {
            if (AcousticEchoCanceler.isAvailable()) {
                aec = AcousticEchoCanceler.create(audioSessionId)?.apply { enabled = true }
            }
            if (NoiseSuppressor.isAvailable()) {
                ns = NoiseSuppressor.create(audioSessionId)?.apply { enabled = true }
            }
            if (AutomaticGainControl.isAvailable()) {
                agc = AutomaticGainControl.create(audioSessionId)?.apply { enabled = true }
            }
        }
    }

    private fun releaseEffects() {
        runCatching { aec?.release() }
        runCatching { ns?.release() }
        runCatching { agc?.release() }
        aec = null
        ns = null
        agc = null
    }
}
