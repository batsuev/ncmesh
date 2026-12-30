@preconcurrency import AVFoundation
import Foundation
import NcmeshVoiceCore
import os

private final class PeerOpusDecoder {
    private let opusFormat: AVAudioFormat
    private let pcmFormat: AVAudioFormat
    private let converter: AVAudioConverter

    init?() {
        var asbd = AudioStreamBasicDescription(
            mSampleRate: 48_000,
            mFormatID: kAudioFormatOpus,
            mFormatFlags: 0,
            mBytesPerPacket: 0,
            mFramesPerPacket: 960,
            mBytesPerFrame: 0,
            mChannelsPerFrame: 1,
            mBitsPerChannel: 0,
            mReserved: 0
        )
        guard let opus = AVAudioFormat(streamDescription: &asbd),
              let pcm = AVAudioFormat(standardFormatWithSampleRate: 48_000, channels: 1),
              let conv = AVAudioConverter(from: opus, to: pcm)
        else { return nil }
        self.opusFormat = opus
        self.pcmFormat = pcm
        self.converter = conv
    }

    func decode(_ payload: Data) -> [Float]? {
        guard !payload.isEmpty else { return nil }
        let compressed = AVAudioCompressedBuffer(
            format: opusFormat,
            packetCapacity: 1,
            maximumPacketSize: payload.count
        )
        payload.withUnsafeBytes { raw in
            if let src = raw.baseAddress {
                memcpy(compressed.data, src, payload.count)
            }
        }
        compressed.byteLength = UInt32(payload.count)
        compressed.packetCount = 1
        compressed.packetDescriptions?.pointee = AudioStreamPacketDescription(
            mStartOffset: 0,
            mVariableFramesInPacket: 0,
            mDataByteSize: UInt32(payload.count)
        )

        guard let outBuf = AVAudioPCMBuffer(pcmFormat: pcmFormat, frameCapacity: 960) else { return nil }
        var fed = false
        var convError: NSError?
        let status = converter.convert(to: outBuf, error: &convError) { _, outStatus in
            if fed {
                outStatus.pointee = .noDataNow
                return nil
            }
            fed = true
            outStatus.pointee = .haveData
            return compressed
        }
        guard status != .error, outBuf.frameLength > 0, let channel = outBuf.floatChannelData?[0] else {
            return nil
        }
        return Array(UnsafeBufferPointer(start: channel, count: Int(outBuf.frameLength)))
    }
}

private struct AudioControlState {
    var muted: Bool = false
    var onHold: Bool = false
    var running: Bool = false
    var hangoverRemaining: Int = 0
    var captureAccumulator: [Float] = []
    var lastRxCodecLabel: String = "G.711 u-law 16k / Opus 48k"
}

/// Full-duplex iOS `AVAudioEngine` voice dataplane:
/// - TX: Mic capture -> 20 ms 16 kHz G.711 u-law (320 B/frame) with RMS VAD
/// - RX: Decodes both G.711 u-law 16 kHz and browser WebCodecs Opus 48 kHz -> `JitterMixer` -> `AVAudioSourceNode`
final class VoiceAudioEngine: @unchecked Sendable {
    private let settings: NcmeshVoiceSettings
    private let mixer: JitterMixer
    private let stateLock = OSAllocatedUnfairLock(initialState: AudioControlState())
    private let decoderQueue = DispatchQueue(label: "dev.normacore.ncmesh.voice.opus-decode")
    private var opusDecoders: [String: PeerOpusDecoder] = [:]

    private let onEncodedFrame: @Sendable (UInt8, Bool, UInt8, Data) -> Void
    private let onLocalLevel: @Sendable (Bool, Int) -> Void

    private var engine: AVAudioEngine?
    private var sourceNode: AVAudioSourceNode?

    var lastDecodedCodecLabel: String {
        stateLock.withLock { $0.lastRxCodecLabel }
    }

    init(
        settings: NcmeshVoiceSettings = .standard,
        onEncodedFrame: @escaping @Sendable (UInt8, Bool, UInt8, Data) -> Void,
        onLocalLevel: @escaping @Sendable (Bool, Int) -> Void
    ) {
        self.settings = settings
        self.mixer = JitterMixer(
            maxBufferedFrames: settings.audio.maxBufferedFrames,
            targetMs: settings.audio.jitterTargetMs,
            frameMs: settings.audio.frameDurationMs
        )
        self.onEncodedFrame = onEncodedFrame
        self.onLocalLevel = onLocalLevel
    }

    func configureAudioSession(speaker: Bool) {
        let session = AVAudioSession.sharedInstance()
        do {
            try session.setCategory(
                .playAndRecord,
                mode: .voiceChat,
                options: [.allowBluetooth, .allowBluetoothA2DP]
            )
            try session.setPreferredSampleRate(Double(settings.audio.playbackSampleRate))
            try session.setPreferredIOBufferDuration(Double(settings.audio.frameDurationMs) / 1000.0)
            try session.setActive(true)
            try session.overrideOutputAudioPort(speaker ? .speaker : .none)
        } catch {
            // Audio session configuration best-effort on Simulator / restricted devices
        }
    }

    func setSpeakerEnabled(_ enabled: Bool) {
        try? AVAudioSession.sharedInstance().overrideOutputAudioPort(enabled ? .speaker : .none)
    }

    func setMuted(_ muted: Bool) {
        stateLock.withLock { $0.muted = muted }
    }

    func setOnHold(_ onHold: Bool) {
        stateLock.withLock { $0.onHold = onHold }
        if onHold {
            mixer.clear()
        }
    }

    func start(speaker: Bool = false) {
        let alreadyRunning = stateLock.withLock { state -> Bool in
            if state.running { return true }
            state.running = true
            state.captureAccumulator.removeAll(keepingCapacity: true)
            return false
        }
        if alreadyRunning { return }

        configureAudioSession(speaker: speaker)

        let avEngine = AVAudioEngine()
        guard let playFormat = AVAudioFormat(
            standardFormatWithSampleRate: Double(settings.audio.playbackSampleRate),
            channels: 1
        ) else {
            stateLock.withLock { $0.running = false }
            return
        }

        let mixerRef = mixer
        let lockRef = stateLock
        let srcNode = AVAudioSourceNode(format: playFormat) { _, _, frameCount, audioBufferList -> OSStatus in
            let abl = UnsafeMutableAudioBufferListPointer(audioBufferList)
            guard let buf = abl.first, let mData = buf.mData else { return noErr }
            let outPtr = mData.assumingMemoryBound(to: Float.self)
            let count = Int(frameCount)
            let held = lockRef.withLock { $0.onHold }
            if held {
                memset(outPtr, 0, count * MemoryLayout<Float>.size)
                return noErr
            }
            mixerRef.renderFloat(outPtr, count: count)
            return noErr
        }

        avEngine.attach(srcNode)
        avEngine.connect(srcNode, to: avEngine.mainMixerNode, format: playFormat)

        let inputNode = avEngine.inputNode
        let inputFormat = inputNode.outputFormat(forBus: 0)
        if inputFormat.sampleRate > 0 && inputFormat.channelCount > 0 {
            let chunkSamples = max(160, Int((inputFormat.sampleRate * Double(settings.audio.frameDurationMs)) / 1000.0))
            let vadThreshold = settings.audio.vadThreshold
            let vadHangover = settings.audio.vadHangoverFrames
            let ulawLen = settings.audio.ulawFrameBytes
            let sendCb = onEncodedFrame
            let levelCb = onLocalLevel

            inputNode.installTap(onBus: 0, bufferSize: AVAudioFrameCount(chunkSamples), format: inputFormat) { buffer, _ in
                guard let ch0 = buffer.floatChannelData?[0] else { return }
                let count = Int(buffer.frameLength)
                guard count > 0 else { return }

                let (muted, held, readyFrames) = lockRef.withLockUnchecked { state -> (Bool, Bool, [[Float]]) in
                    if state.muted || state.onHold {
                        state.captureAccumulator.removeAll(keepingCapacity: true)
                        return (state.muted, state.onHold, [])
                    }
                    state.captureAccumulator.append(contentsOf: UnsafeBufferPointer(start: ch0, count: count))
                    var frames: [[Float]] = []
                    while state.captureAccumulator.count >= chunkSamples {
                        frames.append(Array(state.captureAccumulator.prefix(chunkSamples)))
                        state.captureAccumulator.removeFirst(chunkSamples)
                    }
                    return (false, false, frames)
                }

                if muted || held {
                    levelCb(false, 0)
                    return
                }

                for frame in readyFrames {
                    var sumSq: Float = 0
                    for s in frame { sumSq += s * s }
                    let rms = sqrtf(sumSq / Float(frame.count))
                    let speaking = lockRef.withLock { state -> Bool in
                        if rms >= vadThreshold {
                            state.hangoverRemaining = vadHangover
                            return true
                        }
                        if state.hangoverRemaining > 0 {
                            state.hangoverRemaining -= 1
                            return true
                        }
                        return false
                    }
                    let level = min(255, max(0, Int(rms * 900.0)))
                    levelCb(speaking, level)
                    if speaking {
                        let encoded = UlawCodec.encodeFloatFrame(
                            frame,
                            inputRate: inputFormat.sampleRate,
                            targetSamples: ulawLen
                        )
                        sendCb(UlawCodec.codecUlaw16k, true, UInt8(level), encoded)
                    }
                }
            }
        }

        avEngine.prepare()
        do {
            try avEngine.start()
            engine = avEngine
            sourceNode = srcNode
        } catch {
            inputNode.removeTap(onBus: 0)
            stateLock.withLock { $0.running = false }
        }
    }

    func stop() {
        stateLock.withLock {
            $0.running = false
            $0.captureAccumulator.removeAll(keepingCapacity: false)
        }
        if let avEngine = engine {
            avEngine.inputNode.removeTap(onBus: 0)
            avEngine.stop()
            if let src = sourceNode {
                avEngine.detach(src)
            }
        }
        engine = nil
        sourceNode = nil
        mixer.clear()
        decoderQueue.async { [weak self] in
            self?.opusDecoders.removeAll()
        }
        try? AVAudioSession.sharedInstance().setActive(false, options: .notifyOthersOnDeactivation)
    }

    func decodeAndEnqueue(peerId: String, codec: UInt8, payload: Data) {
        let held = stateLock.withLock { $0.onHold }
        if held || payload.isEmpty { return }

        if codec == UlawCodec.codecUlaw16k {
            let pcm48k = UlawCodec.decode16kTo48kFloat(payload)
            if !pcm48k.isEmpty {
                stateLock.withLock { $0.lastRxCodecLabel = "G.711 u-law 16k" }
                mixer.enqueue(peerId: peerId, pcm48k: pcm48k)
            }
            return
        }

        if codec == UlawCodec.codecOpus48k {
            decoderQueue.async { [weak self] in
                guard let self else { return }
                let decoder = self.opusDecoders[peerId] ?? {
                    guard let created = PeerOpusDecoder() else { return nil }
                    self.opusDecoders[peerId] = created
                    return created
                }()
                if let pcm48k = decoder?.decode(payload), !pcm48k.isEmpty {
                    self.stateLock.withLock { $0.lastRxCodecLabel = "Opus 48k (CoreAudio)" }
                    self.mixer.enqueue(peerId: peerId, pcm48k: pcm48k)
                }
            }
        }
    }

    func removePeer(_ peerId: String) {
        mixer.removePeer(peerId)
        decoderQueue.async { [weak self] in
            self?.opusDecoders.removeValue(forKey: peerId)
        }
    }
}
