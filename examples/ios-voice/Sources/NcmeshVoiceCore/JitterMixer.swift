import Foundation
import os

private struct PeerJitterQueue {
    var frames: [[Float]] = []
    var currentFrame: [Float]? = nil
    var offset: Int = 0
    var primed: Bool = false
    var gain: Float = 1.0
    var muted: Bool = false
}

private struct MixerState {
    var peers: [String: PeerJitterQueue] = [:]
    var masterGain: Float = 1.0
}

/// Real-time-safe per-peer jitter buffer and multi-speaker `tanh` soft-clipping mixer.
public final class JitterMixer: @unchecked Sendable {
    private let maxBufferedFrames: Int
    private let prebufferFrames: Int
    private let lock = OSAllocatedUnfairLock(initialState: MixerState())

    public init(maxBufferedFrames: Int = 8, targetMs: Int = 40, frameMs: Int = 20) {
        self.maxBufferedFrames = max(2, maxBufferedFrames)
        self.prebufferFrames = max(1, (targetMs + max(1, frameMs) - 1) / max(1, frameMs))
    }

    public func enqueue(peerId: String, pcm48k: [Float]) {
        guard !pcm48k.isEmpty else { return }
        lock.withLock { state in
            var q = state.peers[peerId] ?? PeerJitterQueue()
            if q.frames.count >= maxBufferedFrames {
                q.frames.removeFirst()
            }
            q.frames.append(pcm48k)
            if !q.primed && q.frames.count >= prebufferFrames {
                q.primed = true
            }
            state.peers[peerId] = q
        }
    }

    public func setPeerGain(peerId: String, gain: Float, muted: Bool) {
        lock.withLock { state in
            var q = state.peers[peerId] ?? PeerJitterQueue()
            q.gain = max(0, min(2.0, gain))
            q.muted = muted
            state.peers[peerId] = q
        }
    }

    public func setMasterGain(_ gain: Float) {
        lock.withLock { state in
            state.masterGain = max(0, min(2.0, gain))
        }
    }

    public func removePeer(_ peerId: String) {
        lock.withLock { state in
            _ = state.peers.removeValue(forKey: peerId)
        }
    }

    public func clear() {
        lock.withLock { state in
            state.peers.removeAll()
        }
    }

    /// Mixes `count` mono Float32 samples into `output` with `tanh` soft clipping.
    public func renderFloat(_ output: UnsafeMutablePointer<Float>, count: Int) {
        for i in 0..<count {
            output[i] = 0
        }
        lock.withLockUnchecked { state in
            let master = state.masterGain
            for key in state.peers.keys {
                guard var q = state.peers[key] else { continue }
                guard q.primed else { continue }

                var written = 0
                while written < count {
                    if q.currentFrame == nil || q.offset >= (q.currentFrame?.count ?? 0) {
                        if q.frames.isEmpty {
                            q.currentFrame = nil
                            q.offset = 0
                            q.primed = false
                            break
                        }
                        q.currentFrame = q.frames.removeFirst()
                        q.offset = 0
                    }
                    guard let frame = q.currentFrame else { break }
                    let avail = frame.count - q.offset
                    let toCopy = min(count - written, avail)
                    if !q.muted && q.gain > 0 {
                        let g = q.gain * master
                        for i in 0..<toCopy {
                            output[written + i] += frame[q.offset + i] * g
                        }
                    }
                    q.offset += toCopy
                    written += toCopy
                }
                state.peers[key] = q
            }
        }
        for i in 0..<count {
            let v = output[i]
            if v != 0 {
                output[i] = tanhf(v)
            }
        }
    }
}
