import Foundation

/// Bit-exact G.711 u-law codec matching `examples/browser-voice/audio.mjs`,
/// `examples/android-voice/rust/src/protocol.rs`, and Android `UlawCodec.kt`.
public enum UlawCodec {
    public static let codecOpus48k: UInt8 = 0
    public static let codecUlaw16k: UInt8 = 1

    private static let bias: Int32 = 0x84
    private static let clip: Int32 = 32_635

    public static func linearToUlaw(_ sample16: Int16) -> UInt8 {
        let s = Int32(sample16)
        let sign: Int32 = s < 0 ? 0x80 : 0
        var pcm: Int32 = s < 0 ? -s : s
        if pcm > clip { pcm = clip }
        pcm += bias

        var exponent: Int32 = 7
        var mask: Int32 = 0x4000
        while (pcm & mask) == 0 && exponent > 0 {
            exponent -= 1
            mask >>= 1
        }
        let mantissa = (pcm >> (exponent + 3)) & 0x0f
        return UInt8(~(sign | (exponent << 4) | mantissa) & 0xff)
    }

    public static func ulawToLinear(_ uByte: UInt8) -> Int16 {
        let u = Int32(~uByte)
        let sign = u & 0x80
        let exponent = (u >> 4) & 0x07
        let mantissa = u & 0x0f
        var sample = ((mantissa << 3) + bias) << exponent
        sample -= bias
        let signed = sign != 0 ? -sample : sample
        if signed > Int32(Int16.max) { return Int16.max }
        if signed < Int32(Int16.min) { return Int16.min }
        return Int16(signed)
    }

    public static func encode16kPcm(_ pcm16: [Int16]) -> Data {
        var out = Data(count: pcm16.count)
        out.withUnsafeMutableBytes { raw in
            let dst = raw.bindMemory(to: UInt8.self)
            for i in 0..<pcm16.count {
                dst[i] = linearToUlaw(pcm16[i])
            }
        }
        return out
    }

    /// Resamples mono Float32 PCM at `inputRate` to `targetSamples` 16 kHz u-law bytes (320 bytes = 20 ms).
    public static func encodeFloatFrame(_ samples: [Float], inputRate: Double, targetSamples: Int = 320) -> Data {
        guard !samples.isEmpty, targetSamples > 0 else { return Data() }
        var out = Data(count: targetSamples)
        let ratio = Double(samples.count) / Double(targetSamples)
        out.withUnsafeMutableBytes { raw in
            let dst = raw.bindMemory(to: UInt8.self)
            for i in 0..<targetSamples {
                let pos = Double(i) * ratio
                let idx = min(samples.count - 1, Int(pos))
                let nextIdx = min(samples.count - 1, idx + 1)
                let frac = Float(pos - Double(idx))
                let v = samples[idx] * (1.0 - frac) + samples[nextIdx] * frac
                let clamped = max(-1.0, min(1.0, v))
                dst[i] = linearToUlaw(Int16(clamped * 32_767.0))
            }
        }
        _ = inputRate
        return out
    }

    /// Decodes 16 kHz u-law payload (320 bytes) and linearly upsamples 3x to 48 kHz Float32 (960 samples).
    public static func decode16kTo48kFloat(_ ulaw: Data) -> [Float] {
        let count = ulaw.count
        guard count > 0 else { return [] }
        var out = [Float](repeating: 0, count: count * 3)
        ulaw.withUnsafeBytes { raw in
            let src = raw.bindMemory(to: UInt8.self)
            for i in 0..<count {
                let s0 = Float(ulawToLinear(src[i])) / 32_768.0
                let s1 = (i + 1 < count) ? (Float(ulawToLinear(src[i + 1])) / 32_768.0) : s0
                let base = i * 3
                out[base] = s0
                out[base + 1] = s0 + (s1 - s0) * (1.0 / 3.0)
                out[base + 2] = s0 + (s1 - s0) * (2.0 / 3.0)
            }
        }
        return out
    }
}
