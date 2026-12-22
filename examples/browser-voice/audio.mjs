// Browser audio codec, capture, and playback engine:
// - Uses AudioWorklet on https:// / localhost; automatically falls back to
//   ScriptProcessorNode + JitterMixer on opaque origins (e.g. file://).
// - Prefers native WebCodecs Opus (48 kHz mono, 20 ms, ~32 kbps, DTX + FEC)
//   when AudioContext runs at 48 kHz; falls back seamlessly to pure-JS
//   G.711 u-law 16 kHz with arbitrary sample-rate resampling.
// - Connects directly to AudioContext.destination (with native AudioContext.setSinkId
//   for mobile/desktop output switching, falling back to a mounted <audio> element
//   only on browsers without AudioContext.setSinkId).

import { CODEC_OPUS_48K, CODEC_ULAW_16K } from './protocol.mjs';
import { defaultSettings } from './settings.mjs';

// --- Pure-JS G.711 u-law 16 kHz codec (supports any AudioContext sample rate) ---

const ULAW_BIAS = 0x84;
const ULAW_CLIP = 32635;

export function linearToUlaw(sample16) {
  let sign = (sample16 >> 8) & 0x80;
  let pcm = sign ? -sample16 : sample16;
  if (pcm > ULAW_CLIP) pcm = ULAW_CLIP;
  pcm += ULAW_BIAS;

  let exponent = 7;
  for (let mask = 0x4000; (pcm & mask) === 0 && exponent > 0; mask >>= 1) {
    exponent -= 1;
  }
  const mantissa = (pcm >> (exponent + 3)) & 0x0f;
  return (~(sign | (exponent << 4) | mantissa)) & 0xff;
}

export function ulawToLinear(uByte) {
  const u = ~uByte & 0xff;
  const sign = u & 0x80;
  const exponent = (u >> 4) & 0x07;
  const mantissa = u & 0x0f;
  let sample = ((mantissa << 3) + ULAW_BIAS) << exponent;
  sample -= ULAW_BIAS;
  return sign ? -sample : sample;
}

// Resample mono Float32 PCM at `inSampleRate` -> 16 kHz u-law Uint8Array (320 bytes for 20 ms).
export function encodeUlawFrame(pcm, inSampleRate = 48_000, outSamples = 320) {
  if (inSampleRate === 48_000 && pcm.length === outSamples * 3) {
    const out = new Uint8Array(outSamples);
    for (let i = 0; i < outSamples; i += 1) {
      const avg = (pcm[i * 3] + pcm[i * 3 + 1] + pcm[i * 3 + 2]) / 3;
      const clamped = Math.max(-1, Math.min(1, avg));
      out[i] = linearToUlaw(Math.round(clamped * 32767));
    }
    return out;
  }
  const out = new Uint8Array(outSamples);
  const ratio = pcm.length / outSamples;
  for (let i = 0; i < outSamples; i += 1) {
    const pos = i * ratio;
    const idx = Math.floor(pos);
    const frac = pos - idx;
    const s0 = pcm[Math.min(idx, pcm.length - 1)] ?? 0;
    const s1 = pcm[Math.min(idx + 1, pcm.length - 1)] ?? s0;
    const sample = Math.max(-1, Math.min(1, s0 + (s1 - s0) * frac));
    out[i] = linearToUlaw(Math.round(sample * 32767));
  }
  return out;
}

export function encodeUlawFrame48k(pcm48k) {
  return encodeUlawFrame(pcm48k, 48_000, Math.floor(pcm48k.length / 3));
}

// Decode 16 kHz u-law Uint8Array -> mono Float32 at `outSampleRate`.
export function decodeUlawFrame(ulawBytes, outSampleRate = 48_000) {
  const n = ulawBytes.length;
  if (n === 0) return new Float32Array(0);
  const outLen = Math.max(1, Math.round((n * outSampleRate) / 16_000));
  const out = new Float32Array(outLen);
  const ratio = n / outLen;
  for (let i = 0; i < outLen; i += 1) {
    const pos = i * ratio;
    const idx = Math.floor(pos);
    const frac = pos - idx;
    const c0 = ulawToLinear(ulawBytes[Math.min(idx, n - 1)]) / 32768;
    const c1 = ulawToLinear(ulawBytes[Math.min(idx + 1, n - 1)]) / 32768;
    out[i] = c0 + (c1 - c0) * frac;
  }
  return out;
}

export function decodeUlawFrameTo48k(ulawBytes) {
  return decodeUlawFrame(ulawBytes, 48_000);
}

// Safely extract mono Float32 PCM from any WebCodecs AudioData format/channel layout,
// resampling linearly if `targetSampleRate` differs from `audioData.sampleRate`.
export function extractMonoFloat32(audioData, targetSampleRate = 0) {
  const frames = audioData.numberOfFrames;
  const channels = Math.max(1, audioData.numberOfChannels || 1);
  const fmt = audioData.format || 'f32-planar';

  let mono;
  if (fmt === 'f32-planar') {
    mono = new Float32Array(frames);
    audioData.copyTo(mono, { planeIndex: 0 });
  } else if (fmt === 'f32') {
    const raw = new Float32Array(frames * channels);
    audioData.copyTo(raw, { planeIndex: 0 });
    if (channels === 1) {
      mono = raw;
    } else {
      mono = new Float32Array(frames);
      for (let i = 0; i < frames; i += 1) mono[i] = raw[i * channels];
    }
  } else if (fmt === 's16-planar') {
    const raw = new Int16Array(frames);
    audioData.copyTo(raw, { planeIndex: 0 });
    mono = new Float32Array(frames);
    for (let i = 0; i < frames; i += 1) mono[i] = raw[i] / 32768;
  } else if (fmt === 's16') {
    const raw = new Int16Array(frames * channels);
    audioData.copyTo(raw, { planeIndex: 0 });
    mono = new Float32Array(frames);
    for (let i = 0; i < frames; i += 1) mono[i] = raw[i * channels] / 32768;
  } else {
    mono = new Float32Array(frames);
    audioData.copyTo(mono, { planeIndex: 0, format: 'f32-planar' });
  }

  const srcRate = audioData.sampleRate || 0;
  if (targetSampleRate > 0 && srcRate > 0 && srcRate !== targetSampleRate && mono.length > 0) {
    const outLen = Math.max(1, Math.round((mono.length * targetSampleRate) / srcRate));
    const out = new Float32Array(outLen);
    const ratio = mono.length / outLen;
    for (let i = 0; i < outLen; i += 1) {
      const pos = i * ratio;
      const idx = Math.floor(pos);
      const frac = pos - idx;
      const s0 = mono[Math.min(idx, mono.length - 1)];
      const s1 = mono[Math.min(idx + 1, mono.length - 1)];
      out[i] = s0 + (s1 - s0) * frac;
    }
    return out;
  }
  return mono;
}

export async function detectOpusSupport(settings = defaultSettings) {
  if (typeof globalThis.AudioEncoder !== 'function' || typeof globalThis.AudioDecoder !== 'function') {
    return false;
  }
  try {
    const cfg = settings.audio();
    const enc = await globalThis.AudioEncoder.isConfigSupported({
      codec: 'opus',
      sampleRate: cfg.sampleRate,
      numberOfChannels: 1,
      bitrate: cfg.opusBitrate,
    });
    const dec = await globalThis.AudioDecoder.isConfigSupported({
      codec: 'opus',
      sampleRate: cfg.sampleRate,
      numberOfChannels: 1,
    });
    return Boolean(enc?.supported && dec?.supported);
  } catch {
    return false;
  }
}

function utf8ToBase64(text) {
  const bytes = new TextEncoder().encode(text);
  let bin = '';
  for (let i = 0; i < bytes.length; i += 1) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

// Pure-JS per-peer jitter buffer + mixer used by the ScriptProcessorNode fallback
// (automatically engaged when AudioWorklet cannot load, e.g. opaque file:// origins).
export class JitterMixer {
  #peers = new Map();
  #maxFrames;
  #minStartFrames;
  #masterGain = 1.0;

  constructor({ maxBufferedFrames = 16, targetMs = 60 } = {}) {
    this.#maxFrames = maxBufferedFrames;
    this.#minStartFrames = Math.max(1, Math.round(targetMs / 20));
  }

  enqueue(peerId, pcm) {
    let p = this.#peers.get(peerId);
    if (!p) {
      p = { queue: [], offset: 0, gain: 1.0, muted: false, started: false, lastSample: 0 };
      this.#peers.set(peerId, p);
    }
    if (p.queue.length >= this.#maxFrames) {
      p.queue.shift();
      p.offset = 0;
    }
    p.queue.push(pcm);
    if (!p.started && p.queue.length >= this.#minStartFrames) {
      p.started = true;
    }
  }

  setPeerGain(peerId, gain, muted) {
    let p = this.#peers.get(peerId);
    if (!p) {
      p = { queue: [], offset: 0, gain: 1.0, muted: false, started: false, lastSample: 0 };
      this.#peers.set(peerId, p);
    }
    if (typeof gain === 'number') p.gain = Math.max(0, Math.min(2, gain));
    if (typeof muted === 'boolean') p.muted = muted;
  }

  setMasterGain(gain) {
    this.#masterGain = Math.max(0, Math.min(2, Number(gain)));
  }

  removePeer(peerId) {
    this.#peers.delete(peerId);
  }

  render(outL, outR) {
    outL.fill(0);
    for (const p of this.#peers.values()) {
      if (!p.started) continue;
      for (let i = 0; i < outL.length; i += 1) {
        if (p.queue.length === 0) {
          p.lastSample *= 0.92;
          if (!p.muted) outL[i] += p.lastSample * p.gain;
          if (Math.abs(p.lastSample) < 1e-4) {
            p.lastSample = 0;
            p.started = false;
            break;
          }
          continue;
        }
        const cur = p.queue[0];
        const sample = cur[p.offset];
        p.offset += 1;
        if (p.offset >= cur.length) {
          p.queue.shift();
          p.offset = 0;
        }
        p.lastSample = sample;
        if (!p.muted) outL[i] += sample * p.gain;
      }
    }
    for (let i = 0; i < outL.length; i += 1) {
      const mixed = Math.tanh(outL[i] * this.#masterGain);
      outL[i] = mixed;
      if (outR) outR[i] = mixed;
    }
  }
}

export class VoiceAudioEngine {
  #settings;
  #ctx = null;
  #useWorklet = false;
  #fallbackMixer = null;
  #fallbackClock = null;
  #silentSink = null;
  #mediaStream = null;
  #sourceNode = null;
  #captureNode = null;
  #playbackNode = null;
  #destNode = null;
  #outputEl = null;
  #sinkId = '';
  #opusEncoder = null;
  #opusDecoders = new Map();
  #codecId = CODEC_ULAW_16K;
  #timestampUs = 0;
  #pendingLevel = 0;
  #muted = false;
  #pttActive = false;
  #vadThreshold = 0.012;
  #decodedFrames = 0;
  #encodedFrames = 0;

  onEncodedFrame = null; // ({ codec, speaking, level, payload })
  onLocalLevel = null; // ({ level, speaking })
  onLog = null; // (level, message)

  constructor(settings = defaultSettings) {
    this.#settings = settings;
    this.#vadThreshold = settings.audio().vadThreshold;
  }

  // Call synchronously inside a click/submit handler before any async network awaits
  // so mobile/desktop browsers grant user-gesture audio unlock immediately.
  unlockContext() {
    if (this.#ctx) {
      if (this.#ctx.state === 'suspended') {
        void this.#ctx.resume().catch(() => {});
      }
      return;
    }
    const audioCfg = this.#settings.audio();
    this.#ctx = new AudioContext({
      sampleRate: audioCfg.sampleRate,
      latencyHint: 'interactive',
    });
    // Auto-resume if iOS Safari / mobile OS temporarily suspends or interrupts audio.
    this.#ctx.onstatechange = () => {
      if (this.#ctx && (this.#ctx.state === 'suspended' || this.#ctx.state === 'interrupted')) {
        void this.#ctx.resume().catch(() => {});
      }
    };
    if (this.#ctx.state === 'suspended') {
      void this.#ctx.resume().catch(() => {});
    }
  }

  get codecName() {
    const mode = this.#useWorklet ? 'Worklet' : 'Fallback';
    const rate = this.#ctx ? `${Math.round(this.#ctx.sampleRate / 1000)}k` : '48k';
    const base = this.#codecId === CODEC_OPUS_48K ? 'Opus 48k' : 'G.711 u-law 16k';
    return `${base} (${mode} · ${rate})`;
  }

  get codecId() {
    return this.#codecId;
  }

  get stats() {
    return {
      encodedFrames: this.#encodedFrames,
      decodedFrames: this.#decodedFrames,
      contextState: this.#ctx?.state ?? 'closed',
      sampleRate: this.#ctx?.sampleRate ?? 0,
      useWorklet: this.#useWorklet,
    };
  }

  async start({ deviceId } = {}) {
    const audioCfg = this.#settings.audio();
    const jitterCfg = this.#settings.jitter();

    this.unlockContext();
    if (this.#ctx.state === 'suspended') {
      await this.#ctx.resume();
    }

    // Only use 48 kHz WebCodecs Opus when AudioContext runs at 48 kHz; otherwise
    // G.711 u-law resamples cleanly to/from any hardware sample rate.
    const useOpus =
      this.#ctx.sampleRate === audioCfg.sampleRate && (await detectOpusSupport(this.#settings));
    this.#codecId = useOpus ? CODEC_OPUS_48K : CODEC_ULAW_16K;

    this.#useWorklet = false;
    if (this.#ctx.audioWorklet && typeof AudioWorkletNode === 'function') {
      try {
        const workletUrl =
          typeof globalThis.__NCMESH_VOICE_WORKLET__ === 'string'
            ? `data:text/javascript;base64,${utf8ToBase64(globalThis.__NCMESH_VOICE_WORKLET__)}`
            : new URL('./worklet.js', import.meta.url);
        await this.#ctx.audioWorklet.addModule(workletUrl);
        this.#playbackNode = new AudioWorkletNode(this.#ctx, 'ncmesh-playback-processor', {
          numberOfInputs: 0,
          numberOfOutputs: 1,
          outputChannelCount: [2],
          processorOptions: {
            maxBufferedFrames: jitterCfg.maxBufferedFrames,
            targetMs: jitterCfg.targetMs,
            maxActiveSpeakers: audioCfg.maxActiveSpeakers,
          },
        });
        this.#useWorklet = true;
      } catch (err) {
        this.#useWorklet = false;
        this.onLog?.('warn', `AudioWorklet unavailable (${err?.message ?? err}); using fallback mixer`);
      }
    }

    if (!this.#useWorklet) {
      this.#fallbackMixer = new JitterMixer({
        maxBufferedFrames: jitterCfg.maxBufferedFrames,
        targetMs: jitterCfg.targetMs,
      });
      const proc = this.#ctx.createScriptProcessor(1024, 1, 2);
      proc.onaudioprocess = (ev) => {
        this.#fallbackMixer?.render(
          ev.outputBuffer.getChannelData(0),
          ev.outputBuffer.getChannelData(1),
        );
      };
      // Feed a zero-valued ConstantSourceNode into the ScriptProcessorNode so
      // Chromium/Safari ALWAYS pump onaudioprocess continuously.
      const clock = this.#ctx.createConstantSource();
      clock.offset.value = 0;
      clock.connect(proc);
      clock.start();
      this.#fallbackClock = clock;
      this.#playbackNode = proc;
    }

    // Connect directly to ctx.destination by default (lowest latency, works on
    // every browser including file://, and supports AudioContext.setSinkId natively).
    this.#playbackNode.connect(this.#ctx.destination);

    if (useOpus) {
      this.#initOpusEncoder();
    }

    await this.attachMicrophone(deviceId);
  }

  #cleanupOutputEl() {
    if (this.#outputEl) {
      try {
        this.#outputEl.pause();
        this.#outputEl.srcObject = null;
        this.#outputEl.remove();
      } catch {
        // ignore
      }
      this.#outputEl = null;
    }
    if (this.#destNode) {
      try {
        this.#destNode.disconnect();
      } catch {
        // ignore
      }
      this.#destNode = null;
    }
  }

  get supportsOutputSelection() {
    const canAudioElSink =
      typeof HTMLMediaElement !== 'undefined' &&
      typeof HTMLMediaElement.prototype?.setSinkId === 'function';
    return (
      typeof this.#ctx?.setSinkId === 'function' ||
      canAudioElSink ||
      typeof navigator?.mediaDevices?.selectAudioOutput === 'function'
    );
  }

  get outputDeviceId() {
    return this.#sinkId;
  }

  async setOutputDevice(deviceId) {
    const id = String(deviceId ?? '');
    this.#sinkId = id;
    if (!this.#ctx || !this.#playbackNode) return false;

    // 1. Prefer native AudioContext.setSinkId (Chrome 110+ desktop & Android).
    if (typeof this.#ctx.setSinkId === 'function') {
      await this.#ctx.setSinkId(id);
      return true;
    }

    // 2. Fallback: route playback through MediaStreamAudioDestinationNode -> mounted <audio>.
    if (
      typeof document !== 'undefined' &&
      typeof this.#ctx.createMediaStreamDestination === 'function' &&
      typeof HTMLMediaElement !== 'undefined' &&
      typeof HTMLMediaElement.prototype?.setSinkId === 'function'
    ) {
      if (!this.#outputEl) {
        this.#playbackNode.disconnect();
        this.#destNode = this.#ctx.createMediaStreamDestination();
        this.#playbackNode.connect(this.#destNode);
        const el = document.createElement('audio');
        el.autoplay = true;
        el.playsInline = true;
        el.setAttribute('playsinline', '');
        el.style.display = 'none';
        el.srcObject = this.#destNode.stream;
        document.body.appendChild(el);
        this.#outputEl = el;
      }
      await this.#outputEl.setSinkId(id);
      await this.#outputEl.play();
      return true;
    }

    return false;
  }

  async pickSystemOutput() {
    if (typeof navigator?.mediaDevices?.selectAudioOutput !== 'function') {
      return null;
    }
    const device = await navigator.mediaDevices.selectAudioOutput();
    if (device?.deviceId) {
      await this.setOutputDevice(device.deviceId);
    }
    return device;
  }

  async attachMicrophone(deviceId) {
    if (!this.#ctx) return;
    if (this.#mediaStream) {
      for (const track of this.#mediaStream.getTracks()) track.stop();
      this.#mediaStream = null;
    }
    this.#sourceNode?.disconnect();
    this.#captureNode?.disconnect();
    this.#silentSink?.disconnect();
    this.#silentSink = null;

    const audioCfg = this.#settings.audio();
    const constraints = {
      audio: {
        ...(deviceId ? { deviceId: { exact: deviceId } } : {}),
        echoCancellation: true,
        noiseSuppression: true,
        autoGainControl: true,
        channelCount: 1,
      },
      video: false,
    };
    this.#mediaStream = await navigator.mediaDevices.getUserMedia(constraints);
    this.#sourceNode = this.#ctx.createMediaStreamSource(this.#mediaStream);
    const frameSamples = Math.round((this.#ctx.sampleRate * audioCfg.frameDurationMs) / 1000);

    if (this.#useWorklet) {
      this.#captureNode = new AudioWorkletNode(this.#ctx, 'ncmesh-capture-processor', {
        numberOfInputs: 1,
        numberOfOutputs: 0,
        channelCount: 1,
        processorOptions: {
          frameSamples,
          vadThreshold: this.#vadThreshold,
          vadHangoverFrames: audioCfg.vadHangoverFrames,
        },
      });
      this.#captureNode.port.postMessage({
        muted: this.#muted,
        pttActive: this.#pttActive,
        vadThreshold: this.#vadThreshold,
      });
      this.#captureNode.port.onmessage = (e) => {
        const msg = e.data;
        if (!msg) return;
        this.onLocalLevel?.({ level: msg.level, speaking: msg.speaking });
        if (msg.type === 'frame' && msg.pcm) {
          this.#encodeCapturedFrame(msg.pcm, msg.level);
        }
      };
      this.#sourceNode.connect(this.#captureNode);
      return;
    }

    // ScriptProcessorNode capture fallback (mirrors worklet.js VAD + 20 ms framing).
    const hangoverMax = audioCfg.vadHangoverFrames;
    let frameBuf = new Float32Array(frameSamples);
    let offset = 0;
    let hangover = 0;

    const proc = this.#ctx.createScriptProcessor(1024, 1, 1);
    proc.onaudioprocess = (ev) => {
      const ch = ev.inputBuffer.getChannelData(0);
      let idx = 0;
      while (idx < ch.length) {
        const take = Math.min(ch.length - idx, frameSamples - offset);
        frameBuf.set(ch.subarray(idx, idx + take), offset);
        offset += take;
        idx += take;

        if (offset === frameSamples) {
          let sumSq = 0;
          for (let i = 0; i < frameSamples; i += 1) {
            sumSq += frameBuf[i] * frameBuf[i];
          }
          const rms = Math.sqrt(sumSq / frameSamples);
          const level = Math.min(255, Math.round(rms * 900));
          const active = !this.#muted || this.#pttActive;

          let speaking = false;
          if (active) {
            if (this.#pttActive || rms >= this.#vadThreshold) {
              hangover = hangoverMax;
              speaking = true;
            } else if (hangover > 0) {
              hangover -= 1;
              speaking = true;
            }
          } else {
            hangover = 0;
          }

          this.onLocalLevel?.({ level: active ? level : 0, speaking });
          if (speaking) {
            const outPcm = frameBuf;
            frameBuf = new Float32Array(frameSamples);
            this.#encodeCapturedFrame(outPcm, level);
          }
          offset = 0;
        }
      }
    };

    const silent = this.#ctx.createGain();
    silent.gain.value = 0;
    this.#captureNode = proc;
    this.#silentSink = silent;
    this.#sourceNode.connect(proc);
    proc.connect(silent);
    silent.connect(this.#ctx.destination);
  }

  #initOpusEncoder() {
    const cfg = this.#settings.audio();
    try {
      this.#opusEncoder = new AudioEncoder({
        output: (chunk) => {
          const payload = new Uint8Array(chunk.byteLength);
          chunk.copyTo(payload);
          this.#encodedFrames += 1;
          this.onEncodedFrame?.({
            codec: CODEC_OPUS_48K,
            speaking: true,
            level: this.#pendingLevel,
            payload,
          });
        },
        error: (err) => {
          this.onLog?.('warn', `Opus encoder error (${err?.message ?? err}); switching to G.711 u-law`);
          this.#codecId = CODEC_ULAW_16K;
          this.#opusEncoder = null;
        },
      });
      this.#opusEncoder.configure({
        codec: 'opus',
        sampleRate: cfg.sampleRate,
        numberOfChannels: 1,
        bitrate: cfg.opusBitrate,
        opus: {
          frameDuration: cfg.frameDurationMs * 1000,
          usedtx: true,
          useinbandfec: true,
        },
      });
    } catch (err) {
      this.onLog?.('warn', `Opus encoder init failed (${err?.message ?? err}); using G.711 u-law`);
      this.#codecId = CODEC_ULAW_16K;
      this.#opusEncoder = null;
    }
  }

  #encodeCapturedFrame(pcm, level) {
    this.#pendingLevel = level;
    const sampleRate = this.#ctx?.sampleRate ?? this.#settings.audio().sampleRate;
    if (
      this.#codecId === CODEC_OPUS_48K &&
      sampleRate === this.#settings.audio().sampleRate &&
      this.#opusEncoder?.state === 'configured'
    ) {
      try {
        const audioData = new AudioData({
          format: 'f32',
          sampleRate,
          numberOfFrames: pcm.length,
          numberOfChannels: 1,
          timestamp: this.#timestampUs,
          data: pcm,
        });
        this.#timestampUs += this.#settings.audio().frameDurationMs * 1000;
        this.#opusEncoder.encode(audioData);
        audioData.close();
        return;
      } catch (err) {
        this.onLog?.('warn', `Opus encode failed (${err?.message ?? err}); switching to G.711 u-law`);
        this.#codecId = CODEC_ULAW_16K;
        this.#opusEncoder = null;
      }
    }

    const payload = encodeUlawFrame(pcm, sampleRate, this.#settings.audio().ulawFrameSamples);
    this.#encodedFrames += 1;
    this.onEncodedFrame?.({
      codec: CODEC_ULAW_16K,
      speaking: true,
      level,
      payload,
    });
  }

  #pushPlaybackPcm(peerId, pcm) {
    this.#decodedFrames += 1;
    if (this.#ctx?.state === 'suspended') {
      void this.#ctx.resume().catch(() => {});
    }
    if (this.#useWorklet) {
      this.#playbackNode?.port.postMessage({ type: 'pcm', peerId, pcm }, [pcm.buffer]);
    } else {
      this.#fallbackMixer?.enqueue(peerId, pcm);
    }
  }

  decodeAndPlay({ peerId, codec, seq, payload }) {
    if (!this.#playbackNode || !this.#ctx) return;

    if (codec === CODEC_ULAW_16K) {
      const pcm = decodeUlawFrame(payload, this.#ctx.sampleRate);
      this.#pushPlaybackPcm(peerId, pcm);
      return;
    }

    if (codec === CODEC_OPUS_48K && typeof globalThis.AudioDecoder === 'function') {
      let dec = this.#opusDecoders.get(peerId);
      if (!dec) {
        try {
          dec = new AudioDecoder({
            output: (audioData) => {
              try {
                const pcm = extractMonoFloat32(audioData, this.#ctx?.sampleRate ?? 0);
                this.#pushPlaybackPcm(peerId, pcm);
              } catch (err) {
                this.onLog?.('warn', `Opus PCM extract error: ${err?.message ?? err}`);
              } finally {
                audioData.close();
              }
            },
            error: (err) => {
              this.onLog?.('warn', `Opus decoder error: ${err?.message ?? err}`);
              this.#opusDecoders.delete(peerId);
            },
          });
          dec.configure({
            codec: 'opus',
            sampleRate: this.#settings.audio().sampleRate,
            numberOfChannels: 1,
          });
          this.#opusDecoders.set(peerId, dec);
        } catch (err) {
          this.onLog?.('warn', `Opus decoder init failed: ${err?.message ?? err}`);
          return;
        }
      }
      if (dec.state === 'configured') {
        try {
          const chunk = new EncodedAudioChunk({
            type: 'key',
            timestamp: seq * this.#settings.audio().frameDurationMs * 1000,
            data: payload,
          });
          dec.decode(chunk);
        } catch (err) {
          this.onLog?.('warn', `Opus decode error: ${err?.message ?? err}`);
        }
      }
    }
  }

  setMuted(muted) {
    this.#muted = Boolean(muted);
    if (this.#useWorklet) {
      this.#captureNode?.port.postMessage({ muted: this.#muted });
    }
  }

  setPttActive(active) {
    this.#pttActive = Boolean(active);
    if (this.#useWorklet) {
      this.#captureNode?.port.postMessage({ pttActive: this.#pttActive });
    }
  }

  setVadThreshold(threshold) {
    this.#vadThreshold = Number(threshold);
    if (this.#useWorklet) {
      this.#captureNode?.port.postMessage({ vadThreshold: this.#vadThreshold });
    }
  }

  setPeerGain(peerId, gain, muted) {
    if (this.#useWorklet) {
      this.#playbackNode?.port.postMessage({ type: 'peer_gain', peerId, gain, muted });
    } else {
      this.#fallbackMixer?.setPeerGain(peerId, gain, muted);
    }
  }

  setMasterGain(gain) {
    if (this.#useWorklet) {
      this.#playbackNode?.port.postMessage({ type: 'master_gain', gain });
    } else {
      this.#fallbackMixer?.setMasterGain(gain);
    }
  }

  removePeer(peerId) {
    if (this.#useWorklet) {
      this.#playbackNode?.port.postMessage({ type: 'remove_peer', peerId });
    } else {
      this.#fallbackMixer?.removePeer(peerId);
    }
    const dec = this.#opusDecoders.get(peerId);
    if (dec) {
      try {
        dec.close();
      } catch {
        // ignore
      }
      this.#opusDecoders.delete(peerId);
    }
  }

  async stop() {
    if (this.#mediaStream) {
      for (const track of this.#mediaStream.getTracks()) track.stop();
      this.#mediaStream = null;
    }
    if (this.#fallbackClock) {
      try {
        this.#fallbackClock.stop();
        this.#fallbackClock.disconnect();
      } catch {
        // ignore
      }
      this.#fallbackClock = null;
    }
    this.#sourceNode?.disconnect();
    this.#captureNode?.disconnect();
    this.#silentSink?.disconnect();
    this.#playbackNode?.disconnect();
    this.#cleanupOutputEl();
    this.#sourceNode = null;
    this.#captureNode = null;
    this.#silentSink = null;
    this.#playbackNode = null;
    this.#fallbackMixer = null;
    this.#useWorklet = false;

    if (this.#opusEncoder) {
      try {
        this.#opusEncoder.close();
      } catch {
        // ignore
      }
      this.#opusEncoder = null;
    }
    for (const dec of this.#opusDecoders.values()) {
      try {
        dec.close();
      } catch {
        // ignore
      }
    }
    this.#opusDecoders.clear();

    if (this.#ctx) {
      this.#ctx.onstatechange = null;
      try {
        await this.#ctx.close();
      } catch {
        // ignore
      }
      this.#ctx = null;
    }
  }
}
