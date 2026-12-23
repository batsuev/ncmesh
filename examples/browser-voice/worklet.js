// Real-time AudioWorklet processors for ncmesh voice rooms:
// 1. `ncmesh-capture-processor`: accumulates 20 ms frames (960 samples @ 48 kHz),
//    computes RMS level + hangover VAD, and posts frames to the main thread.
// 2. `ncmesh-playback-processor`: mixes up to N independent per-peer adaptive
//    jitter buffers with per-peer gain/mute and tanh soft-clipping.

class CaptureProcessor extends AudioWorkletProcessor {
  constructor(options) {
    super();
    const cfg = options?.processorOptions ?? {};
    this.frameSamples = cfg.frameSamples || 960;
    this.vadThreshold = cfg.vadThreshold ?? 0.012;
    this.hangoverFrames = cfg.vadHangoverFrames ?? 12;
    this.hangoverLeft = 0;
    this.muted = false;
    this.pttActive = false;
    this.buf = new Float32Array(this.frameSamples);
    this.offset = 0;

    this.port.onmessage = (e) => {
      const msg = e.data;
      if (!msg) return;
      if (typeof msg.muted === 'boolean') this.muted = msg.muted;
      if (typeof msg.pttActive === 'boolean') this.pttActive = msg.pttActive;
      if (typeof msg.vadThreshold === 'number') this.vadThreshold = msg.vadThreshold;
    };
  }

  process(inputs) {
    const input = inputs[0]?.[0];
    if (!input) return true;

    let pos = 0;
    while (pos < input.length) {
      const take = Math.min(this.frameSamples - this.offset, input.length - pos);
      this.buf.set(input.subarray(pos, pos + take), this.offset);
      this.offset += take;
      pos += take;

      if (this.offset === this.frameSamples) {
        let sumSq = 0;
        for (let i = 0; i < this.frameSamples; i += 1) {
          const s = this.buf[i];
          sumSq += s * s;
        }
        const rms = Math.sqrt(sumSq / this.frameSamples);
        const level = Math.min(255, Math.round(rms * 850));

        const active = !this.muted || this.pttActive;
        let speaking = false;
        if (active) {
          if (this.pttActive || rms >= this.vadThreshold) {
            this.hangoverLeft = this.hangoverFrames;
            speaking = true;
          } else if (this.hangoverLeft > 0) {
            this.hangoverLeft -= 1;
            speaking = true;
          }
        } else {
          this.hangoverLeft = 0;
        }

        if (speaking) {
          const copy = new Float32Array(this.buf);
          this.port.postMessage({ type: 'frame', pcm: copy, level, speaking: true }, [copy.buffer]);
        } else {
          this.port.postMessage({ type: 'level', level: active ? level : 0, speaking: false });
        }
        this.offset = 0;
      }
    }
    return true;
  }
}

class PeerJitterQueue {
  constructor(maxFrames, targetFrames) {
    this.maxFrames = maxFrames;
    this.targetFrames = targetFrames;
    this.frames = [];
    this.current = null;
    this.offset = 0;
    this.primed = false;
    this.gain = 1.0;
    this.muted = false;
    this.lastSample = 0;
  }

  push(pcm) {
    if (this.frames.length >= this.maxFrames) {
      // Drop oldest frame to keep latency bounded.
      this.frames.shift();
    }
    this.frames.push(pcm);
    if (!this.primed && this.frames.length >= this.targetFrames) {
      this.primed = true;
    }
  }

  mixInto(out) {
    if (this.muted || this.gain <= 0.001) {
      // Drain frames so we don't accumulate stale audio while locally muted.
      this.frames.length = 0;
      this.current = null;
      this.primed = false;
      return;
    }
    if (!this.primed) return;

    const gain = this.gain;
    for (let i = 0; i < out.length; i += 1) {
      if (!this.current || this.offset >= this.current.length) {
        if (this.frames.length > 0) {
          this.current = this.frames.shift();
          this.offset = 0;
        } else {
          // Graceful decay to zero on underrun (no clicks/pops) and re-prime.
          this.lastSample *= 0.92;
          out[i] += this.lastSample * gain;
          this.primed = false;
          continue;
        }
      }
      const s = this.current[this.offset++];
      this.lastSample = s;
      out[i] += s * gain;
    }
  }
}

class PlaybackProcessor extends AudioWorkletProcessor {
  constructor(options) {
    super();
    const cfg = options?.processorOptions ?? {};
    this.maxFrames = cfg.maxBufferedFrames || 16;
    this.targetFrames = Math.max(2, Math.round((cfg.targetMs || 60) / 20));
    this.maxSpeakers = cfg.maxActiveSpeakers || 8;
    this.masterGain = 1.0;
    this.peers = new Map();

    this.port.onmessage = (e) => {
      const msg = e.data;
      if (!msg) return;
      if (msg.type === 'pcm' && msg.peerId && msg.pcm) {
        let q = this.peers.get(msg.peerId);
        if (!q) {
          if (this.peers.size >= this.maxSpeakers * 2) {
            const oldest = this.peers.keys().next().value;
            this.peers.delete(oldest);
          }
          q = new PeerJitterQueue(this.maxFrames, this.targetFrames);
          this.peers.set(msg.peerId, q);
        }
        q.push(msg.pcm);
      } else if (msg.type === 'peer_gain') {
        let q = this.peers.get(msg.peerId);
        if (!q) {
          q = new PeerJitterQueue(this.maxFrames, this.targetFrames);
          this.peers.set(msg.peerId, q);
        }
        if (typeof msg.gain === 'number') q.gain = msg.gain;
        if (typeof msg.muted === 'boolean') q.muted = msg.muted;
      } else if (msg.type === 'remove_peer') {
        this.peers.delete(msg.peerId);
      } else if (msg.type === 'master_gain' && typeof msg.gain === 'number') {
        this.masterGain = msg.gain;
      }
    };
  }

  process(_inputs, outputs) {
    const out = outputs[0]?.[0];
    if (!out) return true;
    out.fill(0);

    for (const q of this.peers.values()) {
      q.mixInto(out);
    }

    const mg = this.masterGain;
    for (let i = 0; i < out.length; i += 1) {
      const v = out[i] * mg;
      // Smooth soft-clipper so multiple simultaneous speakers never hard-clip.
      out[i] = Math.abs(v) > 0.85 ? Math.tanh(v) : v;
    }

    // Mirror mono mix to additional output channels (stereo).
    const channels = outputs[0];
    for (let ch = 1; ch < channels.length; ch += 1) {
      channels[ch].set(out);
    }
    return true;
  }
}

registerProcessor('ncmesh-capture-processor', CaptureProcessor);
registerProcessor('ncmesh-playback-processor', PlaybackProcessor);
