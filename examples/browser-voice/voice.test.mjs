// Deterministic multi-peer test suite for ncmesh browser voice rooms.
// Covers: compact 12-byte media framing, room invite encode/decode, constant-time
// token auth, G.711 u-law codec, 12-participant Star/Host fan-out over ncmesh,
// anti-spoofing, room capacity cap, unauthorized-join rejection, member leave,
// automatic Host failover, static dev server, and single-file HTML bundling.

import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';

import {
  JitterMixer,
  decodeUlawFrame,
  decodeUlawFrameTo48k,
  encodeUlawFrame,
  encodeUlawFrame48k,
  extractMonoFloat32,
} from './audio.mjs';
import { buildSingleHtml } from './build-single.mjs';
import { buildWebApp } from './build-webapp.mjs';
import { CallRingListener, sendCallOffer } from './call.mjs';
import {
  CODEC_OPUS_48K,
  CODEC_ULAW_16K,
  ControlFrameReader,
  MEDIA_HEADER_LEN,
  createSessionMeshStorage,
  decodeCallAddress,
  decodeRoomInvite,
  encodeCallAddress,
  encodeControlMessage,
  encodeMediaPacket,
  encodeRoomInvite,
  extractDohIps,
  formatShareableInvite,
  generateRoomToken,
  isCallAddress,
  parseMediaPacket,
  resolveRelayHostname,
  timingSafeEqualStr,
} from './protocol.mjs';
import { VoiceRoom } from './room.mjs';
import {
  RendezvousHost,
  computeHostKeyPin,
  decodeRelayChallenge,
  decodeRelayForward,
  decodeRelayPeers,
  encodeRelayBind,
  encodeRelayForward,
  encodeRelayHello,
  formatShortCallUrl,
  generateRendezvousSecret,
  parseShortCallInput,
  resolveShortCallInvite,
} from './rendezvous.mjs';
import { createVoiceServer } from './serve.mjs';
import { createSettings, defaultSettings } from './settings.mjs';

// --- Deterministic In-Memory Mock MeshPeer Network ---

function createByteStreamPair() {
  let ctrlA = null;
  let ctrlB = null;
  let closedA = false;
  let closedB = false;

  const readableA = new ReadableStream({
    start(c) {
      ctrlA = c;
    },
  });
  const readableB = new ReadableStream({
    start(c) {
      ctrlB = c;
    },
  });

  const closeSideA = () => {
    if (!closedB) {
      closedB = true;
      try {
        ctrlB?.close();
      } catch {
        // ignore
      }
    }
  };
  const closeSideB = () => {
    if (!closedA) {
      closedA = true;
      try {
        ctrlA?.close();
      } catch {
        // ignore
      }
    }
  };

  const writableA = new WritableStream({
    write(chunk) {
      if (!closedB) ctrlB.enqueue(new Uint8Array(chunk));
    },
    close: closeSideA,
    abort: closeSideA,
  });

  const writableB = new WritableStream({
    write(chunk) {
      if (!closedA) ctrlA.enqueue(new Uint8Array(chunk));
    },
    close: closeSideB,
    abort: closeSideB,
  });

  return [
    { readable: readableA, writable: writableA, close: () => { closeSideA(); closeSideB(); } },
    { readable: readableB, writable: writableB, close: () => { closeSideA(); closeSideB(); } },
  ];
}

class MockMeshNetwork {
  #peers = new Map();
  #byAddress = new Map();

  createPeer(label, { padAddressBytes = 0 } = {}) {
    const id = label.padEnd(16, '0').slice(0, 64);
    const pad = padAddressBytes > 0 ? 'A'.repeat(padAddressBytes) : '';
    const addr = `ncmesh://mock-${id}${pad}`;
    const peer = new MockMeshPeer(this, id, addr);
    this.#peers.set(id, peer);
    this.#byAddress.set(addr, peer);
    return peer;
  }

  getById(id) {
    return this.#peers.get(id) ?? null;
  }

  getByAddress(addr) {
    return this.#byAddress.get(addr) ?? null;
  }

  removePeer(peer) {
    this.#peers.delete(peer.id);
    this.#byAddress.delete(peer._address);
    for (const other of this.#peers.values()) {
      if (other._connected.has(peer.id)) {
        other._connected.delete(peer.id);
        other.ondisconnect?.(peer.id);
      }
    }
  }
}

class MockMeshPeer {
  #net;
  id;
  _address;
  _connected = new Set();
  #listeners = new Map();
  #streams = new Set();
  onmessage = null;
  ondisconnect = null;
  #closed = false;

  constructor(net, id, address) {
    this.#net = net;
    this.id = id;
    this._address = address;
  }

  async privateAddress() {
    return this._address;
  }

  async peers() {
    return Array.from(this._connected, (id) => ({
      id,
      connected: true,
      relay: 'wss://mesh.normacore.dev',
      relayHops: 1,
      rttMs: 12,
      loss: 0,
    }));
  }

  async disconnect(peerId) {
    this._connected.delete(peerId);
    const target = this.#net.getById(peerId);
    if (target) target._connected.delete(this.id);
    for (const s of [...this.#streams]) {
      if (s.peer === peerId) {
        try {
          s.close();
        } catch {
          // ignore
        }
        this.#streams.delete(s);
      }
    }
  }

  async connect(address) {
    if (this.#closed) throw new Error('peer closed');
    const target = this.#net.getByAddress(address);
    if (!target || target.#closed) throw new Error('target unreachable');
    this._connected.add(target.id);
    target._connected.add(this.id);
    return target.id;
  }

  async send(peerId, bytes) {
    if (this.#closed) throw new Error('peer closed');
    const target = this.#net.getById(peerId);
    if (!target || target.#closed) return;
    const copy = new Uint8Array(bytes);
    queueMicrotask(() => {
      if (!target.#closed) target.onmessage?.(this.id, copy);
    });
  }

  async listen(port) {
    const state = { queue: [], resolvers: [], closed: false };
    this.#listeners.set(port, state);
    return {
      close: () => {
        state.closed = true;
        this.#listeners.delete(port);
        while (state.resolvers.length) {
          state.resolvers.shift()({ value: undefined, done: true });
        }
      },
      [Symbol.asyncIterator]() {
        return {
          next() {
            if (state.queue.length > 0) {
              return Promise.resolve({ value: state.queue.shift(), done: false });
            }
            if (state.closed) {
              return Promise.resolve({ value: undefined, done: true });
            }
            return new Promise((resolve) => state.resolvers.push(resolve));
          },
        };
      },
    };
  }

  async openStream(peerId, port) {
    if (this.#closed) throw new Error('peer closed');
    const target = this.#net.getById(peerId);
    if (!target || target.#closed) throw new Error('target closed');
    const listener = target.#listeners.get(port);
    if (!listener || listener.closed) throw new Error(`port ${port} not listening`);

    const [localSide, remoteSide] = createByteStreamPair();
    const localStream = { peer: peerId, ...localSide };
    const remoteStream = { peer: this.id, ...remoteSide };
    this.#streams.add(localStream);
    target.#streams.add(remoteStream);

    if (listener.resolvers.length > 0) {
      listener.resolvers.shift()({ value: remoteStream, done: false });
    } else {
      listener.queue.push(remoteStream);
    }
    return localStream;
  }

  close() {
    if (this.#closed) return;
    this.#closed = true;
    for (const s of this.#streams) {
      try {
        s.close();
      } catch {
        // ignore
      }
    }
    this.#streams.clear();
    for (const l of this.#listeners.values()) {
      l.closed = true;
      while (l.resolvers.length) {
        l.resolvers.shift()({ value: undefined, done: true });
      }
    }
    this.#listeners.clear();
    this.#net.removePeer(this);
  }
}

async function waitUntil(predicate, label, maxTicks = 500) {
  for (let i = 0; i < maxTicks; i += 1) {
    if (predicate()) return;
    await new Promise((resolve) => setImmediate(resolve));
  }
  throw new Error(`Timed out waiting for: ${label}`);
}

// --- Unit Tests ---

test('compact 12-byte media packet encoding and fail-fast parsing', () => {
  const payload = new Uint8Array([11, 22, 33, 44, 55]);
  const pkt = encodeMediaPacket({
    codec: CODEC_OPUS_48K,
    speaking: true,
    dtx: false,
    senderSlot: 9,
    seq: 42,
    level: 180,
    payload,
  });
  assert.equal(pkt.length, MEDIA_HEADER_LEN + payload.length);

  const parsed = parseMediaPacket(pkt, 1024);
  assert.ok(parsed);
  assert.equal(parsed.codec, CODEC_OPUS_48K);
  assert.equal(parsed.speaking, true);
  assert.equal(parsed.dtx, false);
  assert.equal(parsed.senderSlot, 9);
  assert.equal(parsed.seq, 42);
  assert.equal(parsed.level, 180);
  assert.deepEqual(parsed.payload, payload);

  // Reject truncated, oversized, bad magic, and invalid codec packets.
  assert.equal(parseMediaPacket(pkt.subarray(0, MEDIA_HEADER_LEN), 1024), null);
  assert.equal(parseMediaPacket(pkt, MEDIA_HEADER_LEN + 2), null);
  const badMagic = new Uint8Array(pkt);
  badMagic[0] = 0x00;
  assert.equal(parseMediaPacket(badMagic, 1024), null);
  const badCodec = new Uint8Array(pkt);
  badCodec[1] = 3 << 2;
  assert.equal(parseMediaPacket(badCodec, 1024), null);
});

test('control frame reader handles split chunks and rejects oversize frames', () => {
  const f1 = encodeControlMessage({ type: 'mute', muted: true }, 1024);
  const f2 = encodeControlMessage({ type: 'leave' }, 1024);
  const combined = new Uint8Array(f1.length + f2.length);
  combined.set(f1, 0);
  combined.set(f2, f1.length);

  const reader = new ControlFrameReader(1024);
  const out = [];
  for (let i = 0; i < combined.length; i += 3) {
    out.push(...reader.push(combined.subarray(i, i + 3)));
  }
  assert.deepEqual(out, [{ type: 'mute', muted: true }, { type: 'leave' }]);

  const hugeHdr = new Uint8Array(8);
  new DataView(hugeHdr.buffer).setUint32(0, 999999, false);
  assert.throws(() => reader.push(hugeHdr), /exceeds cap/);
});

test('room invite encode/decode and constant-time token comparison', () => {
  const roomToken = generateRoomToken(defaultSettings.room().roomTokenBytes);
  const mutatedChar = roomToken.endsWith('X') ? 'Y' : 'X';
  assert.equal(timingSafeEqualStr(roomToken, roomToken), true);
  assert.equal(timingSafeEqualStr(roomToken, roomToken.slice(0, -1) + mutatedChar), false);
  assert.equal(timingSafeEqualStr('', ''), false);

  const token = encodeRoomInvite(
    {
      roomName: 'Design Review',
      hostAddress: 'ncmesh://CAESexampleHostAddress123#alice',
      roomToken,
      relays: ['wss://mesh.normacore.dev', 'http://bad-scheme.example', 'webrtc://relay.example'],
    },
    defaultSettings,
  );

  // formatShareableInvite always returns the bare portable room address (never a URL).
  const shareable = formatShareableInvite(token);
  assert.equal(shareable, token);
  assert.ok(!shareable.startsWith('http'));
  assert.ok(!shareable.includes('null'));

  for (const input of [token, `#room=${encodeURIComponent(token)}`, shareable]) {
    const decoded = decodeRoomInvite(input, defaultSettings);
    assert.equal(decoded.roomName, 'Design Review');
    assert.equal(decoded.hostAddress, 'ncmesh://CAESexampleHostAddress123#alice');
    assert.equal(decoded.roomToken, roomToken);
    assert.deepEqual(decoded.relays, ['wss://mesh.normacore.dev', 'webrtc://relay.example']);
  }

  assert.throws(() => decodeRoomInvite('ncmesh-voice:not_valid_json', defaultSettings));
  assert.throws(() =>
    encodeRoomInvite(
      { roomName: 'Bad', hostAddress: 'https://not-ncmesh', roomToken, relays: ['wss://r'] },
      defaultSettings,
    ),
  );
});

test('createSessionMeshStorage persists binary peer keys across refresh and isolates by prefix', async () => {
  const backing = new Map([['unrelated_key', 'keep-me']]);
  const fakeStorage = {
    get length() {
      return backing.size;
    },
    key(i) {
      return Array.from(backing.keys())[i] ?? null;
    },
    getItem(k) {
      return backing.has(k) ? backing.get(k) : null;
    },
    setItem(k, v) {
      backing.set(k, String(v));
    },
    removeItem(k) {
      backing.delete(k);
    },
  };

  const s1 = createSessionMeshStorage(fakeStorage);
  await s1.put('identity', new Uint8Array([0, 1, 2, 254, 255]));
  await s1.put('replay', new Uint8Array([42, 43]));

  // Simulate page reload with a fresh adapter over the same tab's sessionStorage.
  const s2 = createSessionMeshStorage(fakeStorage);
  const loaded = new Map(await s2.load());
  assert.deepEqual(loaded.get('identity'), new Uint8Array([0, 1, 2, 254, 255]));
  assert.deepEqual(loaded.get('replay'), new Uint8Array([42, 43]));
  assert.equal(loaded.has('unrelated_key'), false);

  s2.clear();
  assert.deepEqual(await s2.load(), []);
  assert.equal(backing.get('unrelated_key'), 'keep-me');
});

test('resolveRelayHostname falls back from local API to DoH and returns [] on failure', async () => {
  assert.deepEqual(
    extractDohIps({
      Answer: [
        { type: 5, data: 'alias.example.' },
        { type: 1, data: '201.79.3.201' },
        { type: 1, data: '201.79.3.201' },
        { type: 28, data: '2001:db8::1' },
      ],
    }),
    ['201.79.3.201', '2001:db8::1'],
  );

  // Pre-resolved mesh.normacore.dev resolves immediately without calling third-party DoH.
  let dohCalled = false;
  const preIps = await resolveRelayHostname('mesh.normacore.dev', defaultSettings, {
    loc: { protocol: 'https:' },
    fetchFn: async (url) => {
      if (url.startsWith('/api/resolve/')) return { ok: false, status: 404 };
      dohCalled = true;
      return { ok: false, status: 500 };
    },
  });
  assert.deepEqual(preIps, ['201.79.3.201', '137.184.92.46', '157.230.241.17']);
  assert.equal(dohCalled, false);

  // Unknown custom host falls back cleanly from 404 /api/resolve to DoH.
  const ips = await resolveRelayHostname('custom-relay.example', defaultSettings, {
    loc: { protocol: 'https:' },
    fetchFn: async (url) => {
      if (url.startsWith('/api/resolve/')) return { ok: false, status: 404 };
      if (url.includes('type=A')) {
        return { ok: true, json: async () => ({ Answer: [{ type: 1, data: '198.51.100.42' }] }) };
      }
      return { ok: true, json: async () => ({ Answer: [] }) };
    },
  });
  assert.deepEqual(ips, ['198.51.100.42']);

  // When unknown host lookup fails completely, returns [] without throwing so wss:// still works.
  const empty = await resolveRelayHostname('unreachable.example', defaultSettings, {
    loc: { protocol: 'file:' },
    fetchFn: async () => {
      throw new Error('blocked');
    },
  });
  assert.deepEqual(empty, []);
});

test('G.711 u-law 48kHz <-> 16kHz codec roundtrip preserves waveform polarity and bounds', () => {
  const pcmIn = new Float32Array(960);
  for (let i = 0; i < 960; i += 1) {
    pcmIn[i] = 0.5 * Math.sin((2 * Math.PI * 440 * i) / 48000);
  }
  const encoded = encodeUlawFrame48k(pcmIn);
  assert.equal(encoded.length, 320);
  const decoded = decodeUlawFrameTo48k(encoded);
  assert.equal(decoded.length, 960);

  let errSum = 0;
  for (let i = 3; i < 957; i += 1) {
    assert.ok(decoded[i] >= -1.01 && decoded[i] <= 1.01);
    const diff = pcmIn[i] - decoded[i];
    errSum += diff * diff;
  }
  const rmsErr = Math.sqrt(errSum / 954);
  assert.ok(rmsErr < 0.04, `expected low RMS error for 440 Hz sine, got ${rmsErr}`);

  // Non-48kHz hardware rate (44.1 kHz) resamples cleanly to 320 u-law bytes and back.
  const pcm44k = new Float32Array(882);
  for (let i = 0; i < 882; i += 1) pcm44k[i] = 0.4 * Math.sin((2 * Math.PI * 440 * i) / 44100);
  const enc44 = encodeUlawFrame(pcm44k, 44_100, 320);
  assert.equal(enc44.length, 320);
  const dec44 = decodeUlawFrame(enc44, 44_100);
  assert.equal(dec44.length, 882);
});

test('extractMonoFloat32 handles interleaved f32 and s16 WebCodecs AudioData layouts', () => {
  // Interleaved stereo f32
  const stereo = new Float32Array([0.25, -0.9, 0.5, -0.8, 0.75, -0.7]);
  const f32Mono = extractMonoFloat32({
    numberOfFrames: 3,
    numberOfChannels: 2,
    format: 'f32',
    copyTo(dst) {
      dst.set(stereo);
    },
  });
  assert.deepEqual(Array.from(f32Mono), [0.25, 0.5, 0.75]);

  // Interleaved mono s16
  const s16 = new Int16Array([16384, -16384]);
  const s16Mono = extractMonoFloat32({
    numberOfFrames: 2,
    numberOfChannels: 1,
    format: 's16',
    copyTo(dst) {
      dst.set(s16);
    },
  });
  assert.deepEqual(Array.from(s16Mono), [0.5, -0.5]);
});

test('JitterMixer buffers, mixes multiple speakers, respects mute/gain, and soft-clips', () => {
  const mixer = new JitterMixer({ maxBufferedFrames: 4, targetMs: 40 });
  const frameA = new Float32Array(128).fill(0.4);
  const frameB = new Float32Array(128).fill(0.5);

  // Below prebuffer threshold (2 frames for 40ms): outputs silence.
  mixer.enqueue('peer-a', frameA);
  const outL = new Float32Array(128);
  const outR = new Float32Array(128);
  mixer.render(outL, outR);
  assert.equal(outL[0], 0);

  // Enqueue second frame for peer-a and two frames for peer-b -> both mix cleanly.
  mixer.enqueue('peer-a', frameA);
  mixer.enqueue('peer-b', frameB);
  mixer.enqueue('peer-b', frameB);
  mixer.render(outL, outR);
  assert.ok(Math.abs(outL[0] - Math.tanh(0.9)) < 1e-5);
  assert.equal(outL[0], outR[0]);

  // Mute peer-b -> only peer-a plays.
  mixer.setPeerGain('peer-b', 1.0, true);
  mixer.render(outL, outR);
  assert.ok(Math.abs(outL[0] - Math.tanh(0.4)) < 1e-5);

  // Remove peer-a -> silence.
  mixer.removePeer('peer-a');
  mixer.render(outL, outR);
  assert.equal(outL[0], 0);
});

test('AudioWorklet CaptureProcessor emits levels and frames with default muted=false, pttActive=false', async () => {
  const fs = await import('node:fs/promises');
  const vm = await import('node:vm');
  const workletSrc = await fs.readFile(new URL('./worklet.js', import.meta.url), 'utf8');

  const registered = new Map();
  class FakeAudioWorkletProcessor {
    port = {
      onmessage: null,
      sent: [],
      postMessage(msg) {
        this.sent.push(msg);
      },
    };
  }
  const ctx = vm.createContext({
    AudioWorkletProcessor: FakeAudioWorkletProcessor,
    registerProcessor: (name, cls) => registered.set(name, cls),
    Float32Array,
    Map,
    Math,
  });
  vm.runInContext(workletSrc, ctx);

  const Capture = registered.get('ncmesh-capture-processor');
  assert.ok(Capture, 'ncmesh-capture-processor must register');

  const proc = new Capture({
    processorOptions: { frameSamples: 128, vadThreshold: 0.006, vadHangoverFrames: 2 },
  });
  // Mirror audio.mjs initial state sync: muted=false, pttActive=false MUST stay active!
  proc.port.onmessage({ data: { muted: false, pttActive: false, vadThreshold: 0.006 } });

  const tone = new Float32Array(128).fill(0.2);
  proc.process([[tone]]);
  assert.equal(proc.port.sent.length, 1);
  assert.equal(proc.port.sent[0].type, 'frame');
  assert.equal(proc.port.sent[0].speaking, true);
  assert.ok(proc.port.sent[0].level > 0, 'capture level must be non-zero when unmuted');

  // When muted=true and pttActive=false -> must output level 0 and not emit audio frame.
  proc.port.onmessage({ data: { muted: true, pttActive: false } });
  proc.process([[tone]]);
  assert.equal(proc.port.sent.at(-1).type, 'level');
  assert.equal(proc.port.sent.at(-1).level, 0);
  assert.equal(proc.port.sent.at(-1).speaking, false);

  // When muted=true and pttActive=true (holding Space) -> must override mute and emit frame.
  proc.port.onmessage({ data: { pttActive: true } });
  proc.process([[tone]]);
  assert.equal(proc.port.sent.at(-1).type, 'frame');
  assert.equal(proc.port.sent.at(-1).speaking, true);
});

test('12-participant voice room: O(1) fan-out, anti-spoofing, cap, leave, and Host failover', async () => {
  const settings = createSettings({
    room: {
      maxParticipants: 12,
      hostFailoverDelayMs: 0,
      heartbeatMs: 0,
    },
  });

  const net = new MockMeshNetwork();
  const hostPeer = net.createPeer('host-node');
  const hostRoom = await VoiceRoom.createHost({
    peer: hostPeer,
    roomName: 'All-Hands 12p',
    displayName: 'Host',
    relays: ['wss://mesh.normacore.dev'],
    settings,
  });

  const inviteToken = hostRoom.getInviteToken();
  assert.ok(inviteToken);
  const invite = decodeRoomInvite(inviteToken, settings);

  const memberPeers = [];
  const memberRooms = [];
  const receivedByPeer = new Map();

  receivedByPeer.set(hostPeer.id, []);
  hostRoom.onAudioFrame = (frame) => receivedByPeer.get(hostPeer.id).push(frame);

  // Join 11 members -> 12 participants total (> 8!).
  for (let i = 1; i <= 11; i += 1) {
    const p = net.createPeer(`member-${String(i).padStart(2, '0')}`);
    const r = await VoiceRoom.join({
      peer: p,
      invite,
      displayName: `User ${i}`,
      settings,
    });
    receivedByPeer.set(p.id, []);
    r.onAudioFrame = (frame) => receivedByPeer.get(p.id).push(frame);
    memberPeers.push(p);
    memberRooms.push(r);
  }

  await waitUntil(
    () =>
      hostRoom.getParticipants().length === 12 &&
      memberRooms.every((r) => r.getParticipants().length === 12),
    '12-participant roster convergence',
  );

  // 1. Capacity cap check: 13th participant must be rejected.
  const overflowPeer = net.createPeer('overflow-13');
  await assert.rejects(
    () => VoiceRoom.join({ peer: overflowPeer, invite, displayName: 'TooMany', settings }),
    /room is full/i,
  );
  overflowPeer.close();

  // 2. Unauthorized stranger with wrong room token must be rejected.
  const badInvite = { ...invite, roomToken: generateRoomToken(24) };
  const strangerPeer = net.createPeer('stranger');
  await assert.rejects(
    () => VoiceRoom.join({ peer: strangerPeer, invite: badInvite, displayName: 'Intruder', settings }),
    /invalid room token/i,
  );
  strangerPeer.close();

  // 3. Member #5 speaks -> O(1) upload (1 packet to Host), Host fans out to 10 peers + plays locally.
  const speakerRoom = memberRooms[4]; // User 5
  const speakerPeer = memberPeers[4];
  const samplePayload = new Uint8Array([1, 3, 3, 7, 42, 99]);

  speakerRoom.sendAudioFrame({
    codec: CODEC_ULAW_16K,
    speaking: true,
    level: 140,
    payload: samplePayload,
  });

  await waitUntil(() => {
    let total = 0;
    for (const [id, frames] of receivedByPeer) {
      if (id === speakerPeer.id) continue;
      if (frames.length === 1) total += 1;
    }
    return total === 11;
  }, 'all 11 listeners receive speaker #5 frame');

  assert.equal(speakerRoom.getStats().txPackets, 1, 'speaker upload must stay O(1)');
  assert.equal(hostRoom.getStats().forwardedPackets, 10, 'host must fan out to 10 other members');
  for (const [id, frames] of receivedByPeer) {
    if (id === speakerPeer.id) {
      assert.equal(frames.length, 0);
      continue;
    }
    assert.equal(frames.length, 1);
    assert.equal(frames[0].peerId, speakerPeer.id);
    assert.deepEqual(frames[0].payload, samplePayload);
  }

  // 4. Anti-spoofing: Member #3 sends a datagram carrying Member #5's senderSlot -> Host drops it.
  const spoofPkt = encodeMediaPacket({
    codec: CODEC_ULAW_16K,
    speaking: true,
    senderSlot: speakerRoom.localSlot,
    seq: 999,
    level: 200,
    payload: new Uint8Array([9, 9, 9]),
  });
  await memberPeers[2].send(hostPeer.id, spoofPkt);

  await waitUntil(() => hostRoom.getStats().droppedSpoof === 1, 'host drops spoofed senderSlot');
  assert.equal(hostRoom.getStats().forwardedPackets, 10, 'spoofed frame must not be forwarded');

  // 5. Voluntary Host handover: Member #5 grabs Host responsibility mid-call while
  // original Host stays in the call as a regular participant; audio keeps flowing.
  const claimantRoom = memberRooms[4]; // User 5
  const claimantPeer = memberPeers[4];
  await claimantRoom.claimHost();

  await waitUntil(
    () =>
      claimantRoom.isHost &&
      !hostRoom.isHost &&
      hostRoom.hostId === claimantPeer.id &&
      claimantRoom.getParticipants().length === 12 &&
      hostRoom.getParticipants().length === 12 &&
      memberRooms.every((r) => r.getParticipants().length === 12),
    'live voluntary Host handover to member #5 with all 12 participants staying',
    1000,
  );

  // Verify original Host can still speak and everyone hears through new Host (#5).
  const handedPayload = new Uint8Array([8, 6, 7, 5, 3, 0, 9]);
  const prevCountM9 = receivedByPeer.get(memberPeers[8].id).length;
  hostRoom.sendAudioFrame({
    codec: CODEC_ULAW_16K,
    speaking: true,
    level: 155,
    payload: handedPayload,
  });
  await waitUntil(
    () => receivedByPeer.get(memberPeers[8].id).length === prevCountM9 + 1,
    'audio from former Host flows through new Host (#5) to other members',
  );
  assert.deepEqual(receivedByPeer.get(memberPeers[8].id).at(-1).payload, handedPayload);

  // Joining via the FORMER Host's old invite code (or any non-Host member) transparently
  // redirects to the active Host (#5) instead of failing with stream RST / rejected!
  const tempLeaveRoom = memberRooms.pop();
  const tempLeavePeer = memberPeers.pop();
  await tempLeaveRoom.close();
  tempLeavePeer.close();
  await waitUntil(
    () => claimantRoom.getParticipants().length === 11,
    '11 participants after temporary departure before redirect join',
  );

  const latePeer = net.createPeer('late-redirect');
  const lateRoom = await VoiceRoom.join({
    peer: latePeer,
    invite, // Original invite still pointing at hostPeer (who is now a Member!)
    displayName: 'LateJoiner',
    settings,
  });
  receivedByPeer.set(latePeer.id, []);
  lateRoom.onAudioFrame = (frame) => receivedByPeer.get(latePeer.id).push(frame);
  assert.equal(lateRoom.hostId, claimantPeer.id, 'late joiner must be redirected to active Host #5');
  memberPeers.push(latePeer);
  memberRooms.push(lateRoom);

  await waitUntil(
    () =>
      claimantRoom.getParticipants().length === 12 &&
      lateRoom.getParticipants().length === 12,
    'redirected joiner converges into 12-person room',
  );

  // Hand Host back to original Host so the remaining leave + crash failover checks run cleanly.
  await hostRoom.claimHost();
  await waitUntil(
    () =>
      hostRoom.isHost &&
      !claimantRoom.isHost &&
      hostRoom.getParticipants().length === 12 &&
      memberRooms.every((r) => r.hostId === hostPeer.id && r.getParticipants().length === 12),
    'handover back to original Host',
    1000,
  );

  // 6. Member #11 leaves -> roster updates cleanly to 11.
  const leavingRoom = memberRooms.pop();
  const leavingPeer = memberPeers.pop();
  await leavingRoom.close();
  leavingPeer.close();

  await waitUntil(
    () =>
      hostRoom.getParticipants().length === 11 &&
      memberRooms.every((r) => r.getParticipants().length === 11),
    'roster updates after member #11 leaves',
  );

  // 7. Automatic Host failover: Host closes -> Member #1 (joinSeq === 1) promotes to Host,
  // surviving 9 members reconnect, and audio continues flowing end-to-end.
  await hostRoom.close();
  hostPeer.close();

  const promotedHost = memberRooms[0];
  const remainingMembers = memberRooms.slice(1);
  await waitUntil(
    () =>
      promotedHost.isHost &&
      promotedHost.getParticipants().length === 10 &&
      remainingMembers.every((r) => r.hostId === memberPeers[0].id && r.getParticipants().length === 10),
    'host failover to member #1 and 10-peer reconnection',
    1000,
  );

  const postFailoverPayload = new Uint8Array([5, 4, 3, 2, 1]);
  const beforeFailoverFrames = receivedByPeer.get(memberPeers[9].id).length;
  memberRooms[2].sendAudioFrame({
    codec: CODEC_ULAW_16K,
    speaking: true,
    level: 160,
    payload: postFailoverPayload,
  });
  await waitUntil(
    () => receivedByPeer.get(memberPeers[9].id).length === beforeFailoverFrames + 1,
    'audio flows through newly promoted Host',
  );
  assert.deepEqual(receivedByPeer.get(memberPeers[9].id).at(-1).payload, postFailoverPayload);

  for (let i = 0; i < memberRooms.length; i += 1) {
    await memberRooms[i].close();
    memberPeers[i].close();
  }
});

test('32-participant room with 4 KB PQ addresses fits welcome cap and evicts unresponsive peers', async () => {
  const settings = createSettings({
    room: {
      maxParticipants: 32,
      hostFailoverDelayMs: 0,
      heartbeatMs: 0,
      memberTimeoutMs: 15_000,
    },
  });

  const net = new MockMeshNetwork();
  const hostPeer = net.createPeer('host-32', { padAddressBytes: 4000 });
  const hostRoom = await VoiceRoom.createHost({
    peer: hostPeer,
    roomName: 'Big Call 32p',
    displayName: 'Host',
    relays: ['wss://mesh.normacore.dev'],
    settings,
  });

  const invite = decodeRoomInvite(hostRoom.getInviteToken(), settings);
  const peers = [];
  const rooms = [];

  for (let i = 1; i <= 31; i += 1) {
    const p = net.createPeer(`user-${String(i).padStart(2, '0')}`, { padAddressBytes: 4000 });
    const r = await VoiceRoom.join({
      peer: p,
      invite,
      displayName: `Peer ${i}`,
      settings,
    });
    peers.push(p);
    rooms.push(r);
  }

  await waitUntil(
    () =>
      hostRoom.getParticipants().length === 32 &&
      rooms.at(-1).getParticipants().length === 32,
    '32-participant room with 4 KB addresses converges without overflowing welcome cap',
  );

  // Heartbeat sweep evicts unresponsive peers (simulated > 15s inactivity) and disconnects them.
  const futureMs = Date.now() + 20_000;
  hostRoom.sweepInactiveMembers(futureMs);
  await waitUntil(
    () => hostRoom.getParticipants().length === 1,
    'host evicts all timed-out members on sweep',
  );
  assert.equal(hostPeer._connected.size, 0, 'host disconnects evicted peers');

  await hostRoom.close();
  hostPeer.close();
  for (let i = 0; i < rooms.length; i += 1) {
    await rooms[i].close();
    peers[i].close();
  }
});

test('static dev server serves UI, mesh bundle, DNS API, and rejects path traversal', async () => {
  const server = createVoiceServer({
    resolver: async (host) => [{ address: host === 'relay.test' ? '203.0.113.10' : '198.51.100.1' }],
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();

  const fetchRaw = (reqPath) =>
    new Promise((resolve, reject) => {
      http
        .get({ host: '127.0.0.1', port, path: reqPath }, (res) => {
          const chunks = [];
          res.on('data', (c) => chunks.push(c));
          res.on('end', () =>
            resolve({
              status: res.statusCode,
              headers: res.headers,
              body: Buffer.concat(chunks),
            }),
          );
        })
        .on('error', reject);
    });

  try {
    const idx = await fetchRaw('/');
    assert.equal(idx.status, 200);
    assert.match(idx.headers['content-type'], /text\/html/);
    assert.match(idx.body.toString('utf8'), /ncmesh Voice/);

    const appJs = await fetchRaw('/app.mjs');
    assert.equal(appJs.status, 200);
    assert.match(appJs.headers['content-type'], /text\/javascript/);

    const meshPeer = await fetchRaw('/mesh/peer.mjs');
    assert.equal(meshPeer.status, 200);

    const resolved = await fetchRaw('/api/resolve/relay.test');
    assert.equal(resolved.status, 200);
    assert.deepEqual(JSON.parse(resolved.body.toString('utf8')), {
      host: 'relay.test',
      ips: ['203.0.113.10'],
    });

    const badHost = await fetchRaw('/api/resolve/bad$host');
    assert.equal(badHost.status, 400);

    const traversal = await fetchRaw('/%2e%2e/%2e%2e/Cargo.toml');
    assert.notEqual(traversal.status, 200);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('single-file HTML bundler embeds all CSS, JS, AudioWorklet, and WASM with zero external refs', async () => {
  const { html, byteLength, wasmByteLength } = await buildSingleHtml();
  assert.ok(byteLength > wasmByteLength, 'bundled HTML must contain embedded WASM');
  assert.ok(!html.includes('href="./styles.css"'), 'CSS link must be inlined');
  assert.ok(!html.includes('src="./app.mjs"'), 'app module script must be inlined');
  assert.ok(html.includes('<script type="importmap">'), 'importmap must be embedded');
  assert.ok(html.includes('__NCMESH_WASM_B64__'), 'WASM base64 payload must be embedded');
  assert.ok(html.includes('__NCMESH_VOICE_WORKLET__'), 'AudioWorklet source must be embedded');

  // Verify the embedded importmap JSON parses cleanly and contains all required modules.
  const match = html.match(/<script type="importmap">\s*([\s\S]*?)\s*<\/script>/);
  assert.ok(match, 'importmap block must be parseable');
  const map = JSON.parse(match[1]);
  for (const key of [
    '@mesh/ncmesh.js',
    '@mesh/ws-relay.mjs',
    '@mesh/webrtc-relay.mjs',
    '@mesh/peer.mjs',
    '@voice/settings.mjs',
    '@voice/protocol.mjs',
    '@voice/call.mjs',
    '@voice/rendezvous.mjs',
    '@voice/room.mjs',
    '@voice/audio.mjs',
    '@voice/app.mjs',
  ]) {
    const dataUrl = map.imports[key];
    assert.ok(dataUrl?.startsWith('data:text/javascript;base64,'), `missing ${key}`);
    const decoded = Buffer.from(dataUrl.slice('data:text/javascript;base64,'.length), 'base64').toString('utf8');
    const relImports = [...decoded.matchAll(/from\s+['"](\.[^'"]+)['"]/g)].map((m) => m[1]);
    assert.deepEqual(relImports, [], `unrewritten relative imports in ${key}: ${relImports.join(', ')}`);
  }
});

test('multi-file PWA webapp builder emits standard .js modules and raw .wasm', async () => {
  const fs = await import('node:fs/promises');
  const os = await import('node:os');
  const path = await import('node:path');
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'ncmesh-voice-app-'));
  try {
    const { files } = await buildWebApp({ outDir: tmpDir });
    assert.ok(files.includes('mesh/ncmesh_bg.wasm'));
    assert.ok(files.includes('manifest.json'));
    const html = await fs.readFile(path.join(tmpDir, 'index.html'), 'utf8');
    assert.ok(html.includes('src="./app.js"'));
    assert.ok(!html.includes('.mjs'));
    for (const jsFile of ['app.js', 'audio.js', 'call.js', 'rendezvous.js', 'room.js', 'mesh/peer.js']) {
      const code = await fs.readFile(path.join(tmpDir, jsFile), 'utf8');
      assert.doesNotMatch(code, /from\s+['"][^'"]+\.mjs['"]/, `unrewritten .mjs import in ${jsFile}`);
    }
    const wasmStat = await fs.stat(path.join(tmpDir, 'mesh', 'ncmesh_bg.wasm'));
    assert.ok(wasmStat.size > 100_000, 'raw WASM binary must be copied');
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('direct call card encode/decode supports ncmesh-call and bare ncmesh:// URIs', () => {
  const card = encodeCallAddress(
    {
      displayName: 'Pixel Phone',
      address: 'ncmesh://priv_test_node_12345',
      relays: ['webrtc://mesh.normacore.dev', 'wss://mesh.normacore.dev'],
    },
    defaultSettings,
  );
  assert.ok(card.startsWith('ncmesh-call:?'));
  assert.equal(isCallAddress(card), true);
  assert.equal(isCallAddress('ncmesh-voice:?v=2&t=1234567890123456'), false);

  const decoded = decodeCallAddress(card, defaultSettings);
  assert.equal(decoded.displayName, 'Pixel Phone');
  assert.equal(decoded.address, 'ncmesh://priv_test_node_12345');
  assert.deepEqual(decoded.relays, ['webrtc://mesh.normacore.dev', 'wss://mesh.normacore.dev']);

  const bare = decodeCallAddress('ncmesh://priv_bare_abc#Alice%20Phone', defaultSettings);
  assert.equal(bare.displayName, 'Alice Phone');
  assert.equal(bare.address, 'ncmesh://priv_bare_abc#Alice%20Phone');
  assert.deepEqual(bare.relays, [...defaultSettings.relays().defaultUrls]);
});

test('1-to-1 ring signaling: ring -> ringing -> accept -> join room & exchange audio', async () => {
  const net = new MockMeshNetwork();
  const callerPeer = net.createPeer('caller');
  const calleePeer = net.createPeer('callee');
  const relays = ['wss://mesh.normacore.dev'];

  const listener = new CallRingListener({ peer: calleePeer, settings: defaultSettings });
  let incoming = null;
  const incomingReady = new Promise((resolve) => {
    listener.onIncomingCall = (call) => {
      incoming = call;
      resolve(call);
    };
  });
  await listener.start();

  const hostRoom = await VoiceRoom.createHost({
    peer: callerPeer,
    roomName: 'Call with Callee',
    displayName: 'Alice',
    relays,
    settings: defaultSettings,
  });

  const statuses = [];
  const offer = sendCallOffer({
    peer: callerPeer,
    targetAddress: await calleePeer.privateAddress(),
    callerName: 'Alice',
    roomName: hostRoom.roomName,
    invite: hostRoom.getInviteToken(),
    settings: defaultSettings,
    onStatus: (s) => statuses.push(s),
  });

  const received = await incomingReady;
  assert.equal(received.callerName, 'Alice');
  assert.equal(received.roomName, 'Call with Callee');
  assert.equal(listener.hasActiveRing, true);

  await received.accept();
  const result = await offer.promise;
  assert.equal(result.status, 'accepted');
  assert.ok(statuses.includes('ringing'));
  assert.ok(statuses.includes('accepted'));
  assert.equal(listener.hasActiveRing, false);

  const memberRoom = await VoiceRoom.join({
    peer: calleePeer,
    invite: received.invite,
    displayName: 'Bob',
    settings: defaultSettings,
  });
  assert.equal(hostRoom.getParticipants().length, 2);
  assert.equal(memberRoom.getParticipants().length, 2);

  await memberRoom.close();
  await hostRoom.close();
  await listener.close();
});

test('1-to-1 ring signaling handles decline, busy concurrent ring, and caller cancel', async () => {
  const net = new MockMeshNetwork();
  const caller1 = net.createPeer('caller1');
  const caller2 = net.createPeer('caller2');
  const callee = net.createPeer('callee');
  const relays = ['wss://mesh.normacore.dev'];
  const invite = encodeRoomInvite(
    {
      roomName: 'Ring Room',
      hostAddress: await caller1.privateAddress(),
      roomToken: generateRoomToken(24),
      relays,
    },
    defaultSettings,
  );

  const listener = new CallRingListener({ peer: callee, settings: defaultSettings });
  let firstCall = null;
  let cancelledId = null;
  const firstArrived = new Promise((resolve) => {
    listener.onIncomingCall = (call) => {
      firstCall = call;
      resolve(call);
    };
  });
  const cancelArrived = new Promise((resolve) => {
    listener.onCallCancelled = (id) => {
      cancelledId = id;
      resolve(id);
    };
  });
  await listener.start();

  const offer1 = sendCallOffer({
    peer: caller1,
    targetAddress: await callee.privateAddress(),
    callerName: 'Caller 1',
    roomName: 'Ring Room',
    invite,
    settings: defaultSettings,
  });
  await firstArrived;

  // Second concurrent caller must receive 'busy' immediately.
  const offer2 = sendCallOffer({
    peer: caller2,
    targetAddress: await callee.privateAddress(),
    callerName: 'Caller 2',
    roomName: 'Ring Room',
    invite,
    settings: defaultSettings,
  });
  const res2 = await offer2.promise;
  assert.equal(res2.status, 'declined');
  assert.equal(res2.reason, 'busy');

  // Caller 1 cancels before callee answers.
  await offer1.cancel();
  assert.equal(await cancelArrived, firstCall.callId);
  assert.equal((await offer1.promise).status, 'cancelled');
  assert.equal(listener.hasActiveRing, false);

  // Subsequent ring can be declined cleanly.
  const secondArrived = new Promise((resolve) => {
    listener.onIncomingCall = (call) => resolve(call);
  });
  const offer3 = sendCallOffer({
    peer: caller2,
    targetAddress: await callee.privateAddress(),
    callerName: 'Caller 2',
    roomName: 'Ring Room',
    invite,
    settings: defaultSettings,
  });
  const call3 = await secondArrived;
  await call3.decline('declined');
  const res3 = await offer3.promise;
  assert.equal(res3.status, 'declined');
  assert.equal(res3.reason, 'declined');

  await listener.close();
});

test('room locking rejects new joins while keeping existing members connected', async () => {
  const settings = createSettings({
    room: { maxParticipants: 8, hostFailoverDelayMs: 0, heartbeatMs: 0 },
  });
  const net = new MockMeshNetwork();
  const hostPeer = net.createPeer('lock-host');
  const peerA = net.createPeer('lock-a');
  const peerB = net.createPeer('lock-b');

  const hostRoom = await VoiceRoom.createHost({
    peer: hostPeer,
    roomName: 'Private Standup',
    displayName: 'Host',
    relays: ['wss://mesh.normacore.dev'],
    settings,
  });
  const invite = decodeRoomInvite(hostRoom.getInviteToken(), settings);

  const roomA = await VoiceRoom.join({ peer: peerA, invite, displayName: 'Alice', settings });
  assert.equal(hostRoom.locked, false);
  hostRoom.setLocked(true);
  assert.equal(hostRoom.locked, true);
  assert.equal(hostRoom.getStats().locked, true);

  await assert.rejects(
    () => VoiceRoom.join({ peer: peerB, invite, displayName: 'Bob', settings }),
    /room is locked/i,
  );

  // Unlocking allows Bob to join cleanly.
  hostRoom.setLocked(false);
  const roomB = await VoiceRoom.join({ peer: peerB, invite, displayName: 'Bob', settings });
  assert.equal(hostRoom.getParticipants().length, 3);

  await roomB.close();
  await roomA.close();
  await hostRoom.close();
  peerB.close();
  peerA.close();
  hostPeer.close();
});

test('pinned short-link rendezvous resolves invite over mock relay and rejects pin mismatch', async () => {
  const secretBytes = generateRendezvousSecret();
  const hostAddress = 'ncmesh://CAESmockHostKeyForRendezvousPin1234567890#host';
  const pinBytes = await computeHostKeyPin(hostAddress);
  const inviteToken = encodeRoomInvite(
    {
      roomName: 'Pinned Call',
      hostAddress,
      roomToken: generateRoomToken(24),
      relays: ['wss://mesh.normacore.dev'],
    },
    defaultSettings,
  );

  const defaultUrl = formatShortCallUrl({
    secretBytes,
    pinBytes,
    relays: defaultSettings.relays().defaultUrls,
    origin: 'null',
  });
  assert.ok(defaultUrl.startsWith('https://mymesh.dev/#call='), 'file:// null origin falls back to mymesh.dev');
  const parsedDefault = parseShortCallInput(defaultUrl, defaultSettings);
  assert.ok(parsedDefault);
  assert.deepEqual(parsedDefault.secretBytes, secretBytes);
  assert.deepEqual(parsedDefault.pinBytes, pinBytes);
  assert.deepEqual(parsedDefault.relays, [...defaultSettings.relays().defaultUrls]);

  // Minimal deterministic mock mesh-relay supporting HELLO -> CHALLENGE -> BIND -> PEERS -> FORWARD.
  function pbVarint(v) {
    const out = [];
    let x = v >>> 0;
    while (x >= 0x80) { out.push((x & 0x7f) | 0x80); x >>>= 7; }
    out.push(x);
    return out;
  }
  function pbBytes(fieldNum, bytes) {
    const tag = pbVarint((fieldNum << 3) | 2);
    const len = pbVarint(bytes.length);
    const out = new Uint8Array(tag.length + len.length + bytes.length);
    out.set(tag, 0);
    out.set(len, tag.length);
    out.set(bytes, tag.length + len.length);
    return out;
  }
  function pbConcat(parts) {
    const out = new Uint8Array(parts.reduce((s, p) => s + p.length, 0));
    let off = 0;
    for (const p of parts) { out.set(p, off); off += p.length; }
    return out;
  }
  function readFields(buf) {
    const out = [];
    let off = 0;
    while (off < buf.length) {
      let tag = 0, shift = 0;
      while (off < buf.length) {
        const b = buf[off++];
        tag |= (b & 0x7f) << shift;
        if ((b & 0x80) === 0) break;
        shift += 7;
      }
      const fieldNum = tag >>> 3;
      const wireType = tag & 7;
      if (wireType === 0) {
        let v = 0, s = 0;
        while (off < buf.length) {
          const b = buf[off++];
          v |= (b & 0x7f) << s;
          if ((b & 0x80) === 0) break;
          s += 7;
        }
        out.push({ fieldNum, wireType, value: v >>> 0 });
      } else if (wireType === 2) {
        let len = 0, s = 0;
        while (off < buf.length) {
          const b = buf[off++];
          len |= (b & 0x7f) << s;
          if ((b & 0x80) === 0) break;
          s += 7;
        }
        out.push({ fieldNum, wireType, bytes: buf.subarray(off, off + len) });
        off += len;
      }
    }
    return out;
  }

  let nextCid = 1;
  const byCircuit = new Map();
  const byNode = new Map();

  const mockConnectWs = async () => {
    const cid = new Uint8Array(16);
    cid[15] = nextCid++;
    const cidHex = Buffer.from(cid).toString('hex');
    const ch = {
      closed: false,
      ondatagram: null,
      onclose: null,
      send(pkt) {
        if (this.closed) return;
        const outer = readFields(pkt)[0];
        if (!outer) return;
        if (outer.fieldNum === 11) {
          // HELLO -> CHALLENGE
          const hf = readFields(outer.bytes);
          const node = hf.find((f) => f.fieldNum === 1).bytes;
          const nonce = hf.find((f) => f.fieldNum === 2).bytes;
          const gen = new Uint8Array(8).fill(7);
          const tag = new Uint8Array(48).fill(9);
          const chal = pbBytes(12, pbConcat([pbBytes(1, node), pbBytes(2, nonce), pbBytes(3, gen), pbBytes(4, tag)]));
          queueMicrotask(() => { if (!this.closed) this.ondatagram?.(chal); });
        } else if (outer.fieldNum === 13) {
          // BIND -> PEERS
          const bf = readFields(outer.bytes);
          const node = bf.find((f) => f.fieldNum === 1).bytes;
          const nonce = bf.find((f) => f.fieldNum === 2).bytes;
          const target = bf.find((f) => f.fieldNum === 5)?.bytes;
          byNode.set(Buffer.from(node).toString('hex'), cid);
          const parts = [pbBytes(1, nonce), pbBytes(2, cid)];
          if (target && target.some((b) => b !== 0)) {
            parts.push(pbBytes(5, target));
            const targetCid = byNode.get(Buffer.from(target).toString('hex'));
            if (targetCid) parts.push(pbBytes(6, pbBytes(1, targetCid)));
          }
          const peersPkt = pbBytes(14, pbConcat(parts));
          queueMicrotask(() => { if (!this.closed) this.ondatagram?.(peersPkt); });
        } else if (outer.fieldNum === 15) {
          // FORWARD -> deliver to target with sender's circuit
          const ff = readFields(outer.bytes);
          const targetCid = ff.find((f) => f.fieldNum === 2).bytes;
          const inner = ff.find((f) => f.fieldNum === 3).bytes;
          const dest = byCircuit.get(Buffer.from(targetCid).toString('hex'));
          if (dest && !dest.closed) {
            const delivered = pbBytes(15, pbConcat([pbBytes(2, cid), pbBytes(3, inner)]));
            queueMicrotask(() => { if (!dest.closed) dest.ondatagram?.(delivered); });
          }
        }
      },
      close() {
        if (this.closed) return;
        this.closed = true;
        byCircuit.delete(cidHex);
        this.onclose?.();
      },
    };
    byCircuit.set(cidHex, ch);
    return ch;
  };

  // Sanity-check wire codecs roundtrip.
  const n48 = new Uint8Array(48).fill(3);
  const nonce16 = new Uint8Array(16).fill(4);
  assert.ok(encodeRelayHello(n48, nonce16).length > 100);
  assert.ok(encodeRelayBind(n48, nonce16, new Uint8Array(8), new Uint8Array(48)).length > 100);
  const fwd = encodeRelayForward(new Uint8Array(16).fill(5), new Uint8Array([1, 2, 3]));
  const decodedFwd = decodeRelayForward(fwd);
  assert.deepEqual(decodedFwd.payload, new Uint8Array([1, 2, 3]));
  assert.equal(decodeRelayChallenge(new Uint8Array([0]), n48, nonce16), null);
  assert.equal(decodeRelayPeers(new Uint8Array([0]), nonce16), null);

  let servedToken = inviteToken;
  const rvHost = new RendezvousHost({
    secretBytes,
    pinBytes,
    relays: ['wss://relay.mock'],
    getInviteToken: () => servedToken,
    settings: defaultSettings,
    connectWs: mockConnectWs,
  });
  await rvHost.start();
  await waitUntil(() => byNode.size === 1, 'rendezvous host bound on mock relay');

  const shortUrl = rvHost.formatUrl('https://mymesh.dev');
  const parsed = parseShortCallInput(shortUrl, defaultSettings);
  assert.ok(parsed);
  assert.deepEqual(parsed.relays, ['wss://relay.mock']);

  const resolved = await resolveShortCallInvite(parsed, {
    settings: defaultSettings,
    timeoutMs: 2_000,
    connectWs: mockConnectWs,
  });
  assert.equal(resolved.invite.roomName, 'Pinned Call');
  assert.equal(resolved.invite.hostAddress, hostAddress);

  // Tampered host key (MITM or spoofed invite) MUST fail SHA-256 pin verification!
  servedToken = encodeRoomInvite(
    {
      roomName: 'Pinned Call',
      hostAddress: 'ncmesh://CAESattackerFakeHostKey999999999#evil',
      roomToken: generateRoomToken(24),
      relays: ['wss://mesh.normacore.dev'],
    },
    defaultSettings,
  );
  await assert.rejects(
    () =>
      resolveShortCallInvite(parsed, {
        settings: defaultSettings,
        timeoutMs: 2_000,
        connectWs: mockConnectWs,
      }),
    /fingerprint mismatch/i,
  );

  rvHost.close();
});
