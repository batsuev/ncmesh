// Pinned short-link live rendezvous over unmodified mesh-relay instances.
//
// Zero changes to mesh-relay are required: every existing mesh-relay forwards
// opaque Packet.record datagrams between any two 48-byte NodeIds via standard
// HELLO -> CHALLENGE -> BIND -> PEERS -> FORWARD (including federated multi-hop).
//
// Short URL format (~112 chars with default relays):
//   https://mymesh.dev/#call=<43-char-secret>.<43-char-host-key-pin>[&r=...]
//
// Cryptographic properties:
//   - secret (32B, 256-bit): derives rendezvousId = SHA-384("mymesh-voice-rv-id-v1|" || S)
//     and AES-256-GCM key via HKDF-SHA256. Provides 128-bit post-quantum confidentiality
//     for the in-flight invite transfer.
//   - pin (32B, 256-bit): SHA-256(utf8(hostAddress)). Joiner verifies this commitment
//     against the received host ML-DSA-65 + ML-KEM-768 address before connecting, so
//     even a malicious relay or an attacker who stole S cannot impersonate the Host.
//   - Zero private keys or traffic decryption keys ever travel in the link or invite.

import {
  decodeRoomInvite,
  fromBase64Url,
  resolveRelayHostname,
  sanitizeRelayUrls,
  toBase64Url,
} from './protocol.mjs';
import { defaultSettings } from './settings.mjs';

const encoder = new TextEncoder();
const decoder = new TextDecoder();

// Protobuf outer Packet field tags (matching src/shared/mesh/src/packets.h)
const PACKET_RECORD = 5;
const PACKET_HELLO = 11;
const PACKET_CHALLENGE = 12;
const PACKET_BIND = 13;
const PACKET_PEERS = 14;
const PACKET_FORWARD = 15;

const RELAY_MAX_HOPS = 4;
const RELAY_BIND_REFRESH_MS = 15_000;
const RELAY_RECONNECT_BASE_MS = 1_200;
const RELAY_RECONNECT_MAX_MS = 12_000;
const HELLO_PADDING = new Uint8Array(58);
const ZERO_NODE_ID = new Uint8Array(48);

// Rendezvous encrypted envelope constants
const RV_MAGIC_0 = 0x52; // 'R'
const RV_MAGIC_1 = 0x56; // 'V'
const RV_VERSION = 1;
const MSG_REQ = 1;
const MSG_CHUNK = 2;
const CHUNK_PAYLOAD_BYTES = 768; // keeps inner Packet.record well below 1,163B trunk cap
const MAX_CHUNKS = 16;

// --- Minimal Protobuf Helpers ---

function encodeVarint(val) {
  const out = [];
  let v = val >>> 0;
  while (v >= 0x80) {
    out.push((v & 0x7f) | 0x80);
    v >>>= 7;
  }
  out.push(v);
  return out;
}

function readVarint(buf, off) {
  let val = 0;
  let shift = 0;
  let i = off;
  while (i < buf.length && shift < 35) {
    const b = buf[i++];
    val |= (b & 0x7f) << shift;
    if ((b & 0x80) === 0) return { value: val >>> 0, next: i };
    shift += 7;
  }
  return null;
}

function concatBytes(parts) {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

function pbBytesField(fieldNum, bytes) {
  if (!bytes || bytes.length === 0) return new Uint8Array(0);
  const tag = encodeVarint((fieldNum << 3) | 2);
  const len = encodeVarint(bytes.length);
  const out = new Uint8Array(tag.length + len.length + bytes.length);
  out.set(tag, 0);
  out.set(len, tag.length);
  out.set(bytes, tag.length + len.length);
  return out;
}

function pbVarintField(fieldNum, value) {
  if (!value) return new Uint8Array(0);
  const tag = encodeVarint((fieldNum << 3) | 0);
  const val = encodeVarint(value);
  return new Uint8Array([...tag, ...val]);
}

function readPbFields(buf) {
  const fields = [];
  let off = 0;
  while (off < buf.length) {
    const tagRes = readVarint(buf, off);
    if (!tagRes) return null;
    off = tagRes.next;
    const fieldNum = tagRes.value >>> 3;
    const wireType = tagRes.value & 7;
    if (fieldNum === 0) return null;
    if (wireType === 0) {
      const valRes = readVarint(buf, off);
      if (!valRes) return null;
      off = valRes.next;
      fields.push({ fieldNum, wireType, value: valRes.value });
    } else if (wireType === 2) {
      const lenRes = readVarint(buf, off);
      if (!lenRes || lenRes.next + lenRes.value > buf.length) return null;
      const start = lenRes.next;
      const end = start + lenRes.value;
      off = end;
      fields.push({ fieldNum, wireType, bytes: buf.subarray(start, end) });
    } else if (wireType === 1) {
      if (off + 8 > buf.length) return null;
      off += 8;
    } else if (wireType === 5) {
      if (off + 4 > buf.length) return null;
      off += 4;
    } else {
      return null;
    }
  }
  return fields;
}

function unwrapPacket(buf, expectedKind) {
  const fields = readPbFields(buf);
  if (!fields) return null;
  let payload = null;
  for (const f of fields) {
    if (f.fieldNum === 1 && f.wireType === 0) {
      if (f.value !== 0) return null;
      continue;
    }
    if (f.fieldNum === expectedKind && f.wireType === 2 && !payload) {
      payload = f.bytes;
      continue;
    }
    return null;
  }
  return payload;
}

function bytesEqual(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= a[i] ^ b[i];
  return diff === 0;
}

// --- Relay Wire Codecs (exact match to mesh.h / relay.c) ---

export function encodeRelayHello(nodeId48, nonce16) {
  const body = concatBytes([
    pbBytesField(1, nodeId48),
    pbBytesField(2, nonce16),
    pbBytesField(3, HELLO_PADDING),
  ]);
  return pbBytesField(PACKET_HELLO, body);
}

export function decodeRelayChallenge(buf, expectedNode48, expectedNonce16) {
  const body = unwrapPacket(buf, PACKET_CHALLENGE);
  if (!body) return null;
  const fields = readPbFields(body);
  if (!fields) return null;
  let node = null;
  let nonce = null;
  let generation = null;
  let tag = null;
  for (const f of fields) {
    if (f.wireType !== 2) continue;
    if (f.fieldNum === 1) node = f.bytes;
    else if (f.fieldNum === 2) nonce = f.bytes;
    else if (f.fieldNum === 3) generation = f.bytes;
    else if (f.fieldNum === 4) tag = f.bytes;
  }
  if (!node || !nonce || !generation || !tag) return null;
  if (generation.length !== 8 || tag.length !== 48) return null;
  if (!bytesEqual(node, expectedNode48) || !bytesEqual(nonce, expectedNonce16)) return null;
  return { generation: new Uint8Array(generation), tag: new Uint8Array(tag) };
}

export function encodeRelayBind(nodeId48, nonce16, generation8, tag48, peerId48 = ZERO_NODE_ID) {
  const body = concatBytes([
    pbBytesField(1, nodeId48),
    pbBytesField(2, nonce16),
    pbBytesField(3, generation8),
    pbBytesField(4, tag48),
    pbBytesField(5, peerId48),
  ]);
  return pbBytesField(PACKET_BIND, body);
}

export function decodeRelayPeers(buf, expectedNonce16) {
  const body = unwrapPacket(buf, PACKET_PEERS);
  if (!body) return null;
  const fields = readPbFields(body);
  if (!fields) return null;
  let nonce = null;
  let selfCircuit = null;
  let peerId = null;
  const candidates = [];
  for (const f of fields) {
    if (f.fieldNum === 1 && f.wireType === 2) nonce = f.bytes;
    else if (f.fieldNum === 2 && f.wireType === 2) selfCircuit = f.bytes;
    else if (f.fieldNum === 5 && f.wireType === 2) peerId = f.bytes;
    else if (f.fieldNum === 6 && f.wireType === 2) {
      const cFields = readPbFields(f.bytes);
      const c = cFields?.find((cf) => cf.fieldNum === 1 && cf.wireType === 2);
      if (c && c.bytes.length === 16) candidates.push(new Uint8Array(c.bytes));
    }
  }
  if (!nonce || !selfCircuit || selfCircuit.length !== 16) return null;
  if (expectedNonce16 && !bytesEqual(nonce, expectedNonce16)) return null;
  return {
    selfCircuit: new Uint8Array(selfCircuit),
    peerId: peerId ? new Uint8Array(peerId) : null,
    candidates,
  };
}

export function encodeRelayForward(targetCircuit16, payloadBytes) {
  // Wrap opaque payload in Packet.record so mesh-relay valid_inner() accepts it.
  const recordPacket = pbBytesField(PACKET_RECORD, payloadBytes);
  const fwdBody = concatBytes([
    pbVarintField(1, RELAY_MAX_HOPS),
    pbBytesField(2, targetCircuit16),
    pbBytesField(3, recordPacket),
  ]);
  return pbBytesField(PACKET_FORWARD, fwdBody);
}

export function decodeRelayForward(buf) {
  const body = unwrapPacket(buf, PACKET_FORWARD);
  if (!body) return null;
  const fields = readPbFields(body);
  if (!fields) return null;
  let circuit = null;
  let inner = null;
  for (const f of fields) {
    if (f.fieldNum === 2 && f.wireType === 2) circuit = f.bytes;
    else if (f.fieldNum === 3 && f.wireType === 2) inner = f.bytes;
  }
  if (!circuit || circuit.length !== 16 || !inner) return null;
  const payload = unwrapPacket(inner, PACKET_RECORD);
  if (!payload) return null;
  return { senderCircuit: new Uint8Array(circuit), payload: new Uint8Array(payload) };
}

// --- Cryptographic Primitives & Link Encoding ---

export function generateRendezvousSecret() {
  const bytes = new Uint8Array(32);
  globalThis.crypto.getRandomValues(bytes);
  return bytes;
}

export async function computeHostKeyPin(hostAddress) {
  const hash = await globalThis.crypto.subtle.digest('SHA-256', encoder.encode(String(hostAddress).trim()));
  return new Uint8Array(hash);
}

export async function deriveRendezvousMaterial(secretBytes) {
  const idInput = concatBytes([encoder.encode('mymesh-voice-rv-id-v1|'), secretBytes]);
  const rendezvousId = new Uint8Array(await globalThis.crypto.subtle.digest('SHA-384', idInput));
  const baseKey = await globalThis.crypto.subtle.importKey(
    'raw',
    secretBytes,
    'HKDF',
    false,
    ['deriveKey'],
  );
  const aeadKey = await globalThis.crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: rendezvousId,
      info: encoder.encode('mymesh-voice-rv-key-v1'),
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
  return { rendezvousId, aeadKey };
}

function sameRelaySet(a, b) {
  if (a.length !== b.length) return false;
  const setA = new Set(a.map((u) => u.toLowerCase()));
  return b.every((u) => setA.has(u.toLowerCase()));
}

export function formatShortCallUrl({ secretBytes, pinBytes, relays, origin, settings = defaultSettings }) {
  const code = `${toBase64Url(secretBytes)}.${toBase64Url(pinBytes)}`;
  const defaults = settings.relays().defaultUrls;
  const cleanRelays = sanitizeRelayUrls(relays, settings.relays().maxRelays);
  const base = (origin && origin !== 'null' ? origin : 'https://mymesh.dev').replace(/\/+$/, '');
  if (!cleanRelays.length || sameRelaySet(cleanRelays, defaults)) {
    return `${base}/#call=${code}`;
  }
  const extra = cleanRelays.map((r) => `r=${encodeURIComponent(r)}`).join('&');
  return `${base}/#call=${code}&${extra}`;
}

export function parseShortCallInput(raw, settings = defaultSettings) {
  if (typeof raw !== 'string') return null;
  let text = raw.trim();
  if (!text) return null;

  let customRelays = [];
  const hashIdx = text.indexOf('#');
  if (hashIdx >= 0) {
    text = text.slice(hashIdx + 1);
  }
  if (text.startsWith('call=')) {
    const params = new URLSearchParams(text);
    text = (params.get('call') ?? '').trim();
    customRelays = sanitizeRelayUrls(params.getAll('r'), settings.relays().maxRelays);
  }

  const parts = text.split('.');
  if (parts.length !== 2 || parts[0].length !== 43 || parts[1].length !== 43) {
    return null;
  }
  try {
    const secretBytes = fromBase64Url(parts[0]);
    const pinBytes = fromBase64Url(parts[1]);
    if (secretBytes.length !== 32 || pinBytes.length !== 32) return null;
    const relays = customRelays.length ? customRelays : [...settings.relays().defaultUrls];
    return {
      secretBytes,
      pinBytes,
      secretB64: parts[0],
      pinB64: parts[1],
      relays,
    };
  } catch {
    return null;
  }
}

async function sealRvMessage(aeadKey, rendezvousId, msgType, plaintextBytes) {
  const nonce = new Uint8Array(12);
  globalThis.crypto.getRandomValues(nonce);
  const aad = concatBytes([encoder.encode('mymesh-rv-v1|'), rendezvousId, new Uint8Array([msgType])]);
  const ct = new Uint8Array(
    await globalThis.crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: nonce, additionalData: aad },
      aeadKey,
      plaintextBytes,
    ),
  );
  const out = new Uint8Array(4 + 12 + ct.length);
  out[0] = RV_MAGIC_0;
  out[1] = RV_MAGIC_1;
  out[2] = RV_VERSION;
  out[3] = msgType;
  out.set(nonce, 4);
  out.set(ct, 16);
  return out;
}

async function openRvMessage(aeadKey, rendezvousId, expectedType, payloadBytes) {
  if (!payloadBytes || payloadBytes.length < 4 + 12 + 16) return null;
  if (payloadBytes[0] !== RV_MAGIC_0 || payloadBytes[1] !== RV_MAGIC_1 || payloadBytes[2] !== RV_VERSION) {
    return null;
  }
  const msgType = payloadBytes[3];
  if (expectedType != null && msgType !== expectedType) return null;
  const nonce = payloadBytes.subarray(4, 16);
  const ct = payloadBytes.subarray(16);
  const aad = concatBytes([encoder.encode('mymesh-rv-v1|'), rendezvousId, new Uint8Array([msgType])]);
  try {
    const pt = await globalThis.crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: nonce, additionalData: aad },
      aeadKey,
      ct,
    );
    return { msgType, plaintext: new Uint8Array(pt) };
  } catch {
    return null;
  }
}

// --- Relay Transport Opening (supports both wss:// and webrtc://) ---

async function openRelayChannel(relayUrl, { signal, settings, connectWs, connectWebRtc, lookup }) {
  if (/^wss:\/\//i.test(relayUrl)) {
    if (typeof connectWs !== 'function') throw new Error('connectWs transport not configured');
    return await connectWs(relayUrl, { signal, timeoutMs: 7_000 });
  }
  if (typeof connectWebRtc !== 'function') throw new Error('connectWebRtc transport not configured');
  const m = /^webrtc:\/\/([a-z0-9.-]*[a-z][a-z0-9.-]*)(?::(\d{1,5}))?$/i.exec(relayUrl);
  if (m) {
    const host = m[1];
    const port = m[2] ? `:${m[2]}` : '';
    const resolver = lookup ?? ((h) => resolveRelayHostname(h, settings));
    const ips = await resolver(host);
    if (!ips.length) throw new Error(`could not resolve relay ${host}`);
    let lastErr;
    for (const ip of ips) {
      const target = ip.includes(':') ? `webrtc://[${ip}]${port}` : `webrtc://${ip}${port}`;
      try {
        return await connectWebRtc(target, { signal, timeoutMs: 5_000 });
      } catch (err) {
        lastErr = err;
        if (signal?.aborted) throw err;
      }
    }
    throw lastErr ?? new Error(`could not reach ${relayUrl}`);
  }
  return await connectWebRtc(relayUrl, { signal, timeoutMs: 6_000 });
}

function randomBytes(n) {
  const out = new Uint8Array(n);
  globalThis.crypto.getRandomValues(out);
  return out;
}

// Perform HELLO -> CHALLENGE -> BIND -> PEERS handshake over an open relay channel.
function bindOnChannel(channel, selfNodeId48, targetPeerId48, { timeoutMs = 4_000, onForward } = {}) {
  return new Promise((resolve, reject) => {
    const nonce = randomBytes(16);
    let settled = false;
    let bound = false;
    let resendTimer = null;
    const deadline = setTimeout(() => {
      if (!settled) {
        settled = true;
        clearInterval(resendTimer);
        reject(new Error('relay bind timed out'));
      }
    }, timeoutMs);

    const prevHandler = channel.ondatagram;
    channel.ondatagram = (datagram) => {
      const chal = decodeRelayChallenge(datagram, selfNodeId48, nonce);
      if (chal && !bound) {
        const bindPkt = encodeRelayBind(selfNodeId48, nonce, chal.generation, chal.tag, targetPeerId48);
        channel.send(bindPkt);
        return;
      }
      const peers = decodeRelayPeers(datagram, nonce);
      if (peers && !bound) {
        bound = true;
        clearTimeout(deadline);
        clearInterval(resendTimer);
        if (onForward) {
          channel.ondatagram = (d) => {
            const fwd = decodeRelayForward(d);
            if (fwd) onForward(fwd);
          };
        } else {
          channel.ondatagram = prevHandler;
        }
        if (!settled) {
          settled = true;
          resolve(peers);
        }
        return;
      }
      if (onForward) {
        const fwd = decodeRelayForward(datagram);
        if (fwd) onForward(fwd);
      }
    };

    const helloPkt = encodeRelayHello(selfNodeId48, nonce);
    channel.send(helloPkt);
    resendTimer = setInterval(() => {
      if (!bound && !channel.closed) channel.send(helloPkt);
    }, 650);
  });
}

// --- Host Rendezvous Listener ---

export class RendezvousHost {
  #secretBytes;
  #pinBytes;
  #relays;
  #getInviteToken;
  #settings;
  #connectWs;
  #connectWebRtc;
  #lookup;
  #onLog;

  #rendezvousId = null;
  #aeadKey = null;
  #closed = false;
  #abort = new AbortController();
  #channels = new Set();
  #timers = new Set();
  #lastServeByCircuit = new Map();

  constructor({
    secretBytes,
    pinBytes,
    relays,
    getInviteToken,
    settings = defaultSettings,
    connectWs,
    connectWebRtc,
    lookup,
    onLog,
  }) {
    this.#secretBytes = new Uint8Array(secretBytes);
    this.#pinBytes = new Uint8Array(pinBytes);
    this.#relays = sanitizeRelayUrls(relays, settings.relays().maxRelays);
    this.#getInviteToken = getInviteToken;
    this.#settings = settings;
    this.#connectWs = connectWs;
    this.#connectWebRtc = connectWebRtc;
    this.#lookup = lookup;
    this.#onLog = onLog;
  }

  get secretBytes() {
    return this.#secretBytes;
  }

  get pinBytes() {
    return this.#pinBytes;
  }

  get closed() {
    return this.#closed;
  }

  formatUrl(origin) {
    return formatShortCallUrl({
      secretBytes: this.#secretBytes,
      pinBytes: this.#pinBytes,
      relays: this.#relays,
      origin,
      settings: this.#settings,
    });
  }

  async start() {
    if (this.#closed) return;
    const mat = await deriveRendezvousMaterial(this.#secretBytes);
    this.#rendezvousId = mat.rendezvousId;
    this.#aeadKey = mat.aeadKey;

    // Prefer wss:// relays first (fastest & works everywhere), plus any webrtc:// relays.
    const ordered = [
      ...this.#relays.filter((r) => /^wss:\/\//i.test(r)),
      ...this.#relays.filter((r) => !/^wss:\/\//i.test(r)),
    ];
    for (const relayUrl of ordered) {
      void this.#maintainRelay(relayUrl);
    }
  }

  async #maintainRelay(relayUrl) {
    let backoff = RELAY_RECONNECT_BASE_MS;
    while (!this.#closed) {
      let channel = null;
      let refreshTimer = null;
      try {
        channel = await openRelayChannel(relayUrl, {
          signal: this.#abort.signal,
          settings: this.#settings,
          connectWs: this.#connectWs,
          connectWebRtc: this.#connectWebRtc,
          lookup: this.#lookup,
        });
        if (this.#closed) {
          channel.close();
          return;
        }
        this.#channels.add(channel);

        const handleForward = (fwd) => {
          void this.#handleIncomingRequest(channel, fwd);
        };

        await bindOnChannel(channel, this.#rendezvousId, ZERO_NODE_ID, {
          timeoutMs: 5_000,
          onForward: handleForward,
        });
        backoff = RELAY_RECONNECT_BASE_MS;

        // Refresh relay slot before the 30s TTL expires.
        refreshTimer = setInterval(() => {
          if (this.#closed || channel.closed) return;
          void bindOnChannel(channel, this.#rendezvousId, ZERO_NODE_ID, {
            timeoutMs: 4_500,
            onForward: handleForward,
          }).catch(() => {
            channel.close();
          });
        }, RELAY_BIND_REFRESH_MS);
        this.#timers.add(refreshTimer);

        await new Promise((resolve) => {
          const prevClose = channel.onclose;
          channel.onclose = () => {
            prevClose?.();
            resolve();
          };
          if (channel.closed) resolve();
        });
      } catch (err) {
        if (!this.#closed && err?.name !== 'AbortError') {
          this.#onLog?.('warn', `short-link relay (${relayUrl}): ${err?.message ?? err}`);
        }
      } finally {
        if (refreshTimer) {
          clearInterval(refreshTimer);
          this.#timers.delete(refreshTimer);
        }
        if (channel) {
          this.#channels.delete(channel);
          channel.close();
        }
      }

      if (this.#closed) return;
      await new Promise((r) => {
        const t = setTimeout(r, backoff);
        this.#timers.add(t);
      });
      backoff = Math.min(RELAY_RECONNECT_MAX_MS, Math.round(backoff * 1.7));
    }
  }

  async #handleIncomingRequest(channel, { senderCircuit, payload }) {
    if (this.#closed || channel.closed) return;
    const opened = await openRvMessage(this.#aeadKey, this.#rendezvousId, MSG_REQ, payload);
    if (!opened) return;

    // Rate-limit per sender circuit to avoid amplification on duplicate retries.
    const cKey = toBase64Url(senderCircuit);
    const now = Date.now();
    const prev = this.#lastServeByCircuit.get(cKey) ?? 0;
    if (now - prev < 350) return;
    this.#lastServeByCircuit.set(cKey, now);
    if (this.#lastServeByCircuit.size > 128) {
      for (const [k, ts] of this.#lastServeByCircuit) {
        if (now - ts > 15_000) this.#lastServeByCircuit.delete(k);
      }
    }

    let reqId;
    try {
      const msg = JSON.parse(decoder.decode(opened.plaintext));
      if (!msg || msg.op !== 'get' || typeof msg.reqId !== 'string' || msg.reqId.length !== 16) return;
      reqId = encoder.encode(msg.reqId);
    } catch {
      return;
    }

    const inviteToken = this.#getInviteToken();
    if (!inviteToken) return;
    const rawBytes = encoder.encode(inviteToken);
    const total = Math.ceil(rawBytes.length / CHUNK_PAYLOAD_BYTES);
    if (total === 0 || total > MAX_CHUNKS) return;

    for (let idx = 0; idx < total; idx += 1) {
      if (this.#closed || channel.closed) return;
      const slice = rawBytes.subarray(idx * CHUNK_PAYLOAD_BYTES, (idx + 1) * CHUNK_PAYLOAD_BYTES);
      const chunkBody = new Uint8Array(16 + 2 + slice.length);
      chunkBody.set(reqId, 0);
      chunkBody[16] = idx;
      chunkBody[17] = total;
      chunkBody.set(slice, 18);

      const sealed = await sealRvMessage(this.#aeadKey, this.#rendezvousId, MSG_CHUNK, chunkBody);
      const fwd = encodeRelayForward(senderCircuit, sealed);
      channel.send(fwd);
    }
  }

  close() {
    if (this.#closed) return;
    this.#closed = true;
    this.#abort.abort();
    for (const t of this.#timers) {
      clearTimeout(t);
      clearInterval(t);
    }
    this.#timers.clear();
    for (const ch of this.#channels) {
      ch.close();
    }
    this.#channels.clear();
  }
}

// --- Joiner Short-Link Resolver ---

export async function resolveShortCallInvite(
  parsedShort,
  {
    settings = defaultSettings,
    timeoutMs = 8_000,
    connectWs,
    connectWebRtc,
    lookup,
  } = {},
) {
  const { secretBytes, pinBytes, relays } = parsedShort;
  const { rendezvousId, aeadKey } = await deriveRendezvousMaterial(secretBytes);
  const abort = new AbortController();
  const reqIdStr = Array.from(randomBytes(8), (b) => b.toString(16).padStart(2, '0')).join('');
  const reqPlaintext = encoder.encode(JSON.stringify({ op: 'get', reqId: reqIdStr }));
  const joinerNodeId = randomBytes(48);

  const ordered = [
    ...relays.filter((r) => /^wss:\/\//i.test(r)),
    ...relays.filter((r) => !/^wss:\/\//i.test(r)),
  ];
  if (!ordered.length) throw new Error('No relays configured for call link.');

  const resolveViaRelay = async (relayUrl) => {
    const channel = await openRelayChannel(relayUrl, {
      signal: abort.signal,
      settings,
      connectWs,
      connectWebRtc,
      lookup,
    });
    let pollTimer = null;
    try {
      const chunks = new Map();
      let expectedTotal = null;

      return await new Promise((resolve, reject) => {
        const deadline = setTimeout(() => reject(new Error('host_unreachable')), timeoutMs);
        const onAbort = () => {
          clearTimeout(deadline);
          reject(new Error('aborted'));
        };
        abort.signal.addEventListener('abort', onAbort, { once: true });

        const onForward = async ({ payload }) => {
          const opened = await openRvMessage(aeadKey, rendezvousId, MSG_CHUNK, payload);
          if (!opened || opened.plaintext.length < 18) return;
          const gotReqId = decoder.decode(opened.plaintext.subarray(0, 16));
          if (gotReqId !== reqIdStr) return;
          const idx = opened.plaintext[16];
          const total = opened.plaintext[17];
          if (!total || total > MAX_CHUNKS || idx >= total) return;
          if (expectedTotal === null) expectedTotal = total;
          if (expectedTotal !== total) return;
          if (!chunks.has(idx)) {
            chunks.set(idx, new Uint8Array(opened.plaintext.subarray(18)));
          }
          if (chunks.size === expectedTotal) {
            clearTimeout(deadline);
            clearInterval(pollTimer);
            abort.signal.removeEventListener('abort', onAbort);
            const assembled = concatBytes(
              Array.from({ length: expectedTotal }, (_, i) => chunks.get(i)),
            );
            resolve(decoder.decode(assembled));
          }
        };

        let candidates = [];
        const sendQuery = async () => {
          if (abort.signal.aborted || channel.closed) return;
          if (!candidates.length) {
            try {
              const peers = await bindOnChannel(channel, joinerNodeId, rendezvousId, {
                timeoutMs: 3_000,
                onForward: (fwd) => void onForward(fwd),
              });
              candidates = peers.candidates;
            } catch {
              return;
            }
          }
          if (!candidates.length) return;
          const sealed = await sealRvMessage(aeadKey, rendezvousId, MSG_REQ, reqPlaintext);
          for (const cid of candidates) {
            if (!channel.closed) channel.send(encodeRelayForward(cid, sealed));
          }
        };

        void sendQuery();
        pollTimer = setInterval(() => void sendQuery(), 900);
      });
    } finally {
      clearInterval(pollTimer);
      channel.close();
    }
  };

  try {
    const inviteToken = await Promise.any(ordered.map((u) => resolveViaRelay(u)));
    abort.abort();
    const invite = decodeRoomInvite(inviteToken, settings);
    const actualPin = await computeHostKeyPin(invite.hostAddress);
    if (!bytesEqual(actualPin, pinBytes)) {
      throw new Error('Link verification failed: host key fingerprint mismatch.');
    }
    return { invite, inviteToken };
  } catch (err) {
    abort.abort();
    if (err?.message?.includes('fingerprint mismatch')) throw err;
    throw new Error('Could not reach host — the call may have ended or been locked.');
  }
}
