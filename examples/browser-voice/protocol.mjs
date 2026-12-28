// Wire framing for ncmesh voice media datagrams, length-delimited JSON control
// messages, and URL-hash room invites.
//
// All transport confidentiality, authentication, and anti-replay are provided
// directly by ncmesh (ML-KEM-768 + ML-DSA-65 + AEAD + padded QUIC/TLS cover).
// Media packets therefore only carry a compact 12-byte routing/audio header:
//   [0]     magic (0x56 'V')
//   [1]     flags: bit0=speaking, bit1=dtx, bits2..3=codec (0=Opus48k, 1=uLaw16k)
//   [2..3]  senderSlot (u16 BE, assigned by Host; 0 = Host)
//   [4..7]  seq (u32 BE)
//   [8]     audio level (0..255)
//   [9..11] reserved (0)
//   [12..]  encoded audio payload

export const MEDIA_MAGIC = 0x56; // 'V'
export const MEDIA_HEADER_LEN = 12;

export const CODEC_OPUS_48K = 0;
export const CODEC_ULAW_16K = 1;

export const FLAG_SPEAKING = 1 << 0;
export const FLAG_DTX = 1 << 1;

const MAX_CODEC_ID = 1;

export function toBase64Url(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function fromBase64Url(text) {
  if (typeof text !== 'string' || !/^[A-Za-z0-9_-]+$/.test(text)) {
    throw new Error('invalid base64url string');
  }
  const pad = text.length % 4 === 0 ? '' : '='.repeat(4 - (text.length % 4));
  const binary = atob(text.replace(/-/g, '+').replace(/_/g, '/') + pad);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function generateRoomToken(byteLen = 24) {
  const buf = new Uint8Array(byteLen);
  globalThis.crypto.getRandomValues(buf);
  return toBase64Url(buf);
}

export function timingSafeEqualStr(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  if (a.length !== b.length || a.length === 0) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export function encodeMediaPacket({
  codec,
  speaking = true,
  dtx = false,
  senderSlot,
  seq,
  level = 0,
  payload,
}) {
  if (codec !== CODEC_OPUS_48K && codec !== CODEC_ULAW_16K) {
    throw new RangeError(`unsupported codec id: ${codec}`);
  }
  if (!(payload instanceof Uint8Array) || payload.length === 0) {
    throw new TypeError('payload must be a non-empty Uint8Array');
  }
  const pkt = new Uint8Array(MEDIA_HEADER_LEN + payload.length);
  const view = new DataView(pkt.buffer);
  let flags = (codec & 0x03) << 2;
  if (speaking) flags |= FLAG_SPEAKING;
  if (dtx) flags |= FLAG_DTX;

  pkt[0] = MEDIA_MAGIC;
  pkt[1] = flags;
  view.setUint16(2, senderSlot & 0xffff, false);
  view.setUint32(4, seq >>> 0, false);
  pkt[8] = Math.max(0, Math.min(255, Math.round(level)));
  pkt[9] = 0;
  pkt[10] = 0;
  pkt[11] = 0;
  pkt.set(payload, MEDIA_HEADER_LEN);
  return pkt;
}

export function parseMediaPacket(bytes, maxPacketBytes) {
  if (!(bytes instanceof Uint8Array)) return null;
  if (bytes.length < MEDIA_HEADER_LEN + 1) return null;
  if (maxPacketBytes && bytes.length > maxPacketBytes) return null;
  if (bytes[0] !== MEDIA_MAGIC) return null;

  const flags = bytes[1];
  const codec = (flags >> 2) & 0x03;
  if (codec > MAX_CODEC_ID) return null;

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  return {
    codec,
    speaking: (flags & FLAG_SPEAKING) !== 0,
    dtx: (flags & FLAG_DTX) !== 0,
    senderSlot: view.getUint16(2, false),
    seq: view.getUint32(4, false),
    level: bytes[8],
    payload: bytes.subarray(MEDIA_HEADER_LEN),
  };
}

export function sanitizeDisplayName(name, maxChars = 32) {
  const cleaned = String(name ?? '')
    .replace(/[\x00-\x1f\x7f]/g, '')
    .trim()
    .slice(0, maxChars);
  return cleaned || 'Guest';
}

export function sanitizeRelayUrls(urls, maxRelays = 8) {
  if (!Array.isArray(urls)) return [];
  const out = [];
  const seen = new Set();
  for (const raw of urls) {
    if (typeof raw !== 'string') continue;
    const trimmed = raw.trim();
    if (!/^(wss|webrtc):\/\/\S+$/i.test(trimmed)) continue;
    if (seen.has(trimmed)) continue;
    seen.add(trimmed);
    out.push(trimmed);
    if (out.length >= maxRelays) break;
  }
  return out;
}

export function encodeRoomInvite({ roomName, hostAddress, roomToken, relays }, settings) {
  const roomCfg = settings.room();
  const name = sanitizeDisplayName(roomName, roomCfg.maxDisplayNameChars);
  const host = String(hostAddress ?? '').trim();
  const token = String(roomToken ?? '').trim();
  const cleanRelays = sanitizeRelayUrls(relays, settings.relays().maxRelays);

  if (!host.startsWith('ncmesh://')) {
    throw new Error('hostAddress must be an ncmesh:// private address');
  }
  if (!token || cleanRelays.length === 0) {
    throw new Error('invite missing required token or relays');
  }

  // Avoid double-base64 encoding the PQ ncmesh:// URI by encoding fields as compact URL params.
  const params = new URLSearchParams();
  params.set('v', '2');
  params.set('n', name);
  params.set('h', host.slice('ncmesh://'.length));
  params.set('t', token);
  for (const r of cleanRelays) {
    params.append('r', r);
  }
  const encoded = `ncmesh-voice:?${params.toString()}`;
  if (encoded.length > roomCfg.maxInviteLength) {
    throw new Error('encoded invite exceeds maximum length');
  }
  return encoded;
}

export function formatShareableInvite(inviteToken) {
  // Always return the bare portable room address (never a URL with query/hash)
  // so room credentials never appear in browser history, link previews, or logs.
  return String(inviteToken ?? '').trim();
}

export function decodeRoomInvite(raw, settings) {
  if (typeof raw !== 'string') throw new Error('invite must be a string');
  let token = raw.trim();

  // Accept full URL (https://.../#room=...), raw hash (#room=...), or bare ncmesh-voice: token.
  const hashIdx = token.indexOf('#');
  if (hashIdx >= 0 && !token.startsWith('ncmesh-voice:')) {
    const hashParams = new URLSearchParams(token.slice(hashIdx + 1));
    token = hashParams.get('room') ?? token.slice(hashIdx + 1);
  }
  if (token.startsWith('ncmesh-voice%3A') || token.startsWith('ncmesh-voice%3a')) {
    try {
      token = decodeURIComponent(token);
    } catch {
      // keep raw
    }
  }

  const roomCfg = settings.room();
  if (!token || token.length > roomCfg.maxInviteLength) {
    throw new Error('invite payload empty or too large');
  }

  // Compact format: ncmesh-voice:?v=2&n=...&h=...&t=...&r=...
  if (token.startsWith('ncmesh-voice:?')) {
    const params = new URLSearchParams(token.slice('ncmesh-voice:?'.length));
    if (params.get('v') !== '2') {
      throw new Error('unsupported invite version');
    }
    const hostBody = (params.get('h') ?? '').trim();
    if (!hostBody) {
      throw new Error('invalid host address in invite');
    }
    const roomToken = (params.get('t') ?? '').trim();
    if (roomToken.length < 16 || roomToken.length > 128) {
      throw new Error('invalid room token in invite');
    }
    const relays = sanitizeRelayUrls(params.getAll('r'), settings.relays().maxRelays);
    if (relays.length === 0) {
      throw new Error('invite contains no valid relay URLs');
    }
    return {
      roomName: sanitizeDisplayName(params.get('n'), roomCfg.maxDisplayNameChars),
      hostAddress: `ncmesh://${hostBody}`,
      roomToken,
      relays,
    };
  }

  // Legacy base64url JSON format: ncmesh-voice:<b64url>
  let b64 = token;
  if (b64.startsWith('ncmesh-voice:')) {
    b64 = b64.slice('ncmesh-voice:'.length);
  }
  const parsed = JSON.parse(new TextDecoder().decode(fromBase64Url(b64)));
  if (!parsed || typeof parsed !== 'object' || parsed.v !== 2) {
    throw new Error('unsupported invite version');
  }
  if (typeof parsed.h !== 'string' || !parsed.h.startsWith('ncmesh://')) {
    throw new Error('invalid host address in invite');
  }
  if (typeof parsed.t !== 'string' || parsed.t.length < 16 || parsed.t.length > 128) {
    throw new Error('invalid room token in invite');
  }
  const relays = sanitizeRelayUrls(parsed.r, settings.relays().maxRelays);
  if (relays.length === 0) {
    throw new Error('invite contains no valid relay URLs');
  }

  return {
    roomName: sanitizeDisplayName(parsed.n, roomCfg.maxDisplayNameChars),
    hostAddress: parsed.h,
    roomToken: parsed.t,
    relays,
  };
}

// Direct 1-to-1 personal Call Card (`ncmesh-call:?v=1&n=<name>&a=<addrBody>&r=<relay>...`)
// or bare `ncmesh://...` address so browsers and native Android phones can ring each other directly.
export function isCallAddress(raw) {
  if (typeof raw !== 'string') return false;
  const trimmed = raw.trim();
  return trimmed.startsWith('ncmesh-call:') || trimmed.startsWith('ncmesh://');
}

export function encodeCallAddress({ displayName, address, relays }, settings) {
  const roomCfg = settings.room();
  const name = sanitizeDisplayName(displayName, roomCfg.maxDisplayNameChars);
  const target = String(address ?? '').trim();
  const cleanRelays = sanitizeRelayUrls(relays, settings.relays().maxRelays);

  if (!target.startsWith('ncmesh://')) {
    throw new Error('address must be an ncmesh:// private address');
  }
  if (cleanRelays.length === 0) {
    throw new Error('call address requires at least one valid relay');
  }

  const params = new URLSearchParams();
  params.set('v', '1');
  params.set('n', name);
  params.set('a', target.slice('ncmesh://'.length));
  for (const r of cleanRelays) {
    params.append('r', r);
  }
  const encoded = `ncmesh-call:?${params.toString()}`;
  const maxLen = roomCfg.maxCallAddressLength ?? roomCfg.maxInviteLength;
  if (encoded.length > maxLen) {
    throw new Error('encoded call address exceeds maximum length');
  }
  return encoded;
}

export function decodeCallAddress(raw, settings) {
  if (typeof raw !== 'string') throw new Error('call address must be a string');
  const trimmed = raw.trim();
  const roomCfg = settings.room();
  const maxLen = roomCfg.maxCallAddressLength ?? roomCfg.maxInviteLength;
  if (!trimmed || trimmed.length > maxLen) {
    throw new Error('call address empty or too large');
  }

  if (trimmed.startsWith('ncmesh://')) {
    const hashIdx = trimmed.indexOf('#');
    const fragment = hashIdx >= 0 ? trimmed.slice(hashIdx + 1) : '';
    let label = fragment;
    try {
      label = decodeURIComponent(fragment);
    } catch {
      // keep raw
    }
    return {
      displayName: sanitizeDisplayName(label || 'Peer', roomCfg.maxDisplayNameChars),
      address: trimmed,
      relays: [...settings.relays().defaultUrls],
    };
  }

  if (!trimmed.startsWith('ncmesh-call:?')) {
    throw new Error('unsupported call address scheme');
  }

  const params = new URLSearchParams(trimmed.slice('ncmesh-call:?'.length));
  if (params.get('v') !== '1') {
    throw new Error('unsupported call address version');
  }
  const addrBody = (params.get('a') ?? '').trim();
  if (!addrBody) {
    throw new Error('invalid target address in call card');
  }
  const parsedRelays = sanitizeRelayUrls(params.getAll('r'), settings.relays().maxRelays);
  const relays = parsedRelays.length > 0 ? parsedRelays : [...settings.relays().defaultUrls];
  return {
    displayName: sanitizeDisplayName(params.get('n') || 'Peer', roomCfg.maxDisplayNameChars),
    address: `ncmesh://${addrBody}`,
    relays,
  };
}

// Resolve a webrtc:// relay hostname in browser environments:
// 1. Optional same-origin lookup endpoint (e.g. /api/resolve/:host from serve.mjs)
// 2. Public CORS-enabled DNS-over-HTTPS (Cloudflare / Google) for pure static hosting
// Never throws on failure: returns [] so MeshPeer seamlessly falls back to wss:// relays.
const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const IPV6_RE = /^[0-9a-fA-F:]+$/;

export function extractDohIps(json) {
  if (!json || !Array.isArray(json.Answer)) return [];
  const ips = [];
  const seen = new Set();
  for (const ans of json.Answer) {
    if (!ans || (ans.type !== 1 && ans.type !== 28) || typeof ans.data !== 'string') continue;
    const ip = ans.data.trim();
    const valid = ans.type === 1 ? IPV4_RE.test(ip) : ip.includes(':') && IPV6_RE.test(ip);
    if (!valid || seen.has(ip)) continue;
    seen.add(ip);
    ips.push(ip);
  }
  return ips;
}

export async function resolveRelayHostname(
  hostname,
  settings,
  { fetchFn = globalThis.fetch, loc = globalThis.location } = {},
) {
  const host = String(hostname ?? '').trim().toLowerCase();
  const relayCfg = settings.relays();
  const preResolved = relayCfg.preResolvedHosts?.[host];

  // 1. Try same-origin /api/resolve/:host when hosted with a local resolver (e.g. serve.mjs).
  const isHttp = loc && (loc.protocol === 'http:' || loc.protocol === 'https:');
  if (typeof fetchFn === 'function' && isHttp && relayCfg.lookupEndpoint) {
    try {
      const resp = await fetchFn(`${relayCfg.lookupEndpoint}/${encodeURIComponent(host)}`);
      if (resp.ok) {
        const data = await resp.json();
        const ips = Array.isArray(data) ? data : Array.isArray(data?.ips) ? data.ips : [];
        if (ips.length > 0) return ips;
      }
    } catch {
      // Fall through
    }
  }

  // 2. Use pre-resolved relay IPs immediately (zero third-party DNS calls, 0 ms startup).
  if (Array.isArray(preResolved) && preResolved.length > 0) {
    return [...preResolved];
  }

  // 3. For custom user-supplied webrtc:// hostnames, fall back to CORS DoH JSON.
  if (typeof fetchFn === 'function') {
    for (const base of relayCfg.dohEndpoints ?? []) {
      try {
        const [rA, rAAAA] = await Promise.all([
          fetchFn(`${base}?name=${encodeURIComponent(host)}&type=A`, {
            headers: { Accept: 'application/dns-json' },
          }),
          fetchFn(`${base}?name=${encodeURIComponent(host)}&type=AAAA`, {
            headers: { Accept: 'application/dns-json' },
          }),
        ]);
        const ips = [];
        if (rA.ok) ips.push(...extractDohIps(await rA.json()));
        if (rAAAA.ok) ips.push(...extractDohIps(await rAAAA.json()));
        const unique = [...new Set(ips)];
        if (unique.length > 0) return unique;
      } catch {
        // Try next DoH provider
      }
    }
  }

  return [];
}

// Per-tab sessionStorage adapter implementing MeshPeer's `{ load(), put(name, bytes) }`
// storage contract. Preserves the user's ncmesh identity key and replay counters across
// browser refreshes while remaining isolated per tab and wiping when the tab closes.
export function createSessionMeshStorage(store = globalThis.sessionStorage, prefix = 'ncmesh_voice_rec:') {
  if (!store) return undefined;
  return {
    async load() {
      const entries = [];
      for (let i = 0; i < store.length; i += 1) {
        const key = store.key(i);
        if (!key || !key.startsWith(prefix)) continue;
        const name = key.slice(prefix.length);
        const val = store.getItem(key);
        if (!val) continue;
        try {
          entries.push([name, fromBase64Url(val)]);
        } catch {
          // Ignore malformed entry
        }
      }
      return entries;
    },
    async put(name, bytes) {
      const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
      store.setItem(prefix + String(name), toBase64Url(u8));
    },
    clear() {
      const toRemove = [];
      for (let i = 0; i < store.length; i += 1) {
        const key = store.key(i);
        if (key && key.startsWith(prefix)) toRemove.push(key);
      }
      for (const key of toRemove) store.removeItem(key);
    },
  };
}

// Length-prefixed (u32 BE) UTF-8 JSON framing over reliable MeshStream.
export function encodeControlMessage(obj, maxBytes) {
  const body = new TextEncoder().encode(JSON.stringify(obj));
  if (body.length === 0 || body.length > maxBytes) {
    throw new Error(`control message size ${body.length} out of bounds (1..${maxBytes})`);
  }
  const frame = new Uint8Array(4 + body.length);
  new DataView(frame.buffer).setUint32(0, body.length, false);
  frame.set(body, 4);
  return frame;
}

export class ControlFrameReader {
  #buf = new Uint8Array(0);
  #maxBytes;

  constructor(maxBytes) {
    this.#maxBytes = maxBytes;
  }

  push(chunk) {
    if (!chunk?.length) return [];
    const merged = new Uint8Array(this.#buf.length + chunk.length);
    merged.set(this.#buf, 0);
    merged.set(chunk, this.#buf.length);
    this.#buf = merged;

    const messages = [];
    while (this.#buf.length >= 4) {
      const view = new DataView(this.#buf.buffer, this.#buf.byteOffset, this.#buf.byteLength);
      const len = view.getUint32(0, false);
      if (len === 0 || len > this.#maxBytes) {
        this.#buf = new Uint8Array(0);
        throw new Error(`control frame length ${len} exceeds cap ${this.#maxBytes}`);
      }
      if (this.#buf.length < 4 + len) break;
      const slice = this.#buf.subarray(4, 4 + len);
      const msg = JSON.parse(new TextDecoder().decode(slice));
      this.#buf = this.#buf.subarray(4 + len);
      messages.push(msg);
    }
    return messages;
  }
}
