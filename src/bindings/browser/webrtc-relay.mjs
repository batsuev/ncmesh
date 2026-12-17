// Reach a mesh-relay from a browser over a WebRTC data channel.
//
// Each message carries one mesh datagram, as on UDP: unordered, never resent,
// at most 1,200 bytes. The relay's answer is written here from its address, so
// there is no signaling server to run.
//
// This link does not prove which relay answered. Run a mesh session inside it
// and never send plain data.

export const MAX_DATAGRAM = 1200;
/** The port of `webrtc://ip`, and of `mesh-relay --webrtc-listen`. */
export const DEFAULT_PORT = 47621;
const MIN_DATAGRAM = 5;
// Browsers require a certificate hash. All relays share one public certificate.
const CERT_SHA256 =
  '48:88:08:74:D3:04:44:30:69:86:60:61:8D:C6:6A:33:DE:26:82:B3:8F:A6:17:2D:D5:C2:C7:B0:B3:FF:EF:B3';
const DEFAULT_TIMEOUT_MS = 10_000;
// Drop datagrams instead of letting a slow path build up delay.
const MAX_BUFFERED = 64 * 1024;

/** Parse `webrtc://ip` or `webrtc://ip:port`. */
export function parseRelayUrl(url) {
  const match = /^webrtc:\/\/(?:\[([0-9a-f:.]+)\]|([0-9.]+))(?::(\d{1,5}))?$/i.exec(url);
  const port = Number(match?.[3] ?? DEFAULT_PORT);
  if (!match || port < 1 || port > 65535) {
    throw new TypeError('expected webrtc://ip or webrtc://ip:port');
  }
  return {
    ip: match[1] ?? match[2],
    family: match[1] ? 6 : 4,
    port,
  };
}

/** The relay's SDP answer. `secret` is both its ICE user name and password. */
export function relayAnswer(relay, secret, mid = '0') {
  return [
    'v=0',
    'o=- 1 1 IN IP4 0.0.0.0',
    's=-',
    't=0 0',
    'a=ice-lite',
    `a=group:BUNDLE ${mid}`,
    `m=application ${relay.port} UDP/DTLS/SCTP webrtc-datachannel`,
    `c=IN IP${relay.family} ${relay.ip}`,
    `a=mid:${mid}`,
    `a=ice-ufrag:${secret}`,
    `a=ice-pwd:${secret}`,
    `a=fingerprint:sha-256 ${CERT_SHA256}`,
    'a=setup:passive',
    'a=sctp-port:5000',
    `a=max-message-size:${MAX_DATAGRAM}`,
    `a=candidate:1 1 udp 2130706431 ${relay.ip} ${relay.port} typ host`,
    'a=end-of-candidates',
    '',
  ].join('\r\n');
}

/** One open data channel. Assign `ondatagram` and `onclose` to listen. */
export class RelayChannel {
  ondatagram = null;
  onclose = null;
  #pc;
  #channel;
  #closed = false;

  constructor(pc, channel) {
    this.#pc = pc;
    this.#channel = channel;
    channel.onmessage = ({ data }) => {
      if (data instanceof ArrayBuffer) this.ondatagram?.(new Uint8Array(data));
    };
    channel.onclose = () => this.close();
    pc.onconnectionstatechange = () => {
      if (pc.connectionState === 'failed' || pc.connectionState === 'closed') this.close();
    };
  }

  get closed() {
    return this.#closed;
  }

  /** Returns false if the datagram was dropped, as UDP may do at any time. */
  send(datagram) {
    if (datagram.byteLength < MIN_DATAGRAM || datagram.byteLength > MAX_DATAGRAM) {
      throw new RangeError(`a datagram has ${MIN_DATAGRAM} to ${MAX_DATAGRAM} bytes`);
    }
    if (this.#closed || this.#channel.readyState !== 'open') return false;
    if (this.#channel.bufferedAmount > MAX_BUFFERED) return false;
    this.#channel.send(datagram);
    return true;
  }

  close() {
    if (this.#closed) return;
    this.#closed = true;
    this.#pc.close();
    this.onclose?.();
  }
}

/** Connect to a relay. Rejects on timeout or abort. */
export async function connectRelay(url, { timeoutMs = DEFAULT_TIMEOUT_MS, signal } = {}) {
  const relay = parseRelayUrl(url);
  signal?.throwIfAborted();
  const pc = new RTCPeerConnection();
  let timer;
  let onAbort;
  try {
    const channel = pc.createDataChannel('ncmesh', {
      negotiated: true,
      id: 0,
      ordered: false,
      maxRetransmits: 0,
    });
    channel.binaryType = 'arraybuffer';
    const opened = new Promise((resolve, reject) => {
      channel.onopen = resolve;
      channel.onclose = () => reject(new Error('the relay closed the connection'));
      pc.onconnectionstatechange = () => {
        if (pc.connectionState === 'failed') reject(new Error('cannot reach the relay'));
      };
      timer = setTimeout(() => reject(new Error('timed out connecting to the relay')), timeoutMs);
      onAbort = () => reject(signal.reason);
      signal?.addEventListener('abort', onAbort, { once: true });
    });
    // Negotiation may throw first. Do not leave this rejection unhandled.
    opened.catch(() => {});
    const random = crypto.getRandomValues(new Uint8Array(16));
    const secret = Array.from(random, (b) => b.toString(16).padStart(2, '0')).join('');
    await pc.setLocalDescription(await pc.createOffer());
    const mid = /^a=mid:(\S+)/m.exec(pc.localDescription.sdp)?.[1];
    await pc.setRemoteDescription({ type: 'answer', sdp: relayAnswer(relay, secret, mid) });
    await opened;
    return new RelayChannel(pc, channel);
  } catch (err) {
    pc.close();
    throw err;
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener('abort', onAbort);
  }
}
