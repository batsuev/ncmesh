// Reach a mesh-relay from a browser over a WebSocket (`wss://`) multiplexed
// on the relay's TCP port (typically 443).
//
// Each binary message carries one mesh relay datagram of 5 to 1,200 bytes.
// Always run a mesh session inside it and never send plain data.

export const MAX_DATAGRAM = 1200;
/** The default port of `wss://host`. */
export const DEFAULT_PORT = 443;
const MIN_DATAGRAM = 5;
const DEFAULT_TIMEOUT_MS = 10_000;
// Drop datagrams instead of letting a slow path build up delay.
const MAX_BUFFERED = 64 * 1024;
const WS_OPEN = 1;

/** Parse `wss://host`, `wss://host:port`, or `wss://host:port/path`. */
export function parseWsRelayUrl(url) {
  if (typeof url !== 'string' || /[\r\n\t\0 ]/.test(url)) {
    throw new TypeError('expected wss://host[:port][/path]');
  }
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    throw new TypeError('expected wss://host[:port][/path]');
  }
  if (
    parsed.protocol !== 'wss:' ||
    !parsed.hostname ||
    parsed.username ||
    parsed.password ||
    parsed.hash
  ) {
    throw new TypeError('expected wss://host[:port][/path]');
  }
  const explicitPort = /^wss:\/\/(?:\[[^\]]+\]|[^/:?#]+):([^/?#]*)/i.exec(url);
  if (explicitPort) {
    const raw = explicitPort[1];
    const p = Number(raw);
    if (!/^\d{1,5}$/.test(raw) || p < 1 || p > 65535) {
      throw new TypeError('expected wss://host[:port][/path]');
    }
  }
  const port = parsed.port ? Number(parsed.port) : DEFAULT_PORT;
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new TypeError('expected wss://host[:port][/path]');
  }
  return {
    url: parsed.href,
    host: parsed.hostname,
    port,
    path: parsed.pathname || '/',
  };
}

/** One open WebSocket relay channel. Assign `ondatagram` and `onclose` to listen. */
export class WsRelayChannel {
  ondatagram = null;
  onclose = null;
  #ws;
  #closed = false;

  constructor(ws) {
    this.#ws = ws;
    ws.binaryType = 'arraybuffer';
    ws.onmessage = ({ data }) => {
      if (data instanceof ArrayBuffer) {
        if (data.byteLength >= MIN_DATAGRAM && data.byteLength <= MAX_DATAGRAM) {
          this.ondatagram?.(new Uint8Array(data));
        }
      } else if (ArrayBuffer.isView(data)) {
        if (data.byteLength >= MIN_DATAGRAM && data.byteLength <= MAX_DATAGRAM) {
          this.ondatagram?.(new Uint8Array(data.buffer, data.byteOffset, data.byteLength));
        }
      }
    };
    ws.onclose = () => this.close();
    ws.onerror = () => this.close();
  }

  get closed() {
    return this.#closed;
  }

  /** Returns false if the datagram was dropped. */
  send(datagram) {
    if (datagram.byteLength < MIN_DATAGRAM || datagram.byteLength > MAX_DATAGRAM) {
      throw new RangeError(`a datagram has ${MIN_DATAGRAM} to ${MAX_DATAGRAM} bytes`);
    }
    if (this.#closed || this.#ws.readyState !== WS_OPEN) return false;
    if (this.#ws.bufferedAmount > MAX_BUFFERED) return false;
    this.#ws.send(datagram);
    return true;
  }

  close() {
    if (this.#closed) return;
    this.#closed = true;
    try {
      this.#ws.close();
    } catch {
      // Ignore errors on an already-failed socket.
    }
    this.onclose?.();
  }
}

/** Connect to a `wss://` relay. Rejects on timeout or abort. */
export async function connectWsRelay(
  url,
  { timeoutMs = DEFAULT_TIMEOUT_MS, signal, WebSocket: WsCtor = globalThis.WebSocket } = {},
) {
  const relay = parseWsRelayUrl(url);
  signal?.throwIfAborted();
  if (typeof WsCtor !== 'function') {
    throw new TypeError('WebSocket constructor is unavailable');
  }
  const ws = new WsCtor(relay.url);
  ws.binaryType = 'arraybuffer';
  let timer;
  let onAbort;
  try {
    await new Promise((resolve, reject) => {
      ws.onopen = () => resolve();
      ws.onerror = () => reject(new Error('cannot reach the WebSocket relay'));
      ws.onclose = () => reject(new Error('the WebSocket relay closed the connection'));
      timer = setTimeout(
        () => reject(new Error('timed out connecting to the WebSocket relay')),
        timeoutMs,
      );
      onAbort = () => reject(signal.reason);
      signal?.addEventListener('abort', onAbort, { once: true });
    });
    return new WsRelayChannel(ws);
  } catch (err) {
    ws.onopen = null;
    ws.onerror = null;
    ws.onclose = null;
    try {
      ws.close();
    } catch {
      // Ignore errors while tearing down a failed dial.
    }
    throw err;
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener('abort', onAbort);
  }
}
