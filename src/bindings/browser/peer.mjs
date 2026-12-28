// A mesh peer in a browser page: the C core and Rust service compiled to
// WebAssembly, connected to relays over WebRTC. Build it with
// `make browser`, which puts this file next to ncmesh.js.
import init, { Peer as Core } from './ncmesh.js';
import { connectRelay, DEFAULT_PORT, parseRelayUrl } from './webrtc-relay.mjs';
import { connectWsRelay, parseWsRelayUrl } from './ws-relay.mjs';

const CONNECT_TIMEOUT_MS = 30_000;

/** Reserved CLOSE reason sent when a silent session is replaced by a fresh handshake. */
export const CLOSE_REASON_SESSION_REPLACED = 0xfe;

/** Thrown when another open peer already holds the same identity storage. */
export class DuplicateIdentityError extends Error {
  constructor(message = 'another peer instance already holds this identity storage') {
    super(message);
    this.name = 'DuplicateIdentityError';
  }
}

const activeStorages = new WeakSet();

async function acquireIdentityLock(storage, lockName, explicitStorage) {
  if (activeStorages.has(storage)) {
    throw new DuplicateIdentityError();
  }
  activeStorages.add(storage);
  let releaseWebLock = null;
  const webLockName =
    lockName ??
    (typeof storage?.lockName === 'string' && storage.lockName
      ? storage.lockName
      : explicitStorage
        ? 'ncmesh-peer-storage'
        : null);
  if (webLockName && typeof navigator !== 'undefined' && typeof navigator?.locks?.request === 'function') {
    try {
      releaseWebLock = await new Promise((resolve, reject) => {
        navigator.locks
          .request(webLockName, { ifAvailable: true }, (lock) => {
            if (!lock) {
              reject(new DuplicateIdentityError(`identity lock "${webLockName}" is already held by another tab`));
              return;
            }
            return new Promise((release) => resolve(release));
          })
          .catch(reject);
      });
    } catch (err) {
      activeStorages.delete(storage);
      throw err;
    }
  }
  let released = false;
  return () => {
    if (released) return;
    released = true;
    activeStorages.delete(storage);
    releaseWebLock?.();
  };
}

/** One reliable two-way byte stream to a peer. */
export class MeshStream {
  #core;

  constructor(core) {
    this.#core = core;
    this.peer = core.peer;
    this.port = core.port;
    /** Closing it early only stops reading. */
    this.readable = new ReadableStream({
      type: 'bytes',
      async pull(controller) {
        const chunk = await core.read();
        if (chunk) {
          controller.enqueue(chunk);
        } else {
          controller.close();
          controller.byobRequest?.respond(0);
        }
      },
    }, { highWaterMark: 0 });
    /** `close()` resolves once the peer has received everything. */
    this.writable = new WritableStream({
      write: (chunk) => core.write(chunk instanceof Uint8Array
        ? chunk
        : ArrayBuffer.isView(chunk)
          ? new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength)
          : new Uint8Array(chunk)),
      close: () => core.closeWrite(),
      abort: () => core.close(),
    });
  }

  /** Close both directions. Data already written is still sent. */
  close() {
    this.#core.close();
  }
}

/** Incoming streams of one port. Iterate with `for await`. */
export class MeshListener {
  #core;

  constructor(core, port) {
    this.#core = core;
    this.port = port;
  }

  /** The next stream, or null once closed. */
  async accept() {
    const stream = await this.#core.accept();
    return stream ? new MeshStream(stream) : null;
  }

  close() {
    this.#core.close();
  }

  async* [Symbol.asyncIterator]() {
    for (let stream; (stream = await this.accept());) yield stream;
  }
}

export class MeshPeer {
  /** Called with a peer ID when its session starts or ends. */
  onconnect = null;
  ondisconnect = null;
  /** Called with a peer ID and `{ active, conflicting }` when a live duplicate M1 is rejected. */
  onduplicate = null;
  /** Called with a peer ID and `{ nextRequestAtMs, retryAfterMs }` when admission is deferred (`WAITING_AUTH`). */
  onwaitingauth = null;
  /** Called with a peer ID and a Uint8Array. Messages may be lost. */
  onmessage = null;
  #core;
  #host;
  #releaseLock;
  #closing = null;

  /**
   * Open this page's peer.
   * - `relays`: one or more `webrtc://host` or `wss://host[:port][/path]` URLs.
   *   The default ports are 47621 (`webrtc://`) and 443 (`wss://`).
   * - `lookup`: required if a `webrtc://` relay URL has a hostname. A page
   *   cannot query DNS, so this takes a hostname and resolves to all its IP
   *   addresses. `wss://` URLs use the browser's own DNS and TLS.
   * - `storage`: where the app keeps this peer's identity, paired peers and
   *   replay counters, as `{ load(), put(name, bytes) }`. `load` resolves to
   *   every `[name, Uint8Array]` stored so far. `put` must resolve only once
   *   the record is safe, and reject if it is not. Never open two peers on the
   *   same records at once. Without it, the identity ends with the page.
   * - `lockName`: optional Web Lock name for cross-tab exclusive identity locking.
   * - `name`: optional label in this peer's address.
   * - `communityRelays`: opt in to pure-mesh community relay discovery (default false).
   */
  static async open({
    relays,
    lookup,
    storage,
    lockName,
    name,
    module,
    communityRelays = false,
  } = {}) {
    if (!relays?.length) throw new TypeError('expected at least one relay URL');
    const explicitStorage = storage !== undefined;
    const store = storage ?? new MemoryStorage();
    const wsRelays = new Map();
    let wsIndex = 0;
    const addresses = relays.map((url) => {
      if (typeof url === 'string' && /^wss:\/\//i.test(url)) {
        const ws = parseWsRelayUrl(url);
        wsIndex += 1;
        // Internal key for MeshService (Tier-3 TCP relay; always relay_only in
        // browsers, never advertised). Host dials the real wss:// URL.
        const synth = `wss://[2001:db8:4d53::${wsIndex.toString(16)}]:${ws.port}`;
        wsRelays.set(synth, ws.url);
        return synth;
      }
      const name = /^webrtc:\/\/([a-z0-9.-]*[a-z][a-z0-9.-]*)(?::(\d{1,5}))?$/i.exec(url);
      if (name) {
        if (!lookup) throw new TypeError(`${url} needs the lookup option`);
        return `${name[1]}:${name[2] ?? DEFAULT_PORT}`;
      }
      const { ip, family, port } = parseRelayUrl(url);
      return family === 6 ? `[${ip}]:${port}` : `${ip}:${port}`;
    });
    const releaseLock = await acquireIdentityLock(store, lockName, explicitStorage);
    try {
      await init(module && { module_or_path: module });
      const host = new Host(store, { lookup, wsRelays });
      try {
        return new MeshPeer(
          await Core.open(host, addresses, name, Boolean(communityRelays)),
          host,
          releaseLock,
        );
      } catch (err) {
        host.close();
        throw err;
      }
    } catch (err) {
      releaseLock();
      throw err;
    }
  }

  /** Use `MeshPeer.open`. */
  constructor(core, host, releaseLock = () => {}) {
    this.#core = core;
    this.#host = host;
    this.#releaseLock = releaseLock;
    this.id = core.id;
    this.#dispatch();
  }

  /**
   * The address others pair with. It is permanent: anyone who has it can pair
   * at any time, so send it only over a private channel.
   */
  privateAddress() {
    return this.#core.privateAddress();
  }

  /**
   * Connect to an `ncmesh://` address. The first time this must be a private
   * address. Later the ID is enough. Resolves to the peer's ID.
   */
  connect(address, { timeoutMs = CONNECT_TIMEOUT_MS } = {}) {
    return this.#core.connect(address, timeoutMs);
  }

  /** Open a stream to a service port of a connected peer. */
  async openStream(peer, port, { timeoutMs = CONNECT_TIMEOUT_MS } = {}) {
    return new MeshStream(await this.#core.openStream(peer, checkPort(port), timeoutMs));
  }

  /** Accept streams on a service port from every paired peer. */
  async listen(port) {
    return new MeshListener(await this.#core.listen(checkPort(port)), port);
  }

  /** Send 1 to 8,192 bytes at most once. Use a stream for reliable data. */
  send(peer, message) {
    return this.#core.sendMessage(peer, message);
  }

  /** State of every known peer: `{ id, connected, relay, relayHops, rttMs, loss }`. */
  async peers() {
    const statuses = await this.#core.peers();
    for (const status of statuses) {
      if (status.relay) {
        status.relay = this.#host.displayRelay(status.relay);
      }
    }
    return statuses;
  }

  disconnect(peer) {
    return this.#core.closePeer(peer, 0);
  }

  /** End every session. The storage is free again once this resolves. */
  close() {
    this.#closing ??= this.#core.close().finally(() => {
      this.#host.close();
      this.#releaseLock();
    });
    return this.#closing;
  }

  async #dispatch() {
    for (let event; (event = await this.#core.nextEvent());) {
      try {
        if (event.type === 'connect') this.onconnect?.(event.peer);
        if (event.type === 'close') this.ondisconnect?.(event.peer, event.data);
        if (event.type === 'duplicate') {
          this.onduplicate?.(event.peer, {
            active: this.#host.displayRelay(event.data.active),
            conflicting: this.#host.displayRelay(event.data.conflicting),
          });
        }
        if (event.type === 'waiting_auth') {
          this.onwaitingauth?.(event.peer, event.data);
        }
        if (event.type === 'message') this.onmessage?.(event.peer, event.data);
      } catch (err) {
        // As for any event handler: report it and carry on.
        reportError(err);
      }
    }
  }
}

function checkPort(port) {
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new RangeError('a port is 1 to 65535');
  }
  return port;
}

class MemoryStorage {
  #records = new Map();

  async load() {
    return [...this.#records];
  }

  async put(name, bytes) {
    this.#records.set(name, bytes);
  }
}

/** What the WebAssembly side calls. See rust/browser.rs in the mesh crate. */
export class Host {
  #storage;
  #connect;
  #connectWs;
  #lookup;
  #wsRelays;
  #abort = new AbortController();

  constructor(
    storage,
    { connect = connectRelay, connectWs = connectWsRelay, lookup, wsRelays = new Map() } = {},
  ) {
    this.#storage = storage;
    this.#connect = connect;
    this.#connectWs = connectWs;
    this.#lookup = lookup;
    this.#wsRelays = wsRelays;
  }

  displayRelay(url) {
    return this.#wsRelays.get(url) ?? url;
  }

  async openRelay(url, onDatagram, onClose) {
    const { signal } = this.#abort;
    const wsUrl = this.#wsRelays.get(url) ?? (url.startsWith('wss://') ? url : null);
    const channel = wsUrl
      ? await this.#connectWs(wsUrl, { signal })
      : await this.#connect(url, { signal });
    if (signal.aborted) {
      channel.close();
      throw signal.reason;
    }
    // The callbacks are gone once the other side calls close().
    let open = true;
    const stop = () => {
      open = false;
      signal.removeEventListener('abort', stop);
      channel.close();
    };
    signal.addEventListener('abort', stop, { once: true });
    channel.ondatagram = (datagram) => { if (open) onDatagram(datagram); };
    channel.onclose = () => { if (open) onClose(); };
    return { send: (datagram) => channel.send(datagram), close: stop };
  }

  async lookup(hostname) {
    return [...await this.#lookup(hostname)];
  }

  async load() {
    return [...await this.#storage.load()];
  }

  async put(name, bytes) {
    await this.#storage.put(name, bytes);
  }

  close() {
    this.#abort.abort();
  }
}
