/** Reserved CLOSE reason sent when a silent session is replaced by a fresh handshake. */
export declare const CLOSE_REASON_SESSION_REPLACED: number;

/** Thrown when another open peer already holds the same identity storage. */
export declare class DuplicateIdentityError extends Error {}

/** Where the app keeps a peer's identity, paired peers and replay counters. */
export interface PeerStorage {
  /** Every record stored so far. */
  load(): Promise<Iterable<[name: string, bytes: Uint8Array]>>;
  /** Resolve only once the record is safe. Reject if it is not. */
  put(name: string, bytes: Uint8Array): Promise<void>;
  /** Optional Web Lock name for cross-tab exclusive locking. */
  readonly lockName?: string;
}

export interface PeerOptions {
  /** One or more `webrtc://host` or `wss://host[:port][/path]` URLs. */
  relays: string[];
  /**
   * Resolves a `webrtc://` relay's hostname to all its IP addresses. Required
   * if a `webrtc://` relay URL has a hostname. `wss://` relays use the browser's
   * own DNS and TLS.
   */
  lookup?: (hostname: string) => Promise<Iterable<string>>;
  /** Without it, the identity ends with the page. */
  storage?: PeerStorage;
  /** Optional Web Lock name for cross-tab exclusive identity locking. */
  lockName?: string;
  /** Label in this peer's address. */
  name?: string;
  /** Where to load `ncmesh_bg.wasm` from, if not next to this module. */
  module?: RequestInfo | URL | Response | BufferSource | WebAssembly.Module;
  /** Opt in to pure-mesh discovery of verified community WebRTC and `wss://` relays. */
  communityRelays?: boolean;
}

export interface PeerStatus {
  id: string;
  connected: boolean;
  state: 'connected' | 'waiting_auth' | 'disconnected';
  /** Clean Unix epoch ms timestamp of next request when `state === 'waiting_auth'`. */
  nextAuthRequestMs: number | null;
  relay: string | null;
  /**
   * The relays that packets from this peer crossed, nearest to it first, and
   * how each was reached. Earlier relays may leave the client link unknown.
   * Empty until reported. Relays write this themselves, so use it only for display.
   */
  relayHops: { id: string; incoming: 'udp' | 'tcp' | 'webrtc' | 'unknown' }[];
  rttMs: number | null;
  /** Share of lost path probes, 0 to 1. */
  loss: number | null;
}

export interface TimeoutOptions {
  timeoutMs?: number;
}

/** One reliable two-way byte stream to a peer. */
export declare class MeshStream {
  private constructor();
  readonly peer: string;
  readonly port: number;
  readonly readable: ReadableStream<Uint8Array>;
  /** `close()` resolves once the peer has received everything. */
  readonly writable: WritableStream<BufferSource>;
  /** Close both directions. Data already written is still sent. */
  close(): void;
}

export declare class MeshListener implements AsyncIterable<MeshStream> {
  private constructor();
  readonly port: number;
  /** The next stream, or null once closed. */
  accept(): Promise<MeshStream | null>;
  close(): void;
  [Symbol.asyncIterator](): AsyncIterator<MeshStream>;
}

export interface DuplicatePeerInfo {
  active: string;
  conflicting: string;
}

export interface WaitingAuthInfo {
  nextRequestAtMs: number;
  retryAfterMs: number;
}

export declare class MeshPeer {
  private constructor();
  static open(options: PeerOptions): Promise<MeshPeer>;
  readonly id: string;
  onconnect: ((peer: string) => void) | null;
  ondisconnect: ((peer: string, reason?: number) => void) | null;
  onduplicate: ((peer: string, info: DuplicatePeerInfo) => void) | null;
  onwaitingauth: ((peer: string, info: WaitingAuthInfo) => void) | null;
  /** Messages may be lost. Use a stream for reliable data. */
  onmessage: ((peer: string, message: Uint8Array) => void) | null;
  /** Permanent. Anyone who has it can pair at any time. */
  privateAddress(): Promise<string>;
  /** Pair by private address, or reconnect by `ncmesh://<id>`. */
  connect(address: string, options?: TimeoutOptions): Promise<string>;
  openStream(peer: string, port: number, options?: TimeoutOptions): Promise<MeshStream>;
  listen(port: number): Promise<MeshListener>;
  /** Send 1 to 8,192 bytes at most once. */
  send(peer: string, message: Uint8Array): Promise<void>;
  peers(): Promise<PeerStatus[]>;
  disconnect(peer: string): Promise<void>;
  close(): Promise<void>;
}
