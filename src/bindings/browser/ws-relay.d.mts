export declare const MAX_DATAGRAM: 1200;
/** The default port of `wss://host`. */
export declare const DEFAULT_PORT: 443;

export interface WsRelayAddress {
  url: string;
  host: string;
  port: number;
  path: string;
}

/** Parse `wss://host`, `wss://host:port`, or `wss://host:port/path`. */
export declare function parseWsRelayUrl(url: string): WsRelayAddress;

/** Carries relay datagrams over a WebSocket. Run a mesh session inside it. */
export declare class WsRelayChannel {
  private constructor();
  readonly closed: boolean;
  ondatagram: ((datagram: Uint8Array) => void) | null;
  onclose: (() => void) | null;
  /** Returns false if the datagram was dropped. */
  send(datagram: Uint8Array): boolean;
  close(): void;
}

/** Connect to a `wss://` relay. Rejects on timeout or abort. */
export declare function connectWsRelay(
  url: string,
  options?: { timeoutMs?: number; signal?: AbortSignal; WebSocket?: typeof WebSocket },
): Promise<WsRelayChannel>;
