export declare const MAX_DATAGRAM: 1200;
/** The port of `webrtc://ip`, and of `mesh-relay --webrtc-listen`. */
export declare const DEFAULT_PORT: 47621;

export interface RelayAddress {
  ip: string;
  family: 4 | 6;
  port: number;
}

/** Parse `webrtc://ip` or `webrtc://ip:port`. */
export declare function parseRelayUrl(url: string): RelayAddress;

/** The relay's SDP answer. `secret` is both its ICE user name and password. */
export declare function relayAnswer(relay: RelayAddress, secret: string, mid?: string): string;

/** Carries datagrams only. Run a mesh session inside it, never plain data. */
export declare class RelayChannel {
  private constructor();
  readonly closed: boolean;
  ondatagram: ((datagram: Uint8Array) => void) | null;
  onclose: (() => void) | null;
  /** Returns false if the datagram was dropped, as UDP may do at any time. */
  send(datagram: Uint8Array): boolean;
  close(): void;
}

/** Connect to a relay. Rejects on timeout or abort. */
export declare function connectRelay(
  url: string,
  options?: { timeoutMs?: number; signal?: AbortSignal },
): Promise<RelayChannel>;
