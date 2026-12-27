export interface ParsedMeshAddress {
  uri: string;
  cleanUri: string;
  nodeId: string;
  shortPrefix: string;
  label: string;
  name: string | null;
  overlayIpv6: string;
  relays: string[];
  tcpRelays: string[];
  directAddrs: string[];
  hasKeys: boolean;
}

export interface DerivedMeshIdentity extends ParsedMeshAddress {
  publicKeyB64Url: string;
}

export interface DeriveFromSeedOptions {
  stateDir: string;
  seedDir?: string;
  name?: string;
  relays?: string[];
  tcpRelays?: string[];
  directAddrs?: string[];
}

export interface DeriveFromPublicKeyOptions {
  publicKeyB64Url: string;
  name?: string;
  relays?: string[];
  tcpRelays?: string[];
  directAddrs?: string[];
}

export interface MeshClientConfig {
  stateDir: string;
  seedDir?: string;
  name?: string;
  /** Local UDP `IP:port`. Defaults to `[::]:0`, for IPv4 and IPv6. */
  listen?: string;
  relays?: string[];
  tcpRelays?: string[];
  useDefaultRelays?: boolean;
  communityRelays?: boolean;
  maxPeers?: number;
  autoUpgradeDirect?: boolean;
  relayOnly?: boolean;
}

export interface MeshClientInfo {
  nodeId: string;
  shortPrefix: string;
  overlayIpv6: string;
  listenAddr: string;
  shareableUri: string;
}

export interface PrivateAddressOptions {
  includeRelays?: boolean;
}

export interface OpenStationTunnelOptions {
  openNormfs?: boolean;
  waitConnected?: boolean;
  connectTimeoutMs?: number;
  maxConnections?: number;
}

export interface MeshTunnelInfo {
  tunnelId: number;
  nodeId: string;
  shortPrefix: string;
  label: string;
  cleanUri: string;
  webListenAddr: string;
  wsUrl: string;
  webUrl: string;
  normfsListenAddr: string | null;
}

export interface MeshPeerStatus {
  peerId: string;
  shortPrefix: string;
  connected: boolean;
  isInitiator: boolean;
  floor: number;
  transport: string;
  /** Reported by the relays in peer-to-local order. Empty on direct or unreported routes. */
  relayHops: { id: string; incoming: "udp" | "tcp" | "webrtc" | "unknown" }[];
  rttMs: number | null;
  lossBp: number | null;
}

export interface LocalRelayHandle {
  relayId: number;
  listenAddr: string;
  stop(): Promise<{ stopped: boolean }>;
}

/** Open the local web or NormFS tunnel with TCP_NODELAY. */
export declare function connectTunnel(listenAddr: string | null): import('node:net').Socket;
export declare function parseAddress(uri: string): ParsedMeshAddress;
export declare function deriveAddressFromSeedDir(options: DeriveFromSeedOptions): DerivedMeshIdentity;
export declare function deriveAddressFromPublicKey(options: DeriveFromPublicKeyOptions): ParsedMeshAddress;
export declare function startLocalRelay(listenAddr?: string): Promise<LocalRelayHandle>;
export declare function resolveNativeAddonPath(explicitPath?: string): string;

export declare class MeshClient {
  static start(config: MeshClientConfig, addonPath?: string): Promise<MeshClient>;
  readonly info: MeshClientInfo;
  readonly nodeId: string;
  readonly shareableUri: string;
  readonly isClosed: boolean;
  /** Return the permanent private address. Anyone who has it can pair at any time. */
  privateAddress(options?: PrivateAddressOptions): Promise<ParsedMeshAddress>;
  openStationTunnel(uri: string, options?: OpenStationTunnelOptions): Promise<MeshTunnelInfo>;
  closeTunnel(target: string | number): Promise<{ closed: boolean }>;
  peerStatuses(): Promise<MeshPeerStatus[]>;
  startEchoListener(port: number): Promise<{ listeningPort: number }>;
  close(): Promise<{ closed: boolean }>;
}
