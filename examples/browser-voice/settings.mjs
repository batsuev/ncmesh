// Centralized settings for ncmesh browser voice rooms.
// All caps, timeouts, codec parameters, and buffer bounds live here and are
// exposed via context-scoped accessors so tests or callers can override them
// without changing call sites.

const DEFAULT_SETTINGS = Object.freeze({
  audio: Object.freeze({
    sampleRate: 48_000,
    frameDurationMs: 20,
    frameSamples: 960, // 48000 * 0.02
    opusBitrate: 32_000,
    ulawSampleRate: 16_000,
    ulawFrameSamples: 320, // 16000 * 0.02
    vadThreshold: 0.006,
    vadHangoverFrames: 14, // 280 ms tail after speech stops
    maxActiveSpeakers: 8,
  }),
  jitter: Object.freeze({
    targetMs: 60,
    minMs: 40,
    maxMs: 240,
    maxBufferedFrames: 16,
    underrunFadeSamples: 128,
  }),
  room: Object.freeze({
    maxParticipants: 32,
    controlPort: 7400,
    ringPort: 7401,
    roomTokenBytes: 24,
    maxControlLineBytes: 65_536,
    failoverBackupCount: 2,
    heartbeatMs: 5_000,
    memberTimeoutMs: 15_000,
    maxDisplayNameChars: 32,
    maxInviteLength: 8_192,
    maxCallAddressLength: 8_192,
    maxMediaPacketBytes: 1_024,
    connectTimeoutMs: 20_000,
    ringTimeoutMs: 45_000,
    hostFailoverDelayMs: 600,
    statsIntervalMs: 1_000,
  }),
  relays: Object.freeze({
    defaultUrls: Object.freeze(['webrtc://mesh.normacore.dev', 'wss://mesh.normacore.dev']),
    maxRelays: 8,
    lookupEndpoint: '/api/resolve',
    preResolvedHosts: Object.freeze({
      'mesh.normacore.dev': Object.freeze([
        '201.79.3.201',
        '137.184.92.46',
        '157.230.241.17',
      ]),
    }),
    dohEndpoints: Object.freeze([
      'https://cloudflare-dns.com/dns-query',
      'https://dns.google/resolve',
    ]),
  }),
});

function mergeSection(base, override) {
  if (!override || typeof override !== 'object') return base;
  return Object.freeze({ ...base, ...override });
}

export function createSettings(overrides = {}) {
  const cfg = Object.freeze({
    audio: mergeSection(DEFAULT_SETTINGS.audio, overrides.audio),
    jitter: mergeSection(DEFAULT_SETTINGS.jitter, overrides.jitter),
    room: mergeSection(DEFAULT_SETTINGS.room, overrides.room),
    relays: mergeSection(DEFAULT_SETTINGS.relays, overrides.relays),
  });

  return Object.freeze({
    audio: () => cfg.audio,
    jitter: () => cfg.jitter,
    room: () => cfg.room,
    relays: () => cfg.relays,
  });
}

export const defaultSettings = createSettings();
