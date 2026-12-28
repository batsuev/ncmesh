// Direct 1-to-1 Call / Ring signaling over ncmesh (stream port 7401).
// Wire-compatible with examples/android-voice/ (Android Telecom ConnectionService).
// Uses the same length-prefixed (u32 BE) UTF-8 JSON framing as room.mjs.

import {
  ControlFrameReader,
  decodeRoomInvite,
  encodeControlMessage,
  generateRoomToken,
  sanitizeDisplayName,
} from './protocol.mjs';
import { defaultSettings } from './settings.mjs';

function makeCallId() {
  return generateRoomToken(12);
}

/**
 * Dials a remote peer's personal ncmesh:// address on `ringPort` (7401) and sends
 * a `ring` call offer carrying the active room invite.
 *
 * Returns `{ callId, promise, cancel() }`:
 * - `promise` resolves to `{ status: 'accepted' | 'declined' | 'cancelled' | 'timeout' | 'error', reason?: string }`.
 * - `onStatus(status)` fires on transitions: `'dialing'`, `'ringing'`, `'accepted'`, `'declined'`, `'cancelled'`, `'timeout'`.
 */
export function sendCallOffer({
  peer,
  targetAddress,
  callerName,
  roomName,
  invite,
  callId = makeCallId(),
  settings = defaultSettings,
  onStatus = null,
}) {
  const roomCfg = settings.room();
  const ringPort = roomCfg.ringPort ?? 7401;
  const connectTimeoutMs = roomCfg.connectTimeoutMs ?? 20_000;
  const ringTimeoutMs = roomCfg.ringTimeoutMs ?? 45_000;
  const maxBytes = roomCfg.maxControlLineBytes ?? 65_536;

  let cancelled = false;
  let settled = false;
  let activeStream = null;
  let activeWriter = null;
  let ringTimer = null;

  const emitStatus = (s, detail = '') => {
    try {
      onStatus?.(s, detail);
    } catch {
      // ignore UI callback errors
    }
  };

  const cleanup = () => {
    clearTimeout(ringTimer);
    ringTimer = null;
    try {
      activeWriter?.releaseLock?.();
    } catch {
      // ignore
    }
    try {
      activeStream?.close?.();
    } catch {
      // ignore
    }
    activeWriter = null;
    activeStream = null;
  };

  const cancel = async () => {
    if (settled) return;
    cancelled = true;
    settled = true;
    if (activeWriter) {
      try {
        const frame = encodeControlMessage({ type: 'cancel', callId }, maxBytes);
        await activeWriter.write(frame);
      } catch {
        // ignore write errors during cancel
      }
    }
    cleanup();
    emitStatus('cancelled');
  };

  const promise = (async () => {
    emitStatus('dialing');
    let reader = null;
    try {
      const peerId = await peer.connect(targetAddress, { timeoutMs: connectTimeoutMs });
      if (cancelled) return { status: 'cancelled' };

      const stream = await peer.openStream(peerId, ringPort, { timeoutMs: connectTimeoutMs });
      if (cancelled) {
        stream.close();
        return { status: 'cancelled' };
      }
      activeStream = stream;
      activeWriter = stream.writable.getWriter();

      const offerFrame = encodeControlMessage(
        {
          type: 'ring',
          callId,
          callerName: sanitizeDisplayName(callerName, roomCfg.maxDisplayNameChars),
          roomName: sanitizeDisplayName(roomName, roomCfg.maxDisplayNameChars),
          invite,
        },
        maxBytes,
      );
      await activeWriter.write(offerFrame);

      reader = stream.readable.getReader();
      const framer = new ControlFrameReader(maxBytes);

      const timeoutPromise = new Promise((resolve) => {
        ringTimer = setTimeout(() => resolve({ timedOut: true }), ringTimeoutMs);
      });

      while (!cancelled) {
        const next = await Promise.race([reader.read(), timeoutPromise]);
        if (next?.timedOut) {
          settled = true;
          try {
            await activeWriter.write(encodeControlMessage({ type: 'cancel', callId }, maxBytes));
          } catch {
            // ignore
          }
          emitStatus('timeout');
          return { status: 'timeout', reason: 'No answer' };
        }
        const { value, done } = next;
        if (done) {
          if (cancelled) return { status: 'cancelled' };
          settled = true;
          emitStatus('declined', 'Peer closed call');
          return { status: 'declined', reason: 'No answer' };
        }
        const msgs = framer.push(value);
        for (const msg of msgs) {
          if (!msg || typeof msg !== 'object') continue;
          if (msg.callId && msg.callId !== callId) continue;
          if (msg.type === 'ringing') {
            emitStatus('ringing');
          } else if (msg.type === 'accept') {
            settled = true;
            emitStatus('accepted');
            return { status: 'accepted' };
          } else if (msg.type === 'decline') {
            settled = true;
            const reason = typeof msg.reason === 'string' && msg.reason ? msg.reason : 'declined';
            emitStatus('declined', reason);
            return { status: 'declined', reason };
          }
        }
      }
      return { status: 'cancelled' };
    } catch (err) {
      if (cancelled) return { status: 'cancelled' };
      settled = true;
      const reason = err?.message || String(err);
      emitStatus('error', reason);
      return { status: 'error', reason };
    } finally {
      try {
        reader?.releaseLock?.();
      } catch {
        // ignore
      }
      cleanup();
    }
  })();

  return { callId, promise, cancel };
}

/**
 * Listens on `ringPort` (7401) for incoming 1-to-1 `ring` offers.
 * Enforces a single active incoming ring slot; concurrent rings receive `decline` (`busy`).
 */
export class CallRingListener {
  #peer;
  #settings;
  #listener = null;
  #closed = false;
  #activeRing = null;

  onIncomingCall = null; // ({ callId, callerPeerId, callerName, roomName, invite, accept(), decline(reason) })
  onCallCancelled = null; // (callId, reason)
  onLog = null; // (level, message)

  constructor({ peer, settings = defaultSettings }) {
    this.#peer = peer;
    this.#settings = settings;
  }

  get hasActiveRing() {
    return this.#activeRing !== null;
  }

  async start() {
    if (this.#listener || this.#closed) return;
    const ringPort = this.#settings.room().ringPort ?? 7401;
    const listener = await this.#peer.listen(ringPort);
    this.#listener = listener;

    (async () => {
      try {
        for await (const stream of listener) {
          if (this.#closed) {
            stream.close();
            break;
          }
          void this.#handleStream(stream);
        }
      } catch (err) {
        if (!this.#closed) {
          this.onLog?.('warn', `ring listener stopped: ${err?.message ?? err}`);
        }
      }
    })();
  }

  async #handleStream(stream) {
    const roomCfg = this.#settings.room();
    const maxBytes = roomCfg.maxControlLineBytes ?? 65_536;
    const ringTimeoutMs = roomCfg.ringTimeoutMs ?? 45_000;
    const reader = stream.readable.getReader();
    const writer = stream.writable.getWriter();
    const framer = new ControlFrameReader(maxBytes);

    const writeMsg = async (obj) => {
      try {
        await writer.write(encodeControlMessage(obj, maxBytes));
      } catch {
        // ignore stream write failures
      }
    };

    let ownRing = null;
    try {
      while (!this.#closed) {
        const { value, done } = await reader.read();
        if (done) break;
        const msgs = framer.push(value);
        for (const msg of msgs) {
          if (!msg || typeof msg !== 'object') continue;
          if (!ownRing) {
            if (msg.type !== 'ring') {
              await writeMsg({ type: 'decline', reason: 'expected ring' });
              stream.close();
              return;
            }
            const callId =
              typeof msg.callId === 'string' && msg.callId.length >= 4 && msg.callId.length <= 64
                ? msg.callId
                : makeCallId();

            let parsedInvite;
            try {
              parsedInvite = decodeRoomInvite(msg.invite, this.#settings);
            } catch {
              await writeMsg({ type: 'decline', callId, reason: 'invalid invite' });
              stream.close();
              return;
            }

            if (this.#activeRing) {
              await writeMsg({ type: 'decline', callId, reason: 'busy' });
              stream.close();
              return;
            }

            const callerName = sanitizeDisplayName(msg.callerName || 'Caller', roomCfg.maxDisplayNameChars);
            const roomName = sanitizeDisplayName(
              msg.roomName || parsedInvite.roomName,
              roomCfg.maxDisplayNameChars,
            );

            let resolved = false;
            const clearRing = () => {
              if (ownRing?.timer) {
                clearTimeout(ownRing.timer);
                ownRing.timer = null;
              }
              if (this.#activeRing === ownRing) {
                this.#activeRing = null;
              }
            };

            const accept = async () => {
              if (resolved) return false;
              resolved = true;
              clearRing();
              await writeMsg({ type: 'accept', callId });
              try {
                stream.close();
              } catch {
                // ignore
              }
              return true;
            };

            const decline = async (reason = 'declined') => {
              if (resolved) return false;
              resolved = true;
              clearRing();
              await writeMsg({ type: 'decline', callId, reason });
              try {
                stream.close();
              } catch {
                // ignore
              }
              return true;
            };

            ownRing = {
              callId,
              accept,
              decline,
              isResolved: () => resolved,
              markCancelled: (reason) => {
                if (resolved) return;
                resolved = true;
                clearRing();
                this.onCallCancelled?.(callId, reason);
              },
              timer: setTimeout(() => {
                if (!resolved) {
                  void decline('timeout');
                  this.onCallCancelled?.(callId, 'timeout');
                }
              }, ringTimeoutMs),
            };
            this.#activeRing = ownRing;

            await writeMsg({ type: 'ringing', callId });
            this.onIncomingCall?.({
              callId,
              callerPeerId: stream.peer,
              callerName,
              roomName,
              invite: parsedInvite,
              rawInvite: msg.invite,
              accept,
              decline,
            });
          } else if (msg.type === 'cancel') {
            ownRing.markCancelled('cancelled');
            stream.close();
            return;
          }
        }
      }
    } catch {
      // stream error handled in finally
    } finally {
      try {
        reader.releaseLock();
      } catch {
        // ignore
      }
      try {
        writer.releaseLock();
      } catch {
        // ignore
      }
      if (ownRing && !ownRing.isResolved()) {
        ownRing.markCancelled('disconnected');
      }
    }
  }

  async close() {
    if (this.#closed) return;
    this.#closed = true;
    if (this.#activeRing) {
      await this.#activeRing.decline('closed');
      this.#activeRing = null;
    }
    try {
      this.#listener?.close?.();
    } catch {
      // ignore
    }
    this.#listener = null;
  }
}
