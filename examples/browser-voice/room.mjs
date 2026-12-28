// Star/Host Fan-Out Voice Room state machine over ncmesh.
// Relies directly on ncmesh's post-quantum transport encryption, authentication,
// and anti-replay (ML-KEM-768 + ML-DSA-65 + AEAD + padded QUIC/TLS cover).
// Transport-agnostic: accepts any MeshPeer-compatible object so browser pages
// and deterministic multi-peer Node tests run the exact same code path.

import {
  ControlFrameReader,
  encodeControlMessage,
  encodeMediaPacket,
  encodeRoomInvite,
  generateRoomToken,
  parseMediaPacket,
  sanitizeDisplayName,
  timingSafeEqualStr,
} from './protocol.mjs';
import { defaultSettings } from './settings.mjs';

export class VoiceRoom {
  #peer;
  #settings;
  #roomName;
  #roomToken;
  #relays;
  #localName;
  #localAddress = '';
  #localMuted = false;
  #localSlot = 0;
  #localJoinSeq = 0;
  #txSeq = 0;

  #isHost = false;
  #locked = false;
  #hostId = null;
  #hostAddress = '';
  #nextJoinSeq = 1;
  #listener = null;
  #hostWriter = null;
  #closed = false;
  #failoverTimer = null;
  #heartbeatTimer = null;
  #backupPeerIds = new Set();

  // Map<peerId, MemberRecord>
  #members = new Map();
  // Map<slot, MemberRecord> for O(1) media dispatch
  #bySlot = new Map();
  // Map<slot, { peerId, lastSeenMs }>
  #activeSpeakers = new Map();

  #stats = {
    txPackets: 0,
    txBytes: 0,
    rxPackets: 0,
    rxBytes: 0,
    forwardedPackets: 0,
    droppedSpoof: 0,
    droppedCap: 0,
  };

  // Callbacks
  onStateChange = null;
  onAudioFrame = null; // ({ peerId, codec, speaking, dtx, seq, level, payload })
  onPeerLeft = null; // (peerId)
  onLog = null; // (level, message)

  constructor({ peer, roomName, roomToken, relays, displayName, isHost, settings = defaultSettings }) {
    this.#peer = peer;
    this.#settings = settings;
    this.#roomName = sanitizeDisplayName(roomName, settings.room().maxDisplayNameChars);
    this.#roomToken = roomToken;
    this.#relays = [...relays];
    this.#localName = sanitizeDisplayName(displayName, settings.room().maxDisplayNameChars);
    this.#isHost = Boolean(isHost);
  }

  static async createHost({
    peer,
    roomName,
    displayName,
    relays,
    roomToken = null,
    settings = defaultSettings,
  }) {
    const token =
      typeof roomToken === 'string' && roomToken.length >= 16 && roomToken.length <= 128
        ? roomToken
        : generateRoomToken(settings.room().roomTokenBytes);
    const room = new VoiceRoom({
      peer,
      roomName,
      roomToken: token,
      relays,
      displayName,
      isHost: true,
      settings,
    });
    await room.#initHost();
    return room;
  }

  static async join({ peer, invite, displayName, settings = defaultSettings }) {
    const room = new VoiceRoom({
      peer,
      roomName: invite.roomName,
      roomToken: invite.roomToken,
      relays: invite.relays,
      displayName,
      isHost: false,
      settings,
    });
    await room.#initMember(invite.hostAddress);
    return room;
  }

  get peerId() {
    return this.#peer.id;
  }

  get isHost() {
    return this.#isHost;
  }

  get locked() {
    return this.#locked;
  }

  setLocked(locked) {
    if (this.#closed || !this.#isHost) return false;
    const next = Boolean(locked);
    if (this.#locked === next) return true;
    this.#locked = next;
    this.#log(
      'info',
      next
        ? 'Room locked — new invites and joins disabled'
        : 'Room unlocked — new joins allowed',
    );
    this.#emitState();
    return true;
  }

  get hostId() {
    return this.#hostId;
  }

  get roomName() {
    return this.#roomName;
  }

  get localMuted() {
    return this.#localMuted;
  }

  get localSlot() {
    return this.#localSlot;
  }

  getInviteToken() {
    const hostAddr = this.#isHost
      ? this.#localAddress
      : this.#hostAddress || this.#members.get(this.#hostId)?.privateAddress || '';
    if (!hostAddr) return null;
    return encodeRoomInvite(
      {
        roomName: this.#roomName,
        hostAddress: hostAddr,
        roomToken: this.#roomToken,
        relays: this.#relays,
      },
      this.#settings,
    );
  }

  getParticipants() {
    const list = [
      {
        peerId: this.#peer.id,
        name: this.#localName,
        isSelf: true,
        isHost: this.#isHost,
        muted: this.#localMuted,
        slot: this.#localSlot,
        joinSeq: this.#localJoinSeq,
        speaking: false,
        level: 0,
      },
    ];
    for (const m of this.#members.values()) {
      list.push({
        peerId: m.peerId,
        name: m.name,
        isSelf: false,
        isHost: m.peerId === this.#hostId,
        muted: m.muted,
        slot: m.slot,
        joinSeq: m.joinSeq,
        speaking: m.speaking,
        level: m.level,
      });
    }
    list.sort((a, b) => a.joinSeq - b.joinSeq);
    return list;
  }

  getStats() {
    return {
      ...this.#stats,
      participantCount: 1 + this.#members.size,
      maxParticipants: this.#settings.room().maxParticipants,
      isHost: this.#isHost,
      locked: this.#locked,
      localSlot: this.#localSlot,
      activeSpeakers: this.#activeSpeakers.size,
    };
  }

  async #initCommon() {
    this.#localAddress = await this.#peer.privateAddress();
    this.#peer.onmessage = (fromPeerId, bytes) => {
      this.#handleMediaDatagram(fromPeerId, bytes);
    };
    this.#peer.ondisconnect = (peerId) => {
      void this.#handlePeerDisconnect(peerId).catch(() => {});
    };
    // Keep the control port open on BOTH Host and Members:
    // - Host accepts joins directly.
    // - Members redirect joiners to the active Host (zero FLAG_RST after handover).
    await this.#startControlListener();
  }

  async #initHost() {
    this.#isHost = true;
    this.#hostId = this.#peer.id;
    this.#localSlot = 0;
    this.#localJoinSeq = 0;
    this.#nextJoinSeq = 1;
    await this.#initCommon();
    this.#startHeartbeat();
    this.#log('info', `Hosting room "${this.#roomName}" (up to ${this.#settings.room().maxParticipants} participants)`);
    this.#emitState();
  }

  #startHeartbeat() {
    clearInterval(this.#heartbeatTimer);
    const { heartbeatMs, memberTimeoutMs } = this.#settings.room();
    if (!heartbeatMs || heartbeatMs <= 0) return;
    this.#heartbeatTimer = setInterval(() => {
      this.#runHeartbeatSweep(Date.now(), memberTimeoutMs);
    }, heartbeatMs);
  }

  // Exposed for deterministic testing as well as periodic timer execution.
  sweepInactiveMembers(now = Date.now()) {
    this.#runHeartbeatSweep(now, this.#settings.room().memberTimeoutMs);
  }

  #runHeartbeatSweep(now, timeoutMs) {
    if (this.#closed || !this.#isHost) return;
    const stale = [];
    for (const member of this.#members.values()) {
      if (timeoutMs > 0 && now - member.lastSeenMs > timeoutMs) {
        stale.push(member.peerId);
      } else if (member.sink) {
        void this.#writeControl(member.sink, { type: 'ping', ts: now });
      }
    }
    for (const peerId of stale) {
      this.#log('warn', `dropping unresponsive peer ${peerId.slice(0, 8)}`);
      this.#removeMemberAsHost(peerId);
    }
  }

  #computeBackupPeerIds() {
    const limit = this.#settings.room().failoverBackupCount ?? 2;
    const sorted = Array.from(this.#members.values()).sort((a, b) => a.joinSeq - b.joinSeq);
    return new Set(sorted.slice(0, limit).map((m) => m.peerId));
  }

  #syncFailoverBackups() {
    const nextBackups = this.#computeBackupPeerIds();
    for (const peerId of nextBackups) {
      if (!this.#backupPeerIds.has(peerId)) {
        const m = this.#members.get(peerId);
        if (m?.privateAddress) {
          this.#broadcastFromHost({
            type: 'failover_backup',
            peerId: m.peerId,
            address: m.privateAddress,
          });
        }
      }
    }
    this.#backupPeerIds = nextBackups;
  }

  async #initMember(hostAddress) {
    await this.#initCommon();
    await this.#connectToHost(hostAddress);
  }

  async #startControlListener() {
    if (this.#listener) return;
    const listener = await this.#peer.listen(this.#settings.room().controlPort);
    this.#listener = listener;

    (async () => {
      try {
        for await (const stream of listener) {
          if (this.#closed) {
            stream.close();
            break;
          }
          void this.#handleIncomingControlStream(stream);
        }
      } catch (err) {
        if (!this.#closed) {
          this.#log('warn', `control listener stopped: ${err?.message ?? err}`);
        }
      }
    })();
  }

  async #openControlStreamWithRetry(hostId, timeoutMs) {
    const port = this.#settings.room().controlPort;
    try {
      return await this.#peer.openStream(hostId, port, { timeoutMs });
    } catch (err) {
      if (this.#closed || !/rejected/i.test(err?.message ?? '')) throw err;
      await new Promise((r) => setTimeout(r, 300));
      if (this.#closed) throw err;
      return await this.#peer.openStream(hostId, port, { timeoutMs });
    }
  }

  async #connectToHost(hostAddress, redirectDepth = 0) {
    if (redirectDepth > 3) {
      throw new Error('too many host redirects while joining room');
    }
    const timeoutMs = this.#settings.room().connectTimeoutMs;
    const hostId = await this.#peer.connect(hostAddress, { timeoutMs });
    this.#hostId = hostId;
    this.#hostAddress = hostAddress;
    const stream = await this.#openControlStreamWithRetry(hostId, timeoutMs);
    const writer = stream.writable.getWriter();
    this.#hostWriter = { writer, stream, queue: Promise.resolve() };

    await this.#writeControl(this.#hostWriter, {
      type: 'join',
      name: this.#localName,
      muted: this.#localMuted,
      token: this.#roomToken,
      address: this.#localAddress,
    });

    const reader = stream.readable.getReader();
    const framer = new ControlFrameReader(this.#settings.room().maxControlLineBytes);
    let welcomed = false;

    const processMemberLoop = async (initialMessages) => {
      try {
        for (const msg of initialMessages) {
          this.#handleMemberControlMessage(msg);
        }
        while (!this.#closed) {
          const { value, done } = await reader.read();
          if (done) break;
          const msgs = framer.push(value);
          for (const msg of msgs) {
            this.#handleMemberControlMessage(msg);
          }
        }
      } catch (err) {
        if (!this.#closed) {
          this.#log('warn', `host control stream ended: ${err?.message ?? err}`);
        }
      } finally {
        reader.releaseLock();
        if (!this.#closed && !this.#isHost) {
          void this.#handleHostLost(hostId).catch(() => {});
        }
      }
    };

    while (!welcomed) {
      const { value, done } = await reader.read();
      if (done) {
        reader.releaseLock();
        throw new Error('host closed control stream before welcome (invalid invite or room full)');
      }
      const msgs = framer.push(value);
      for (let i = 0; i < msgs.length; i += 1) {
        const msg = msgs[i];
        if (msg.type === 'redirect' && typeof msg.hostAddress === 'string' && msg.hostAddress.startsWith('ncmesh://')) {
          reader.releaseLock();
          this.#hostWriter = null;
          stream.close();
          this.#log('info', 'Redirecting join to active room Host…');
          await this.#connectToHost(msg.hostAddress, redirectDepth + 1);
          return;
        }
        if (msg.type === 'error') {
          reader.releaseLock();
          stream.close();
          throw new Error(msg.reason || 'rejected by host');
        }
        if (msg.type === 'welcome') {
          this.#handleMemberControlMessage(msg);
          const hostRec = this.#members.get(hostId);
          if (hostRec && !hostRec.privateAddress) hostRec.privateAddress = hostAddress;
          welcomed = true;
          void processMemberLoop(msgs.slice(i + 1));
          break;
        }
      }
    }
  }

  async #handleIncomingControlStream(stream) {
    const peerId = stream.peer;
    const reader = stream.readable.getReader();
    const writer = stream.writable.getWriter();
    const sink = { writer, stream, queue: Promise.resolve() };
    const framer = new ControlFrameReader(this.#settings.room().maxControlLineBytes);
    let joined = false;

    try {
      while (!this.#closed) {
        const { value, done } = await reader.read();
        if (done) break;
        const msgs = framer.push(value);
        for (const msg of msgs) {
          if (!msg || typeof msg !== 'object') continue;
          if (!joined) {
            if (msg.type !== 'join') {
              await this.#writeControl(sink, { type: 'error', reason: 'expected join first' });
              stream.close();
              return;
            }
            if (!timingSafeEqualStr(msg.token, this.#roomToken)) {
              await this.#writeControl(sink, { type: 'error', reason: 'invalid room token' });
              stream.close();
              return;
            }
            // If we are currently a Member (not Host), transparently redirect
            // the joiner to the active Host instead of resetting the stream!
            if (!this.#isHost) {
              const currentHostAddr =
                this.#hostAddress || this.#members.get(this.#hostId)?.privateAddress || '';
              if (currentHostAddr) {
                await this.#writeControl(sink, { type: 'redirect', hostAddress: currentHostAddr });
              } else {
                await this.#writeControl(sink, { type: 'error', reason: 'host temporarily unavailable' });
              }
              stream.close();
              return;
            }
            if (this.#locked && !this.#members.has(peerId)) {
              await this.#writeControl(sink, { type: 'error', reason: 'room is locked' });
              stream.close();
              return;
            }
            if (1 + this.#members.size >= this.#settings.room().maxParticipants && !this.#members.has(peerId)) {
              await this.#writeControl(sink, { type: 'error', reason: 'room is full' });
              stream.close();
              return;
            }
            if (typeof msg.address !== 'string' || !msg.address.startsWith('ncmesh://')) {
              await this.#writeControl(sink, { type: 'error', reason: 'invalid failover address' });
              stream.close();
              return;
            }

            const existing = this.#members.get(peerId);
            const joinSeq = existing ? existing.joinSeq : this.#nextJoinSeq++;
            const slot = joinSeq & 0xffff;
            const member = {
              peerId,
              slot,
              name: sanitizeDisplayName(msg.name, this.#settings.room().maxDisplayNameChars),
              muted: Boolean(msg.muted),
              joinSeq,
              speaking: false,
              level: 0,
              lastSeenMs: Date.now(),
              privateAddress: msg.address,
              sink,
            };
            this.#members.set(peerId, member);
            this.#bySlot.set(slot, member);
            joined = true;

            // Only include full ncmesh:// addresses for Host + top failover backup
            // successors so welcome frames stay compact even at 32 participants.
            const backups = this.#computeBackupPeerIds();
            this.#backupPeerIds = backups;

            const rosterPayload = [
              {
                peerId: this.#peer.id,
                slot: this.#localSlot,
                name: this.#localName,
                muted: this.#localMuted,
                joinSeq: this.#localJoinSeq,
                address: this.#localAddress,
              },
              ...Array.from(this.#members.values()).map((m) => ({
                peerId: m.peerId,
                slot: m.slot,
                name: m.name,
                muted: m.muted,
                joinSeq: m.joinSeq,
                ...(backups.has(m.peerId) ? { address: m.privateAddress } : {}),
              })),
            ];

            await this.#writeControl(sink, {
              type: 'welcome',
              roomName: this.#roomName,
              hostId: this.#peer.id,
              yourSlot: slot,
              yourJoinSeq: joinSeq,
              roster: rosterPayload,
            });

            this.#broadcastFromHost(
              {
                type: 'member_join',
                member: {
                  peerId: member.peerId,
                  slot: member.slot,
                  name: member.name,
                  muted: member.muted,
                  joinSeq: member.joinSeq,
                  ...(backups.has(member.peerId) ? { address: member.privateAddress } : {}),
                },
              },
              peerId,
            );
            this.#log('info', `${member.name} joined (${1 + this.#members.size} in room)`);
            this.#emitState();
            continue;
          }

          this.#handleHostMemberMessage(peerId, msg);
        }
      }
    } catch (err) {
      if (!this.#closed) {
        this.#log('warn', `control stream for ${peerId.slice(0, 8)} closed: ${err?.message ?? err}`);
      }
    } finally {
      reader.releaseLock();
      if (this.#isHost && joined && this.#members.get(peerId)?.sink === sink) {
        this.#removeMemberAsHost(peerId);
      }
    }
  }

  async claimHost() {
    if (this.#closed || this.#isHost || !this.#hostWriter) return false;
    const oldHostWriter = this.#hostWriter;
    this.#hostWriter = null;

    // Become Host and start listening BEFORE notifying the current Host so
    // incoming transfers connect immediately without races.
    const nextSeq =
      this.getParticipants().reduce((max, c) => Math.max(max, c.joinSeq), this.#localJoinSeq) + 1;
    this.#isHost = true;
    this.#hostId = this.#peer.id;
    this.#localSlot = 0;
    this.#localJoinSeq = 0;
    this.#nextJoinSeq = nextSeq;
    this.#members.clear();
    this.#bySlot.clear();
    this.#backupPeerIds.clear();

    await this.#startControlListener();
    this.#startHeartbeat();
    this.#log('info', 'Taking over as room Host…');
    this.#emitState();

    await this.#writeControl(oldHostWriter, {
      type: 'claim_host',
      address: this.#localAddress,
    });
    try {
      oldHostWriter.stream.close();
    } catch {
      // ignore
    }
    return true;
  }

  async #handleHostTransferOut(newHostId, newHostAddress, newHostName) {
    if (this.#closed || !this.#isHost) return;
    this.#isHost = false;
    clearInterval(this.#heartbeatTimer);
    this.#heartbeatTimer = null;

    const msg = {
      type: 'host_transfer',
      newHostId,
      newHostAddress,
      newHostName,
    };
    const flushes = [];
    for (const m of this.#members.values()) {
      if (m.peerId === newHostId || !m.sink) continue;
      flushes.push(this.#writeControl(m.sink, msg));
    }
    await Promise.allSettled(flushes);

    // Keep #listener running so late joiners using our old invite code get
    // transparently redirected to the new Host instead of getting FLAG_RST.
    for (const m of this.#members.values()) {
      try {
        m.sink?.stream?.close();
      } catch {
        // ignore
      }
    }
    this.#members.clear();
    this.#bySlot.clear();
    this.#backupPeerIds.clear();
    this.#hostId = newHostId;
    this.#hostAddress = newHostAddress;

    this.#log('info', `Handed Host role to ${newHostName} — reconnecting…`);
    this.#emitState();
    try {
      await this.#connectToHost(newHostAddress);
    } catch (err) {
      this.#log('warn', `reconnect to new Host failed: ${err?.message ?? err}`);
    }
  }

  #handleHostMemberMessage(peerId, msg) {
    const member = this.#members.get(peerId);
    if (!member) return;
    member.lastSeenMs = Date.now();

    switch (msg.type) {
      case 'pong':
        break;
      case 'claim_host': {
        if (typeof msg.address !== 'string' || !msg.address.startsWith('ncmesh://')) return;
        void this.#handleHostTransferOut(peerId, msg.address, member.name);
        break;
      }
      case 'mute': {
        member.muted = Boolean(msg.muted);
        if (member.muted) {
          member.speaking = false;
          member.level = 0;
        }
        this.#broadcastFromHost({ type: 'mute', peerId, muted: member.muted }, peerId);
        this.#emitState();
        break;
      }
      case 'leave': {
        this.#removeMemberAsHost(peerId);
        break;
      }
      default:
        break;
    }
  }

  #handleMemberControlMessage(msg) {
    if (!msg || typeof msg !== 'object') return;
    switch (msg.type) {
      case 'welcome': {
        this.#roomName = sanitizeDisplayName(msg.roomName, this.#settings.room().maxDisplayNameChars);
        this.#hostId = msg.hostId;
        this.#localSlot = Number(msg.yourSlot) & 0xffff;
        this.#localJoinSeq = Number(msg.yourJoinSeq) || 1;
        this.#members.clear();
        this.#bySlot.clear();
        for (const item of msg.roster ?? []) {
          if (!item || item.peerId === this.#peer.id) continue;
          this.#installRosterMember(item);
        }
        this.#log('info', `Joined "${this.#roomName}" (${1 + this.#members.size} in room)`);
        this.#emitState();
        break;
      }
      case 'member_join': {
        if (msg.member && msg.member.peerId !== this.#peer.id) {
          this.#installRosterMember(msg.member);
          this.#log('info', `${msg.member.name} joined`);
          this.#emitState();
        }
        break;
      }
      case 'member_leave': {
        const gone = this.#members.get(msg.peerId);
        if (gone) {
          this.#members.delete(msg.peerId);
          this.#bySlot.delete(gone.slot);
          this.#activeSpeakers.delete(gone.slot);
          this.onPeerLeft?.(msg.peerId);
          this.#log('info', `${gone.name} left`);
          this.#emitState();
        }
        break;
      }
      case 'ping': {
        if (this.#hostWriter) {
          void this.#writeControl(this.#hostWriter, { type: 'pong', ts: msg.ts });
        }
        break;
      }
      case 'failover_backup': {
        const m = this.#members.get(msg.peerId);
        if (m && typeof msg.address === 'string' && msg.address.startsWith('ncmesh://')) {
          m.privateAddress = msg.address;
        }
        break;
      }
      case 'host_transfer': {
        if (
          this.#isHost ||
          typeof msg.newHostAddress !== 'string' ||
          !msg.newHostAddress.startsWith('ncmesh://')
        ) {
          break;
        }
        // Update hostId before closing old stream so #handleHostLost is a no-op.
        this.#hostId = msg.newHostId;
        this.#hostAddress = msg.newHostAddress;
        const oldWriter = this.#hostWriter;
        this.#hostWriter = null;
        try {
          oldWriter?.stream?.close();
        } catch {
          // ignore
        }
        const hostName = sanitizeDisplayName(msg.newHostName, this.#settings.room().maxDisplayNameChars);
        this.#log('info', `${hostName} took over as Host — switching…`);
        this.#emitState();
        void this.#connectToHost(msg.newHostAddress).catch((err) => {
          this.#log('warn', `host handover reconnect failed: ${err?.message ?? err}`);
        });
        break;
      }
      case 'mute': {
        const m = this.#members.get(msg.peerId);
        if (m) {
          m.muted = Boolean(msg.muted);
          if (m.muted) {
            m.speaking = false;
            m.level = 0;
          }
          this.#emitState();
        }
        break;
      }
      default:
        break;
    }
  }

  #installRosterMember(item) {
    const slot = Number(item.slot) & 0xffff;
    const member = {
      peerId: item.peerId,
      slot,
      name: sanitizeDisplayName(item.name, this.#settings.room().maxDisplayNameChars),
      muted: Boolean(item.muted),
      joinSeq: Number(item.joinSeq) || 0,
      speaking: false,
      level: 0,
      privateAddress:
        typeof item.address === 'string' && item.address.startsWith('ncmesh://') ? item.address : '',
      sink: null,
    };
    this.#members.set(item.peerId, member);
    this.#bySlot.set(slot, member);
  }

  #removeMemberAsHost(peerId) {
    if (!this.#isHost) return;
    const member = this.#members.get(peerId);
    if (!member) return;
    this.#members.delete(peerId);
    this.#bySlot.delete(member.slot);
    this.#activeSpeakers.delete(member.slot);
    this.onPeerLeft?.(peerId);
    try {
      member.sink?.stream?.close();
    } catch {
      // ignore
    }
    try {
      void this.#peer.disconnect?.(peerId)?.catch?.(() => {});
    } catch {
      // ignore
    }
    this.#backupPeerIds.delete(peerId);
    this.#broadcastFromHost({ type: 'member_leave', peerId });
    this.#syncFailoverBackups();
    this.#log('info', `${member.name} left`);
    this.#emitState();
  }

  async #handlePeerDisconnect(peerId) {
    if (this.#closed) return;
    if (this.#isHost) {
      this.#removeMemberAsHost(peerId);
    } else if (peerId === this.#hostId) {
      await this.#handleHostLost(peerId);
    }
  }

  async #handleHostLost(oldHostId) {
    if (this.#closed || this.#isHost || this.#hostId !== oldHostId) return;
    this.#hostWriter = null;
    const oldHost = this.#members.get(oldHostId);
    if (oldHost) {
      this.#members.delete(oldHostId);
      this.#bySlot.delete(oldHost.slot);
      this.#activeSpeakers.delete(oldHost.slot);
      this.onPeerLeft?.(oldHostId);
    }

    // Deterministic host election: lowest joinSeq among all surviving participants.
    const candidates = this.getParticipants();
    const winner = candidates[0];
    if (!winner) return;

    if (winner.isSelf) {
      this.#isHost = true;
      this.#hostId = this.#peer.id;
      this.#localSlot = 0;
      this.#nextJoinSeq =
        candidates.reduce((max, c) => Math.max(max, c.joinSeq), this.#localJoinSeq) + 1;
      this.#members.clear();
      this.#bySlot.clear();
      this.#backupPeerIds.clear();
      await this.#startControlListener();
      this.#startHeartbeat();
      this.#log('info', 'Host disconnected — promoted this browser to room Host');
      this.#emitState();
      return;
    }

    const nextHost = this.#members.get(winner.peerId);
    if (!nextHost?.privateAddress) {
      this.#log('warn', 'Host disconnected and no failover address is available');
      this.#emitState();
      return;
    }

    this.#log('info', `Host disconnected — failing over to ${nextHost.name}`);
    this.#hostId = winner.peerId;
    clearTimeout(this.#failoverTimer);
    const delay = this.#settings.room().hostFailoverDelayMs;
    const reconnect = async (attempt) => {
      if (this.#closed || this.#isHost) return;
      try {
        await this.#connectToHost(nextHost.privateAddress);
      } catch (err) {
        if (attempt < 3 && !this.#closed && !this.#isHost) {
          this.#failoverTimer = setTimeout(() => void reconnect(attempt + 1), Math.max(delay, 20));
          return;
        }
        this.#log('warn', `host failover failed: ${err?.message ?? err}`);
      }
    };
    this.#failoverTimer = setTimeout(() => void reconnect(0), delay);
    this.#emitState();
  }

  #broadcastFromHost(msg, excludePeerId = null) {
    for (const member of this.#members.values()) {
      if (member.peerId === excludePeerId || !member.sink) continue;
      void this.#writeControl(member.sink, msg);
    }
  }

  #writeControl(sink, msg) {
    const frame = encodeControlMessage(msg, this.#settings.room().maxControlLineBytes);
    sink.queue = sink.queue
      .then(() => sink.writer.write(frame))
      .catch(() => {
        // Stream teardown handled by reader loop.
      });
    return sink.queue;
  }

  async setMuted(muted) {
    this.#localMuted = Boolean(muted);
    if (this.#isHost) {
      this.#broadcastFromHost({ type: 'mute', peerId: this.#peer.id, muted: this.#localMuted });
    } else if (this.#hostWriter) {
      await this.#writeControl(this.#hostWriter, { type: 'mute', muted: this.#localMuted });
    }
    this.#emitState();
  }

  // Pack a compact 12-byte header + audio payload and send over ncmesh:
  // - Member: 1 single datagram to Host (O(1) upload regardless of room size).
  // - Host: fan out to all connected members.
  sendAudioFrame({ codec, speaking, dtx = false, level = 0, payload }) {
    if (this.#closed || this.#localMuted) return;
    const seq = this.#txSeq;
    this.#txSeq = (this.#txSeq + 1) >>> 0;
    const packet = encodeMediaPacket({
      codec,
      speaking,
      dtx,
      senderSlot: this.#localSlot,
      seq,
      level,
      payload,
    });
    if (packet.length > this.#settings.room().maxMediaPacketBytes) {
      return;
    }

    if (this.#isHost) {
      for (const member of this.#members.values()) {
        this.#stats.txPackets += 1;
        this.#stats.txBytes += packet.length;
        void this.#peer.send(member.peerId, packet).catch(() => {});
      }
    } else if (this.#hostId) {
      this.#stats.txPackets += 1;
      this.#stats.txBytes += packet.length;
      void this.#peer.send(this.#hostId, packet).catch(() => {});
    }
  }

  #handleMediaDatagram(fromPeerId, bytes) {
    if (this.#closed) return;
    const parsed = parseMediaPacket(bytes, this.#settings.room().maxMediaPacketBytes);
    if (!parsed) return;

    this.#stats.rxPackets += 1;
    this.#stats.rxBytes += bytes.length;

    const now = Date.now();
    for (const [slot, entry] of this.#activeSpeakers) {
      if (now - entry.lastSeenMs > 1_500) {
        this.#activeSpeakers.delete(slot);
        const m = this.#members.get(entry.peerId);
        if (m) {
          m.speaking = false;
          m.level = 0;
        }
      }
    }

    let sender;
    if (this.#isHost) {
      // Strict anti-spoofing: a member may ONLY send frames tagged with their assigned slot.
      sender = this.#members.get(fromPeerId);
      if (!sender || sender.slot !== parsed.senderSlot) {
        this.#stats.droppedSpoof += 1;
        return;
      }
      sender.lastSeenMs = now;
      if (
        !this.#activeSpeakers.has(parsed.senderSlot) &&
        this.#activeSpeakers.size >= this.#settings.audio().maxActiveSpeakers
      ) {
        this.#stats.droppedCap += 1;
        return;
      }
      this.#activeSpeakers.set(parsed.senderSlot, { peerId: fromPeerId, lastSeenMs: now });

      // Fan out directly to all other participants over their ncmesh sessions.
      for (const other of this.#members.values()) {
        if (other.peerId === fromPeerId) continue;
        this.#stats.forwardedPackets += 1;
        this.#stats.txPackets += 1;
        this.#stats.txBytes += bytes.length;
        void this.#peer.send(other.peerId, bytes).catch(() => {});
      }
    } else {
      // Members only accept media forwarded by the active Host.
      if (fromPeerId !== this.#hostId) {
        this.#stats.droppedSpoof += 1;
        return;
      }
      sender = this.#bySlot.get(parsed.senderSlot);
      if (!sender) {
        this.#stats.droppedSpoof += 1;
        return;
      }
      this.#activeSpeakers.set(parsed.senderSlot, { peerId: sender.peerId, lastSeenMs: now });
    }

    sender.speaking = parsed.speaking && parsed.level > 0;
    sender.level = parsed.level;
    this.onAudioFrame?.({
      peerId: sender.peerId,
      codec: parsed.codec,
      speaking: parsed.speaking,
      dtx: parsed.dtx,
      seq: parsed.seq,
      level: parsed.level,
      payload: parsed.payload,
    });
  }

  #log(level, message) {
    this.onLog?.(level, message);
  }

  #emitState() {
    this.onStateChange?.(this.getParticipants(), this.getStats());
  }

  async close() {
    if (this.#closed) return;
    this.#closed = true;
    clearTimeout(this.#failoverTimer);
    clearInterval(this.#heartbeatTimer);
    this.#heartbeatTimer = null;

    if (!this.#isHost && this.#hostWriter) {
      try {
        await this.#writeControl(this.#hostWriter, { type: 'leave' });
        this.#hostWriter.stream.close();
      } catch {
        // ignore
      }
    }
    if (this.#listener) {
      this.#listener.close();
      this.#listener = null;
    }
    for (const m of this.#members.values()) {
      try {
        m.sink?.stream?.close();
      } catch {
        // ignore
      }
    }
    this.#peer.onmessage = null;
    this.#peer.ondisconnect = null;
    this.#members.clear();
    this.#bySlot.clear();
    this.#activeSpeakers.clear();
  }
}
