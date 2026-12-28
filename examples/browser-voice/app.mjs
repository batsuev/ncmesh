// Browser UI wiring for ncmesh encrypted voice rooms.
// Clean, minimal interface backed by @normacore/mesh-browser, VoiceRoom Star/Host
// fan-out with voluntary handover + auto-failover, and VoiceAudioEngine.

import { MeshPeer } from './mesh/peer.mjs';
import { VoiceAudioEngine } from './audio.mjs';
import { CallRingListener, sendCallOffer } from './call.mjs';
import {
  createSessionMeshStorage,
  decodeCallAddress,
  decodeRoomInvite,
  encodeCallAddress,
  formatShareableInvite,
  isCallAddress,
  resolveRelayHostname,
  sanitizeDisplayName,
  sanitizeRelayUrls,
} from './protocol.mjs';
import { VoiceRoom } from './room.mjs';
import { defaultSettings } from './settings.mjs';

const settings = defaultSettings;
const MAX_LOG_ITEMS = 80;
const SESSION_CALL_KEY = 'ncmesh_voice_active_call';

function decodeEmbeddedWasm() {
  const b64 = globalThis.__NCMESH_WASM_B64__;
  if (typeof b64 !== 'string' || !b64.length) return undefined;
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

let cachedWasmBytes;

const $ = (id) => document.getElementById(id);

const els = {
  lobbyView: $('lobbyView'),
  inputDisplayName: $('inputDisplayName'),
  resumeBanner: $('resumeBanner'),
  resumeText: $('resumeText'),
  btnResumeCall: $('btnResumeCall'),
  btnDismissResume: $('btnDismissResume'),
  createForm: $('createForm'),
  btnCreate: $('btnCreate'),
  joinForm: $('joinForm'),
  inputInvite: $('inputInvite'),
  btnJoin: $('btnJoin'),
  chkReadyCalls: $('chkReadyCalls'),
  readyStatus: $('readyStatus'),
  myCallCardRow: $('myCallCardRow'),
  myCallCardInput: $('myCallCardInput'),
  btnCopyCallCard: $('btnCopyCallCard'),
  inputRoomName: $('inputRoomName'),
  inputRelays: $('inputRelays'),
  lobbyError: $('lobbyError'),

  roomView: $('roomView'),
  brandTitle: $('brandTitle'),
  callTimer: $('callTimer'),
  hdrCountText: $('hdrCountText'),
  btnCopyInviteTop: $('btnCopyInviteTop'),
  ringingBanner: $('ringingBanner'),
  ringingText: $('ringingText'),
  btnCancelRing: $('btnCancelRing'),
  inviteBanner: $('inviteBanner'),
  inviteLinkInput: $('inviteLinkInput'),
  btnCopyInvite: $('btnCopyInvite'),
  btnCopyInviteLabel: $('btnCopyInviteLabel'),
  btnShareInvite: $('btnShareInvite'),
  btnHideInvite: $('btnHideInvite'),
  participantGrid: $('participantGrid'),

  moreSheet: $('moreSheet'),
  selectMic: $('selectMic'),
  rangeMasterVol: $('rangeMasterVol'),
  btnScreenLock: $('btnScreenLock'),
  btnClaimHost: $('btnClaimHost'),
  btnToggleInfo: $('btnToggleInfo'),
  detailsBox: $('detailsBox'),
  diagSummary: $('diagSummary'),
  eventLog: $('eventLog'),

  btnMute: $('btnMute'),
  btnMuteLabel: $('btnMuteLabel'),
  iconMicOn: $('iconMicOn'),
  iconMicOff: $('iconMicOff'),
  selectOutput: $('selectOutput'),
  btnPickOutput: $('btnPickOutput'),
  btnMore: $('btnMore'),
  btnLeave: $('btnLeave'),
  toast: $('toast'),
  incomingCallModal: $('incomingCallModal'),
  incomingCallerName: $('incomingCallerName'),
  incomingRoomName: $('incomingRoomName'),
  btnAcceptCall: $('btnAcceptCall'),
  btnDeclineCall: $('btnDeclineCall'),
  earLockOverlay: $('earLockOverlay'),
  earLockStatus: $('earLockStatus'),
  btnUnlockScreen: $('btnUnlockScreen'),
};

let activePeer = null;
let activeRoom = null;
let activeAudio = null;
let activeCallOffer = null;
let standbyPeer = null;
let standbyRingListener = null;
let pendingIncomingCall = null;
let savedSessionCall = null;
let wakeLockSentinel = null;
let unlockHoldTimer = null;
let copyResetTimer = null;
let lastUnlockTapMs = 0;
let statsTimer = null;
let callStartedAt = 0;
let toastTimer = null;
let localSpeaking = false;
let lastTxBytes = 0;
let lastRxBytes = 0;
let lastStatTime = 0;
let expandedPeerId = null;
let inviteManuallyHidden = false;
const localPeerMix = new Map();

function friendlyError(err) {
  const name = err?.name || '';
  const msg = err?.message || String(err);
  if (name === 'NotAllowedError' || /permission denied/i.test(msg)) {
    return 'Allow microphone access in your browser and try again.';
  }
  if (name === 'NotFoundError' || /requested device not found/i.test(msg)) {
    return 'No microphone found on this device.';
  }
  if (/invalid room token/i.test(msg)) {
    return 'Invalid invite code.';
  }
  if (/room is full/i.test(msg)) {
    return 'Room is full (32 max).';
  }
  if (/mesh operation rejected/i.test(msg)) {
    return 'Host rejected the connection (call may have ended or changed host). Ask for a fresh invite code.';
  }
  if (/timeout|timed out/i.test(msg)) {
    return 'Could not connect. Check that the call is still active.';
  }
  return msg;
}

function showToast(text) {
  els.toast.textContent = text;
  els.toast.classList.remove('hidden');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => els.toast.classList.add('hidden'), 2400);
}

function setLobbyError(msg) {
  els.lobbyError.textContent = msg || '';
  els.lobbyError.classList.toggle('hidden', !msg);
}

function formatCallDuration(ms) {
  const totalSec = Math.max(0, Math.floor(ms / 1000));
  const hrs = Math.floor(totalSec / 3600);
  const mins = Math.floor((totalSec % 3600) / 60);
  const secs = totalSec % 60;
  const mm = String(mins).padStart(2, '0');
  const ss = String(secs).padStart(2, '0');
  return hrs > 0 ? `${hrs}:${mm}:${ss}` : `${mm}:${ss}`;
}

function appendLog(level, message) {
  const row = document.createElement('div');
  row.className = level === 'warn' ? 'log-warn' : '';
  row.textContent = `[${new Date().toTimeString().slice(0, 8)}] ${message}`;
  els.eventLog.appendChild(row);
  while (els.eventLog.children.length > MAX_LOG_ITEMS) {
    els.eventLog.removeChild(els.eventLog.firstChild);
  }
  els.eventLog.scrollTop = els.eventLog.scrollHeight;
}

function avatarColor(peerId) {
  let hash = 0;
  for (let i = 0; i < peerId.length; i += 1) {
    hash = (hash * 31 + peerId.charCodeAt(i)) >>> 0;
  }
  return `hsl(${hash % 360} 55% 42%)`;
}

function initials(name) {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (parts.length >= 2) return (parts[0][0] + parts[1][0]).toUpperCase();
  return (name.trim().slice(0, 2) || '?').toUpperCase();
}

async function resolveRelayHost(hostname) {
  return resolveRelayHostname(hostname, settings);
}

function parseRelayInput(raw) {
  const lines = String(raw ?? '')
    .split(/[\r\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  return sanitizeRelayUrls(lines, settings.relays().maxRelays);
}

function saveSessionCallState(room, relays) {
  try {
    const token = room.getInviteToken();
    const inv = token ? decodeRoomInvite(token, settings) : null;
    sessionStorage.setItem(
      SESSION_CALL_KEY,
      JSON.stringify({
        mode: room.isHost ? 'host' : 'member',
        roomName: room.roomName,
        relays,
        roomToken: inv?.roomToken ?? null,
        inviteToken: token ?? null,
      }),
    );
  } catch {
    // ignore
  }
}

function clearSessionCallState() {
  savedSessionCall = null;
  els.resumeBanner.classList.add('hidden');
  try {
    sessionStorage.removeItem(SESSION_CALL_KEY);
  } catch {
    // ignore
  }
}

function loadSessionCallState() {
  try {
    const raw = sessionStorage.getItem(SESSION_CALL_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.relays) || !parsed.relays.length) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

function updateJoinButton() {
  const raw = els.inputInvite.value.trim();
  els.btnJoin.disabled = raw.length === 0;
  els.btnJoin.textContent = isCallAddress(raw) ? 'Call' : 'Join';
  try {
    if (raw) {
      if (isCallAddress(raw)) {
        decodeCallAddress(raw, settings);
      } else {
        decodeRoomInvite(raw, settings);
      }
      els.btnJoin.classList.replace('btn-secondary', 'btn-primary');
      return;
    }
  } catch {
    // Keep neutral styling if still typing/invalid
  }
  els.btnJoin.classList.replace('btn-primary', 'btn-secondary');
}

function showIncomingModal(call) {
  pendingIncomingCall = call;
  els.incomingCallerName.textContent = call.callerName || 'Incoming Call';
  els.incomingRoomName.textContent = call.roomName || 'ncmesh Voice Call';
  els.incomingCallModal.classList.remove('hidden');
}

function hideIncomingModal() {
  pendingIncomingCall = null;
  els.incomingCallModal.classList.add('hidden');
}

async function stopStandbyRingListener() {
  hideIncomingModal();
  const listener = standbyRingListener;
  const peer = standbyPeer;
  standbyRingListener = null;
  standbyPeer = null;
  if (listener) {
    try {
      await listener.close();
    } catch {
      // ignore
    }
  }
  if (peer) {
    try {
      peer.close();
    } catch {
      // ignore
    }
  }
  els.readyStatus.textContent = 'Offline';
  els.readyStatus.classList.remove('is-online');
  els.myCallCardRow.classList.add('hidden');
  els.myCallCardInput.value = '';
}

async function startStandbyRingListener() {
  await stopStandbyRingListener();
  const relays = parseRelayInput(els.inputRelays.value);
  if (relays.length === 0) {
    els.chkReadyCalls.checked = false;
    setLobbyError('Enter a valid wss:// or webrtc:// relay in Options.');
    return;
  }
  els.readyStatus.textContent = 'Connecting…';
  try {
    const name = sanitizeDisplayName(els.inputDisplayName.value.trim() || 'Browser', settings.room().maxDisplayNameChars);
    const needsLookup = relays.some((r) => r.startsWith('webrtc://'));
    if (cachedWasmBytes === undefined) {
      cachedWasmBytes = decodeEmbeddedWasm() ?? null;
    }
    const peer = await MeshPeer.open({
      relays,
      lookup: needsLookup ? resolveRelayHost : undefined,
      storage: createSessionMeshStorage(),
      name,
      module: cachedWasmBytes ?? undefined,
    });
    const ringListener = new CallRingListener({ peer, settings });
    ringListener.onIncomingCall = (call) => {
      if (activeRoom) {
        void call.decline('busy');
        return;
      }
      showIncomingModal(call);
    };
    ringListener.onCallCancelled = (callId, reason) => {
      if (pendingIncomingCall?.callId === callId) {
        hideIncomingModal();
        showToast(reason === 'timeout' ? 'Missed call (timed out)' : 'Caller hung up');
      }
    };
    await ringListener.start();
    const myAddr = await peer.privateAddress();
    const card = encodeCallAddress({ displayName: name, address: myAddr, relays }, settings);
    standbyPeer = peer;
    standbyRingListener = ringListener;
    els.myCallCardInput.value = card;
    els.myCallCardRow.classList.remove('hidden');
    els.readyStatus.textContent = 'Ready';
    els.readyStatus.classList.add('is-online');
  } catch (err) {
    await stopStandbyRingListener();
    els.chkReadyCalls.checked = false;
    setLobbyError(friendlyError(err));
  }
}

function syncInviteBanner() {
  if (!activeRoom?.isHost) {
    els.inviteLinkInput.value = '';
    return;
  }
  const token = activeRoom.getInviteToken();
  if (!token) return;
  els.inviteLinkInput.value = formatShareableInvite(token);
}

async function copyInviteCode(silentFail = false) {
  if (!activeRoom?.isHost) return false;
  const val = els.inviteLinkInput.value;
  if (!val) return false;
  try {
    await navigator.clipboard.writeText(val);
    els.btnCopyInviteLabel.textContent = 'Copied!';
    clearTimeout(copyResetTimer);
    copyResetTimer = setTimeout(() => {
      els.btnCopyInviteLabel.textContent = 'Copy Code';
    }, 1800);
    showToast('Invite code copied');
    return true;
  } catch {
    if (!silentFail) {
      els.inviteBanner.classList.remove('hidden');
      els.inviteLinkInput.classList.remove('hidden');
      els.inviteLinkInput.focus();
      els.inviteLinkInput.select();
      showToast('Code selected — press Copy');
    }
    return false;
  }
}

function setMuteVisual(muted) {
  els.btnMute.classList.toggle('is-muted', muted);
  els.btnMute.setAttribute('aria-pressed', String(muted));
  els.btnMuteLabel.textContent = muted ? 'Unmute' : 'Mute';
  els.iconMicOn.classList.toggle('hidden', muted);
  els.iconMicOff.classList.toggle('hidden', !muted);
  if (muted) els.btnMute.classList.remove('is-speaking');
}

function createMutedBadgeSvg() {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('width', '12');
  svg.setAttribute('height', '12');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '2.5');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  const l1 = document.createElementNS(ns, 'line');
  l1.setAttribute('x1', '1');
  l1.setAttribute('y1', '1');
  l1.setAttribute('x2', '23');
  l1.setAttribute('y2', '23');
  const p1 = document.createElementNS(ns, 'path');
  p1.setAttribute('d', 'M9 9v3a3 3 0 0 0 5.12 2.12M15 9.34V4a3 3 0 0 0-5.94-.6');
  svg.append(l1, p1);
  return svg;
}

function renderParticipants(participants, stats) {
  if (!activeRoom) return;

  els.brandTitle.textContent = activeRoom.roomName;
  els.hdrCountText.textContent = String(stats.participantCount);
  els.btnCopyInviteTop.classList.toggle('hidden', !stats.isHost);
  els.btnClaimHost.classList.toggle('hidden', stats.isHost);
  els.btnClaimHost.disabled = false;

  // Non-hosts cannot share invites; auto-hide host's onboarding strip once others join.
  if (!stats.isHost || (participants.length > 1 && !inviteManuallyHidden)) {
    els.inviteBanner.classList.add('hidden');
  }
  updateEarLockStatus();

  const frag = document.createDocumentFragment();
  for (const p of participants) {
    const isSpeaking = p.isSelf ? localSpeaking && !p.muted : p.speaking;
    const mix = localPeerMix.get(p.peerId) ?? { gain: 1, muted: false };
    const tile = document.createElement('div');
    tile.className = `participant-tile${p.isSelf ? '' : ' is-remote'}${isSpeaking ? ' speaking' : ''}`;
    tile.dataset.peerId = p.peerId;

    const avWrap = document.createElement('div');
    avWrap.className = 'avatar-wrap';

    const av = document.createElement('div');
    av.className = 'avatar';
    av.style.background = avatarColor(p.peerId);
    av.textContent = initials(p.name);
    avWrap.appendChild(av);

    if (p.muted || mix.muted) {
      const badge = document.createElement('span');
      badge.className = 'avatar-badge';
      badge.title = mix.muted ? 'Muted by you' : 'Muted';
      badge.appendChild(createMutedBadgeSvg());
      avWrap.appendChild(badge);
    }

    const nameEl = document.createElement('div');
    nameEl.className = 'tile-name';
    nameEl.textContent = p.isSelf ? `${p.name} (You)` : p.name;

    tile.append(avWrap, nameEl);

    if (p.isHost) {
      const sub = document.createElement('div');
      sub.className = 'tile-sub';
      sub.textContent = 'Host';
      tile.appendChild(sub);
    }

    // Tap any remote participant to toggle their compact per-person volume/mute control.
    if (!p.isSelf) {
      tile.addEventListener('click', (e) => {
        if (e.target.closest('.tile-mix')) return;
        expandedPeerId = expandedPeerId === p.peerId ? null : p.peerId;
        renderParticipants(activeRoom.getParticipants(), activeRoom.getStats());
      });

      if (expandedPeerId === p.peerId) {
        const controls = document.createElement('div');
        controls.className = 'tile-mix';

        const muteBtn = document.createElement('button');
        muteBtn.type = 'button';
        muteBtn.className = `mini-btn${mix.muted ? ' is-muted' : ''}`;
        muteBtn.textContent = mix.muted ? 'Unmute' : 'Mute';
        muteBtn.addEventListener('click', () => {
          const cur = localPeerMix.get(p.peerId) ?? { gain: 1, muted: false };
          cur.muted = !cur.muted;
          localPeerMix.set(p.peerId, cur);
          activeAudio?.setPeerGain(p.peerId, cur.gain, cur.muted);
          renderParticipants(activeRoom.getParticipants(), activeRoom.getStats());
        });

        const slider = document.createElement('input');
        slider.type = 'range';
        slider.min = '0';
        slider.max = '150';
        slider.value = String(Math.round(mix.gain * 100));
        slider.addEventListener('input', () => {
          const cur = localPeerMix.get(p.peerId) ?? { gain: 1, muted: false };
          cur.gain = Number(slider.value) / 100;
          localPeerMix.set(p.peerId, cur);
          activeAudio?.setPeerGain(p.peerId, cur.gain, cur.muted);
        });

        controls.append(muteBtn, slider);
        tile.appendChild(controls);
      }
    }

    frag.appendChild(tile);
  }

  els.participantGrid.replaceChildren(frag);
}

function updateSpeakingHighlights() {
  if (!activeRoom) return;
  els.btnMute.classList.toggle('is-speaking', localSpeaking && !activeRoom.localMuted);
  for (const p of activeRoom.getParticipants()) {
    const tile = els.participantGrid.querySelector(`[data-peer-id="${CSS.escape(p.peerId)}"]`);
    if (!tile) continue;
    const speaking = p.isSelf ? localSpeaking && !p.muted : p.speaking;
    tile.classList.toggle('speaking', speaking);
  }
}

async function populateAudioDevices() {
  if (!navigator.mediaDevices?.enumerateDevices) return;
  const devices = await navigator.mediaDevices.enumerateDevices();

  const mics = devices.filter((d) => d.kind === 'audioinput');
  const prevMic = els.selectMic.value;
  els.selectMic.replaceChildren();
  for (let i = 0; i < mics.length; i += 1) {
    const opt = document.createElement('option');
    opt.value = mics[i].deviceId;
    opt.textContent = mics[i].label || `Microphone ${i + 1}`;
    els.selectMic.appendChild(opt);
  }
  if (prevMic && mics.some((m) => m.deviceId === prevMic)) {
    els.selectMic.value = prevMic;
  }

  const outputs = devices.filter((d) => d.kind === 'audiooutput');
  const canSink = Boolean(activeAudio?.supportsOutputSelection);
  const canPicker = typeof navigator.mediaDevices?.selectAudioOutput === 'function';
  els.btnPickOutput.classList.toggle('hidden', !canPicker);

  const prevOut = activeAudio?.outputDeviceId || els.selectOutput.value;
  els.selectOutput.replaceChildren();

  if (outputs.length > 0 && canSink) {
    els.selectOutput.disabled = false;
    for (let i = 0; i < outputs.length; i += 1) {
      const opt = document.createElement('option');
      opt.value = outputs[i].deviceId;
      opt.textContent =
        outputs[i].label ||
        (outputs[i].deviceId === 'default' ? 'Speaker' : `Output ${i + 1}`);
      els.selectOutput.appendChild(opt);
    }
    if (prevOut && outputs.some((o) => o.deviceId === prevOut)) {
      els.selectOutput.value = prevOut;
    }
  } else {
    const opt = document.createElement('option');
    opt.value = '';
    opt.textContent = canPicker ? 'Speaker' : 'System Audio';
    els.selectOutput.appendChild(opt);
    els.selectOutput.disabled = true;
  }
}

function setBusy(busy, label = '') {
  els.btnCreate.disabled = busy;
  if (busy && label) {
    els.btnJoin.disabled = true;
    els.btnCreate.textContent = label;
  } else {
    els.btnCreate.textContent = 'Start Call';
    updateJoinButton();
  }
}

function updateEarLockStatus() {
  if (!activeRoom) return;
  const muted = activeRoom.localMuted ? ' · Muted' : '';
  els.earLockStatus.textContent = `${activeRoom.roomName} · ${activeRoom.getParticipants().length} in call${muted}`;
}

async function acquireWakeLock() {
  if (!activeRoom || !navigator.wakeLock?.request || wakeLockSentinel) return;
  try {
    const sentinel = await navigator.wakeLock.request('screen');
    if (!activeRoom) {
      await sentinel.release().catch(() => {});
      return;
    }
    wakeLockSentinel = sentinel;
    sentinel.addEventListener('release', () => {
      if (wakeLockSentinel === sentinel) wakeLockSentinel = null;
      // Re-acquire immediately if the call is still active and page is visible.
      if (activeRoom && document.visibilityState === 'visible') {
        void acquireWakeLock();
      }
    });
  } catch {
    // Wake Lock unsupported or blocked until next user gesture
  }
}

async function releaseWakeLock() {
  const sentinel = wakeLockSentinel;
  wakeLockSentinel = null;
  if (!sentinel) return;
  try {
    await sentinel.release();
  } catch {
    // ignore
  }
}

function setEarLock(locked) {
  els.earLockOverlay.classList.toggle('hidden', !locked);
  if (locked) {
    els.moreSheet.classList.add('hidden');
    els.btnMore.classList.remove('is-active');
    updateEarLockStatus();
  }
  // Keep screen wake lock held throughout the entire call (even while OLED dimmed)
  // so mobile browsers never put the call tab or network sockets to sleep.
  if (activeRoom) {
    void acquireWakeLock();
  }
}

function setupMediaSession(roomName) {
  if (!('mediaSession' in navigator)) return;
  try {
    navigator.mediaSession.metadata = new MediaMetadata({
      title: roomName || 'Voice Room',
      artist: 'ncmesh Voice',
    });
    navigator.mediaSession.playbackState = 'playing';
    for (const [action, fn] of [
      ['togglemicrophone', () => els.btnMute.click()],
      ['hangup', () => els.btnLeave.click()],
    ]) {
      try {
        navigator.mediaSession.setActionHandler(action, fn);
      } catch {
        // optional
      }
    }
  } catch {
    // optional
  }
}

function clearMediaSession() {
  if (!('mediaSession' in navigator)) return;
  try {
    navigator.mediaSession.playbackState = 'none';
    navigator.mediaSession.metadata = null;
  } catch {
    // ignore
  }
}

function enterRoomView(showInviteStrip) {
  els.lobbyView.classList.add('hidden');
  els.roomView.classList.remove('hidden');
  els.callTimer.textContent = '00:00';
  inviteManuallyHidden = !showInviteStrip;
  els.inviteBanner.classList.toggle('hidden', !showInviteStrip);
  els.inviteLinkInput.classList.add('hidden');
  els.btnShareInvite.classList.toggle('hidden', typeof navigator.share !== 'function');
  els.moreSheet.classList.add('hidden');
  els.detailsBox.classList.add('hidden');
  els.btnToggleInfo.classList.remove('is-active');
  els.btnMore.classList.remove('is-active');
}

function enterLobbyView() {
  els.roomView.classList.add('hidden');
  els.lobbyView.classList.remove('hidden');
  els.participantGrid.replaceChildren();
  els.eventLog.replaceChildren();
  expandedPeerId = null;
}

async function startSession({ mode, roomName, displayName, relays, invite, roomToken = null, callTarget = null }) {
  setLobbyError('');
  setBusy(true, callTarget ? 'Calling…' : mode === 'host' ? 'Starting…' : 'Joining…');
  await stopStandbyRingListener();
  els.chkReadyCalls.checked = false;
  localPeerMix.clear();
  expandedPeerId = null;

  try {
    const name = sanitizeDisplayName(displayName, settings.room().maxDisplayNameChars);
    localStorage.setItem('ncmesh_voice_name', name);

    const audio = new VoiceAudioEngine(settings);
    audio.onLog = (lvl, msg) => appendLog(lvl, msg);
    audio.unlockContext();
    activeAudio = audio;

    const needsLookup = relays.some((r) => r.startsWith('webrtc://'));
    if (cachedWasmBytes === undefined) {
      cachedWasmBytes = decodeEmbeddedWasm() ?? null;
    }
    const peer = await MeshPeer.open({
      relays,
      lookup: needsLookup ? resolveRelayHost : undefined,
      storage: createSessionMeshStorage(),
      name,
      module: cachedWasmBytes ?? undefined,
    });
    activePeer = peer;

    await audio.start();
    await populateAudioDevices();

    const room =
      mode === 'host'
        ? await VoiceRoom.createHost({ peer, roomName, displayName: name, relays, roomToken, settings })
        : await VoiceRoom.join({ peer, invite, displayName: name, settings });
    activeRoom = room;

    audio.onEncodedFrame = (frame) => {
      room.sendAudioFrame(frame);
    };
    audio.onLocalLevel = ({ speaking }) => {
      if (speaking !== localSpeaking) {
        localSpeaking = speaking;
        updateSpeakingHighlights();
      }
    };

    room.onAudioFrame = (frame) => {
      audio.decodeAndPlay(frame);
      updateSpeakingHighlights();
    };
    room.onPeerLeft = (peerId) => {
      audio.removePeer(peerId);
      localPeerMix.delete(peerId);
      if (expandedPeerId === peerId) expandedPeerId = null;
    };
    room.onLog = (lvl, msg) => {
      appendLog(lvl, msg);
      if (/failing over|promoted this browser|took over as Host|Handed Host role|Taking over as room Host/i.test(msg)) {
        showToast(msg);
      }
    };
    room.onStateChange = (participants, stats) => {
      renderParticipants(participants, stats);
      syncInviteBanner();
      saveSessionCallState(room, relays);
    };

    callStartedAt = Date.now();
    enterRoomView(mode === 'host');
    renderParticipants(room.getParticipants(), room.getStats());
    syncInviteBanner();
    saveSessionCallState(room, relays);
    setupMediaSession(room.roomName);
    void acquireWakeLock();

    if (callTarget) {
      const inviteToken = room.getInviteToken();
      els.ringingText.textContent = `Dialing ${callTarget.displayName}…`;
      els.ringingBanner.classList.remove('hidden');
      els.inviteBanner.classList.add('hidden');
      activeCallOffer = sendCallOffer({
        peer,
        targetAddress: callTarget.address,
        callerName: name,
        roomName: room.roomName,
        invite: inviteToken,
        settings,
        onStatus: (status, detail) => {
          if (status === 'dialing') {
            els.ringingText.textContent = `Dialing ${callTarget.displayName}…`;
          } else if (status === 'ringing') {
            els.ringingText.textContent = `Ringing ${callTarget.displayName}…`;
          } else if (status === 'accepted') {
            els.ringingBanner.classList.add('hidden');
            showToast(`${callTarget.displayName} answered`);
          } else if (status === 'declined') {
            els.ringingBanner.classList.add('hidden');
            showToast(`${callTarget.displayName} declined (${detail || 'declined'})`);
          } else if (status === 'timeout') {
            els.ringingBanner.classList.add('hidden');
            showToast(`${callTarget.displayName} did not answer`);
          } else if (status === 'cancelled') {
            els.ringingBanner.classList.add('hidden');
          } else if (status === 'error') {
            els.ringingBanner.classList.add('hidden');
            showToast(`Call failed: ${detail}`);
          }
        },
      });
    } else if (mode === 'host') {
      const copied = await copyInviteCode(true);
      if (!copied) showToast('Call ready — tap Copy Code');
    }

    lastTxBytes = 0;
    lastRxBytes = 0;
    lastStatTime = Date.now();
    statsTimer = setInterval(() => void refreshDiagnostics(), settings.room().statsIntervalMs);
    void refreshDiagnostics();
  } catch (err) {
    await teardownSession();
    setLobbyError(friendlyError(err));
  } finally {
    setBusy(false);
  }
}

async function refreshDiagnostics() {
  if (!activeRoom || !activePeer) return;
  const stats = activeRoom.getStats();
  const now = Date.now();
  els.callTimer.textContent = formatCallDuration(now - callStartedAt);

  const dtSec = Math.max(0.25, (now - lastStatTime) / 1000);
  const txKbps = (((stats.txBytes - lastTxBytes) * 8) / dtSec / 1000).toFixed(1);
  const rxKbps = (((stats.rxBytes - lastRxBytes) * 8) / dtSec / 1000).toFixed(1);
  lastTxBytes = stats.txBytes;
  lastRxBytes = stats.rxBytes;
  lastStatTime = now;

  let pathText = 'connecting';
  try {
    const peers = await activePeer.peers();
    const active = peers.filter((p) => p.connected);
    if (active.length > 0) {
      pathText = active
        .slice(0, 2)
        .map((p) => {
          const transport = p.relay?.startsWith('wss://') ? 'WSS' : 'WebRTC';
          const rtt = p.rttMs != null ? ` ${Math.round(p.rttMs)}ms` : '';
          return `${transport}${rtt}`;
        })
        .join(', ');
    }
  } catch {
    // ignore
  }

  const aStats = activeAudio?.stats;
  els.diagSummary.textContent = `${stats.isHost ? 'Host' : 'Peer'} · ${activeAudio?.codecName ?? ''} · ${txKbps}/${rxKbps} kbps · ${stats.txPackets}/${stats.rxPackets} pkts (dec ${aStats?.decodedFrames ?? 0}) · ${pathText}`;
  updateSpeakingHighlights();
}

async function teardownSession() {
  clearInterval(statsTimer);
  statsTimer = null;
  clearTimeout(copyResetTimer);
  localSpeaking = false;

  const offer = activeCallOffer;
  activeCallOffer = null;
  els.ringingBanner.classList.add('hidden');
  if (offer) {
    try {
      await offer.cancel();
    } catch {
      // ignore
    }
  }

  const room = activeRoom;
  const audio = activeAudio;
  const peer = activePeer;
  activeRoom = null;
  activeAudio = null;
  activePeer = null;

  if (room) {
    try {
      await room.close();
    } catch {
      // ignore
    }
  }
  if (audio) {
    try {
      await audio.stop();
    } catch {
      // ignore
    }
  }
  if (peer) {
    try {
      peer.close();
    } catch {
      // ignore
    }
  }
  setMuteVisual(false);
  els.btnCopyInviteLabel.textContent = 'Copy Code';
  setEarLock(false);
  clearMediaSession();
  await releaseWakeLock();
  enterLobbyView();
}

// --- Event Handlers ---

els.createForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  const relays = parseRelayInput(els.inputRelays.value);
  if (relays.length === 0) {
    setLobbyError('Enter a valid wss:// or webrtc:// relay in Options.');
    return;
  }
  const myName = els.inputDisplayName.value.trim();
  const roomName = els.inputRoomName.value.trim() || (myName ? `${myName}'s Call` : 'Voice Room');
  await startSession({
    mode: 'host',
    roomName,
    displayName: myName || 'Host',
    relays,
  });
});

els.joinForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  const raw = els.inputInvite.value.trim();
  const myName = els.inputDisplayName.value.trim();

  if (isCallAddress(raw)) {
    let target;
    try {
      target = decodeCallAddress(raw, settings);
    } catch {
      setLobbyError('Invalid call card or ncmesh:// address.');
      return;
    }
    const roomName = els.inputRoomName.value.trim() || `Call with ${target.displayName}`;
    await startSession({
      mode: 'host',
      roomName,
      displayName: myName || 'Browser',
      relays: target.relays,
      callTarget: target,
    });
    return;
  }

  let invite;
  try {
    invite = decodeRoomInvite(raw, settings);
  } catch {
    setLobbyError('Invalid invite code or call card.');
    return;
  }
  await startSession({
    mode: 'member',
    roomName: invite.roomName,
    displayName: myName || 'Guest',
    relays: invite.relays,
    invite,
  });
});

els.chkReadyCalls.addEventListener('change', () => {
  if (els.chkReadyCalls.checked) {
    void startStandbyRingListener();
  } else {
    void stopStandbyRingListener();
  }
});

els.btnCopyCallCard.addEventListener('click', async () => {
  const val = els.myCallCardInput.value;
  if (!val) return;
  try {
    await navigator.clipboard.writeText(val);
    showToast('Call card copied');
  } catch {
    els.myCallCardInput.focus();
    els.myCallCardInput.select();
    showToast('Call card selected — press Copy');
  }
});

els.btnCancelRing.addEventListener('click', async () => {
  if (activeCallOffer) {
    await activeCallOffer.cancel();
    activeCallOffer = null;
    els.ringingBanner.classList.add('hidden');
  }
});

els.btnAcceptCall.addEventListener('click', async () => {
  const incoming = pendingIncomingCall;
  if (!incoming) return;
  hideIncomingModal();
  await incoming.accept();
  await startSession({
    mode: 'member',
    roomName: incoming.roomName,
    displayName: els.inputDisplayName.value.trim() || 'Browser',
    relays: incoming.invite.relays,
    invite: incoming.invite,
  });
});

els.btnDeclineCall.addEventListener('click', async () => {
  const incoming = pendingIncomingCall;
  if (!incoming) return;
  hideIncomingModal();
  await incoming.decline('declined');
});

els.inputInvite.addEventListener('input', updateJoinButton);

els.btnCopyInvite.addEventListener('click', () => void copyInviteCode(false));
els.btnCopyInviteTop.addEventListener('click', () => void copyInviteCode(false));

els.inviteLinkInput.addEventListener('focus', () => els.inviteLinkInput.select());

els.btnShareInvite.addEventListener('click', async () => {
  const val = els.inviteLinkInput.value;
  if (!val || typeof navigator.share !== 'function') return;
  try {
    await navigator.share({ title: activeRoom?.roomName || 'ncmesh Voice', text: val });
  } catch {
    // cancelled
  }
});

els.btnHideInvite.addEventListener('click', () => {
  inviteManuallyHidden = true;
  els.inviteBanner.classList.add('hidden');
});

els.btnLeave.addEventListener('click', async () => {
  clearSessionCallState();
  await teardownSession();
});

els.btnResumeCall.addEventListener('click', async () => {
  const saved = savedSessionCall;
  if (!saved) return;
  if (saved.mode === 'host') {
    await startSession({
      mode: 'host',
      roomName: saved.roomName,
      displayName: els.inputDisplayName.value.trim() || 'Host',
      relays: saved.relays,
      roomToken: saved.roomToken,
    });
    return;
  }
  if (saved.inviteToken) {
    try {
      const inv = decodeRoomInvite(saved.inviteToken, settings);
      await startSession({
        mode: 'member',
        roomName: inv.roomName,
        displayName: els.inputDisplayName.value.trim() || 'Guest',
        relays: inv.relays,
        invite: inv,
      });
    } catch (err) {
      setLobbyError(friendlyError(err));
    }
  }
});

els.btnDismissResume.addEventListener('click', clearSessionCallState);

els.btnMute.addEventListener('click', async () => {
  if (!activeRoom || !activeAudio) return;
  const nextMuted = !activeRoom.localMuted;
  activeAudio.setMuted(nextMuted);
  await activeRoom.setMuted(nextMuted);
  setMuteVisual(nextMuted);
});

els.selectOutput.addEventListener('change', async () => {
  if (!activeAudio) return;
  try {
    const ok = await activeAudio.setOutputDevice(els.selectOutput.value);
    const label = els.selectOutput.selectedOptions[0]?.textContent || 'output';
    showToast(ok ? `Output: ${label}` : 'Output selection not supported');
  } catch (err) {
    showToast(`Output switch failed: ${err.message}`);
  }
});

els.btnPickOutput.addEventListener('click', async () => {
  if (!activeAudio) return;
  try {
    const dev = await activeAudio.pickSystemOutput();
    if (dev) {
      await populateAudioDevices();
      showToast(`Output: ${dev.label || 'Selected'}`);
    }
  } catch (err) {
    if (err?.name !== 'AbortError') showToast(`Output picker failed: ${err.message}`);
  }
});

els.btnMore.addEventListener('click', () => {
  const hidden = els.moreSheet.classList.toggle('hidden');
  els.btnMore.classList.toggle('is-active', !hidden);
});

els.btnToggleInfo.addEventListener('click', () => {
  const hidden = els.detailsBox.classList.toggle('hidden');
  els.btnToggleInfo.classList.toggle('is-active', !hidden);
});

els.selectMic.addEventListener('change', async () => {
  if (!activeAudio) return;
  try {
    await activeAudio.attachMicrophone(els.selectMic.value);
    showToast('Microphone updated');
  } catch (err) {
    showToast(`Mic switch failed: ${err.message}`);
  }
});

els.rangeMasterVol.addEventListener('input', () => {
  activeAudio?.setMasterGain(Number(els.rangeMasterVol.value) / 100);
});

els.btnClaimHost.addEventListener('click', async () => {
  if (!activeRoom || activeRoom.isHost) return;
  els.btnClaimHost.disabled = true;
  try {
    await activeRoom.claimHost();
  } catch (err) {
    showToast(`Handover failed: ${err?.message ?? err}`);
    els.btnClaimHost.disabled = false;
  }
});

els.btnScreenLock.addEventListener('click', () => setEarLock(true));

els.btnUnlockScreen.addEventListener('pointerdown', () => {
  const now = Date.now();
  if (now - lastUnlockTapMs < 400) {
    lastUnlockTapMs = 0;
    clearTimeout(unlockHoldTimer);
    setEarLock(false);
    return;
  }
  lastUnlockTapMs = now;
  clearTimeout(unlockHoldTimer);
  unlockHoldTimer = setTimeout(() => setEarLock(false), 600);
});

const cancelUnlockHold = () => clearTimeout(unlockHoldTimer);
els.btnUnlockScreen.addEventListener('pointerup', cancelUnlockHold);
els.btnUnlockScreen.addEventListener('pointercancel', cancelUnlockHold);
els.btnUnlockScreen.addEventListener('pointerleave', cancelUnlockHold);

window.addEventListener('userproximity', (ev) => {
  if (activeRoom) setEarLock(Boolean(ev.near));
});

document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'visible' && activeRoom) {
    activeAudio?.unlockContext();
    void acquireWakeLock();
  }
});

window.addEventListener('focus', () => {
  if (activeRoom) {
    activeAudio?.unlockContext();
    void acquireWakeLock();
  }
});

navigator.mediaDevices?.addEventListener?.('devicechange', () => {
  if (activeAudio) void populateAudioDevices();
});

window.addEventListener('pointerdown', () => {
  activeAudio?.unlockContext();
  if (activeRoom) void acquireWakeLock();
}, { passive: true });

// Guard against accidental tab close / pull-to-refresh while in an active call.
window.addEventListener('beforeunload', (e) => {
  if (!activeRoom) return;
  e.preventDefault();
  e.returnValue = '';
});

window.addEventListener('pagehide', () => {
  void releaseWakeLock();
  void activeRoom?.close();
  activePeer?.close();
});

// --- Bootstrap ---
(function init() {
  const savedName = localStorage.getItem('ncmesh_voice_name');
  if (savedName) els.inputDisplayName.value = savedName;
  updateJoinButton();

  const saved = loadSessionCallState();
  if (saved) {
    savedSessionCall = saved;
    els.resumeText.textContent = saved.roomName;
    els.btnResumeCall.textContent = saved.mode === 'host' ? 'Resume' : 'Rejoin';
    els.resumeBanner.classList.remove('hidden');
  }
})();
