// Two tabs' worth of relay clients in a real browser, against a real relay.
// See testing.mjs for the environment variables.
import assert from 'node:assert/strict';
import { createSocket } from 'node:dgram';
import { once } from 'node:events';
import test from 'node:test';

import { runPage, skip, startRelay } from './testing.mjs';
import {
  connectRelay,
  MAX_DATAGRAM,
  parseRelayUrl,
  relayAnswer,
  RelayChannel,
} from './webrtc-relay.mjs';
import {
  connectWsRelay,
  DEFAULT_PORT as WS_DEFAULT_PORT,
  parseWsRelayUrl,
  WsRelayChannel,
} from './ws-relay.mjs';

test('relay URLs carry an address', () => {
  const v4 = parseRelayUrl('webrtc://192.0.2.1:47621');
  assert.deepEqual([v4.ip, v4.family, v4.port], ['192.0.2.1', 4, 47621]);
  const v6 = parseRelayUrl('webrtc://[2001:db8::1]:443');
  assert.deepEqual([v6.ip, v6.family, v6.port], ['2001:db8::1', 6, 443]);
  assert.equal(parseRelayUrl('WEBRTC://192.0.2.1').port, 47621);
  assert.equal(parseRelayUrl('webrtc://[2001:db8::1]').port, 47621);
  for (const bad of [
    'webrtc://192.0.2.1:',
    'webrtc://192.0.2.1:0',
    'webrtc://192.0.2.1:65536',
    'webrtc://192.0.2.1:-1',
    'webrtc://192.0.2.1:1/path',
    'webrtc://192.0.2.1:1\r\na=x',
    'webrtc://192.0.2.1:1\na=x',
    'webrtc://2001:db8::1:443',
    'webrtc://',
    'https://192.0.2.1:1',
  ]) {
    assert.throws(() => parseRelayUrl(bad), TypeError);
  }
  const sdp = relayAnswer(v4, 'secret', 'data');
  assert.match(sdp, /^a=mid:data\r$/m);
  assert.match(sdp, /^c=IN IP4 192\.0\.2\.1\r$/m);
  assert.match(sdp, /^a=candidate:1 1 udp 2130706431 192\.0\.2\.1 47621 typ host\r$/m);
  const sdp6 = relayAnswer(v6, 'secret6');
  assert.match(sdp6, /^a=mid:0\r$/m);
  assert.match(sdp6, /^c=IN IP6 2001:db8::1\r$/m);
  assert.match(sdp6, /^a=candidate:1 1 udp 2130706431 2001:db8::1 443 typ host\r$/m);
});

test('RelayChannel enforces bounds, backpressure, binary filtering, and idempotent close', () => {
  const sent = [];
  let pcClosed = 0;
  const fakePc = {
    connectionState: 'connected',
    onconnectionstatechange: null,
    close() { pcClosed++; },
  };
  const fakeDc = {
    readyState: 'open',
    bufferedAmount: 0,
    onmessage: null,
    onclose: null,
    send(d) { sent.push(d); },
  };
  const ch = new RelayChannel(fakePc, fakeDc);
  const received = [];
  let closes = 0;
  ch.ondatagram = (d) => received.push(d);
  ch.onclose = () => { closes++; };

  // Bounds: 5..=1200 accepted, <5 and >1200 throw RangeError.
  assert.throws(() => ch.send(new Uint8Array(0)), RangeError);
  assert.throws(() => ch.send(new Uint8Array(4)), RangeError);
  assert.throws(() => ch.send(new Uint8Array(MAX_DATAGRAM + 1)), RangeError);
  assert.equal(ch.send(new Uint8Array(5)), true);
  assert.equal(ch.send(new Uint8Array(MAX_DATAGRAM)), true);
  assert.equal(sent.length, 2);

  // Backpressure: exact 64 KiB allowed, above 64 KiB dropped silently (returns false).
  fakeDc.bufferedAmount = 64 * 1024;
  assert.equal(ch.send(new Uint8Array(5)), true);
  fakeDc.bufferedAmount = 64 * 1024 + 1;
  assert.equal(ch.send(new Uint8Array(5)), false);
  fakeDc.bufferedAmount = 0;

  // Non-open channel drops silently.
  fakeDc.readyState = 'closing';
  assert.equal(ch.send(new Uint8Array(5)), false);
  fakeDc.readyState = 'open';

  // Only ArrayBuffer messages are forwarded as Uint8Array.
  fakeDc.onmessage({ data: 'ignore-text' });
  fakeDc.onmessage({ data: Uint8Array.from([1, 2, 3, 4, 5]).buffer });
  assert.equal(received.length, 1);
  assert.deepEqual([...received[0]], [1, 2, 3, 4, 5]);

  // Connection state failure closes once; subsequent close() / dc.onclose are no-ops.
  fakePc.connectionState = 'failed';
  fakePc.onconnectionstatechange();
  ch.close();
  fakeDc.onclose();
  assert.equal(ch.closed, true);
  assert.equal(pcClosed, 1);
  assert.equal(closes, 1);
  assert.equal(ch.send(new Uint8Array(5)), false);
});

test('connectRelay rejects invalid URLs and pre-aborted signals before opening a connection', async () => {
  await assert.rejects(connectRelay('https://192.0.2.1:1'), TypeError);
  const controller = new AbortController();
  const reason = new Error('cancelled before connect');
  controller.abort(reason);
  await assert.rejects(
    connectRelay('webrtc://192.0.2.1:47621', { signal: controller.signal }),
    (err) => err === reason,
  );
});

// Minimal protobuf writer and reader for the relay messages used below.
const PAGE = `<!doctype html><meta charset="utf-8"><script type="module">
import { connectRelay } from './webrtc-relay.mjs';
const bytes = (n, fill) => new Uint8Array(n).fill(fill);
const varint = (n) => n < 128 ? [n] : [(n & 127) | 128, ...varint(n >>> 7)];
const field = (tag, value) => typeof value === 'number'
  ? [...varint(tag << 3), ...varint(value)]
  : [...varint((tag << 3) | 2), ...varint(value.length), ...value];
const message = (...fields) => fields.flatMap(([tag, value]) => field(tag, value));
const packet = (tag, ...fields) => Uint8Array.from(field(tag, message(...fields)));
function read(data) {
  const out = {};
  let at = 0;
  const next = () => {
    let value = 0, shift = 0, byte;
    do { byte = data[at++]; value += (byte & 127) * 2 ** shift; shift += 7; } while (byte & 128);
    return value;
  };
  while (at < data.length) {
    const key = next();
    const value = next();
    if ((key & 7) === 0) { out[key >>> 3] = value; continue; }
    out[key >>> 3] = data.subarray(at, at + value);
    at += value;
  }
  return out;
}
class Client {
  #waiting = []; #ready = [];
  constructor(channel, id) {
    this.channel = channel; this.id = id;
    channel.ondatagram = (d) => {
      const waiter = this.#waiting.shift();
      waiter ? waiter(d) : this.#ready.push(d);
    };
  }
  receive() {
    return this.#ready.length ? this.#ready.shift() : new Promise((r) => this.#waiting.push(r));
  }
  async bind(peer) {
    const nonce = crypto.getRandomValues(new Uint8Array(16));
    this.channel.send(packet(11, [1, this.id], [2, nonce], [3, bytes(58, 0)]));
    const challenge = read(read(await this.receive())[12]);
    this.channel.send(packet(13, [1, this.id], [2, nonce], [3, challenge[3]], [4, challenge[4]], [5, peer]));
    const peers = read(read(await this.receive())[14]);
    return peers[6] && read(peers[6])[1];
  }
}
async function run() {
  const url = new URLSearchParams(location.search).get('relay');
  const a = new Client(await connectRelay(url), bytes(48, 1));
  const b = new Client(await connectRelay(url), bytes(48, 2));
  await a.bind(b.id);
  const toA = await b.bind(a.id);
  const toB = await a.bind(b.id);
  let count = 0;
  for (let i = 0; i < 50; i++) {
    for (const [from, to, circuit] of [[a, b, toB], [b, a, toA]]) {
      const sealed = bytes(1060, i + 1);
      const record = packet(5, [1, 3], [2, 1], [3, bytes(48, 8)]).slice(0);
      const body = [...message([1, 3], [2, 1], [3, bytes(48, 8)]), 0x21, i + 1, 0, 0, 0, 0, 0, 0, 0,
        ...field(5, sealed)];
      const inner = Uint8Array.from(field(5, body));
      const sent = packet(15, [1, 4], [2, circuit], [3, inner]);
      from.channel.send(sent);
      const got = read(read(await to.receive())[15]);
      if (got[3].length !== inner.length || got[3].some((v, n) => v !== inner[n])) {
        throw new Error('payload changed in transit');
      }
      count++;
    }
  }
  const closed = new Promise((resolve) => { a.channel.onclose = resolve; });
  await fetch('/act', { method: 'POST' });
  await closed;
  return { count };
}
run().then((r) => r, (e) => ({ error: String(e) }))
  .then((r) => fetch('/result', { method: 'POST', body: JSON.stringify(r) }));
</script>`;

test('browser clients exchange datagrams through a relay', { skip, timeout: 90_000 }, async (t) => {
  const relay = await startRelay(t);
  const result = await runPage(t, {
    page: PAGE,
    files: new URL('./', import.meta.url),
    query: { relay: relay.webrtc },
    onAct: () => relay.process.kill('SIGTERM'),
  });
  assert.deepEqual(result, { count: 100 });
});

const LIFECYCLE_PAGE = `<!doctype html><meta charset="utf-8"><script type="module">
import { connectRelay } from './webrtc-relay.mjs';
async function run() {
  const query = new URLSearchParams(location.search);
  const silent = query.get('silent');
  const relay = query.get('relay');

  // 1. Timeout against a silent UDP socket.
  let timeoutMsg = null;
  try {
    await connectRelay(silent, { timeoutMs: 400 });
  } catch (err) {
    timeoutMsg = err.message;
  }

  // 2. Mid-handshake abort against the same silent socket.
  const ac = new AbortController();
  setTimeout(() => ac.abort(new Error('mid-handshake-abort')), 100);
  let abortMsg = null;
  try {
    await connectRelay(silent, { timeoutMs: 10_000, signal: ac.signal });
  } catch (err) {
    abortMsg = err.message;
  }

  // 3. Real channel: verify send bounds and idempotent client-side close.
  const ch = await connectRelay(relay, { timeoutMs: 10_000 });
  let shortThrew = false;
  try { ch.send(new Uint8Array(4)); } catch (err) { shortThrew = err instanceof RangeError; }
  let longThrew = false;
  try { ch.send(new Uint8Array(1201)); } catch (err) { longThrew = err instanceof RangeError; }
  let closes = 0;
  ch.onclose = () => { closes++; };
  ch.close();
  ch.close();
  const sendAfterClose = ch.send(new Uint8Array(10));
  return { timeoutMsg, abortMsg, shortThrew, longThrew, closes, closed: ch.closed, sendAfterClose };
}
run().then((r) => r, (e) => ({ error: String(e?.stack ?? e) }))
  .then((r) => fetch('/result', { method: 'POST', body: JSON.stringify(r) }));
</script>`;

test('connectRelay handles timeout, mid-handshake abort, and client close in a browser', { skip, timeout: 90_000 }, async (t) => {
  const relay = await startRelay(t);
  // Keep a silent UDP socket on the same host family as the relay so neither
  // Chrome nor Firefox gets an immediate ICMP error before timeout/abort fires.
  const host = /^webrtc:\/\/([^:]+):/.exec(relay.webrtc)[1];
  const blackhole = createSocket('udp4');
  blackhole.bind(0, host);
  await once(blackhole, 'listening');
  t.after(() => blackhole.close());
  const silent = `webrtc://${host}:${blackhole.address().port}`;

  const result = await runPage(t, {
    page: LIFECYCLE_PAGE,
    files: new URL('./', import.meta.url),
    query: { relay: relay.webrtc, silent },
  });
  assert.deepEqual(result, {
    timeoutMsg: 'timed out connecting to the relay',
    abortMsg: 'mid-handshake-abort',
    shortThrew: true,
    longThrew: true,
    closes: 1,
    closed: true,
    sendAfterClose: false,
  });
});

test('parseWsRelayUrl validates wss:// URLs and rejects invalid forms', () => {
  assert.deepEqual(parseWsRelayUrl('wss://mesh.normacore.dev'), {
    url: 'wss://mesh.normacore.dev/',
    host: 'mesh.normacore.dev',
    port: WS_DEFAULT_PORT,
    path: '/',
  });
  assert.deepEqual(parseWsRelayUrl('wss://mesh.normacore.dev:8443/ws'), {
    url: 'wss://mesh.normacore.dev:8443/ws',
    host: 'mesh.normacore.dev',
    port: 8443,
    path: '/ws',
  });
  assert.deepEqual(parseWsRelayUrl('WSS://[2001:db8::1]:443/relay'), {
    url: 'wss://[2001:db8::1]/relay',
    host: '[2001:db8::1]',
    port: 443,
    path: '/relay',
  });
  for (const bad of [
    'ws://mesh.normacore.dev',
    'https://mesh.normacore.dev',
    'webrtc://192.0.2.1:47621',
    'wss://user:pass@mesh.normacore.dev/',
    'wss://mesh.normacore.dev:0/',
    'wss://mesh.normacore.dev:65536/',
    'wss://mesh.normacore.dev:443/#frag',
    'wss://mesh.normacore.dev/\r\n',
    'wss://',
    '',
  ]) {
    assert.throws(() => parseWsRelayUrl(bad), TypeError);
  }
});

test('WsRelayChannel and connectWsRelay enforce bounds, backpressure, timeout, and abort', async () => {
  const sent = [];
  let wsClosed = 0;
  const fakeWs = {
    readyState: 1,
    bufferedAmount: 0,
    binaryType: '',
    onmessage: null,
    onclose: null,
    onerror: null,
    send(d) { sent.push(d); },
    close() { wsClosed++; },
  };
  const ch = new WsRelayChannel(fakeWs);
  assert.equal(fakeWs.binaryType, 'arraybuffer');
  const received = [];
  let closes = 0;
  ch.ondatagram = (d) => received.push(d);
  ch.onclose = () => { closes++; };

  assert.throws(() => ch.send(new Uint8Array(4)), RangeError);
  assert.throws(() => ch.send(new Uint8Array(MAX_DATAGRAM + 1)), RangeError);
  assert.equal(ch.send(new Uint8Array(5)), true);
  assert.equal(ch.send(new Uint8Array(MAX_DATAGRAM)), true);
  assert.equal(sent.length, 2);

  fakeWs.bufferedAmount = 64 * 1024;
  assert.equal(ch.send(new Uint8Array(5)), true);
  fakeWs.bufferedAmount = 64 * 1024 + 1;
  assert.equal(ch.send(new Uint8Array(5)), false);
  fakeWs.bufferedAmount = 0;

  // Non-binary or out-of-bounds inbound frames are ignored.
  fakeWs.onmessage({ data: 'text' });
  fakeWs.onmessage({ data: new Uint8Array(4).buffer });
  fakeWs.onmessage({ data: new Uint8Array(MAX_DATAGRAM + 1).buffer });
  fakeWs.onmessage({ data: new Uint8Array([1, 2, 3, 4, 5]).buffer });
  assert.equal(received.length, 1);
  assert.deepEqual([...received[0]], [1, 2, 3, 4, 5]);

  ch.close();
  ch.close();
  assert.equal(ch.closed, true);
  assert.equal(wsClosed, 1);
  assert.equal(closes, 1);
  assert.equal(ch.send(new Uint8Array(5)), false);

  // connectWsRelay resolves on open, rejects on timeout/abort.
  class OpeningWs {
    constructor(url) {
      this.url = url;
      this.readyState = 0;
      this.bufferedAmount = 0;
      queueMicrotask(() => {
        this.readyState = 1;
        this.onopen?.();
      });
    }
    send() {}
    close() { this.readyState = 3; }
  }
  const opened = await connectWsRelay('wss://mesh.normacore.dev/ws', { WebSocket: OpeningWs });
  opened.close();

  class HangingWs {
    constructor() { this.closed = false; }
    close() { this.closed = true; }
  }
  await assert.rejects(
    connectWsRelay('wss://mesh.normacore.dev', { timeoutMs: 25, WebSocket: HangingWs }),
    /timed out/,
  );
  const ac = new AbortController();
  ac.abort(new Error('ws-aborted'));
  await assert.rejects(
    connectWsRelay('wss://mesh.normacore.dev', { signal: ac.signal, WebSocket: HangingWs }),
    /ws-aborted/,
  );
});
