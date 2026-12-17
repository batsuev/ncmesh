// Two tabs' worth of relay clients in a real browser, against a real relay.
// See testing.mjs for the environment variables.
import assert from 'node:assert/strict';
import test from 'node:test';

import { runPage, skip, startRelay } from './testing.mjs';
import { parseRelayUrl, relayAnswer } from './webrtc-relay.mjs';

test('relay URLs carry an address', () => {
  const v4 = parseRelayUrl('webrtc://192.0.2.1:47621');
  assert.deepEqual([v4.ip, v4.family, v4.port], ['192.0.2.1', 4, 47621]);
  assert.equal(parseRelayUrl('webrtc://[2001:db8::1]:443').family, 6);
  assert.equal(parseRelayUrl('webrtc://192.0.2.1').port, 47621);
  assert.equal(parseRelayUrl('webrtc://[2001:db8::1]').port, 47621);
  for (const bad of [
    'webrtc://192.0.2.1:',
    'webrtc://192.0.2.1:0',
    'webrtc://192.0.2.1:65536',
    'webrtc://192.0.2.1:1/path',
    'webrtc://192.0.2.1:1\r\na=x',
    'https://192.0.2.1:1',
  ]) {
    assert.throws(() => parseRelayUrl(bad), TypeError);
  }
  const sdp = relayAnswer(v4, 'secret', 'data');
  assert.match(sdp, /^a=mid:data\r$/m);
  assert.match(sdp, /^a=candidate:1 1 udp 2130706431 192\.0\.2\.1 47621 typ host\r$/m);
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
