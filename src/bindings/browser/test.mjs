// Two tabs' worth of relay clients in a real browser, against a real relay.
// Set MESH_BROWSER to pick a Firefox or Chrome binary. Without a browser only
// the parsing tests run, unless MESH_BROWSER_REQUIRED is set.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { accessSync, constants, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { networkInterfaces, tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';
import { createInterface } from 'node:readline';
import test from 'node:test';

import { parseRelayUrl, relayAnswer } from './webrtc-relay.mjs';

const ROOT = new URL('../../../', import.meta.url).pathname;
const RELAY = process.env.NCMESH_RELAY ?? join(ROOT, 'target/debug/mesh-relay');
const HEX = 'ab'.repeat(32);

function findBrowser() {
  if (process.env.MESH_BROWSER) return process.env.MESH_BROWSER;
  for (const name of ['google-chrome', 'chromium', 'chromium-browser', 'firefox']) {
    for (const dir of (process.env.PATH ?? '').split(delimiter)) {
      try {
        accessSync(join(dir, name), constants.X_OK);
        return join(dir, name);
      } catch {}
    }
  }
  return null;
}

test('relay URLs carry an address and a certificate fingerprint', () => {
  const v4 = parseRelayUrl(`webrtc://192.0.2.1:47621/${HEX}`);
  assert.deepEqual([v4.ip, v4.family, v4.port], ['192.0.2.1', 4, 47621]);
  assert.equal(v4.fingerprint, Array(32).fill('AB').join(':'));
  assert.equal(parseRelayUrl(`webrtc://[2001:db8::1]:443/${HEX}`).family, 6);
  for (const bad of [
    `webrtc://192.0.2.1/${HEX}`,
    `webrtc://192.0.2.1:0/${HEX}`,
    `webrtc://192.0.2.1:65536/${HEX}`,
    `webrtc://192.0.2.1:1/${HEX}00`,
    `webrtc://192.0.2.1:1/${HEX}\r\na=x`,
    `https://192.0.2.1:1/${HEX}`,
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
  const wrong = url.slice(0, -64) + '0'.repeat(64);
  let refused = false;
  await connectRelay(wrong, { timeoutMs: 5000 }).catch(() => { refused = true; });
  if (!refused) throw new Error('connected to a relay with the wrong certificate');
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
  await fetch('/stop', { method: 'POST' });
  await closed;
  return { count };
}
run().then((r) => r, (e) => ({ error: String(e) }))
  .then((r) => fetch('/result', { method: 'POST', body: JSON.stringify(r) }));
</script>`;

const browser = findBrowser();
const skip = browser || process.env.MESH_BROWSER_REQUIRED ? false : 'no browser found';

test('browser clients exchange datagrams through a relay', { skip, timeout: 90_000 }, async (t) => {
  assert.ok(browser, 'no browser found');
  const firefox = /firefox/i.test(browser);
  // Firefox will not pair its network address with a loopback relay.
  const host = (firefox && Object.values(networkInterfaces()).flat()
    .find((a) => a.family === 'IPv4' && !a.internal)?.address) || '127.0.0.1';
  const relay = spawn(RELAY, [
    '--listen', '127.0.0.1:0', '--webrtc-listen', `${host}:0`, '--stats-interval-secs', '0',
  ], { stdio: ['ignore', 'ignore', 'pipe'], env: { ...process.env, RUST_LOG: 'info' } });
  t.after(() => relay.kill('SIGKILL'));
  let url;
  for await (const line of createInterface({ input: relay.stderr })) {
    url = /webrtc:\/\/\S+/.exec(line)?.[0];
    if (url) break;
  }
  assert.ok(url, 'the relay printed no WebRTC URL');
  relay.stderr.resume();

  let finish;
  const result = new Promise((resolve) => { finish = resolve; });
  const module = readFileSync(new URL('./webrtc-relay.mjs', import.meta.url));
  const server = createServer((req, res) => {
    if (req.method === 'POST') {
      let body = '';
      req.on('data', (d) => { body += d; });
      req.on('end', () => {
        if (req.url === '/stop') relay.kill('SIGTERM');
        if (req.url === '/result') finish(JSON.parse(body));
        res.end();
      });
      return;
    }
    const js = req.url === '/webrtc-relay.mjs';
    res.setHeader('content-type', js ? 'text/javascript' : 'text/html');
    res.end(js ? module : PAGE);
  }).listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => { server.closeAllConnections(); server.close(); });

  const profile = mkdtempSync(join(tmpdir(), 'ncmesh-browser-'));
  t.after(() => rmSync(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 }));
  const page = `http://127.0.0.1:${server.address().port}/?relay=${encodeURIComponent(url)}`;
  if (firefox) {
    writeFileSync(join(profile, 'user.js'), [
      'user_pref("browser.shell.checkDefaultBrowser", false);',
      'user_pref("datareporting.policy.dataSubmissionEnabled", false);',
    ].join('\n'));
  }
  const args = firefox
    ? ['--headless', '--no-remote', '--profile', profile, page]
    : ['--headless=new', '--disable-gpu', '--no-first-run', `--user-data-dir=${profile}`, page];
  const child = spawn(browser, args, { stdio: 'ignore', detached: true });
  t.after(async () => {
    const exited = once(child, 'exit');
    try {
      process.kill(-child.pid, 'SIGKILL');
      await exited;
    } catch {}
  });
  assert.deepEqual(await result, { count: 100 });
});
