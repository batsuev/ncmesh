// The WebAssembly peer against native peers and a real relay. Most tests run
// it in Node with a UDP socket in place of WebRTC: the relay takes the same
// datagrams on both. The last one uses the whole API in a browser.
// Run with `make test-wasm`.
import assert from 'node:assert/strict';
import { createSocket } from 'node:dgram';
import { once } from 'node:events';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

import { runPage, skip, startRelay, tempDir } from './testing.mjs';

const BUILT = new URL('../../../target/browser/', import.meta.url);
process.env.MESH_NAPI_PATH ??= fileURLToPath(
  new URL(`../debug/libmesh_napi.${process.platform === 'darwin' ? 'dylib' : 'so'}`, BUILT),
);
const { Host, MeshPeer } = await import(new URL('peer.mjs', BUILT));
const { default: init, Peer } = await import(new URL('ncmesh.js', BUILT));
const { MeshClient, connectTunnel } = await import('../node/index.mjs');
await init({ module_or_path: readFileSync(new URL('ncmesh_bg.wasm', BUILT)) });

const ECHO = 2;

class MemoryStorage {
  records = new Map();
  async load() { return this.records; }
  async put(name, bytes) { this.records.set(name, bytes); }
}

const options = { timeout: 60_000 };

// A relay's UDP port takes mesh packets only under a QUIC short header: one
// byte, then an 8-byte connection ID. A greeting is not required.
const SHORT_HEADER = Buffer.from([0x41, 0x6d, 0x65, 0x73, 0x68, 0x74, 0x65, 0x73, 0x74]);
const covered = (d) => (d[0] & 0xc0) === 0x40 && (d[0] & 7) !== 0 && (d[0] & 7) !== 2;

/** A page-side peer that reaches the relay over UDP. */
async function openPeer(t, relay, { storage = new MemoryStorage(), channels = [] } = {}) {
  const connect = async (url) => {
    const [address, port] = url.slice('webrtc://'.length).split(':');
    const socket = createSocket('udp4');
    socket.connect(Number(port), address);
    await once(socket, 'connect');
    const channel = {
      ondatagram: null,
      onclose: null,
      closed: false,
      send(datagram) {
        if (this.closed) return false;
        // The datagram is a view of WebAssembly memory.
        socket.send(Buffer.concat([SHORT_HEADER, Buffer.from(datagram)]));
        return true;
      },
      close() {
        if (this.closed) return;
        this.closed = true;
        socket.close();
        this.onclose?.();
      },
    };
    // The relay sends a large packet in two parts until its probe is answered.
    const halves = new Map();
    let largest = 0;
    socket.on('message', (d) => {
      if (!covered(d)) return;
      const inner = d.subarray(SHORT_HEADER.length);
      largest = Math.max(largest, d.length);
      if (inner[0] === 3) {
        // The answer reports the largest datagram seen.
        if (d.length >= 20) {
          const size = Buffer.alloc(2);
          size.writeUInt16BE(largest);
          socket.send(Buffer.concat([d.subarray(0, 9), Buffer.from([5]), inner.subarray(1, 9), size]));
        }
      } else if (inner[0] === 1) {
        const [number, index, data] = [inner.readUInt16BE(1), inner[3], inner.subarray(4)];
        const other = halves.get(number);
        if (other === undefined || other.index === index) {
          halves.set(number, { index, data: Buffer.from(data) });
          return;
        }
        halves.delete(number);
        const whole = index === 1 ? [other.data, data] : [data, other.data];
        channel.ondatagram?.(new Uint8Array(Buffer.concat(whole)));
      } else if (inner[0] !== 5) {
        channel.ondatagram?.(new Uint8Array(inner));
      }
    });
    socket.on('error', () => {});
    channels.push(channel);
    return channel;
  };
  const host = new Host(storage, { connect });
  const peer = new MeshPeer(await Peer.open(host, [relay.udp], undefined), host);
  t.after(() => peer.close());
  return peer;
}

async function openNative(t, relay) {
  const native = await MeshClient.start({
    stateDir: tempDir(t), listen: '127.0.0.1:0', relays: [relay.udp],
  });
  t.after(() => native.close());
  await native.startEchoListener(ECHO);
  return { native, address: (await native.privateAddress()).uri };
}

function pattern(length) {
  return Uint8Array.from({ length }, (_, i) => (i * 31 + (i >> 8)) & 255);
}

async function readAll(readable) {
  const chunks = [];
  for await (const chunk of readable) chunks.push(chunk);
  return Buffer.concat(chunks);
}

async function echo(peer, id, data) {
  const stream = await peer.openStream(id, ECHO);
  const writer = stream.writable.getWriter();
  writer.write(data);
  const [received] = await Promise.all([readAll(stream.readable), writer.close()]);
  assert.ok(Buffer.from(data).equals(received), 'data changed in transit');
}

test('the npm package has every file and the workspace version', () => {
  const pkg = JSON.parse(readFileSync(new URL('package.json', BUILT)));
  const cargo = readFileSync(new URL('../../../Cargo.toml', import.meta.url), 'utf8');
  assert.equal(pkg.version, /^version = "(.+)"$/m.exec(cargo)[1]);
  const exported = Object.values(pkg.exports).flatMap((e) => Object.values(typeof e === 'string' ? [e] : e));
  for (const file of exported) assert.ok(pkg.files.includes(file.slice(2)), file);
  for (const file of pkg.files) assert.ok(readFileSync(new URL(file, BUILT)).length > 0, file);
});

test('streams work in both directions with a native peer', options, async (t) => {
  const relay = await startRelay(t);
  const { native, address } = await openNative(t, relay);
  const peer = await openPeer(t, relay);
  const id = await peer.connect(address);
  assert.equal(id, native.nodeId);
  await echo(peer, id, pattern(300_000));

  // The native peer opens a stream to the page.
  const listener = await peer.listen(ECHO);
  const tunnel = await native.openStationTunnel(await peer.privateAddress(), {
    waitConnected: true,
  });
  const socket = connectTunnel(tunnel.webListenAddr);
  socket.end('hello page');
  const incoming = await listener.accept();
  assert.equal(incoming.peer, native.nodeId);
  assert.equal((await readAll(incoming.readable)).toString(), 'hello page');
  const writer = incoming.writable.getWriter();
  writer.write(new TextEncoder().encode('hello native'));
  await writer.close();
  assert.equal((await readAll(socket)).toString(), 'hello native');

  const [status] = await peer.peers();
  assert.equal(status.connected, true);
  assert.equal(status.relay, `webrtc://${relay.udp}`);
  assert.equal(status.relayHops.length, 1);
  assert.match(status.relayHops[0].id, /^[0-9a-f]{16}$/);
  assert.equal(status.relayHops[0].incoming, 'udp');
});

test('two pages pair and exchange messages', options, async (t) => {
  const relay = await startRelay(t);
  const [a, b] = [await openPeer(t, relay), await openPeer(t, relay)];
  const received = new Promise((resolve) => {
    b.onmessage = (from, data) => resolve([from, data]);
  });
  assert.equal(await a.connect(await b.privateAddress()), b.id);
  // The largest message spans several datagrams.
  await a.send(b.id, pattern(8192));
  const [from, data] = await received;
  assert.equal(from, a.id);
  assert.deepEqual(data, pattern(8192));
  await assert.rejects(a.send(b.id, new Uint8Array(8193)), /8192/);

  const gone = new Promise((resolve) => { b.ondisconnect = resolve; });
  await a.close();
  assert.equal(await gone, a.id);
});

test('a stored identity reconnects by ID and never reuses a counter', options, async (t) => {
  const relay = await startRelay(t);
  const { address } = await openNative(t, relay);
  const storage = new MemoryStorage();
  const counters = () => Object.fromEntries([...storage.records]
    .filter(([name]) => /\.(seq|floor)$/.test(name))
    .map(([name, value]) => [name, Buffer.from(value).readBigUInt64BE()]));

  const first = await openPeer(t, relay, { storage });
  const id = await first.connect(address);
  await first.close();
  const before = counters();
  assert.notDeepEqual(before, {});

  const second = await openPeer(t, relay, { storage });
  assert.equal(second.id, first.id);
  assert.equal(await second.connect(`ncmesh://${id}`), id);
  await echo(second, id, pattern(1000));
  const after = counters();
  for (const [name, value] of Object.entries(before)) {
    assert.ok(after[name] > value, `${name} did not advance`);
  }
});

test('a lost relay connection is replaced under an open stream', options, async (t) => {
  const relay = await startRelay(t);
  const { address } = await openNative(t, relay);
  const channels = [];
  const peer = await openPeer(t, relay, { channels });
  const lost = [];
  peer.ondisconnect = (id) => lost.push(id);
  const id = await peer.connect(address);
  const stream = await peer.openStream(id, ECHO);
  const writer = stream.writable.getWriter();
  writer.write(pattern(1000));
  channels[0].close();
  writer.write(pattern(1000));
  const [received] = await Promise.all([readAll(stream.readable), writer.close()]);
  assert.equal(received.length, 2000);
  assert.equal(channels.length, 2);
  assert.deepEqual(lost, []);
});

/** Run `step` on a clock that jumps to the next timer once all is quiet. */
async function withVirtualTime(t, step) {
  const { setTimeout, clearTimeout } = globalThis;
  const restore = () => Object.assign(globalThis, { setTimeout, clearTimeout });
  t.after(restore);
  let now = performance.now();
  t.mock.method(performance, 'now', () => now);
  const date = Date.now();
  t.mock.method(Date, 'now', () => date);
  const timers = new Map();
  let last = 0;
  globalThis.setTimeout = (callback, ms) => {
    timers.set(++last, { at: now + ms, callback });
    return last;
  };
  globalThis.clearTimeout = (id) => timers.delete(id);
  let running = true;
  const result = step(() => now).finally(() => { running = false; });
  while (running) {
    await new Promise(setImmediate);
    const [next] = [...timers].sort(([a, x], [b, y]) => x.at - y.at || a - b);
    if (!running || !next) continue;
    timers.delete(next[0]);
    now = Math.max(now, next[1].at);
    next[1].callback();
  }
  restore();
  return result;
}

test('a relay that keeps closing is retried ever more slowly', options, async (t) => {
  const opened = await withVirtualTime(t, async (now) => {
    const times = [];
    let enough;
    const done = new Promise((resolve) => { enough = resolve; });
    const connect = async () => {
      times.push(now());
      if (times.length === 8) enough();
      const channel = { ondatagram: null, onclose: null, send: () => true, close() {} };
      setImmediate(() => channel.onclose?.());
      return channel;
    };
    const host = new Host(new MemoryStorage(), { connect });
    const peer = new MeshPeer(await Peer.open(host, ['192.0.2.1:1'], undefined), host);
    await done;
    await peer.close();
    return times;
  });
  const waits = opened.slice(1, 8).map((at, i) => at - opened[i]);
  for (const [i, expected] of [250, 500, 1000, 2000, 4000, 8000, 10_000].entries()) {
    // Timers round up, and others run in between.
    assert.ok(waits[i] >= expected && waits[i] < expected + 50, `wait ${i} was ${waits[i]} ms`);
  }
});

test('relay names follow the answers of the app', options, async (t) => {
  const log = await withVirtualTime(t, async (now) => {
    const start = now();
    const events = [];
    const note = (event) => events.push([event, Math.round((now() - start) / 1000)]);
    const answers = [
      new Error('offline'), ['192.0.2.1', 'not an address'], [], ['192.0.2.2', '2001:db8::2'],
    ];
    let finish;
    const done = new Promise((resolve) => { finish = resolve; });
    const lookup = async (hostname) => {
      assert.equal(hostname, 'relay.test');
      if (!answers.length) finish();
      const answer = answers.shift() ?? ['192.0.2.2', '2001:db8::2'];
      if (answer instanceof Error) throw answer;
      return answer;
    };
    const connect = async (url) => {
      note(`open ${url}`);
      return { ondatagram: null, onclose: null, send: () => true, close: () => note(`close ${url}`) };
    };
    const host = new Host(new MemoryStorage(), { connect, lookup });
    // A silent relay is also replaced, so keep only the first event of a kind.
    const peer = new MeshPeer(await Peer.open(host, ['relay.test:5'], undefined), host);
    await done;
    await peer.close();
    return events;
  });
  const first = (event) => log.find(([name]) => name === event)?.[1];
  // Failed at 0 s, so asked again at 5 s. An empty answer changes nothing.
  assert.equal(first('open webrtc://192.0.2.1:5'), 5);
  assert.equal(first('open webrtc://192.0.2.2:5'), 125);
  assert.equal(first('open webrtc://[2001:db8::2]:5'), 125);
  // The old relay is left for good, though the test runs for another minute.
  const last = log.findLast(([name]) => name.includes('192.0.2.1'));
  assert.equal(last[0], 'close webrtc://192.0.2.1:5');
  assert.ok(last[1] <= 125, `still in use after ${last[1]} s`);
});

test('relay names need a lookup', async () => {
  await assert.rejects(MeshPeer.open({ relays: ['webrtc://relay.test'] }), /lookup/);
  await assert.rejects(MeshPeer.open({ relays: ['https://relay.test'] }), TypeError);
});

test('closing ends everything that waits', options, async (t) => {
  const relay = await startRelay(t);
  const { address } = await openNative(t, relay);
  const channels = [];
  const peer = await openPeer(t, relay, { channels });
  const id = await peer.connect(address);
  const stream = await peer.openStream(id, ECHO);
  const read = assert.rejects(readAll(stream.readable), /closed/);
  stream.close();
  await read;

  const listener = await peer.listen(9);
  const accepted = listener.accept();
  listener.close();
  assert.equal(await accepted, null);
  // The port is free again.
  const again = (await peer.listen(9)).accept();
  await peer.close();
  assert.equal(await again, null);
  assert.ok(channels.every((c) => c.closed));
  await assert.rejects(peer.connect(address));
});

test('damaged or failing storage never yields a new identity', options, async (t) => {
  const relay = await startRelay(t);
  const open = (storage) => openPeer(t, relay, { storage });
  const storage = new MemoryStorage();
  await storage.put('.crypto_seed', new Uint8Array(31));
  await assert.rejects(open(storage), /invalid stored record/);

  const orphaned = new MemoryStorage();
  await orphaned.put(`peers/${'ab'.repeat(48)}.seq`, new Uint8Array(8));
  await assert.rejects(open(orphaned), /invalid stored record/);

  const full = new MemoryStorage();
  full.put = async () => { throw new Error('quota exceeded'); };
  await assert.rejects(open(full), /quota exceeded/);
});

const PAGE = `<!doctype html><meta charset="utf-8"><script type="module">
import { MeshPeer } from './peer.mjs';
const query = new URLSearchParams(location.search);
// Use a name, which the page has to look up itself.
const [, ip, port] = /^webrtc:\\/\\/(.+):(\\d+)$/.exec(query.get('relay'));
const relays = ['webrtc://relay.test:' + port];
const lookup = async (hostname) => hostname === 'relay.test' ? [ip] : [];
// The app decides where records live. This one uses localStorage.
const storage = {
  load: async () => Object.entries(localStorage)
    .map(([name, text]) => [name, Uint8Array.from(text.split(','))]),
  put: async (name, bytes) => localStorage.setItem(name, bytes.join()),
};
async function echo(peer, id) {
  const stream = await peer.openStream(id, ${ECHO});
  const sent = crypto.getRandomValues(new Uint8Array(60_000));
  const writer = stream.writable.getWriter();
  writer.write(sent);
  const done = writer.close();
  let at = 0;
  for (const reader = stream.readable.getReader();;) {
    const { value, done } = await reader.read();
    if (done) break;
    if (value.some((v, i) => v !== sent[at + i])) throw new Error('data changed in transit');
    at += value.length;
  }
  await done;
  return at;
}
async function text(readable) {
  let all = '';
  const decoder = new TextDecoder();
  for (const reader = readable.getReader();;) {
    const { value, done } = await reader.read();
    if (done) return all;
    all += decoder.decode(value, { stream: true });
  }
}
// The native peer opens a stream to this page.
async function answer(peer) {
  const listener = await peer.listen(${ECHO});
  const called = fetch('/act', { method: 'POST', body: await peer.privateAddress() });
  const stream = await listener.accept();
  const heard = await text(stream.readable);
  const writer = stream.writable.getWriter();
  writer.write(new TextEncoder().encode('hello native'));
  await writer.close();
  await called;
  return heard;
}
async function message(peer) {
  const other = await MeshPeer.open({ relays, lookup });
  const received = new Promise((resolve) => {
    other.onmessage = (from, data) => resolve([from === peer.id, data.length]);
  });
  await peer.connect(await other.privateAddress());
  await peer.send(other.id, new Uint8Array(8192));
  const result = await received;
  const [status] = await other.peers();
  await other.close();
  return [...result, status.relayHops[0]?.incoming];
}
async function run() {
  const peer = await MeshPeer.open({ relays, lookup, storage });
  // Otherwise the other side may wait for its timeout before it reconnects.
  addEventListener('pagehide', () => peer.close());
  const saved = sessionStorage.getItem('first');
  if (!saved) {
    const id = await peer.connect(query.get('address'));
    const echoed = await echo(peer, id);
    sessionStorage.setItem('first', JSON.stringify({ self: peer.id, id, echoed }));
    location.reload();
    return new Promise(() => {});
  }
  const first = JSON.parse(saved);
  await peer.connect('ncmesh://' + first.id);
  const result = { ...first, sameIdentity: peer.id === first.self, again: await echo(peer, first.id),
    heard: await answer(peer), message: await message(peer) };
  await peer.close();
  return result;
}
run().catch((e) => ({ error: String(e?.stack ?? e) }))
  .then((r) => fetch('/result', { method: 'POST', body: JSON.stringify(r) }));
</script>`;

test('a page is a full peer and keeps its identity across a reload', { skip, timeout: 90_000 }, async (t) => {
  const relay = await startRelay(t);
  const { native, address } = await openNative(t, relay);
  let reply, clientTransport;
  const { self, ...result } = await runPage(t, {
    page: PAGE,
    files: BUILT,
    query: { relay: relay.webrtc, address },
    onAct: async (pageAddress) => {
      const tunnel = await native.openStationTunnel(pageAddress, { waitConnected: true });
      const socket = connectTunnel(tunnel.webListenAddr);
      socket.end('hello page');
      reply = (await readAll(socket)).toString();
      const [status] = await native.peerStatuses();
      clientTransport = status.relayHops[0]?.incoming;
    },
  });
  assert.deepEqual(result, {
    id: native.nodeId,
    echoed: 60_000,
    sameIdentity: true,
    again: 60_000,
    heard: 'hello page',
    message: [true, 8192, 'webrtc'],
  });
  assert.equal(reply, 'hello native');
  assert.equal(clientTransport, 'webrtc');
});
