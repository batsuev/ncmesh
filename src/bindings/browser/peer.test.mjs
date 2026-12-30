// The WebAssembly peer against native peers and a real relay. Most tests run
// it in Node with a UDP socket in place of WebRTC: the relay takes the same
// datagrams on both. The last one uses the whole API in a browser.
// Run with `make test-wasm`.
import assert from 'node:assert/strict';
import { createSocket } from 'node:dgram';
import { once } from 'node:events';
import { readFileSync } from 'node:fs';
import { createConnection, createServer } from 'node:net';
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
const wasmExports = await init({ module_or_path: readFileSync(new URL('ncmesh_bg.wasm', BUILT)) });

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

/** A page-side peer that reaches one or more relays over UDP. */
async function openPeer(t, relay, { storage = new MemoryStorage(), channels = [], name } = {}) {
  const relays = (Array.isArray(relay) ? relay : [relay]).map((r) => r.udp);
  const connect = async (url) => {
    const [address, port] = url.slice('webrtc://'.length).split(':');
    const socket = createSocket('udp4');
    socket.connect(Number(port), address);
    await once(socket, 'connect');
    const channel = {
      url,
      ondatagram: null,
      onclose: null,
      closed: false,
      blackholed: false,
      send(datagram) {
        if (this.closed) return false;
        if (this.blackholed) return true;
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
      if (channel.blackholed || !covered(d)) return;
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
  const peer = new MeshPeer(await Peer.open(host, relays, name), host);
  t.after(() => peer.close());
  return peer;
}

async function openNative(t, relay, tcpRelay = []) {
  const relays = (Array.isArray(relay) ? relay : [relay]).map((r) => r.udp);
  const tcpRelays = (Array.isArray(tcpRelay) ? tcpRelay : [tcpRelay]).map((r) => r.tcp);
  const native = await MeshClient.start({
    stateDir: tempDir(t), listen: '127.0.0.1:0', relays, tcpRelays,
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
async function withVirtualTime(t, step, { manual = false } = {}) {
  const { setTimeout, clearTimeout } = globalThis;
  let now = manual ? Math.ceil(performance.now()) : performance.now();
  let date = Date.now();
  const monoMock = t.mock.method(performance, 'now', () => now);
  const wallMock = t.mock.method(Date, 'now', () => date);
  const restore = () => {
    Object.assign(globalThis, { setTimeout, clearTimeout });
    wallMock.mock.restore();
    monoMock.mock.restore();
  };
  t.after(restore);
  const timers = new Map();
  let last = 0;
  globalThis.setTimeout = (callback, ms = 0) => {
    timers.set(++last, { at: now + Math.max(0, ms), callback });
    return last;
  };
  globalThis.clearTimeout = (id) => timers.delete(id);
  const nextTimer = () => [...timers].sort(([a, x], [b, y]) => x.at - y.at || a - b)[0];
  const flush = async (rounds = 16) => {
    for (let i = 0; i < rounds; i++) await new Promise(setImmediate);
  };
  const clock = {
    now: () => now,
    shiftWall: (deltaMs) => { date += deltaMs; },
    flush,
    /** Jump forward by `deltaMs`, firing only timers already due at arrival. */
    async jump(deltaMs) {
      now += deltaMs;
      date += deltaMs;
      const due = [...timers]
        .filter(([, entry]) => entry.at <= now)
        .sort(([a, x], [b, y]) => x.at - y.at || a - b);
      for (const [id, entry] of due) {
        if (!timers.delete(id)) continue;
        entry.callback();
      }
      await flush();
    },
    /** Step forward through `durationMs` firing each timer at its own millisecond. */
    async run(durationMs) {
      const end = now + durationMs;
      for (;;) {
        await flush(4);
        const next = nextTimer();
        if (!next || next[1].at > end) break;
        const delta = Math.max(0, next[1].at - now);
        now += delta;
        date += delta;
        timers.delete(next[0]);
        next[1].callback();
      }
      const rest = end - now;
      if (rest > 0) {
        now = end;
        date += rest;
      }
      await flush();
    },
    /** Advance timers until `promise` settles (for teardown such as `peer.close()`). */
    async until(promise) {
      let done = false;
      const wrapped = promise.finally(() => { done = true; });
      while (!done) {
        await new Promise(setImmediate);
        if (done) break;
        const next = nextTimer();
        if (!next) continue;
        const delta = Math.max(0, next[1].at - now);
        now += delta;
        date += delta;
        timers.delete(next[0]);
        next[1].callback();
      }
      return wrapped;
    },
  };
  if (manual) {
    try {
      return await step(() => now, clock);
    } finally {
      restore();
    }
  }
  let running = true;
  const result = step(() => now, clock).finally(() => { running = false; });
  while (running) {
    await new Promise(setImmediate);
    const next = nextTimer();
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
  await assert.rejects(MeshPeer.open({ relays: ['ws://relay.test'] }), TypeError);
});

test('Host routes wss:// relays through connectWs and restores display URLs', async () => {
  const dialed = [];
  const wsRelays = new Map([['wss://[2001:db8:4d53::1]:443', 'wss://mesh.normacore.dev/ws']]);
  const fakeChannel = () => ({ ondatagram: null, onclose: null, send: () => true, close: () => {} });
  const host = new Host(new MemoryStorage(), {
    connect: async (url) => { dialed.push(['webrtc', url]); return fakeChannel(); },
    connectWs: async (url) => { dialed.push(['wss', url]); return fakeChannel(); },
    wsRelays,
  });
  const wsCh = await host.openRelay('wss://[2001:db8:4d53::1]:443', () => {}, () => {});
  const rtcCh = await host.openRelay('webrtc://192.0.2.1:47621', () => {}, () => {});
  wsCh.close();
  rtcCh.close();
  host.close();
  assert.deepEqual(dialed, [
    ['wss', 'wss://mesh.normacore.dev/ws'],
    ['webrtc', 'webrtc://192.0.2.1:47621'],
  ]);
  assert.equal(host.displayRelay('wss://[2001:db8:4d53::1]:443'), 'wss://mesh.normacore.dev/ws');
  assert.equal(host.displayRelay('webrtc://192.0.2.1:47621'), 'webrtc://192.0.2.1:47621');
});

test('MeshPeer translates pinned and community WSS URLs in onduplicate', async () => {
  const wsRelays = new Map([['wss://[2001:db8:4d53::1]:443', 'wss://mesh.normacore.dev/ws']]);
  const host = new Host(new MemoryStorage(), { wsRelays });
  const events = [
    {
      type: 'duplicate',
      peer: 'peer-dup-id',
      data: {
        active: 'wss://[2001:db8:4d53::1]:443',
        conflicting: 'wss://edge.example.com:443',
      },
    },
    {
      type: 'duplicate',
      peer: 'peer-dup-id',
      data: {
        active: 'webrtc://192.0.2.1:47621',
        conflicting: 'wss://[2001:db8:4d53::1]:443',
      },
    },
  ];
  let idx = 0;
  let releaseNext;
  const gate = new Promise((resolve) => { releaseNext = resolve; });
  const core = {
    id: 'local-id',
    async nextEvent() {
      await gate;
      return events[idx++];
    },
    async close() {},
  };
  const seen = [];
  let done;
  const received = new Promise((resolve) => { done = resolve; });
  const peer = new MeshPeer(core, host);
  peer.onduplicate = (id, info) => {
    seen.push([id, info]);
    if (seen.length === events.length) done();
  };
  releaseNext();
  await received;
  await peer.close();
  assert.deepEqual(seen, [
    [
      'peer-dup-id',
      {
        active: 'wss://mesh.normacore.dev/ws',
        conflicting: 'wss://edge.example.com:443',
      },
    ],
    [
      'peer-dup-id',
      {
        active: 'webrtc://192.0.2.1:47621',
        conflicting: 'wss://mesh.normacore.dev/ws',
      },
    ],
  ]);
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

  // Real rust/browser.rs mesh_wasm_random failure path: if crypto.getRandomValues
  // throws, opening a new peer rejects with mesh operation rejected without trapping WASM.
  const rngMock = t.mock.method(crypto, 'getRandomValues', () => {
    throw new Error('entropy unavailable');
  });
  try {
    await assert.rejects(open(new MemoryStorage()), /mesh operation rejected/);
    assert.ok(rngMock.mock.callCount() > 0, 'expected crypto.getRandomValues to be called');
  } finally {
    rngMock.mock.restore();
  }
});

test('rust/browser.rs mesh_wasm_random chunks requests over 65536 bytes and catches mid-chunk errors', (t) => {
  const len = 70_000;
  const ptr = wasmExports.__wbindgen_malloc(len, 1);
  try {
    new Uint8Array(wasmExports.memory.buffer, ptr, len).fill(0xaa);
    const origGetRandomValues = crypto.getRandomValues.bind(crypto);
    const chunkSizes = [];
    const spy = t.mock.method(crypto, 'getRandomValues', (buf) => {
      chunkSizes.push(buf.byteLength);
      return origGetRandomValues(buf);
    });
    try {
      assert.equal(wasmExports.mesh_wasm_random(ptr, len), 1);
    } finally {
      spy.mock.restore();
    }
    assert.deepEqual(chunkSizes, [65_536, len - 65_536]);
    const out = Buffer.from(new Uint8Array(wasmExports.memory.buffer, ptr, len));
    assert.notDeepEqual(out.subarray(0, 32), Buffer.alloc(32, 0xaa));
    assert.notDeepEqual(out.subarray(len - 32), Buffer.alloc(32, 0xaa));

    // A failure on the second chunk must propagate as 0.
    let calls = 0;
    const failSecond = t.mock.method(crypto, 'getRandomValues', (buf) => {
      calls++;
      if (calls === 2) throw new Error('second chunk failed');
      return origGetRandomValues(buf);
    });
    try {
      assert.equal(wasmExports.mesh_wasm_random(ptr, len), 0);
      assert.equal(calls, 2);
    } finally {
      failSecond.mock.restore();
    }
  } finally {
    wasmExports.__wbindgen_free(ptr, len, 1);
  }
});

test('a silent relay blackhole is detected and replaced under an open stream', options, async (t) => {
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
  // Drop packets silently without firing onclose; TcpHealth probes must detect and replace it.
  channels[0].blackholed = true;
  writer.write(pattern(1000));
  const [received] = await Promise.all([readAll(stream.readable), writer.close()]);
  assert.equal(received.length, 2000);
  assert.equal(channels[0].closed, true);
  assert.ok(channels.length >= 2);
  assert.deepEqual(lost, []);
});

test('killing the active relay fails over to a second relay mid-stream', options, async (t) => {
  const relayA = await startRelay(t);
  const relayB = await startRelay(t);
  const { address } = await openNative(t, [relayA, relayB]);
  const peer = await openPeer(t, [relayA, relayB]);
  const lost = [];
  peer.ondisconnect = (id) => lost.push(id);
  const id = await peer.connect(address);

  const [before] = await peer.peers();
  const activeIsA = before.relay === `webrtc://${relayA.udp}`;
  const active = activeIsA ? relayA : relayB;
  const standby = activeIsA ? relayB : relayA;

  const stream = await peer.openStream(id, ECHO);
  const writer = stream.writable.getWriter();
  const part1 = pattern(4000);
  const part2 = pattern(4000);
  writer.write(part1);
  active.process.kill('SIGTERM');
  writer.write(part2);
  const [received] = await Promise.all([readAll(stream.readable), writer.close()]);
  assert.ok(Buffer.concat([part1, part2]).equals(received), 'stream data corrupted across failover');
  assert.deepEqual(lost, []);

  const [after] = await peer.peers();
  assert.equal(after.connected, true);
  assert.equal(after.relay, `webrtc://${standby.udp}`);
});

test('browser auto-chooses webrtc over wss and fails over to wss mid-stream', options, async (t) => {
  const relayWebRtc = await startRelay(t);
  const relayWss = await startRelay(t, ['--tcp-listen', '127.0.0.1:0']);

  const dialUdp = async (url, prefix, onDeliver) => {
    const [addr, port] = url.slice(prefix.length).split(':');
    const socket = createSocket('udp4');
    socket.connect(Number(port), addr);
    await once(socket, 'connect');
    const channel = {
      url,
      ondatagram: null,
      onclose: null,
      closed: false,
      send(datagram) {
        if (this.closed) return false;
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
    const deliver = (bytes) => {
      if (onDeliver) onDeliver(channel, bytes);
      else channel.ondatagram?.(bytes);
    };
    const halves = new Map();
    let largest = 0;
    socket.on('message', (d) => {
      if (!covered(d)) return;
      const inner = d.subarray(SHORT_HEADER.length);
      largest = Math.max(largest, d.length);
      if (inner[0] === 3) {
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
        deliver(new Uint8Array(Buffer.concat(whole)));
      } else if (inner[0] !== 5) {
        deliver(new Uint8Array(inner));
      }
    });
    socket.on('error', () => {});
    return channel;
  };

  // Let the browser register on both relays first so the native peer (when its
  // random NodeId is lower and initiates) always finds the browser on
  // relayWebRtc instead of seeing an empty UDP PEERS reply during startup.
  let webrtcIdle = 0;
  let wssIdle = 0;
  let markWebRtcRegistered;
  let markWssRegistered;
  const webrtcRegistered = new Promise((resolve) => { markWebRtcRegistered = resolve; });
  const wssRegistered = new Promise((resolve) => { markWssRegistered = resolve; });

  // Once connect() begins, hold inbound webrtc:// datagrams until wss:// has
  // delivered its CHALLENGE + PEERS pair, deterministically exercising
  // dial_grace and tier preference (WebRTC beats WSS) on the browser side too.
  let gateWebRtc = false;
  let wssAfterConnect = 0;
  const heldWebRtc = [];
  const flushWebRtc = () => {
    gateWebRtc = false;
    while (heldWebRtc.length > 0) {
      const [ch, bytes] = heldWebRtc.shift();
      ch.ondatagram?.(bytes);
    }
  };

  const webrtcUrl = `webrtc://${relayWebRtc.udp}`;
  const wssUrl = `wss://${relayWss.udp}`;
  const host = new Host(new MemoryStorage(), {
    connect: async (url) => {
      if (url !== webrtcUrl) throw new Error(`unexpected webrtc relay ${url}`);
      return dialUdp(url, 'webrtc://', (ch, bytes) => {
        if (gateWebRtc) {
          heldWebRtc.push([ch, bytes]);
          return;
        }
        ch.ondatagram?.(bytes);
        if (++webrtcIdle >= 2) markWebRtcRegistered();
      });
    },
    connectWs: async (url) => {
      if (url !== wssUrl) throw new Error(`unexpected wss relay ${url}`);
      return dialUdp(url, 'wss://', (ch, bytes) => {
        ch.ondatagram?.(bytes);
        if (++wssIdle >= 2) markWssRegistered();
        if (gateWebRtc && ++wssAfterConnect >= 2) flushWebRtc();
      });
    },
  });
  const peer = new MeshPeer(
    await Peer.open(host, [wssUrl, webrtcUrl], undefined),
    host,
  );
  t.after(() => peer.close());
  await Promise.all([webrtcRegistered, wssRegistered]);

  // Observe native's initial HELLO -> CHALLENGE -> BIND -> PEERS registration on
  // both relays so peer.connect() never races native startup and receives an
  // empty UDP PEERS reply from relayWebRtc (which would end dial_grace early).
  const [webRtcHost, webRtcPortStr] = relayWebRtc.udp.split(':');
  const webRtcPort = Number(webRtcPortStr);
  const udpProxy = createSocket('udp4');
  udpProxy.bind(0, '127.0.0.1');
  await once(udpProxy, 'listening');
  t.after(() => { try { udpProxy.close(); } catch {} });
  let nativeUdpPeer = null;
  let nativeWebRtcReplies = 0;
  let markNativeWebRtcRegistered;
  const nativeWebRtcRegistered = new Promise((resolve) => { markNativeWebRtcRegistered = resolve; });
  udpProxy.on('message', (msg, rinfo) => {
    if (rinfo.address === webRtcHost && rinfo.port === webRtcPort) {
      if (nativeUdpPeer) {
        udpProxy.send(msg, nativeUdpPeer.port, nativeUdpPeer.address);
      }
      if (covered(msg) && ++nativeWebRtcReplies >= 2) markNativeWebRtcRegistered();
    } else {
      nativeUdpPeer = { address: rinfo.address, port: rinfo.port };
      udpProxy.send(msg, webRtcPort, webRtcHost);
    }
  });

  const [wssHost, wssTcpPortStr] = relayWss.tcp.split(':');
  const wssTcpPort = Number(wssTcpPortStr);
  let nativeWssReplies = 0;
  let markNativeWssRegistered;
  const nativeWssRegistered = new Promise((resolve) => { markNativeWssRegistered = resolve; });
  const tcpSockets = new Set();
  const tcpProxy = createServer((client) => {
    const upstream = createConnection({ host: wssHost, port: wssTcpPort });
    tcpSockets.add(client);
    tcpSockets.add(upstream);
    client.on('close', () => { tcpSockets.delete(client); upstream.destroy(); });
    upstream.on('close', () => { tcpSockets.delete(upstream); client.destroy(); });
    client.on('error', () => upstream.destroy());
    upstream.on('error', () => client.destroy());
    client.pipe(upstream);
    let buf = Buffer.alloc(0);
    upstream.on('data', (chunk) => {
      client.write(chunk);
      if (nativeWssReplies >= 2) return;
      buf = Buffer.concat([buf, chunk]);
      while (buf.length >= 5) {
        const type = buf[0];
        const len = buf.readUInt16BE(3);
        if (buf.length < 5 + len) break;
        if (type === 0x17 && ++nativeWssReplies >= 2) markNativeWssRegistered();
        buf = buf.subarray(5 + len);
      }
    });
  });
  tcpProxy.listen(0, '127.0.0.1');
  await once(tcpProxy, 'listening');
  t.after(() => {
    for (const s of tcpSockets) s.destroy();
    tcpProxy.close();
  });

  // Give the native peer relayWebRtc as Tier-2 UDP and relayWss as Tier-3 TCP so
  // both sides agree on tier ranking regardless of which random NodeId initiates M1.
  const { address } = await openNative(
    t,
    { udp: `127.0.0.1:${udpProxy.address().port}` },
    { tcp: `127.0.0.1:${tcpProxy.address().port}` },
  );
  await Promise.all([nativeWebRtcRegistered, nativeWssRegistered]);
  const lost = [];
  peer.ondisconnect = (id) => lost.push(id);
  gateWebRtc = true;
  const id = await peer.connect(address);
  flushWebRtc();

  const [before] = await peer.peers();
  assert.equal(before.connected, true);
  assert.equal(before.relay, `webrtc://${relayWebRtc.udp}`);

  // Kill the WebRTC relay mid-stream; session must fail over to wss:// seamlessly.
  const stream = await peer.openStream(id, ECHO);
  const writer = stream.writable.getWriter();
  const part1 = pattern(4000);
  const part2 = pattern(4000);
  writer.write(part1);
  relayWebRtc.process.kill('SIGTERM');
  writer.write(part2);
  const [received] = await Promise.all([readAll(stream.readable), writer.close()]);
  assert.ok(Buffer.concat([part1, part2]).equals(received), 'stream data corrupted across webrtc->wss failover');
  assert.deepEqual(lost, []);

  const [after] = await peer.peers();
  assert.equal(after.connected, true);
  assert.equal(after.relay, `wss://${relayWss.udp}`);
});

test('browser falls back to wss immediately when webrtc is blocked', options, async (t) => {
  const relayWss = await startRelay(t);
  const { address } = await openNative(t, relayWss);
  const dialWss = async (url) => {
    const [addr, port] = url.slice('wss://'.length).split(':');
    const socket = createSocket('udp4');
    socket.connect(Number(port), addr);
    await once(socket, 'connect');
    const channel = {
      url,
      ondatagram: null,
      onclose: null,
      closed: false,
      send(datagram) {
        if (this.closed) return false;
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
    socket.on('message', (d) => {
      if (!covered(d)) return;
      const inner = d.subarray(SHORT_HEADER.length);
      if (inner[0] !== 1 && inner[0] !== 3 && inner[0] !== 5) {
        channel.ondatagram?.(new Uint8Array(inner));
      }
    });
    socket.on('error', () => {});
    return channel;
  };
  const host = new Host(new MemoryStorage(), {
    connect: async () => { throw new Error('UDP/WebRTC blocked'); },
    connectWs: dialWss,
  });
  const peer = new MeshPeer(
    await Peer.open(host, ['webrtc://192.0.2.99:47621', `wss://${relayWss.udp}`], undefined),
    host,
  );
  t.after(() => peer.close());
  const id = await peer.connect(address);
  await echo(peer, id, pattern(4096));
  const [status] = await peer.peers();
  assert.equal(status.connected, true);
  assert.equal(status.relay, `wss://${relayWss.udp}`);
});

test('a page reaches a native peer across two federated relays', options, async (t) => {
  const entry = await startRelay(t);
  const exit = await startRelay(t, ['--peer-relay', entry.udp]);
  const { native, address } = await openNative(t, exit);
  const peer = await openPeer(t, entry);
  const id = await peer.connect(address);
  assert.equal(id, native.nodeId);
  await echo(peer, id, pattern(64_000));

  const [status] = await peer.peers();
  assert.equal(status.connected, true);
  assert.equal(status.relay, `webrtc://${entry.udp}`);
  assert.equal(status.relayHops.length, 2);
});

test('inbound datagram flood and invalid frame sizes overflow cleanly without disrupting a session', options, async (t) => {
  const relay = await startRelay(t);
  const channelsB = [];
  const [a, b] = [await openPeer(t, relay), await openPeer(t, relay, { channels: channelsB })];
  const received = [];
  let gotAfter;
  const afterArrived = new Promise((resolve) => { gotAfter = resolve; });
  const marker = pattern(900);
  const after = Uint8Array.from([0xca, 0xfe, 0xba, 0xbe]);
  b.onmessage = (_from, data) => {
    received.push(Buffer.from(data));
    if (Buffer.from(data).equals(after)) gotAfter();
  };

  assert.equal(await a.connect(await b.privateAddress()), b.id);

  // Capture the real peer->peer message datagram arriving on b's channel.
  // A 900-byte payload produces a forwarded datagram > 900 bytes, well above
  // any keepalive/control packet.
  const chB = channelsB[0];
  const origOnDatagram = chB.ondatagram;
  let resolveCaptured;
  const captured = new Promise((resolve) => { resolveCaptured = resolve; });
  chB.ondatagram = (datagram) => {
    if (datagram.length > 900) {
      chB.ondatagram = origOnDatagram;
      resolveCaptured(datagram);
      return;
    }
    origOnDatagram(datagram);
  };
  await a.send(b.id, marker);
  const realDatagram = await captured;

  // Synchronously fill inbound_capacity (256) with garbage frames plus invalid sizes,
  // then push the captured valid datagram as #301 so it MUST be dropped by try_send().
  origOnDatagram(new Uint8Array(0));
  origOnDatagram(new Uint8Array(1201));
  for (let i = 0; i < 300; i++) {
    origOnDatagram(new Uint8Array([0xff, i & 0xff, 1, 2, 3, 4]));
  }
  origOnDatagram(realDatagram);

  // Yield so the service drains the queue, then send a fresh message that must arrive.
  await new Promise((resolve) => setTimeout(resolve, 50));
  await a.send(b.id, after);
  await afterArrived;

  assert.ok(!received.some((m) => m.equals(marker)), 'expected #301 datagram to be dropped on overflow');
  assert.ok(received.some((m) => m.equals(after)), 'expected fresh post-flood message to arrive');
});

test('lookup timeout, address cap, and unspecified or duplicate IPs are handled', options, async (t) => {
  const opened = await withVirtualTime(t, async (now) => {
    const start = now();
    const events = [];
    let attempt = 0;
    let finish;
    const done = new Promise((resolve) => { finish = resolve; });
    const lookup = async () => {
      attempt++;
      if (attempt === 1) {
        // Hang forever on first lookup so Lookup::timeout() (5 s) + retry (5 s) fire at 10 s.
        return new Promise(() => {});
      }
      if (attempt === 2) {
        return ['0.0.0.0', '::', '192.0.2.1', '192.0.2.1'];
      }
      if (attempt === 3) {
        return Array.from({ length: 12 }, (_, i) => `192.0.2.${i + 1}`);
      }
      finish();
      return ['192.0.2.1'];
    };
    const connect = async (url) => {
      events.push([url, Math.round((now() - start) / 1000)]);
      return { ondatagram: null, onclose: null, send: () => true, close() {} };
    };
    const host = new Host(new MemoryStorage(), { connect, lookup });
    const peer = new MeshPeer(await Peer.open(host, ['relay.test:47621'], undefined), host);
    await done;
    await peer.close();
    return events;
  });

  // Pass 2 (at exact 10 s): unspecified filtered, duplicate collapsed to the single valid IP.
  // Match exact timestamp (s === 10) so later reconnects before pass 3 do not hide duplicates.
  const pass2 = opened.filter(([, s]) => s === 10).map(([u]) => u);
  assert.deepEqual(pass2, ['webrtc://192.0.2.1:47621']);
  assert.equal(opened[0][1], 10);

  // Pass 3 (at exact 70 s): 12 distinct valid IPs capped at exact Lookup::max_addresses() === 8.
  // 192.0.2.1 is already tracked from pass 2, so pass 3 opens exactly 192.0.2.2..8 once each.
  const pass3 = opened.filter(([, s]) => s === 70).map(([u]) => u);
  const expectedNew7 = Array.from({ length: 7 }, (_, i) => `webrtc://192.0.2.${i + 2}:47621`);
  assert.deepEqual([...pass3].sort(), expectedNew7);
  assert.equal(opened.find(([u]) => u === 'webrtc://192.0.2.2:47621')?.[1], 70);

  // Every instant, including reconnects between and after the lookups: only the 8 capped
  // addresses are ever opened, only 192.0.2.1 before pass 3 offered the others, and no
  // address is opened twice at the same instant.
  const capped = new Set(Array.from({ length: 8 }, (_, i) => `webrtc://192.0.2.${i + 1}:47621`));
  const byInstant = new Map();
  for (const [url, s] of opened) {
    assert.ok(capped.has(url), `opened ${url} at ${s} s, outside the 8 capped addresses`);
    if (s < 70) {
      assert.equal(url, 'webrtc://192.0.2.1:47621', `opened ${url} at ${s} s, before pass 3 offered it`);
    }
    byInstant.set(s, [...(byInstant.get(s) ?? []), url]);
  }
  for (const [s, urls] of byInstant) {
    assert.equal(new Set(urls).size, urls.length, `opened the same address twice at ${s} s: ${urls.join(', ')}`);
  }
});

test('browser clock stays monotonic on backward wall-clock jumps and advances across sleep', options, async (t) => {
  // 1. Backward Date.now() jump must not freeze reconnect backoff.
  const waits = await withVirtualTime(t, async (now, clock) => {
    const times = [];
    let enough;
    const done = new Promise((resolve) => { enough = resolve; });
    const connect = async () => {
      times.push(now());
      if (times.length === 2) clock.shiftWall(-60_000);
      if (times.length === 5) enough();
      const channel = { ondatagram: null, onclose: null, send: () => true, close() {} };
      setImmediate(() => channel.onclose?.());
      return channel;
    };
    const host = new Host(new MemoryStorage(), { connect });
    const peer = new MeshPeer(await Peer.open(host, ['192.0.2.1:1'], undefined), host);
    await done;
    await peer.close();
    return times.slice(1, 5).map((at, i) => at - times[i]);
  });
  for (const [i, expected] of [250, 500, 1000, 2000].entries()) {
    assert.ok(waits[i] >= expected && waits[i] < expected + 50, `wait ${i} was ${waits[i]} ms`);
  }

  // 2. Forward Date.now() jump while performance.now() paused (OS/tab sleep)
  // triggers read_timeout on the very next health tick (~750 ms mono, well below
  // the 1500+ ms needed for missed health probes or 5 s monotonic read_timeout).
  const sleepResult = await withVirtualTime(t, async (now, clock) => {
    let opens = 0;
    let jumped = false;
    let jumpedAtMono = null;
    let closedAtMono = null;
    let enough;
    const done = new Promise((resolve) => { enough = resolve; });
    const connect = async () => {
      opens++;
      if (opens === 2) enough();
      return {
        ondatagram: null,
        onclose: null,
        send() {
          if (opens === 1 && !jumped) {
            jumped = true;
            jumpedAtMono = now();
            clock.shiftWall(30_000);
          }
          return true;
        },
        close() {
          if (closedAtMono === null) closedAtMono = now();
        },
      };
    };
    const host = new Host(new MemoryStorage(), { connect });
    const peer = new MeshPeer(await Peer.open(host, ['192.0.2.1:1'], undefined), host);
    await done;
    await peer.close();
    return { opens, closedAfterMono: closedAtMono - jumpedAtMono };
  });
  assert.equal(sleepResult.opens, 2);
  assert.ok(
    sleepResult.closedAfterMono <= 850,
    `expected wall-clock sleep jump to close on first 750 ms tick, took ${sleepResult.closedAfterMono} ms mono`,
  );
});

/** Build a valid relay reply for Hello (Challenge) or Bind (Peers). */
function fakeRelayReply(frame) {
  const bytes = Uint8Array.from(frame);
  if (bytes[0] === 0x5a && bytes.length === 131) {
    // Hello -> Challenge: echo node (3..53) and nonce (53..71).
    const reply = new Uint8Array(131);
    reply.set([0x62, 0x80, 0x01], 0);
    reply.set(bytes.subarray(3, 71), 3);
    // Advertise path reports (bit 63) and handover (bit 62).
    reply.set([0x1a, 0x08, 0xc0, 0, 0, 0, 0, 0, 0, 1], 71);
    reply.set([0x22, 0x30], 81);
    reply.fill(0x42, 83, 131);
    return reply;
  }
  if (bytes[0] === 0x6a) {
    const readVarint = (pos) => {
      let val = 0;
      let shift = 0;
      for (;;) {
        const b = bytes[pos++];
        val |= (b & 0x7f) << shift;
        if ((b & 0x80) === 0) return [val, pos];
        shift += 7;
      }
    };
    const [len, start] = readVarint(1);
    let pos = start;
    let nonce;
    let peer;
    while (pos < start + len && pos < bytes.length) {
      const [tag, afterTag] = readVarint(pos);
      pos = afterTag;
      const wire = tag & 7;
      const field = tag >> 3;
      if (wire === 2) {
        const [flen, fstart] = readVarint(pos);
        const val = bytes.subarray(fstart, fstart + flen);
        if (field === 2) nonce = val;
        if (field === 5) peer = val;
        pos = fstart + flen;
      } else if (wire === 0) {
        [, pos] = readVarint(pos);
      } else {
        break;
      }
    }
    if (nonce?.length !== 16 || peer?.length !== 48) return null;
    const circuit = new Uint8Array(16).fill(0x11);
    const token = new Uint8Array(16).fill(0x22);
    const body = Buffer.concat([
      Buffer.from([0x0a, 16]), nonce,
      Buffer.from([0x12, 16]), circuit,
      Buffer.from([0x1a, 4, 192, 0, 2, 10]),
      Buffer.from([0x20, 40]),
      Buffer.from([0x2a, 48]), peer,
      Buffer.from([0x3a, 16]), token,
    ]);
    return new Uint8Array(Buffer.concat([Buffer.from([0x72, body.length]), body]));
  }
  return null;
}

test('timers that fire a minute late do not cause a burst of dials', options, async (t) => {
  const result = await withVirtualTime(t, async (now, clock) => {
    const start = now();
    const dials = [];
    const framesPerJump = [];
    let totalSent = 0;
    let answeredHello = false;
    let answeredBind = false;
    const connect = async () => {
      const channel = {
        ondatagram: null,
        onclose: null,
        closed: false,
        send(frame) {
          if (this.closed) return false;
          totalSent++;
          const reply = fakeRelayReply(frame);
          if (reply) {
            if (frame[0] === 0x5a) answeredHello = true;
            if (frame[0] === 0x6a) answeredBind = true;
            setImmediate(() => {
              if (!this.closed) channel.ondatagram?.(reply);
            });
          }
          return true;
        },
        close() {
          if (this.closed) return;
          this.closed = true;
        },
      };
      dials.push({ at: now() - start, channel });
      return channel;
    };
    const host = new Host(new MemoryStorage(), { connect });
    const peer = new MeshPeer(await Peer.open(host, ['192.0.2.1:1'], undefined), host);
    try {
      await clock.flush();
      assert.equal(dials.length, 1, 'expected initial relay dial');
      assert.equal(answeredHello, true, 'expected initial Hello');
      assert.equal(answeredBind, true, 'expected initial Bind');

      for (let i = 0; i < 10; i++) {
        const before = totalSent;
        await clock.jump(60_000);
        framesPerJump.push(totalSent - before);
      }
      const dialsAfterJumps = dials.map((d) => d.at);
      const firstClosedAfterJumps = dials[0].channel.closed;

      await clock.run(30_000);
      const dialsAfterRun = dials.map((d) => d.at);
      const firstClosedAfterRun = dials[0].channel.closed;
      return {
        dialsAfterJumps,
        firstClosedAfterJumps,
        framesPerJump,
        dialsAfterRun,
        firstClosedAfterRun,
      };
    } finally {
      await clock.until(peer.close());
    }
  }, { manual: true });

  assert.equal(
    result.dialsAfterJumps.length,
    1,
    `expected no redial during 10 x 60 s jumps, saw dials at ${result.dialsAfterJumps.join(', ')} ms`,
  );
  for (const [i, sent] of result.framesPerJump.entries()) {
    assert.ok(sent <= 4, `jump ${i + 1} sent ${sent} frames (expected <= 4)`);
  }
  assert.equal(result.firstClosedAfterJumps, false, 'initial relay channel was closed during jumps');
  assert.equal(
    result.dialsAfterRun.length,
    1,
    `expected same relay connection after 30 s unthrottled run, saw dials at ${result.dialsAfterRun.join(', ')} ms`,
  );
  assert.equal(result.firstClosedAfterRun, false, 'initial relay channel closed after returning to 1 ms steps');
});

test('a relay lost while the tab is throttled is redialled once per wake', options, async (t) => {
  const result = await withVirtualTime(t, async (now, clock) => {
    const start = now();
    const dials = [];
    const channels = [];
    let answeredHello = false;
    let answeredBind = false;
    const connect = async () => {
      const idx = dials.length;
      const channel = {
        ondatagram: null,
        onclose: null,
        closed: false,
        send(frame) {
          if (this.closed) return false;
          if (idx === 0) {
            const reply = fakeRelayReply(frame);
            if (reply) {
              if (frame[0] === 0x5a) answeredHello = true;
              if (frame[0] === 0x6a) answeredBind = true;
              setImmediate(() => {
                if (!this.closed) channel.ondatagram?.(reply);
              });
            }
          }
          return true;
        },
        close() {
          if (this.closed) return;
          this.closed = true;
          this.onclose?.();
        },
      };
      dials.push(now() - start);
      channels.push(channel);
      if (idx > 0) {
        setImmediate(() => channel.close());
      }
      return channel;
    };
    const host = new Host(new MemoryStorage(), { connect });
    const peer = new MeshPeer(await Peer.open(host, ['192.0.2.1:1'], undefined), host);
    try {
      await clock.flush();
      assert.equal(dials.length, 1, 'expected initial relay dial');
      assert.equal(answeredHello, true, 'expected initial Hello');
      assert.equal(answeredBind, true, 'expected initial Bind');

      // Close the transport during the first throttled jump, while the relay stays down.
      setTimeout(() => channels[0].close(), 1000);
      const dialsPerJump = [];
      for (let i = 0; i < 10; i++) {
        const before = dials.length;
        await clock.jump(60_000);
        dialsPerJump.push(dials.length - before);
      }

      const dialsDuringJumps = dials.slice();
      const returnedAt = now() - start;
      const countBeforeRun = dials.length;
      await clock.run(15_000);
      const firstDialAfterReturn = dials.length > countBeforeRun
        ? dials[countBeforeRun] - returnedAt
        : null;

      return { dialsDuringJumps, dialsPerJump, firstDialAfterReturn };
    } finally {
      await clock.until(peer.close());
    }
  }, { manual: true });

  for (const [i, count] of result.dialsPerJump.slice(1).entries()) {
    assert.ok(count <= 1, `jump ${i + 2} made ${count} dials (expected <= 1)`);
  }
  const gaps = result.dialsDuringJumps.slice(1).map((at, i) => at - result.dialsDuringJumps[i]);
  for (const [i, gap] of gaps.entries()) {
    assert.ok(gap >= 60_000, `gap ${i} between dials was ${gap} ms (expected >= 60000 ms)`);
  }
  assert.ok(
    result.firstDialAfterReturn !== null && result.firstDialAfterReturn <= 10_000,
    `expected first dial after unthrottling within 10000 ms, got ${result.firstDialAfterReturn} ms`,
  );
});

test('storage validates every peer record and ignores unrelated app keys', options, async (t) => {
  const relay = await startRelay(t);
  const { address } = await openNative(t, relay);
  const base = new MemoryStorage();
  const first = await openPeer(t, relay, { storage: base });
  await first.connect(address);
  await first.close();

  const cloneWith = (mutate) => {
    const copy = new MemoryStorage();
    for (const [k, v] of base.records) copy.records.set(k, new Uint8Array(v));
    mutate(copy.records);
    return copy;
  };

  // Unrelated application keys in the same storage are ignored.
  const withAppKeys = cloneWith((r) => {
    r.set('app_theme', new Uint8Array([1, 2, 3]));
    r.set('other/settings', new Uint8Array([4, 5]));
  });
  const reopened = await openPeer(t, relay, { storage: withAppKeys });
  assert.equal(reopened.id, first.id);
  await reopened.close();

  const contactKey = [...base.records.keys()].find((k) => k.endsWith('.contact'));
  assert.ok(contactKey);
  const hexId = contactKey.slice('peers/'.length, -'.contact'.length);
  const wrongHex = (hexId.startsWith('00') ? 'ff' : '00') + hexId.slice(2);

  const cases = [
    ['truncated contact', (r) => r.set(contactKey, new Uint8Array(10))],
    ['contact node_id mismatch', (r) => r.set(`peers/${wrongHex}.contact`, r.get(contactKey))],
    ['short seq', (r) => r.set(`peers/${hexId}.seq`, new Uint8Array(7))],
    ['long floor', (r) => r.set(`peers/${hexId}.floor`, new Uint8Array(9))],
    ['invalid UTF-8 name', (r) => r.set(`peers/${hexId}.name`, new Uint8Array([0xff, 0xfe]))],
    ['bad hex id', (r) => r.set('peers/not-valid-hex.contact', new Uint8Array(32))],
    ['non-Uint8Array value', (r) => r.set(contactKey, 'not-bytes')],
  ];
  for (const [label, mutate] of cases) {
    await assert.rejects(
      openPeer(t, relay, { storage: cloneWith(mutate) }),
      /invalid stored record/,
      label,
    );
  }
});

test('storage write failure aborts handshake and stale counter snapshots are rejected', options, async (t) => {
  const relay = await startRelay(t);

  // 1. A failed seq/floor counter write aborts the handshake in either role, and
  // re-enabling put() lets the same peer connect. The role follows node-ID order: the
  // lower ID initiates and writes `.seq`, the responder writes `.floor`. Sorting four
  // peers by ID gives a pair for each role without retries: the lowest initiates
  // towards the second lowest, the highest responds to the third. IDs are base64url,
  // whose text order is not byte order: compare them as hex.
  const idHex = (id) => Buffer.from(id, 'base64url').toString('hex');
  const peers = [];
  for (let i = 0; i < 4; i++) {
    const storage = new MemoryStorage();
    const realPut = storage.put.bind(storage);
    const writes = [];
    const state = { fail: false };
    storage.put = async (name, bytes) => {
      if (state.fail && /\.(seq|floor)$/.test(name)) {
        writes.push(name);
        throw new Error('disk full');
      }
      return realPut(name, bytes);
    };
    peers.push({ peer: await openPeer(t, relay, { storage }), storage, writes, state });
  }
  peers.sort((x, y) => (idHex(x.peer.id) < idHex(y.peer.id) ? -1 : 1));
  for (const [blocked, partner, role, suffix] of [
    [peers[0], peers[1], 'initiator', '.seq'],
    [peers[3], peers[2], 'responder', '.floor'],
  ]) {
    const counterKey = `peers/${idHex(partner.peer.id)}${suffix}`;
    const partnerAddress = await partner.peer.privateAddress();
    blocked.state.fail = true;
    await assert.rejects(blocked.peer.connect(partnerAddress, { timeoutMs: 2500 }), /timed out/, role);
    assert.ok(blocked.writes.length > 0, `${role}: expected the handshake to attempt a counter write`);
    assert.ok(
      blocked.writes.every((k) => k === counterKey),
      `${role}: expected only ${counterKey} writes, got ${[...new Set(blocked.writes)].join(', ')}`,
    );
    // Restore storage on the same peer: it must now pair cleanly, persist the counter,
    // and carry data on the new session.
    blocked.state.fail = false;
    assert.equal(await blocked.peer.connect(partnerAddress, { timeoutMs: 10_000 }), partner.peer.id, role);
    assert.ok(blocked.storage.records.has(counterKey), `${role}: expected ${counterKey} to persist after connect`);
    const received = new Promise((resolve) => {
      partner.peer.onmessage = (from, data) => resolve([from, data]);
    });
    await blocked.peer.send(partner.peer.id, pattern(256));
    assert.deepEqual(await received, [blocked.peer.id, pattern(256)], role);
    await blocked.peer.close();
    await partner.peer.close();
  }

  // 2. Restoring a rolled-back initiator storage snapshot is rejected by the
  // responder's persisted replay floor, while the live storage still connects
  // over the exact same relay. Pair and advance counters on `relay`, then move
  // the reopened responder to a fresh `verifyRelay` so both `stalePeer` and
  // `liveAfter` share one relay without exceeding the per-(ip, node_id) slot cap (2).
  const storageA = new MemoryStorage();
  const storageB = new MemoryStorage();
  const peerA = await openPeer(t, relay, { storage: storageA });
  const peerB = await openPeer(t, relay, { storage: storageB });
  assert.equal(await peerA.connect(await peerB.privateAddress()), peerB.id);

  // Determine which side initiated (holds a .seq record) vs responded (holds .floor).
  const aInitiated = [...storageA.records.keys()].some((k) => k.endsWith('.seq'));
  const initLive = aInitiated ? storageA : storageB;
  const respLive = aInitiated ? storageB : storageA;
  const respPeer = aInitiated ? peerB : peerA;
  const initPeer = aInitiated ? peerA : peerB;

  const stale = new MemoryStorage();
  for (const [k, v] of initLive.records) stale.records.set(k, new Uint8Array(v));

  // Reconnect 3 times on the same initiator so the responder's replay floor moves
  // well ahead of the snapshot (a stale peer cannot catch up on a single retry).
  for (let i = 0; i < 3; i++) {
    const respGone = new Promise((resolve) => { respPeer.ondisconnect = resolve; });
    await initPeer.disconnect(respPeer.id);
    await respGone;
    const respUp = new Promise((resolve) => { respPeer.onconnect = resolve; });
    assert.equal(await initPeer.connect(`ncmesh://${respPeer.id}`, { timeoutMs: 5000 }), respPeer.id);
    await respUp;
  }
  const initGone = new Promise((resolve) => { respPeer.ondisconnect = resolve; });
  await initPeer.close();
  await initGone;
  const respId = respPeer.id;
  await respPeer.close();

  const readCounter = (store, suffix) => Buffer.from(
    [...store.records].find(([k]) => k.endsWith(suffix))[1],
  ).readBigUInt64BE();
  const staleSeq = readCounter(stale, '.seq');
  const floorBeforeStale = readCounter(respLive, '.floor');
  assert.ok(
    floorBeforeStale >= staleSeq + 4n,
    `expected responder floor (${floorBeforeStale}) >= stale seq + 4 (${staleSeq + 4n})`,
  );

  // Reopen the responder on a fresh relay so stale rejection and positive control share it.
  const verifyRelay = await startRelay(t);
  const respVerify = await openPeer(t, verifyRelay, { storage: respLive });
  assert.equal(respVerify.id, respId);

  // Reopen the initiator from the rolled-back snapshot: the responder silently rejects it
  // and its replay floor must not move.
  const stalePeer = await openPeer(t, verifyRelay, { storage: stale });
  await assert.rejects(stalePeer.connect(`ncmesh://${respId}`, { timeoutMs: 2500 }), /timed out/);
  await stalePeer.close();
  assert.equal(readCounter(respLive, '.floor'), floorBeforeStale);

  // Positive control: the un-rolled-back storage still reconnects promptly to the same
  // responder over the exact same relay used for the stale-snapshot rejection above.
  const liveAfter = await openPeer(t, verifyRelay, { storage: initLive });
  assert.equal(await liveAfter.connect(`ncmesh://${respId}`, { timeoutMs: 5000 }), respId);
});

test('streams support concurrency, half-close, BYOB reads, BufferSource views, and abort', options, async (t) => {
  const relay = await startRelay(t);
  const { address } = await openNative(t, relay);
  const peer = await openPeer(t, relay);
  const id = await peer.connect(address);

  // 8 concurrent streams on the same echo port with distinct payloads.
  await Promise.all(Array.from({ length: 8 }, async (_, i) => {
    const data = pattern(12_000 + i * 777);
    await echo(peer, id, data);
  }));

  // Half-close + ReadableStream BYOB reader with small buffers.
  const byobStream = await peer.openStream(id, ECHO);
  const payload = pattern(32_000);
  const byobWriter = byobStream.writable.getWriter();
  byobWriter.write(payload);
  const writeDone = byobWriter.close();
  const byobReader = byobStream.readable.getReader({ mode: 'byob' });
  const got = [];
  for (;;) {
    const { value, done } = await byobReader.read(new Uint8Array(1024));
    if (done) break;
    got.push(new Uint8Array(value));
  }
  await writeDone;
  assert.ok(Buffer.from(payload).equals(Buffer.concat(got)), 'BYOB read changed bytes');

  // BufferSource view types: non-zero byteOffset subarray, ArrayBuffer, DataView, Int16Array, empty.
  const viewsStream = await peer.openStream(id, ECHO);
  const backing = Uint8Array.from([99, 1, 2, 3, 4, 5, 6, 7, 8, 99]);
  const sub = backing.subarray(1, 5); // [1, 2, 3, 4]
  const rawBuf = Uint8Array.from([5, 6]).buffer;
  const view = new DataView(backing.buffer, 7, 2); // [7, 8]
  const i16 = new Int16Array([0x0a09]);
  const expected = Buffer.concat([
    Buffer.from(sub), Buffer.from(rawBuf), Buffer.from([7, 8]),
    Buffer.from(i16.buffer, i16.byteOffset, i16.byteLength),
  ]);
  const vw = viewsStream.writable.getWriter();
  vw.write(new Uint8Array(0));
  vw.write(sub);
  vw.write(rawBuf);
  vw.write(view);
  vw.write(i16);
  const [viewsGot] = await Promise.all([readAll(viewsStream.readable), vw.close()]);
  assert.ok(expected.equals(viewsGot), 'BufferSource views changed bytes');

  // writer.abort() closes the stream cleanly and rejects pending reads.
  const abortStream = await peer.openStream(id, ECHO);
  const readPromise = assert.rejects(readAll(abortStream.readable), /closed/);
  await abortStream.writable.getWriter().abort(new Error('stop'));
  await readPromise;
});

test('peer API validates inputs, isolates handler errors, and handles disconnect, timeouts, and close races', options, async (t) => {
  const relay = await startRelay(t);
  const [a, b] = [
    await openPeer(t, relay, { name: 'browser-alpha' }),
    await openPeer(t, relay, { name: 'browser-beta' }),
  ];

  // Peer name appears in privateAddress().
  const bAddr = await b.privateAddress();
  assert.match(bAddr, /browser-beta/);

  // Invalid port validation.
  for (const badPort of [0, -1, 65536, 1.5, Number.NaN]) {
    await assert.rejects(() => a.listen(badPort), RangeError);
    await assert.rejects(() => a.openStream(b.id, badPort), RangeError);
  }

  // Duplicate listen rejects; async iterator exits cleanly on listener.close().
  const listener = await b.listen(77);
  await assert.rejects(b.listen(77));
  const iterDone = (async () => {
    const items = [];
    for await (const s of listener) items.push(s);
    return items;
  })();
  listener.close();
  assert.deepEqual(await iterDone, []);

  // Bare peer ID without prior pairing rejects cleanly without breaking the peer.
  const unreachable = `ncmesh://${Buffer.alloc(48, 0xaa).toString('base64url')}`;
  await assert.rejects(
    a.connect(unreachable, { timeoutMs: 400 }),
    /first pairing requires a private address/,
  );

  // Handler error isolation: throwing inside onmessage must not kill #dispatch().
  const reported = [];
  const prevReportError = globalThis.reportError;
  globalThis.reportError = (err) => reported.push(err);
  t.after(() => {
    if (prevReportError === undefined) delete globalThis.reportError;
    else globalThis.reportError = prevReportError;
  });
  const messages = [];
  let secondArrived;
  const bothDone = new Promise((resolve) => { secondArrived = resolve; });
  b.onmessage = (_from, data) => {
    messages.push(data.length);
    if (messages.length === 1) throw new Error('boom in handler');
    secondArrived();
  };

  assert.equal(await a.connect(bAddr), b.id);
  // 0-byte message rejected; 1-byte succeeds.
  await assert.rejects(a.send(b.id, new Uint8Array(0)));
  await a.send(b.id, new Uint8Array([42]));
  await a.send(b.id, new Uint8Array([1, 2, 3]));
  await bothDone;
  assert.deepEqual(messages, [1, 3]);
  assert.equal(reported.length, 1);
  assert.match(reported[0].message, /boom in handler/);

  // openStream to unlistened port rejects cleanly.
  await assert.rejects(a.openStream(b.id, 9999, { timeoutMs: 3000 }));

  // Explicit disconnect notifies remote and allows clean reconnect by ID.
  const disconnected = new Promise((resolve) => { b.ondisconnect = resolve; });
  await a.disconnect(b.id);
  assert.equal(await disconnected, a.id);
  assert.equal(await a.connect(`ncmesh://${b.id}`), b.id);

  // Double close() is idempotent and returns the same promise.
  const c1 = a.close();
  const c2 = a.close();
  assert.equal(c1, c2);
  await c1;

  // Closing a peer while openRelay() is still pending closes the late-resolving channel.
  let resolveLate;
  let lateClosed = false;
  const lateHost = new Host(new MemoryStorage(), {
    connect: () => new Promise((resolve) => { resolveLate = resolve; }),
  });
  const pendingPeer = new MeshPeer(await Peer.open(lateHost, ['192.0.2.1:1'], undefined), lateHost);
  const closeDone = pendingPeer.close();
  resolveLate({
    ondatagram: null,
    onclose: null,
    send: () => true,
    close() { lateClosed = true; },
  });
  await closeDone;
  assert.equal(lateClosed, true);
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

test('opening two browser peers on the same storage fails fast with DuplicateIdentityError', async () => {
  const { MeshPeer, DuplicateIdentityError } = await import(new URL('peer.mjs', BUILT));
  const records = new Map();
  const storage = {
    async load() { return [...records]; },
    async put(name, bytes) { records.set(name, bytes); },
  };
  const relays = ['webrtc://127.0.0.1:47621'];
  const first = await MeshPeer.open({ relays, storage });
  try {
    await assert.rejects(
      () => MeshPeer.open({ relays, storage }),
      (err) => err instanceof DuplicateIdentityError,
    );
  } finally {
    await first.close();
  }
  // Once closed, the storage lock is released and reopening succeeds with the same ID.
  const reopened = await MeshPeer.open({ relays, storage });
  try {
    assert.equal(reopened.id, first.id);
  } finally {
    await reopened.close();
  }
});
