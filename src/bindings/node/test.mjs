import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import {
  MeshClient,
  connectTunnel,
  deriveAddressFromPublicKey,
  deriveAddressFromSeedDir,
  parseAddress,
  startLocalRelay,
} from './index.mjs';

function sendAndReceiveExact(hostPort, payload) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let received = 0;
    const sock = connectTunnel(hostPort);
    sock.once('connect', () => {
      sock.write(payload.subarray(0, 8));
      sock.write(payload.subarray(8));
    });
    sock.on('data', (chunk) => {
      chunks.push(chunk);
      received += chunk.length;
      if (received >= payload.length) {
        sock.end();
      }
    });
    sock.on('end', () => {
      resolve(Buffer.concat(chunks));
    });
    sock.on('error', reject);
  });
}

test('tunnel sockets accept only bound loopback addresses', () => {
  for (const address of [null, 'example.org:443', '127.0.0.1:0', '127.0.0.1:65536', '127.0.0.1:80/path']) {
    assert.throws(() => connectTunnel(address), /local Mesh tunnel/);
  }
});

test('deterministic address derivation from seed & public key, and invite hygiene', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mesh-napi-seed-'));
  try {
    const derived1 = deriveAddressFromSeedDir({
      stateDir: path.join(tmpDir, 'mesh'),
      seedDir: tmpDir,
      name: 'dogzilla',
      relays: ['127.0.0.1:47610'],
      tcpRelays: ['127.0.0.1:4443'],
    });
    assert.equal(derived1.nodeId.length, 64);
    assert.ok(derived1.uri.startsWith(`ncmesh://${derived1.nodeId}`));
    assert.equal(derived1.label, `dogzilla#${derived1.shortPrefix}`);
    assert.equal(derived1.hasInvite, false);
    assert.ok(derived1.overlayIpv6.startsWith('fd00:'));

    const derivedFromPk = deriveAddressFromPublicKey({
      publicKeyB64Url: derived1.publicKeyB64Url,
      name: 'dogzilla',
      relays: ['127.0.0.1:47610'],
      tcpRelays: ['127.0.0.1:4443'],
    });
    assert.equal(derivedFromPk.nodeId, derived1.nodeId);
    assert.equal(derivedFromPk.uri, derived1.uri);

    const parsed = parseAddress(derived1.uri);
    assert.equal(parsed.nodeId, derived1.nodeId);
    const named = parseAddress(`ncmesh://${derived1.nodeId}@udp.example:88?tcp=tcp.example:89&direct=peer.example:90`);
    assert.deepEqual(named.relays, ['udp.example:88']);
    assert.deepEqual(named.tcpRelays, ['tcp.example:89']);
    assert.deepEqual(named.directAddrs, ['peer.example:90']);
    assert.deepEqual(parsed.relays, ['127.0.0.1:47610']);
    assert.deepEqual(parsed.tcpRelays, ['127.0.0.1:4443']);

    // Malformed query with secret invite must redact query parameters in thrown error!
    const secretToken = 'SUPER_SECRET_PAIRING_TOKEN_VALUE_1234567890';
    assert.throws(
      () => parseAddress(`ncmesh://${derived1.nodeId}?invite=${secretToken}&relay=not_an_ip`),
      (err) => {
        assert.ok(!String(err.message).includes(secretToken), `leaked token in ${err.message}`);
        assert.ok(String(err.message).includes('?<redacted>'));
        return true;
      },
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('end-to-end relayed MeshClient tunnel streams 1 MiB over PORT_WEB and PORT_NORMFS', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mesh-napi-e2e-'));
  const relay = await startLocalRelay('127.0.0.1:0');
  let station = null;
  let cockpit = null;
  try {
    station = await MeshClient.start({
      stateDir: path.join(tmpDir, 'station-mesh'),
      seedDir: path.join(tmpDir, 'station-seed'),
      name: 'rover-beta',
      listen: '127.0.0.1:0',
      relays: [relay.listenAddr.replace('127.0.0.1:', 'localhost:')],
      autoUpgradeDirect: false,
    });
    await station.startEchoListener(1); // PORT_NORMFS
    await station.startEchoListener(2); // PORT_WEB

    const invite = await station.createInvite({
      ttlSecs: 120,
      singleUse: true,
      includeRelays: true,
    });
    assert.equal(invite.hasInvite, true);
    const privateShare = invite.uri.slice('ncmesh://'.length).split(/[@?#]/)[0];
    assert.equal(privateShare.length, 4196);
    assert.equal(parseAddress(invite.uri).nodeId, station.nodeId);
    assert.equal(parseAddress(invite.cleanUri).hasInvite, false);
    assert.ok(!invite.cleanUri.includes(privateShare));
    assert.deepEqual(invite.relays, [relay.listenAddr.replace('127.0.0.1:', 'localhost:')]);
    assert.throws(() => parseAddress(`ncmesh://${privateShare}?relay=bad`), (err) => !String(err).includes(privateShare));
    // Use the advertised DNS relay without forwarding any LAN candidates.
    const relayOnlyUri = `ncmesh://${privateShare}?relay=${invite.relays[0]}#rover-beta`;

    cockpit = await MeshClient.start({
      stateDir: path.join(tmpDir, 'cockpit-mesh'),
      name: 'cockpit-ui',
      listen: '127.0.0.1:0',
      autoUpgradeDirect: false,
    });

    const tunnel = await cockpit.openStationTunnel(relayOnlyUri, {
      openNormfs: true,
      waitConnected: true,
      connectTimeoutMs: 10_000,
    });
    assert.equal(tunnel.nodeId, station.nodeId);
    assert.equal(tunnel.label, `rover-beta#${station.info.shortPrefix}`);
    assert.equal(parseAddress(tunnel.cleanUri).hasInvite, false);
    assert.ok(tunnel.wsUrl.startsWith('ws://127.0.0.1:'));
    assert.ok(tunnel.wsUrl.endsWith('/api'));
    assert.ok(tunnel.normfsListenAddr !== null);

    // Idempotent second call reuses the same loopback listener.
    const tunnelAgain = await cockpit.openStationTunnel(tunnel.cleanUri, { openNormfs: true });
    assert.equal(tunnelAgain.webListenAddr, tunnel.webListenAddr);
    assert.equal(tunnelAgain.tunnelId, tunnel.tunnelId);

    // The initiator can open its tunnel after M4, before READY_ACK
    // brings back the first inbound relay report.
    const deadline = Date.now() + 3000;
    let statuses = await cockpit.peerStatuses();
    while (!statuses[0]?.relayHops.length && Date.now() < deadline) {
      await new Promise(resolve => setTimeout(resolve, 10));
      statuses = await cockpit.peerStatuses();
    }
    assert.equal(statuses.length, 1);
    assert.equal(statuses[0].connected, true);
    assert.equal(statuses[0].relayHops.length, 1);
    assert.match(statuses[0].relayHops[0].id, /^[0-9a-f]{16}$/);
    assert.equal(statuses[0].relayHops[0].incoming, "udp");
    assert.ok(statuses[0].transport.startsWith('relay-udp:'), `got ${statuses[0].transport}`);

    // Stream 1 MiB over PORT_WEB loopback proxy and 256 KiB over PORT_NORMFS concurrently!
    const payloadWeb = crypto.randomBytes(1024 * 1024);
    const payloadNormfs = crypto.randomBytes(256 * 1024);
    const [echoWeb, echoNormfs] = await Promise.all([
      sendAndReceiveExact(tunnel.webListenAddr, payloadWeb),
      sendAndReceiveExact(tunnel.normfsListenAddr, payloadNormfs),
    ]);

    assert.equal(echoWeb.length, payloadWeb.length);
    assert.ok(echoWeb.equals(payloadWeb));
    assert.equal(echoNormfs.length, payloadNormfs.length);
    assert.ok(echoNormfs.equals(payloadNormfs));

    const closed = await cockpit.closeTunnel(station.nodeId);
    assert.equal(closed.closed, true);
  } finally {
    if (cockpit) await cockpit.close();
    if (station) await station.close();
    await relay.stop();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('stopping a local relay releases its UDP port before resolving', async () => {
  const relay = await startLocalRelay('127.0.0.1:0');
  assert.deepEqual(await relay.stop(), { stopped: true });
  const replacement = await startLocalRelay(relay.listenAddr);
  try {
    assert.deepEqual(await relay.stop(), { stopped: false });
    assert.equal(replacement.listenAddr, relay.listenAddr);
  } finally {
    await replacement.stop();
  }
});
