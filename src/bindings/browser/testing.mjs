// Start relays, native peers and browsers for the tests. Set MESH_BROWSER to
// pick a Firefox or Chrome binary. Without a browser those tests are skipped,
// unless MESH_BROWSER_REQUIRED is set.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { accessSync, constants, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { networkInterfaces, tmpdir } from 'node:os';
import { delimiter, extname, join } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('../../../', import.meta.url));
const RELAY = process.env.NCMESH_RELAY ?? join(ROOT, 'target/debug/mesh-relay');
const TYPES = { '.mjs': 'text/javascript', '.js': 'text/javascript', '.wasm': 'application/wasm' };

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

const browser = findBrowser();
const firefox = /firefox/i.test(browser ?? '');
export const skip = browser || process.env.MESH_BROWSER_REQUIRED ? false : 'no browser found';

export function tempDir(t) {
  const dir = mkdtempSync(join(tmpdir(), 'ncmesh-browser-'));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 }));
  return dir;
}

/** A relay on UDP and WebRTC: `{ udp: 'ip:port', webrtc: 'webrtc://…' }`. */
export async function startRelay(t, extraArgs = []) {
  // Firefox will not pair its network address with a loopback relay.
  const host = (firefox && Object.values(networkInterfaces()).flat()
    .find((a) => a.family === 'IPv4' && !a.internal)?.address) || '127.0.0.1';
  const child = spawn(RELAY, [
    '--listen', '127.0.0.1:0', '--webrtc-listen', `${host}:0`, '--stats-interval-secs', '0',
    ...extraArgs,
  ], { stdio: ['ignore', 'ignore', 'pipe'], env: { ...process.env, RUST_LOG: 'info' } });
  t.after(() => child.kill('SIGKILL'));
  let udp;
  let webrtc;
  let tcp;
  const wantTcp = extraArgs.includes('--tcp-listen');
  for await (const line of createInterface({ input: child.stderr })) {
    udp ??= /listening on UDP (\S+)/.exec(line)?.[1];
    webrtc ??= /webrtc:\/\/\S+/.exec(line)?.[0];
    tcp ??= /listening on TCP (\S+)/.exec(line)?.[1];
    if (udp && webrtc && (!wantTcp || tcp)) break;
  }
  assert.ok(udp && webrtc && (!wantTcp || tcp), 'the relay printed no addresses');
  child.stderr.resume();
  return { process: child, udp, webrtc, tcp };
}

/**
 * Open a page in a new browser and return what it posts to /result. The page
 * can load every file in the `files` directory and post to /act, which calls `onAct` with the body.
 */
export async function runPage(t, { page, files, query, onAct }) {
  assert.ok(browser, 'no browser found');
  let finish;
  const result = new Promise((resolve) => { finish = resolve; });
  const server = createServer((req, res) => {
    if (req.method === 'POST') {
      let body = '';
      req.on('data', (d) => { body += d; });
      req.on('end', async () => {
        if (req.url === '/act') await onAct(body);
        if (req.url === '/result') finish(JSON.parse(body));
        res.end();
      });
      return;
    }
    const name = /^\/([\w.-]+)$/.exec(req.url)?.[1];
    const type = TYPES[extname(name ?? '')];
    res.setHeader('content-type', type ?? 'text/html');
    res.end(type ? readFileSync(new URL(name, files)) : page);
  }).listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => { server.closeAllConnections(); server.close(); });

  const profile = tempDir(t);
  const url = `http://127.0.0.1:${server.address().port}/?${new URLSearchParams(query)}`;
  if (firefox) {
    writeFileSync(join(profile, 'user.js'), [
      'user_pref("browser.shell.checkDefaultBrowser", false);',
      'user_pref("datareporting.policy.dataSubmissionEnabled", false);',
    ].join('\n'));
  }
  const args = firefox
    ? ['--headless', '--no-remote', '--profile', profile, url]
    : ['--headless=new', '--disable-gpu', '--no-first-run', `--user-data-dir=${profile}`, url];
  const child = spawn(browser, args, { stdio: 'ignore', detached: true });
  t.after(async () => {
    const exited = once(child, 'exit');
    try {
      process.kill(-child.pid, 'SIGKILL');
      await exited;
    } catch {}
  });
  return result;
}
