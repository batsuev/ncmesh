#!/usr/bin/env node
// Zero-dependency static dev server for ncmesh browser voice rooms.
// Serves:
//   /                  -> examples/browser-voice/
//   /mesh/*            -> target/browser/*  (built via `make browser`)
//   /api/resolve/:host -> JSON { ips: [...] } helper for optional webrtc:// relays

import dns from 'node:dns/promises';
import fs from 'node:fs/promises';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const VOICE_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(VOICE_DIR, '..', '..');
const BROWSER_BUNDLE_DIR = path.join(REPO_ROOT, 'target', 'browser');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.wasm': 'application/wasm',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

const HOSTNAME_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/;

function safeJoin(rootDir, relPath) {
  const normalized = path.posix.normalize('/' + relPath);
  if (normalized.includes('\0') || normalized.startsWith('/..')) return null;
  const full = path.resolve(rootDir, '.' + normalized);
  if (full !== rootDir && !full.startsWith(rootDir + path.sep)) return null;
  return full;
}

export function createVoiceServer({
  voiceDir = VOICE_DIR,
  bundleDir = BROWSER_BUNDLE_DIR,
  resolver = (host) => dns.lookup(host, { all: true }),
} = {}) {
  return http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? '/', 'http://localhost');
      const pathname = decodeURIComponent(url.pathname);

      // Security headers for AudioWorklet + WASM + clean referrer isolation.
      res.setHeader('Referrer-Policy', 'no-referrer');
      res.setHeader('X-Content-Type-Options', 'nosniff');

      if (pathname.startsWith('/api/resolve/')) {
        const host = pathname.slice('/api/resolve/'.length).trim();
        if (!host || host.length > 253 || !HOSTNAME_RE.test(host)) {
          res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify({ error: 'invalid hostname' }));
          return;
        }
        try {
          const records = await resolver(host);
          const ips = [...new Set(records.map((r) => r.address).filter(Boolean))];
          res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify({ host, ips }));
        } catch {
          res.writeHead(502, { 'Content-Type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify({ error: 'resolution failed' }));
        }
        return;
      }

      let targetPath;
      if (pathname.startsWith('/mesh/')) {
        targetPath = safeJoin(bundleDir, pathname.slice('/mesh/'.length));
      } else {
        const rel = pathname === '/' ? '/index.html' : pathname;
        targetPath = safeJoin(voiceDir, rel);
      }

      if (!targetPath) {
        res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('Forbidden');
        return;
      }

      const stat = await fs.stat(targetPath).catch(() => null);
      if (!stat || !stat.isFile()) {
        res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end(
          pathname.startsWith('/mesh/')
            ? 'Missing target/browser bundle. Run `make browser` from repo root first.'
            : 'Not Found',
        );
        return;
      }

      const ext = path.extname(targetPath).toLowerCase();
      res.writeHead(200, {
        'Content-Type': MIME_TYPES[ext] ?? 'application/octet-stream',
        'Cache-Control': 'no-cache',
      });
      res.end(await fs.readFile(targetPath));
    } catch {
      res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Bad Request');
    }
  });
}

function parseCliArgs(argv) {
  let port = 8080;
  let host = '127.0.0.1';
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--port' && argv[i + 1]) {
      port = Number(argv[++i]);
    } else if (argv[i] === '--host' && argv[i + 1]) {
      host = argv[++i];
    }
  }
  return { port, host };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const { port, host } = parseCliArgs(process.argv.slice(2));
  const server = createVoiceServer();
  server.listen(port, host, () => {
    console.log(`ncmesh Voice UI listening at http://${host}:${port}/`);
    console.log(`Serving @normacore/mesh-browser bundle from ${BROWSER_BUNDLE_DIR}`);
  });
}
