#!/usr/bin/env node
// Zero-dependency builder for the multi-file PWA web app in target/voice-app/.
// Emits standard .js / .css / .html / .json / .svg / .wasm files (rewriting .mjs
// imports to .js) so any default nginx/CDN/S3 static host with `nosniff` serves
// every ES module and raw WASM binary with the right MIME type.
//
// Usage:
//   make voice-app
//   node examples/browser-voice/build-webapp.mjs [--out target/voice-app]

import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const VOICE_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(VOICE_DIR, '..', '..');
const DEFAULT_BUNDLE_DIR = path.join(REPO_ROOT, 'target', 'browser');
const DEFAULT_OUT_DIR = path.join(REPO_ROOT, 'target', 'voice-app');

function rewriteMjsToJs(source) {
  return source.replace(/(from\s+['"][^'"]+)\.mjs(['"])/g, '$1.js$2');
}

export async function buildWebApp({
  voiceDir = VOICE_DIR,
  bundleDir = DEFAULT_BUNDLE_DIR,
  outDir = DEFAULT_OUT_DIR,
} = {}) {
  const meshOutDir = path.join(outDir, 'mesh');
  await fs.rm(outDir, { recursive: true, force: true });
  await fs.mkdir(meshOutDir, { recursive: true });

  // Static verbatim assets
  const verbatimVoice = ['styles.css', 'worklet.js', 'manifest.json', 'icon.svg'];
  await Promise.all(
    verbatimVoice.map((file) =>
      fs.copyFile(path.join(voiceDir, file), path.join(outDir, file)),
    ),
  );

  // index.html referencing ./app.js
  const indexHtml = (await fs.readFile(path.join(voiceDir, 'index.html'), 'utf8')).replace(
    'src="./app.mjs"',
    'src="./app.js"',
  );
  await fs.writeFile(path.join(outDir, 'index.html'), indexHtml, 'utf8');

  // Voice ES modules (.mjs -> .js)
  const voiceModules = ['settings.mjs', 'protocol.mjs', 'call.mjs', 'rendezvous.mjs', 'room.mjs', 'audio.mjs', 'app.mjs'];
  await Promise.all(
    voiceModules.map(async (file) => {
      const src = await fs.readFile(path.join(voiceDir, file), 'utf8');
      const outName = file.replace(/\.mjs$/, '.js');
      await fs.writeFile(path.join(outDir, outName), rewriteMjsToJs(src), 'utf8');
    }),
  );

  // Mesh browser bundle (.mjs -> .js, raw .wasm binary)
  await fs.copyFile(path.join(bundleDir, 'ncmesh.js'), path.join(meshOutDir, 'ncmesh.js'));
  await fs.copyFile(path.join(bundleDir, 'ncmesh_bg.wasm'), path.join(meshOutDir, 'ncmesh_bg.wasm'));

  const meshModules = ['ws-relay.mjs', 'webrtc-relay.mjs', 'peer.mjs'];
  await Promise.all(
    meshModules.map(async (file) => {
      const src = await fs.readFile(path.join(bundleDir, file), 'utf8');
      const outName = file.replace(/\.mjs$/, '.js');
      await fs.writeFile(path.join(meshOutDir, outName), rewriteMjsToJs(src), 'utf8');
    }),
  );

  const files = [
    'index.html',
    'styles.css',
    'manifest.json',
    'icon.svg',
    'worklet.js',
    'settings.js',
    'protocol.js',
    'call.js',
    'rendezvous.js',
    'room.js',
    'audio.js',
    'app.js',
    'mesh/ncmesh.js',
    'mesh/ncmesh_bg.wasm',
    'mesh/ws-relay.js',
    'mesh/webrtc-relay.js',
    'mesh/peer.js',
  ];

  return { outDir, files };
}

function parseCliArgs(argv) {
  let outDir = DEFAULT_OUT_DIR;
  let bundleDir = DEFAULT_BUNDLE_DIR;
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--out' && argv[i + 1]) {
      outDir = path.resolve(argv[++i]);
    } else if (argv[i] === '--bundle-dir' && argv[i + 1]) {
      bundleDir = path.resolve(argv[++i]);
    }
  }
  return { outDir, bundleDir };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const { outDir, bundleDir } = parseCliArgs(process.argv.slice(2));
  const result = await buildWebApp({ bundleDir, outDir });
  console.log(`Built multi-file PWA web app: ${result.outDir} (${result.files.length} files)`);
}
