#!/usr/bin/env node
// Zero-dependency bundler that packs the entire ncmesh browser voice app
// (HTML + CSS + ES modules + AudioWorklet + @normacore/mesh-browser + WASM)
// into a single standalone .html file.
//
// Usage:
//   make voice
//   node examples/browser-voice/build-single.mjs [--out target/voice/ncmesh-voice.html]

import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const VOICE_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(VOICE_DIR, '..', '..');
const DEFAULT_BUNDLE_DIR = path.join(REPO_ROOT, 'target', 'browser');
const DEFAULT_OUT_FILE = path.join(REPO_ROOT, 'target', 'voice', 'ncmesh-voice.html');

function toDataModuleUrl(jsSource) {
  return `data:text/javascript;base64,${Buffer.from(jsSource, 'utf8').toString('base64')}`;
}

function escapeInlineScript(text) {
  return text.replace(/<\/script/gi, '<\\/script');
}

function rewriteImports(source, specMap) {
  return source.replace(
    /(from\s+)(['"])([^'"]+)\2/g,
    (match, prefix, quote, spec) => (specMap[spec] ? `${prefix}${quote}${specMap[spec]}${quote}` : match),
  );
}

export async function buildSingleHtml({
  voiceDir = VOICE_DIR,
  bundleDir = DEFAULT_BUNDLE_DIR,
  outFile = null,
} = {}) {
  const [
    indexHtml,
    stylesCss,
    iconSvg,
    settingsJs,
    protocolJs,
    callJs,
    rendezvousJs,
    roomJs,
    audioJs,
    workletJs,
    appJs,
    ncmeshJs,
    wsRelayJs,
    webrtcRelayJs,
    peerJs,
    wasmBytes,
  ] = await Promise.all([
    fs.readFile(path.join(voiceDir, 'index.html'), 'utf8'),
    fs.readFile(path.join(voiceDir, 'styles.css'), 'utf8'),
    fs.readFile(path.join(voiceDir, 'icon.svg'), 'utf8'),
    fs.readFile(path.join(voiceDir, 'settings.mjs'), 'utf8'),
    fs.readFile(path.join(voiceDir, 'protocol.mjs'), 'utf8'),
    fs.readFile(path.join(voiceDir, 'call.mjs'), 'utf8'),
    fs.readFile(path.join(voiceDir, 'rendezvous.mjs'), 'utf8'),
    fs.readFile(path.join(voiceDir, 'room.mjs'), 'utf8'),
    fs.readFile(path.join(voiceDir, 'audio.mjs'), 'utf8'),
    fs.readFile(path.join(voiceDir, 'worklet.js'), 'utf8'),
    fs.readFile(path.join(voiceDir, 'app.mjs'), 'utf8'),
    fs.readFile(path.join(bundleDir, 'ncmesh.js'), 'utf8'),
    fs.readFile(path.join(bundleDir, 'ws-relay.mjs'), 'utf8'),
    fs.readFile(path.join(bundleDir, 'webrtc-relay.mjs'), 'utf8'),
    fs.readFile(path.join(bundleDir, 'peer.mjs'), 'utf8'),
    fs.readFile(path.join(bundleDir, 'ncmesh_bg.wasm')),
  ]);

  const meshRewrites = {
    './ncmesh.js': '@mesh/ncmesh.js',
    './ws-relay.mjs': '@mesh/ws-relay.mjs',
    './webrtc-relay.mjs': '@mesh/webrtc-relay.mjs',
  };

  const voiceRewrites = {
    './mesh/peer.mjs': '@mesh/peer.mjs',
    './mesh/ws-relay.mjs': '@mesh/ws-relay.mjs',
    './mesh/webrtc-relay.mjs': '@mesh/webrtc-relay.mjs',
    './settings.mjs': '@voice/settings.mjs',
    './protocol.mjs': '@voice/protocol.mjs',
    './call.mjs': '@voice/call.mjs',
    './rendezvous.mjs': '@voice/rendezvous.mjs',
    './room.mjs': '@voice/room.mjs',
    './audio.mjs': '@voice/audio.mjs',
  };

  const importMap = {
    imports: {
      '@mesh/ncmesh.js': toDataModuleUrl(ncmeshJs),
      '@mesh/ws-relay.mjs': toDataModuleUrl(wsRelayJs),
      '@mesh/webrtc-relay.mjs': toDataModuleUrl(webrtcRelayJs),
      '@mesh/peer.mjs': toDataModuleUrl(rewriteImports(peerJs, meshRewrites)),
      '@voice/settings.mjs': toDataModuleUrl(settingsJs),
      '@voice/protocol.mjs': toDataModuleUrl(protocolJs),
      '@voice/call.mjs': toDataModuleUrl(rewriteImports(callJs, voiceRewrites)),
      '@voice/rendezvous.mjs': toDataModuleUrl(rewriteImports(rendezvousJs, voiceRewrites)),
      '@voice/room.mjs': toDataModuleUrl(rewriteImports(roomJs, voiceRewrites)),
      '@voice/audio.mjs': toDataModuleUrl(rewriteImports(audioJs, voiceRewrites)),
      '@voice/app.mjs': toDataModuleUrl(rewriteImports(appJs, voiceRewrites)),
    },
  };

  const wasmB64 = wasmBytes.toString('base64');
  const embeddedGlobals = [
    `globalThis.__NCMESH_VOICE_WORKLET__ = ${escapeInlineScript(JSON.stringify(workletJs))};`,
    `globalThis.__NCMESH_WASM_B64__ = ${JSON.stringify(wasmB64)};`,
  ].join('\n');

  const iconDataUrl = `data:image/svg+xml;base64,${Buffer.from(iconSvg, 'utf8').toString('base64')}`;
  let html = indexHtml;
  html = html.replace('  <link rel="manifest" href="./manifest.json" />\n', '');
  html = html.replace(
    '<link rel="icon" type="image/svg+xml" href="./icon.svg" />',
    `<link rel="icon" type="image/svg+xml" href="${iconDataUrl}" />`,
  );
  html = html.replace(
    '<link rel="stylesheet" href="./styles.css" />',
    `<style>\n${stylesCss}\n</style>`,
  );
  html = html.replace(
    '<script type="module" src="./app.mjs"></script>',
    [
      `<script>\n${embeddedGlobals}\n</script>`,
      `<script type="importmap">\n${JSON.stringify(importMap, null, 2)}\n</script>`,
      `<script type="module">import '@voice/app.mjs';</script>`,
    ].join('\n  '),
  );

  if (outFile) {
    await fs.mkdir(path.dirname(outFile), { recursive: true });
    await fs.writeFile(outFile, html, 'utf8');
  }

  return {
    html,
    byteLength: Buffer.byteLength(html, 'utf8'),
    wasmByteLength: wasmBytes.length,
  };
}

function parseCliArgs(argv) {
  let outFile = DEFAULT_OUT_FILE;
  let bundleDir = DEFAULT_BUNDLE_DIR;
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--out' && argv[i + 1]) {
      outFile = path.resolve(argv[++i]);
    } else if (argv[i] === '--bundle-dir' && argv[i + 1]) {
      bundleDir = path.resolve(argv[++i]);
    }
  }
  return { outFile, bundleDir };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const { outFile, bundleDir } = parseCliArgs(process.argv.slice(2));
  const result = await buildSingleHtml({ bundleDir, outFile });
  console.log(
    `Built single-file HTML: ${outFile} (${(result.byteLength / 1024).toFixed(1)} KB, embedded WASM ${(result.wasmByteLength / 1024).toFixed(1)} KB)`,
  );
}
