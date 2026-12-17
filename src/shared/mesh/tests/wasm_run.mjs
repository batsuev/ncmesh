// Run test_mesh.c compiled to WebAssembly: node wasm_run.mjs test_mesh.wasm
import { readFile } from 'node:fs/promises';

let memory;
const view = (at, len) => new Uint8Array(memory.buffer, at, len);
const { instance } = await WebAssembly.instantiate(await readFile(process.argv[2]), {
  env: {
    mesh_wasm_random(at, len) {
      for (let i = 0; i < len; i += 65536) {
        crypto.getRandomValues(view(at + i, Math.min(65536, len - i)));
      }
      return 1;
    },
    mesh_test_write: (at, len) => process.stdout.write(Buffer.from(view(at, len))),
    mesh_test_exit: (code) => process.exit(code),
  },
});
memory = instance.exports.memory;
process.exit(instance.exports.main());
