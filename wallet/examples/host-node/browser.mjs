import { scenario } from './scenario.mjs';
import { assert } from './host.mjs';
import { pollOneoff } from './poll.mjs';

let instance;
let polls = 0;
const memory = () => new DataView(instance.exports.memory.buffer);
const sizes = (a, b) => { memory().setUint32(a, 0, true); memory().setUint32(b, 0, true); return 0; };
const wasi = {
  args_sizes_get: sizes, args_get: () => 0,
  environ_sizes_get: sizes, environ_get: () => 0,
  clock_time_get: (id, _precision, out) => {
    if (id !== 0 && id !== 1) return 28;
    memory().setBigUint64(out, id === 0 ? BigInt(Date.now()) * 1000000n : BigInt(Math.floor(performance.now() * 1000000)), true);
    return 0;
  },
  random_get: (ptr, size) => {
    for (let offset = 0; offset < size; offset += 65536) crypto.getRandomValues(new Uint8Array(instance.exports.memory.buffer, ptr + offset, Math.min(size - offset, 65536)));
    return 0;
  },
  sched_yield: () => 0,
  // EBADF terminates Go's preopened-directory enumeration.
  fd_prestat_get: () => 8,
  proc_exit: code => { throw new Error(`WASI exit ${code}`); },
  poll_oneoff: new WebAssembly.Suspending((input, output, count, outCount) => {
    polls++;
    return pollOneoff(instance.exports.memory, { input, output, count, outCount });
  }),
  fd_write: (_fd, ptr, count, out) => {
    let size = 0;
    for (let i = 0; i < count; i++) {
      const start = memory().getUint32(ptr + i * 8, true), length = memory().getUint32(ptr + i * 8 + 4, true);
      console.log(new TextDecoder().decode(new Uint8Array(instance.exports.memory.buffer, start, length)));
      size += length;
    }
    memory().setUint32(out, size, true);
    return 0;
  },
};
const ERRNO_NOSYS = 52;
for (const name of ['fd_close', 'fd_read', 'fd_readdir', 'fd_filestat_get', 'fd_fdstat_get', 'fd_fdstat_set_flags', 'fd_prestat_dir_name', 'path_filestat_get', 'path_readlink', 'path_open']) wasi[name] = () => ERRNO_NOSYS;
try {
  const response = await fetch('/wallet.wasm');
  if (!response.ok) throw new Error(`Wallet fetch ${response.status}`);
  const module = await WebAssembly.compile(await response.arrayBuffer());
  for (const item of WebAssembly.Module.imports(module)) {
    if (item.module === 'wasi_snapshot_preview1') assert(Object.hasOwn(wasi, item.name), `Unnamed WASI import: ${item.name}`);
  }
  window.probeResult = await scenario(module, {
    wasiImport: wasi,
    initialize(loaded) { instance = loaded; return WebAssembly.promising(instance.exports._initialize)(); },
  }, location.origin, await (await fetch('/fixture.json')).json());
  window.probeResult.wasiPolls = polls;
  document.querySelector('#result').textContent = JSON.stringify(window.probeResult, null, 2);
} catch (error) {
  window.probeError = `${error}\n${error.stack ?? ''}`;
  document.querySelector('#result').textContent = window.probeError;
}
