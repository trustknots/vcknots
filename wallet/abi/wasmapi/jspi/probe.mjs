const encoder = new TextEncoder();
const decoder = new TextDecoder();

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

export async function probe(bytes) {
  assert(typeof WebAssembly.Suspending === 'function' && typeof WebAssembly.promising === 'function', 'JSPI unavailable');
  const module = await WebAssembly.compile(bytes);
  let instance;
  let callbacks = 0;
  const log = [];
  const memory = () => new DataView(instance.exports.memory.buffer);
  const read = (ptr, size) => new Uint8Array(instance.exports.memory.buffer, ptr, size).slice();
  const sizes = (a, b) => { memory().setUint32(a, 0, true); memory().setUint32(b, 0, true); return 0; };
  const wasi = {
    args_sizes_get: sizes, args_get: () => 0,
    environ_sizes_get: sizes, environ_get: () => 0,
    clock_time_get: (id, _precision, out) => {
      if (id !== 0 && id !== 1) return 28;
      memory().setBigUint64(out, id === 0 ? BigInt(Date.now()) * 1000000n : BigInt(Math.floor(performance.now() * 1000000)), true);
      return 0;
    },
    random_get: (ptr, size) => { crypto.getRandomValues(new Uint8Array(instance.exports.memory.buffer, ptr, size)); return 0; },
    sched_yield: () => 0,
    fd_close: () => 8,
    fd_read: () => 8,
    fd_readdir: () => 52,
    fd_filestat_get: () => 52,
    fd_fdstat_get: () => 8,
    fd_fdstat_set_flags: () => 8,
    fd_prestat_get: () => 8,
    fd_prestat_dir_name: () => 8,
    path_filestat_get: () => 8,
    path_open: () => 8,
    path_readlink: () => 52,
    proc_exit: code => { throw new Error(`WASI exit ${code}: ${log.join('')}`); },
    poll_oneoff: () => { throw new Error('Probe unexpectedly requires WASI polling'); },
    fd_write: (_fd, ptr, count, out) => {
      let size = 0;
      for (let i = 0; i < count; i++) {
        const start = memory().getUint32(ptr + i * 8, true);
        const length = memory().getUint32(ptr + i * 8 + 4, true);
        log.push(decoder.decode(read(start, length)));
        size += length;
      }
      memory().setUint32(out, size, true);
      return 0;
    },
  };
  for (const item of WebAssembly.Module.imports(module)) {
    if (item.module === 'wasi_snapshot_preview1') assert(Object.hasOwn(wasi, item.name), `Unnamed WASI import: ${item.name}`);
  }
  const deadline = Date.now() + 60000;
  const invoke = await instantiateTransport(module, {
    wasiImport: wasi,
    initialize(loaded) { instance = loaded; instance.exports._initialize(); },
  }, async (method, bytes, reenter) => {
    const request = JSON.parse(decoder.decode(bytes));
    await Promise.resolve();
    callbacks++;
    assert(request.deadline_ms === deadline, 'Deadline changed');
    let response;
    switch (method) {
      case 'http.round_trip': {
        assert(request.input.method === 'POST' && request.input.body === 'AP8=', 'HTTP input changed');
        const reply = await fetch('/http', { method: 'POST', body: new Uint8Array([0, 255]) });
        assert(reply.ok, `HTTP fetch ${reply.status}`);
        const body = new Uint8Array(await reply.arrayBuffer());
        assert(body.length === 2 && body[0] === 0 && body[1] === 255, 'HTTP body changed');
        response = { output: { status_code: 200, header: {}, body: 'AP8=' } };
        break;
      }
      case 'repository.add':
        assert((await call('repository.delete_grant', { dataset: 'callback', expect: 0 }, (method, bytes) => reenter('port_call', encoder.encode(method), bytes))).output !== undefined, 'Reentry failed');
        response = { output: {} };
        break;
      case 'repository.delete_grant':
        assert(request.input.dataset === 'callback', 'Repository input changed');
        response = { output: {} };
        break;
      case 'repository.list': response = { output: [] }; break;
      case 'key_store.sign': response = { error: { codes: ['cancelled'], message: 'host cancelled' } }; break;
      default: throw new Error(`Unexpected method ${method}`);
    }
    return encoder.encode(JSON.stringify(response));
  });
  const port = (method, bytes) => invoke('port_call', encoder.encode(method), bytes);
  async function call(method, input, invoke = port) {
    const request = encoder.encode(JSON.stringify({ deadline_ms: deadline, input }));
    return JSON.parse(decoder.decode(await invoke(method, request)));
  }
  assert((await call('http.round_trip', { method: 'POST', url: location.origin + '/http', header: {}, body: 'AP8=' })).output.body === 'AP8=', 'HTTP result changed');
  assert(Array.isArray((await call('repository.list', {})).output), 'Repository list changed');
  assert((await call('repository.add', { records: [], grant: {} })).output !== undefined, 'Repository add failed');
  const refusal = await call('key_store.sign', { id: 'holder', algorithm: 'ES256', message: 'AP8=' });
  assert(refusal.error.codes[0] === 'cancelled' && refusal.error.message === 'host cancelled', 'Refusal changed');
  const overlapping = await Promise.allSettled([call('repository.list', {}), call('repository.list', {})]);
  assert(overlapping.filter(result => result.status === 'fulfilled').length === 1, 'Overlapping exports did not leave one success');
  const refused = overlapping.filter(result => result.status === 'rejected');
  assert(refused.length === 1 && refused[0].reason.message.includes('overlapping export'), 'Overlapping export was not refused');
  assert(callbacks === 6, `Host callbacks ${callbacks}, want 6`);
  return { status: 'passed', userAgent: navigator.userAgent, rows: ['HTTP suspension and binary bytes', 'Repository suspension', 'callback reentry', 'deadline', 'host refusal', 'overlapping export refused'], callbacks };
}
import { instantiateTransport } from './transport.mjs';
