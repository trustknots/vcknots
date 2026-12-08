const decoder = new TextDecoder();

export async function instantiateTransport(module, wasi, host) {
  let active = null;
  const unusable = Symbol();
  let instance;
  const stats = { entries: 0, maxEntries: 0 };
  function requireFrame(frame) {
    if (active !== frame) throw new Error('wasmapi: overlapping export or out-of-order resume');
  }
  const read = (ptr, size) => new Uint8Array(instance.exports.memory.buffer, ptr, size).slice();
  const allocate = value => {
    const ptr = instance.exports.alloc(value.length);
    new Uint8Array(instance.exports.memory.buffer, ptr, value.length).set(value);
    return ptr;
  };
  async function enter(parent, exportName, args) {
    requireFrame(parent);
    const frame = {};
    active = frame;
    const allocated = [];
    if (parent === null) stats.maxEntries = Math.max(stats.maxEntries, ++stats.entries);
    try {
      const parameters = args.flatMap(arg => {
        if (!(arg instanceof Uint8Array)) return [arg];
        const ptr = allocate(arg);
        allocated.push(ptr);
        return [ptr, arg.length];
      });
      const result = await WebAssembly.promising(instance.exports[exportName])(...parameters);
      const ptr = Number(result >> 32n), size = Number(result & 0xffffffffn);
      allocated.push(ptr);
      return read(ptr, size);
    } catch (error) {
      active = unusable;
      throw error;
    } finally {
      if (active === frame) {
        for (const ptr of allocated) instance.exports.free(ptr);
        active = parent;
      }
      if (parent === null) stats.entries--;
    }
  }
  const callback = new WebAssembly.Suspending(async (methodPtr, methodSize, requestPtr, requestSize) => {
    const frame = active;
    const method = decoder.decode(read(methodPtr, methodSize));
    const request = read(requestPtr, requestSize);
    const response = await host(method, request, (name, ...args) => enter(frame, name, args));
    const copyResponse = bytes => {
      // Go's import wrapper writes through SP before Go code can validate the resume.
      requireFrame(frame);
      return BigInt(allocate(bytes)) << 32n | BigInt(bytes.length);
    };
    // A deferred response can publish host effects after the copy succeeds.
    return typeof response === 'function' ? response(copyResponse) : copyResponse(response);
  });
  const loaded = await WebAssembly.instantiate(module, { wasi_snapshot_preview1: wasi.wasiImport, wallet_host: { call: callback } });
  instance = loaded.instance ?? loaded;
  await wasi.initialize(instance);
  const call = (name, ...args) => enter(null, name, args);
  call.stats = stats;
  return call;
}
