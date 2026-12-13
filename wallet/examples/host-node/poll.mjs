export function pollOneoff(memory, { input, output, count, outCount }) {
  if (!count) return 28;
  const view = () => new DataView(memory.buffer);
  const now = id => id === 0 ? BigInt(Date.now()) * 1000000n : BigInt(Math.floor(performance.now() * 1000000));
  const subscriptions = [];
  for (let i = 0; i < count; i++) {
    const ptr = input + i * 48, type = view().getUint8(ptr + 8);
    if (type > 2) return 28;
    const id = view().getUint32(ptr + 16, true), flags = view().getUint16(ptr + 40, true);
    const timeout = view().getBigUint64(ptr + 24, true);
    subscriptions.push({ userdata: view().getBigUint64(ptr, true), type, id, error: type ? 52 : id > 1 || flags > 1 ? 28 : 0, deadline: flags & 1 ? timeout : now(id) + timeout });
  }
  function complete() {
    const ready = subscriptions.filter(item => item.error || item.deadline <= now(item.id));
    if (!ready.length) return false;
    for (const [i, item] of ready.entries()) {
      const ptr = output + i * 32;
      new Uint8Array(memory.buffer, ptr, 32).fill(0);
      view().setBigUint64(ptr, item.userdata, true);
      view().setUint16(ptr + 8, item.error, true);
      view().setUint8(ptr + 10, item.type);
    }
    view().setUint32(outCount, ready.length, true);
    return true;
  }
  if (complete()) return 0;
  return (async () => {
    while (true) {
      const milliseconds = Math.min(...subscriptions.map(item => Number(item.deadline - now(item.id)) / 1000000));
      await new Promise(resolve => setTimeout(resolve, Math.min(2147483647, Math.max(1, Math.ceil(milliseconds)))));
      if (complete()) return 0;
    }
  })();
}
