import { test } from 'node:test';
import assert from 'node:assert/strict';
import { pollOneoff } from './poll.mjs';

test('WASI clock events preserve userdata and FD events report NOSYS', async () => {
  const memory = new WebAssembly.Memory({ initial: 1 });
  const view = new DataView(memory.buffer);
  const args = { input: 0, output: 256, count: 1, outCount: 512 };
  view.setBigUint64(0, 123n, true);
  view.setUint32(16, 1, true);
  assert.equal(pollOneoff(memory, args), 0);
  assert.equal(view.getBigUint64(256, true), 123n);
  assert.equal(view.getUint16(264, true), 0);
  assert.equal(view.getUint32(512, true), 1);
  view.setUint16(40, 1, true);
  assert.equal(pollOneoff(memory, args), 0);
  view.setUint32(16, 0, true);
  view.setBigUint64(24, BigInt(Date.now() - 1) * 1000000n, true);
  assert.equal(pollOneoff(memory, args), 0);
  view.setUint16(40, 0, true);
  view.setUint32(16, 1, true);
  view.setBigUint64(24, 1000000n, true);
  const started = performance.now();
  assert.equal(await pollOneoff(memory, args), 0);
  assert(performance.now() - started >= 1);
  for (const type of [1, 2]) {
    view.setUint8(8, type);
    assert.equal(pollOneoff(memory, args), 0);
    assert.equal(view.getUint16(264, true), 52);
    assert.equal(view.getUint8(266), type);
  }
  assert.equal(pollOneoff(memory, { ...args, count: 0 }), 28);
});
