import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, rmdirSync } from 'node:fs';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { WASI } from 'node:wasi';
import { openKeyStore } from './keystore.mjs';
import { encode } from './bytes.mjs';
import { createHost } from './host.mjs';
import { REPOSITORY_WIRE_VERSION } from './repository.mjs';
import { instantiateWallet } from './transport.mjs';

const spec = { algorithm: 'ES256', count: 2, use: 'credential_binding' };
const allocate = (store, cancellation = {}) => store.invoke('key_store/key_store.allocate', { input: { id: 'batch', spec } }, undefined, cancellation);
const release = (store, signal) => store.invoke('key_store/key_store.release', { input: { id: 'batch' } }, undefined, { signal });
const retire = (store, keyID, signal) => store.invoke('key_store/key_store.retire', { input: { id: 'batch', key_id: keyID } }, undefined, { signal });
const sign = (store, keyID) => store.invoke('key_store/key_store.sign', { input: { id: keyID, algorithm: 'ES256', message: encode(new Uint8Array([1])) } });
// staging returns an Allocate cancellation whose batch waits for the test to
// publish or discard it, as the transport defers it.
const staging = () => {
  const batch = {};
  batch.cancellation = { deferKeyBatch: (publish, discard) => Object.assign(batch, { publish, discard }) };
  return batch;
};
const settled = promise => {
  const state = { done: false };
  state.value = promise.then(value => { state.done = true; return value; });
  return state;
};
// turn lets every queued call run as far as it can.
const turn = () => new Promise(resolve => setImmediate(resolve));

async function store(t) {
  const dir = await mkdtemp(join(tmpdir(), 'wallet-keys-'));
  t.after(() => rm(dir, { recursive: true }));
  const path = join(dir, 'keys.json');
  const generated = t.mock.method(crypto.subtle, 'generateKey');
  // broken makes the store's next file write fail, as a full or failing disk would.
  const broken = () => mkdirSync(`${path}.next`);
  const mended = () => rmdirSync(`${path}.next`);
  return { keys: openKeyStore(path, { create: true }), file: async () => JSON.parse(await readFile(path, 'utf8')), generated, broken, mended };
}

for (const order of ['allocate, then release', 'release, then allocate']) {
  test(`a deferred batch keeps its allocation ID until it is published: ${order}`, async t => {
    const { keys, file, generated } = await store(t);
    const batch = staging();
    const first = await allocate(keys, batch.cancellation);
    assert(!first.error, JSON.stringify(first));
    const calls = order.startsWith('allocate') ? [settled(allocate(keys)), settled(release(keys))] : [settled(release(keys)), settled(allocate(keys))];
    await turn();
    assert(calls.every(call => !call.done), 'a call decided the ID before the first batch was published');
    batch.publish();
    const [again, released] = order.startsWith('allocate') ? [await calls[0].value, await calls[1].value] : [await calls[1].value, await calls[0].value];
    assert(!released.error, JSON.stringify(released));
    if (order.startsWith('allocate')) assert.deepEqual(again.output, first.output);
    else assert.deepEqual(again.error?.codes, ['invalidated']);
    assert.equal(generated.mock.callCount(), spec.count);
    const stored = await file();
    assert.deepEqual(stored.allocations.batch.refs, first.output);
    assert.equal(stored.allocations.batch.released, true);
    assert.deepEqual(stored.keys, {});
  });
}

test('an abandoned batch leaves the ID to the next Allocate and stores none of its keys', async t => {
  const { keys, file, generated } = await store(t);
  const batch = staging();
  const first = await allocate(keys, batch.cancellation);
  const second = settled(allocate(keys));
  await turn();
  assert(!second.done);
  batch.discard();
  const { output } = await second.value;
  assert.equal(generated.mock.callCount(), 2 * spec.count);
  assert.equal(new Set([...first.output, ...output].map(ref => ref.id)).size, 2 * spec.count);
  const stored = await file();
  assert.deepEqual(stored.allocations.batch.refs, output);
  assert.deepEqual(Object.keys(stored.keys).sort(), output.map(ref => ref.id).sort());
});

test('a queued Release or Retire withdraws when its caller stops, and the next live call proceeds', async t => {
  const { keys, file } = await store(t);
  const batch = staging();
  const first = await allocate(keys, batch.cancellation);
  const stopRelease = new AbortController(), stopRetire = new AbortController();
  const queued = [settled(release(keys, stopRelease.signal)), settled(retire(keys, first.output[0].id, stopRetire.signal))];
  await turn();
  assert(queued.every(call => !call.done));
  stopRelease.abort();
  stopRetire.abort();
  // Both answer while the paused batch still holds the ID.
  for (const call of queued) assert.deepEqual((await call.value).error?.codes, ['call_cancelled']);
  batch.publish();
  const stored = await file();
  assert.deepEqual(stored.allocations.batch, { spec, refs: first.output, released: false, retired: [] });
  assert(!(await release(keys)).error);
  assert.equal((await file()).allocations.batch.released, true);
});

test('a call whose caller stops as it is granted the ID changes nothing', async t => {
  const { keys, file } = await store(t);
  const batch = staging();
  const first = await allocate(keys, batch.cancellation);
  const stop = new AbortController();
  const queued = release(keys, stop.signal);
  await turn();
  batch.publish();
  stop.abort();
  assert.deepEqual((await queued).error?.codes, ['call_cancelled']);
  assert.equal((await file()).allocations.batch.released, false);
  assert(!(await sign(keys, first.output[0].id)).error);
  assert(!(await release(keys)).error);
});

for (const method of ['release', 'retire']) {
  test(`a ${method} whose write fails leaves memory as the file has it and frees the ID`, async t => {
    const { keys, file, broken, mended } = await store(t);
    const { output } = await allocate(keys);
    const before = await file();
    broken();
    const failed = method === 'release' ? await release(keys) : await retire(keys, output[0].id);
    assert.deepEqual(failed.error?.codes, ['internal']);
    assert.deepEqual(await file(), before);
    for (const ref of output) assert(!(await sign(keys, ref.id)).error, 'memory lost a key the file still holds');
    mended();
    assert(!(method === 'release' ? await release(keys) : await retire(keys, output[0].id)).error);
    assert.deepEqual((await sign(keys, output[0].id)).error?.codes, ['invalidated']);
  });
}

test('a staged batch whose write fails is not kept, and the queued Allocate makes the batch', async t => {
  const { keys, file, broken, mended } = await store(t);
  const batch = staging();
  const first = await allocate(keys, batch.cancellation);
  const queued = settled(allocate(keys));
  await turn();
  broken();
  const refused = batch.publish();
  assert.deepEqual(refused?.codes, ['internal']);
  assert.match(refused.message, /EISDIR/);
  mended();
  const { output } = await queued.value;
  assert.notDeepEqual(output, first.output);
  const stored = await file();
  assert.deepEqual(stored.allocations.batch.refs, output);
  assert.deepEqual(Object.keys(stored.keys).sort(), output.map(ref => ref.id).sort());
  assert.deepEqual((await sign(keys, first.output[0].id)).error?.codes, ['invalidated']);
  assert(!(await sign(keys, output[0].id)).error);
});

test('a queued call whose deadline timer fires withdraws while the batch is paused', async t => {
  const { keys, file } = await store(t);
  const batch = staging();
  await allocate(keys, batch.cancellation);
  const queued = settled(keys.invoke('key_store/key_store.release', { input: { id: 'batch' }, deadline_ms: Date.now() + 50 }));
  assert.deepEqual((await queued.value).error?.codes, ['deadline_exceeded']);
  batch.publish();
  assert.equal((await file()).allocations.batch.released, false);
  assert(!(await release(keys)).error);
});

// In the next two tests the clock passes the deadline while its timer has not
// fired, so only the direct comparison can stop the call.
test('a queued call granted after its deadline passed changes nothing', async t => {
  const { keys, file } = await store(t);
  const batch = staging();
  const first = await allocate(keys, batch.cancellation);
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
  const queued = keys.invoke('key_store/key_store.release', { input: { id: 'batch' }, deadline_ms: Date.now() + 60_000 });
  await turn();
  t.mock.timers.tick(120_000);
  batch.publish();
  assert.deepEqual((await queued).error?.codes, ['deadline_exceeded']);
  assert.equal((await file()).allocations.batch.released, false);
  assert(!(await sign(keys, first.output[0].id)).error);
  assert(!(await release(keys)).error);
});

test('a staged batch whose deadline passed before its delayed publication is discarded', async t => {
  const { keys, file } = await store(t);
  const batch = staging();
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
  const first = await keys.invoke('key_store/key_store.allocate', { input: { id: 'batch', spec }, deadline_ms: Date.now() + 60_000 }, undefined, batch.cancellation);
  assert(!first.error, JSON.stringify(first));
  t.mock.timers.tick(120_000);
  assert.deepEqual(batch.publish()?.codes, ['deadline_exceeded']);
  assert.deepEqual((await file()).allocations, {});
  assert.deepEqual((await sign(keys, first.output[0].id)).error?.codes, ['invalidated']);
  const { output } = await allocate(keys);
  assert.notDeepEqual(output, first.output);
  assert.deepEqual((await file()).allocations.batch.refs, output);
});

for (const fault of ['deadline', 'write']) {
  test(`a WASM bind_keys whose batch cannot commit (${fault}) sees the refusal, and disk has no batch`, { skip: !process.env.WALLET_WASM && 'set WALLET_WASM' }, async t => {
    const { keys, file, broken, mended } = await store(t);
    const host = createHost('', {});
    let failing = true, deadline;
    const invoke = async (method, request, reenter, cancellation) => {
      if (!method.startsWith('key_store/')) return host.invoke(method, request, reenter, cancellation);
      if (method !== 'key_store/key_store.allocate' || !failing) return keys.invoke(method, request, reenter, cancellation);
      deadline = request.deadline_ms;
      // The batch is staged and its reply is on its way to the guest. At its
      // publication the deadline has passed while its timer has not fired, or
      // the disk fails; nothing else sees either.
      const { deferKeyBatch } = cancellation;
      const publishing = { ...cancellation, deferKeyBatch: (publish, discard) => deferKeyBatch(() => {
        if (fault === 'write') return publish();
        t.mock.timers.enable({ apis: ['Date'], now: deadline + 1 });
        try { return publish(); } finally { t.mock.timers.reset(); }
      }, discard) };
      if (fault === 'write') broken();
      return keys.invoke(method, request, reenter, publishing);
    };
    const wallet = await instantiateWallet(await readFile(process.env.WALLET_WASM), new WASI({ version: 'preview1', args: [], env: {}, preopens: {}, returnOnExit: true }), invoke);
    const ports = { repository: 'repository', keys: 'key_store', http: 'http' };
    for (const name of Object.values(ports)) await wallet.register(name);
    const [ref] = (await wallet.call(0, 'open', { repository_version: REPOSITORY_WIRE_VERSION, ports })).output;
    const [issuance] = (await wallet.call(ref, 'issuances.begin', { credential_issuer: 'https://issuer.example', types: ['degree'] })).output;
    const bind = () => wallet.call(ref, 'issuances.bind_keys', { issuance, spec }, Date.now() + 30_000);
    const refused = await bind();
    assert(Number.isSafeInteger(deadline), 'the key store call carried no deadline');
    assert(refused.error, `the caller saw success for a batch that was not kept: ${JSON.stringify(refused)}`);
    if (fault === 'deadline') assert(refused.error.codes.includes('deadline_exceeded'), JSON.stringify(refused));
    else mended();
    assert.deepEqual(await file(), { keys: {}, allocations: {} });
    failing = false;
    const retry = await bind();
    assert(!retry.error, JSON.stringify(retry));
    assert.deepEqual(Object.keys((await file()).keys).sort(), retry.output[0].map(key => key.id).sort());
  });
}

for (const fault of ['cancelled', 'rejected']) {
  test(`a WASM bind_keys whose host call is ${fault} after staging discards its batch, and the retry binds a new one`, { skip: !process.env.WALLET_WASM && 'set WALLET_WASM' }, async t => {
    const { keys, file } = await store(t);
    const host = createHost('', {});
    const controller = new AbortController();
    let failing = true, staged;
    const invoke = async (method, request, reenter, cancellation) => {
      if (!method.startsWith('key_store/')) return host.invoke(method, request, reenter, cancellation);
      const result = await keys.invoke(method, request, reenter, cancellation);
      if (method === 'key_store/key_store.allocate' && failing) {
        staged = { input: request.input, refs: result.output };
        if (fault === 'rejected') throw new Error('the host failed after the key store staged its batch');
        controller.abort();
      }
      return result;
    };
    const wallet = await instantiateWallet(await readFile(process.env.WALLET_WASM), new WASI({ version: 'preview1', args: [], env: {}, preopens: {}, returnOnExit: true }), invoke);
    const ports = { repository: 'repository', keys: 'key_store', http: 'http' };
    for (const name of Object.values(ports)) await wallet.register(name);
    const [ref] = (await wallet.call(0, 'open', { repository_version: REPOSITORY_WIRE_VERSION, ports })).output;
    const [issuance] = (await wallet.call(ref, 'issuances.begin', { credential_issuer: 'https://issuer.example', types: ['degree'] })).output;
    const bind = signal => wallet.call(ref, 'issuances.bind_keys', { issuance, spec }, undefined, signal);
    // A rejected host call rejects the Wallet call and leaves that instance
    // unusable, so the ID's next Allocate comes straight to the key store.
    if (fault === 'rejected') {
      await assert.rejects(bind(), /staged its batch/);
      assert.deepEqual((await file()).keys, {});
      const again = await keys.invoke('key_store/key_store.allocate', { input: staged.input });
      assert(!again.error, JSON.stringify(again));
      assert.notDeepEqual(again.output, staged.refs);
      assert.deepEqual(Object.keys((await file()).keys).sort(), again.output.map(key => key.id).sort());
      return;
    }
    assert.deepEqual((await bind(controller.signal)).error?.codes, ['call_cancelled']);
    assert.deepEqual((await file()).keys, {});
    failing = false;
    const retry = await bind();
    assert(!retry.error, JSON.stringify(retry));
    assert.deepEqual(Object.keys((await file()).keys).sort(), retry.output[0].map(key => key.id).sort());
    assert(!(await wallet.call(issuance, 'release')).error);
    assert(!(await wallet.call(ref, 'release')).error);
  });
}
