import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { decode, encode, utf8 } from './bytes.mjs';
import { must, openImage, ports } from './candidate.mjs';
import { createHost, createIssuanceDriver, newProtectionKey } from './host.mjs';
import { createIssuer, offerURL } from './issuer.mjs';
import { control, openReference, repository, startReference } from './reference.mjs';
import { checkpointScenario } from './scenario.mjs';

const wasm = process.env.WALLET_CANDIDATE_WASM, binary = process.env.REFERENCE_BIN;
const allocation = 'repository.allocate_admission';
const json = bytes => JSON.parse(new TextDecoder().decode(bytes));
const iso = ms => new Date(ms).toISOString().replace('.000Z', 'Z');
const code = expected => error => error.abiCode === expected || error.codes?.includes(expected);

test('protected issuance uses exact creation and checkpoint bytes through WASM', {
  skip: !wasm || !binary ? 'set WALLET_CANDIDATE_WASM and REFERENCE_BIN' : false,
}, async t => {
  const referenceProcess = startReference(binary);
  t.after(() => referenceProcess.close());
  const start = Math.floor(Date.now() / 1000) * 1000, lifetime = 3600_000, version = "2.0.0-admission.1";
  const config = { repository_version: version, writer_generation: 0, clock: { kind: 'fixture', now: iso(start) }, store: { kind: 'memory' } };
  const reference = await openReference(referenceProcess, config);
  const namespaceOf = async ref => (await repository(referenceProcess, ref, version, 'repository.admission_namespace')).namespace;
  const namespace = await namespaceOf(reference);
  const trace = [];
  let lose = true;
  const { transport, calls } = await openImage(await readFile(wasm), {
    process: referenceProcess, ref: reference, keyStore: createHost('', {}), issuer: await createIssuer(),
    hooks: {
      async repository(method, request, signal, send) {
        const answer = await send(method, request, signal);
        if (method === allocation) {
          trace.push([JSON.parse(request).input.request, JSON.parse(answer)]);
          if (lose) {
            lose = false;
            return JSON.stringify({ error: { codes: ['unavailable'], message: 'reply lost after commit' } });
          }
        }
        return answer;
      },
    },
  });
  const [wallet] = await must(transport, 0, 'open', { repository_version: version, ports, client_id: 'client', redirect_uri: 'https://wallet.example/callback' });
  t.after(() => must(transport, wallet, 'release'));
  const abi = [];
  const protection = await newProtectionKey();
  const context = { walletID: 'wallet-a', namespace, protection };
  const call = async (ref, op, input) => {
    if (op === 'oid4vci.receive_offer_admitted') assert.deepEqual(driver.admission.ref, input.admission);
    const entry = { op, input };
    abi.push(entry);
    return entry.output = await must(transport, ref, op, input);
  };
  const driver = createIssuanceDriver(call, wallet, context);
  const unseen = createIssuanceDriver(call, wallet, context);
  const observed = start + 120;
  const unseenCreation = await unseen.prepare(observed, lifetime);
  const { creation, checkpoint } = await checkpointScenario(driver, offerURL, observed, lifetime);
  const admission = driver.admission;
  assert.deepEqual(trace.map(([, answer]) => answer.output.creation), ['created', 'replayed']);
  assert.deepEqual(trace[0][0], trace[1][0]);
  assert.equal(trace[0][0].not_after, iso(start + lifetime).replace('Z', '.12Z'));
  assert.deepEqual(trace[0][1].output.result.admission, trace[1][1].output.result.admission);
  assert.deepEqual(admission, { ref: trace[0][1].output.result.admission.ref, deadline: trace[0][1].output.result.admission.deadline });
  assert.deepEqual(abi.slice(0, 3).map(e => e.op), ['issuances.allocate_admission', 'issuances.allocate_admission', 'oid4vci.receive_offer_admitted']);
  const raw = abi.find(e => e.op === 'flow.checkpoint').output[0];

  const tamper = (saved, edit) => {
    const envelope = json(saved);
    edit(envelope);
    return utf8(JSON.stringify(envelope));
  };
  const corrupt = (saved, offset, mask) => tamper(saved, envelope => {
    const data = decode(envelope.ciphertext);
    data[offset] ^= mask;
    envelope.ciphertext = encode(data);
  });
  const makeDriver = patch => createIssuanceDriver(call, wallet, { ...context, admission, ...patch });
  const freshNamespace = await namespaceOf(await openReference(referenceProcess, config));
  assert.notEqual(freshNamespace, namespace);
  const old = checkpoint.slice(), oldCreation = creation.slice();
  const baseline = { ...calls }, abiBaseline = abi.length;
  const envelope = json(checkpoint);
  assert.equal(envelope.version, '1.0.0');
  const checkpointContext = [context.walletID, namespace, admission.ref.id, protection.id];
  const aad = utf8(['vcknots/oid4vci/admitted-checkpoint/v1.0.0', ...checkpointContext].join('\0'));
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: decode(envelope.nonce), additionalData: aad }, protection.key, decode(envelope.ciphertext));
  assert.deepEqual(json(plain), { wallet_id: context.walletID, namespace, admission_id: admission.ref.id, payload: raw });
  const draftNonce = crypto.getRandomValues(new Uint8Array(12));
  const draftData = utf8(['vcknots/oid4vci/admitted-checkpoint/v1', ...checkpointContext].join('\0'));
  const draftCiphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: draftNonce, additionalData: draftData }, protection.key, plain);
  const draftCheckpoint = tamper(checkpoint, e => {
    e.nonce = encode(draftNonce);
    e.ciphertext = encode(new Uint8Array(draftCiphertext));
  });
  await assert.rejects(driver.receive(offerURL), code('busy'));
  await assert.rejects(driver.restore(decode(raw)), code('malformed'));
  await assert.rejects(driver.restore(creation), code('malformed'));
  await assert.rejects(driver.restore(draftCheckpoint), code('malformed'));
  await assert.rejects(driver.allocate(checkpoint), code('malformed'));
  await assert.rejects(driver.restore(corrupt(checkpoint, 0, 1)), code('malformed'));
  const changedKey = tamper(checkpoint, e => { e.key_id = 'other-key'; });
  await assert.rejects(driver.restore(changedKey), code('unavailable'));
  await assert.rejects(makeDriver({ protection: { ...protection, id: 'other-key' } }).restore(changedKey), code('malformed'));
  await assert.rejects(makeDriver({ walletID: 'wallet-b' }).restore(checkpoint), code('malformed'));
  await assert.rejects(makeDriver({ namespace: freshNamespace }).restore(checkpoint), code('malformed'));
  await assert.rejects(makeDriver({ admission: { ...admission, ref: { namespace, id: 'a/99' } } }).restore(checkpoint), code('malformed'));
  await assert.rejects(makeDriver({ protection: null }).restore(checkpoint), code('unavailable'));
  const creationEnvelope = json(creation);
  const creationAAD = utf8(['vcknots/oid4vci/creation/v1.0.0', context.walletID, namespace, trace[0][0].retry_id, protection.id].join('\0'));
  const creationBytes = await crypto.subtle.decrypt({
    name: 'AES-GCM', iv: decode(creationEnvelope.nonce), additionalData: creationAAD,
  }, protection.key, decode(creationEnvelope.ciphertext));
  assert.deepEqual(json(creationBytes), { wallet_id: context.walletID, request: trace[0][0] });
  const dateOffset = new TextDecoder().decode(creationBytes).indexOf(trace[0][0].not_after);
  assert(dateOffset >= 0);
  await assert.rejects(driver.allocate(corrupt(creation, dateOffset, 1)), code('malformed'));
  await assert.rejects(unseen.allocate(creation), code('malformed'));
  await assert.rejects(driver.requestToken(), code('invalidated'));
  assert.deepEqual([abi.length, calls, trace.length], [abiBaseline, baseline, 2]);
  assert.deepEqual([driver.checkpoint, checkpoint, creation], [old, old, oldCreation]);

  const boot = spawnSync(process.execPath, ['--input-type=module', '-e', `
    import assert from 'node:assert/strict';
    import { readFileSync } from 'node:fs';
    import { createIssuanceDriver } from './host.mjs';
    const driver = createIssuanceDriver(() => assert.fail('protected input entered the ABI'), 0, {
      walletID: 'wallet-a', namespace: process.argv[1], protection: null,
    });
    await assert.rejects(driver.restore(readFileSync(0)), { abiCode: 'unavailable' });
  `, freshNamespace], { cwd: fileURLToPath(new URL('.', import.meta.url)), input: checkpoint, timeout: 15000 });
  assert.ifError(boot.error);
  assert.equal(boot.status, 0, boot.stderr.toString());

  const unexpected = makeDriver({ admission: { ...admission, deadline: iso(start) } });
  await assert.rejects(unexpected.restore(checkpoint), code('malformed'));
  await assert.rejects(unexpected.requestToken(), code('invalidated'));
  assert.deepEqual(abi.splice(abiBaseline).map(e => e.op), ['oid4vci.restore', 'flow.admission', 'release']);
  assert.deepEqual(calls, baseline);

  const restoring = driver.restore(checkpoint);
  await assert.rejects(driver.restore(checkpoint), code('busy'));
  await restoring;
  await assert.rejects(driver.restore(checkpoint), code('busy'));
  assert.deepEqual(abi.slice(abiBaseline).map(e => e.op), ['oid4vci.restore', 'flow.admission']);
  assert.equal(abi[abiBaseline].input.raw, raw);
  assert.deepEqual(calls, baseline);
  try {
    await driver.requestCredentials();
  } finally {
    await driver.pause();
  }
  assert(calls['repository.add_admitted'] > 0);
  assert(calls['key_store.sign'] > baseline['key_store.sign']);
  assert(calls['http.round_trip'] > baseline['http.round_trip']);

  await control(referenceProcess, reference, 'reference.set_clock', { now: iso(start + lifetime + 1000) });
  assert.deepEqual(await driver.allocate(creation), admission);
  await assert.rejects(unseen.allocate(unseenCreation), code('admission_closed'));
  assert.deepEqual(trace[2][0], trace[0][0]);
  assert.deepEqual(trace[2][1].output.result.admission, trace[0][1].output.result.admission);
  assert.equal(trace[2][1].output.creation, 'replayed');
  assert.equal(trace[3][0].not_after, trace[0][0].not_after);
  assert(trace[3][1].error.codes.includes('admission_closed'));
  assert.deepEqual([checkpoint, creation], [old, oldCreation]);
});
