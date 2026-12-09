import { parseJSON } from './json.mjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { readFile } from 'node:fs/promises';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { createRepository, REPOSITORY_WIRE_CONTRACT, REPOSITORY_WIRE_VERSION } from './repository.mjs';

const hash = value => createHash('sha256').update(value).digest('base64url');
const frame = (method, input, deadline_ms) => JSON.stringify({ method, request: {
  repository_version: REPOSITORY_WIRE_VERSION, input, ...(deadline_ms === undefined ? {} : { deadline_ms }),
} }) + '\n';

async function* responses(stdout) {
  let pending = '';
  for await (const chunk of stdout.setEncoding('utf8')) {
    pending += chunk;
    const lines = pending.split('\n');
    pending = lines.pop();
    for (const line of lines) yield parseJSON(line);
  }
  assert.equal(pending, '');
}

test('stdio preserves split UTF-8, LF frames, repository policy and cancellation', { timeout: 10000 }, async t => {
  // Observe delivered chunks after loading the real receiver, without replacing stdin.
  const child = spawn(process.execPath, ['--input-type=module', '--eval', `
    await import('./stdio.mjs');
    process.stdin.on('data', () => process.send(0));
    process.send('ready');
  `], { cwd: new URL('.', import.meta.url), stdio: ['pipe', 'pipe', 'pipe', 'ipc'] });
  const closed = once(child, 'close');
  t.after(() => { if (child.exitCode === null) child.kill(); });
  let diagnostics = '';
  child.stderr.setEncoding('utf8').on('data', chunk => { diagnostics += chunk; });
  assert.deepEqual(await once(child, 'message'), ['ready', undefined]);
  const replies = responses(child.stdout);
  const next = async () => {
    const result = await replies.next();
    assert(!result.done, diagnostics);
    return result.value;
  };
  const write = async bytes => {
    const delivered = once(child, 'message');
    child.stdin.write(bytes);
    await delivered;
  };
  const call = async (method, input, deadline) => {
    await write(frame(method, input, deadline));
    const result = await next();
    assert(!result.error, JSON.stringify(result));
    return result.output;
  };
  const unicode = 'é日本😀<>&\u2028\u2029\r\n\u0000';
  const batch = JSON.parse(await readFile(new URL('../../abi/testdata/record-batch.json', import.meta.url), 'utf8'));
  const terminal = JSON.parse(await readFile(new URL('../../abi/testdata/issuance-end-request.json', import.meta.url), 'utf8'));
  const record = batch.records[0];
  record.version = record.added_version = 0;
  record.format = unicode;
  record.raw = Buffer.from(unicode).toString('base64');
  const id = hash(Buffer.from(unicode));
  terminal.record.ID += unicode.replaceAll('\0', '');
  record.dataset = hash('batch' + terminal.record.ID);
  terminal.record.Policy.Formats = [unicode];
  // This is the Go Policy.Digest JSON representation, independent of the host's digest helper.
  const policyJSON = '{"Formats":["é日本😀\\u003c\\u003e\\u0026\\u2028\\u2029\\r\\n\\u0000"],"Issuers":null,"DIDMethods":null,"SigningAlgorithms":null,"RequireKeyBinding":false,"Status":{"RequireReference":false,"RefuseUnchecked":false},"ClockSkew":0}';
  record.policy_digest = hash(policyJSON);
  terminal.record.Issued = [{ ID: id, BoundKey: '', PolicyDigest: record.policy_digest }];
  terminal.mode = 'reconcile'; terminal.has_cause = false;
  batch.issuance_id = terminal.record.ID;
  batch.grant = { id: '', key_id: '', expect: 0, value: null, reference_only: false, join_version: 0 };
  await call('repository.add', batch);

  const bytes = Buffer.from(frame('repository.put_issuance_end', terminal));
  let offset = 0;
  for (const character of ['é', '日', '😀', '\u2028', '\u2029']) {
    const end = bytes.indexOf(Buffer.from(character), offset) + 1;
    assert(end > offset);
    // Wait for a stdin data event before writing the next piece.
    await write(bytes.subarray(offset, end));
    offset = end;
  }
  await write(bytes.subarray(offset));
  const decision = await next();
  assert(!decision.error, JSON.stringify(decision));
  assert.equal(decision.output.end.state, 'completed');
  assert.equal(decision.output.end.id, terminal.record.ID);
  const stored = await call('repository.get', { id });
  assert.equal(stored.format, unicode);
  assert.equal(stored.policy_digest, record.policy_digest);
  const lookup = await call('repository.lookup_issuance_end', { id: terminal.record.ID });
  assert.equal(lookup.ok, true);
  assert.deepEqual(lookup.end, { ...decision.output.end, new_decision: false });

  await write(frame('repository.capabilities', {}) + frame('repository.lookup_issuance_end', { id: 'missing' }));
  assert.deepEqual((await next()).output, { contract: REPOSITORY_WIRE_CONTRACT, repository_version: REPOSITORY_WIRE_VERSION });
  assert.equal((await next()).output.ok, false);
  await write(frame('repository.list', {}));
  assert.deepEqual(await next(), { poll: true });
  await write('{"cancelled":true}\n');
  assert.deepEqual((await next()).error.codes, ['call_cancelled']);
  await write(frame('repository.list', {}, Date.now() + 60000));
  assert.deepEqual(await next(), { poll: true });
  await write('{"cancelled":false}\n');
  assert.equal((await next()).output[0].format, unicode);
  await write(frame('repository.get', { id }, 1));
  assert.deepEqual((await next()).error.codes, ['deadline_exceeded']);
  assert.equal((await call('repository.get', { id })).format, unicode);
  child.stdin.end();
  assert.deepEqual(await closed, [0, null], diagnostics);
});


test('holder public requires presence and preserves historical identity', async () => {
  const fixture = JSON.parse(await readFile(new URL('../../abi/testdata/credential-record.json', import.meta.url), 'utf8'));
  fixture.version = fixture.added_version = 0;
  const publicKey = generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' });
  const grant = { id: '', key_id: '', expect: 0, value: null, reference_only: false, join_version: 0 };
  const request = input => ({ repository_version: REPOSITORY_WIRE_VERSION, input });
  for (const invalid of ['missing', 'private', 'no handle']) {
    const repository = createRepository(), record = structuredClone(fixture);
    record.bound_key = 'admitted'; record.holder_public = structuredClone(publicKey);
    if (invalid === 'missing') delete record.holder_public;
    if (invalid === 'private') record.holder_public.d = 'private';
    if (invalid === 'no handle') record.bound_key = '';
    await assert.rejects(repository('repository.add', request({ records: [record], grant, issuance_id: '' })));
    assert.deepEqual(await repository('repository.list', request({})), []);
  }
  const repository = createRepository(), record = structuredClone(fixture);
  record.bound_key = 'admitted'; record.holder_public = structuredClone(publicKey);
  await repository('repository.add', request({ records: [record], grant, issuance_id: '' }));
  const id = hash(Buffer.from(record.raw, 'base64'));
  record.holder_public.x = 'caller mutation';
  const stored = await repository('repository.get', request({ id }));
  assert.deepEqual(stored.holder_public, publicKey);
  for (const replacement of [null, { ...publicKey, kid: 'different metadata' }]) {
    await assert.rejects(repository('repository.put', request({ record: { ...stored, holder_public: replacement }, expect: stored.version })));
    assert.deepEqual(await repository('repository.get', request({ id })), stored);
  }
  const unbound = createRepository();
  await unbound('repository.add', request({ records: [fixture], grant, issuance_id: '' }));
  assert.equal((await unbound('repository.get', request({ id }))).holder_public, null);
});

test('actual stdio retains opaque holder numbers and refuses nested duplicates', { timeout: 10000 }, async t => {
  const child = spawn(process.execPath, ['stdio.mjs'], { cwd: new URL('.', import.meta.url), stdio: ['pipe', 'pipe', 'pipe'] });
  t.after(() => { if (child.exitCode === null) child.kill(); });
  const replies = responses(child.stdout);
  const send = async raw => { child.stdin.write(raw + '\n'); for (;;) { const response = (await replies.next()).value; if (!response.poll) return response; child.stdin.write('{"cancelled":false}\n'); } };
  const record = JSON.parse(await readFile(new URL('../../abi/testdata/credential-record.json', import.meta.url), 'utf8'));
  record.version = record.added_version = 0; record.bound_key = 'historical';
  record.holder_public = generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' });
  const history = '"history":{"large":9007199254740993,"precise":1.234567890123456789,"text":"<>&日本\\u2028"}';
  record.holder_public = parseJSON('{"holder_public":' + JSON.stringify(record.holder_public).replace(/}$/, ',' + history + '}') + '}').holder_public;
  const request = (method, input) => JSON.stringify({ method, request: { repository_version: REPOSITORY_WIRE_VERSION, input } });
  const grant = { id: '', key_id: '', expect: 0, value: null, reference_only: false, join_version: 0 };
  const add = request('repository.add', { records: [record], grant, issuance_id: '' });
  const duplicate = add.replace('"large":9007199254740993', '"large":9007199254740993,"\\u006carge":2');
  assert.deepEqual((await send(duplicate)).error.codes, ['malformed']);
  assert(!(await send(add)).error);
  const listed = await send(request('repository.list', {}));
  assert(!(listed.error));
  // responses uses the same lossless decoder as the actual wire.
  const stored = listed.output[0];
  assert.match(JSON.stringify(stored.holder_public), /9007199254740993/);
  assert.match(JSON.stringify(stored.holder_public), /1\.234567890123456789/);
  const styled = { ...stored, holder_public: Object.fromEntries(Object.entries(stored.holder_public).reverse()) };
  assert(!(await send(request('repository.put', { record: styled, expect: stored.version }))).error);
  const current = (await send(request('repository.list', {}))).output[0];
  current.holder_public.history.text = 'replacement';
  assert((await send(request('repository.put', { record: current, expect: current.version }))).error);
  child.stdin.end();
  assert.deepEqual(await once(child, 'close'), [0, null]);
});
