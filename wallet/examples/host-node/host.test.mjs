import { REPOSITORY_WIRE_VERSION } from './repository.mjs';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { parseJSON, holderJSON, stringifyJSON, uint64 } from './json.mjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { WASI } from 'node:wasi';
import { createHost, typeURI } from './host.mjs';
import { encode, decode, utf8 } from './bytes.mjs';
import { instantiateWallet } from './transport.mjs';
import { startVerifier } from './verifier.mjs';

const wasmPath = process.env.WALLET_WASM;
assert(wasmPath, 'Set WALLET_WASM to the built reactor');

test('a cancelled queued release leaves the wallet handle live', async () => {
  const host = createHost('http://127.0.0.1', {});
  const wasi = new WASI({ version: 'preview1', args: [], env: {}, preopens: {}, returnOnExit: true });
  const transport = await instantiateWallet(await readFile(wasmPath), wasi, host.invoke);
  const ports = { repository: 'repository', keys: 'key_store', http: 'http' };
  for (const name of Object.values(ports)) await transport.register(name);
  const opened = await transport.call(0, 'open', { repository_version: REPOSITORY_WIRE_VERSION, ports });
  assert(!opened.error, opened.error?.message);
  const [ref] = opened.output;
  const first = transport.call(ref, 'credentials.list');
  const controller = new AbortController();
  const release = transport.call(ref, 'release', {}, Date.now() + 30000, controller.signal);
  controller.abort();
  assert(!(await first).error);
  assert.deepEqual((await release).error?.codes, ['call_cancelled']);
  assert.deepEqual((await transport.call(ref, 'credentials.list')).output, [[]]);
  assert(!(await transport.call(ref, 'release')).error);
});

test('ABI versions and handles retain all uint64 bits', async () => {
  const fixture = await readFile(new URL('../../abi/testdata/record-version.json', import.meta.url), 'utf8');
  const recordVersion = parseJSON(fixture);
  assert.equal(JSON.stringify(recordVersion), fixture.trim());
  const host = createHost('http://127.0.0.1', {});
  const put = input => host.invoke('repository/repository.put', { repository_version: REPOSITORY_WIRE_VERSION, input });
  for (const token of ['9007199254740992', '9007199254740993', '18446744073709551615']) {
    const handle = parseJSON(`{"output":[${token}]}`).output[0];
    assert.equal(uint64(handle), BigInt(token));
    assert.equal(JSON.stringify(handle), token);
    assert.equal(stringifyJSON({ ref: uint64(handle) }), `{"ref":${token}}`);
    assert.deepEqual((await put({ ...recordVersion, expect: handle })).error?.codes, ['not_found']);
  }
  assert.throws(() => stringifyJSON({ expect: Number.MAX_SAFE_INTEGER + 1 }), /Unsafe integer/);
  for (const value of [parseJSON('18446744073709551616'), Number.MAX_SAFE_INTEGER + 1, -1, 1.5, '1']) {
    assert.deepEqual((await put({ ...recordVersion, expect: value })).error?.codes, ['malformed']);
  }
});

test('pre-aborted host call preserves the key', async () => {
  const host = createHost('http://127.0.0.1', {});
  const generated = await host.invoke('key_store/key_store.generate', { input: { algorithm: 'ES256', count: 1, use: 'credential_binding' } });
  const ref = generated.output[0], controller = new AbortController();
  controller.abort();
  const cancelled = await host.invoke('key_store/key_store.delete', { input: [ref.id] }, undefined, { signal: controller.signal });
  assert.deepEqual(cancelled.error?.codes, ['call_cancelled']);
  const message = utf8('key retained after cancellation');
  const signed = await host.invoke('key_store/key_store.sign', { input: { id: ref.id, algorithm: 'ES256', message: encode(message) } });
  assert(!signed.error, signed.error?.message);
  const publicKey = await crypto.subtle.importKey('jwk', ref.public, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  assert(await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, publicKey, decode(signed.output.signature), message));
});

for (const [failure, code] of [['export', 'internal'], ['abort', 'call_cancelled'], ['serialization', 'internal']]) {
  test(`key batch remains unpublished after ${failure} failure`, async t => {
    const host = createHost('', {});
    const controller = new AbortController();
    const generate = count => host.invoke('key_store/key_store.generate', {
      input: { algorithm: 'ES256', count, use: 'credential_binding' },
    }, undefined, { signal: controller.signal });
    const message = utf8('key batch');
    const sign = id => host.invoke('key_store/key_store.sign', {
      input: { id, algorithm: 'ES256', message: encode(message) },
    });
    const { output: existing } = await generate(1);
    const ids = [];
    const randomUUID = crypto.randomUUID.bind(crypto);
    t.mock.method(crypto, 'randomUUID', () => {
      const id = randomUUID();
      ids.push(id);
      return id;
    });
    const exportKey = crypto.subtle.exportKey.bind(crypto.subtle);
    const exportMock = t.mock.method(crypto.subtle, 'exportKey', async (...args) => {
      const jwk = await exportKey(...args);
      if (ids.length === 2) {
        if (failure === 'export') throw new DOMException('injected export failure', 'OperationError');
        if (failure === 'abort') controller.abort();
        if (failure === 'serialization') jwk.circular = jwk;
      }
      return jwk;
    });

    const result = await generate(2);
    assert.deepEqual(result.error?.codes, [code]);
    assert.equal(result.output, undefined);
    assert.equal(ids.length, 2);
    for (const id of ids) assert.deepEqual((await sign(id)).error?.codes, ['invalidated']);
    exportMock.mock.restore();

    const { output: batch } = await host.invoke('key_store/key_store.generate', {
      input: { algorithm: 'ES256', count: 2, use: 'credential_binding' },
    });
    assert.equal(batch.length, 2);
    const refs = [...existing, ...batch];
    assert.equal(new Set(refs.map(ref => ref.id)).size, refs.length);
    for (const ref of refs) {
      const signed = await sign(ref.id);
      assert.equal(signed.output.encoding, 'raw');
      const publicKey = await crypto.subtle.importKey('jwk', ref.public, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
      assert(await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, publicKey, decode(signed.output.signature), message));
    }
  });
}

for (const failure of ['serialization', 'cancellation']) {
  test(`WASM bind_keys leaves failed keys unpublished after ${failure}`, async () => {
    const host = createHost('', {});
    const controller = new AbortController();
    let staged = [], injectFailure = true;
    const invoke = async (method, request, reenter, cancellation) => {
      const generate = method === 'key_store/key_store.allocate';
      assert.equal(typeof cancellation.deferKeyBatch, generate ? 'function' : 'undefined');
      const result = await host.invoke(method, request, reenter, cancellation);
      if (generate) {
        staged = result.output.map(ref => ref.id);
        if (injectFailure) {
          if (failure === 'serialization') result.circular = result;
          else controller.abort();
        }
      }
      return result;
    };
    const sign = id => host.invoke('key_store/key_store.sign', {
      input: { id, algorithm: 'ES256', message: encode(utf8('WASM bind_keys')) },
    });
    const wasi = new WASI({ version: 'preview1', args: [], env: {}, preopens: {}, returnOnExit: true });
    const wallet = await instantiateWallet(await readFile(wasmPath), wasi, invoke);
    const ports = { repository: 'repository', keys: 'key_store', http: 'http' };
    for (const name of Object.values(ports)) await wallet.register(name);
    const opened = await wallet.call(0, 'open', { repository_version: REPOSITORY_WIRE_VERSION, ports });
    assert(!opened.error, opened.error?.message);
    const [ref] = opened.output;
    const begun = await wallet.call(ref, 'issuances.begin', { credential_issuer: 'https://issuer.example', types: ['degree'] });
    assert(!begun.error, begun.error?.message);
    const [issuance] = begun.output;
    const bind = signal => wallet.call(ref, 'issuances.bind_keys', {
      issuance, spec: { algorithm: 'ES256', count: 2, use: 'credential_binding' },
    }, undefined, signal);

    const pending = bind(controller.signal);
    if (failure === 'serialization') await assert.rejects(pending, /circular structure/);
    else assert.deepEqual((await pending).error.codes, ['call_cancelled']);
    assert.equal(staged.length, 2);
    for (const id of staged) assert.deepEqual((await sign(id)).error?.codes, ['invalidated']);

    if (failure === 'cancellation') {
      const cancelledIDs = staged;
      injectFailure = false;
      const retry = await bind();
      assert(!retry.error, retry.error?.message);
      const [keys] = retry.output;
      assert.equal(keys.length, 2);
      assert.deepEqual(keys.map(key => key.id), staged);
      assert.equal(new Set([...cancelledIDs, ...staged]).size, 4);
      for (const key of keys) assert.equal((await sign(key.id)).output.encoding, 'raw');
      assert(!(await wallet.call(issuance, 'release')).error);
      assert(!(await wallet.call(ref, 'release')).error);
    }
  });
}

test('HTTP bytes above 128 KB round-trip and host errors are classified', async () => {
  const verifier = await startVerifier(wasmPath);
  try {
    const host = createHost(verifier.origin, verifier.fixture);
    const request = { input: { method: 'GET', url: typeURI } };
    const response = await host.invoke('http/http.round_trip', request);
    assert(!response.error, response.error?.message);
    const body = JSON.parse(new TextDecoder().decode(decode(response.output.body)));
    assert.equal(body.padding, 'x'.repeat(180000));
    const bytes = Uint8Array.from({ length: 200000 }, (_, index) => index % 251);
    assert.deepEqual(decode(encode(bytes)), bytes);
    const expired = new AbortController();
    expired.abort(new DOMException('deadline elapsed', 'TimeoutError'));
    assert.deepEqual((await host.invoke('http/http.round_trip', request, undefined, { signal: expired.signal })).error.codes, ['deadline_exceeded']);
    assert.deepEqual((await host.invoke('repository/repository.unknown', { repository_version: REPOSITORY_WIRE_VERSION, input: {} })).error.codes, ['unsupported']);
    assert.deepEqual((await host.invoke('invalid-registration', { input: {} })).error.codes, ['internal']);
  } finally { await verifier.close(); }
});

test('fetch failure returns an ABI error and a following wallet call succeeds', async () => {
  const verifier = await startVerifier(wasmPath);
  try {
    const host = createHost('http://127.0.0.1:9', verifier.fixture);
    const failure = await host.invoke('http/http.round_trip', { input: { method: 'GET', url: typeURI } });
    assert.deepEqual(failure.error.codes, ['unavailable']);
    assert.match(failure.error.message, /fetch/);
    const wallet = await instantiateWallet(await readFile(wasmPath), new WASI({ version: 'preview1', args: [], env: {}, preopens: {}, returnOnExit: true }), host.invoke);
    for (const name of ['repository', 'key_store', 'http', 'roots_of_trust']) await wallet.register(name);
    const opened = await wallet.call(0, 'open', { repository_version: REPOSITORY_WIRE_VERSION, ports: { repository: 'repository', keys: 'key_store', http: 'http', roots: 'roots_of_trust' } });
    assert(!opened.error);
    const ref = opened.output[0];
    const issued = await (await fetch(verifier.origin + '/credential', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"holder":null}' })).json();
    assert(!(await wallet.call(ref, 'credentials.import', { raw: issued.raw, format: 'dc+sd-jwt' })).error);
    assert.equal((await wallet.call(ref, 'credentials.list')).output[0].length, 1);
    assert.equal(host.calls['http.round_trip'], 2);
    assert(!(await wallet.call(ref, 'release')).error);
  } finally { await verifier.close(); }
});


test('repository version and required presence precede effects', async () => {
  const host = createHost('http://127.0.0.1', {});
  const input = { records: [], issuance_id: '', grant: { id: '', key_id: '', expect: 0, value: null, reference_only: false, join_version: 0 } };
  for (const version of [undefined, null, 0, 1, 2, true, 1.5, '1']) {
    const result = await host.invoke('repository/repository.add', { repository_version: version, input });
    assert(result.error, `accepted version ${version}`);
  }
  for (const field of Object.keys(input)) {
    const malformed = structuredClone(input); delete malformed[field];
    assert((await host.invoke('repository/repository.add', { repository_version: REPOSITORY_WIRE_VERSION, input: malformed })).error, `accepted omitted ${field}`);
  }
  for (const field of Object.keys(input.grant)) {
    const malformed = structuredClone(input); delete malformed.grant[field];
    assert((await host.invoke('repository/repository.add', { repository_version: REPOSITORY_WIRE_VERSION, input: malformed })).error, `accepted omitted grant ${field}`);
  }
  assert.equal((await host.invoke('repository/repository.add', { repository_version: REPOSITORY_WIRE_VERSION, input })).output, 0);
  assert.deepEqual((await host.invoke('repository/repository.list', { repository_version: REPOSITORY_WIRE_VERSION, input: {} })).output, []);
});

test('holder retirement respects live grants and fences re-add until acknowledged', async () => {
  const host = createHost('http://127.0.0.1', {});
  const call = (method, input = {}) => host.invoke('repository/repository.' + method, { repository_version: REPOSITORY_WIRE_VERSION, input });
  const fixture = JSON.parse(await readFile(new URL('../../abi/testdata/credential-record.json', import.meta.url), 'utf8'));
  const holder = { ...fixture, version: 0, added_version: 0, bound_key: 'shared', holder_public: null };
  const bearer = { ...holder, raw: encode(utf8('grant owner')), dataset: 'grant-owner', bound_key: '' };
  const empty = { id: '', key_id: '', expect: 0, value: null, reference_only: false, join_version: 0 };
  const add = (record, grant = empty) => call('add', { records: [record], grant, issuance_id: '' });
  const id = createHash('sha256').update(decode(holder.raw)).digest('base64url');
  const remove = async (method, extra = {}) => {
    const { output: record } = await call('get', { id });
    return call(method, { id, added_version: record.added_version, ...extra });
  };
  assert(!(await add(holder)).error);
  assert.deepEqual((await remove('delete', { retire_holder_key: true })).error.codes, ['malformed']);
  assert(!(await remove('delete')).error);
  assert.deepEqual((await call('list_pending_key_deletions')).output, []);
  assert(!(await add(holder)).error);
  const { output: version } = await add(bearer, { ...empty, id: 'grant', key_id: 'shared', value: 'YQ==' });
  assert(!(await remove('retire_credential')).error);
  assert.deepEqual((await call('list_pending_key_deletions')).output, []);
  const terminal = JSON.parse(await readFile(new URL('../../abi/testdata/issuance-end-request.json', import.meta.url), 'utf8'));
  terminal.record.BoundKeys = [{ id: 'shared', algorithm: 'ES256', public: generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey.export({ format: 'jwk' }) }];
  assert.deepEqual((await call('put_issuance_end', terminal)).output.end.holder_keys, []);
  assert(!(await call('delete_grant', { dataset: bearer.dataset, expect: version })).error);
  assert.deepEqual((await call('list_pending_key_deletions')).output, ['shared']);
  assert.deepEqual((await add(holder)).error.codes, ['conflict']);
  assert(!(await call('acknowledge_key_deletion', { id: 'shared' })).error);
  assert(!(await add(holder)).error);
  assert(!(await remove('retire_credential')).error);
  assert.deepEqual((await call('list_pending_key_deletions')).output, ['shared']);
  await call('acknowledge_key_deletion', { id: 'shared' });
  terminal.record.ID += '-pending';
  assert.deepEqual((await call('put_issuance_end', terminal)).output.end.holder_keys, ['shared']);
  assert.deepEqual((await add(holder)).error.codes, ['conflict']);
  assert.deepEqual((await add({ ...holder, bound_key: '' }, { ...empty, id: 'new', key_id: 'shared', value: 'YQ==' })).error.codes, ['conflict']);
  assert(!(await call('acknowledge_key_deletion', { id: 'shared' })).error);
  assert.deepEqual((await call('lookup_issuance_end', { id: terminal.record.ID })).output.end.holder_keys, ['shared']);
  assert(!(await call('acknowledge_issuance_key_deletions', { id: terminal.record.ID, holder_keys: ['shared'], grant_keys: [] })).error);
  assert(!(await add(holder)).error);
  assert(!(await remove('retire_credential')).error);
  terminal.record.ID += '-overlap';
  assert.deepEqual((await call('put_issuance_end', terminal)).output.end.holder_keys, ['shared']);
  assert(!(await call('acknowledge_key_deletion', { id: 'shared' })).error);
  assert.deepEqual((await call('lookup_issuance_end', { id: terminal.record.ID })).output.end.holder_keys, []);
});

test('terminal argument validation precedes existing decision arbitration', async () => {
  const host = createHost('http://127.0.0.1', {});
  const input = JSON.parse(await readFile(new URL('../../abi/testdata/issuance-end-request.json', import.meta.url), 'utf8'));
  assert((await host.invoke('repository/repository.put_issuance_end', { repository_version: REPOSITORY_WIRE_VERSION, input })).output.end.new_decision);
  for (const mutate of [
    r => { delete r.has_cause; }, r => { r.has_cause = false; }, r => { r.mode = 'unknown'; },
    r => { r.record.Policy.ClockSkew = -1; }, r => { r.record.NotBefore = '2026-01-01T00:00:00Z'; },
    r => { r.record.NotBefore = '0001-01-01T00:00:00.000000001Z'; },
    r => { r.record.Policy.Issuers = [{ CredentialIssuer: '', KeyResolution: 'x5c', Binding: 'unknown', Mapped: null }]; },
    r => { r.record.Issued = [{ ID: 'credential', BoundKey: '', PolicyDigest: 'different' }]; },
    r => { r.record.Refresh = { GrantID: 'grant', ConfigurationID: '', Dataset: 'dataset', Version: 0 }; },
  ]) {
    const malformed = structuredClone(input); mutate(malformed);
    assert((await host.invoke('repository/repository.put_issuance_end', { repository_version: REPOSITORY_WIRE_VERSION, input: malformed })).error, `invalid terminal argument accepted: ${JSON.stringify(malformed)}`);
  }
});

test('sample restart loses volatile terminal history and keeps Repository wire revision', async () => {
  const host = createHost('http://127.0.0.1', {});
  const input = JSON.parse(await readFile(new URL('../../abi/testdata/issuance-end-request.json', import.meta.url), 'utf8'));
  const request = { repository_version: REPOSITORY_WIRE_VERSION, input };
  const decided = await host.invoke('repository/repository.put_issuance_end', request);
  assert.equal(decided.error, undefined);
  const query = { repository_version: REPOSITORY_WIRE_VERSION, input: { id: input.record.ID } };
  assert.equal((await host.invoke('repository/repository.lookup_issuance_end', query)).output.ok, true);
  const fresh = createHost('http://127.0.0.1', {});
  assert.equal((await fresh.invoke('repository/repository.capabilities', { repository_version: REPOSITORY_WIRE_VERSION, input: {} })).output.repository_version, REPOSITORY_WIRE_VERSION);
  assert.equal((await fresh.invoke('repository/repository.lookup_issuance_end', query)).output.ok, false);
});


test('WASM transport reconstructs normalized holder metadata without numeric loss', async () => {
  const host = createHost('http://127.0.0.1', {});
  const record = JSON.parse(await readFile(new URL('../../abi/testdata/credential-record.json', import.meta.url), 'utf8'));
  record.version = record.added_version = 0; record.bound_key = 'historical'; record.format = 'dc+sd-jwt';
  record.raw = encode(utf8('holder transport'));
  record.verification.raw_digest = createHash('sha256').update(decode(record.raw)).digest('base64url');
  record.holder_public = generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' });
  record.holder_public = parseJSON('{"holder_public":' + JSON.stringify(record.holder_public).replace(/}$/, ',"history":{"large":9007199254740993,"precise":1.234567890123456789,"text":"<>&日本\\u2028"}}') + '}').holder_public;
  const expected = holderJSON(record.holder_public);
  const added = await host.invoke('repository/repository.add', { repository_version: REPOSITORY_WIRE_VERSION, input: { records: [record], grant: { id: '', key_id: '', expect: 0, value: null, reference_only: false, join_version: 0 }, issuance_id: '' } });
  assert(!added.error, JSON.stringify(added));
  const invoke = async (method, request, ...args) => method === 'format/format.parse' ? { output: { format: 'dc+sd-jwt', key_binding: { method: 'did', id: 'did:web:holder.example', public: generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }) }, key_locators: [{ key_id: 'issuer' }], status: record.status.map(check => check.reference) } } : host.invoke(method, request, ...args);
  const wallet = await instantiateWallet(await readFile(wasmPath), new WASI({ version: 'preview1', args: [], env: {}, preopens: {}, returnOnExit: true }), invoke);
  for (const name of ['repository', 'key_store', 'http', 'format']) await wallet.register(name);
  const opened = await wallet.call(0, 'open', { repository_version: REPOSITORY_WIRE_VERSION, ports: { repository: 'repository', keys: 'key_store', http: 'http' }, formats: [{ id: 'dc+sd-jwt', port: 'format' }] });
  assert(!opened.error, JSON.stringify(opened));
  try {
    const listed = await wallet.call(opened.output[0], 'credentials.list');
    assert(!listed.error, JSON.stringify(listed));
    assert.equal(holderJSON(listed.output[0][0].record.holder_public), expected);
  } finally { await wallet.call(opened.output[0], 'release'); }
});
