import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { openImage, must, ports } from './candidate.mjs';
import { createIssuer, offerURL } from './issuer.mjs';
import { parseJSON, stringifyJSON } from './json.mjs';
import { openKeyStore } from './keystore.mjs';
import { control, repository, startReference } from './reference.mjs';

const fixture = process.env.WALLET_PROTECTED_REFRESH_CONFIG;
const lookup = 'repository.lookup_grant_members';

test('Wasm captures and refreshes an issued grant over the protected reference', {
  skip: !fixture && 'run TestHostedProtectedRefresh for the protected fixture',
}, async () => {
  const config = JSON.parse(fixture);
  const reference = startReference(process.env.REFERENCE_BIN);
  try {
    const open = input => control(reference, 0n, 'reference.open_protected', input);
    await assert.rejects(open({ ...config, writer_generation: config.writer_generation + 1 }),
      error => error.codes?.includes('stale_writer'));
    const { reference: ref } = await open(config);
    const read = (method, input) => repository(reference, ref, config.repository_version, method, input);
    const keyStore = openKeyStore(join(dirname(config.store.path), 'keys.json'), { create: true });
    const bytes = await readFile(process.env.WALLET_CANDIDATE_WASM);
    let mismatch = false;
    const { transport, calls } = await openImage(bytes, { process: reference, ref, keyStore, issuer: await createIssuer(), hooks: {
      async repository(method, request, signal, send) {
        const answer = await send(method, request, signal);
        if (!mismatch || method !== lookup) return answer;
        const reply = parseJSON(answer);
        reply.output.records[0].dataset = 'unrelated';
        return stringifyJSON(reply);
      },
    } });
    const [wallet] = await must(transport, 0, 'open', {
      repository_version: config.repository_version, ports, client_id: 'client', redirect_uri: 'https://wallet.example/callback',
    });
    const deadline = new Date(Math.floor(Date.now() / 1000) * 1000 + 3600e3).toISOString().replace('.000Z', 'Z');
    const [{ admission }] = await must(transport, wallet, 'issuances.allocate_admission', { request: {
      namespace: config.namespace, retry_id: Buffer.alloc(32, 1).toString('base64url'), not_after: deadline, kind: 'initial', dataset: '',
    } });
    const [flow] = await must(transport, wallet, 'oid4vci.receive_offer_admitted', { offer_url: offerURL, admission: admission.ref });
    await must(transport, flow, 'flow.request_token', { tx_code: '' });
    await must(transport, flow, 'flow.request_credentials');
    await must(transport, flow, 'release');

    const [[{ record }]] = await must(transport, wallet, 'credentials.list');
    const { dataset } = record;
    const { grant, ok } = await read('repository.lookup_grant', { dataset });
    assert.equal(ok, true);
    for (const method of Object.keys(calls)) delete calls[method];
    const [issuance, capture] = await must(transport, wallet, 'issuances.begin_refresh', { dataset });
    assert.deepEqual(calls, { 'repository.capabilities': 1, [lookup]: 1 });
    assert.deepEqual(capture.grant, grant);
    assert.deepEqual(capture.datasets, [{ id: dataset, issuance: record.issuance }]);
    await must(transport, issuance, 'release');

    for (const method of Object.keys(calls)) delete calls[method];
    mismatch = true;
    const refused = await transport.call(wallet, 'oid4vci.begin_refresh', { dataset });
    assert(refused.error?.codes.includes('credential_malformed'), JSON.stringify(refused));
    assert(refused.output == null || refused.output[0] == null, JSON.stringify(refused));
    assert.deepEqual(calls, { 'repository.capabilities': 1, [lookup]: 1 });
    mismatch = false;

    for (const method of Object.keys(calls)) delete calls[method];
    const [refresh] = await must(transport, wallet, 'oid4vci.begin_refresh', { dataset });
    assert.equal(Object.keys(calls).find(method => method !== 'repository.capabilities'), lookup);
    assert.equal(calls[lookup], 1);
    assert.equal(calls['repository.lookup_grant'], undefined);
    assert.equal(calls['repository.list'], undefined);
    await must(transport, refresh, 'flow.request_credentials');
    await must(transport, refresh, 'release');
    const rotated = (await read('repository.lookup_grant', { dataset })).grant;
    assert.equal(rotated.id, grant.id);
    assert(BigInt(rotated.version) > BigInt(grant.version));
    await must(transport, wallet, 'release');
    await control(reference, ref, 'reference.release', {});
  } finally {
    await reference.close();
  }
});
