// One host process image of the durable recovery test:
//
//   node recovery.mjs issue|recover <dir> <wallet.wasm> <reference binary> [protected]
//
// Both phases open the same bbolt repository and file-backed key journal.
// The default scenario resumes an ordinary Flow and checks that a fresh
// admitted Flow is refused. The protected scenario restores the original
// admitted Flow from a checkpoint sealed before the holder reply was lost.

import { readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { openImage, must, ports } from './candidate.mjs';
import { startReference, openReference, control, repository } from './reference.mjs';
import { openKeyStore } from './keystore.mjs';
import { createIssuer, issuerURL, offerURL } from './issuer.mjs';
import { createIssuanceDriver, typeURI } from './host.mjs';
import { decode, encode, utf8 } from './bytes.mjs';
import { stringifyJSON } from './json.mjs';

const CANDIDATE = "2.0.0-admission.1";
const retryID = n => Buffer.alloc(32, n).toString('base64url');

const [phase, dir, wasmPath, binary, mode] = process.argv.slice(2);
const facts = join(dir, 'issue.json');
const reference = startReference(binary);
const ref = await openReference(reference, { repository_version: CANDIDATE, store: { kind: 'bolt', path: join(dir, 'wallet.db'), create: phase === 'issue' }, writer_generation: 0, clock: { kind: 'host' } });
const journalPath = join(dir, 'keys.json');
const keys = openKeyStore(journalPath, { create: phase === 'issue' });
// lose, when set, is the allocation whose reply the key store loses after it committed.
let lose;
const keyStore = {
  async invoke(method, request, reenter, cancellation) {
    if (method !== 'key_store/key_store.allocate' || !lose?.(request.input.id)) return keys.invoke(method, request, reenter, cancellation);
    lose = null;
    const committed = await keys.invoke(method, request, reenter, { signal: cancellation.signal });
    return committed.error ?? { error: { codes: ['call_cancelled'], message: 'the key store committed and its reply was lost' } };
  },
};
const issuer = await createIssuer();
const { transport, calls } = await openImage(await readFile(wasmPath), { process: reference, ref, keyStore, issuer });
const [wallet] = await must(transport, 0, 'open', { repository_version: CANDIDATE, ports, client_id: 'client', redirect_uri: 'https://wallet.example/callback' });
const { namespace } = await repository(reference, ref, CANDIDATE, 'repository.admission_namespace');
const allocate = async n => (await must(transport, wallet, 'issuances.allocate_admission', { request: { namespace, retry_id: retryID(n), not_after: new Date(Math.floor(Date.now() / 1000) * 1000 + 3600e3).toISOString().replace('.000Z', 'Z'), kind: 'initial', dataset: '' } }))[0];
const list = async () => (await must(transport, wallet, 'credentials.list'))[0].map(row => ({ id: row.id, dataset: row.record.dataset, bound_key: row.record.bound_key }));

const sign = async member => {
  const message = utf8(`signed after recovery by ${member.id}`);
  const signed = await keys.invoke('key_store/key_store.sign', { input: { id: member.id, algorithm: 'ES256', message: encode(message) } });
  if (signed.error) return { error: signed.error.codes };
  const publicKey = await crypto.subtle.importKey('jwk', member.public, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  return { verified: await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, publicKey, decode(signed.output.signature), message) };
};
const readJournal = async () => JSON.parse(await readFile(journalPath, 'utf8'));
const holderLost = async request => {
  let allocation;
  lose = id => id.endsWith('/holder') && (allocation = id);
  const error = await request();
  const file = await readJournal();
  return { error, id: allocation, refs: file.allocations[allocation].refs };
};
const crash = async summary => {
  await reference.kill();
  await new Promise(resolve => process.stdout.write(`${stringifyJSON(summary)}\n`, resolve));
  process.kill(process.pid, 'SIGKILL');
};
const close = async () => {
  await must(transport, wallet, 'release');
  await control(reference, ref, 'reference.release', {});
  await reference.close();
};

if (mode === 'protected') {
  const before = phase === 'recover' ? JSON.parse(await readFile(facts, 'utf8')) : undefined;
  const protection = {
    id: 'restart-fixture',
    key: await crypto.subtle.importKey('raw', decode(process.env.RECOVERY_TEST_KEY), 'AES-GCM', false, ['encrypt', 'decrypt']),
  };
  const driver = createIssuanceDriver(must.bind(null, transport), wallet, {
    walletID: 'recovery-fixture', namespace, protection, admission: before?.admission,
  });
  if (phase === 'issue') {
    await driver.prepare(Date.now(), 3600_000);
    const admission = await driver.allocate();
    await driver.receive(offerURL);
    await driver.requestToken();
    const checkpoint = await driver.pause();
    await writeFile(facts, stringifyJSON({ admission, checkpoint: encode(checkpoint) }));
    await driver.restore(checkpoint);
    const holder = await holderLost(() => driver.requestCredentials().catch(error => ({ codes: error.codes })));
    const journal = await readJournal();
    const pending = await repository(reference, ref, CANDIDATE, 'repository.get_admission', { admission: admission.ref });
    await crash({
      reference: reference.pid, namespace, holder, pending, records: await list(), calls,
      allocations: Object.keys(journal.allocations), keys: Object.keys(journal.keys),
    });
  } else {
    await driver.restore(decode(before.checkpoint));
    await driver.requestCredentials();
    const records = await list();
    const journal = await readJournal();
    const [record] = records;
    const holder = Object.entries(journal.allocations).find(([, entry]) => entry.refs.some(key => key.id === record.bound_key));
    const [allocation, entry] = holder;
    const id = allocation.slice('issuance/'.length, -'/holder'.length);
    const end = await repository(reference, ref, CANDIDATE, 'repository.lookup_issuance_end', { id });
    const verified = await sign(entry.refs.find(key => key.id === record.bound_key));
    await driver.pause();
    await close();
    console.log(stringifyJSON({
      reference: reference.pid, namespace, allocation, refs: entry.refs, records, end, verified, calls,
      allocations: Object.keys(journal.allocations), keys: Object.keys(journal.keys), tokenRequests: issuer.counts.token,
    }));
  }
} else if (phase === 'issue') {
  // A two-member batch in the same reference; one member is then deleted.
  // The ABI gives a batch no admission and a Flow no batch size, so this
  // batch is an ordinary issuance.
  const [issuance] = await must(transport, wallet, 'issuances.begin', { credential_issuer: issuerURL, types: [typeURI] });
  const [members] = await must(transport, wallet, 'issuances.bind_keys', { issuance, spec: { algorithm: 'ES256', count: 2, use: 'credential_binding' } });
  const credentials = await Promise.all(members.map(member => issuer.issue(member.public).then(raw => encode(utf8(raw)))));
  const [received] = await must(transport, wallet, 'issuances.receive_issued_batch', { issuance, batch: { format: 'dc+sd-jwt', credential_identifier: 'pair', configuration_id: 'identity', credentials } });
  const issued = await list();
  const removed = issued.find(row => row.bound_key === members[0].id);
  await must(transport, wallet, 'credentials.delete', { id: removed.id });

  // Two Flows lose their holder allocation reply after the key store
  // committed it. This scenario saves only the ordinary Flow.
  const [ordinary] = await must(transport, wallet, 'oid4vci.receive_offer', { offer_url: offerURL });
  await must(transport, ordinary, 'flow.request_token', { tx_code: '' });
  const ordinaryHolder = await holderLost(async () => (await transport.call(ordinary, 'flow.request_credentials', {})).error);
  const [checkpoint] = await must(transport, ordinary, 'flow.checkpoint');
  const pending = await allocate(2);
  const [admitted] = await must(transport, wallet, 'oid4vci.receive_offer_admitted', { offer_url: offerURL, admission: pending.admission.ref });
  await must(transport, admitted, 'flow.request_token', { tx_code: '' });
  const admittedHolder = await holderLost(async () => (await transport.call(admitted, 'flow.request_credentials', {})).error);
  const result = {
    namespace, members, removed: removed.id, received, ordinaryHolder, admittedHolder, checkpoint, pending: pending.admission.ref, admission: await repository(reference, ref, CANDIDATE, 'repository.get_admission', { admission: pending.admission.ref }),
    records: await list(), keyFile: await readJournal(), calls, keyCalls: keys.calls,
  };
  await writeFile(facts, stringifyJSON(result));
  // A crash: the reference process dies without a release, and this process
  // writes its summary and dies holding its Wallet. A graceful exit here can
  // deadlock in Node's teardown while the Wallet's stacks are live.
  await crash({ phase, reference: reference.pid, records: result.records, ordinaryHolder, admittedHolder, admission: result.admission });
} else {
  const before = JSON.parse(await readFile(facts, 'utf8'));
  const recovered = { phase, reference: reference.pid, namespace: namespace === before.namespace };
  await must(transport, wallet, 'wallet.reconcile_key_cleanup');
  const [restored] = await must(transport, wallet, 'oid4vci.restore', { raw: before.checkpoint });
  recovered.restored = (await must(transport, restored, 'flow.request_credentials'))[0];
  // This branch starts a fresh Flow without saved state. The reserved
  // occurrence belongs to the original child.
  const [admitted] = await must(transport, wallet, 'oid4vci.receive_offer_admitted', { offer_url: offerURL, admission: before.pending });
  await must(transport, admitted, 'flow.request_token', { tx_code: '' });
  recovered.admitted = (await transport.call(admitted, 'flow.request_credentials', {})).error;
  recovered.records = await list();
  recovered.removedMember = await sign(before.members[0]);
  recovered.keptMember = await sign(before.members[1]);
  recovered.keyFile = await readJournal();
  recovered.admission = await repository(reference, ref, CANDIDATE, 'repository.get_admission', { admission: before.pending });
  recovered.calls = calls;
  recovered.keyCalls = keys.calls;
  await must(transport, restored, 'release');
  await must(transport, admitted, 'release');
  await close();
  console.log(stringifyJSON(recovered));
}
