// The Node host over the native reference Repository, through the real
// Wallet WASM callback path. Set WALLET_CANDIDATE_WASM to a reactor built
// with the vcknots_admission_candidate tag and REFERENCE_BIN to the
// reference command of this module, built with the same tag.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { openImage, must, ports } from './candidate.mjs';
import { startReference, openReference, control, repository } from './reference.mjs';
import { openKeyStore } from './keystore.mjs';
import { createIssuer, offerURL } from './issuer.mjs';
import { createHost } from './host.mjs';
import { REPOSITORY_WIRE_VERSION } from './repository.mjs';
import { instantiateWallet } from './transport.mjs';
import { WASI } from 'node:wasi';

const wasmPath = process.env.WALLET_CANDIDATE_WASM, binary = process.env.REFERENCE_BIN;
const skip = !wasmPath || !binary ? 'set WALLET_CANDIDATE_WASM and REFERENCE_BIN' : false;
const CANDIDATE = "2.0.0-admission.1";
const retryID = n => Buffer.alloc(32, n).toString('base64url');
const notAfter = () => new Date(Math.floor(Date.now() / 1000) * 1000 + 3600e3).toISOString().replace('.000Z', 'Z');
const bytes = skip ? null : await readFile(wasmPath);

// session starts a reference process with one open reference and a Wallet
// over it. store is memory, or bolt in a new directory. exchanges records
// each forwarded call the process answered, with the reference's own answer
// even where a hook then loses it.
async function session(t, { version = CANDIDATE, walletVersion = version, store = 'memory', hooks } = {}) {
  const dir = await mkdtemp(join(tmpdir(), 'wallet-reference-'));
  const process = startReference(binary);
  t.after(async () => { await process.close(); await rm(dir, { recursive: true }); });
  const ref = await openReference(process, {
    repository_version: version, writer_generation: 0, clock: { kind: 'host' },
    store: store === 'memory' ? { kind: 'memory' } : { kind: 'bolt', path: join(dir, 'wallet.db'), create: true },
  });
  const keyStore = openKeyStore(join(dir, 'keys.json'), { create: true });
  const issuer = await createIssuer();
  const exchanges = [];
  const recorded = send => async (method, request, signal) => {
    const answer = await send(method, request, signal);
    exchanges.push({ method, request: JSON.parse(request), answer: JSON.parse(answer) });
    return answer;
  };
  const forward = hooks?.repository ?? ((method, request, signal, send) => send(method, request, signal));
  const image = await openImage(bytes, { process, ref, keyStore, issuer, hooks: { repository: (method, request, signal, send) => forward(method, request, signal, recorded(send)) } });
  const opened = await image.transport.call(0, 'open', { repository_version: walletVersion, ports, client_id: 'client', redirect_uri: 'https://wallet.example/callback' });
  const wallet = opened.output?.[0];
  t.after(() => wallet && image.transport.call(wallet, 'release'));
  const read = (method, input) => repository(process, ref, version, method, input);
  return { process, ref, dir, keyStore, issuer, exchanges, requests: new Map(), ...image, opened, wallet, read };
}

// allocate sends creation request n, built once per session, so that every
// retry of n is the same request.
async function allocate(s, n, extra = {}, deadline, signal) {
  if (!s.requests.has(n)) {
    const { namespace } = await s.read('repository.admission_namespace');
    s.requests.set(n, { namespace, retry_id: retryID(n), not_after: notAfter(), kind: 'initial', dataset: '', ...extra });
  }
  return s.transport.call(s.wallet, 'issuances.allocate_admission', { request: s.requests.get(n) }, deadline, signal);
}

// creations lists what the reference answered to each allocation of n: its
// creation outcome, or its refusal codes. It also checks that every one sent
// the same creation request.
function creations(s, n) {
  const sent = s.exchanges.filter(e => e.method === 'repository.allocate_admission' && e.request.input.request.retry_id === retryID(n));
  for (const e of sent) assert.deepEqual(e.request.input.request, sent[0].request.input.request);
  return sent.map(e => e.answer.output?.creation ?? e.answer.error.codes);
}

async function issueAdmitted(s, admission) {
  const [flow] = await must(s.transport, s.wallet, 'oid4vci.receive_offer_admitted', { offer_url: offerURL, admission });
  await must(s.transport, flow, 'flow.request_token', { tx_code: '' });
  const outcome = await s.transport.call(flow, 'flow.request_credentials', {});
  return { flow, outcome };
}

const listed = async s => (await must(s.transport, s.wallet, 'credentials.list'))[0];

test('a candidate Wallet refuses a Repository that does not serve its revision and never falls back', { skip }, async t => {
  // The sample host keeps validating its own revision.
  const host = createHost('http://127.0.0.1', {});
  const wallet = await instantiateWallet(bytes, new WASI({ version: 'preview1', args: [], env: {}, preopens: {}, returnOnExit: true }), host.invoke);
  for (const name of ['repository', 'key_store', 'http']) await wallet.register(name);
  const sample = await wallet.call(0, 'open', { repository_version: CANDIDATE, ports: { repository: 'repository', keys: 'key_store', http: 'http' } });
  assert(sample.error, 'the sample Repository accepted the candidate revision');
  assert.deepEqual(Object.keys(host.calls).filter(m => m.startsWith('repository.')), ['repository.capabilities']);

  // A reference opened at the ordinary revision refuses the candidate Wallet.
  const ordinary = await session(t, { version: REPOSITORY_WIRE_VERSION, walletVersion: CANDIDATE });
  assert(ordinary.opened.error, 'an ordinary reference served a candidate Wallet');
  assert.deepEqual(ordinary.process.received.filter(m => m.startsWith('repository.')), ['repository.capabilities']);

  // A reference process that is gone leaves the Wallet without a Repository.
  const dir = await mkdtemp(join(tmpdir(), 'wallet-reference-'));
  t.after(() => rm(dir, { recursive: true }));
  const process = startReference(binary);
  const ref = await openReference(process, { repository_version: CANDIDATE, writer_generation: 0, clock: { kind: 'host' }, store: { kind: 'memory' } });
  await process.kill();
  const image = await openImage(bytes, { process, ref, keyStore: openKeyStore(join(dir, 'keys.json'), { create: true }), issuer: await createIssuer() });
  const gone = await image.transport.call(0, 'open', { repository_version: CANDIDATE, ports, client_id: 'client', redirect_uri: 'https://wallet.example/callback' });
  assert(gone.error?.codes.includes('unavailable'), JSON.stringify(gone));
});

test('a completed admission is visible to ordinary reads, and a refresh rotates its grant', { skip }, async t => {
  const s = await session(t, { store: 'bolt' });
  assert(!s.opened.error, JSON.stringify(s.opened));
  const [{ admission }] = (await allocate(s, 1)).output;
  const { flow, outcome } = await issueAdmitted(s, admission.ref);
  assert(!outcome.error, JSON.stringify(outcome));
  await must(s.transport, flow, 'release');
  const [row] = await listed(s);
  assert.equal(row.record.dataset.length > 0, true);
  const stored = await s.read('repository.list');
  assert.deepEqual(stored.map(record => record.raw), [row.record.raw]);
  const grant = await s.read('repository.lookup_grant', { dataset: row.record.dataset });
  assert.equal(grant.ok, true, JSON.stringify(grant));

  const [{ admission: refresh }] = (await allocate(s, 2, { kind: 'refresh', dataset: row.record.dataset })).output;
  const [next] = await must(s.transport, s.wallet, 'oid4vci.begin_refresh_admitted', { admission: refresh.ref });
  await must(s.transport, next, 'flow.request_credentials');
  await must(s.transport, next, 'release');
  const rotated = await s.read('repository.lookup_grant', { dataset: row.record.dataset });
  assert.equal(rotated.grant.id, grant.grant.id);
  assert(BigInt(rotated.grant.version) > BigInt(grant.grant.version), `grant version ${grant.grant.version} -> ${rotated.grant.version}`);
  for (const method of ['repository.allocate_admission', 'repository.reserve_target', 'repository.claim_target_dispatch', 'repository.add_admitted', 'repository.put_admitted_refresh_grant']) {
    assert(s.calls[method] > 0, `${method} never crossed the Wallet callback`);
  }
});

test('a reply lost after the reference committed replays exactly on retry', { skip }, async t => {
  const lose = new Set(['repository.allocate_admission', 'repository.add_admitted']);
  const s = await session(t, { store: 'bolt', hooks: {
    async repository(method, request, signal, send) {
      const answer = await send(method, request, signal);
      if (!lose.delete(method)) return answer;
      return JSON.stringify({ error: { codes: ['unavailable'], message: `the host lost the ${method} reply` } });
    },
  } });
  const sent = method => s.exchanges.filter(e => e.method === method);
  const first = await allocate(s, 1);
  assert.deepEqual(first.error?.codes, ['unavailable']);
  const retried = await allocate(s, 1);
  assert(!retried.error, JSON.stringify(retried));
  assert.deepEqual(creations(s, 1), ['created', 'replayed']);
  const [created, replayed] = sent('repository.allocate_admission').map(e => e.answer.output.result);
  assert.deepEqual(replayed, created);
  assert.deepEqual(retried.output[0], created);
  await allocate(s, 2);
  assert.deepEqual(creations(s, 2), ['created']);
  assert.equal(sent('repository.allocate_admission').at(-1).answer.output.result.admission.ref.id, 'a/2');

  const { flow, outcome } = await issueAdmitted(s, retried.output[0].admission.ref);
  assert.deepEqual(outcome.error?.codes, ['unavailable']);
  const [committed] = sent('repository.add_admitted');
  assert.equal(committed.answer.output.outcome, 'committed');
  const credentialRequests = s.issuer.counts.credential;
  const httpCalls = s.calls['http.round_trip'];
  // The host resends the exact request whose reply it lost.
  const exact = JSON.parse(await s.process.call(s.ref, 'repository.add_admitted', JSON.stringify(committed.request)));
  assert.deepEqual(exact.output, { ...committed.answer.output, outcome: 'replayed' });
  const id = committed.request.input.issuance_id;
  assert.equal((await s.read('repository.lookup_issuance_end', { id })).ok, false);
  const again = await s.transport.call(flow, 'flow.request_credentials', {});
  assert(!again.error, JSON.stringify(again));
  assert.equal(s.issuer.counts.credential, credentialRequests);
  assert.equal(s.calls['http.round_trip'], httpCalls);
  assert.equal(s.calls['repository.add_admitted'], 1);
  const ends = sent('repository.put_issuance_end_admitted');
  assert.equal(ends.length, 1);
  const { end, transition } = ends[0].answer.output;
  assert.equal(transition, false);
  assert.equal(end.new_decision, true);
  assert.equal(end.state, 'completed');
  const decision = await s.read('repository.lookup_issuance_end', { id });
  assert.equal(decision.ok, true);
  assert.deepEqual(decision.end, { ...end, new_decision: false });
  const rows = await listed(s);
  assert.equal(rows.length, 1, JSON.stringify(rows));
  assert.deepEqual((await s.read('repository.list')).map(r => r.raw), rows.map(r => r.record.raw));
});

test('a deadline that passes before the reference decides is refused by the reference with no effect', { skip }, async t => {
  let held;
  const s = await session(t, { hooks: {
    async repository(method, request, signal, send) {
      if (method === 'repository.allocate_admission' && held) await held;
      return send(method, request, signal);
    },
  } });
  const deadline = Date.now() + 200;
  held = new Promise(resolve => setTimeout(resolve, 400));
  const refused = await allocate(s, 1, {}, deadline);
  held = null;
  assert(refused.error?.codes.includes('deadline_exceeded'), JSON.stringify(refused));
  assert(!(await allocate(s, 1)).error);
  // The same request then creates the admission: the refused one wrote nothing.
  assert.deepEqual(creations(s, 1), [['unavailable', 'deadline_exceeded'], 'created']);
});

test('a caller cancellation reaches the reference process before its effect', { skip }, async t => {
  // A call the caller cancels while the host still holds it never leaves the host.
  let gate;
  const parent = await session(t, { hooks: {
    async repository(method, request, signal, send) {
      if (method === 'repository.allocate_admission' && gate) await gate;
      return send(method, request, signal);
    },
  } });
  const early = new AbortController();
  gate = new Promise(resolve => early.signal.addEventListener('abort', resolve));
  const pending = allocate(parent, 1, {}, Date.now() + 60_000, early.signal);
  setTimeout(() => early.abort(), 20);
  assert.deepEqual((await pending).error?.codes, ['call_cancelled']);
  gate = null;
  assert(!parent.process.received.includes('repository.allocate_admission'));
  assert(!(await allocate(parent, 1)).error);
  // The first answer is the host's own; only the retry reached the process.
  assert.deepEqual(creations(parent, 1), [['call_cancelled'], 'created']);
  assert.equal(parent.process.received.filter(m => m === 'repository.allocate_admission').length, 1);

  // The process accepted the call and holds it; the cancellation reaches the
  // call's context there, and the reference refuses before its effect, well
  // before the deadline.
  const s = await session(t);
  const held = s.process.hold('repository.allocate_admission');
  const controller = new AbortController();
  const started = Date.now();
  const call = allocate(s, 1, {}, started + 60_000, controller.signal);
  await held;
  controller.abort();
  const refused = await call;
  assert(Date.now() - started < 30_000);
  assert(refused.error?.codes.includes('call_cancelled'), JSON.stringify(refused));
  assert(!(await allocate(s, 1)).error);
  assert.deepEqual(creations(s, 1), [['unavailable', 'call_cancelled'], 'created']);
});

test('a cancellation ends a reference open that waits on its file lock', { skip }, async t => {
  const dir = await mkdtemp(join(tmpdir(), 'wallet-reference-'));
  const process = startReference(binary);
  t.after(async () => { await process.close(); await rm(dir, { recursive: true }); });
  const store = create => ({ repository_version: CANDIDATE, writer_generation: 0, clock: { kind: 'host' }, store: { kind: 'bolt', path: join(dir, 'wallet.db'), create } });
  const holder = await openReference(process, store(true));
  const controller = new AbortController();
  const started = Date.now();
  const waiting = process.call(0n, 'reference.open', JSON.stringify({ input: store(false), deadline_ms: started + 60_000 }), controller.signal);
  setTimeout(() => controller.abort(), 100);
  const answer = JSON.parse(await waiting);
  assert.deepEqual(answer.error?.codes, ['unavailable', 'call_cancelled'], JSON.stringify(answer));
  assert(Date.now() - started < 10_000, `the open ran ${Date.now() - started} ms`);
  await control(process, holder, 'reference.release', {});
  const reopened = await openReference(process, store(false));
  await control(process, reopened, 'reference.release', {});
});

test('after the Wallet, reference process and key store each reopen, an ordinary Flow continues from its checkpoint and an admitted occurrence stays reserved and refuses a restart', { skip, timeout: 240_000 }, async t => {
  const dir = await mkdtemp(join(tmpdir(), 'wallet-recovery-'));
  t.after(() => rm(dir, { recursive: true }));
  // run starts one phase in a new process. The issue phase ends as a crash,
  // killed after it wrote its summary; the recover phase exits normally.
  const run = async phase => {
    const child = promisify(execFile)(globalThis.process.execPath, [new URL('recovery.mjs', import.meta.url).pathname, phase, dir, wasmPath, binary], { timeout: 100_000 });
    const { stdout } = phase === 'issue'
      ? await child.then(() => assert.fail('the issue phase exited instead of crashing'), error => { assert.equal(error.signal, 'SIGKILL', String(error)); return error; })
      : await child;
    return JSON.parse(stdout.trim().split('\n').pop());
  };
  const issued = await run('issue');
  const before = JSON.parse(await readFile(join(dir, 'issue.json'), 'utf8'));
  const recovered = await run('recover');
  assert.notEqual(issued.reference, recovered.reference);
  assert.equal(recovered.namespace, true);
  const { ordinaryHolder, admittedHolder } = before;
  assert.deepEqual(ordinaryHolder.error.codes, ['call_cancelled']);
  assert.deepEqual(admittedHolder.error.codes, ['call_cancelled']);
  assert.notEqual(ordinaryHolder.id, admittedHolder.id);
  const allocations = recovered.keyFile.allocations;

  // The deleted member's key retired only after the reopen; the kept one still signs.
  const batch = Object.values(before.keyFile.allocations).find(a => a.refs.some(ref => ref.id === before.members[0].id));
  assert.deepEqual(batch.retired, []);
  assert.deepEqual(recovered.removedMember, { error: ['invalidated'] });
  assert.deepEqual(recovered.keptMember, { verified: true });
  assert.equal(recovered.keyCalls['key_store.retire'], 1);

  // The ordinary Flow, restored from its checkpoint, binds exactly the one
  // key its own lost reply allocated before the restart.
  assert.equal(ordinaryHolder.refs.length, 1);
  assert.deepEqual(allocations[ordinaryHolder.id].refs, ordinaryHolder.refs);
  const restored = recovered.records.filter(row => !before.records.some(old => old.id === row.id));
  assert.deepEqual(restored.map(row => row.bound_key), [ordinaryHolder.refs[0].id]);
  assert.deepEqual(recovered.records.map(row => row.id).sort(), [...before.records.map(row => row.id), restored[0].id].sort());
  assert(!recovered.records.some(row => row.id === before.removed));

  // No checkpoint carries the admitted Flow. Its admission stays
  // recovery-pending with its own holder allocation intact and unbound; a
  // new attempt is refused before it allocates a holder key of its own.
  assert.deepEqual(recovered.admitted.codes, ['conflict']);
  assert.equal(recovered.admission.status, 'active');
  assert.equal(recovered.admission.recovery_pending, true);
  assert.deepEqual(allocations[admittedHolder.id], { ...before.keyFile.allocations[admittedHolder.id], refs: admittedHolder.refs });
  assert.equal(allocations[admittedHolder.id].released, false);
  assert(!recovered.records.some(row => admittedHolder.refs.some(ref => ref.id === row.bound_key)));
  assert.deepEqual(Object.keys(allocations).filter(id => id.endsWith('/holder') && !before.keyFile.allocations[id]), []);
});

test('a reference process that cannot start fails every call and hold', { skip }, async () => {
  const process = startReference(join(tmpdir(), 'no-such-reference', 'reference'));
  await assert.rejects(process.call(0n, 'reference.open', '{"input":{}}'), /reference process failed: .*ENOENT/);
  await assert.rejects(process.hold('reference.open'), /reference process failed/);
  assert.match((await process.exited).cause, /ENOENT/);
});

test('the end of input answers a held call and ends the process', { skip }, async () => {
  const process = startReference(binary);
  const open = JSON.stringify({ input: { repository_version: CANDIDATE, writer_generation: 0, clock: { kind: 'host' }, store: { kind: 'memory' } }, deadline_ms: Date.now() + 60_000 });
  const held = process.hold('reference.open');
  const call = process.call(0n, 'reference.open', open);
  await held;
  // A hold the process has not matched yet fails when the process ends.
  const unmatched = process.hold('repository.list');
  const exited = process.close();
  assert.deepEqual(JSON.parse(await call).error?.codes, ['unavailable', 'call_cancelled']);
  await assert.rejects(unmatched, /exited with 0/);
  assert.equal((await exited).cause, 'reference process exited with 0');
  await assert.rejects(process.call(0n, 'reference.open', open), /exited with 0/);
});

test('a held call ends at its deadline, and a killed process fails the calls it holds', { skip }, async () => {
  const process = startReference(binary);
  const open = deadline => JSON.stringify({ input: { repository_version: CANDIDATE, writer_generation: 0, clock: { kind: 'host' }, store: { kind: 'memory' } }, deadline_ms: deadline });
  let held = process.hold('reference.open');
  const started = Date.now();
  const expired = process.call(0n, 'reference.open', open(started + 150));
  await held;
  assert.deepEqual(JSON.parse(await expired).error?.codes, ['unavailable', 'deadline_exceeded']);
  assert(Date.now() - started < 10_000);
  held = process.hold('reference.open');
  const stuck = process.call(0n, 'reference.open', open(Date.now() + 60_000));
  await held;
  process.kill();
  await assert.rejects(stuck, /exited with SIGKILL/);
});

test('a second hold of a method is refused, and the end of the process settles the first', { skip }, async () => {
  const process = startReference(binary);
  const outcomes = [];
  const track = (name, promise) => promise.then(() => outcomes.push(`${name} held`), error => outcomes.push(`${name}: ${error.message}`));
  const first = track('first', process.hold('repository.list'));
  const second = track('second', process.hold('repository.list'));
  await second;
  assert.deepEqual(outcomes, ['second: a hold of repository.list is already pending']);
  await process.close();
  await first;
  assert.deepEqual(outcomes, ['second: a hold of repository.list is already pending', 'first: reference process exited with 0']);
});
