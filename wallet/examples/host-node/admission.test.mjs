import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createAdmissionHost, decide, formatInstant, parseInstant, parseRequest, wireJSON } from './admission.mjs';
import { createRepository, REPOSITORY_WIRE_CONTRACT, REPOSITORY_WIRE_VERSION } from './repository.mjs';

const fixture = parseRequest(await readFile(new URL('../../abi/testdata/admission-candidate/cases.json', import.meta.url), 'utf8'));
// Cases name their states; each distinct state is stored once.
const stateNamed = name => {
  assert(Object.hasOwn(fixture.states, name), `unknown fixture state ${name}`);
  return fixture.states[name];
};
fixture.cases = fixture.cases.map(c => ({ ...c, before: stateNamed(c.before), after: stateNamed(c.after) }));
const version = Number(fixture.candidate_version);
const clockOf = c => () => (c.clock === null ? null : parseInstant(c.clock));
const requestText = c => c.request_text ?? wireJSON(c.request);
// Only decisions that use time read the clock; reads and the refresh CAS never do.
const timed = new Set(['repository.allocate_admission', 'repository.update_admission_status', 'repository.add_admitted']);
const withoutMessage = response => (response.error ? { error: { codes: response.error.codes } } : response);

for (const c of fixture.cases) {
  test(`fixture: ${c.name}`, async () => {
    let reads = 0;
    const clock = clockOf(c);
    const host = createAdmissionHost(c.before, version, () => (reads++, clock()));
    const response = withoutMessage(parseRequest(await host.handle(c.method, requestText(c))));
    assert.deepEqual(response, c.response);
    assert.deepEqual(host.state(), c.after, 'a refusal or read leaves the state unchanged');
    assert(reads <= (timed.has(c.method) && c.refusal !== 'request' ? 1 : 0), `clock read ${reads} times`);
  });
}

test('uint64 and nanosecond values stay exact', async () => {
  const c = fixture.cases.find(c => c.name.startsWith('allocate initial creates'));
  const host = createAdmissionHost(c.before, version, clockOf(c));
  const text = await host.handle(c.method, requestText(c));
  assert.match(text, /"generation":18446744073709551615[,}]/);
  assert.match(text, /"id":"a\/18446744073709551614"/);
  assert.match(text, /"deadline":"2026-12-07T15:00:00.12345679Z"/);
  assert.equal(host.state().reservations[Object.keys(host.state().reservations)[0]].version, 18446744073709550616n);
  for (const instant of ['0001-01-01T00:00:00Z', '9999-12-31T23:59:59.999999999Z', '1969-12-31T23:59:59.000000001Z', '2026-12-07T14:00:00.1Z']) {
    assert.equal(formatInstant(parseInstant(instant)), instant);
  }
  for (const instant of ['2026-02-30T00:00:00Z', '2026-12-07T14:00:00.10Z', '2026-12-07T14:00:00+00:00', '0000-01-01T00:00:00Z']) {
    assert.throws(() => parseInstant(instant), { abiCode: 'malformed' });
  }
});

test('decide returns the output and the next state separately and never mutates its input', () => {
  const c = fixture.cases.find(c => c.name === 'admit commits expiry at the deadline');
  const before = structuredClone(c.before);
  const request = parseRequest(requestText(c));
  const [output, next] = decide(c.method, before, request.input, {}, clockOf(c));
  assert.deepEqual(before, c.before);
  assert.equal(output.result.status, 'expired');
  assert.deepEqual(next, c.after);
  const refused = fixture.cases.find(c => c.name === 'stale writer generation is refused');
  assert.throws(() => decide(refused.method, before, parseRequest(requestText(refused)).input, {}, clockOf(refused)), { abiCode: 'stale_writer' });
  assert.deepEqual(before, c.before);
});

test('concurrent Adds for one issuance commit once after their last await', async () => {
  const c = fixture.cases.find(c => c.name === 'add activates the reserved grant');
  const host = createAdmissionHost(c.before, version, clockOf(c));
  const other = parseRequest(requestText(c));
  other.input.records[0].raw = 'AP4=';
  const responses = await Promise.all([host.handle(c.method, requestText(c)), host.handle(c.method, wireJSON(other))]);
  const outcomes = responses.map(text => parseRequest(text)).map(r => r.output?.outcome ?? r.error.codes[0]).sort();
  assert.deepEqual(outcomes, ['committed', 'conflict']);
  assert.equal(Object.keys(host.state().records).length, 1);
});

test('the clock sample, decision and write happen in one synchronous step', async () => {
  const c = fixture.cases.find(c => c.name === 'add activates the reserved grant');
  let host, seen;
  host = createAdmissionHost(c.before, version, () => {
    // The first task that can run after the sample must see the committed write.
    queueMicrotask(() => { seen = host.state(); });
    return parseInstant(c.clock);
  });
  await host.handle(c.method, requestText(c));
  assert.deepEqual(seen, c.after);
});

test('a cancelled call refuses before it decides and leaves the state unchanged', async () => {
  const c = fixture.cases.find(c => c.name === 'add activates the reserved grant');
  const host = createAdmissionHost(c.before, version, clockOf(c));
  const controller = new AbortController();
  const pending = host.handle(c.method, requestText(c), { signal: controller.signal });
  controller.abort(); // the record digests are still pending
  assert.deepEqual(parseRequest(await pending).error.codes, ['call_cancelled']);
  assert.deepEqual(host.state(), c.before);
});

test('the shipped Repository host advertises its own revision and refuses candidate calls', async () => {
  assert(version > REPOSITORY_WIRE_VERSION, 'the fixture revision follows the ordinary revision');
  const repository = createRepository();
  assert.deepEqual(await repository('repository.capabilities', { repository_version: REPOSITORY_WIRE_VERSION, input: {} }), {
    contract: REPOSITORY_WIRE_CONTRACT, repository_version: REPOSITORY_WIRE_VERSION,
  });
  for (const c of fixture.cases.filter(c => c.request)) {
    const request = parseRequest(requestText(c));
    await assert.rejects(repository(c.method, request), error => ['schema', 'unsupported', 'malformed'].includes(error.abiCode));
    await assert.rejects(repository(c.method, { ...request, repository_version: REPOSITORY_WIRE_VERSION }), error => ['unsupported', 'malformed'].includes(error.abiCode));
  }
});

test('a candidate host refuses the ordinary revision', async () => {
  const c = fixture.cases.find(c => c.name === 'admit reports an active admission');
  const host = createAdmissionHost(c.before, version, clockOf(c));
  const request = { ...parseRequest(requestText(c)), repository_version: BigInt(REPOSITORY_WIRE_VERSION) };
  assert.deepEqual(parseRequest(await host.handle(c.method, wireJSON(request))).error.codes, ['schema']);
  assert.deepEqual(host.state(), c.before);
});

test('a candidate host refuses an ordinary method', async () => {
  const c = fixture.cases[0];
  const host = createAdmissionHost(c.before, version, clockOf(c));
  const response = parseRequest(await host.handle('repository.add', wireJSON({ repository_version: version, input: {} })));
  assert.deepEqual(response.error.codes, ['unsupported']);
});

test('operations that do not use time succeed while the clock fails', async () => {
  for (const c of fixture.cases.filter(c => !timed.has(c.method))) {
    const host = createAdmissionHost(c.before, version, () => { throw new Error('clock failed'); });
    assert.deepEqual(withoutMessage(parseRequest(await host.handle(c.method, requestText(c)))), c.response, c.name);
    assert.deepEqual(host.state(), c.after, c.name);
  }
});

test("a timed decision treats Go's zero time as an unobservable clock", async () => {
  for (const c of fixture.cases.filter(c => timed.has(c.method) && c.response.output)) {
    let reads = 0;
    const host = createAdmissionHost(c.before, version, () => (reads++, -62135596800n * 1_000_000_000n));
    assert.deepEqual(withoutMessage(parseRequest(await host.handle(c.method, requestText(c)))), { error: { codes: ['unavailable'] } }, c.name);
    assert.equal(reads, 1, c.name);
    assert.deepEqual(host.state(), c.before, c.name);
  }
});

test('a standalone Repository Add waiting on validation cannot use a previous writer', async () => {
  const repository = createRepository();
  const fixtureAdd = fixture.cases.find(c => c.name === 'add activates the reserved grant');
  const request = { repository_version: REPOSITORY_WIRE_VERSION, input: {
    records: JSON.parse(wireJSON(fixtureAdd.request.input.records)), issuance_id: '',
    grant: { id: '', key_id: '', expect: 0, value: null, reference_only: false, join_version: 0 },
  } };
  const list = { repository_version: REPOSITORY_WIRE_VERSION, input: {} };
  const pending = repository('repository.add', request);
  const trusted = repository.sealNextWriter();
  assert.throws(() => repository.activateWriter({ ...trusted, namespace: 'wrong' }), { abiCode: 'unavailable' });
  const current = repository.activateWriter(trusted);
  await assert.rejects(pending, { abiCode: 'unavailable' });
  assert.deepEqual(await repository('repository.list', list), []);
  await current('repository.add', request);
  assert.equal((await repository('repository.list', list)).length, 1);
});
